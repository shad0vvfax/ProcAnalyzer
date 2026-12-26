Option Strict Off
Option Infer On

Imports System.Collections.Concurrent
Imports System.Net
Imports System.Net.Sockets
Imports System.Text
Imports System.Threading

' Simple TCP port scanner.  Not trying to be nmap — just async ConnectAsync
' against every port in the requested set, with a fixed concurrency cap and
' a per-connection timeout.  On successful connect we optionally read up to
' _bannerCap bytes with a short receive timeout so services that greet
' first (SSH, SMTP, FTP, IMAP…) show a banner without us sending anything.
'
' Code-only form (no .Designer.vb) — matches RpcViewerForm / ObjectNamespaceForm.
Public Class PortScannerForm
    Inherits Form
    Implements IHeapReportable

    Private ReadOnly _txtTarget As TextBox
    Private ReadOnly _txtPorts As TextBox
    Private ReadOnly _numConcurrency As NumericUpDown
    Private ReadOnly _numTimeout As NumericUpDown
    Private ReadOnly _numRate As NumericUpDown
    Private ReadOnly _chkBanner As CheckBox
    Private ReadOnly _chkOpenOnly As CheckBox
    Private ReadOnly _btnStart As Button
    Private ReadOnly _btnStop As Button
    Private ReadOnly _btnExport As Button
    Private ReadOnly _dgv As DataGridView
    Private ReadOnly _lblStatus As ToolStripStatusLabel
    Private ReadOnly _statusStrip As StatusStrip
    Private _totalPorts As Integer = 0

    ' Batched UI plumbing.  Every completed probe used to fire two
    ' BeginInvokes (row + progress); at ~1000 probes/sec that saturates
    ' the message pump and Start-button clicks feel frozen.  Workers now
    ' just enqueue their results and this timer drains the queue on the
    ' UI thread at ~30 Hz inside a single SuspendLayout/ResumeLayout so
    ' the DGV re-lays out once per tick instead of once per row.
    Private ReadOnly _pendingRows As New ConcurrentQueue(Of PortResult)()
    ' Backing store for the virtual-mode DataGridView.  Only ever mutated
    ' from the UI thread inside _flushTimer_Tick (appends) and OnStart
    ' (clear), so no lock is needed.  CellValueNeeded also runs on the
    ' UI thread and reads by index.
    Private ReadOnly _results As New List(Of PortResult)()
    Private _doneCount As Integer = 0
    Private _statusText As String = "Idle."
    ' True when PostStatus was called with an explicit message (Cancelling…,
    ' Done., etc.) — the tick then leaves _statusText alone instead of
    ' overwriting it with the auto-formatted "Scanned N/M" line.  Also
    ' bypasses the label-write throttle so state transitions render
    ' immediately.
    Private _statusOverridden As Boolean = True
    Private _statusDirty As Integer = 0
    ' Label-write throttle.  ToolStripItem.set_Text is surprisingly
    ' expensive (~6% CPU at 60Hz — measured by profiler) because every
    ' write triggers ToolStripStatusLabel invalidation + StatusStrip
    ' layout.  Row flushes still fire at the full 16ms cadence so the
    ' grid grows smoothly; only the label write is throttled to ~10Hz.
    Private _lastLabelTickMs As Long = 0
    Private Const _labelUpdateGapMs As Long = 100
    Private WithEvents _flushTimer As New System.Windows.Forms.Timer() With {.Interval = 16}
    Private _scanDone As Boolean = True

    Private _cts As CancellationTokenSource
    Private _scanTask As Task

    ' Byte budget for optional service banners.  Small on purpose — this is
    ' not meant to be a full protocol probe, just enough to fingerprint the
    ' listener at a glance.
    Private Const _bannerCap As Integer = 128

    ' Global rate-limit state, shared across every worker for the current
    ' scan.  _rateGapMs is the minimum spacing between two connect attempts
    ' (0 = unlimited); _rateGate serializes reads/writes to _nextTickMs so
    ' two workers can't both decide it's their turn.
    Private _rateGate As New SemaphoreSlim(1, 1)
    Private _rateGapMs As Integer = 0
    Private _nextTickMs As Long = 0

    Public Sub New()
        Me.Text = "Port Scanner"
        Me.Size = New Size(1000, 640)
        Me.MinimumSize = New Size(720, 420)
        Me.StartPosition = FormStartPosition.Manual
        ' Cheap form-level double buffer: smooths out the form's own paint
        ' (background, container area between children) without forcing
        ' Windows to composite the whole client area on every child
        ' invalidation the way WS_EX_COMPOSITED does.  WS_EX_COMPOSITED
        ' was actively harmful here — every 16ms RowCount bump during a
        ' scan triggered a full-form composite pass.
        Me.DoubleBuffered = True

        Dim tbl As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 1,
            .RowCount = 3,
            .Padding = New Padding(6)
        }
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        Me.Controls.Add(tbl)

        ' ── Toolbar ────────────────────────────────────────────────────
        ' FlowLayoutPanel over TableLayoutPanel here: with this many
        ' mixed-width knobs, table columns fight AutoSize and the Percent-
        ' stretch column collapses.  A wrapping flow reads left-to-right at
        ' natural widths and wraps to a second row only if the user shrinks
        ' the window past the row's natural width.
        Dim toolbar As New FlowLayoutPanel() With {
            .Dock = DockStyle.Top,
            .FlowDirection = FlowDirection.LeftToRight,
            .WrapContents = True,
            .AutoSize = True,
            .AutoSizeMode = AutoSizeMode.GrowAndShrink,
            .Margin = New Padding(0, 0, 0, 4),
            .Padding = New Padding(0)
        }

        Dim lblTarget As New Label() With {.Text = "Target:", .AutoSize = True, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(0, 7, 4, 0)}
        _txtTarget = New TextBox() With {
            .Font = New Font("Consolas", 9.0!),
            .Width = 220,
            .Margin = New Padding(0, 3, 0, 3),
            .PlaceholderText = "host or IP"
        }
        Dim lblPorts As New Label() With {.Text = "Ports:", .AutoSize = True, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 7, 4, 0)}
        _txtPorts = New TextBox() With {
            .Font = New Font("Consolas", 9.0!),
            .Width = 240,
            .Text = "1-1024",
            .Margin = New Padding(0, 3, 0, 3),
            .PlaceholderText = "1-1024, 3389, 8080-8090"
        }
        Dim lblConc As New Label() With {.Text = "Threads:", .AutoSize = True, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 7, 4, 0)}
        ' 32 is the sweet spot on a typical desktop: enough parallelism to
        ' saturate a LAN but low enough that the UI thread does not get
        ' starved for CPU time slices during a drag/resize.  Push it higher
        ' when scanning across a WAN where connect RTT dominates.
        _numConcurrency = New NumericUpDown() With {.Minimum = 1, .Maximum = 4096, .Value = 32, .Width = 72, .Margin = New Padding(0, 3, 0, 3)}
        Dim lblTo As New Label() With {.Text = "Timeout ms:", .AutoSize = True, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 7, 4, 0)}
        _numTimeout = New NumericUpDown() With {.Minimum = 50, .Maximum = 30000, .Value = 800, .Increment = 100, .Width = 82, .Margin = New Padding(0, 3, 0, 3)}
        Dim lblRate As New Label() With {.Text = "Max req/s:", .AutoSize = True, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 7, 4, 0)}
        _numRate = New NumericUpDown() With {.Minimum = 0, .Maximum = 20000, .Value = 0, .Increment = 10, .Width = 82, .Margin = New Padding(0, 3, 0, 3)}
        _chkBanner = New CheckBox() With {.Text = "Grab banner", .AutoSize = True, .Checked = True, .Margin = New Padding(12, 6, 0, 0)}
        _chkOpenOnly = New CheckBox() With {.Text = "Open only", .AutoSize = True, .Checked = True, .Margin = New Padding(12, 6, 0, 0)}
        _btnStart = New Button() With {.Text = "Start", .AutoSize = True, .Margin = New Padding(12, 2, 4, 0)}
        _btnStop = New Button() With {.Text = "Stop", .AutoSize = True, .Enabled = False, .Margin = New Padding(0, 2, 4, 0)}
        _btnExport = New Button() With {.Text = "Export…", .AutoSize = True, .Margin = New Padding(12, 2, 0, 0)}

        toolbar.Controls.Add(lblTarget)
        toolbar.Controls.Add(_txtTarget)
        toolbar.Controls.Add(lblPorts)
        toolbar.Controls.Add(_txtPorts)
        toolbar.Controls.Add(lblConc)
        toolbar.Controls.Add(_numConcurrency)
        toolbar.Controls.Add(lblTo)
        toolbar.Controls.Add(_numTimeout)
        toolbar.Controls.Add(lblRate)
        toolbar.Controls.Add(_numRate)
        toolbar.Controls.Add(_chkBanner)
        toolbar.Controls.Add(_chkOpenOnly)
        toolbar.Controls.Add(_btnStart)
        toolbar.Controls.Add(_btnStop)
        toolbar.Controls.Add(_btnExport)

        tbl.Controls.Add(toolbar, 0, 0)

        ' ── Results grid ───────────────────────────────────────────────
        ' ShowCellToolTips / ShowCellErrors / ShowRowErrors / ShowEditingIcon
        ' are all hit-tested on mouse move and invalidated on paint; leaving
        ' them on made the grid feel sticky under the cursor with big virtual
        ' row counts.  Column-header tooltips still work with ShowCellToolTips=False.
        _dgv = New DataGridView() With {
            .Dock = DockStyle.Fill,
            .ReadOnly = True,
            .AllowUserToAddRows = False,
            .AllowUserToDeleteRows = False,
            .AllowUserToResizeRows = False,
            .MultiSelect = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            .RowHeadersVisible = False,
            .AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.None,
            .Font = New Font("Consolas", 9.0!),
            .ClipboardCopyMode = DataGridViewClipboardCopyMode.EnableWithoutHeaderText,
            .VirtualMode = True,
            .ShowCellToolTips = False,
            .ShowCellErrors = False,
            .ShowRowErrors = False,
            .ShowEditingIcon = False
        }
        AppUtils.EnableDoubleBuffering(_dgv)
        AddHandler _dgv.CellValueNeeded, AddressOf DgvCellValueNeeded
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colPort", .HeaderText = "Port", .Width = 80})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colState", .HeaderText = "State", .Width = 100})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colService", .HeaderText = "Service", .Width = 160})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colLatency", .HeaderText = "Latency (ms)", .Width = 100,
            .ToolTipText = "Wall-clock time from probe start to socket-connected. A '~' prefix means the value likely includes thread-pool scheduling delay under heavy concurrency (real RTT is lower). Drop Threads to get cleaner numbers."
        })
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colBanner", .HeaderText = "Banner", .Width = 600})
        tbl.Controls.Add(_dgv, 0, 1)

        ' ── Status strip ───────────────────────────────────────────────
        ' Single StatusStrip with a springing label — Windows sizes the
        ' label to fill remaining width automatically, no fragile TLP-
        ' with-Percent-column dance needed.
        ' Progress used to be a ToolStripProgressBar next to the label.  At
        ' 60Hz updates during a scan the ProgressBar's InvalidateRect + the
        ' Label's StatusStrip re-layout were both firing every tick, causing
        ' the whole strip to thrash and dragging form responsiveness with
        ' it.  Folding the percentage into the label leaves one invalidate
        ' per tick instead of two, and the StatusStrip stays measure-stable.
        _lblStatus = New ToolStripStatusLabel() With {
            .Text = "Idle.",
            .Spring = True,
            .TextAlign = ContentAlignment.MiddleLeft
        }
        _statusStrip = New StatusStrip() With {.SizingGrip = False, .Dock = DockStyle.Bottom}
        _statusStrip.Items.Add(_lblStatus)
        tbl.Controls.Add(_statusStrip, 0, 2)

        ' ── Wiring ─────────────────────────────────────────────────────
        AddHandler _btnStart.Click, AddressOf OnStart
        AddHandler _btnStop.Click, AddressOf OnStop
        AddHandler _btnExport.Click, AddressOf OnExport
        AddHandler Me.FormClosing, Sub(s, e)
                                       If _cts IsNot Nothing Then
                                           Try : _cts.Cancel() : Catch : End Try
                                       End If
                                       _flushTimer.Stop()
                                   End Sub
        AddHandler Me.FormClosed, Sub(s, e)
                                      _flushTimer.Dispose()
                                      If _cts IsNot Nothing Then
                                          Try : _cts.Dispose() : Catch : End Try
                                          _cts = Nothing
                                      End If
                                      Try : _rateGate.Dispose() : Catch : End Try
                                  End Sub
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' Scan orchestration
    ' ─────────────────────────────────────────────────────────────────────

    Private Sub OnStart(sender As Object, e As EventArgs)
        Dim target = _txtTarget.Text?.Trim()
        If String.IsNullOrEmpty(target) Then
            MessageBox.Show(Me, "Enter a target host or IP.", "Port Scanner", MessageBoxButtons.OK, MessageBoxIcon.Information)
            _txtTarget.Focus()
            Return
        End If

        Dim ports As List(Of Integer)
        Try
            ports = ParsePortSpec(_txtPorts.Text)
        Catch ex As Exception
            MessageBox.Show(Me, $"Bad port spec: {ex.Message}", "Port Scanner", MessageBoxButtons.OK, MessageBoxIcon.Warning)
            _txtPorts.Focus()
            Return
        End Try
        If ports.Count = 0 Then
            MessageBox.Show(Me, "No ports to scan.", "Port Scanner", MessageBoxButtons.OK, MessageBoxIcon.Information)
            Return
        End If

        _results.Clear()
        _dgv.RowCount = 0
        _totalPorts = ports.Count
        _lblStatus.Text = $"Resolving {target}…"

        ' Reset batching state and start the flush timer for this run.
        Dim tmp As PortResult = Nothing
        While _pendingRows.TryDequeue(tmp) : End While
        _doneCount = 0
        _statusText = $"Resolving {target}…"
        _statusOverridden = True   ' hold "Resolving…" until PostStatus / PostProgress replaces it
        _statusDirty = 0
        _scanDone = False
        _flushTimer.Start()

        _btnStart.Enabled = False
        _btnStop.Enabled = True
        _txtTarget.Enabled = False
        _txtPorts.Enabled = False
        _numConcurrency.Enabled = False
        _numTimeout.Enabled = False
        _numRate.Enabled = False

        ' Dispose the previous scan's CTS so we don't orphan native resources
        ' across successive Start clicks.  Safe here because Start is only
        ' re-enabled after the old scan's PostFinished ran, so no worker is
        ' still consulting the old token.
        If _cts IsNot Nothing Then _cts.Dispose()
        _cts = New CancellationTokenSource()
        Dim ct = _cts.Token
        Dim concurrency = CInt(_numConcurrency.Value)
        Dim timeoutMs = CInt(_numTimeout.Value)
        Dim wantBanner = _chkBanner.Checked
        Dim openOnly = _chkOpenOnly.Checked

        ' Snapshot banner-grab policy from settings.json up-front so every
        ' worker sees the same values for the duration of the scan — a user
        ' editing settings mid-scan should not change behaviour of in-flight
        ' probes.
        Dim noBannerPorts = AppSettings.GetPortScanNoBannerPorts()
        Dim bannerTimeoutMs = AppSettings.PortScanBannerTimeoutMs

        ' Rate knob: 0 = unlimited.  Otherwise translate r/s into a fixed
        ' inter-attempt gap in ms — every worker calls RateLimitAsync just
        ' before its ConnectAsync, so the global cap holds regardless of
        ' how many are in flight.
        Dim rps = CInt(_numRate.Value)
        _rateGapMs = If(rps > 0, Math.Max(1, 1000 \ rps), 0)
        _nextTickMs = 0

        ' Pre-warm the ThreadPool so 64+ async continuations aren't queued
        ' behind ~8 default workers waiting for the pool to grow (one per
        ' ~500ms).  Only raises the floor — the pool can still grow above
        ' this — and only for the current process, not permanent.  Setting
        ' both worker and IOCP mins because Winsock completions arrive on
        ' IOCP threads; if that pool is small too the continuations wait.
        Try
            Dim curW As Integer, curI As Integer
            ThreadPool.GetMinThreads(curW, curI)
            Dim wanted = Math.Max(curW, concurrency)
            Dim wantedIo = Math.Max(curI, concurrency)
            ThreadPool.SetMinThreads(wanted, wantedIo)
        Catch
        End Try

        _scanTask = Task.Run(Function() RunScanAsync(target, ports, concurrency, timeoutMs,
                                                     wantBanner, openOnly, noBannerPorts,
                                                     bannerTimeoutMs, ct), ct)
    End Sub

    ' Scan orchestration body, extracted out of OnStart's Task.Run lambda
    ' so the control-wiring and the actual async work read as two separate
    ' things.  Still runs on a thread-pool thread (via OnStart's Task.Run)
    ' so the UI stays responsive.
    Private Async Function RunScanAsync(target As String,
                                        ports As List(Of Integer),
                                        concurrency As Integer,
                                        timeoutMs As Integer,
                                        wantBanner As Boolean,
                                        openOnly As Boolean,
                                        noBannerPorts As HashSet(Of Integer),
                                        bannerTimeoutMs As Integer,
                                        ct As CancellationToken) As Task
        Try
            ' Pass the CT into the DNS lookup so clicking Stop during a slow
            ' resolve actually aborts the scan task instead of blocking for
            ' the resolver's own timeout.
            Dim ips = Await Dns.GetHostAddressesAsync(target, ct)
            If ips Is Nothing OrElse ips.Length = 0 Then
                PostStatus($"Could not resolve {target}.")
                Return
            End If
            ' Prefer IPv4 when the target resolves to both families.  Windows
            ' dual-stack often returns AAAA first, and if the machine has no
            ' working IPv6 route every probe would fail — technically correct
            ' but useless.  If only v6 is available, use it.
            Dim ip = ips.FirstOrDefault(Function(a) a.AddressFamily = AddressFamily.InterNetwork)
            If ip Is Nothing Then ip = ips(0)
            PostStatus($"Scanning {target} ({ip}) — {ports.Count} port(s), {concurrency} threads, {timeoutMs}ms timeout.")
            AppUtils.Log("PortScan", $"Start {target} ({ip}) family={ip.AddressFamily} resolved={ips.Length} ports={ports.Count} conc={concurrency} to={timeoutMs}ms")

            Using sem As New SemaphoreSlim(concurrency)
                Dim tasks As New List(Of Task)()
                Dim done As Integer = 0

                ' Wrap the dispatch loop in its own try so that an OCE from
                ' Await sem.WaitAsync(ct) does NOT skip past the Await
                ' Task.WhenAll below — we always want to wait for already-
                ' spawned workers to unwind cleanly.
                Try
                    For Each p In ports
                        If ct.IsCancellationRequested Then Exit For
                        Await sem.WaitAsync(ct)
                        Dim port = p
                        tasks.Add(Task.Run(Async Function()
                                               Try
                                                   Dim r = Await ProbePort(ip, port, timeoutMs, wantBanner, noBannerPorts, bannerTimeoutMs, ct)
                                                   If Not openOnly OrElse r.Open Then
                                                       PostRow(r)
                                                   End If
                                               Finally
                                                   sem.Release()
                                                   Dim d = Interlocked.Increment(done)
                                                   PostProgress(d)
                                               End Try
                                           End Function))
                    Next
                Catch tce As OperationCanceledException
                    ' expected on cancel — fall through and drain
                End Try

                Try
                    Await Task.WhenAll(tasks)
                Catch tce As OperationCanceledException
                End Try
            End Using

            PostStatus(BuildTerminalStatus(If(ct.IsCancellationRequested, "Cancelled", "Done")))
        Catch tce As OperationCanceledException
            PostStatus(BuildTerminalStatus("Cancelled"))
        Catch ex As Exception
            PostStatus($"Scan error: {ex.Message}")
            AppUtils.Log("PortScan", $"Scan error: {ex.Message}")
        Finally
            PostFinished()
        End Try
    End Function

    Private Sub OnStop(sender As Object, e As EventArgs)
        If _cts IsNot Nothing Then
            Try : _cts.Cancel() : Catch : End Try
        End If
        ' Route through PostStatus so this doesn't get clobbered by the
        ' next flush tick — workers unwinding will still be enqueuing
        ' progress updates and would otherwise overwrite the label.
        PostStatus("Cancelling…")
    End Sub

    Private Sub OnExport(sender As Object, e As EventArgs)
        If _results.Count = 0 Then
            MessageBox.Show(Me, "Nothing to export yet.", "Port Scanner", MessageBoxButtons.OK, MessageBoxIcon.Information)
            Return
        End If
        Dim target = _txtTarget.Text?.Trim()
        Dim safeTarget = If(String.IsNullOrEmpty(target), "scan",
                            New String(target.Select(Function(c) If("\/:*?""<>| ".IndexOf(c) >= 0, "_"c, c)).ToArray()))
        Using sfd As New SaveFileDialog() With {
            .Title = "Export Port Scan",
            .Filter = "JSON Files (*.json)|*.json|All Files (*.*)|*.*",
            .DefaultExt = "json",
            .FileName = $"portscan_{safeTarget}_{DateTime.Now:yyyyMMdd_HHmmss}.json",
            .OverwritePrompt = True,
            .AddExtension = True
        }
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return
            Me.Cursor = Cursors.WaitCursor
            Dim ok = AppUtils.ExportDgvToJsonFile(sfd.FileName, _dgv, Me.Text)
            Me.Cursor = Cursors.Default
            AppUtils.Log("PortScan", If(ok,
                $"Exported {_results.Count} row(s) to {sfd.FileName}",
                $"Export FAILED to {sfd.FileName}"))
        End Using
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' UI marshalling — worker threads only enqueue / write shared counters
    ' (all thread-safe).  A single 30 Hz timer on the UI thread drains
    ' the queue and repaints the status strip.  This is much cheaper than
    ' one BeginInvoke per probe when the scan runs fast.
    ' ─────────────────────────────────────────────────────────────────────

    Private Sub PostRow(r As PortResult)
        _pendingRows.Enqueue(r)
    End Sub

    ' Builds the final "Cancelled" / "Done" line with the last progress
    ' counts embedded ("120/32000 0% — Cancelled").  Callers pass just
    ' the trailing state word ("Cancelled" / "Done"); the counts are
    ' read from the shared fields.  Race-safe: called from the
    ' orchestrator after WhenAll has returned, so all workers have
    ' finished and _doneCount is stable.
    Private Function BuildTerminalStatus(state As String) As String
        Dim d = _doneCount
        Dim total = _totalPorts
        Dim pct = If(total > 0, (d * 100L) \ total, 0L)
        Return $"{d}/{total} {pct}% — {state}"
    End Function

    ' Called from every worker on completion.  We used to format the
    ' "Scanned N/M (P%)" string here, which meant ~200 string allocations/
    ' second across all worker threads competing with the UI thread for
    ' CPU during a drag/resize.  Now we just update a counter and let the
    ' flush tick build the string once per 16ms on the UI thread — same
    ' visible cadence, 12× fewer allocations, and zero worker-thread text
    ' formatting.
    Private Sub PostProgress(done As Integer)
        _doneCount = done
        ' Once real progress starts, drop any prior override so the tick
        ' auto-formats "Scanned N/M".  An explicit later PostStatus (Done.,
        ' Cancelled., Cancelling…) re-arms the override.
        _statusOverridden = False
        Interlocked.Exchange(_statusDirty, 1)
    End Sub

    ' Explicit status override (Resolving…, Cancelling…, Done., Cancelled.,
    ' Scan error: …) — sets _statusText directly so the tick doesn't
    ' overwrite it with the auto-formatted "Scanned…" line.  Cleared next
    ' PostProgress call, which is fine — by then the workers are unwinding.
    Private Sub PostStatus(text As String)
        _statusText = text
        _statusOverridden = True
        Interlocked.Exchange(_statusDirty, 1)
    End Sub

    Private Sub PostFinished()
        _scanDone = True
        Interlocked.Exchange(_statusDirty, 1)
    End Sub

    ' Drain queued rows in one SuspendLayout batch, then update the
    ' status label / progress bar / button states in a single pass.
    Private Sub _flushTimer_Tick(sender As Object, e As EventArgs) Handles _flushTimer.Tick
        If Me.IsDisposed Then Return

        If Not _pendingRows.IsEmpty Then
            ' VirtualMode: just append to the backing list, then bump
            ' RowCount once.  DGV allocates no DataGridViewRow objects,
            ' the scroll-bar recomputes once per batch, and CellValueNeeded
            ' only fires for the ~30 visible rows on each paint.  This is
            ' what makes scroll stay smooth during a live scan.
            Dim r As PortResult = Nothing
            Dim drained As Integer = 0
            While _pendingRows.TryDequeue(r)
                _results.Add(r)
                drained += 1
                If drained >= 500 Then Exit While
            End While
            If drained > 0 Then
                _dgv.RowCount = _results.Count
            End If
        End If

        If Interlocked.Exchange(_statusDirty, 0) = 1 Then
            ' Throttle the actual label write to ~10Hz — set_Text on a
            ' ToolStripItem invalidates the label and re-layouts the
            ' StatusStrip, and doing that 60x/sec was ~6% CPU. Explicit
            ' overrides bypass the throttle so state transitions render
            ' immediately.  Also gate the *string formatting* on the same
            ' throttle: allocating "Scanned N/M (P%)" 60x/sec just to
            ' write it 10x/sec is a lot of transient GC pressure we can
            ' skip.  Finally, if the formatted line matches what the
            ' label already shows, skip the actual set_Text call.
            Dim nowMs = Environment.TickCount64
            If _statusOverridden OrElse (nowMs - _lastLabelTickMs) >= _labelUpdateGapMs Then
                If Not _statusOverridden Then
                    Dim d = _doneCount
                    Dim total = _totalPorts
                    Dim pct = If(total > 0, (d * 100L) \ total, 0L)
                    _statusText = $"Scanned {d}/{total} ({pct}%)"
                End If
                If _lblStatus.Text <> _statusText Then
                    _lblStatus.Text = _statusText
                End If
                _lastLabelTickMs = nowMs
            End If
        End If

        If _scanDone AndAlso _pendingRows.IsEmpty Then
            _flushTimer.Stop()
            ' Final-tick safety net: force _lblStatus to _statusText,
            ' bypassing the dirty-flag / throttle machinery above.  A race
            ' could have consumed the dirty flag in a throttled tick (not
            ' writing the label) and then stopped the timer here before
            ' another tick could pick up the terminal PostStatus call —
            ' leaving the label stuck on an intermediate state like
            ' "Cancelling…".  PostStatus always runs before PostFinished,
            ' so by now _statusText is the terminal line to show.
            If _lblStatus.Text <> _statusText Then
                _lblStatus.Text = _statusText
            End If
            _btnStart.Enabled = True
            _btnStop.Enabled = False
            _txtTarget.Enabled = True
            _txtPorts.Enabled = True
            _numConcurrency.Enabled = True
            _numTimeout.Enabled = True
            _numRate.Enabled = True
        End If
    End Sub

    ' VirtualMode reads: DGV asks us for the value of each visible cell
    ' on paint / on Cells(name).Value access, indexed into _results.
    Private Sub DgvCellValueNeeded(sender As Object, e As DataGridViewCellValueEventArgs)
        If e.RowIndex < 0 OrElse e.RowIndex >= _results.Count Then Return
        Dim r = _results(e.RowIndex)
        Select Case e.ColumnIndex
            Case 0 : e.Value = r.Port.ToString()
            Case 1 : e.Value = If(r.Open, "open", If(String.IsNullOrEmpty(r.Error), "closed", r.Error))
            Case 2 : e.Value = r.Service
            Case 3
                ' Latency only means something for ports we actually connected
                ' to; leaving the "0 ms" from a closed/timed-out port would
                ' read as "connected in 0 ms" and mislead.
                If r.Open Then
                    e.Value = If(r.LatencyInflated, "~" & r.LatencyMs.ToString(), r.LatencyMs.ToString())
                Else
                    e.Value = ""
                End If
            Case 4 : e.Value = r.Banner
        End Select
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' TCP probe — ConnectAsync bounded by a linked cancellation source
    ' (CancelAfter), then optional banner read with a tight cap.
    '
    ' Earlier revisions used `Task.WhenAny(connectTask, Task.Delay(timeout))`
    ' but that pattern leaks a live Timer per probe (the delay isn't
    ' cancelled when connect wins) and doesn't actually abort the pending
    ' SYN when the delay wins — so at 65k ports you had tens of thousands
    ' of orphan timers on the queue and every "timeout" still held a
    ' socket in half-open state until the OS retry budget expired.
    ' CancelAfter cleans up on completion AND aborts the socket, and the
    ' cancel path throws OperationCanceledException we catch as "timeout".
    ' ─────────────────────────────────────────────────────────────────────

    Private Structure PortResult
        Public Port As Integer
        Public Open As Boolean
        Public Service As String
        Public Banner As String
        Public LatencyMs As Integer
        Public LatencyInflated As Boolean   ' true when stopwatch value likely includes thread-pool scheduling delay, not pure RTT
        Public [Error] As String
    End Structure

    Private Async Function ProbePort(ip As IPAddress, port As Integer,
                                     timeoutMs As Integer, wantBanner As Boolean,
                                     noBannerPorts As HashSet(Of Integer),
                                     bannerTimeoutMs As Integer,
                                     ct As CancellationToken) As Task(Of PortResult)
        Dim r As New PortResult() With {.Port = port, .Service = LookupService(port)}
        Await RateLimitAsync(ct)
        Dim sw = Stopwatch.StartNew()
        ' TcpClient(address-family) is required — the parameterless ctor
        ' defaults to AddressFamily.InterNetwork (v4), and ConnectAsync
        ' with an IPv6 address on a v4 socket throws "family mismatch"
        ' which we'd surface as a confusing socket error for every port.
        ' Using so a throw between the Dim and the Try still disposes the
        ' underlying Socket.
        Using client As New TcpClient(ip.AddressFamily)
            Try
                Using connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct)
                    connectCts.CancelAfter(timeoutMs)
                    Try
                        Await client.ConnectAsync(ip, port, connectCts.Token)
                    Catch oce As OperationCanceledException When Not ct.IsCancellationRequested
                        ' Timeout surfaces to the user as "filtered" — matches the
                        ' SocketError.TimedOut mapping below so one condition shows
                        ' one label regardless of which code path reported it.
                        r.Error = "filtered"
                        Return r
                    End Try
                End Using
                sw.Stop()
                r.Open = True
                r.LatencyMs = CInt(sw.ElapsedMilliseconds)
                ' Flag values that clearly include thread-pool scheduling
                ' delay rather than pure network RTT.  Real RTTs for open
                ' ports almost never exceed half the user-set timeout; the
                ' inflation is caused by 128 continuations all resuming at
                ' once under heavy concurrency.  See the Latency column
                ' renderer for the '~' prefix these end up wearing.
                r.LatencyInflated = r.LatencyMs > (timeoutMs \ 2) AndAlso r.LatencyMs > 200

                ' Banner-grab: skip entirely for ports whose services never
                ' greet (HTTP, HTTPS, RDP, SMB, LDAP, Kerberos, WinRM, …)
                ' instead of burning the banner timeout per open port.  The
                ' list and the timeout are both configurable in settings.json.
                If wantBanner AndAlso Not noBannerPorts.Contains(port) Then
                    Try
                        Using bannerCts = CancellationTokenSource.CreateLinkedTokenSource(ct)
                            bannerCts.CancelAfter(bannerTimeoutMs)
                            Dim ns = client.GetStream()
                            Dim buf(_bannerCap - 1) As Byte
                            Dim n = Await ns.ReadAsync(buf, 0, buf.Length, bannerCts.Token)
                            If n > 0 Then r.Banner = SanitizeBanner(buf, n)
                        End Using
                    Catch
                        ' silent — non-greeting service or short read
                    End Try
                End If
            Catch oce As OperationCanceledException
                r.Error = "cancelled"
            Catch ex As SocketException
                r.Error = StateFromSocketError(ex.SocketErrorCode)
            Catch ex As Exception
                r.Error = ex.Message
            End Try
        End Using
        Return r
    End Function

    ' Translate a SocketError into the vocabulary port scanners use so the
    ' State column is interpretable at a glance.  Everything we don't have
    ' a word for falls through to "error (<code>)" so unusual conditions
    ' are still visible.
    Private Shared Function StateFromSocketError(code As SocketError) As String
        Select Case code
            Case SocketError.ConnectionRefused
                Return "closed"
            Case SocketError.TimedOut
                Return "filtered"
            Case SocketError.HostUnreachable, SocketError.NetworkUnreachable
                Return "unreachable"
            Case SocketError.HostDown
                Return "host-down"
            Case SocketError.ConnectionAborted, SocketError.ConnectionReset
                Return "reset"
            Case Else
                Return $"error ({code})"
        End Select
    End Function

    ' Fixed-gap rate limiter.  Cheaper and steadier than a token bucket
    ' for this use case: every worker asks for its slot, and the "next
    ' allowed send" tick advances by exactly _rateGapMs each time.  A
    ' worker that arrives late (idle burst) does not get to catch up —
    ' the slot advances from *now*, not from the missed deadline — so
    ' the wire rate stays capped at the requested r/s.
    Private Async Function RateLimitAsync(ct As CancellationToken) As Task
        If _rateGapMs <= 0 Then Return
        Dim waitMs As Integer = 0
        Await _rateGate.WaitAsync(ct)
        Try
            Dim now = Environment.TickCount64
            If _nextTickMs > now Then
                waitMs = CInt(Math.Min(Integer.MaxValue, _nextTickMs - now))
            End If
            Dim scheduled = If(_nextTickMs > now, _nextTickMs, now)
            _nextTickMs = scheduled + _rateGapMs
        Finally
            _rateGate.Release()
        End Try
        If waitMs > 0 Then Await Task.Delay(waitMs, ct)
    End Function

    ' Banner sanitizer: keep printable ASCII / drop control chars except
    ' \t \r \n (which we squash to spaces so the grid cell is one line).
    Private Shared Function SanitizeBanner(buf() As Byte, len As Integer) As String
        Dim sb As New StringBuilder(len)
        For i = 0 To len - 1
            Dim b = buf(i)
            If b >= 32 AndAlso b < 127 Then
                sb.Append(ChrW(b))
            ElseIf b = 9 OrElse b = 10 OrElse b = 13 Then
                sb.Append(" "c)
            End If
        Next
        Return sb.ToString().Trim()
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Port-spec parser: comma-separated tokens, each either "N" or "A-B".
    ' Duplicates are collapsed and the final list is sorted.
    ' ─────────────────────────────────────────────────────────────────────

    Private Shared Function ParsePortSpec(spec As String) As List(Of Integer)
        Dim seen As New SortedSet(Of Integer)()
        If String.IsNullOrWhiteSpace(spec) Then Return New List(Of Integer)()
        For Each tok In spec.Split(","c, ";"c)
            Dim t = tok.Trim()
            If t.Length = 0 Then Continue For
            If t.Contains("-"c) Then
                Dim halves = t.Split("-"c)
                If halves.Length <> 2 Then Throw New Exception($"'{t}' is not a valid range")
                Dim lo = Integer.Parse(halves(0).Trim())
                Dim hi = Integer.Parse(halves(1).Trim())
                If lo < 1 OrElse hi > 65535 OrElse lo > hi Then Throw New Exception($"'{t}' out of range")
                For p = lo To hi
                    seen.Add(p)
                Next
            Else
                Dim p = Integer.Parse(t)
                If p < 1 OrElse p > 65535 Then Throw New Exception($"'{t}' out of range")
                seen.Add(p)
            End If
        Next
        Return seen.ToList()
    End Function

    ' Small built-in port → service map.  Not authoritative — just the
    ' ~50 ports users will most often see in results.  For anything else,
    ' the Service column stays blank and the banner (if any) does the
    ' identification work.
    Private Shared ReadOnly _serviceMap As New Dictionary(Of Integer, String) From {
        {7, "echo"}, {9, "discard"}, {13, "daytime"}, {17, "qotd"}, {19, "chargen"},
        {20, "ftp-data"}, {21, "ftp"}, {22, "ssh"}, {23, "telnet"}, {25, "smtp"},
        {37, "time"}, {42, "nameserver"}, {43, "whois"}, {49, "tacacs"},
        {53, "dns"}, {67, "dhcp-s"}, {68, "dhcp-c"}, {69, "tftp"},
        {70, "gopher"}, {79, "finger"}, {80, "http"}, {88, "kerberos"},
        {110, "pop3"}, {111, "sunrpc"}, {113, "ident"}, {119, "nntp"},
        {123, "ntp"}, {135, "msrpc"}, {137, "netbios-ns"}, {138, "netbios-dgm"},
        {139, "netbios-ssn"}, {143, "imap"}, {161, "snmp"}, {162, "snmp-trap"},
        {177, "xdmcp"}, {179, "bgp"}, {194, "irc"}, {220, "imap3"},
        {389, "ldap"}, {443, "https"}, {445, "smb"}, {464, "kpasswd"},
        {465, "smtps"}, {500, "isakmp"}, {512, "exec"}, {513, "rlogin"},
        {514, "syslog"}, {515, "printer"}, {520, "rip"}, {587, "submission"},
        {636, "ldaps"}, {873, "rsync"}, {902, "vmware"}, {989, "ftps-data"},
        {990, "ftps"}, {993, "imaps"}, {995, "pop3s"},
        {1080, "socks"}, {1194, "openvpn"}, {1352, "notes"}, {1433, "mssql"},
        {1434, "mssql-mon"}, {1521, "oracle"}, {1701, "l2tp"}, {1723, "pptp"},
        {1883, "mqtt"}, {1900, "ssdp"},
        {2049, "nfs"}, {2222, "ssh-alt"}, {2375, "docker"}, {2376, "docker-tls"},
        {3128, "http-proxy"}, {3268, "gc-ldap"}, {3306, "mysql"}, {3389, "rdp"},
        {3690, "svn"}, {4444, "krb524"}, {4500, "ipsec-nat"}, {4567, "sinatra"},
        {5000, "upnp/http-alt"}, {5060, "sip"}, {5061, "sips"}, {5222, "xmpp-c"},
        {5223, "xmpp-c-ssl"}, {5269, "xmpp-s"}, {5353, "mdns"}, {5432, "postgres"},
        {5555, "adb"}, {5601, "kibana"}, {5672, "amqp"}, {5900, "vnc"},
        {5985, "winrm"}, {5986, "winrm-s"}, {6379, "redis"}, {6443, "k8s-api"},
        {6667, "irc"}, {6697, "irc-tls"}, {6881, "bittorrent"},
        {7000, "afs"}, {7001, "weblogic"}, {7070, "realserver"},
        {8000, "http-alt"}, {8008, "http-alt"}, {8080, "http-alt"}, {8081, "http-alt"},
        {8088, "http-alt"}, {8089, "splunkd"}, {8123, "polipo"}, {8161, "activemq"},
        {8443, "https-alt"}, {8888, "http-alt"}, {9000, "http-alt/php-fpm"},
        {9042, "cassandra"}, {9090, "openfire"}, {9092, "kafka"}, {9200, "elastic"},
        {9300, "elastic-nodes"}, {9418, "git"}, {9997, "splunk-fwd"}, {9999, "abyss"},
        {10000, "webmin"}, {11211, "memcache"}, {15672, "amqp-mgmt"},
        {25565, "minecraft"}, {27017, "mongodb"}, {28017, "mongo-http"},
        {50000, "sap"}, {50070, "hdfs"}, {50075, "hdfs-datanode"},
        {60000, "http-alt"}
    }

    Private Shared Function LookupService(port As Integer) As String
        Dim s As String = Nothing
        If _serviceMap.TryGetValue(port, s) Then Return s
        Return ""
    End Function

    ' Heap-breakdown participation (see HeapReporter.vb).
    Private Sub HeapRegister(sender As Object, e As EventArgs) Handles MyBase.Load
        HeapReporter.Register(Me)
    End Sub

    Private Sub HeapUnregister(sender As Object, e As FormClosedEventArgs) Handles MyBase.FormClosed
        HeapReporter.Unregister(Me)
    End Sub

    Public Sub LogHeapBreakdown() Implements IHeapReportable.LogHeapBreakdown
        Try
            AppUtils.Log("Heap", "PortScannerForm field sizes:")
            AppUtils.Log("Heap", $"  _results (virtual-mode backing): {_results.Count:N0} rows")
            AppUtils.Log("Heap", $"  _pendingRows (worker->UI queue): {_pendingRows.Count:N0} entries")
            AppUtils.Log("Heap", $"  _totalPorts: {_totalPorts:N0}")
        Catch ex As Exception
            AppUtils.Log("Heap", $"LogHeapBreakdown error: {ex.Message}")
        End Try
    End Sub
End Class
