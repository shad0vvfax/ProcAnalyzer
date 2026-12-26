Option Strict Off
Option Infer On

Imports System.Collections.Concurrent
Imports System.IO
Imports System.Net
Imports System.Net.Http
Imports System.Text
Imports System.Threading

' Gobuster-style directory brute-forcer.  Takes a base URL + a wordlist
' (+ optional extension list), issues concurrent HTTP requests for each
' candidate path and shows every response whose status code matches the
' user's filter set.  All requests are made through a single HttpClient
' (with an overridable UA and a redirect-follow toggle) so the process
' does not exhaust ephemeral sockets when the wordlist is big.
'
' Code-only form — no .Designer.vb, matches PortScannerForm / RpcViewerForm.
Public Class DirBusterForm
    Inherits Form
    Implements IHeapReportable

    Private ReadOnly _txtBaseUrl As TextBox
    Private ReadOnly _txtWordlist As TextBox
    Private ReadOnly _btnPickWordlist As Button
    Private ReadOnly _txtExtensions As TextBox
    Private ReadOnly _txtStatusCodes As TextBox
    Private ReadOnly _cboUserAgent As ComboBox
    Private ReadOnly _numConcurrency As NumericUpDown
    Private ReadOnly _numTimeout As NumericUpDown
    Private ReadOnly _numRate As NumericUpDown
    Private ReadOnly _chkFollowRedirects As CheckBox
    Private ReadOnly _chkAlwaysFetchSize As CheckBox
    Private ReadOnly _chkVerifyTls As CheckBox
    Private ReadOnly _btnStart As Button
    Private ReadOnly _btnStop As Button
    Private ReadOnly _btnExport As Button
    Private ReadOnly _dgv As DataGridView
    Private ReadOnly _lblStatus As ToolStripStatusLabel
    Private ReadOnly _statusStrip As StatusStrip
    Private _totalCandidates As Integer = 0

    ' Batched UI plumbing.  Workers enqueue results here; a 30 Hz timer
    ' on the UI thread drains the queue inside a single SuspendLayout so
    ' the DGV re-lays out once per tick instead of once per row.  Without
    ' this, a permissive server with hundreds of matching paths per
    ' second saturates the message pump and Start-button clicks (plus
    ' the "Cancelling…" repaint) feel frozen.
    Private ReadOnly _pendingRows As New ConcurrentQueue(Of ProbeResult)()
    ' Backing store for the virtual-mode DataGridView.  Only mutated from
    ' the UI thread inside _flushTimer_Tick and OnStart, so no lock needed.
    Private ReadOnly _results As New List(Of ProbeResult)()
    ' Packed snapshot of (done, found) for atomic read/write across worker
    ' and UI threads: high 32 bits = done, low 32 bits = found.  Without
    ' packing, a tick could display 'done' from one update next to 'found'
    ' from a different one.
    Private _progressPacked As Long = 0
    ' Count of probe failures (timeouts, DNS, TLS, connection reset …) so
    ' the operator can tell "every probe came back 404" from "half of them
    ' never got a response".  Volatile.Read on the UI side is fine — Int32
    ' writes are atomic and the field is monotonically increasing.
    Private _errorCount As Integer = 0
    Private _statusText As String = "Idle."
    ' True when PostStatus was called with an explicit message — the tick
    ' then leaves _statusText alone instead of auto-formatting the
    ' Requests/Matches line.  Also bypasses the label-write throttle so
    ' state transitions render immediately.
    Private _statusOverridden As Boolean = True
    Private _statusDirty As Integer = 0
    ' Label-write throttle.  Same reasoning as PortScannerForm: set_Text
    ' on a ToolStripItem is ~6% CPU at 60Hz because every write
    ' invalidates the label and re-layouts the StatusStrip.  Row flushes
    ' still fire every 16ms; only the label is throttled to ~10Hz.
    Private _lastLabelTickMs As Long = 0
    Private Const _labelUpdateGapMs As Long = 100
    Private WithEvents _flushTimer As New System.Windows.Forms.Timer() With {.Interval = 16}
    Private _scanDone As Boolean = True

    Private _cts As CancellationTokenSource
    Private _scanTask As Task

    ' Global rate-limit state, shared across every worker for the current
    ' scan.  _rateGapMs is the minimum spacing between two HTTP requests
    ' (0 = unlimited); _rateGate serializes reads/writes to _nextTickMs.
    Private _rateGate As New SemaphoreSlim(1, 1)
    Private _rateGapMs As Integer = 0
    Private _nextTickMs As Long = 0

    Public Sub New()
        Me.Text = "Directory Buster"
        Me.Size = New Size(1020, 700)
        Me.MinimumSize = New Size(900, 460)
        Me.StartPosition = FormStartPosition.Manual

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

        ' ── Two-row toolbar (nested FlowLayoutPanels) ──────────────────
        ' toolbarHost stacks the two rows top-down; each row flows its own
        ' groups left-to-right and wraps to more lines if the form is
        ' narrowed.  TableLayoutPanel-as-host was tried first but its
        ' cells don't autosize correctly around AutoSize + Dock.Top
        ' children — the row reserved way more height than the flow
        ' actually needed, leaving a big empty band above the results grid.
        Dim toolbarHost As New FlowLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .FlowDirection = FlowDirection.TopDown,
            .WrapContents = False,
            .AutoSize = True,
            .AutoSizeMode = AutoSizeMode.GrowAndShrink,
            .Margin = New Padding(0, 0, 0, 4),
            .Padding = New Padding(0)
        }

        Dim row0 As New FlowLayoutPanel() With {
            .FlowDirection = FlowDirection.LeftToRight,
            .WrapContents = True,
            .AutoSize = True,
            .AutoSizeMode = AutoSizeMode.GrowAndShrink,
            .Margin = New Padding(0)
        }
        Dim row1 As New FlowLayoutPanel() With {
            .FlowDirection = FlowDirection.LeftToRight,
            .WrapContents = True,
            .AutoSize = True,
            .AutoSizeMode = AutoSizeMode.GrowAndShrink,
            .Margin = New Padding(0, 2, 0, 0)
        }

        ' Row 0: Base URL, wordlist picker, extensions
        Dim lblUrl As New Label() With {.Text = "Base URL:", .AutoSize = True, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(0, 7, 4, 0)}
        _txtBaseUrl = New TextBox() With {
            .Font = New Font("Consolas", 9.0!),
            .Width = 320,
            .Margin = New Padding(0, 3, 0, 3),
            .PlaceholderText = "https://example.com/"
        }
        Dim lblWl As New Label() With {.Text = "Wordlist:", .AutoSize = True, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 7, 4, 0)}
        _txtWordlist = New TextBox() With {
            .Font = New Font("Consolas", 9.0!),
            .Width = 320,
            .Margin = New Padding(0, 3, 0, 3),
            .PlaceholderText = "path to newline-separated wordlist"
        }
        _btnPickWordlist = New Button() With {.Text = "…", .AutoSize = True, .Margin = New Padding(4, 2, 0, 0)}
        Dim lblExt As New Label() With {.Text = "Extensions:", .AutoSize = True, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 7, 4, 0)}
        _txtExtensions = New TextBox() With {
            .Font = New Font("Consolas", 9.0!),
            .Width = 200,
            .Margin = New Padding(0, 3, 0, 3),
            .PlaceholderText = "php,html,txt (blank = none)"
        }

        ' Group each label + input into an inline FlowLayoutPanel so wrapping
        ' happens BETWEEN pairs, not between a label and its own textbox.
        row0.Controls.Add(MakeGroup(lblUrl, _txtBaseUrl))
        row0.Controls.Add(MakeGroup(lblWl, _txtWordlist, _btnPickWordlist))
        row0.Controls.Add(MakeGroup(lblExt, _txtExtensions))

        ' Row 1: status codes, UA, threads/timeout/rate, action buttons
        Dim lblStatus As New Label() With {.Text = "Show codes:", .AutoSize = True, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(0, 7, 4, 0)}
        _txtStatusCodes = New TextBox() With {
            .Font = New Font("Consolas", 9.0!),
            .Text = "200,204,301,302,307,401,403",
            .Width = 240,
            .Margin = New Padding(0, 3, 0, 3)
        }
        Dim lblUa As New Label() With {.Text = "User-Agent:", .AutoSize = True, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 7, 4, 0)}
        _cboUserAgent = New ComboBox() With {
            .Font = New Font("Consolas", 9.0!),
            .Width = 340,
            .Margin = New Padding(0, 3, 0, 3),
            .DropDownStyle = ComboBoxStyle.DropDown,
            .AutoCompleteMode = AutoCompleteMode.SuggestAppend,
            .AutoCompleteSource = AutoCompleteSource.ListItems
        }
        For Each ua In CommonUserAgents
            _cboUserAgent.Items.Add(ua)
        Next
        _cboUserAgent.SelectedIndex = 0
        Dim lblConc As New Label() With {.Text = "Threads:", .AutoSize = True, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 7, 4, 0)}
        ' 16 is the sweet spot on a typical desktop: enough parallelism to
        ' keep an HTTP server busy without saturating the thread pool and
        ' starving the UI thread of CPU during a drag/resize.  Push it
        ' higher for high-latency targets where each probe spends most of
        ' its time waiting on the wire.
        _numConcurrency = New NumericUpDown() With {.Minimum = 1, .Maximum = 512, .Value = 16, .Width = 72, .Margin = New Padding(0, 3, 0, 3)}
        Dim lblTo As New Label() With {.Text = "Timeout ms:", .AutoSize = True, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 7, 4, 0)}
        _numTimeout = New NumericUpDown() With {.Minimum = 200, .Maximum = 60000, .Value = 5000, .Increment = 500, .Width = 82, .Margin = New Padding(0, 3, 0, 3)}
        Dim lblRate As New Label() With {.Text = "Max req/s:", .AutoSize = True, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 7, 4, 0)}
        _numRate = New NumericUpDown() With {.Minimum = 0, .Maximum = 5000, .Value = 0, .Increment = 5, .Width = 82, .Margin = New Padding(0, 3, 0, 3)}
        _chkFollowRedirects = New CheckBox() With {.Text = "Follow redirects", .AutoSize = True, .Margin = New Padding(12, 6, 0, 0)}
        _chkAlwaysFetchSize = New CheckBox() With {.Text = "Always fetch size", .AutoSize = True, .Margin = New Padding(12, 6, 0, 0)}
        _chkVerifyTls = New CheckBox() With {.Text = "Verify TLS", .AutoSize = True, .Checked = False, .Margin = New Padding(12, 6, 0, 0)}
        _btnStart = New Button() With {.Text = "Start", .AutoSize = True, .Margin = New Padding(12, 2, 4, 0)}
        _btnStop = New Button() With {.Text = "Stop", .AutoSize = True, .Enabled = False, .Margin = New Padding(0, 2, 4, 0)}
        _btnExport = New Button() With {.Text = "Export…", .AutoSize = True, .Margin = New Padding(12, 2, 0, 0)}

        row1.Controls.Add(MakeGroup(lblStatus, _txtStatusCodes))
        row1.Controls.Add(MakeGroup(lblUa, _cboUserAgent))
        row1.Controls.Add(MakeGroup(lblConc, _numConcurrency))
        row1.Controls.Add(MakeGroup(lblTo, _numTimeout))
        row1.Controls.Add(MakeGroup(lblRate, _numRate))
        row1.Controls.Add(_chkFollowRedirects)
        row1.Controls.Add(_chkAlwaysFetchSize)
        row1.Controls.Add(_chkVerifyTls)
        row1.Controls.Add(_btnStart)
        row1.Controls.Add(_btnStop)
        row1.Controls.Add(_btnExport)

        toolbarHost.Controls.Add(row0)
        toolbarHost.Controls.Add(row1)
        tbl.Controls.Add(toolbarHost, 0, 0)

        ' ── Results grid ───────────────────────────────────────────────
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
            .VirtualMode = True
        }
        AppUtils.EnableDoubleBuffering(_dgv)
        AddHandler _dgv.CellValueNeeded, AddressOf DgvCellValueNeeded
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colStatus", .HeaderText = "Status", .Width = 70})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colLen", .HeaderText = "Length", .Width = 90})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colUrl", .HeaderText = "URL", .Width = 400})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colRedir", .HeaderText = "Redirect / Note", .AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill})
        tbl.Controls.Add(_dgv, 0, 1)

        ' Right-click → open URL in default browser.
        Dim ctx As New ContextMenuStrip()
        Dim miOpen = ctx.Items.Add("Open URL in browser")
        Dim miCopyUrl = ctx.Items.Add("Copy URL")
        AddHandler miOpen.Click, Sub(s, e) OpenCurrentUrl()
        AddHandler miCopyUrl.Click, Sub(s, e) CopyCurrentUrl()
        _dgv.ContextMenuStrip = ctx

        ' ── Status strip ───────────────────────────────────────────────
        ' ProgressBar removed: the label carries the percentage now.  A
        ' ToolStripProgressBar being updated 60Hz next to a springing label
        ' means the StatusStrip re-layouts twice per tick — the label AND
        ' the progress bar each invalidate.  Folding progress into the
        ' label leaves one invalidate per tick and the strip stays
        ' measure-stable.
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
        AddHandler _btnPickWordlist.Click, AddressOf OnPickWordlist
        AddHandler _dgv.CellDoubleClick, Sub(s, e)
                                             If e.RowIndex >= 0 Then
                                                 _dgv.CurrentCell = _dgv.Rows(e.RowIndex).Cells(0)
                                                 OpenCurrentUrl()
                                             End If
                                         End Sub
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
    ' Toolbar handlers
    ' ─────────────────────────────────────────────────────────────────────

    Private Sub OnPickWordlist(sender As Object, e As EventArgs)
        Using dlg As New OpenFileDialog() With {
            .Title = "Pick wordlist",
            .Filter = "Text files (*.txt;*.lst)|*.txt;*.lst|All files (*.*)|*.*",
            .CheckFileExists = True
        }
            If dlg.ShowDialog(Me) = DialogResult.OK Then
                _txtWordlist.Text = dlg.FileName
            End If
        End Using
    End Sub

    ' In VirtualMode we can read straight from the backing store instead
    ' of round-tripping through CellValueNeeded, which is both faster and
    ' safer against the row index going out of range mid-scan.
    Private Function CurrentUrl() As String
        If _dgv.CurrentRow Is Nothing Then Return ""
        Dim ix = _dgv.CurrentRow.Index
        If ix < 0 OrElse ix >= _results.Count Then Return ""
        Return If(_results(ix).Url, "")
    End Function

    Private Sub OpenCurrentUrl()
        Dim url = CurrentUrl()
        If String.IsNullOrEmpty(url) Then Return
        Try
            Process.Start(New ProcessStartInfo(url) With {.UseShellExecute = True})
        Catch ex As Exception
            AppUtils.Log("DirBuster", $"Open URL failed: {ex.Message}")
        End Try
    End Sub

    Private Sub CopyCurrentUrl()
        Dim url = CurrentUrl()
        If String.IsNullOrEmpty(url) Then Return
        Try : Clipboard.SetText(url) : Catch : End Try
    End Sub

    Private Sub OnExport(sender As Object, e As EventArgs)
        If _results.Count = 0 Then
            MessageBox.Show(Me, "Nothing to export yet.", "Directory Buster", MessageBoxButtons.OK, MessageBoxIcon.Information)
            Return
        End If
        ' Derive a hostname stub for the filename from the base URL — no
        ' scheme, no path, no unsafe chars.
        Dim stub As String = "scan"
        Try
            Dim u = _txtBaseUrl.Text?.Trim()
            If Not String.IsNullOrEmpty(u) Then
                If Not u.Contains("://") Then u = "http://" & u
                stub = New Uri(u).Host
            End If
        Catch
        End Try
        Dim safe = New String(stub.Select(Function(c) If("\/:*?""<>| ".IndexOf(c) >= 0, "_"c, c)).ToArray())
        Using sfd As New SaveFileDialog() With {
            .Title = "Export Directory Buster Results",
            .Filter = "JSON Files (*.json)|*.json|All Files (*.*)|*.*",
            .DefaultExt = "json",
            .FileName = $"dirbuster_{safe}_{DateTime.Now:yyyyMMdd_HHmmss}.json",
            .OverwritePrompt = True,
            .AddExtension = True
        }
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return
            Me.Cursor = Cursors.WaitCursor
            Dim ok = AppUtils.ExportDgvToJsonFile(sfd.FileName, _dgv, Me.Text)
            Me.Cursor = Cursors.Default
            AppUtils.Log("DirBuster", If(ok,
                $"Exported {_results.Count} row(s) to {sfd.FileName}",
                $"Export FAILED to {sfd.FileName}"))
        End Using
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' Scan orchestration
    ' ─────────────────────────────────────────────────────────────────────

    Private Sub OnStart(sender As Object, e As EventArgs)
        Dim baseUrl = _txtBaseUrl.Text?.Trim()
        If String.IsNullOrEmpty(baseUrl) Then
            MessageBox.Show(Me, "Enter a base URL.", "Directory Buster", MessageBoxButtons.OK, MessageBoxIcon.Information)
            _txtBaseUrl.Focus()
            Return
        End If
        If Not (baseUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase) OrElse
                baseUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) Then
            baseUrl = "http://" & baseUrl
        End If
        If Not baseUrl.EndsWith("/") Then baseUrl &= "/"

        Dim wlPath = _txtWordlist.Text?.Trim()
        If String.IsNullOrEmpty(wlPath) OrElse Not File.Exists(wlPath) Then
            MessageBox.Show(Me, "Pick a wordlist file first.", "Directory Buster", MessageBoxButtons.OK, MessageBoxIcon.Information)
            Return
        End If

        Dim codes As HashSet(Of Integer)
        Try
            codes = ParseCodes(_txtStatusCodes.Text)
        Catch ex As Exception
            MessageBox.Show(Me, $"Bad status-code filter: {ex.Message}", "Directory Buster", MessageBoxButtons.OK, MessageBoxIcon.Warning)
            _txtStatusCodes.Focus()
            Return
        End Try

        Dim exts = ParseExtensions(_txtExtensions.Text)

        ' Reset UI state up-front; the wordlist read and candidate build
        ' happen on the background task below (large wordlists would freeze
        ' the UI thread for hundreds of ms to a few seconds here otherwise).
        _results.Clear()
        _dgv.RowCount = 0
        _totalCandidates = 0

        ' Reset batching state and start the flush timer for this run.
        Dim tmp As ProbeResult = Nothing
        While _pendingRows.TryDequeue(tmp) : End While
        _progressPacked = 0
        _errorCount = 0
        _statusText = "Loading wordlist…"
        _statusOverridden = True
        _statusDirty = 0
        _scanDone = False
        _lblStatus.Text = _statusText
        _flushTimer.Start()

        _btnStart.Enabled = False
        _btnStop.Enabled = True
        _txtBaseUrl.Enabled = False
        _txtWordlist.Enabled = False
        _btnPickWordlist.Enabled = False
        _txtExtensions.Enabled = False
        _txtStatusCodes.Enabled = False
        _cboUserAgent.Enabled = False
        _numConcurrency.Enabled = False
        _numTimeout.Enabled = False
        _numRate.Enabled = False
        _chkFollowRedirects.Enabled = False
        _chkAlwaysFetchSize.Enabled = False
        _chkVerifyTls.Enabled = False

        ' Dispose the previous scan's CTS so we don't orphan native resources
        ' across successive Start clicks.  Safe here because Start is only
        ' re-enabled after the old scan's PostFinished ran, so no worker is
        ' still consulting the old token.
        If _cts IsNot Nothing Then _cts.Dispose()
        _cts = New CancellationTokenSource()
        Dim ct = _cts.Token
        Dim concurrency = CInt(_numConcurrency.Value)
        Dim timeoutMs = CInt(_numTimeout.Value)
        Dim ua = _cboUserAgent.Text
        Dim follow = _chkFollowRedirects.Checked
        Dim alwaysFetchSize = _chkAlwaysFetchSize.Checked
        Dim verifyTls = _chkVerifyTls.Checked

        ' Rate knob: 0 = unlimited.  Otherwise translate r/s into a fixed
        ' inter-request gap in ms — Probe() calls RateLimitAsync before
        ' each SendAsync so the wire rate is capped globally, independent
        ' of how many workers are in flight.
        Dim rps = CInt(_numRate.Value)
        _rateGapMs = If(rps > 0, Math.Max(1, 1000 \ rps), 0)
        _nextTickMs = 0

        ' Pre-warm the ThreadPool so async continuations aren't queued
        ' behind ~8 default workers waiting for the pool to grow (one per
        ' ~500ms).  Only raises the floor — the pool can still grow above
        ' this — and only for the current process, not permanent.  Raises
        ' IOCP minimum too because HttpClient completions arrive on IOCP
        ' threads; if that pool is small the continuations wait.
        Try
            Dim curW As Integer, curI As Integer
            ThreadPool.GetMinThreads(curW, curI)
            Dim wanted = Math.Max(curW, concurrency)
            Dim wantedIo = Math.Max(curI, concurrency)
            ThreadPool.SetMinThreads(wanted, wantedIo)
        Catch
        End Try

        _scanTask = Task.Run(Async Function()
                                 Try
                                     ' Load wordlist + build candidate list off the UI thread —
                                     ' rockyou-sized lists × a few extensions would otherwise
                                     ' freeze the UI for seconds between the Start click and
                                     ' the first probe.
                                     Dim words As List(Of String)
                                     Try
                                         words = File.ReadAllLines(wlPath).
                                             Select(Function(l) l.Trim()).
                                             Where(Function(l) l.Length > 0 AndAlso Not l.StartsWith("#")).
                                             Distinct().
                                             ToList()
                                     Catch ex As Exception
                                         PostStatus($"Wordlist read failed: {ex.Message}")
                                         AppUtils.Log("DirBuster", $"Wordlist read failed: {ex.Message}")
                                         Return
                                     End Try
                                     If words.Count = 0 Then
                                         PostStatus("Wordlist is empty.")
                                         Return
                                     End If

                                     ' Build the full candidate list up-front: word + word.ext for
                                     ' every requested extension.  Each segment is percent-encoded
                                     ' so wordlist entries with spaces, '#', '%', '?', or non-ASCII
                                     ' characters produce a valid URI — without this,
                                     ' HttpRequestMessage throws UriFormatException on those probes
                                     ' and they're silently lost.  A segment that is already a
                                     ' well-formed relative URI (e.g. 'admin%20page' from a
                                     ' pre-encoded wordlist) is passed through unchanged, so we
                                     ' don't turn %20 into %2520.  Query strings inside a wordlist
                                     ' word ('admin?debug=1') would also be double-encoded by
                                     ' EscapeDataString, so we split on the first '?' and only
                                     ' touch the path portion, leaving any embedded query as-is.
                                     Dim seen As New HashSet(Of String)(StringComparer.Ordinal)
                                     Dim candidates As New List(Of String)(words.Count * (1 + exts.Count))
                                     Dim addCandidate = Sub(raw As String)
                                                            Dim clean = raw.TrimStart("/"c)
                                                            If clean.Length = 0 Then Return
                                                            Dim qIdx = clean.IndexOf("?"c)
                                                            Dim pathPart = If(qIdx >= 0, clean.Substring(0, qIdx), clean)
                                                            Dim queryPart = If(qIdx >= 0, clean.Substring(qIdx), "")
                                                            ' Encode each path segment individually so '/' stays a separator.
                                                            ' Skip EscapeDataString when the segment is already a well-formed
                                                            ' relative URI piece (no spaces, no raw '%', no bare non-ASCII) so
                                                            ' pre-encoded wordlists don't get double-encoded.
                                                            Dim encoded = String.Join("/", pathPart.Split("/"c).Select(
                                                                Function(seg) If(Uri.IsWellFormedUriString(seg, UriKind.Relative), seg, Uri.EscapeDataString(seg))))
                                                            Dim final = encoded & queryPart
                                                            If seen.Add(final) Then candidates.Add(final)
                                                        End Sub
                                     For Each w In words
                                         If ct.IsCancellationRequested Then Return
                                         addCandidate(w)
                                         For Each ext In exts
                                             addCandidate(w & "." & ext)
                                         Next
                                     Next

                                     If ct.IsCancellationRequested Then Return
                                     _totalCandidates = candidates.Count
                                     PostStatus($"Preparing {candidates.Count} requests against {baseUrl}…")

                                     ' TLS validation is gated on the "Verify TLS" checkbox.
                                     ' Default is OFF because the tool is often pointed at
                                     ' internal / staging / self-signed hosts; flipping the
                                     ' checkbox restores the platform's normal cert chain
                                     ' check for production targets.
                                     Dim handler As New HttpClientHandler() With {
                                         .AllowAutoRedirect = follow,
                                         .AutomaticDecompression = DecompressionMethods.All
                                     }
                                     If Not verifyTls Then
                                         handler.ServerCertificateCustomValidationCallback = Function(m, c, ch, sp) True
                                     End If
                                     Using client As New HttpClient(handler) With {
                                         .Timeout = TimeSpan.FromMilliseconds(timeoutMs)
                                     }
                                         If Not String.IsNullOrWhiteSpace(ua) Then
                                             Try
                                                 client.DefaultRequestHeaders.UserAgent.ParseAdd(ua)
                                             Catch ex As Exception
                                                 AppUtils.Log("DirBuster", $"User-Agent '{ua}' could not be parsed, requests will go out without one: {ex.Message}")
                                             End Try
                                         End If

                                         Using sem As New SemaphoreSlim(concurrency)
                                             Dim tasks As New List(Of Task)()
                                             Dim done As Integer = 0
                                             Dim found As Integer = 0

                                             AppUtils.Log("DirBuster", $"Start {baseUrl} words={words.Count} exts={exts.Count} candidates={candidates.Count} conc={concurrency}")

                                             ' Wrap the dispatch loop in its own try: an OCE from
                                             ' Await sem.WaitAsync(ct) must NOT escape the Using
                                             ' block while spawned workers are still using the
                                             ' HttpClient, or they'd hit ObjectDisposedException.
                                             Try
                                                 For Each c In candidates
                                                     If ct.IsCancellationRequested Then Exit For
                                                     Await sem.WaitAsync(ct)
                                                     Dim path = c
                                                     Dim url = baseUrl & path
                                                     tasks.Add(Task.Run(Async Function()
                                                                            Try
                                                                                Dim r = Await Probe(client, url, ct)
                                                                                If r.HasResult AndAlso codes.Contains(r.Status) Then
                                                                                    ' HEAD-only probes on some servers (Apache
                                                                                    ' with mod_php, for instance) don't populate
                                                                                    ' Content-Length.  If the user opted into
                                                                                    ' "Always fetch size", issue a follow-up GET
                                                                                    ' to actually count bytes.  Costs an extra
                                                                                    ' round-trip per match — that's why it's a
                                                                                    ' knob, not the default.
                                                                                    If alwaysFetchSize AndAlso r.Length < 0 Then
                                                                                        Dim sz = Await FetchSizeAsync(client, url, ct)
                                                                                        r.Length = sz.Length
                                                                                        r.LengthTruncated = sz.Truncated
                                                                                    End If
                                                                                    Interlocked.Increment(found)
                                                                                    PostRow(r)
                                                                                End If
                                                                            Finally
                                                                                sem.Release()
                                                                                Dim d = Interlocked.Increment(done)
                                                                                PostProgress(d, found)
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
                                     End Using

                                     PostStatus(BuildTerminalStatus(If(ct.IsCancellationRequested, "Cancelled", "Done")))
                                 Catch tce As OperationCanceledException
                                     PostStatus(BuildTerminalStatus("Cancelled"))
                                 Catch ex As Exception
                                     PostStatus($"Scan error: {ex.Message}")
                                     AppUtils.Log("DirBuster", $"Scan error: {ex.Message}")
                                 Finally
                                     PostFinished()
                                 End Try
                             End Function, ct)
    End Sub

    Private Sub OnStop(sender As Object, e As EventArgs)
        If _cts IsNot Nothing Then
            Try : _cts.Cancel() : Catch : End Try
        End If
        ' Route through PostStatus so this doesn't get clobbered by the
        ' next flush tick — workers unwinding will still be enqueuing
        ' progress updates and would otherwise overwrite the label.
        PostStatus("Cancelling…")
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' UI marshalling helpers
    ' ─────────────────────────────────────────────────────────────────────

    Private Sub PostRow(r As ProbeResult)
        _pendingRows.Enqueue(r)
    End Sub

    ' Builds the final "Cancelled" / "Done" line with the last progress
    ' counts embedded ("120/32000 0% — 5 matches — Cancelled").  Callers
    ' pass just the trailing state word ("Cancelled" / "Done"); the
    ' counts are read from the shared fields.  Race-safe: called from
    ' the orchestrator after WhenAll has returned, so all workers have
    ' finished and _progressPacked is stable.
    Private Function BuildTerminalStatus(state As String) As String
        Dim snapshot = Interlocked.Read(_progressPacked)
        Dim d = CInt(snapshot >> 32)
        Dim f = CInt(snapshot And &HFFFFFFFFL)
        Dim errs = Volatile.Read(_errorCount)
        Dim total = _totalCandidates
        Dim pct = If(total > 0, (d * 100L) \ total, 0L)
        Dim errPart = If(errs > 0, $" — {errs} errors", "")
        Return $"{d}/{total} {pct}% — {f} matches{errPart} — {state}"
    End Function

    ' Workers just bump counters — the tick formats the string on the UI
    ' thread once per frame instead of ~200 times/second across all worker
    ' threads.  See PortScannerForm for the same shape and reasoning.
    Private Sub PostProgress(done As Integer, found As Integer)
        ' Pack both counts in one 64-bit write so the UI tick never sees
        ' 'done' from one worker alongside 'found' from a different update.
        Interlocked.Exchange(_progressPacked, (CLng(done) << 32) Or (CLng(found) And &HFFFFFFFFL))
        _statusOverridden = False
        Interlocked.Exchange(_statusDirty, 1)
    End Sub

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
            ' VirtualMode: append to backing list, then bump RowCount once.
            ' See PortScannerForm for the reasoning.
            Dim r As ProbeResult = Nothing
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
            ' Throttle the actual label write to ~10Hz AND gate string
            ' formatting on the same throttle — allocating a fresh
            ' "Requests: N/M (P%) Matches: F" 60x/sec just to write it
            ' 10x/sec is wasted GC pressure.  Explicit overrides
            ' bypass the throttle so Cancelling…/Done./Cancelled render
            ' immediately.  Skip the actual set_Text if the visible text
            ' already matches.
            Dim nowMs = Environment.TickCount64
            If _statusOverridden OrElse (nowMs - _lastLabelTickMs) >= _labelUpdateGapMs Then
                If Not _statusOverridden Then
                    Dim snapshot = Interlocked.Read(_progressPacked)
                    Dim d = CInt(snapshot >> 32)
                    Dim f = CInt(snapshot And &HFFFFFFFFL)
                    Dim errs = Volatile.Read(_errorCount)
                    Dim total = _totalCandidates
                    Dim pct = If(total > 0, (d * 100L) \ total, 0L)
                    _statusText = If(errs > 0,
                        $"Requests: {d}/{total} ({pct}%)   Matches: {f}   Errors: {errs}",
                        $"Requests: {d}/{total} ({pct}%)   Matches: {f}")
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
            _txtBaseUrl.Enabled = True
            _txtWordlist.Enabled = True
            _btnPickWordlist.Enabled = True
            _txtExtensions.Enabled = True
            _txtStatusCodes.Enabled = True
            _cboUserAgent.Enabled = True
            _numConcurrency.Enabled = True
            _numTimeout.Enabled = True
            _numRate.Enabled = True
            _chkFollowRedirects.Enabled = True
            _chkAlwaysFetchSize.Enabled = True
            _chkVerifyTls.Enabled = True
        End If
    End Sub

    ' VirtualMode reads: DGV asks us for the value of each visible cell.
    Private Sub DgvCellValueNeeded(sender As Object, e As DataGridViewCellValueEventArgs)
        If e.RowIndex < 0 OrElse e.RowIndex >= _results.Count Then Return
        Dim r = _results(e.RowIndex)
        Select Case e.ColumnIndex
            Case 0 : e.Value = r.Status.ToString()
            Case 1
                If r.Length < 0 Then
                    e.Value = ""
                ElseIf r.LengthTruncated Then
                    ' '+' means the body exceeded the read cap; real size is unknown.
                    e.Value = r.Length.ToString() & "+"
                Else
                    e.Value = r.Length.ToString()
                End If
            Case 2 : e.Value = r.Url
            Case 3 : e.Value = If(String.IsNullOrEmpty(r.Location), "", "→ " & r.Location)
        End Select
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' HTTP probe — HEAD first with a GET fallback, since some servers reject
    ' HEAD with 405 even for otherwise valid URLs.
    ' ─────────────────────────────────────────────────────────────────────

    Private Structure ProbeResult
        Public Url As String
        Public Status As Integer
        Public Length As Long
        Public LengthTruncated As Boolean   ' true when body-read hit the 5MB cap before EOF
        Public Location As String
        Public HasResult As Boolean
    End Structure

    ' Cap on how many body bytes we'll drain when Content-Length is unknown.
    ' 5MB is enough to size-fingerprint typical dashboards/tarball indexes;
    ' anything bigger gets reported as "N+" so the operator knows they
    ' truncated.
    Private Const _bodyReadCap As Long = 5_000_000

    Private Async Function Probe(client As HttpClient, url As String, ct As CancellationToken) As Task(Of ProbeResult)
        Dim r As New ProbeResult() With {.Url = url, .Length = -1}
        Try
            Await RateLimitAsync(ct)
            Using req As New HttpRequestMessage(HttpMethod.Head, url)
                Using resp = Await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct)
                    r.Status = CInt(resp.StatusCode)
                    r.HasResult = True
                    If resp.Content?.Headers?.ContentLength.HasValue Then
                        r.Length = resp.Content.Headers.ContentLength.Value
                    End If
                    If resp.Headers.Location IsNot Nothing Then
                        r.Location = resp.Headers.Location.ToString()
                    End If
                    ' 405 usually means HEAD is not allowed — retry with GET
                    ' below so we don't miss real content behind that quirk.
                    If r.Status <> 405 Then Return r
                End Using
            End Using

            ' Retry counts as a second request on the wire — gate it too so
            ' a 405-heavy target does not silently double the effective rate.
            Await RateLimitAsync(ct)
            ' Reset any header state the HEAD response may have set — a broken
            ' proxy that returned 405 with a Location header would otherwise
            ' leave stale redirect info on a successful GET reply.
            r.Location = Nothing
            r.Length = -1
            Using req As New HttpRequestMessage(HttpMethod.Get, url)
                Using resp = Await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct)
                    r.Status = CInt(resp.StatusCode)
                    r.HasResult = True
                    If resp.Content?.Headers?.ContentLength.HasValue Then
                        r.Length = resp.Content.Headers.ContentLength.Value
                    Else
                        ' Fall back to reading the body just far enough to
                        ' count bytes without buffering huge payloads.
                        Try
                            Dim sz = Await MeasureBodyAsync(resp, ct)
                            r.Length = sz.Length
                            r.LengthTruncated = sz.Truncated
                        Catch
                        End Try
                    End If
                    If resp.Headers.Location IsNot Nothing Then
                        r.Location = resp.Headers.Location.ToString()
                    End If
                End Using
            End Using
        Catch tce As OperationCanceledException
        Catch ex As Exception
            ' Silent on the message, but the counter lets the operator tell
            ' a "all 404s" target from one where half the probes crashed
            ' (timeout, DNS, TLS handshake, connection reset).
            Interlocked.Increment(_errorCount)
            Interlocked.Exchange(_statusDirty, 1)
        End Try
        Return r
    End Function

    ' Follow-up GET used by the "Always fetch size" knob.  Runs only when
    ' HEAD returned a matched status code but no Content-Length — a real
    ' request cost per match, so it's opt-in.  Returns (length, truncated);
    ' length is -1 if the follow-up fails.  Gated by the rate limiter so
    ' a target with dozens of length-less matches doesn't silently double
    ' our wire rate.  Async can't have ByRef parameters, hence the tuple.
    Private Async Function FetchSizeAsync(client As HttpClient, url As String,
                                          ct As CancellationToken) As Task(Of (Length As Long, Truncated As Boolean))
        Try
            Await RateLimitAsync(ct)
            Using req As New HttpRequestMessage(HttpMethod.Get, url)
                Using resp = Await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct)
                    If resp.Content?.Headers?.ContentLength.HasValue Then
                        Return (resp.Content.Headers.ContentLength.Value, False)
                    End If
                    ' No Content-Length even on GET (chunked / dynamic) —
                    ' drain the body ourselves up to the cap so we can
                    ' report a real byte count.
                    Return Await MeasureBodyAsync(resp, ct)
                End Using
            End Using
        Catch
            ' Silent — leave length at -1 (blank) so the row renders the
            ' same as any other HEAD-only probe would.
            Return (-1, False)
        End Try
    End Function

    ' Drains an HTTP response body up to _bodyReadCap bytes, returning the
    ' byte count and whether the stream had more data than the cap allowed.
    ' Each ReadAsync is capped so we never overshoot — the old loop could
    ' read up to _bodyReadCap + bufsize before noticing truncation.  When we
    ' reach the cap exactly, a 1-byte probe decides truncated vs. exact fit
    ' instead of guessing.
    Private Async Function MeasureBodyAsync(resp As HttpResponseMessage, ct As CancellationToken) _
            As Task(Of (Length As Long, Truncated As Boolean))
        Using s = Await resp.Content.ReadAsStreamAsync(ct)
            Dim buf(4095) As Byte
            Dim total As Long = 0
            Do
                Dim room = _bodyReadCap - total
                If room <= 0 Then
                    Dim probe(0) As Byte
                    Dim p = Await s.ReadAsync(probe, 0, 1, ct)
                    Return (total, p > 0)
                End If
                Dim toRead = CInt(Math.Min(CLng(buf.Length), room))
                Dim n = Await s.ReadAsync(buf, 0, toRead, ct)
                If n <= 0 Then Return (total, False)
                total += n
            Loop
        End Using
    End Function

    ' Fixed-gap rate limiter.  Every worker asks for its slot before a
    ' SendAsync; the "next allowed send" tick advances by exactly
    ' _rateGapMs each time.  A worker that arrives late does not get to
    ' catch up (the slot advances from *now*, not from the missed
    ' deadline) so the wire rate stays capped at the requested r/s.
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

    ' ─────────────────────────────────────────────────────────────────────
    ' Parsers
    ' ─────────────────────────────────────────────────────────────────────

    Private Shared Function ParseCodes(spec As String) As HashSet(Of Integer)
        Dim set_ As New HashSet(Of Integer)()
        If String.IsNullOrWhiteSpace(spec) Then Return set_
        For Each tok In spec.Split(","c, ";"c, " "c)
            Dim t = tok.Trim()
            If t.Length = 0 Then Continue For
            If t.Contains("-"c) Then
                Dim halves = t.Split("-"c)
                If halves.Length <> 2 Then Throw New Exception($"'{t}' is not a valid range")
                Dim lo = Integer.Parse(halves(0).Trim())
                Dim hi = Integer.Parse(halves(1).Trim())
                If lo < 100 OrElse hi > 599 OrElse lo > hi Then Throw New Exception($"'{t}' out of range")
                For c = lo To hi
                    set_.Add(c)
                Next
            Else
                Dim c = Integer.Parse(t)
                If c < 100 OrElse c > 599 Then Throw New Exception($"'{t}' out of range")
                set_.Add(c)
            End If
        Next
        Return set_
    End Function

    ' Packs one label + input (+ optional trailing button) into an atomic
    ' inline flow so the outer row-flow can wrap only BETWEEN groups.
    ' Without this the wrap can land in the middle of a "Timeout ms:" +
    ' [5000] pair, orphaning the label from its own input.
    Private Shared Function MakeGroup(ParamArray items As Control()) As FlowLayoutPanel
        Dim g As New FlowLayoutPanel() With {
            .FlowDirection = FlowDirection.LeftToRight,
            .WrapContents = False,
            .AutoSize = True,
            .AutoSizeMode = AutoSizeMode.GrowAndShrink,
            .Margin = New Padding(0, 0, 8, 0),
            .Padding = New Padding(0)
        }
        For Each c In items
            g.Controls.Add(c)
        Next
        Return g
    End Function

    ' Common User-Agent strings offered in the toolbar dropdown.  First
    ' entry is our own default (identifies the tool honestly); the rest
    ' are current-ish browser / bot / CLI strings for cases where a
    ' target's WAF or app-layer filter is picky about UA.  Kept as a
    ' plain list — users can also just type a custom one, the ComboBox
    ' is DropDown (not DropDownList).  Refresh these every year or so.
    Private Shared ReadOnly CommonUserAgents As String() = {
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ProcAnalyzer/DirBuster",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:131.0) Gecko/20100101 Firefox/131.0",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (Linux; Android 14; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
        "curl/8.7.1",
        "Wget/1.21.4"
    }

    Private Shared Function ParseExtensions(spec As String) As List(Of String)
        Dim out As New List(Of String)()
        If String.IsNullOrWhiteSpace(spec) Then Return out
        For Each tok In spec.Split(","c, ";"c, " "c)
            Dim t = tok.Trim().TrimStart("."c)
            If t.Length > 0 AndAlso Not out.Contains(t, StringComparer.OrdinalIgnoreCase) Then
                out.Add(t)
            End If
        Next
        Return out
    End Function

    ' Heap-breakdown participation (see HeapReporter.vb).  Results and
    ' the pending-draw queue are the two user-visible stores; everything
    ' else is control state.
    Private Sub HeapRegister(sender As Object, e As EventArgs) Handles MyBase.Load
        HeapReporter.Register(Me)
    End Sub

    Private Sub HeapUnregister(sender As Object, e As FormClosedEventArgs) Handles MyBase.FormClosed
        HeapReporter.Unregister(Me)
    End Sub

    Public Sub LogHeapBreakdown() Implements IHeapReportable.LogHeapBreakdown
        Try
            AppUtils.Log("Heap", "DirBusterForm field sizes:")
            AppUtils.Log("Heap", $"  _results (virtual-mode backing): {_results.Count:N0} rows")
            AppUtils.Log("Heap", $"  _pendingRows (worker->UI queue): {_pendingRows.Count:N0} entries")
            AppUtils.Log("Heap", $"  _totalCandidates: {_totalCandidates:N0}")
        Catch ex As Exception
            AppUtils.Log("Heap", $"LogHeapBreakdown error: {ex.Message}")
        End Try
    End Sub
End Class
