Option Strict Off
Option Infer On

Imports System.IO
Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Threading.Tasks

' Polls a target process at a fixed interval and logs additions /
' removals for three axes:  handles, threads, and loaded modules.
' Cheap way to answer "what changed inside PID X in the last 5s?"
' without having to hand-diff two snapshots.
'
' The three axes are independent — checkboxes turn each on / off.
' Handles are OFF by default because they're the noisiest (any file
' open / close, socket accept, registry lookup, etc. shows up), and
' the operator usually wants the smaller signal of modules+threads
' first.  Turning handles on is one click.
'
' Baseline suppression:  the first snapshot after Start is quiet
' (would log every existing handle / thread / module and flood the
' grid).  Instead we log a single "baseline captured: N handles, M
' threads, K modules" row so the operator knows the tracker is armed.
'
' Enumeration runs off-thread via Task.Run so heavy targets (Chrome
' with thousands of handles, big JVMs) don't freeze the UI on every
' tick, and a per-tick _ticking gate prevents a slow enumeration
' from stacking a queue of overlapping ticks.
Public Class DeltaTrackerForm
    Inherits Form
    Implements IHeapReportable

    Private ReadOnly _pid As Integer
    Private ReadOnly _procName As String

    Private WithEvents _timer As New Timer()
    Private _grid As DataGridView
    Private _btnStartStop As Button
    Private _btnClear As Button
    Private _btnExport As Button
    Private _cbInterval As ComboBox
    Private _chkHandles As CheckBox
    Private _chkHandleNames As CheckBox
    Private _chkThreads As CheckBox
    Private _chkModules As CheckBox
    Private _lblStatus As Label
    Private _tip As ToolTip

    ' Previous snapshot keyed by a per-axis fingerprint.  The handle
    ' key is composite ({HandleValue}:{ObjectType}:{Name}) — the
    ' kernel recycles handle values aggressively, so keying on
    ' HandleValue alone silently deduplicates "handle 0x100 was a
    ' File, now it's an Event" into a no-op.  Composite keys turn
    ' that into an honest −/+ pair.
    Private _prevHandles As Dictionary(Of String, String)
    Private _prevThreads As Dictionary(Of UInteger, String)
    Private _prevModules As Dictionary(Of ULong, String)

    Private _running As Boolean = False
    ' Held for the duration of one async tick.  The next timer fire
    ' checks it and bails immediately rather than stacking behind a
    ' slow enumeration.
    Private _ticking As Boolean = False

    ' Opened once in StartTracker with PROCESS_QUERY_LIMITED_INFORMATION.
    ' Two wins over per-tick Process.GetProcessById:
    '  1) the handle pins the kernel process object, so PID reuse
    '     can't silently retarget us at a different program;
    '  2) GetExitCodeProcess on it is much cheaper than the full
    '     NtQuerySystemInformation walk Process.GetProcessById does.
    Private _hProc As IntPtr = IntPtr.Zero

    ' Consecutive-failure counter per axis.  When one hits the cap
    ' the axis is auto-disabled with one explanatory row — otherwise
    ' a PPL/Protected target spams "enumerate failed" every interval
    ' forever and drowns out real events on the other axes.
    Private _handleFailStreak As Integer = 0
    Private _threadFailStreak As Integer = 0
    Private _moduleFailStreak As Integer = 0
    Private Const AxisFailCap As Integer = 3

    ' Held as a field so OnFormClosed can Dispose it — inline fonts
    ' otherwise only get released by the finalizer thread.
    Private _gridFont As Font

    ' Backing store for the virtual-mode grid.  Each entry maps 1:1
    ' to a rendered row; appending is O(1) and rendering is done
    ' lazily on CellValueNeeded.
    Private ReadOnly _events As New List(Of EventRecord)()

    ' Ever-incrementing count of events we've appended to _events.
    ' _events itself caps at MaxEvents, so once this exceeds MaxEvents
    ' the ring has wrapped and oldest events have been trimmed —
    ' AppUtils.FormatRingFill turns that into a visible signal in the
    ' status bar.  Reset to 0 on Clear.
    Private _totalEventsAppended As Long

    ' Row size: EventRecord carries four string references plus the
    ' strings themselves. Time is a short formatted stamp (~12 B
    ' payload), Category and Change are tiny (<=12 B), Detail is the
    ' longest — handle names, module paths, or thread descriptions,
    ' typically 50–120 chars. Round the whole record (struct header +
    ' 4 refs + 4 string objects) to ~250 B as a conservative average.
    Private Const ApproxEventBytes As Integer = 250

    ' Cap derived from the shared live-ring budget (settings.json:
    ' live_ring_budget_mb).  Kept as a Shared ReadOnly rather than
    ' Const because CapFromBudget isn't a compile-time constant
    ' expression.
    Private Shared ReadOnly MaxEvents As Integer =
        AppUtils.CapFromBudget(AppUtils.LiveRingBudgetBytes, ApproxEventBytes)

    Private Structure EventRecord
        Public Time As String
        Public Category As String
        Public Change As String        ' "+", "−", "=", "!"
        Public Detail As String
    End Structure

    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI
    Private Const STILL_ACTIVE As UInteger = 259UI

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function OpenProcess(access As UInteger, inherit As Boolean, pid As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function GetExitCodeProcess(hProc As IntPtr, ByRef exitCode As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function CloseHandle(h As IntPtr) As Boolean
    End Function

    Public Sub New(pid As Integer, procName As String)
        _pid = pid
        _procName = If(String.IsNullOrWhiteSpace(procName), "Unknown", procName)
        InitializeUi()
    End Sub

    Private Sub InitializeUi()
        Me.Text = $"Delta Tracker — PID {_pid} ({_procName})"
        Me.Size = New Size(1020, 620)
        ' Wide enough to keep every top-strip control visible: Interval combo +
        ' three category toggles + Resolve Names + Start/Clear/Export.  Below
        ' this and controls start clipping at the right edge (Export disappears
        ' first, then Clear).
        Me.MinimumSize = New Size(820, 360)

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

        ' Top strip: interval + category toggles + Start/Stop/Clear/Export
        Dim top As New FlowLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .FlowDirection = FlowDirection.LeftToRight,
            .WrapContents = False,
            .AutoSize = True,
            .Margin = New Padding(0, 0, 0, 6)
        }
        top.Controls.Add(New Label() With {.Text = "Interval:", .AutoSize = True, .Margin = New Padding(0, 6, 4, 0)})
        _cbInterval = New ComboBox() With {
            .DropDownStyle = ComboBoxStyle.DropDownList,
            .Width = 90,
            .Margin = New Padding(0, 2, 12, 0)
        }
        _cbInterval.Items.AddRange(New Object() {"250 ms", "500 ms", "1 s", "2 s", "5 s"})
        _cbInterval.SelectedIndex = 2

        _chkHandles = New CheckBox() With {.Text = "Handles (noisy)", .AutoSize = True, .Margin = New Padding(0, 4, 8, 0)}
        ' Names are ON by default so + rows say "File \Device\HarddiskVolume4\…"
        ' instead of "File [handle 0x1B4]".  Cost scales with the target's
        ' handle count on every tick — flip off for fastest ticks on busy
        ' targets, at the cost of losing per-handle detail.  Gated on the
        ' Handles checkbox: pointless (and confusing) to leave enabled when
        ' the axis it applies to is off — CheckedChanged below keeps it in
        ' sync.
        _chkHandleNames = New CheckBox() With {
            .Text = "  Resolve Names", .AutoSize = True,
            .Checked = True, .Enabled = False,
            .Margin = New Padding(0, 4, 8, 0)
        }
        AddHandler _chkHandles.CheckedChanged,
            Sub(s, e) _chkHandleNames.Enabled = _chkHandles.Checked
        _chkThreads = New CheckBox() With {.Text = "Threads", .AutoSize = True, .Checked = True, .Margin = New Padding(0, 4, 8, 0)}
        _chkModules = New CheckBox() With {.Text = "Modules", .AutoSize = True, .Checked = True, .Margin = New Padding(0, 4, 12, 0)}

        _btnStartStop = New Button() With {.Text = "Start", .AutoSize = True, .Margin = New Padding(0, 0, 6, 0)}
        _btnClear = New Button() With {.Text = "Clear", .AutoSize = True, .Margin = New Padding(0, 0, 6, 0)}
        ' Explicit Margin — without it, the default (3,3,3,3) leaves
        ' 3 px of top padding that makes Export render lower than its
        ' siblings inside the FlowLayoutPanel.
        _btnExport = New Button() With {.Text = "Export…", .AutoSize = True, .Margin = New Padding(0, 0, 0, 0)}

        top.Controls.Add(_cbInterval)
        top.Controls.Add(_chkHandles)
        top.Controls.Add(_chkHandleNames)
        top.Controls.Add(_chkThreads)
        top.Controls.Add(_chkModules)
        top.Controls.Add(_btnStartStop)
        top.Controls.Add(_btnClear)
        top.Controls.Add(_btnExport)
        tbl.Controls.Add(top, 0, 0)

        _tip = New ToolTip()
        _tip.SetToolTip(_btnClear,
            "Clears the log view. Diffs continue from the last snapshot — " &
            "restart the tracker to re-baseline.")
        _tip.SetToolTip(_chkHandleNames,
            "Resolve handle names (File paths, Registry keys, pipe names, etc.) " &
            "on every tick. Off = fastest ticks (type + handle value only).")

        ' Grid
        _gridFont = New Font("Consolas", 9.0!)
        _grid = New DataGridView() With {
            .Dock = DockStyle.Fill,
            .ReadOnly = True,
            .AllowUserToAddRows = False,
            .AllowUserToDeleteRows = False,
            .AllowUserToResizeRows = False,
            .MultiSelect = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            .RowHeadersVisible = False,
            .AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.None,
            .Font = _gridFont,
            .ClipboardCopyMode = DataGridViewClipboardCopyMode.EnableWithoutHeaderText,
            .VirtualMode = True
        }
        AppUtils.EnableDoubleBuffering(_grid)
        _grid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colTime", .HeaderText = "Time", .Width = 130})
        _grid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colCat", .HeaderText = "Category", .Width = 90})
        _grid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colChg", .HeaderText = "Δ", .Width = 40})
        _grid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colDetail", .HeaderText = "Detail", .Width = 700})
        AddHandler _grid.CellValueNeeded, AddressOf OnCellValueNeeded
        AddHandler _grid.RowPrePaint, AddressOf OnRowPrePaint
        tbl.Controls.Add(_grid, 0, 1)

        ' Status
        _lblStatus = New Label() With {.Dock = DockStyle.Fill, .AutoEllipsis = True, .Text = "Stopped.", .TextAlign = ContentAlignment.MiddleLeft}
        tbl.Controls.Add(_lblStatus, 0, 2)

        AddHandler _btnStartStop.Click, AddressOf OnStartStop
        AddHandler _btnClear.Click, AddressOf OnClear
        AddHandler _btnExport.Click, AddressOf OnExport
        ' Force an immediate reschedule so a large-to-small interval
        ' change (5 s → 250 ms) takes effect right away instead of
        ' having to wait out the current 5 s tick.
        AddHandler _cbInterval.SelectedIndexChanged,
            Sub(s, e)
                If _running Then
                    _timer.Stop()
                    _timer.Interval = ParseInterval()
                    _timer.Start()
                End If
            End Sub
    End Sub

    Private Function ParseInterval() As Integer
        Select Case _cbInterval.SelectedIndex
            Case 0 : Return 250
            Case 1 : Return 500
            Case 2 : Return 1000
            Case 3 : Return 2000
            Case 4 : Return 5000
            Case Else : Return 1000
        End Select
    End Function

    Private Sub OnStartStop(sender As Object, e As EventArgs)
        If _running Then
            StopTracker()
        Else
            StartTracker()
        End If
    End Sub

    Private Async Sub StartTracker()
        ' Async Sub swallows exceptions into the SynchronizationContext
        ' as unhandled — wrap top-level so a throw in the baseline tick
        ' doesn't vanish silently or crash the UI.
        Try
            ' Open the process handle FIRST so we fail fast (with a
            ' human-readable message) on protected / gone targets instead
            ' of arming a timer that would immediately exit-detect.
            _hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(_pid))
            If _hProc = IntPtr.Zero Then
                _lblStatus.Text = $"Cannot open PID {_pid} (err {Marshal.GetLastWin32Error()}) — target may be protected or has exited."
                Return
            End If
            _prevHandles = Nothing
            _prevThreads = Nothing
            _prevModules = Nothing
            _handleFailStreak = 0
            _threadFailStreak = 0
            _moduleFailStreak = 0
            _timer.Interval = ParseInterval()
            _timer.Start()
            _running = True
            _btnStartStop.Text = "Stop"
            _lblStatus.Text = $"Tracking every {_timer.Interval} ms…"
            Await TickOnceAsync(baseline:=True)
        Catch ex As Exception
            AppUtils.Log("DeltaTracker", $"StartTracker threw: {ex.GetType().Name}: {ex.Message}")
            If Not Me.IsDisposed Then
                _lblStatus.Text = $"Start failed: {ex.Message}"
            End If
        End Try
    End Sub

    Private Sub StopTracker()
        ' Always release the handle even if we bailed out of a partial
        ' Start (opened handle, then failed elsewhere).
        If Not _running Then
            If _hProc <> IntPtr.Zero Then
                CloseHandle(_hProc)
                _hProc = IntPtr.Zero
            End If
            Return
        End If
        _timer.Stop()
        _running = False
        _btnStartStop.Text = "Start"
        _lblStatus.Text = $"Stopped.   {_events.Count} events logged."
        If _hProc <> IntPtr.Zero Then
            CloseHandle(_hProc)
            _hProc = IntPtr.Zero
        End If
    End Sub

    Private Sub OnClear(sender As Object, e As EventArgs)
        _events.Clear()
        _totalEventsAppended = 0
        ' RowCount drives VirtualMode; setting it to 0 empties the
        ' view without disturbing the columns / handlers.  We do NOT
        ' clear the _prev* snapshots — the tooltip documents this so
        ' users know Clear affects the view only.
        _grid.RowCount = 0
        _lblStatus.Text = If(_running, $"Tracking every {_timer.Interval} ms…", "Stopped.")
    End Sub

    Private Async Sub _timer_Tick(sender As Object, e As EventArgs) Handles _timer.Tick
        ' A queued Tick can deliver after the form starts tearing down
        ' — bail before touching any control.
        If Me.IsDisposed Then Return
        ' Async Sub = fire-and-forget: any uncaught exception from
        ' TickOnceAsync surfaces to the UI SynchronizationContext as
        ' unhandled.  Wrap so a transient enum failure doesn't take
        ' the whole process down.
        Try
            Await TickOnceAsync(baseline:=False)
        Catch ex As Exception
            AppUtils.Log("DeltaTracker", $"Tick threw: {ex.GetType().Name}: {ex.Message}")
        End Try
    End Sub

    ' Take a snapshot for every enabled axis off-thread; fold the
    ' results back on the UI thread — diff, append rows, update
    ' status.  On the first call after Start (baseline=True) just
    ' cache and log one summary row.  On subsequent calls, emit +/-
    ' rows for the differences.
    Private Async Function TickOnceAsync(baseline As Boolean) As Task
        If _ticking Then Return
        _ticking = True
        Try
            ' Snapshot which axes are on at the start of the tick.
            ' A checkbox toggled mid-await shouldn't force us to try
            ' to emit results for something we didn't enumerate.
            Dim wantHandles = _chkHandles.Checked
            Dim wantHandleNames = _chkHandleNames.Checked
            Dim wantThreads = _chkThreads.Checked
            Dim wantModules = _chkModules.Checked

            Dim pid = _pid
            Dim handleSnap As Dictionary(Of String, String) = Nothing
            Dim threadSnap As Dictionary(Of UInteger, String) = Nothing
            Dim moduleSnap As Dictionary(Of ULong, String) = Nothing
            Dim handleErr As String = Nothing
            Dim threadErr As String = Nothing
            Dim moduleErr As String = Nothing

            Await Task.Run(
                Sub()
                    If wantHandles Then
                        Try
                            Dim snap As New Dictionary(Of String, String)
                            ' Fast path: EnumerateHandlesForProcess uses
                            ' NtQueryInformationProcess(ProcessHandleInformation)
                            ' — no system-wide scan.  includeNames is driven by
                            ' the checkbox: off = sub-millisecond ticks with
                            ' type-only labels; on = full DuplicateHandle +
                            ' NtQueryObject pass this tick, so + rows show
                            ' file paths / registry keys / pipe names.
                            Dim hs = HandleEnumerator.EnumerateHandlesForProcess(pid, wantHandleNames)
                            If hs IsNot Nothing Then
                                For Each h In hs
                                    Dim hv = h.HandleValue
                                    If String.IsNullOrEmpty(hv) Then Continue For
                                    ' Composite key ({hv}:{type}:{name}) defeats
                                    ' handle-value recycling — when a handle is
                                    ' closed and its slot is rebound to a
                                    ' different object, the key differs and the
                                    ' diff emits a proper − / + pair.  With
                                    ' names off, the :name segment is empty so
                                    ' File→File recycling on the same slot
                                    ' goes undetected — accepted cost.
                                    Dim nm = If(h.Name, "")
                                    Dim key As String = $"{hv}:{h.ObjectType}:{nm}"
                                    snap(key) = If(String.IsNullOrEmpty(nm),
                                                    $"{h.ObjectType}   [handle {hv}]",
                                                    $"{h.ObjectType}   {nm}   [handle {hv}]")
                                Next
                            End If
                            handleSnap = snap
                        Catch ex As Exception
                            handleErr = ex.Message
                        End Try
                    End If
                    If wantThreads Then
                        Try
                            Dim snap As New Dictionary(Of UInteger, String)
                            Dim threads = HandleEnumerator.EnumerateThreadsNative(pid)
                            If threads IsNot Nothing Then
                                For Each t In threads
                                    snap(t.ThreadId) = $"TID {t.ThreadId,-6}   start={t.StartAddress}   wait={t.WaitReasonName}"
                                Next
                            End If
                            threadSnap = snap
                        Catch ex As Exception
                            threadErr = ex.Message
                        End Try
                    End If
                    If wantModules Then
                        Try
                            Dim snap As New Dictionary(Of ULong, String)
                            Dim mods = ProcessModuleSnapshot.Enumerate(pid)
                            If mods IsNot Nothing Then
                                For Each m In mods
                                    Dim baseAddr = CULng(m.BaseAddress.ToInt64())
                                    If baseAddr = 0UL Then Continue For
                                    snap(baseAddr) = $"0x{baseAddr:X}   {m.Name}   ({m.FullPath})"
                                Next
                            End If
                            moduleSnap = snap
                        Catch ex As Exception
                            moduleErr = ex.Message
                        End Try
                    End If
                End Sub)

            If Me.IsDisposed Then Return

            Dim log As New List(Of (Cat As String, Chg As String, Detail As String))

            ' ── Handles ────────────────────────────────────────────
            If wantHandles Then
                If handleErr IsNot Nothing Then
                    ApplyFailure("Handle", handleErr, _handleFailStreak, _chkHandles, log)
                Else
                    _handleFailStreak = 0
                    If baseline OrElse _prevHandles Is Nothing Then
                        _prevHandles = handleSnap
                    Else
                        DiffMap(_prevHandles, handleSnap, "Handle", log)
                        _prevHandles = handleSnap
                    End If
                End If
            Else
                _prevHandles = Nothing
                _handleFailStreak = 0
            End If

            ' ── Threads ────────────────────────────────────────────
            If wantThreads Then
                If threadErr IsNot Nothing Then
                    ApplyFailure("Thread", threadErr, _threadFailStreak, _chkThreads, log)
                Else
                    _threadFailStreak = 0
                    If baseline OrElse _prevThreads Is Nothing Then
                        _prevThreads = threadSnap
                    Else
                        DiffMap(_prevThreads, threadSnap, "Thread", log)
                        _prevThreads = threadSnap
                    End If
                End If
            Else
                _prevThreads = Nothing
                _threadFailStreak = 0
            End If

            ' ── Modules ────────────────────────────────────────────
            If wantModules Then
                If moduleErr IsNot Nothing Then
                    ApplyFailure("Module", moduleErr, _moduleFailStreak, _chkModules, log)
                Else
                    _moduleFailStreak = 0
                    If baseline OrElse _prevModules Is Nothing Then
                        _prevModules = moduleSnap
                    Else
                        DiffMap(_prevModules, moduleSnap, "Module", log)
                        _prevModules = moduleSnap
                    End If
                End If
            Else
                _prevModules = Nothing
                _moduleFailStreak = 0
            End If

            ' Cheap target-alive check via the held process handle —
            ' immune to PID reuse (the handle pins the kernel object)
            ' and orders of magnitude cheaper than Process.GetProcessById.
            If Not IsTargetAlive() Then
                log.Add(("Process", "!", "target has exited"))
                StopTracker()
            End If

            Dim ts = DateTime.Now.ToString("HH:mm:ss.fff")
            If baseline Then
                Dim hLabel = If(Not wantHandles, "handles: off",
                                If(_prevHandles Is Nothing, "handles: n/a", $"{_prevHandles.Count} handles"))
                Dim tLabel = If(Not wantThreads, "threads: off",
                                If(_prevThreads Is Nothing, "threads: n/a", $"{_prevThreads.Count} threads"))
                Dim mLabel = If(Not wantModules, "modules: off",
                                If(_prevModules Is Nothing, "modules: n/a", $"{_prevModules.Count} modules"))
                AppendRow(ts, "Baseline", "=", $"{hLabel}, {tLabel}, {mLabel} — watching for changes")
            End If
            ' The `log` list can carry rows from the baseline path
            ' too (e.g. an axis whose first enumeration threw), so
            ' flush unconditionally.
            For Each ev In log
                AppendRow(ts, ev.Cat, ev.Chg, ev.Detail)
            Next
        Finally
            _ticking = False
        End Try
    End Function

    ' Streak-aware failure logger.  Emits one "enumerate failed" per
    ' tick up to AxisFailCap, then a single "disabled" row that also
    ' unchecks the axis.  Streak resets when the axis is re-enabled
    ' or the next successful enumeration comes in.
    Private Sub ApplyFailure(category As String, msg As String,
                              ByRef streak As Integer,
                              axisCheck As CheckBox,
                              log As List(Of (Cat As String, Chg As String, Detail As String)))
        streak += 1
        If streak < AxisFailCap Then
            log.Add((category, "!", $"enumerate failed: {msg}"))
        ElseIf streak = AxisFailCap Then
            log.Add((category, "!",
                     $"{category.ToLower()} enumeration disabled after {AxisFailCap} consecutive failures — last: {msg}"))
            axisCheck.Checked = False
            ' Reset so a manual re-enable starts with a clean slate.
            streak = 0
        End If
    End Sub

    Private Function IsTargetAlive() As Boolean
        If _hProc = IntPtr.Zero Then Return False
        Dim code As UInteger = 0
        If Not GetExitCodeProcess(_hProc, code) Then Return False
        Return code = STILL_ACTIVE
    End Function

    ' Symmetric diff: emits "+" for keys in `cur` but not `prev`, and
    ' "−" for keys in `prev` but not `cur`.  Generic on TKey so all
    ' three axes share it.  Null-safe on both sides in case an axis
    ' snapshot comes back Nothing.
    Private Sub DiffMap(Of TKey)(prev As Dictionary(Of TKey, String),
                                  cur As Dictionary(Of TKey, String),
                                  category As String,
                                  log As List(Of (Cat As String, Chg As String, Detail As String)))
        If prev Is Nothing OrElse cur Is Nothing Then Return
        For Each kv In cur
            If Not prev.ContainsKey(kv.Key) Then log.Add((category, "+", kv.Value))
        Next
        For Each kv In prev
            If Not cur.ContainsKey(kv.Key) Then log.Add((category, "−", kv.Value))
        Next
    End Sub


    Private Sub AppendRow(ts As String, cat As String, chg As String, detail As String)
        ' Form may close mid-tick, between the outer IsDisposed check
        ' in TickOnceAsync and the AppendRow loop that calls us.  All
        ' three control touches below throw on a disposed Dgv.
        If Me.IsDisposed Then Return

        ' Sticky auto-scroll: only follow the tail when the user is
        ' already parked at the bottom.  If they scrolled up to look
        ' at an older event, the next tick won't yank them back.
        Dim wasAtBottom = IsGridAtBottom()

        ' Bounded ring: drop the oldest event when the list is full so
        ' a long-running tracker session can't grow _events without
        ' limit (the authoritative record of what happened is the
        ' operator's own eye on the grid — nothing on disk to recover
        ' from, same as a terminal scrollback window).
        If _events.Count >= MaxEvents Then
            _events.RemoveAt(0)
        End If

        _events.Add(New EventRecord With {
            .Time = ts,
            .Category = cat,
            .Change = chg,
            .Detail = detail
        })
        _totalEventsAppended += 1
        _grid.RowCount = _events.Count
        If wasAtBottom AndAlso _grid.RowCount > 0 Then
            _grid.FirstDisplayedScrollingRowIndex = _grid.RowCount - 1
        End If
        Dim ringSuffix As String = AppUtils.FormatRingFill(_totalEventsAppended, _events.Count, MaxEvents)
        _lblStatus.Text = If(_running,
            $"Tracking every {_timer.Interval} ms…   {_events.Count} events{ringSuffix}",
            $"Stopped.   {_events.Count} events{ringSuffix}")
    End Sub

    ' "At bottom" for our purposes = the last row is either visible
    ' or would be after one more append.  A grid before its first
    ' layout returns -1 for FirstDisplayedScrollingRowIndex — treat
    ' that as bottom so the very first rows follow.
    Private Function IsGridAtBottom() As Boolean
        If _grid.RowCount = 0 Then Return True
        Dim first = _grid.FirstDisplayedScrollingRowIndex
        If first < 0 Then Return True
        Return first + _grid.DisplayedRowCount(False) >= _grid.RowCount
    End Function

    ' VirtualMode: the grid asks us for each cell's value as it renders.
    ' Bounds check because rapid Clear-during-scroll can transiently
    ' request a row that no longer exists.
    Private Sub OnCellValueNeeded(sender As Object, e As DataGridViewCellValueEventArgs)
        If e.RowIndex < 0 OrElse e.RowIndex >= _events.Count Then Return
        Dim r = _events(e.RowIndex)
        Select Case e.ColumnIndex
            Case 0 : e.Value = r.Time
            Case 1 : e.Value = r.Category
            Case 2 : e.Value = r.Change
            Case 3 : e.Value = r.Detail
        End Select
    End Sub

    ' Per-row color from the Change token.  RowPrePaint sets the whole
    ' row's ForeColor once per repaint — cheaper than a per-row
    ' DefaultCellStyle assignment because there's no per-row style
    ' object to allocate.
    Private Sub OnRowPrePaint(sender As Object, e As DataGridViewRowPrePaintEventArgs)
        If e.RowIndex < 0 OrElse e.RowIndex >= _events.Count Then Return
        Dim row = _grid.Rows(e.RowIndex)
        Select Case _events(e.RowIndex).Change
            Case "+" : row.DefaultCellStyle.ForeColor = Color.ForestGreen
            Case "−" : row.DefaultCellStyle.ForeColor = Color.Firebrick
            Case "!" : row.DefaultCellStyle.ForeColor = Color.DarkGoldenrod
            Case Else : row.DefaultCellStyle.ForeColor = Color.Empty
        End Select
    End Sub

    Private Async Sub OnExport(sender As Object, e As EventArgs)
        Dim path As String = Nothing
        Using sfd As New SaveFileDialog()
            sfd.Title = "Export Delta Log"
            sfd.Filter = "CSV (*.csv)|*.csv|Text (*.txt)|*.txt"
            sfd.FileName = $"delta_pid{_pid}_{DateTime.Now:yyyyMMdd_HHmmss}.csv"
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return
            path = sfd.FileName
        End Using

        ' Snapshot the log before the Await so a concurrent tick can't
        ' grow _events while we're iterating.  Also stream to disk
        ' with StreamWriter — a StringBuilder for 100k events is
        ' megabytes of transient allocation for no gain.
        Dim snapshot = _events.ToArray()
        _btnExport.Enabled = False
        Try
            Await Task.Run(
                Sub()
                    Using sw As New StreamWriter(path, False, Encoding.UTF8)
                        sw.WriteLine("Time,Category,Change,Detail")
                        For Each r In snapshot
                            sw.WriteLine(String.Join(",",
                                CsvEscape(r.Time),
                                CsvEscape(r.Category),
                                CsvEscape(r.Change),
                                CsvEscape(r.Detail)))
                        Next
                    End Using
                End Sub)
            AppUtils.Log("DeltaTracker", $"Exported {snapshot.Length} delta events → {path}")
        Catch ex As Exception
            If Not Me.IsDisposed Then
                MessageBox.Show(Me, $"Export failed: {ex.Message}", "Export",
                                MessageBoxButtons.OK, MessageBoxIcon.Warning)
            End If
        Finally
            If Not Me.IsDisposed Then _btnExport.Enabled = True
        End Try
    End Sub

    Private Shared Function CsvEscape(s As String) As String
        If s Is Nothing Then Return ""
        If s.IndexOfAny({","c, """"c, ControlChars.Lf, ControlChars.Cr}) < 0 Then Return s
        Return """" & s.Replace("""", """""") & """"
    End Function

    Protected Overrides Sub OnFormClosed(e As FormClosedEventArgs)
        ' Drop the virtual-grid row count BEFORE the base dispose cascade.
        ' _events is an unbounded List(Of EventRecord) driving a VirtualMode
        ' grid, and a long-running tracker session easily accumulates tens
        ' of thousands of rows — same close-lag pattern we fixed on the hex
        ' editor / disassembler / hex-diff forms.
        Try
            _grid.RowCount = 0
        Catch
        End Try

        StopTracker()
        Try
            _timer.Stop()
            _timer.Dispose()
        Catch
        End Try
        If _hProc <> IntPtr.Zero Then
            CloseHandle(_hProc)
            _hProc = IntPtr.Zero
        End If
        If _gridFont IsNot Nothing Then
            _gridFont.Dispose()
            _gridFont = Nothing
        End If
        If _tip IsNot Nothing Then
            _tip.Dispose()
            _tip = Nothing
        End If
        MyBase.OnFormClosed(e)
    End Sub

    ' Heap-breakdown participation (see HeapReporter.vb).  The three
    ' _prev dictionaries dominate on chatty targets (Chrome with
    ' thousands of handles) — report each independently so the operator
    ' can see which axis is the memory sink.
    Private Sub HeapRegister(sender As Object, e As EventArgs) Handles MyBase.Load
        HeapReporter.Register(Me)
    End Sub

    Private Sub HeapUnregister(sender As Object, e As FormClosedEventArgs) Handles MyBase.FormClosed
        HeapReporter.Unregister(Me)
    End Sub

    Public Sub LogHeapBreakdown() Implements IHeapReportable.LogHeapBreakdown
        Try
            AppUtils.Log("Heap", "DeltaTrackerForm field sizes:")
            Dim eventsBytes As Long = CLng(_events.Count) * ApproxEventBytes
            AppUtils.Log("Heap", $"  _events: {_events.Count:N0}/{MaxEvents:N0} records (approx {HeapFormat.Bytes(eventsBytes)})")
            Dim prevH As Integer = If(_prevHandles IsNot Nothing, _prevHandles.Count, 0)
            Dim prevT As Integer = If(_prevThreads IsNot Nothing, _prevThreads.Count, 0)
            Dim prevM As Integer = If(_prevModules IsNot Nothing, _prevModules.Count, 0)
            AppUtils.Log("Heap", $"  _prevHandles: {prevH:N0} entries")
            AppUtils.Log("Heap", $"  _prevThreads: {prevT:N0} entries")
            AppUtils.Log("Heap", $"  _prevModules: {prevM:N0} entries")
            AppUtils.Log("Heap", $"  _totalEventsAppended (lifetime counter): {_totalEventsAppended:N0}")
        Catch ex As Exception
            AppUtils.Log("Heap", $"LogHeapBreakdown error: {ex.Message}")
        End Try
    End Sub

End Class
