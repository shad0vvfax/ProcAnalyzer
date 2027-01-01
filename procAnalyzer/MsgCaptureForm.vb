Option Strict On
Option Infer On

Imports System.Text
Imports System.Windows.Forms

' Viewer for MsgCaptureSession — the injection-based WH_CALLWNDPROC /
' WH_GETMESSAGE capture launched from the Capture & Trace menu (see
' ProcMenuBuilder.BuildCaptureTraceMenu → ProcessActions.ShowMsgCapture).
'
' Display model:
'   * PollEvents drains the shared ring into _backlog every tick.  All
'     of it is drained per tick — the target's ring holds only 4096 slots
'     and we can't afford to leave events in there or writer_index would
'     overflow our slot count and we'd start losing events.
'   * From _backlog we move at most MaxPerTick events into _events per
'     tick.  _events is a fixed-capacity RingBuffer that backs the
'     VirtualMode DGV, so the UI thread never allocates a DataGridViewRow
'     per event — CellValueNeeded formats cells lazily for whatever rows
'     the DGV actually paints.
'   * Once _events hits capacity the oldest events fall off the top.
'     Bounded memory, terminal-tail scrollback — same pattern as
'     ApiTraceForm.
Public Class MsgCaptureForm
    Inherits Form
    Implements IHeapReportable

    ' Row size: MsgEvent carries HWND, thread id, message id, WPARAM/LPARAM,
    ' a timestamp, and a decoded-text string for the message name. String
    ' payload dominates; ~300 B average on real captures.
    Private Const ApproxEventBytes As Integer = 300

    ' Forensic ring — same policy as ApiTraceForm.  Sized from the
    ' shared forensic budget (settings.json: forensic_ring_budget_mb).
    Private Shared ReadOnly RingCapacity As Integer =
        AppUtils.CapFromBudget(AppUtils.ForensicRingBudgetBytes, ApproxEventBytes)
    Private Const MaxPerTick As Integer = 1000

    Private ReadOnly _pid As Integer
    Private ReadOnly _hintTid As UInteger    ' the TID the operator clicked from; may not be the pumping thread
    Private _session As MsgCaptureSession.CaptureSession
    Private ReadOnly _pollTimer As New System.Windows.Forms.Timer()
    ' Fixed-capacity backing store — indexed via CellValueNeeded, oldest
    ' entries fall off the top once we hit capacity.  Wrapped in a small
    ' class so we can encapsulate the modulo-slot indexing.
    Private ReadOnly _events As New MsgRingBuffer(RingCapacity)
    Private ReadOnly _backlog As New Queue(Of MsgCaptureSession.MsgEvent)()

    ' Ever-incrementing count of events we've moved into _events.  _events
    ' itself caps at RingCapacity, so once this exceeds it the ring has
    ' wrapped — AppUtils.FormatRingFill turns that into a visible signal.
    ' Reset to 0 on Clear so the warning doesn't carry over to a fresh run.
    Private _totalEventsSeen As Long

    Private _lblStatus As Label
    Private _btnStart As Button
    Private _btnStop As Button
    Private _btnClear As Button
    Private _chkAllThreads As CheckBox
    Private _chkAutoScroll As CheckBox
    Private _chkHideUnknowns As CheckBox
    Private _dgv As DataGridView

    ' Filter state for "Hide unknowns".  We keep a list of lifetime ids
    ' (monotonic _totalEventsSeen-style counters) for the visible rows
    ' rather than ring indices, because the ring shifts every time an
    ' event falls off the top.  Lifetime id → ring index at query time
    ' is: ringIndex = lifetimeId - (_totalEventsSeen - _events.Count).
    Private ReadOnly _visibleLifetimeIds As New List(Of Long)()

    Public Sub New(pid As Integer, tidHint As UInteger)
        _pid = pid
        _hintTid = tidHint
        Me.Text = If(tidHint = 0UI,
                     $"Message Queue Capture — PID {pid}",
                     $"Message Queue Capture — PID {pid} (hint TID {tidHint})")
        Me.Width = 1000
        Me.Height = 600
        Me.MinimumSize = New Size(720, 400)
        Me.StartPosition = FormStartPosition.CenterParent
        BuildLayout()

        _pollTimer.Interval = 50
        AddHandler _pollTimer.Tick, AddressOf OnPoll
        AddHandler Me.FormClosing, AddressOf OnFormClosingHandler
    End Sub

    Private Sub BuildLayout()
        Dim toolbar As New FlowLayoutPanel() With {
            .Dock = DockStyle.Top,
            .Height = 40,
            .Padding = New Padding(6, 6, 6, 6),
            .AutoSize = False,
            .WrapContents = False,
            .FlowDirection = FlowDirection.LeftToRight
        }

        _btnStart = New Button() With {.Text = "Start", .Width = 80}
        _btnStop = New Button() With {.Text = "Stop", .Width = 80, .Enabled = False}
        _btnClear = New Button() With {.Text = "Clear", .Width = 80}
        _chkAllThreads = New CheckBox() With {.Text = "All threads", .Checked = True, .AutoSize = True, .Margin = New Padding(10, 6, 0, 0)}
        _chkAutoScroll = New CheckBox() With {.Text = "Auto-scroll", .Checked = True, .AutoSize = True, .Margin = New Padding(10, 6, 0, 0)}
        _chkHideUnknowns = New CheckBox() With {.Text = "Hide unknowns", .Checked = False, .AutoSize = True, .Margin = New Padding(10, 6, 0, 0)}

        Dim tt As New ToolTip()
        tt.SetToolTip(_chkHideUnknowns,
                      "Hide rows the decoder labels WM_? (undocumented messages " &
                      "below WM_USER — e.g. the 0x60 CoreMessaging ticks WinUI 3 " &
                      "apps post by the thousand).  Non-destructive: capture still " &
                      "stores every event.")

        AddHandler _btnStart.Click, AddressOf OnStart
        AddHandler _btnStop.Click, AddressOf OnStop
        AddHandler _btnClear.Click, AddressOf OnClear
        AddHandler _chkHideUnknowns.CheckedChanged, AddressOf OnHideUnknownsChanged

        toolbar.Controls.AddRange({_btnStart, _btnStop, _btnClear, _chkAllThreads, _chkAutoScroll, _chkHideUnknowns})
        Me.Controls.Add(toolbar)

        Dim statusBar As New Panel() With {
            .Dock = DockStyle.Bottom,
            .Height = 26,
            .Padding = New Padding(8, 4, 8, 4)
        }
        _lblStatus = New Label() With {
            .Dock = DockStyle.Fill,
            .Text = "Idle.",
            .AutoEllipsis = True,
            .TextAlign = ContentAlignment.MiddleLeft
        }
        statusBar.Controls.Add(_lblStatus)
        Me.Controls.Add(statusBar)

        _dgv = New DataGridView() With {
            .Dock = DockStyle.Fill,
            .ReadOnly = True,
            .AllowUserToAddRows = False,
            .AllowUserToDeleteRows = False,
            .AllowUserToResizeRows = False,
            .RowHeadersVisible = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            .MultiSelect = False,
            .AutoGenerateColumns = False,
            .VirtualMode = True
        }
        _dgv.Columns.Add("colTime", "Time")
        _dgv.Columns.Add("colTid", "TID")
        _dgv.Columns.Add("colHwnd", "HWND")
        _dgv.Columns.Add("colMsg", "Message")
        _dgv.Columns.Add("colWParam", "wParam")
        _dgv.Columns.Add("colLParam", "lParam")
        _dgv.Columns.Add("colSource", "Source")
        _dgv.Columns("colTime").Width = 110
        _dgv.Columns("colTid").Width = 70
        _dgv.Columns("colHwnd").Width = 130
        _dgv.Columns("colMsg").Width = 220
        _dgv.Columns("colWParam").Width = 140
        _dgv.Columns("colLParam").Width = 140
        _dgv.Columns("colSource").Width = 90
        AddHandler _dgv.CellValueNeeded, AddressOf OnCellValueNeeded
        AppUtils.EnableDoubleBuffering(_dgv)
        Me.Controls.Add(_dgv)
        _dgv.BringToFront()
    End Sub

    Private Sub OnStart(sender As Object, e As EventArgs)
        Try
            _btnStart.Enabled = False
            _chkAllThreads.Enabled = False
            _lblStatus.Text = "Compiling msg_capture.cpp + injecting…"
            Application.DoEvents()
            Dim tidToHook As UInteger = If(_chkAllThreads.Checked, 0UI, _hintTid)
            _session = MsgCaptureSession.StartCapture(_pid, tidToHook, AddressOf AppUtils.Log)
            If _session Is Nothing Then
                _lblStatus.Text = "Start failed — see log."
                _btnStart.Enabled = True
                _chkAllThreads.Enabled = True
                Return
            End If
            _btnStop.Enabled = True
            Dim installs = MsgCaptureSession.ReadInstallCounts(_session)
            _lblStatus.Text =
                $"Capturing — WH_CALLWNDPROC on {installs.CallWndHooks}/{installs.ThreadsSeen} threads, " &
                $"WH_GETMESSAGE on {installs.GetMsgHooks}/{installs.ThreadsSeen}."
            _pollTimer.Start()
        Catch ex As Exception
            AppUtils.Log($"[MsgCapture] OnStart failed: {ex.Message}")
            If Not Me.IsDisposed Then
                _lblStatus.Text = $"Start failed: {ex.Message}"
                _btnStart.Enabled = True
                _chkAllThreads.Enabled = True
                _btnStop.Enabled = False
            End If
        End Try
    End Sub

    Private Sub OnStop(sender As Object, e As EventArgs)
        Try
            _pollTimer.Stop()
            If _session IsNot Nothing Then
                MsgCaptureSession.StopCapture(_session, AddressOf AppUtils.Log)
                _session = Nothing
            End If
            _btnStop.Enabled = False
            _btnStart.Enabled = True
            _chkAllThreads.Enabled = True
            _lblStatus.Text = $"Stopped — {_events.Count} messages captured."
        Catch ex As Exception
            AppUtils.Log($"[MsgCapture] OnStop failed: {ex.Message}")
            If Not Me.IsDisposed Then
                _session = Nothing
                _btnStop.Enabled = False
                _btnStart.Enabled = True
                _chkAllThreads.Enabled = True
                _lblStatus.Text = $"Stop failed: {ex.Message}"
            End If
        End Try
    End Sub

    Private Sub OnClear(sender As Object, e As EventArgs)
        _events.Clear()
        _backlog.Clear()
        _visibleLifetimeIds.Clear()
        _totalEventsSeen = 0
        _dgv.RowCount = 0
        _dgv.Invalidate()
        _lblStatus.Text = If(_session IsNot Nothing, "Capturing — 0 messages.", "Idle.")
    End Sub

    ' Toggle between all rows and decoded-only rows.  Rebuilds the visible
    ' index over whatever is currently in the ring (capture is untouched),
    ' so flipping the checkbox back off immediately re-exposes the noise.
    Private Sub OnHideUnknownsChanged(sender As Object, e As EventArgs)
        RebuildVisibleFilter()
        _dgv.RowCount = If(_chkHideUnknowns.Checked, _visibleLifetimeIds.Count, _events.Count)
        _dgv.Invalidate()
    End Sub

    Private Sub RebuildVisibleFilter()
        _visibleLifetimeIds.Clear()
        If Not _chkHideUnknowns.Checked Then Return
        Dim firstId As Long = _totalEventsSeen - _events.Count
        For i As Integer = 0 To _events.Count - 1
            If Not IsUnknownMessage(_events(i).Msg) Then
                _visibleLifetimeIds.Add(firstId + i)
            End If
        Next
    End Sub

    ' An "unknown" is anything DecodeWindowMessage would label "WM_?":
    ' a message id below WM_USER (0x400) that isn't in WmNames.  The
    ' WM_USER+ / WM_APP+ / RegisteredWindowMessage ranges above 0x400
    ' always decode to *something*, so they're never hidden.
    Private Shared Function IsUnknownMessage(msg As UInteger) As Boolean
        If msg >= &H400UI Then Return False
        Return Not WmNames.ContainsKey(msg)
    End Function

    Private Sub OnPoll(sender As Object, e As EventArgs)
        If _session Is Nothing OrElse Me.IsDisposed Then Return
        Try
            OnPollCore()
        Catch ex As Exception
            AppUtils.Log($"[MsgCapture] OnPoll tick failed: {ex.Message}")
        End Try
    End Sub

    Private Sub OnPollCore()
        ' Drain the kernel-visible ring in full every tick — the target's
        ' writer_index doesn't wait for us, and if we let events pile up
        ' beyond the on-target 4096-slot ring they'll be overwritten in
        ' place and we lose them.  MaxPerTick is applied AFTER drain, so
        ' UI catch-up doesn't ever cost us ring events.
        Dim drained = MsgCaptureSession.PollEvents(_session)
        For Each ev In drained
            _backlog.Enqueue(ev)
        Next

        Dim moved As Integer = 0
        While moved < MaxPerTick AndAlso _backlog.Count > 0
            _events.Add(_backlog.Dequeue())
            moved += 1
        End While
        _totalEventsSeen += moved

        If moved > 0 Then
            If _chkHideUnknowns.Checked Then
                ' The last min(moved, _events.Count) logical positions are
                ' the events we just added this tick; their lifetime ids are
                ' the trailing run ending at _totalEventsSeen - 1.  Append
                ' the ones whose message decodes to a name.
                Dim newCount As Integer = Math.Min(moved, _events.Count)
                Dim startIdx As Integer = _events.Count - newCount
                Dim firstNewId As Long = _totalEventsSeen - newCount
                For i As Integer = startIdx To _events.Count - 1
                    If Not IsUnknownMessage(_events(i).Msg) Then
                        _visibleLifetimeIds.Add(firstNewId + (i - startIdx))
                    End If
                Next
                ' Prune ids for events that the ring has since overwritten.
                Dim minValid As Long = _totalEventsSeen - _events.Count
                Dim drop As Integer = 0
                While drop < _visibleLifetimeIds.Count AndAlso _visibleLifetimeIds(drop) < minValid
                    drop += 1
                End While
                If drop > 0 Then _visibleLifetimeIds.RemoveRange(0, drop)
                _dgv.RowCount = _visibleLifetimeIds.Count
            Else
                _dgv.RowCount = _events.Count
            End If
            If _chkAutoScroll.Checked AndAlso _dgv.RowCount > 0 Then
                _dgv.FirstDisplayedScrollingRowIndex = _dgv.RowCount - 1
            End If
        End If

        ' Status label diagnostic layout:
        '   Installed 0/N        → SetWindowsHookEx refused on every
        '                          thread (all workers with no queue).
        '   selftest > 0, GETMSG fires 0 → hook is registered but user32
        '                                  isn't invoking it — mitigation
        '                                  policy, session/desktop mismatch.
        '   selftest > 0, GETMSG fires ≥ selftest → hook works.
        Dim fires = MsgCaptureSession.ReadHookFireCounts(_session)
        Dim installs = MsgCaptureSession.ReadInstallCounts(_session)
        Dim backlogSuffix As String = ""
        If _backlog.Count > 0 Then backlogSuffix = $"  (backlog {_backlog.Count:N0})"
        Dim ringSuffix As String = AppUtils.FormatRingFill(_totalEventsSeen, _events.Count, RingCapacity)
        _lblStatus.Text =
            $"Capturing — {_events.Count:N0} event(s){backlogSuffix}{ringSuffix}  |  " &
            $"CALLWNDPROC {installs.CallWndHooks}/{installs.ThreadsSeen} thr, {fires.CallWnd:N0}×  |  " &
            $"GETMESSAGE {installs.GetMsgHooks}/{installs.ThreadsSeen} thr, {fires.GetMsg:N0}×  |  " &
            $"selftest posts {installs.SelftestPosted}"
    End Sub

    ' VirtualMode's per-cell formatter — called once per painted cell by
    ' the DGV, never for cells outside the viewport.  Keep this cheap: no
    ' allocations that scale with total row count, only with the row the
    ' caller is asking about.
    Private Sub OnCellValueNeeded(sender As Object, e As DataGridViewCellValueEventArgs)
        If e.RowIndex < 0 Then Return
        Dim ringIndex As Integer
        If _chkHideUnknowns.Checked Then
            If e.RowIndex >= _visibleLifetimeIds.Count Then Return
            ringIndex = CInt(_visibleLifetimeIds(e.RowIndex) - (_totalEventsSeen - _events.Count))
            If ringIndex < 0 OrElse ringIndex >= _events.Count Then Return
        Else
            If e.RowIndex >= _events.Count Then Return
            ringIndex = e.RowIndex
        End If
        Dim ev = _events(ringIndex)
        Select Case e.ColumnIndex
            Case 0 : e.Value = FileTimeToLocalHms(ev.Timestamp)
            Case 1 : e.Value = ev.Tid.ToString()
            Case 2 : e.Value = $"0x{ev.Hwnd:X}"
            Case 3 : e.Value = $"{DecodeWindowMessage(ev.Msg)} (0x{ev.Msg:X})"
            Case 4 : e.Value = $"0x{ev.WParam:X}"
            Case 5 : e.Value = $"0x{ev.LParam:X}"
            Case 6
                If ev.Source = 1UI Then
                    e.Value = "posted"
                ElseIf ev.SentBySelf <> 0UI Then
                    e.Value = "sent-self"
                Else
                    e.Value = "sent-other"
                End If
        End Select
    End Sub

    Private Shared Function FileTimeToLocalHms(ft As ULong) As String
        Try
            Dim dt As Date = Date.FromFileTime(CLng(ft)).ToLocalTime()
            Return dt.ToString("HH:mm:ss.fff")
        Catch
            Return "?"
        End Try
    End Function

    Private Sub OnFormClosingHandler(sender As Object, e As FormClosingEventArgs)
        _pollTimer.Stop()
        If _session IsNot Nothing Then
            MsgCaptureSession.StopCapture(_session, AddressOf AppUtils.Log)
            _session = Nothing
        End If
    End Sub

    Protected Overrides Sub OnFormClosed(e As FormClosedEventArgs)
        ' Drop the virtual-grid row count BEFORE the base dispose cascade.
        ' The ring holds up to RingCapacity rows (sized from
        ' forensic_ring_budget_mb); letting Dispose run against that
        ' count is the same close-lag pattern we fixed on the hex editor
        ' / disassembler / hex-diff forms.
        Try
            _dgv.RowCount = 0
        Catch
        End Try

        Try
            _pollTimer.Dispose()
        Catch
        End Try
        MyBase.OnFormClosed(e)
    End Sub

    ' Heap-breakdown participation (see HeapReporter.vb).  Register on
    ' Load, unregister on FormClosed; WeakReference backing makes this
    ' safe even if a close path skips the unregister.
    Private Sub HeapRegister(sender As Object, e As EventArgs) Handles MyBase.Load
        HeapReporter.Register(Me)
    End Sub

    Private Sub HeapUnregister(sender As Object, e As FormClosedEventArgs) Handles MyBase.FormClosed
        HeapReporter.Unregister(Me)
    End Sub

    Public Sub LogHeapBreakdown() Implements IHeapReportable.LogHeapBreakdown
        Try
            AppUtils.Log("Heap", $"MsgCaptureForm (pid {_pid}) field sizes:")
            Dim ringBytes As Long = CLng(RingCapacity) * ApproxEventBytes
            AppUtils.Log("Heap", $"  _events (ring): {_events.Count:N0}/{RingCapacity:N0} slots -> approx {HeapFormat.Bytes(ringBytes)}")
            AppUtils.Log("Heap", $"  _backlog (pending drain): {_backlog.Count:N0} events")
            AppUtils.Log("Heap", $"  _totalEventsSeen (lifetime counter): {_totalEventsSeen:N0}")
        Catch ex As Exception
            AppUtils.Log("Heap", $"LogHeapBreakdown error: {ex.Message}")
        End Try
    End Sub

    ' Fixed-capacity ring backing the VirtualMode DGV.  Wrapping the
    ' modulo-slot indexing in its own class keeps OnCellValueNeeded /
    ' Add / Clear readable.  Not thread-safe on purpose — everything
    ' here runs on the UI thread.
    Private NotInheritable Class MsgRingBuffer
        Private ReadOnly _cap As Integer
        Private ReadOnly _buf As MsgCaptureSession.MsgEvent()
        Private _head As Integer     ' next write slot
        Private _count As Integer    ' <= _cap

        Public Sub New(capacity As Integer)
            _cap = capacity
            _buf = New MsgCaptureSession.MsgEvent(capacity - 1) {}
            _head = 0
            _count = 0
        End Sub

        Public ReadOnly Property Count As Integer
            Get
                Return _count
            End Get
        End Property

        Public Sub Add(ev As MsgCaptureSession.MsgEvent)
            _buf(_head) = ev
            _head = (_head + 1) Mod _cap
            If _count < _cap Then _count += 1
        End Sub

        Default Public ReadOnly Property Item(index As Integer) As MsgCaptureSession.MsgEvent
            Get
                ' Oldest event lives at (_head - _count) mod _cap; index 0
                ' should return the oldest so the DGV reads top-to-bottom
                ' chronologically.
                Dim slot = ((_head - _count) Mod _cap + index) Mod _cap
                If slot < 0 Then slot += _cap
                Return _buf(slot)
            End Get
        End Property

        Public Sub Clear()
            _head = 0
            _count = 0
        End Sub
    End Class

    ' Well-known WM_* name table.  Covers every documented public message
    ' most operators recognize, plus the undocumented UxTheme (UAH / NCUAH)
    ' and internal-timer (WM_SYSTIMER) messages that dominate the "what
    ' are all these mystery IDs" noise in a typical Windows-11 capture.
    ' Anything not in here falls through to WM_USER+N / WM_APP+N /
    ' RegisteredWindowMessage / WM_? per DecodeWindowMessage.
    '
    ' Sourced from the Windows SDK winuser.h + public MSDN documentation
    ' for the documented ones, and community reverse-engineering of
    ' Win32k (Geoff Chappell's site, ReactOS headers) for the UAH set.
    Private Shared ReadOnly WmNames As New Dictionary(Of UInteger, String) From {
        {&H0UI, "WM_NULL"}, {&H1UI, "WM_CREATE"}, {&H2UI, "WM_DESTROY"}, {&H3UI, "WM_MOVE"},
        {&H5UI, "WM_SIZE"}, {&H6UI, "WM_ACTIVATE"}, {&H7UI, "WM_SETFOCUS"}, {&H8UI, "WM_KILLFOCUS"},
        {&HAUI, "WM_ENABLE"}, {&HBUI, "WM_SETREDRAW"}, {&HCUI, "WM_SETTEXT"}, {&HDUI, "WM_GETTEXT"},
        {&HEUI, "WM_GETTEXTLENGTH"}, {&HFUI, "WM_PAINT"}, {&H10UI, "WM_CLOSE"},
        {&H11UI, "WM_QUERYENDSESSION"}, {&H12UI, "WM_QUIT"}, {&H13UI, "WM_QUERYOPEN"},
        {&H14UI, "WM_ERASEBKGND"}, {&H15UI, "WM_SYSCOLORCHANGE"}, {&H16UI, "WM_ENDSESSION"},
        {&H18UI, "WM_SHOWWINDOW"}, {&H1AUI, "WM_SETTINGCHANGE"}, {&H1BUI, "WM_DEVMODECHANGE"},
        {&H1CUI, "WM_ACTIVATEAPP"}, {&H1DUI, "WM_FONTCHANGE"}, {&H1EUI, "WM_TIMECHANGE"},
        {&H1FUI, "WM_CANCELMODE"}, {&H20UI, "WM_SETCURSOR"}, {&H21UI, "WM_MOUSEACTIVATE"},
        {&H22UI, "WM_CHILDACTIVATE"}, {&H23UI, "WM_QUEUESYNC"}, {&H24UI, "WM_GETMINMAXINFO"},
        {&H28UI, "WM_NEXTDLGCTL"}, {&H2AUI, "WM_SPOOLERSTATUS"},
        {&H2BUI, "WM_DRAWITEM"}, {&H2CUI, "WM_MEASUREITEM"}, {&H2DUI, "WM_DELETEITEM"},
        {&H2EUI, "WM_VKEYTOITEM"}, {&H2FUI, "WM_CHARTOITEM"},
        {&H30UI, "WM_SETFONT"}, {&H31UI, "WM_GETFONT"}, {&H32UI, "WM_SETHOTKEY"}, {&H33UI, "WM_GETHOTKEY"},
        {&H37UI, "WM_QUERYDRAGICON"}, {&H39UI, "WM_COMPAREITEM"},
        {&H3DUI, "WM_GETOBJECT"}, {&H41UI, "WM_COMPACTING"}, {&H44UI, "WM_COMMNOTIFY"},
        {&H46UI, "WM_WINDOWPOSCHANGING"}, {&H47UI, "WM_WINDOWPOSCHANGED"},
        {&H48UI, "WM_POWER"}, {&H4AUI, "WM_COPYDATA"}, {&H4BUI, "WM_CANCELJOURNAL"},
        {&H4EUI, "WM_NOTIFY"}, {&H50UI, "WM_INPUTLANGCHANGEREQUEST"},
        {&H51UI, "WM_INPUTLANGCHANGE"}, {&H52UI, "WM_TCARD"}, {&H53UI, "WM_HELP"},
        {&H54UI, "WM_USERCHANGED"}, {&H55UI, "WM_NOTIFYFORMAT"},
        {&H7BUI, "WM_CONTEXTMENU"}, {&H7CUI, "WM_STYLECHANGING"}, {&H7DUI, "WM_STYLECHANGED"},
        {&H7EUI, "WM_DISPLAYCHANGE"}, {&H7FUI, "WM_GETICON"}, {&H80UI, "WM_SETICON"},
        {&H81UI, "WM_NCCREATE"}, {&H82UI, "WM_NCDESTROY"}, {&H83UI, "WM_NCCALCSIZE"},
        {&H84UI, "WM_NCHITTEST"}, {&H85UI, "WM_NCPAINT"}, {&H86UI, "WM_NCACTIVATE"},
        {&H87UI, "WM_GETDLGCODE"}, {&H88UI, "WM_SYNCPAINT"},
        {&HA0UI, "WM_NCMOUSEMOVE"},
        {&HA1UI, "WM_NCLBUTTONDOWN"}, {&HA2UI, "WM_NCLBUTTONUP"}, {&HA3UI, "WM_NCLBUTTONDBLCLK"},
        {&HA4UI, "WM_NCRBUTTONDOWN"}, {&HA5UI, "WM_NCRBUTTONUP"}, {&HA6UI, "WM_NCRBUTTONDBLCLK"},
        {&HA7UI, "WM_NCMBUTTONDOWN"}, {&HA8UI, "WM_NCMBUTTONUP"}, {&HA9UI, "WM_NCMBUTTONDBLCLK"},
        {&HABUI, "WM_NCXBUTTONDOWN"}, {&HACUI, "WM_NCXBUTTONUP"}, {&HADUI, "WM_NCXBUTTONDBLCLK"},
        {&H90UI, "WM_UAHDESTROYWINDOW"}, {&H91UI, "WM_UAHDRAWMENU"},
        {&H92UI, "WM_UAHDRAWMENUITEM"}, {&H93UI, "WM_UAHINITMENU"},
        {&H94UI, "WM_UAHMEASUREMENUITEM"}, {&H95UI, "WM_UAHNCPAINTMENUPOPUP"},
        {&HAEUI, "WM_NCUAHDRAWCAPTION"}, {&HAFUI, "WM_NCUAHDRAWFRAME"},
        {&HFEUI, "WM_INPUT_DEVICE_CHANGE"}, {&HFFUI, "WM_INPUT"},
        {&H100UI, "WM_KEYDOWN"}, {&H101UI, "WM_KEYUP"}, {&H102UI, "WM_CHAR"},
        {&H103UI, "WM_DEADCHAR"}, {&H104UI, "WM_SYSKEYDOWN"}, {&H105UI, "WM_SYSKEYUP"},
        {&H106UI, "WM_SYSCHAR"}, {&H107UI, "WM_SYSDEADCHAR"}, {&H109UI, "WM_UNICHAR"},
        {&H10DUI, "WM_IME_STARTCOMPOSITION"}, {&H10EUI, "WM_IME_ENDCOMPOSITION"},
        {&H10FUI, "WM_IME_COMPOSITION"},
        {&H110UI, "WM_INITDIALOG"}, {&H111UI, "WM_COMMAND"}, {&H112UI, "WM_SYSCOMMAND"},
        {&H113UI, "WM_TIMER"}, {&H114UI, "WM_HSCROLL"}, {&H115UI, "WM_VSCROLL"},
        {&H116UI, "WM_INITMENU"}, {&H117UI, "WM_INITMENUPOPUP"},
        {&H118UI, "WM_SYSTIMER"},
        {&H119UI, "WM_GESTURE"}, {&H11AUI, "WM_GESTURENOTIFY"},
        {&H11FUI, "WM_MENUSELECT"}, {&H120UI, "WM_MENUCHAR"}, {&H121UI, "WM_ENTERIDLE"},
        {&H122UI, "WM_MENURBUTTONUP"}, {&H123UI, "WM_MENUDRAG"}, {&H124UI, "WM_MENUGETOBJECT"},
        {&H125UI, "WM_UNINITMENUPOPUP"}, {&H126UI, "WM_MENUCOMMAND"},
        {&H127UI, "WM_CHANGEUISTATE"}, {&H128UI, "WM_UPDATEUISTATE"}, {&H129UI, "WM_QUERYUISTATE"},
        {&H132UI, "WM_CTLCOLORMSGBOX"}, {&H133UI, "WM_CTLCOLOREDIT"},
        {&H134UI, "WM_CTLCOLORLISTBOX"}, {&H135UI, "WM_CTLCOLORBTN"},
        {&H136UI, "WM_CTLCOLORDLG"}, {&H137UI, "WM_CTLCOLORSCROLLBAR"},
        {&H138UI, "WM_CTLCOLORSTATIC"},
        {&H200UI, "WM_MOUSEMOVE"}, {&H201UI, "WM_LBUTTONDOWN"}, {&H202UI, "WM_LBUTTONUP"},
        {&H203UI, "WM_LBUTTONDBLCLK"}, {&H204UI, "WM_RBUTTONDOWN"}, {&H205UI, "WM_RBUTTONUP"},
        {&H206UI, "WM_RBUTTONDBLCLK"}, {&H207UI, "WM_MBUTTONDOWN"}, {&H208UI, "WM_MBUTTONUP"},
        {&H209UI, "WM_MBUTTONDBLCLK"}, {&H20AUI, "WM_MOUSEWHEEL"},
        {&H20BUI, "WM_XBUTTONDOWN"}, {&H20CUI, "WM_XBUTTONUP"}, {&H20DUI, "WM_XBUTTONDBLCLK"},
        {&H20EUI, "WM_MOUSEHWHEEL"},
        {&H210UI, "WM_PARENTNOTIFY"}, {&H211UI, "WM_ENTERMENULOOP"}, {&H212UI, "WM_EXITMENULOOP"},
        {&H213UI, "WM_NEXTMENU"}, {&H214UI, "WM_SIZING"}, {&H215UI, "WM_CAPTURECHANGED"},
        {&H216UI, "WM_MOVING"}, {&H218UI, "WM_POWERBROADCAST"}, {&H219UI, "WM_DEVICECHANGE"},
        {&H220UI, "WM_MDICREATE"}, {&H221UI, "WM_MDIDESTROY"}, {&H222UI, "WM_MDIACTIVATE"},
        {&H223UI, "WM_MDIRESTORE"}, {&H224UI, "WM_MDINEXT"}, {&H225UI, "WM_MDIMAXIMIZE"},
        {&H226UI, "WM_MDITILE"}, {&H227UI, "WM_MDICASCADE"}, {&H228UI, "WM_MDIICONARRANGE"},
        {&H229UI, "WM_MDIGETACTIVE"}, {&H230UI, "WM_MDISETMENU"},
        {&H231UI, "WM_ENTERSIZEMOVE"}, {&H232UI, "WM_EXITSIZEMOVE"},
        {&H233UI, "WM_DROPFILES"}, {&H234UI, "WM_MDIREFRESHMENU"},
        {&H281UI, "WM_IME_SETCONTEXT"}, {&H282UI, "WM_IME_NOTIFY"},
        {&H283UI, "WM_IME_CONTROL"}, {&H284UI, "WM_IME_COMPOSITIONFULL"},
        {&H285UI, "WM_IME_SELECT"}, {&H286UI, "WM_IME_CHAR"}, {&H288UI, "WM_IME_REQUEST"},
        {&H290UI, "WM_IME_KEYDOWN"}, {&H291UI, "WM_IME_KEYUP"},
        {&H2A1UI, "WM_MOUSEHOVER"}, {&H2A2UI, "WM_NCMOUSELEAVE"}, {&H2A3UI, "WM_MOUSELEAVE"},
        {&H300UI, "WM_CUT"}, {&H301UI, "WM_COPY"}, {&H302UI, "WM_PASTE"}, {&H303UI, "WM_CLEAR"},
        {&H304UI, "WM_UNDO"}, {&H305UI, "WM_RENDERFORMAT"}, {&H306UI, "WM_RENDERALLFORMATS"},
        {&H307UI, "WM_DESTROYCLIPBOARD"}, {&H308UI, "WM_DRAWCLIPBOARD"},
        {&H309UI, "WM_PAINTCLIPBOARD"}, {&H30AUI, "WM_VSCROLLCLIPBOARD"},
        {&H30BUI, "WM_SIZECLIPBOARD"}, {&H30CUI, "WM_ASKCBFORMATNAME"},
        {&H30DUI, "WM_CHANGECBCHAIN"}, {&H30EUI, "WM_HSCROLLCLIPBOARD"},
        {&H30FUI, "WM_QUERYNEWPALETTE"}, {&H310UI, "WM_PALETTEISCHANGING"},
        {&H311UI, "WM_PALETTECHANGED"}, {&H312UI, "WM_HOTKEY"},
        {&H317UI, "WM_PRINT"}, {&H318UI, "WM_PRINTCLIENT"},
        {&H319UI, "WM_APPCOMMAND"}, {&H31AUI, "WM_THEMECHANGED"},
        {&H31DUI, "WM_CLIPBOARDUPDATE"},
        {&H31EUI, "WM_DWMCOMPOSITIONCHANGED"}, {&H31FUI, "WM_DWMNCRENDERINGCHANGED"},
        {&H320UI, "WM_DWMCOLORIZATIONCOLORCHANGED"}, {&H321UI, "WM_DWMWINDOWMAXIMIZEDCHANGE"},
        {&H323UI, "WM_DWMSENDICONICTHUMBNAIL"}, {&H326UI, "WM_DWMSENDICONICLIVEPREVIEWBITMAP"},
        {&H33FUI, "WM_GETTITLEBARINFOEX"}
    }

    Private Shared Function DecodeWindowMessage(msg As UInteger) As String
        Dim name As String = Nothing
        If WmNames.TryGetValue(msg, name) Then Return name
        If msg >= &H400UI AndAlso msg < &H8000UI Then Return "WM_USER+" & (msg - &H400UI).ToString()
        If msg >= &H8000UI AndAlso msg < &HC000UI Then Return "WM_APP+" & (msg - &H8000UI).ToString()
        If msg >= &HC000UI AndAlso msg <= &HFFFFUI Then Return "RegisteredWindowMessage"
        Return "WM_?"
    End Function
End Class
