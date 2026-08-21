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

    Private Const RingCapacity As Integer = 200000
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

    Private _lblStatus As Label
    Private _btnStart As Button
    Private _btnStop As Button
    Private _btnClear As Button
    Private _chkAllThreads As CheckBox
    Private _chkAutoScroll As CheckBox
    Private _dgv As DataGridView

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

        AddHandler _btnStart.Click, AddressOf OnStart
        AddHandler _btnStop.Click, AddressOf OnStop
        AddHandler _btnClear.Click, AddressOf OnClear

        toolbar.Controls.AddRange({_btnStart, _btnStop, _btnClear, _chkAllThreads, _chkAutoScroll})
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
    End Sub

    Private Sub OnStop(sender As Object, e As EventArgs)
        _pollTimer.Stop()
        If _session IsNot Nothing Then
            MsgCaptureSession.StopCapture(_session, AddressOf AppUtils.Log)
            _session = Nothing
        End If
        _btnStop.Enabled = False
        _btnStart.Enabled = True
        _chkAllThreads.Enabled = True
        _lblStatus.Text = $"Stopped — {_events.Count} messages captured."
    End Sub

    Private Sub OnClear(sender As Object, e As EventArgs)
        _events.Clear()
        _backlog.Clear()
        _dgv.RowCount = 0
        _dgv.Invalidate()
        _lblStatus.Text = If(_session IsNot Nothing, "Capturing — 0 messages.", "Idle.")
    End Sub

    Private Sub OnPoll(sender As Object, e As EventArgs)
        If _session Is Nothing Then Return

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

        If moved > 0 Then
            _dgv.RowCount = _events.Count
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
        _lblStatus.Text =
            $"Capturing — {_events.Count:N0} event(s){backlogSuffix}  |  " &
            $"CALLWNDPROC {installs.CallWndHooks}/{installs.ThreadsSeen} thr, {fires.CallWnd:N0}×  |  " &
            $"GETMESSAGE {installs.GetMsgHooks}/{installs.ThreadsSeen} thr, {fires.GetMsg:N0}×  |  " &
            $"selftest posts {installs.SelftestPosted}"
    End Sub

    ' VirtualMode's per-cell formatter — called once per painted cell by
    ' the DGV, never for cells outside the viewport.  Keep this cheap: no
    ' allocations that scale with total row count, only with the row the
    ' caller is asking about.
    Private Sub OnCellValueNeeded(sender As Object, e As DataGridViewCellValueEventArgs)
        If e.RowIndex < 0 OrElse e.RowIndex >= _events.Count Then Return
        Dim ev = _events(e.RowIndex)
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

    ' Well-known WM_* name table.  Not exhaustive — the ones an operator
    ' looking at message traffic actually recognizes.  Unknown IDs fall
    ' back to a raw hex display.
    Private Shared ReadOnly WmNames As New Dictionary(Of UInteger, String) From {
        {&H0UI, "WM_NULL"}, {&H1UI, "WM_CREATE"}, {&H2UI, "WM_DESTROY"}, {&H3UI, "WM_MOVE"},
        {&H5UI, "WM_SIZE"}, {&H6UI, "WM_ACTIVATE"}, {&H7UI, "WM_SETFOCUS"}, {&H8UI, "WM_KILLFOCUS"},
        {&HAUI, "WM_ENABLE"}, {&HBUI, "WM_SETREDRAW"}, {&HCUI, "WM_SETTEXT"}, {&HDUI, "WM_GETTEXT"},
        {&HEUI, "WM_GETTEXTLENGTH"}, {&HFUI, "WM_PAINT"}, {&H10UI, "WM_CLOSE"}, {&H11UI, "WM_QUERYENDSESSION"},
        {&H12UI, "WM_QUIT"}, {&H13UI, "WM_QUERYOPEN"}, {&H14UI, "WM_ERASEBKGND"}, {&H15UI, "WM_SYSCOLORCHANGE"},
        {&H18UI, "WM_SHOWWINDOW"}, {&H1CUI, "WM_ACTIVATEAPP"}, {&H1FUI, "WM_CANCELMODE"}, {&H20UI, "WM_SETCURSOR"},
        {&H21UI, "WM_MOUSEACTIVATE"}, {&H24UI, "WM_GETMINMAXINFO"}, {&H2BUI, "WM_DRAWITEM"},
        {&H30UI, "WM_SETFONT"}, {&H31UI, "WM_GETFONT"}, {&H46UI, "WM_WINDOWPOSCHANGING"}, {&H47UI, "WM_WINDOWPOSCHANGED"},
        {&H4EUI, "WM_NOTIFY"}, {&H55UI, "WM_NOTIFYFORMAT"}, {&H7EUI, "WM_DISPLAYCHANGE"},
        {&H7FUI, "WM_GETICON"}, {&H80UI, "WM_SETICON"}, {&H81UI, "WM_NCCREATE"}, {&H82UI, "WM_NCDESTROY"},
        {&H83UI, "WM_NCCALCSIZE"}, {&H84UI, "WM_NCHITTEST"}, {&H85UI, "WM_NCPAINT"}, {&H86UI, "WM_NCACTIVATE"},
        {&H87UI, "WM_GETDLGCODE"}, {&HA0UI, "WM_NCMOUSEMOVE"}, {&HA1UI, "WM_NCLBUTTONDOWN"},
        {&H100UI, "WM_KEYDOWN"}, {&H101UI, "WM_KEYUP"}, {&H102UI, "WM_CHAR"}, {&H103UI, "WM_DEADCHAR"},
        {&H104UI, "WM_SYSKEYDOWN"}, {&H105UI, "WM_SYSKEYUP"}, {&H106UI, "WM_SYSCHAR"},
        {&H110UI, "WM_INITDIALOG"}, {&H111UI, "WM_COMMAND"}, {&H112UI, "WM_SYSCOMMAND"}, {&H113UI, "WM_TIMER"},
        {&H114UI, "WM_HSCROLL"}, {&H115UI, "WM_VSCROLL"}, {&H116UI, "WM_INITMENU"}, {&H117UI, "WM_INITMENUPOPUP"},
        {&H11FUI, "WM_MENUSELECT"}, {&H120UI, "WM_MENUCHAR"}, {&H132UI, "WM_CTLCOLORSTATIC"},
        {&H200UI, "WM_MOUSEMOVE"}, {&H201UI, "WM_LBUTTONDOWN"}, {&H202UI, "WM_LBUTTONUP"},
        {&H203UI, "WM_LBUTTONDBLCLK"}, {&H204UI, "WM_RBUTTONDOWN"}, {&H205UI, "WM_RBUTTONUP"},
        {&H206UI, "WM_RBUTTONDBLCLK"}, {&H207UI, "WM_MBUTTONDOWN"}, {&H208UI, "WM_MBUTTONUP"},
        {&H20AUI, "WM_MOUSEWHEEL"}, {&H210UI, "WM_PARENTNOTIFY"}, {&H211UI, "WM_ENTERMENULOOP"},
        {&H212UI, "WM_EXITMENULOOP"}, {&H281UI, "WM_IME_SETCONTEXT"}, {&H282UI, "WM_IME_NOTIFY"},
        {&H2A1UI, "WM_MOUSEHOVER"}, {&H2A3UI, "WM_MOUSELEAVE"},
        {&H300UI, "WM_CUT"}, {&H301UI, "WM_COPY"}, {&H302UI, "WM_PASTE"}, {&H303UI, "WM_CLEAR"},
        {&H304UI, "WM_UNDO"}, {&H317UI, "WM_PRINT"}, {&H318UI, "WM_PRINTCLIENT"}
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
