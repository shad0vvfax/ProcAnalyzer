Option Strict On
Option Infer On

Imports System.Text
Imports System.Windows.Forms

' Viewer for MsgCaptureSession — the second-stage injection-based
' WH_CALLWNDPROC capture that pairs with the "Snapshot Window State"
' popup.  Structural clone of ApiTraceForm, deliberately simpler:
' message volume through a single thread's queue is one or two orders
' of magnitude lower than API-call volume, so we don't need VirtualMode
' or the RingBuffer collapsing pass.  A plain DataGridView with a fixed-
' size backing List is enough; oldest events fall off the top once the
' backing list hits capacity.
Public Class MsgCaptureForm
    Inherits Form

    Private Const RingCapacity As Integer = 50000
    Private Const MaxPerTick As Integer = 500

    Private ReadOnly _pid As Integer
    Private ReadOnly _hintTid As UInteger    ' the TID the operator clicked from; may not be the pumping thread
    Private _session As MsgCaptureSession.CaptureSession
    Private ReadOnly _pollTimer As New System.Windows.Forms.Timer()
    Private ReadOnly _events As New List(Of MsgCaptureSession.MsgEvent)()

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
        Me.Text = $"Message Queue Capture — PID {pid} (hint TID {tidHint})"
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
        ' Top row: buttons + checkboxes only.  WrapContents=False so the
        ' row can never grow taller than the fixed toolbar height —
        ' anything that doesn't fit gets clipped horizontally instead of
        ' hiding behind a taller row.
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
        ' Default to all-threads mode.  Modern UI frameworks (WinUI 3,
        ' XAML, Electron) run their message pump on a thread that
        ' doesn't own the top-level HWND, so hooking only the clicked
        ' TID catches nothing.  All-threads iterates every thread in
        ' the target and hooks each one.
        _chkAllThreads = New CheckBox() With {.Text = "All threads", .Checked = True, .AutoSize = True, .Margin = New Padding(10, 6, 0, 0)}
        _chkAutoScroll = New CheckBox() With {.Text = "Auto-scroll", .Checked = True, .AutoSize = True, .Margin = New Padding(10, 6, 0, 0)}

        AddHandler _btnStart.Click, AddressOf OnStart
        AddHandler _btnStop.Click, AddressOf OnStop
        AddHandler _btnClear.Click, AddressOf OnClear

        toolbar.Controls.AddRange({_btnStart, _btnStop, _btnClear, _chkAllThreads, _chkAutoScroll})
        Me.Controls.Add(toolbar)

        ' Status label lives on its own bottom bar so a long
        ' diagnostic string can never push the DGV or hide behind the
        ' toolbar's wrap point.  AutoEllipsis so it trims cleanly if
        ' the window is narrower than the text.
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
            .AutoGenerateColumns = False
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
        _dgv.Rows.Clear()
        _lblStatus.Text = If(_session IsNot Nothing, "Capturing — 0 messages.", "Idle.")
    End Sub

    Private Sub OnPoll(sender As Object, e As EventArgs)
        If _session Is Nothing Then Return
        Dim drained = MsgCaptureSession.PollEvents(_session)

        If drained.Count > 0 Then
            Dim moved As Integer = 0
            Dim newRows As New List(Of DataGridViewRow)
            For Each ev In drained
                If moved >= MaxPerTick Then Exit For
                _events.Add(ev)
                newRows.Add(BuildRow(ev))
                moved += 1
            Next
            While _events.Count > RingCapacity
                _events.RemoveAt(0)
                If _dgv.Rows.Count > 0 Then _dgv.Rows.RemoveAt(0)
            End While

            _dgv.SuspendLayout()
            Try
                If newRows.Count > 0 Then _dgv.Rows.AddRange(newRows.ToArray())
            Finally
                _dgv.ResumeLayout()
            End Try
            If _chkAutoScroll.Checked AndAlso _dgv.Rows.Count > 0 Then
                _dgv.FirstDisplayedScrollingRowIndex = _dgv.Rows.Count - 1
            End If
        End If

        ' Status label surfaces both the per-hook install counts and
        ' the per-hook fire counters even when no events landed this
        ' tick.  Diagnostic triangle:
        '   Installed 0/N        → SetWindowsHookEx refused (protected
        '                          process, no UI threads, wrong desktop).
        '   Installed >0, fires 0 → hook is in place but the hooked
        '                           threads aren't dispatching — target
        '                           is idle or its pump isn't user32-based.
        '   Fires >0, events 0    → hook fired but every event was
        '                           filtered (nCode<0 / non-PM_REMOVE).
        Dim fires = MsgCaptureSession.ReadHookFireCounts(_session)
        Dim installs = MsgCaptureSession.ReadInstallCounts(_session)
        _lblStatus.Text =
            $"Capturing — {_events.Count} event(s) logged  |  " &
            $"CALLWNDPROC {installs.CallWndHooks}/{installs.ThreadsSeen} thr, {fires.CallWnd:N0}×  |  " &
            $"GETMESSAGE {installs.GetMsgHooks}/{installs.ThreadsSeen} thr, {fires.GetMsg:N0}×"
    End Sub

    Private Function BuildRow(ev As MsgCaptureSession.MsgEvent) As DataGridViewRow
        Dim r As New DataGridViewRow()
        Dim source As String
        If ev.Source = 1UI Then
            source = "posted"
        ElseIf ev.SentBySelf <> 0UI Then
            source = "sent-self"
        Else
            source = "sent-other"
        End If
        r.CreateCells(_dgv,
                      FileTimeToLocalHms(ev.Timestamp),
                      ev.Tid.ToString(),
                      $"0x{ev.Hwnd:X}",
                      $"{DecodeWindowMessage(ev.Msg)} (0x{ev.Msg:X})",
                      $"0x{ev.WParam:X}",
                      $"0x{ev.LParam:X}",
                      source)
        Return r
    End Function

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
