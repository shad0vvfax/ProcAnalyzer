Option Strict Off
Option Infer On

Imports System.IO
Imports System.Text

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
Public Class DeltaTrackerForm
    Inherits Form

    Private ReadOnly _pid As Integer
    Private ReadOnly _procName As String

    Private WithEvents _timer As New Timer()
    Private _grid As DataGridView
    Private _btnStartStop As Button
    Private _btnClear As Button
    Private _btnExport As Button
    Private _cbInterval As ComboBox
    Private _chkHandles As CheckBox
    Private _chkThreads As CheckBox
    Private _chkModules As CheckBox
    Private _lblStatus As Label

    ' Previous snapshot keyed by a per-axis fingerprint.  Only holds
    ' the label we render in the grid; we don't need the full object
    ' state across ticks.
    Private _prevHandles As Dictionary(Of String, String)
    Private _prevThreads As Dictionary(Of UInteger, String)
    Private _prevModules As Dictionary(Of ULong, String)

    Private _running As Boolean = False

    ' Backing store for the virtual-mode grid.  Each entry maps 1:1 to
    ' a rendered row; appending is O(1) and rendering is done lazily on
    ' CellValueNeeded.  With ~50 KB of allocated event structs we can
    ' hold tens of thousands of events without touching the grid's
    ' per-row style dictionaries (which are the expensive part when
    ' using Rows.Add on every tick).
    Private ReadOnly _events As New List(Of EventRecord)()

    Private Structure EventRecord
        Public Time As String
        Public Category As String
        Public Change As String        ' "+", "−", "=", "!"
        Public Detail As String
    End Structure

    Public Sub New(pid As Integer, procName As String)
        _pid = pid
        _procName = If(procName, "?")
        InitializeUi()
    End Sub

    Private Sub InitializeUi()
        Me.Text = $"Delta Tracker — PID {_pid} ({_procName})"
        Me.Size = New Size(1000, 620)
        Me.MinimumSize = New Size(720, 360)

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
        top.Controls.Add(_chkThreads)
        top.Controls.Add(_chkModules)
        top.Controls.Add(_btnStartStop)
        top.Controls.Add(_btnClear)
        top.Controls.Add(_btnExport)
        tbl.Controls.Add(top, 0, 0)

        ' Grid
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
            .Font = New Font("Consolas", 9.0!),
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
        AddHandler _cbInterval.SelectedIndexChanged, Sub(s, e) If _running Then _timer.Interval = ParseInterval()
        AddHandler Me.FormClosed, Sub(s, e) StopTracker()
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

    Private Sub StartTracker()
        _prevHandles = Nothing
        _prevThreads = Nothing
        _prevModules = Nothing
        _timer.Interval = ParseInterval()
        _timer.Start()
        _running = True
        _btnStartStop.Text = "Stop"
        _lblStatus.Text = $"Tracking every {_timer.Interval} ms…"
        ' Take the baseline immediately so the operator doesn't have to
        ' wait for the first tick to see the tracker is armed.
        TickOnce(baseline:=True)
    End Sub

    Private Sub StopTracker()
        If Not _running Then Return
        _timer.Stop()
        _running = False
        _btnStartStop.Text = "Start"
        _lblStatus.Text = $"Stopped.   {_events.Count} events logged."
    End Sub

    Private Sub OnClear(sender As Object, e As EventArgs)
        _events.Clear()
        ' RowCount drives VirtualMode; setting it to 0 empties the view
        ' without disturbing the columns / handlers.
        _grid.RowCount = 0
        _lblStatus.Text = If(_running, $"Tracking every {_timer.Interval} ms…", "Stopped.")
    End Sub

    Private Sub _timer_Tick(sender As Object, e As EventArgs) Handles _timer.Tick
        TickOnce(baseline:=False)
    End Sub

    ' Take a snapshot for every enabled axis; on the first call
    ' (baseline=True) just cache and log the counts.  On subsequent
    ' calls, diff and emit +/- rows.
    Private Sub TickOnce(baseline As Boolean)
        Dim log As New List(Of (Cat As String, Chg As String, Detail As String))

        If _chkHandles.Checked Then
            Try
                Dim cur As New Dictionary(Of String, String)
                For Each h In HandleEnumerator.EnumerateHandles(_pid)
                    ' HandleValue is guaranteed unique per-process at a
                    ' given instant, so it makes a stable key even when
                    ' the same object gets reopened with a different
                    ' handle value later.
                    Dim key = h.HandleValue
                    If String.IsNullOrEmpty(key) Then Continue For
                    Dim label = $"{h.ObjectType}   {If(String.IsNullOrEmpty(h.Name), "", h.Name)}   [handle {h.HandleValue}]"
                    cur(key) = label
                Next
                If baseline Then
                    _prevHandles = cur
                Else
                    DiffMap(_prevHandles, cur, "Handle", log)
                    _prevHandles = cur
                End If
            Catch ex As Exception
                log.Add(("Handle", "!", $"enumerate failed: {ex.Message}"))
            End Try
        Else
            _prevHandles = Nothing
        End If

        If _chkThreads.Checked Then
            Try
                Dim cur As New Dictionary(Of UInteger, String)
                Dim threads = HandleEnumerator.EnumerateThreadsNative(_pid)
                If threads IsNot Nothing Then
                    For Each t In threads
                        cur(t.ThreadId) = $"TID {t.ThreadId,-6}   start={t.StartAddress}   wait={t.WaitReasonName}"
                    Next
                End If
                If baseline Then
                    _prevThreads = cur
                Else
                    DiffMap(_prevThreads, cur, "Thread", log)
                    _prevThreads = cur
                End If
            Catch ex As Exception
                log.Add(("Thread", "!", $"enumerate failed: {ex.Message}"))
            End Try
        Else
            _prevThreads = Nothing
        End If

        If _chkModules.Checked Then
            Try
                Dim cur As New Dictionary(Of ULong, String)
                Dim mods = ProcessModuleSnapshot.Enumerate(_pid)
                For Each m In mods
                    Dim baseAddr = CULng(m.BaseAddress.ToInt64())
                    If baseAddr = 0UL Then Continue For
                    cur(baseAddr) = $"0x{baseAddr:X}   {m.Name}   ({m.FullPath})"
                Next
                If baseline Then
                    _prevModules = cur
                Else
                    DiffMap(_prevModules, cur, "Module", log)
                    _prevModules = cur
                End If
            Catch ex As Exception
                log.Add(("Module", "!", $"enumerate failed: {ex.Message}"))
            End Try
        Else
            _prevModules = Nothing
        End If

        ' Verify the target still exists — if not, stop cleanly.
        Try
            Using p = Process.GetProcessById(_pid)
                If p.HasExited Then
                    log.Add(("Process", "!", "target has exited"))
                    StopTracker()
                End If
            End Using
        Catch
            log.Add(("Process", "!", "target has exited"))
            StopTracker()
        End Try

        Dim ts = DateTime.Now.ToString("HH:mm:ss.fff")
        If baseline Then
            Dim h = If(_prevHandles Is Nothing, 0, _prevHandles.Count)
            Dim t = If(_prevThreads Is Nothing, 0, _prevThreads.Count)
            Dim m = If(_prevModules Is Nothing, 0, _prevModules.Count)
            AppendRow(ts, "Baseline", "=", $"{h} handles, {t} threads, {m} modules — watching for changes")
            Return
        End If

        For Each ev In log
            AppendRow(ts, ev.Cat, ev.Chg, ev.Detail)
        Next
    End Sub

    ' Symmetric diff: emits "+" for keys in `cur` but not `prev`, and
    ' "-" for keys in `prev` but not `cur`.  Generic on TKey so all
    ' three axes share it.
    Private Sub DiffMap(Of TKey)(prev As Dictionary(Of TKey, String),
                                  cur As Dictionary(Of TKey, String),
                                  category As String,
                                  log As List(Of (Cat As String, Chg As String, Detail As String)))
        If prev Is Nothing Then Return
        For Each kv In cur
            If Not prev.ContainsKey(kv.Key) Then log.Add((category, "+", kv.Value))
        Next
        For Each kv In prev
            If Not cur.ContainsKey(kv.Key) Then log.Add((category, "−", kv.Value))
        Next
    End Sub

    Private Sub AppendRow(ts As String, cat As String, chg As String, detail As String)
        _events.Add(New EventRecord With {
            .Time = ts,
            .Category = cat,
            .Change = chg,
            .Detail = detail
        })
        _grid.RowCount = _events.Count
        ' Auto-scroll to the newest row so the user sees live activity.
        _grid.FirstDisplayedScrollingRowIndex = _grid.RowCount - 1
        _lblStatus.Text = If(_running, $"Tracking every {_timer.Interval} ms…   {_events.Count} events", $"Stopped.   {_events.Count} events")
    End Sub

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
    ' row's ForeColor once per repaint — cheaper than the old
    ' row.DefaultCellStyle assignment because there's no per-row style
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

    Private Sub OnExport(sender As Object, e As EventArgs)
        Using sfd As New SaveFileDialog()
            sfd.Title = "Export Delta Log"
            sfd.Filter = "CSV (*.csv)|*.csv|Text (*.txt)|*.txt"
            sfd.FileName = $"delta_pid{_pid}_{DateTime.Now:yyyyMMdd_HHmmss}.csv"
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return
            Dim sb As New StringBuilder()
            sb.AppendLine("Time,Category,Change,Detail")
            ' Iterate the backing store directly — the grid only holds
            ' virtual rows and would round-trip through CellValueNeeded
            ' if we asked it.
            For Each r In _events
                sb.AppendLine(String.Join(",",
                    CsvEscape(r.Time),
                    CsvEscape(r.Category),
                    CsvEscape(r.Change),
                    CsvEscape(r.Detail)))
            Next
            File.WriteAllText(sfd.FileName, sb.ToString())
            AppUtils.Log("DeltaTracker", $"Exported {_events.Count} delta events → {sfd.FileName}")
        End Using
    End Sub

    Private Shared Function CsvEscape(s As String) As String
        If s Is Nothing Then Return ""
        If s.IndexOfAny({","c, """"c, ControlChars.Lf, ControlChars.Cr}) < 0 Then Return s
        Return """" & s.Replace("""", """""") & """"
    End Function

End Class
