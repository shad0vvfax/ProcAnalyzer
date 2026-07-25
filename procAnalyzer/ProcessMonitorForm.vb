Option Explicit On
Imports System.Threading.Tasks

Public Class ProcessMonitorForm
    Inherits Form

    Private ReadOnly _pids As New HashSet(Of Integer)

    ' Last-seen cumulative I/O bytes per PID, plus the Stopwatch tick when
    ' we sampled them, so refresh ticks can turn cumulative counters into
    ' per-second rates. CPU % is already computed by HandleEnumerator using
    ' its own cross-call snapshot cache — we don't duplicate it here.
    Private Structure IoSample
        Public ReadBytes As Long
        Public WriteBytes As Long
        Public TickMs As Long
    End Structure
    Private ReadOnly _lastIo As New Dictionary(Of Integer, IoSample)

    Private ReadOnly _timer As New Timer() With {.Interval = 1000}
    Private _refreshing As Boolean = False

    Private _grid As DataGridView
    Private _toolStrip As ToolStrip
    Private _btnRemove As ToolStripButton
    Private _btnClear As ToolStripButton
    Private _btnPause As ToolStripButton
    Private _btnTopMost As ToolStripButton
    Private _cboInterval As ToolStripComboBox
    Private _lblStatus As ToolStripLabel

    Public Sub New()
        InitializeUi()
        Me.Text = "Process Monitor"
        Me.Width = 900
        Me.Height = 420
        Me.MinimumSize = New Size(520, 200)
        Me.TopMost = True
        _btnTopMost.Checked = True
        AddHandler _timer.Tick, AddressOf OnTimerTick
        _timer.Start()
    End Sub

    ' Reuse a single monitor window across "Monitor Selected" invocations
    ' so newly-picked PIDs pile into the same list rather than opening a
    ' stack of near-identical windows.
    Public Shared Function ShowOrReuse(owner As Form) As ProcessMonitorForm
        Dim existing = Application.OpenForms.
                       OfType(Of ProcessMonitorForm)().
                       FirstOrDefault(Function(w) Not w.IsDisposed)
        If existing IsNot Nothing Then
            If existing.WindowState = FormWindowState.Minimized Then
                existing.WindowState = FormWindowState.Normal
            End If
            existing.BringToFront()
            existing.Activate()
            Return existing
        End If

        Dim f As New ProcessMonitorForm()
        f.StartPosition = FormStartPosition.Manual
        f.Location = New Point(owner.Left + 80, owner.Top + 40)
        f.Show(owner)
        Return f
    End Function

    Public Sub AddPids(pids As IEnumerable(Of Integer))
        If pids Is Nothing Then Return
        For Each p In pids
            If p > 0 Then _pids.Add(p)
        Next
        UpdateStatus()
        RefreshOnce()
    End Sub

    Private Sub InitializeUi()
        _toolStrip = New ToolStrip() With {.GripStyle = ToolStripGripStyle.Hidden}

        _btnRemove = New ToolStripButton("Remove Selected") With {
            .DisplayStyle = ToolStripItemDisplayStyle.Text
        }
        AddHandler _btnRemove.Click, AddressOf OnRemoveClick

        _btnClear = New ToolStripButton("Clear") With {
            .DisplayStyle = ToolStripItemDisplayStyle.Text
        }
        AddHandler _btnClear.Click, AddressOf OnClearClick

        _btnPause = New ToolStripButton("Pause") With {
            .DisplayStyle = ToolStripItemDisplayStyle.Text,
            .CheckOnClick = True
        }
        AddHandler _btnPause.CheckedChanged, AddressOf OnPauseToggled

        _cboInterval = New ToolStripComboBox() With {
            .DropDownStyle = ComboBoxStyle.DropDownList,
            .Width = 90
        }
        _cboInterval.Items.AddRange(New Object() {"500 ms", "1 s", "2 s", "5 s"})
        _cboInterval.SelectedIndex = 1
        AddHandler _cboInterval.SelectedIndexChanged, AddressOf OnIntervalChanged

        _btnTopMost = New ToolStripButton("Always On Top") With {
            .DisplayStyle = ToolStripItemDisplayStyle.Text,
            .CheckOnClick = True
        }
        AddHandler _btnTopMost.CheckedChanged, AddressOf OnTopMostToggled

        _lblStatus = New ToolStripLabel("0 pinned")

        _toolStrip.Items.AddRange(New ToolStripItem() {
            _btnRemove, _btnClear, New ToolStripSeparator(),
            _btnPause, New ToolStripLabel("Interval:"), _cboInterval,
            New ToolStripSeparator(), _btnTopMost,
            New ToolStripSeparator(), _lblStatus
        })

        _grid = New DataGridView() With {
            .Dock = DockStyle.Fill,
            .ReadOnly = True,
            .AllowUserToAddRows = False,
            .AllowUserToDeleteRows = False,
            .AllowUserToResizeRows = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            .MultiSelect = True,
            .RowHeadersVisible = False,
            .AutoGenerateColumns = False,
            .ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize
        }
        AppUtils.EnableDoubleBuffering(_grid)

        AddNumericCol("PID", 60)
        AddNumericCol("PPID", 60)
        AddTextCol("Name", 160)
        AddNumericCol("CPU %", 65)
        AddNumericCol("Mem (MB)", 85)
        AddNumericCol("Read/s (KB)", 95)
        AddNumericCol("Write/s (KB)", 95)
        AddNumericCol("Threads", 65)
        AddNumericCol("Handles", 65)
        AddTextCol("Status", 70)

        Dim gridMenu As New ContextMenuStrip()
        gridMenu.Items.Add("Remove Selected", Nothing, AddressOf OnRemoveClick)
        _grid.ContextMenuStrip = gridMenu

        Me.Controls.Add(_grid)
        Me.Controls.Add(_toolStrip)
    End Sub

    Private Sub AddTextCol(header As String, width As Integer)
        _grid.Columns.Add(New DataGridViewTextBoxColumn() With {
            .HeaderText = header, .Width = width, .SortMode = DataGridViewColumnSortMode.Automatic
        })
    End Sub

    Private Sub AddNumericCol(header As String, width As Integer)
        Dim c As New DataGridViewTextBoxColumn() With {
            .HeaderText = header, .Width = width, .SortMode = DataGridViewColumnSortMode.Automatic
        }
        c.DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleRight
        _grid.Columns.Add(c)
    End Sub

    Private Sub OnTopMostToggled(sender As Object, e As EventArgs)
        Me.TopMost = _btnTopMost.Checked
    End Sub

    Private Sub OnPauseToggled(sender As Object, e As EventArgs)
        _btnPause.Text = If(_btnPause.Checked, "Resume", "Pause")
        If _btnPause.Checked Then
            _timer.Stop()
        Else
            _timer.Start()
        End If
    End Sub

    Private Sub OnIntervalChanged(sender As Object, e As EventArgs)
        Dim ms As Integer
        Select Case _cboInterval.SelectedIndex
            Case 0 : ms = 500
            Case 1 : ms = 1000
            Case 2 : ms = 2000
            Case 3 : ms = 5000
            Case Else : ms = 1000
        End Select
        _timer.Interval = ms
    End Sub

    Private Sub OnRemoveClick(sender As Object, e As EventArgs)
        Dim removed As New List(Of Integer)
        For Each row As DataGridViewRow In _grid.SelectedRows
            Dim pid As Integer
            If Integer.TryParse(Convert.ToString(row.Cells(0).Value), pid) Then
                _pids.Remove(pid)
                _lastIo.Remove(pid)
                removed.Add(pid)
            End If
        Next
        If removed.Count = 0 Then Return
        For i As Integer = _grid.Rows.Count - 1 To 0 Step -1
            Dim pid As Integer
            If Integer.TryParse(Convert.ToString(_grid.Rows(i).Cells(0).Value), pid) AndAlso removed.Contains(pid) Then
                _grid.Rows.RemoveAt(i)
            End If
        Next
        UpdateStatus()
    End Sub

    Private Sub OnClearClick(sender As Object, e As EventArgs)
        _pids.Clear()
        _lastIo.Clear()
        _grid.Rows.Clear()
        UpdateStatus()
    End Sub

    Private Sub OnTimerTick(sender As Object, e As EventArgs)
        RefreshOnce()
    End Sub

    Private Async Sub RefreshOnce()
        If _refreshing OrElse _pids.Count = 0 Then Return
        _refreshing = True
        Try
            ' Fast path: passing all optional flags False skips the per-PID
            ' OpenProcess loop inside HandleEnumerator, so this is just the
            ' NtQuerySystemInformation walk — safe to run every second.
            Dim procs = Await Task.Run(Function()
                                           Return HandleEnumerator.EnumerateProcessesNative(
                                               includeFullPath:=False,
                                               includePriorityClass:=False,
                                               includeCommandLine:=False,
                                               includeOwner:=False)
                                       End Function)

            If Me.IsDisposed Then Return

            Dim byPid As New Dictionary(Of Integer, HandleEnumerator.NativeProcessInfo)(procs.Count)
            For Each p In procs
                byPid(p.ProcessId) = p
            Next

            Dim nowMs As Long = Stopwatch.GetTimestamp()
            Dim rowByPid As New Dictionary(Of Integer, DataGridViewRow)(_grid.Rows.Count)
            For Each row As DataGridViewRow In _grid.Rows
                Dim pid As Integer
                If Integer.TryParse(Convert.ToString(row.Cells(0).Value), pid) Then
                    rowByPid(pid) = row
                End If
            Next

            _grid.SuspendLayout()
            Try
                For Each pid In _pids
                    Dim row As DataGridViewRow = Nothing
                    Dim existed As Boolean = rowByPid.TryGetValue(pid, row)

                    Dim info As HandleEnumerator.NativeProcessInfo = Nothing
                    Dim alive As Boolean = byPid.TryGetValue(pid, info)

                    If Not existed Then
                        row = New DataGridViewRow()
                        row.CreateCells(_grid, pid, "", "", "", "", "", "", "", "", "")
                        _grid.Rows.Add(row)
                    End If

                    If alive Then
                        Dim readRate As Double = 0
                        Dim writeRate As Double = 0
                        Dim prev As IoSample
                        If _lastIo.TryGetValue(pid, prev) Then
                            Dim dtSec As Double = (nowMs - prev.TickMs) / CDbl(Stopwatch.Frequency)
                            If dtSec > 0 Then
                                Dim dr As Long = info.ReadTransferBytes - prev.ReadBytes
                                Dim dw As Long = info.WriteTransferBytes - prev.WriteBytes
                                If dr >= 0 Then readRate = (dr / 1024.0) / dtSec
                                If dw >= 0 Then writeRate = (dw / 1024.0) / dtSec
                            End If
                        End If
                        _lastIo(pid) = New IoSample With {
                            .ReadBytes = info.ReadTransferBytes,
                            .WriteBytes = info.WriteTransferBytes,
                            .TickMs = nowMs
                        }

                        row.Cells(1).Value = info.ParentProcessId
                        row.Cells(2).Value = info.ImageName
                        row.Cells(3).Value = info.CpuPercent.ToString("F1")
                        row.Cells(4).Value = info.WorkingSetMB.ToString("F1")
                        row.Cells(5).Value = readRate.ToString("F1")
                        row.Cells(6).Value = writeRate.ToString("F1")
                        row.Cells(7).Value = info.ThreadCount
                        row.Cells(8).Value = info.HandleCount
                        row.Cells(9).Value = "alive"
                        row.DefaultCellStyle.ForeColor = Color.Empty
                    Else
                        row.Cells(9).Value = "exited"
                        row.DefaultCellStyle.ForeColor = Color.Gray
                        _lastIo.Remove(pid)
                    End If
                Next
            Finally
                _grid.ResumeLayout()
            End Try

            UpdateStatus()
        Catch ex As Exception
            AppUtils.Log($"ProcessMonitorForm refresh error: {ex.GetType.Name}: {ex.Message}")
        Finally
            _refreshing = False
        End Try
    End Sub

    Private Sub UpdateStatus()
        Dim aliveCount As Integer = 0
        For Each row As DataGridViewRow In _grid.Rows
            If Convert.ToString(row.Cells(9).Value) = "alive" Then aliveCount += 1
        Next
        _lblStatus.Text = $"{_pids.Count} pinned, {aliveCount} alive"
    End Sub

    Protected Overrides Sub OnFormClosed(e As FormClosedEventArgs)
        _timer.Stop()
        RemoveHandler _timer.Tick, AddressOf OnTimerTick
        _timer.Dispose()
        MyBase.OnFormClosed(e)
    End Sub

End Class
