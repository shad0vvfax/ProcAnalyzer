Option Explicit On
Imports System.Collections.Concurrent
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

    ' Network bytes are accumulated off-thread by the ETW kernel network
    ' consumer. Totals are monotonic per PID; the refresh tick reads them
    ' and turns delta / elapsed into a KB/s rate, mirroring the disk-I/O
    ' pattern above. Written from the ETW consumer thread, read from the
    ' UI thread — Interlocked keeps the 64-bit reads atomic on x86.
    Private Class NetTotals
        Public Sent As Long
        Public Recv As Long
    End Class
    Private ReadOnly _netTotals As New ConcurrentDictionary(Of Integer, NetTotals)
    Private Structure NetSample
        Public Sent As Long
        Public Recv As Long
        Public TickMs As Long
    End Structure
    Private ReadOnly _lastNet As New Dictionary(Of Integer, NetSample)
    Private _netSession As EtwPacketCapture.CaptureSession
    ' False when the kernel logger couldn't start (usually non-elevated) —
    ' the two network columns then show "n/a" instead of a misleading 0.0.
    Private _netAvailable As Boolean = False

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
        Me.MinimumSize = New Size(640, 200)
        Me.TopMost = True
        _btnTopMost.Checked = True
        AddHandler _timer.Tick, AddressOf OnTimerTick
        _timer.Start()
        StartNetCapture()
    End Sub

    ' One kernel logger, pidFilter:=0 so we tally every process's traffic and
    ' pick out the pinned PIDs at UI refresh time. Failure to start (usually
    ' non-elevated, or another form already owns the kernel logger) leaves
    ' _netAvailable = False and the two network columns display "n/a".
    Private Sub StartNetCapture()
        Try
            _netSession = EtwPacketCapture.StartCapture(
                pidFilter:=0,
                onEvent:=AddressOf OnNetPacket,
                log:=Sub(msg) AppUtils.Log("ProcessMonitor.Net", msg))
            _netAvailable = _netSession IsNot Nothing AndAlso _netSession.IsRunning
        Catch ex As Exception
            AppUtils.Log("ProcessMonitor", $"net capture start failed: {ex.GetType.Name}: {ex.Message}")
            _netAvailable = False
        End Try
    End Sub

    ' MOF PID = 0xFFFFFFFF marks kernel/unattributable traffic — drop it
    ' rather than fold it into a fake PID. Runs on the ETW consumer thread.
    Private Sub OnNetPacket(ev As EtwPacketCapture.PacketEvent)
        If ev.Pid <= 0 Then Return
        Dim t = _netTotals.GetOrAdd(ev.Pid, Function(k) New NetTotals())
        Select Case ev.Direction
            Case "Send" : Threading.Interlocked.Add(t.Sent, CLng(ev.SizeBytes))
            Case "Recv" : Threading.Interlocked.Add(t.Recv, CLng(ev.SizeBytes))
        End Select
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
        ' Totals sit next to their rate column.  Disk totals are the
        ' process-lifetime counters (since the process started); net totals
        ' are since the monitor's ETW capture started, so the two are not
        ' directly comparable but both show the running cumulative.
        AddNumericCol("Read Total (MB)", 110)
        AddNumericCol("Write/s (KB)", 95)
        AddNumericCol("Write Total (MB)", 110)
        ' Net rates from the ETW kernel logger — IP-layer only, no loopback.
        AddNumericCol("Net In (KB/s)", 95)
        AddNumericCol("Net In Total (MB)", 110)
        AddNumericCol("Net Out (KB/s)", 95)
        AddNumericCol("Net Out Total (MB)", 110)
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
                _lastNet.Remove(pid)
                Dim dropped As NetTotals = Nothing
                _netTotals.TryRemove(pid, dropped)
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
        _lastNet.Clear()
        _netTotals.Clear()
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
                        row.CreateCells(_grid, pid, "", "", "", "", "", "", "", "", "", "", "", "", "", "", "")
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

                        Dim netInText As String = "n/a"
                        Dim netOutText As String = "n/a"
                        Dim netInTotalText As String = "n/a"
                        Dim netOutTotalText As String = "n/a"
                        If _netAvailable Then
                            Dim netIn As Double = 0
                            Dim netOut As Double = 0
                            Dim curSent As Long = 0
                            Dim curRecv As Long = 0
                            Dim tot As NetTotals = Nothing
                            If _netTotals.TryGetValue(pid, tot) Then
                                curSent = Threading.Interlocked.Read(tot.Sent)
                                curRecv = Threading.Interlocked.Read(tot.Recv)
                                Dim prevN As NetSample
                                If _lastNet.TryGetValue(pid, prevN) Then
                                    Dim dtSec As Double = (nowMs - prevN.TickMs) / CDbl(Stopwatch.Frequency)
                                    If dtSec > 0 Then
                                        Dim ds As Long = curSent - prevN.Sent
                                        Dim dr As Long = curRecv - prevN.Recv
                                        If ds >= 0 Then netOut = (ds / 1024.0) / dtSec
                                        If dr >= 0 Then netIn = (dr / 1024.0) / dtSec
                                    End If
                                End If
                                _lastNet(pid) = New NetSample With {
                                    .Sent = curSent, .Recv = curRecv, .TickMs = nowMs
                                }
                            Else
                                ' No traffic yet for this PID — anchor the baseline so
                                ' the first observed packet isn't attributed to the
                                ' whole elapsed sample window.
                                _lastNet(pid) = New NetSample With {
                                    .Sent = 0, .Recv = 0, .TickMs = nowMs
                                }
                            End If
                            netInText = netIn.ToString("F1")
                            netOutText = netOut.ToString("F1")
                            netInTotalText = (curRecv / 1048576.0).ToString("F2")
                            netOutTotalText = (curSent / 1048576.0).ToString("F2")
                        End If

                        row.Cells(1).Value = info.ParentProcessId
                        row.Cells(2).Value = info.ImageName
                        row.Cells(3).Value = info.CpuPercent.ToString("F1")
                        row.Cells(4).Value = info.WorkingSetMB.ToString("F1")
                        row.Cells(5).Value = readRate.ToString("F1")
                        row.Cells(6).Value = (info.ReadTransferBytes / 1048576.0).ToString("F2")
                        row.Cells(7).Value = writeRate.ToString("F1")
                        row.Cells(8).Value = (info.WriteTransferBytes / 1048576.0).ToString("F2")
                        row.Cells(9).Value = netInText
                        row.Cells(10).Value = netInTotalText
                        row.Cells(11).Value = netOutText
                        row.Cells(12).Value = netOutTotalText
                        row.Cells(13).Value = info.ThreadCount
                        row.Cells(14).Value = info.HandleCount
                        row.Cells(15).Value = "alive"
                        row.DefaultCellStyle.ForeColor = Color.Empty
                        row.DefaultCellStyle.BackColor = Color.Empty
                    Else
                        row.Cells(15).Value = "exited"
                        row.DefaultCellStyle.ForeColor = Color.Gray
                        row.DefaultCellStyle.BackColor = Color.LightCoral
                        _lastIo.Remove(pid)
                        _lastNet.Remove(pid)
                        Dim dropped As NetTotals = Nothing
                        _netTotals.TryRemove(pid, dropped)
                    End If
                Next
            Finally
                _grid.ResumeLayout()
            End Try

            UpdateStatus()
        Catch ex As Exception
            AppUtils.Log("ProcessMonitor", $"refresh error: {ex.GetType.Name}: {ex.Message}")
        Finally
            _refreshing = False
        End Try
    End Sub

    Private Sub UpdateStatus()
        Dim aliveCount As Integer = 0
        For Each row As DataGridViewRow In _grid.Rows
            If Convert.ToString(row.Cells(15).Value) = "alive" Then aliveCount += 1
        Next
        Dim netSuffix = If(_netAvailable, "", "  (net: unavailable)")
        _lblStatus.Text = $"{_pids.Count} pinned, {aliveCount} alive{netSuffix}"
    End Sub

    Protected Overrides Sub OnFormClosed(e As FormClosedEventArgs)
        _timer.Stop()
        RemoveHandler _timer.Tick, AddressOf OnTimerTick
        _timer.Dispose()
        Try
            _netSession?.Stop()
        Catch
        End Try
        _netSession = Nothing
        MyBase.OnFormClosed(e)
    End Sub

End Class
