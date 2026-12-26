Option Strict On
Option Infer On

Imports System.Collections.Concurrent
Imports System.Net
Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Threading
Imports System.Windows.Forms

' Live per-process network event trace window.  Consumes events from
' EtwPacketCapture (classic NT Kernel Logger TcpIp / UdpIp events) and
' appends them to a DataGridView in real time.
'
' Note: these events are connection METADATA — PID, direction, protocol,
' src/dst IP:port, byte count.  There are no packet payload bytes in the
' event stream (would need EVENT_TRACE_FLAG_IP_PACKET or a WinDivert / NDIS
' filter driver to get those).  Named "Network Trace" rather than "Packet
' Capture" to make that scope clear.
'
' The ETW callback runs on a background consumer thread and must not touch
' UI directly, so events land in a lock-free queue and a WinForms Timer
' drains it in ~50 ms batches — one Invoke per batch instead of one per
' event, which the DGV can handle comfortably even at 1000+ ev/s.
'
' The DGV is VirtualMode-backed by a fixed-capacity RingBuffer.  DGV never
' allocates a DataGridViewRow per event — CellValueNeeded reads directly
' from the ring for whatever rows are actually painted.  Memory is bounded
' (bounded by AppUtils.LiveRingBudgetBytes, see RingCapacity) regardless of session
' length, and old events fall off the top as new ones arrive — same
' "scrollback window" model as a terminal tail.
Public Class EtwPacketCaptureForm
    Inherits Form
    Implements IHeapReportable

    ' Row size: PacketEvent carries timestamp, source/dest tuples, protocol,
    ' and a short info string. No raw payload bytes (pktmon-realtime decodes
    ' headers only here, unlike PktMonCaptureForm which keeps LiveBytes).
    ' ~200 B average.
    Private Const ApproxEventBytes As Integer = 200

    ' Live ring — authoritative capture record lives on disk via the
    ' .etl session, so this is just scrollback preview.  Sized from
    ' the shared live-ring budget (settings.json: live_ring_budget_mb).
    Private Shared ReadOnly RingCapacity As Integer =
        AppUtils.CapFromBudget(AppUtils.LiveRingBudgetBytes, ApproxEventBytes)

    Private _session As EtwPacketCapture.CaptureSession
    Private ReadOnly _queue As New ConcurrentQueue(Of EtwPacketCapture.PacketEvent)
    Private ReadOnly _ring As New RingBuffer(Of EtwPacketCapture.PacketEvent)(RingCapacity)
    Private ReadOnly _drainTimer As New System.Windows.Forms.Timer()

    Private _btnStart As Button
    Private _btnStop As Button
    Private _btnClear As Button
    Private _btnExport As Button
    Private _txtPid As TextBox
    Private _lblPid As Label
    Private _lblStatus As Label
    Private _chkAutoScroll As CheckBox
    Private _chkResolve As CheckBox
    Private _dgv As DataGridView

    ' Reverse-DNS cache.  Key = IP string, Value = display name.
    ' A sentinel (null / Nothing) marks "lookup in flight" so we don't
    ' queue a second worker for the same IP.  When the lookup finishes
    ' the slot is overwritten with either the resolved hostname or the
    ' original IP (on failure) — from then on it's a pure cache hit.
    Private ReadOnly _resolveCache As New ConcurrentDictionary(Of String, String)

    Private _initialPid As Integer
    Private _totalEvents As Long

    ' When pidFilter != 0, we hold a handle to the target process so we
    ' can detect its exit via WaitForSingleObject each tick.  The ETW
    ' session is system-wide, so we can't rely on it dying with the
    ' target — we have to notice and stop ourselves.  Also avoids the
    ' subtle PID-recycling hazard where a new process could reuse the
    ' dead PID and start being mislabeled as our target.
    Private _hTarget As IntPtr = IntPtr.Zero
    Private _filteredPid As Integer = 0

    Private Const PROCESS_SYNCHRONIZE As UInteger = &H100000UI

    Public Sub New(Optional initialPid As Integer = 0)
        _initialPid = initialPid
        Me.Text = "Live Network Trace (ETW)"
        Me.Width = 1100
        Me.Height = 640
        Me.StartPosition = FormStartPosition.Manual
        Me.MinimumSize = New Size(700, 400)
        BuildLayout()

        AddHandler _drainTimer.Tick, AddressOf DrainQueue
        _drainTimer.Interval = 50
        AddHandler Me.FormClosing, AddressOf OnFormClosingHandler
    End Sub

    Private Sub BuildLayout()
        _lblPid = New Label With {
            .Text = "PID (0 = all):", .AutoSize = True, .Location = New Point(10, 12)
        }
        _txtPid = New TextBox With {
            .Text = _initialPid.ToString(), .Location = New Point(95, 8), .Width = 80
        }
        _btnStart = New Button With {.Text = "Start", .Location = New Point(185, 6), .Width = 70}
        _btnStop = New Button With {.Text = "Stop", .Location = New Point(260, 6), .Width = 70, .Enabled = False}
        _btnClear = New Button With {.Text = "Clear", .Location = New Point(335, 6), .Width = 70}
        _btnExport = New Button With {.Text = "Export…", .Location = New Point(410, 6), .Width = 80}
        _chkAutoScroll = New CheckBox With {
            .Text = "Auto-scroll", .Checked = True, .Location = New Point(500, 10), .AutoSize = True
        }
        _chkResolve = New CheckBox With {
            .Text = "Resolve", .Checked = False, .Location = New Point(600, 10), .AutoSize = True
        }
        _lblStatus = New Label With {
            .Text = "Idle", .Location = New Point(690, 12), .AutoSize = True,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Left
        }

        AddHandler _btnStart.Click, AddressOf OnStart
        AddHandler _btnStop.Click, AddressOf OnStop
        AddHandler _btnClear.Click, AddressOf OnClear
        AddHandler _btnExport.Click, AddressOf OnExport
        ' Toggling Resolve doesn't change the ring — it just changes what
        ' OnCellValueNeeded returns.  Invalidate so every visible row repaints
        ' with (or without) hostnames.
        AddHandler _chkResolve.CheckedChanged, Sub(s, e) _dgv?.Invalidate()

        _dgv = New DataGridView With {
            .Location = New Point(10, 42),
            .Width = ClientSize.Width - 20,
            .Height = ClientSize.Height - 52,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Bottom Or AnchorStyles.Left Or AnchorStyles.Right,
            .AllowUserToAddRows = False,
            .AllowUserToDeleteRows = False,
            .ReadOnly = True,
            .RowHeadersVisible = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            .AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None,
            .AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.None,
            .VirtualMode = True
        }
        AppUtils.EnableDoubleBuffering(_dgv)
        AddHandler _dgv.CellValueNeeded, AddressOf OnCellValueNeeded

        _dgv.Columns.Add("colTime", "Time")
        _dgv.Columns.Add("colDir", "Direction")
        _dgv.Columns.Add("colProto", "Protocol")
        _dgv.Columns.Add("colPid", "PID")
        _dgv.Columns.Add("colLocal", "Local")
        _dgv.Columns.Add("colLPort", "LPort")
        _dgv.Columns.Add("colRemote", "Remote")
        _dgv.Columns.Add("colRPort", "RPort")
        _dgv.Columns.Add("colSize", "Size")
        _dgv.Columns("colTime").Width = 140
        _dgv.Columns("colDir").Width = 90
        _dgv.Columns("colProto").Width = 85
        _dgv.Columns("colPid").Width = 70
        _dgv.Columns("colLocal").Width = 175
        _dgv.Columns("colLPort").Width = 55
        _dgv.Columns("colRemote").Width = 175
        _dgv.Columns("colRPort").Width = 55
        _dgv.Columns("colSize").Width = 80

        Me.Controls.AddRange({_lblPid, _txtPid, _btnStart, _btnStop, _btnClear, _btnExport,
                              _chkAutoScroll, _chkResolve, _lblStatus, _dgv})
    End Sub

    Private Sub OnCellValueNeeded(sender As Object, e As DataGridViewCellValueEventArgs)
        If e.RowIndex < 0 OrElse e.RowIndex >= _ring.Count Then Return
        Dim ev = _ring.Item(e.RowIndex)
        If ev Is Nothing Then Return
        Select Case e.ColumnIndex
            Case 0 : e.Value = ev.Timestamp.ToString("HH:mm:ss.fff")
            Case 1 : e.Value = ev.Direction
            Case 2 : e.Value = ProtocolLabel(ev)
            Case 3 : e.Value = ev.Pid.ToString()
            ' Local address is always one of our own NICs.  Reverse-DNS on
            ' the host's own IP tends to hit the Windows hosts file first,
            ' which — when Docker Desktop is installed — turns every local
            ' IP into "host.docker.internal".  Skip resolution on Local.
            Case 4 : e.Value = ev.LocalAddress
            Case 5 : e.Value = PortDisplay(ev.LocalPort)
            Case 6 : e.Value = DisplayAddress(ev.RemoteAddress)
            Case 7 : e.Value = PortDisplay(ev.RemotePort)
            Case 8 : e.Value = ev.SizeBytes.ToString()
        End Select
    End Sub

    ' ETW events are metadata-only — no payload, so we can't parse TLS
    ' record types or DNS questions the way PacketDissect does for
    ' pktmon packets.  What we CAN do is label rows whose remote/local
    ' port matches a well-known service, so a row on TCP:443 shows
    ' "TLS" instead of "TCPv4", DNS on UDP:53 shows "DNS", etc.
    ' Anything without a well-known match keeps the raw "TCPv4"/"UDPv6".
    Private Shared Function ProtocolLabel(ev As EtwPacketCapture.PacketEvent) As String
        Dim isTcp = ev.Protocol.StartsWith("TCP", StringComparison.Ordinal)
        Dim isUdp = ev.Protocol.StartsWith("UDP", StringComparison.Ordinal)
        Dim isV6 = ev.Protocol.EndsWith("v6", StringComparison.Ordinal)
        If Not (isTcp OrElse isUdp) Then Return ev.Protocol

        Dim label = WellKnownService(ev.RemotePort, isTcp, isUdp)
        If String.IsNullOrEmpty(label) Then label = WellKnownService(ev.LocalPort, isTcp, isUdp)
        If String.IsNullOrEmpty(label) Then Return ev.Protocol
        Return If(isV6, label & "v6", label)
    End Function

    ' Returns "" if the port isn't a well-known service on that L4.
    Private Shared Function WellKnownService(port As Integer, isTcp As Boolean, isUdp As Boolean) As String
        If port <= 0 Then Return ""
        Select Case port
            Case 22 : If isTcp Then Return "SSH"
            Case 23 : If isTcp Then Return "Telnet"
            Case 25 : If isTcp Then Return "SMTP"
            Case 53 : Return "DNS"
            Case 67, 68 : If isUdp Then Return "DHCP"
            Case 80 : If isTcp Then Return "HTTP"
            Case 110 : If isTcp Then Return "POP3"
            Case 123 : If isUdp Then Return "NTP"
            Case 137 : If isUdp Then Return "NBNS"
            Case 138 : If isUdp Then Return "NBDS"
            Case 139 : If isTcp Then Return "NBSS"
            Case 143 : If isTcp Then Return "IMAP"
            Case 161, 162 : If isUdp Then Return "SNMP"
            Case 389 : If isTcp Then Return "LDAP"
            Case 443
                If isTcp Then Return "TLS"
                If isUdp Then Return "QUIC"
            Case 445 : If isTcp Then Return "SMB"
            Case 465 : If isTcp Then Return "SMTPS"
            Case 500 : If isUdp Then Return "ISAKMP"
            Case 587 : If isTcp Then Return "SMTP"
            Case 631 : Return "IPP"
            Case 636 : If isTcp Then Return "LDAPS"
            Case 993 : If isTcp Then Return "IMAPS"
            Case 995 : If isTcp Then Return "POP3S"
            Case 1433, 1434 : Return "MSSQL"
            Case 1900 : If isUdp Then Return "SSDP"
            Case 3306 : If isTcp Then Return "MySQL"
            Case 3389 : Return "RDP"
            Case 4500 : If isUdp Then Return "ISAKMP"
            Case 5353 : If isUdp Then Return "mDNS"
            Case 5355 : If isUdp Then Return "LLMNR"
            Case 5432 : If isTcp Then Return "PostgreSQL"
            Case 5900 : If isTcp Then Return "VNC"
            Case 6379 : If isTcp Then Return "Redis"
            Case 8080 : If isTcp Then Return "HTTP"
            Case 8443 : If isTcp Then Return "TLS"
        End Select
        Return ""
    End Function

    Private Shared Function PortDisplay(port As Integer) As String
        If port <= 0 Then Return ""
        Return port.ToString()
    End Function

    ' Returns what to render in the Local/Remote column for a given IP.
    ' When Resolve is off, just the IP.  When on: cache hit → resolved
    ' hostname (or IP if resolution failed); cache miss → kick off an
    ' async lookup and show the IP for now.  The lookup writes its result
    ' back into _resolveCache and Invalidate()s the grid so the next
    ' repaint picks up the hostname.
    Private Function DisplayAddress(ip As String) As String
        If String.IsNullOrEmpty(ip) Then Return ip
        If _chkResolve Is Nothing OrElse Not _chkResolve.Checked Then Return ip
        If SkipResolution(ip) Then Return ip

        Dim cached As String = Nothing
        If _resolveCache.TryGetValue(ip, cached) Then
            ' Nothing = lookup in flight; fall back to IP until it lands.
            Return If(cached, ip)
        End If

        ' TryAdd with Nothing reserves the slot atomically — only one
        ' worker per IP, no matter how many rows request it in the same
        ' repaint pass.
        If _resolveCache.TryAdd(ip, Nothing) Then
            ThreadPool.QueueUserWorkItem(AddressOf ResolveWorker, ip)
        End If
        Return ip
    End Function

    Private Sub ResolveWorker(state As Object)
        Dim ip As String = CStr(state)
        Dim resolved As String = ip
        Try
            ' GetHostEntry can block for the DNS timeout (~2s) on failure;
            ' we're on the thread pool so that's tolerable.
            Dim entry = Dns.GetHostEntry(ip)
            If entry IsNot Nothing AndAlso Not String.IsNullOrEmpty(entry.HostName) Then
                resolved = entry.HostName
            End If
        Catch
            ' Any failure (SocketException / no PTR record / timeout) → keep IP.
        End Try
        _resolveCache(ip) = resolved

        Try
            If Not Me.IsDisposed AndAlso Me.IsHandleCreated Then
                Me.BeginInvoke(Sub()
                                   If _chkResolve IsNot Nothing AndAlso _chkResolve.Checked Then
                                       _dgv?.Invalidate()
                                   End If
                               End Sub)
            End If
        Catch
            ' Form disposed between the check and BeginInvoke — ignore.
        End Try
    End Sub

    ' Skip addresses where reverse-DNS would either be meaningless or
    ' waste a lookup: unspecified, loopback, link-local, and multicast.
    ' Private RFC1918 ranges are left in — users on LAN environments
    ' often DO want reverse-DNS for 10.x / 192.168.x machines.
    Private Shared Function SkipResolution(ip As String) As Boolean
        Dim addr As IPAddress = Nothing
        If Not IPAddress.TryParse(ip, addr) Then Return True
        If IPAddress.IsLoopback(addr) Then Return True
        If addr.Equals(IPAddress.Any) OrElse addr.Equals(IPAddress.IPv6Any) Then Return True
        If addr.AddressFamily = Sockets.AddressFamily.InterNetworkV6 Then
            If addr.IsIPv6LinkLocal OrElse addr.IsIPv6Multicast OrElse addr.IsIPv6SiteLocal Then Return True
        Else
            Dim b = addr.GetAddressBytes()
            ' 169.254/16 link-local, 224.0.0.0/4 multicast, 255.255.255.255 broadcast
            If b(0) = 169 AndAlso b(1) = 254 Then Return True
            If b(0) >= 224 Then Return True
        End If
        Return False
    End Function

    Private Sub OnExport(sender As Object, e As EventArgs)
        If _dgv.RowCount = 0 Then
            AppUtils.Log("NetTrace", "nothing to export.")
            Return
        End If
        Using sfd As New SaveFileDialog() With {
            .Title = "Export Network Trace",
            .Filter = "JSON Files (*.json)|*.json|Text Files (*.txt)|*.txt|All Files (*.*)|*.*",
            .DefaultExt = "json",
            .FileName = $"network_trace_{DateTime.Now:yyyyMMdd_HHmmss}.json",
            .OverwritePrompt = True,
            .AddExtension = True
        }
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return
            ' Try/Finally the cursor change — ExportDgvToJsonFile can throw
            ' on IO failures (full disk, denied, long path), and leaving
            ' the hourglass stuck confused the operator about whether the
            ' app had hung.
            Me.Cursor = Cursors.WaitCursor
            Try
                Dim ok = AppUtils.ExportDgvToJsonFile(sfd.FileName, _dgv, Me.Text)
                AppUtils.Log("NetTrace", If(ok,
                    $"Exported {_dgv.RowCount} row(s) to {sfd.FileName}",
                    $"Export failed writing {sfd.FileName}"))
            Catch ex As Exception
                AppUtils.Log("NetTrace", $"Export failed: {ex.Message}")
            Finally
                If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
            End Try
        End Using
    End Sub

    Private Sub OnStart(sender As Object, e As EventArgs)
        Dim pid As Integer
        If Not Integer.TryParse(_txtPid.Text.Trim(), pid) OrElse pid < 0 Then
            MessageBox.Show(Me, "Enter a non-negative PID (0 = all processes).", "Invalid PID")
            Return
        End If

        Try
            _session = EtwPacketCapture.StartCapture(pid,
                Sub(ev) _queue.Enqueue(ev),
                AddressOf AppUtils.Log)
        Catch ex As Exception
            MessageBox.Show(Me, $"Failed to start capture:{Environment.NewLine}{ex.Message}",
                            "ETW Capture", MessageBoxButtons.OK, MessageBoxIcon.Error)
            Return
        End Try

        _btnStart.Enabled = False
        _txtPid.Enabled = False
        _btnStop.Enabled = True
        _lblStatus.Text = "Capturing…"

        _filteredPid = pid
        If pid <> 0 Then
            ' PROCESS_SYNCHRONIZE lets WaitForSingleObject signal on exit.
            ' PROCESS_QUERY_LIMITED_INFORMATION also succeeds against
            ' protected processes so we can watch elevated / PPL targets
            ' without needing to write to them.
            _hTarget = OpenProcess(PROCESS_SYNCHRONIZE Or PROCESS_QUERY_LIMITED_INFORMATION,
                                    False, CUInt(pid))
            If _hTarget = IntPtr.Zero Then
                AppUtils.Log("NetTrace", $"could not open PID {pid} for exit-watch (err {Marshal.GetLastWin32Error()}); trace will keep running until Stop.")
            End If
        End If

        _drainTimer.Start()
    End Sub

    Private Sub OnStop(sender As Object, e As EventArgs)
        StopSessionIfAny()
        CloseTargetHandle()
        _drainTimer.Stop()
        DrainQueue(Nothing, Nothing)   ' final flush
        _btnStart.Enabled = True
        _txtPid.Enabled = True
        _btnStop.Enabled = False
        _lblStatus.Text = $"Stopped. Total events: {_totalEvents}"
    End Sub

    ' Called from DrainQueue when WaitForSingleObject shows the target PID
    ' has exited.  Same shutdown path as OnStop but with a distinguishing
    ' status message so the user knows why the trace stopped on its own.
    Private Sub HandleTargetExit()
        StopSessionIfAny()
        CloseTargetHandle()
        _drainTimer.Stop()
        DrainQueue(Nothing, Nothing)
        _btnStart.Enabled = True
        _txtPid.Enabled = True
        _btnStop.Enabled = False
        _lblStatus.Text = $"Target PID {_filteredPid} exited. Total events: {_totalEvents}"
        AppUtils.Log("NetTrace", $"target PID {_filteredPid} exited; capture stopped automatically.")
    End Sub

    Private Sub CloseTargetHandle()
        If _hTarget <> IntPtr.Zero Then
            CloseHandle(_hTarget)
            _hTarget = IntPtr.Zero
        End If
        _filteredPid = 0
    End Sub

    Private Sub OnClear(sender As Object, e As EventArgs)
        _ring.Clear()
        _dgv.RowCount = 0
        _totalEvents = 0
        _lblStatus.Text = If(_session IsNot Nothing AndAlso _session.IsRunning, "Capturing…", "Cleared")
    End Sub

    Private Sub DrainQueue(sender As Object, e As EventArgs)
        ' Check target-exit before draining.  If the filtered PID has died
        ' we still flush whatever is already queued (below) so the user
        ' sees the target's final events, then transition to Stopped.
        Dim targetExited As Boolean = False
        If _hTarget <> IntPtr.Zero AndAlso WaitForSingleObject(_hTarget, 0UI) = WAIT_OBJECT_0 Then
            targetExited = True
        End If

        Const MaxPerTick As Integer = 500
        Dim taken As Integer = 0

        Dim ev As EtwPacketCapture.PacketEvent = Nothing
        While taken < MaxPerTick AndAlso _queue.TryDequeue(ev)
            _ring.Add(ev)
            taken += 1
        End While

        If taken > 0 Then
            _totalEvents += taken
            Dim newCount As Integer = _ring.Count
            If _dgv.RowCount <> newCount Then
                _dgv.RowCount = newCount
            Else
                ' Ring is at capacity: RowCount is unchanged, but every
                ' visible row now points at a newer slot in the ring.
                ' RowCount setter no-ops in this case, so nothing would
                ' repaint on its own — force it.
                _dgv.Invalidate()
            End If
            If _chkAutoScroll.Checked AndAlso newCount > 0 Then
                _dgv.FirstDisplayedScrollingRowIndex = newCount - 1
            End If
            _lblStatus.Text =
                $"Capturing… events: {_totalEvents}" &
                AppUtils.FormatRingFill(_totalEvents, newCount, RingCapacity)
        End If

        If targetExited Then HandleTargetExit()
    End Sub

    Private Sub StopSessionIfAny()
        If _session IsNot Nothing Then
            Try
                _session.Stop()
            Catch
            End Try
            _session = Nothing
        End If
    End Sub

    Private Sub OnFormClosingHandler(sender As Object, e As FormClosingEventArgs)
        _drainTimer.Stop()
        StopSessionIfAny()
        CloseTargetHandle()
    End Sub

    Protected Overrides Sub OnFormClosed(e As FormClosedEventArgs)
        ' Drop the virtual-grid row count BEFORE the base dispose cascade.
        ' The ring holds up to RingCapacity rows (sized from
        ' live_ring_budget_mb); large enough to make Dispose pay a
        ' visible per-row cost we can skip with a one-line zero-out.
        Try
            _dgv.RowCount = 0
        Catch
        End Try

        ' System.Windows.Forms.Timer is a Component but we never added it
        ' to Me.Components, so WinForms' auto-dispose doesn't reach it.
        ' Release the OS timer handle explicitly, same shape as the
        ' ConsoleBuffer and DeltaTracker forms.
        Try
            _drainTimer.Dispose()
        Catch
        End Try
        MyBase.OnFormClosed(e)
    End Sub

    ' Heap-breakdown participation.  Register at Load so the form is
    ' fully initialised before DumpAll might traverse it; unregister at
    ' FormClosed so a dead window doesn't appear in the dump.  The
    ' queue + ring each carry ApproxEventBytes per slot; the resolve
    ' cache is a ConcurrentDictionary whose count we approximate with
    ' .Count (locks internally, but this is a diagnostic path).
    Private Sub HeapRegister(sender As Object, e As EventArgs) Handles MyBase.Load
        HeapReporter.Register(Me)
    End Sub

    Private Sub HeapUnregister(sender As Object, e As FormClosedEventArgs) Handles MyBase.FormClosed
        HeapReporter.Unregister(Me)
    End Sub

    Public Sub LogHeapBreakdown() Implements IHeapReportable.LogHeapBreakdown
        Try
            AppUtils.Log("Heap", "EtwPacketCaptureForm field sizes:")
            Dim ringBytes As Long = CLng(_ring.Capacity) * ApproxEventBytes
            AppUtils.Log("Heap", $"  _ring: {_ring.Count:N0}/{_ring.Capacity:N0} slots -> approx {HeapFormat.Bytes(ringBytes)}")
            AppUtils.Log("Heap", $"  _queue (pending drain): {_queue.Count:N0} events")
            AppUtils.Log("Heap", $"  _resolveCache: {_resolveCache.Count:N0} entries")
            AppUtils.Log("Heap", $"  _totalEvents (lifetime counter): {_totalEvents:N0}")
        Catch ex As Exception
            AppUtils.Log("Heap", $"LogHeapBreakdown error: {ex.Message}")
        End Try
    End Sub
End Class
