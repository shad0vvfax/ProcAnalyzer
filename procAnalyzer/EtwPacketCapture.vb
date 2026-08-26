Option Strict On
Option Infer On

Imports System.Collections.Concurrent
Imports System.ComponentModel
Imports System.Net
Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Threading

' Classic ETW consumer for the "NT Kernel Logger" session — subscribes to
' TcpIp / UdpIp kernel events and surfaces them per-PID.
'
' Why classic instead of manifest ETW (Microsoft-Windows-Kernel-Network):
'   * The TcpIp / UdpIp MOF event layouts are fixed C structs — no TDH,
'     no manifest schema parsing, no extra NuGet package.
'   * Same source that Process Explorer / TCPView / procmon consume.
'   * Requires admin (the app already prompts for elevation), and
'     SeSystemProfilePrivilege is granted implicitly by BUILTIN\Administrators.
'
' Only ONE "NT Kernel Logger" instance can exist system-wide.  Start will
' first try to stop any existing instance so we're not blocked by a stale
' session left behind by a previous crash.
Public Module EtwPacketCapture

    ' ─────────────────────────────────────────────────────────────────────
    ' P/Invoke — Advapi32 classic ETW
    ' ─────────────────────────────────────────────────────────────────────
    Private Const ERROR_SUCCESS As Integer = 0
    Private Const ERROR_ALREADY_EXISTS As Integer = 183
    Private Const ERROR_ACCESS_DENIED As Integer = 5
    Private Const ERROR_CANCELLED As Integer = 1223

    Private Const WNODE_FLAG_TRACED_GUID As UInteger = &H20000UI

    Private Const EVENT_TRACE_REAL_TIME_MODE As UInteger = &H100UI
    ' NOTE: EVENT_TRACE_SYSTEM_LOGGER_MODE (0x02000000) is deliberately NOT set
    ' for the classic NT Kernel Logger — that flag is for the "SystemTraceProvider"
    ' (kernel-mode consumers only) and, when passed from user mode alongside the
    ' NT Kernel Logger session, silently suppresses event delivery to the
    ' real-time consumer.  Symptom: StartTrace + ProcessTrace both succeed but
    ' the EventCallback never fires.

    ' 0x80 is EVENT_TRACE_FLAG_SYSTEMCALL — the actual network flag is
    ' 0x10000.  Getting this wrong was the reason 14M+ callback fires
    ' delivered PerfInfo / SystemCall events but zero TCP/UDP packets.
    Private Const EVENT_TRACE_FLAG_NETWORK_TCPIP As UInteger = &H10000UI

    Private Const PROCESS_TRACE_MODE_REAL_TIME As UInteger = &H100UI
    Private Const PROCESS_TRACE_MODE_EVENT_RECORD As UInteger = &H10000000UI

    Private Const INVALID_PROCESSTRACE_HANDLE As ULong = &HFFFFFFFFFFFFFFFFUL

    Public Const KernelLoggerName As String = "NT Kernel Logger"

    ' SystemTraceControlGuid — the well-known logger guid.
    Private ReadOnly SystemTraceControlGuid As Guid =
        New Guid("9e814aad-3204-11d2-9a82-006008a86939")

    ' TcpIp / UdpIp event group guids (MOF).
    Private ReadOnly TcpIpEventGuid As Guid = New Guid("9a280ac0-c8e0-11d1-84e2-00c04fb998a2")
    Private ReadOnly UdpIpEventGuid As Guid = New Guid("bf3a50c5-a9c9-4988-a005-2df0b7c80f80")

    ' MOF event types under those guids.
    ' MOF event types.  IPv4 uses 10-19; IPv6 mirrors those at 26-34
    ' (with a gap at 33 that's unused).  Type IDs are shared across the
    ' TcpIp and UdpIp providers — the Header.Guid decides which family.
    Private Const TCPIP_SEND As Byte = 10
    Private Const TCPIP_RECV As Byte = 11
    Private Const TCPIP_CONNECT As Byte = 12
    Private Const TCPIP_DISCONNECT As Byte = 13
    Private Const TCPIP_RETRANSMIT As Byte = 14
    Private Const TCPIP_ACCEPT As Byte = 15
    Private Const TCPIP_RECONNECT As Byte = 16
    Private Const TCPIP_CONNFAIL As Byte = 17
    Private Const TCPIP_COPY As Byte = 18
    Private Const TCPIP_SEND_IPV6 As Byte = 26
    Private Const TCPIP_RECV_IPV6 As Byte = 27
    Private Const TCPIP_CONNECT_IPV6 As Byte = 28
    Private Const TCPIP_DISCONNECT_IPV6 As Byte = 29
    Private Const TCPIP_RETRANSMIT_IPV6 As Byte = 30
    Private Const TCPIP_ACCEPT_IPV6 As Byte = 31
    Private Const TCPIP_RECONNECT_IPV6 As Byte = 32
    Private Const TCPIP_COPY_IPV6 As Byte = 34

    Private Const UDPIP_SEND As Byte = 10
    Private Const UDPIP_RECV As Byte = 11
    Private Const UDPIP_FAIL As Byte = 17
    Private Const UDPIP_SEND_IPV6 As Byte = 26
    Private Const UDPIP_RECV_IPV6 As Byte = 27

    <StructLayout(LayoutKind.Sequential)>
    Private Structure WNODE_HEADER
        Public BufferSize As UInteger
        Public ProviderId As UInteger
        Public HistoricalContext As ULong
        Public TimeStamp As Long
        Public Guid As Guid
        Public ClientContext As UInteger
        Public Flags As UInteger
    End Structure

    ' EVENT_TRACE_PROPERTIES: variable trailing data holds the logger name.
    ' Total buffer = sizeof(struct) + WCHAR bytes for logger name + null.
    <StructLayout(LayoutKind.Sequential)>
    Private Structure EVENT_TRACE_PROPERTIES
        Public Wnode As WNODE_HEADER
        Public BufferSize As UInteger
        Public MinimumBuffers As UInteger
        Public MaximumBuffers As UInteger
        Public MaximumFileSize As UInteger
        Public LogFileMode As UInteger
        Public FlushTimer As UInteger
        Public EnableFlags As UInteger
        Public AgeLimit As Integer
        Public NumberOfBuffers As UInteger
        Public FreeBuffers As UInteger
        Public EventsLost As UInteger
        Public BuffersWritten As UInteger
        Public LogBuffersLost As UInteger
        Public RealTimeBuffersLost As UInteger
        Public LoggerThreadId As IntPtr
        Public LogFileNameOffset As UInteger
        Public LoggerNameOffset As UInteger
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure EVENT_TRACE_HEADER
        Public Size As UShort
        Public FieldTypeFlags As UShort
        Public Type As Byte
        Public Level As Byte
        Public Version As UShort
        Public ThreadId As UInteger
        Public ProcessId As UInteger
        Public TimeStamp As Long
        Public Guid As Guid
        Public KernelTime As UInteger
        Public UserTime As UInteger
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure EVENT_TRACE
        Public Header As EVENT_TRACE_HEADER
        Public InstanceId As UInteger
        Public ParentInstanceId As UInteger
        Public ParentGuid As Guid
        Public MofData As IntPtr
        Public MofLength As UInteger
        Public ClientContext As UInteger
    End Structure

    ' TIME_ZONE_INFORMATION is 172 bytes total.  We never read from it, but the
    ' layout has to match exactly so the fields AFTER it inside
    ' EVENT_TRACE_LOGFILE (BufferCallback, EventCallback, Context) land at
    ' the offsets ETW expects to write to.
    <StructLayout(LayoutKind.Sequential)>
    Private Structure TIME_ZONE_INFORMATION
        Public Bias As Integer                                 ' 4
        <MarshalAs(UnmanagedType.ByValArray, SizeConst:=64)>
        Public StandardName As Byte()                          ' 64 (WCHAR[32])
        <MarshalAs(UnmanagedType.ByValArray, SizeConst:=16)>
        Public StandardDate As Byte()                          ' 16 (SYSTEMTIME)
        Public StandardBias As Integer                         ' 4
        <MarshalAs(UnmanagedType.ByValArray, SizeConst:=64)>
        Public DaylightName As Byte()                          ' 64 (WCHAR[32])
        <MarshalAs(UnmanagedType.ByValArray, SizeConst:=16)>
        Public DaylightDate As Byte()                          ' 16 (SYSTEMTIME)
        Public DaylightBias As Integer                         ' 4
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure TRACE_LOGFILE_HEADER
        Public BufferSize As UInteger
        Public MajorVersion As Byte
        Public MinorVersion As Byte
        Public SubVersion As Byte
        Public SubMinorVersion As Byte
        Public ProviderVersion As UInteger
        Public NumberOfProcessors As UInteger
        Public EndTime As Long
        Public TimerResolution As UInteger
        Public MaximumFileSize As UInteger
        Public LogFileMode As UInteger
        Public BuffersWritten As UInteger
        Public StartBuffers As UInteger
        Public PointerSize As UInteger
        Public EventsLost As UInteger
        Public CpuSpeedInMHz As UInteger
        Public LoggerName As IntPtr
        Public LogFileName As IntPtr
        Public TimeZone As TIME_ZONE_INFORMATION
        Public BootTime As Long
        Public PerfFreq As Long
        Public StartTime As Long
        Public ReservedFlags As UInteger
        Public BuffersLost As UInteger
    End Structure

    ' EventCallback delegate signature — takes a pointer to EVENT_TRACE.
    ' Friend (not Private) so CaptureSession can hold references without
    ' violating the "expose type through class" rule.
    Friend Delegate Sub EventTraceCallback(ByVal ev As IntPtr)
    Friend Delegate Function BufferCallback(ByVal buf As IntPtr) As UInteger

    <StructLayout(LayoutKind.Sequential)>
    Private Structure EVENT_TRACE_LOGFILE
        Public LogFileName As IntPtr
        Public LoggerName As IntPtr
        Public CurrentTime As Long
        Public BuffersRead As UInteger
        Public LogFileMode As UInteger              ' Union: also ProcessTraceMode
        Public CurrentEvent As EVENT_TRACE
        Public LogfileHeader As TRACE_LOGFILE_HEADER
        Public BufferCallback As BufferCallback
        Public BufferSize As UInteger
        Public Filled As UInteger
        Public EventsLost As UInteger
        Public EventCallback As EventTraceCallback
        Public IsKernelTrace As UInteger
        Public Context As IntPtr
    End Structure

    <DllImport("advapi32.dll", CharSet:=CharSet.Unicode, SetLastError:=True, EntryPoint:="StartTraceW")>
    Private Function StartTrace(ByRef sessionHandle As ULong,
                                instanceName As String,
                                properties As IntPtr) As Integer
    End Function

    <DllImport("advapi32.dll", CharSet:=CharSet.Unicode, SetLastError:=True, EntryPoint:="ControlTraceW")>
    Private Function ControlTrace(sessionHandle As ULong,
                                  instanceName As String,
                                  properties As IntPtr,
                                  controlCode As UInteger) As Integer
    End Function

    Private Const EVENT_TRACE_CONTROL_STOP As UInteger = 1

    <DllImport("advapi32.dll", CharSet:=CharSet.Unicode, SetLastError:=True, EntryPoint:="OpenTraceW")>
    Private Function OpenTrace(ByRef logfile As EVENT_TRACE_LOGFILE) As ULong
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Function ProcessTrace(handleArray As ULong(),
                                  handleCount As UInteger,
                                  startTime As IntPtr,
                                  endTime As IntPtr) As Integer
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Function CloseTrace(traceHandle As ULong) As Integer
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Public event type
    ' ─────────────────────────────────────────────────────────────────────
    Public Class PacketEvent
        Public Property Timestamp As DateTime
        Public Property Direction As String = String.Empty  ' "Send", "Recv", "Connect", ...
        Public Property Protocol As String = String.Empty   ' "TCPv4", "TCPv6", "UDPv4", "UDPv6"
        Public Property Pid As Integer
        Public Property LocalAddress As String = String.Empty
        Public Property LocalPort As Integer
        Public Property RemoteAddress As String = String.Empty
        Public Property RemotePort As Integer
        Public Property SizeBytes As Integer
    End Class

    ' ─────────────────────────────────────────────────────────────────────
    ' Session controller — one active session per process
    ' ─────────────────────────────────────────────────────────────────────
    Public Class CaptureSession
        Friend _sessionHandle As ULong
        Friend _consumerHandle As ULong = INVALID_PROCESSTRACE_HANDLE
        Friend _consumerThread As Thread
        Friend _propsPtr As IntPtr
        Friend _propsSize As Integer
        Friend _running As Integer   ' 0/1
        Friend _pidFilter As Integer
        Friend _onEvent As Action(Of PacketEvent)
        Friend _log As Action(Of String)
        Friend _eventCallback As EventTraceCallback   ' pinned for GC
        Friend _bufferCallback As BufferCallback
        Friend _rawEventCount As Long                 ' incremented for every callback fire, no filtering

        Public ReadOnly Property IsRunning As Boolean
            Get
                Return Volatile.Read(_running) = 1
            End Get
        End Property

        Public Sub [Stop]()
            EtwPacketCapture.StopCapture(Me)
        End Sub
    End Class

    ' pidFilter = 0 → all processes.  onEvent is invoked from the consumer
    ' thread; UI callers should marshal to their own thread before touching
    ' controls.
    Public Function StartCapture(pidFilter As Integer,
                                 onEvent As Action(Of PacketEvent),
                                 Optional log As Action(Of String) = Nothing) As CaptureSession
        Dim s As New CaptureSession With {
            ._pidFilter = pidFilter,
            ._onEvent = onEvent,
            ._log = log
        }

        ' Kernel logger requires SeSystemProfilePrivilege.  Admin token has
        ' it but it's disabled by default — enable it now so StartTrace
        ' doesn't fail with ACCESS_DENIED.
        Dim privResult = HandleEnumerator.SetPrivilegeState(
            Process.GetCurrentProcess().Id, "SeSystemProfilePrivilege", True)
        If Not String.IsNullOrEmpty(privResult) Then
            AppUtils.DebugLog("EtwPacketCapture", $"could not enable SeSystemProfilePrivilege ({privResult}); continuing anyway.", log)
        End If

        ' Pre-stop any leftover kernel logger from a previous run/crash so
        ' StartTrace doesn't fail with ERROR_ALREADY_EXISTS.
        Try
            Dim stopProps = AllocProperties()
            Try
                ControlTrace(0UL, KernelLoggerName, stopProps, EVENT_TRACE_CONTROL_STOP)
            Finally
                Marshal.FreeHGlobal(stopProps)
            End Try
        Catch
        End Try

        s._propsPtr = AllocProperties()
        s._propsSize = PropertiesBufferSize()

        Dim startErr As Integer = StartTrace(s._sessionHandle, KernelLoggerName, s._propsPtr)
        If startErr <> ERROR_SUCCESS Then
            Marshal.FreeHGlobal(s._propsPtr)
            s._propsPtr = IntPtr.Zero
            Dim msg = $"StartTrace failed for kernel logger: {ErrorText(startErr)}"
            AppUtils.DebugLog("EtwPacketCapture", msg, log)
            Throw New Win32Exception(startErr, msg)
        End If

        ' Pin the callbacks so the GC can't move them while ETW calls them.
        s._eventCallback = Sub(evPtr As IntPtr) OnEventCallback(s, evPtr)
        s._bufferCallback = Function(bufPtr As IntPtr) 1UI

        Volatile.Write(s._running, 1)

        s._consumerThread = New Thread(Sub() ConsumerLoop(s)) With {
            .IsBackground = True,
            .Name = "EtwPacketCapture consumer"
        }
        s._consumerThread.Start()

        AppUtils.DebugLog("EtwPacketCapture", $"session started (pidFilter={pidFilter}).", log)
        Return s
    End Function

    Public Sub StopCapture(s As CaptureSession)
        If s Is Nothing Then Return
        If Interlocked.Exchange(s._running, 0) = 0 Then Return

        ' Stopping the session causes ProcessTrace to return.
        Try
            Dim stopProps = AllocProperties()
            Try
                ControlTrace(0UL, KernelLoggerName, stopProps, EVENT_TRACE_CONTROL_STOP)
            Finally
                Marshal.FreeHGlobal(stopProps)
            End Try
        Catch
        End Try

        If s._consumerHandle <> INVALID_PROCESSTRACE_HANDLE Then
            CloseTrace(s._consumerHandle)
            s._consumerHandle = INVALID_PROCESSTRACE_HANDLE
        End If

        Try
            s._consumerThread?.Join(2000)
        Catch
        End Try

        If s._propsPtr <> IntPtr.Zero Then
            Marshal.FreeHGlobal(s._propsPtr)
            s._propsPtr = IntPtr.Zero
        End If

        AppUtils.DebugLog("EtwPacketCapture", $"session stopped. Total raw events observed by callback: {Interlocked.Read(s._rawEventCount)}.", s._log)
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' Internals
    ' ─────────────────────────────────────────────────────────────────────
    Private Function PropertiesBufferSize() As Integer
        Return Marshal.SizeOf(GetType(EVENT_TRACE_PROPERTIES)) + (KernelLoggerName.Length + 1) * 2
    End Function

    Private Function AllocProperties() As IntPtr
        Dim size As Integer = PropertiesBufferSize()
        Dim p = Marshal.AllocHGlobal(size)
        For i As Integer = 0 To size - 1
            Marshal.WriteByte(p, i, 0)
        Next

        Dim props As New EVENT_TRACE_PROPERTIES
        props.Wnode.BufferSize = CUInt(size)
        props.Wnode.Guid = SystemTraceControlGuid
        props.Wnode.ClientContext = 2UI   ' SystemTime clock — event TimeStamp is a FILETIME
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE
        props.EnableFlags = EVENT_TRACE_FLAG_NETWORK_TCPIP
        props.LoggerNameOffset = CUInt(Marshal.SizeOf(GetType(EVENT_TRACE_PROPERTIES)))

        Marshal.StructureToPtr(props, p, False)
        Return p
    End Function

    Private Sub ConsumerLoop(s As CaptureSession)
        Try
            Dim logfile As New EVENT_TRACE_LOGFILE
            logfile.LoggerName = Marshal.StringToHGlobalUni(KernelLoggerName)
            ' Classic MOF path — leave PROCESS_TRACE_MODE_EVENT_RECORD off so
            ' the EventCallback (EVENT_TRACE*) is invoked, not the
            ' EventRecordCallback (EVENT_RECORD*).
            logfile.LogFileMode = PROCESS_TRACE_MODE_REAL_TIME
            logfile.EventCallback = s._eventCallback
            logfile.BufferCallback = s._bufferCallback

            Try
                s._consumerHandle = OpenTrace(logfile)
                If s._consumerHandle = INVALID_PROCESSTRACE_HANDLE Then
                    AppUtils.DebugLog("EtwPacketCapture", $"OpenTrace failed: {ErrorText(Marshal.GetLastWin32Error())}", s._log)
                    Return
                End If

                Dim handleArr As ULong() = {s._consumerHandle}
                Dim rc As Integer = ProcessTrace(handleArr, 1UI, IntPtr.Zero, IntPtr.Zero)
                If rc <> ERROR_SUCCESS AndAlso rc <> ERROR_CANCELLED Then
                    AppUtils.DebugLog("EtwPacketCapture", $"ProcessTrace returned {ErrorText(rc)}", s._log)
                End If
            Finally
                If logfile.LoggerName <> IntPtr.Zero Then Marshal.FreeHGlobal(logfile.LoggerName)
            End Try
        Catch ex As Exception
            AppUtils.DebugLog("EtwPacketCapture", $"ConsumerLoop crashed: {ex.GetType().Name}: {ex.Message}", s._log)
        End Try
    End Sub

    ' TcpIp / UdpIp MOF layouts.  All are little-endian; UDP port fields are
    ' BIG-endian (network byte order) inside the payload — flip them for
    ' display.
    '
    ' TcpIp_TypeGroup1 (send/recv/connect/disconnect/retransmit/accept/
    ' reconnect/connfail) — v2 layout for IPv4:
    '   +0   ULONG PID
    '   +4   ULONG size
    '   +8   ULONG daddr    (network order)
    '   +12  ULONG saddr    (network order)
    '   +16  USHORT dport   (network order)
    '   +18  USHORT sport   (network order)
    '   +20  ULONG seqnum
    '   +24  ULONG connid
    '
    ' IPv6 variant:
    '   +0   ULONG PID
    '   +4   ULONG size
    '   +8   BYTE[16] daddr
    '   +24  BYTE[16] saddr
    '   +40  USHORT dport
    '   +42  USHORT sport
    '   +44  ULONG seqnum
    '   +48  ULONG connid
    '
    ' UdpIp_Header (send/recv) — v2 layout for IPv4:
    '   Layout matches TcpIp v2 first 20 bytes (PID, size, daddr, saddr,
    '   dport, sport).  No seqnum/connid.
    Private Sub OnEventCallback(s As CaptureSession, evPtr As IntPtr)
        Try
            Interlocked.Increment(s._rawEventCount)
            Dim ev = Marshal.PtrToStructure(Of EVENT_TRACE)(evPtr)
            Dim g = ev.Header.Guid
            Dim t = ev.Header.Type

            Dim isTcp As Boolean = (g = TcpIpEventGuid)
            Dim isUdp As Boolean = (g = UdpIpEventGuid)
            If Not isTcp AndAlso Not isUdp Then Return

            ' IPv4 event types live at 10-19, IPv6 at 26-34.  Range check
            ' catches every v6 variant including retransmit(30), reconnect(32),
            ' and TcpCopy(34) which the previous hard-coded per-type list
            ' missed — those would previously be parsed with IPv4 offsets and
            ' show up as "0.0.0.0:0" TCPv4 rows.
            Dim isV6 As Boolean = (t >= 26)

            Dim mof = ev.MofData
            Dim mofLen = CInt(ev.MofLength)
            If mof = IntPtr.Zero OrElse mofLen < 20 Then Return

            Dim pid As Integer = Marshal.ReadInt32(mof, 0)
            If s._pidFilter <> 0 AndAlso pid <> s._pidFilter Then Return

            Dim size As Integer = Marshal.ReadInt32(mof, 4)

            Dim daddr As String = ""
            Dim saddr As String = ""
            Dim dport As Integer = 0
            Dim sport As Integer = 0

            ' Read address + port bytes directly instead of round-tripping
            ' through signed Int32 → CUInt.  That conversion is checked in
            ' VB and throws OverflowException for any IP whose first octet
            ' is > 127 (192.x, 224.x multicast, most public-internet
            ' destinations…), which the outer Try silently swallowed —
            ' every high-bit-set address was being dropped from the grid.
            If Not isV6 Then
                If mofLen < 20 Then Return
                Dim dbytes(3) As Byte, sbytes(3) As Byte
                Marshal.Copy(IntPtr.Add(mof, 8), dbytes, 0, 4)
                Marshal.Copy(IntPtr.Add(mof, 12), sbytes, 0, 4)
                daddr = New IPAddress(dbytes).ToString()
                saddr = New IPAddress(sbytes).ToString()
                dport = ReadNetworkOrderPort(mof, 16)
                sport = ReadNetworkOrderPort(mof, 18)
            Else
                If mofLen < 44 Then Return
                Dim dbytes(15) As Byte, sbytes(15) As Byte
                Marshal.Copy(IntPtr.Add(mof, 8), dbytes, 0, 16)
                Marshal.Copy(IntPtr.Add(mof, 24), sbytes, 0, 16)
                daddr = New IPAddress(dbytes).ToString()
                saddr = New IPAddress(sbytes).ToString()
                dport = ReadNetworkOrderPort(mof, 40)
                sport = ReadNetworkOrderPort(mof, 42)
            End If

            Dim pe As New PacketEvent With {
                .Timestamp = DateTime.FromFileTimeUtc(ev.Header.TimeStamp).ToLocalTime(),
                .Direction = DirectionForType(t),
                .Protocol = If(isTcp, If(isV6, "TCPv6", "TCPv4"), If(isV6, "UDPv6", "UDPv4")),
                .Pid = pid,
                .LocalAddress = saddr,
                .LocalPort = sport,
                .RemoteAddress = daddr,
                .RemotePort = dport,
                .SizeBytes = size
            }

            s._onEvent?.Invoke(pe)
        Catch
            ' Callbacks must not throw across the ETW boundary.
        End Try
    End Sub

    Private Function DirectionForType(t As Byte) As String
        Select Case t
            Case TCPIP_SEND, TCPIP_SEND_IPV6, UDPIP_SEND, UDPIP_SEND_IPV6 : Return "Send"
            Case TCPIP_RECV, TCPIP_RECV_IPV6, UDPIP_RECV, UDPIP_RECV_IPV6 : Return "Recv"
            Case TCPIP_CONNECT, TCPIP_CONNECT_IPV6 : Return "Connect"
            Case TCPIP_DISCONNECT, TCPIP_DISCONNECT_IPV6 : Return "Disconnect"
            Case TCPIP_ACCEPT, TCPIP_ACCEPT_IPV6 : Return "Accept"
            Case TCPIP_RETRANSMIT, TCPIP_RETRANSMIT_IPV6 : Return "Retransmit"
            Case TCPIP_RECONNECT, TCPIP_RECONNECT_IPV6 : Return "Reconnect"
            Case TCPIP_CONNFAIL, UDPIP_FAIL : Return "ConnFail"
            Case TCPIP_COPY, TCPIP_COPY_IPV6 : Return "TcpCopy"
            Case Else : Return $"Type{t}"
        End Select
    End Function

    ' Read a big-endian (network byte order) 16-bit port straight from raw
    ' bytes, avoiding any signed→unsigned conversion that could overflow.
    Private Function ReadNetworkOrderPort(base As IntPtr, offset As Integer) As Integer
        Dim hi As Integer = Marshal.ReadByte(base, offset) And &HFF
        Dim lo As Integer = Marshal.ReadByte(base, offset + 1) And &HFF
        Return (hi << 8) Or lo
    End Function

    Private Function ErrorText(code As Integer) As String
        Select Case code
            Case ERROR_SUCCESS : Return "OK"
            Case ERROR_ALREADY_EXISTS : Return "kernel logger already running (183)"
            Case ERROR_ACCESS_DENIED : Return "access denied — run as Administrator (5)"
            Case ERROR_CANCELLED : Return "cancelled (1223)"
            Case Else : Return $"error {code}"
        End Select
    End Function

End Module
