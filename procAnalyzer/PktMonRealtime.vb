Option Strict On
Option Infer On

Imports System.ComponentModel
Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Threading

' Real-time ETW consumer for the Microsoft-Windows-PktMon manifest
' provider — the same events pktmon.exe writes to its .etl file when
' `pktmon start --capture` is running.  Multiple sessions can subscribe
' to a manifest provider, so we can have pktmon.exe writing the ETL for
' the "save/open in Wireshark" flow AND consume the same events live
' here for the packet-list grid.
'
' Provider GUID {4d4f80d9-c8bd-4d73-bb5b-19c90402c5ac} is exposed by
' PktMon.sys via pktmonapi.dll (registered manifest).  It has been
' shipping since Windows 10 1809.
'
' The PktMon manifest event schema is not published with byte-level
' offsets, and the packet-payload event's layout has drifted across
' Windows builds.  We do a best-effort parse of the user-data block:
'
'   * Slice off a small metadata prefix (ComponentId, direction,
'     original length, truncated length) at fixed offsets known to be
'     stable on Win10 21H2+ / Win11.
'   * Everything after the metadata is treated as the raw frame.
'
' If your capture shows garbled Src/Dst/Protocol columns, turn on
' DiagnosticDumpEvents = True and re-run — every arriving event's ID,
' opcode, and hex UserData get logged, from which the schema for your
' build can be pinned down and the offsets adjusted.
Public Module PktMonRealtime

    ' ─────────────────────────────────────────────────────────────────────
    ' Provider / session identity
    ' ─────────────────────────────────────────────────────────────────────
    Public ReadOnly PktMonProviderGuid As Guid =
        New Guid("4d4f80d9-c8bd-4d73-bb5b-19c90402c5ac")

    ' Any name works; we prefix "PA_" to avoid colliding with the session
    ' pktmon.exe itself creates ("PktMon").  Multiple manifest-provider
    ' subscribers coexist — the driver fans out events to every session
    ' that has the provider enabled.
    Public Const SessionName As String = "PA_PktMonRealtime"

    ' Keyword bit that turns on packet-capture events.  The exact bit
    ' varies by manifest version; 0x12 = 0b10010 covers both the pre-Win11
    ' "PACKET" (bit 1) and "PACKET_PAYLOAD" (bit 4) keywords.  Passing
    ' 0xFFFF_FFFF_FFFF_FFFF (all keywords) also works and is what
    ' pktmon.exe itself passes — do that so we don't miss events added in
    ' newer builds.
    Private Const AllKeywords As ULong = &HFFFFFFFFFFFFFFFFUL

    ' Verbose level so we get every event including the payload-carrying
    ' ones (which are typically Informational, level 4).
    Private Const TRACE_LEVEL_VERBOSE As Byte = 5

    ' ─────────────────────────────────────────────────────────────────────
    ' P/Invoke — Advapi32
    ' ─────────────────────────────────────────────────────────────────────
    Private Const ERROR_SUCCESS As Integer = 0
    Private Const ERROR_ALREADY_EXISTS As Integer = 183
    Private Const ERROR_CANCELLED As Integer = 1223
    Private Const ERROR_ACCESS_DENIED As Integer = 5

    Private Const WNODE_FLAG_TRACED_GUID As UInteger = &H20000UI
    Private Const EVENT_TRACE_REAL_TIME_MODE As UInteger = &H100UI
    Private Const EVENT_TRACE_CONTROL_STOP As UInteger = 1

    Private Const PROCESS_TRACE_MODE_REAL_TIME As UInteger = &H100UI
    Private Const PROCESS_TRACE_MODE_EVENT_RECORD As UInteger = &H10000000UI

    Private Const INVALID_PROCESSTRACE_HANDLE As ULong = &HFFFFFFFFFFFFFFFFUL

    Private Const EVENT_CONTROL_CODE_ENABLE_PROVIDER As UInteger = 1
    Private Const EVENT_CONTROL_CODE_DISABLE_PROVIDER As UInteger = 0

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

    ' EVENT_RECORD family — different (and much richer) than the classic
    ' EVENT_TRACE the NT Kernel Logger consumer uses.  ETW routes the
    ' EventRecordCallback here when PROCESS_TRACE_MODE_EVENT_RECORD is
    ' set on OpenTrace.
    <StructLayout(LayoutKind.Sequential)>
    Private Structure EVENT_HEADER
        Public Size As UShort
        Public HeaderType As UShort
        Public Flags As UShort
        Public EventProperty As UShort
        Public ThreadId As UInteger
        Public ProcessId As UInteger
        Public TimeStamp As Long
        Public ProviderId As Guid
        ' EVENT_DESCRIPTOR
        Public Id As UShort
        Public Version As Byte
        Public Channel As Byte
        Public Level As Byte
        Public Opcode As Byte
        Public Task As UShort
        Public Keyword As ULong
        ' TIME
        Public KernelTime As UInteger
        Public UserTime As UInteger
        Public ActivityId As Guid
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure ETW_BUFFER_CONTEXT
        Public ProcessorNumber As Byte
        Public Alignment As Byte
        Public LoggerId As UShort
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure EVENT_HEADER_EXTENDED_DATA_ITEM_PTR
        Public Ptr As IntPtr        ' EVENT_HEADER_EXTENDED_DATA_ITEM*
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure EVENT_RECORD
        Public EventHeader As EVENT_HEADER
        Public BufferContext As ETW_BUFFER_CONTEXT
        Public ExtendedDataCount As UShort
        Public UserDataLength As UShort
        Public ExtendedData As IntPtr
        Public UserData As IntPtr
        Public UserContext As IntPtr
    End Structure

    ' Real-time consumer callback signature.  Uses EVENT_RECORD*, not
    ' EVENT_TRACE* (that's the classic MOF path).
    Friend Delegate Sub EventRecordCallback(ByVal record As IntPtr)
    Friend Delegate Function BufferCallback(ByVal buf As IntPtr) As UInteger

    ' TIME_ZONE_INFORMATION filler — the layout of EVENT_TRACE_LOGFILE
    ' has to be pixel-perfect so the callback pointers land at the
    ' correct offsets.  Same struct we use in EtwPacketCapture.vb.
    <StructLayout(LayoutKind.Sequential)>
    Private Structure TIME_ZONE_INFORMATION
        Public Bias As Integer
        <MarshalAs(UnmanagedType.ByValArray, SizeConst:=64)>
        Public StandardName As Byte()
        <MarshalAs(UnmanagedType.ByValArray, SizeConst:=16)>
        Public StandardDate As Byte()
        Public StandardBias As Integer
        <MarshalAs(UnmanagedType.ByValArray, SizeConst:=64)>
        Public DaylightName As Byte()
        <MarshalAs(UnmanagedType.ByValArray, SizeConst:=16)>
        Public DaylightDate As Byte()
        Public DaylightBias As Integer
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

    <StructLayout(LayoutKind.Sequential)>
    Private Structure EVENT_TRACE_HEADER_UNUSED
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
    Private Structure EVENT_TRACE_UNUSED
        Public Header As EVENT_TRACE_HEADER_UNUSED
        Public InstanceId As UInteger
        Public ParentInstanceId As UInteger
        Public ParentGuid As Guid
        Public MofData As IntPtr
        Public MofLength As UInteger
        Public ClientContext As UInteger
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure EVENT_TRACE_LOGFILE
        Public LogFileName As IntPtr
        Public LoggerName As IntPtr
        Public CurrentTime As Long
        Public BuffersRead As UInteger
        Public LogFileMode As UInteger
        Public CurrentEvent As EVENT_TRACE_UNUSED
        Public LogfileHeader As TRACE_LOGFILE_HEADER
        Public BufferCallback As BufferCallback
        Public BufferSize As UInteger
        Public Filled As UInteger
        Public EventsLost As UInteger
        Public EventRecordCallback As EventRecordCallback
        Public IsKernelTrace As UInteger
        Public Context As IntPtr
    End Structure

    ' EnableTraceEx2 config filter — we don't use filters, but the API
    ' still wants a pointer to a valid struct (or IntPtr.Zero).  We pass
    ' zero and rely on the keyword + level.
    <StructLayout(LayoutKind.Sequential)>
    Private Structure ENABLE_TRACE_PARAMETERS
        Public Version As UInteger
        Public EnableProperty As UInteger
        Public ControlFlags As UInteger
        Public SourceId As Guid
        Public EnableFilterDesc As IntPtr
        Public FilterDescCount As UInteger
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

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Function EnableTraceEx2(traceHandle As ULong,
                                    ByRef providerId As Guid,
                                    controlCode As UInteger,
                                    level As Byte,
                                    matchAnyKeyword As ULong,
                                    matchAllKeyword As ULong,
                                    timeout As UInteger,
                                    enableParameters As IntPtr) As Integer
    End Function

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
    ' Public event surface — one struct per successfully-parsed packet.
    ' Callers marshal to their UI thread; the callback runs on our
    ' consumer thread.
    ' ─────────────────────────────────────────────────────────────────────
    Public Class RtPacket
        Public Property TimestampUtc As DateTime
        Public Property ComponentId As Integer     ' pktmon interface number
        Public Property Direction As Byte          ' 0=?, 1=in, 2=out (matches EPB opt_flags)
        Public Property OriginalLength As Integer
        Public Property PacketBytes As Byte()      ' captured (possibly truncated) frame
        Public Property LinkType As Integer = 1    ' 1 = Ethernet (default; pktmon rarely emits raw-IP)
        ' Packet-scoped counter from the pktmon metadata.  Used both as
        ' the opt_packetid we write into the PCAPNG (so Wireshark shows
        ' it) and as the dedup key for "same packet, multiple tap points"
        ' — if pktmon assigns the same id when the driver sees a packet
        ' pass through NDIS then again at TCPIP etc, dropping duplicates
        ' by this id cuts the grid volume dramatically.
        Public Property PacketId As ULong
        Public Property DropCount As UInteger      ' drops on this component since previous event
    End Class

    ' ─────────────────────────────────────────────────────────────────────
    ' Session controller
    ' ─────────────────────────────────────────────────────────────────────
    Public Class Session
        Friend _sessionHandle As ULong
        Friend _consumerHandle As ULong = INVALID_PROCESSTRACE_HANDLE
        Friend _consumerThread As Thread
        Friend _propsPtr As IntPtr
        Friend _running As Integer          ' 0/1
        Friend _onPacket As Action(Of RtPacket)
        Friend _onDiag As Action(Of String) ' optional diagnostic callback for unknown events
        Friend _log As Action(Of String)
        Friend _eventCallback As EventRecordCallback  ' pinned to survive GC
        Friend _bufferCallback As BufferCallback
        Friend _rawEventCount As Long
        Friend _parsedPacketCount As Long
        Friend _diagnosticDump As Boolean

        Public ReadOnly Property RawEventCount As Long
            Get
                Return Interlocked.Read(_rawEventCount)
            End Get
        End Property
        Public ReadOnly Property ParsedPacketCount As Long
            Get
                Return Interlocked.Read(_parsedPacketCount)
            End Get
        End Property
        Public ReadOnly Property IsRunning As Boolean
            Get
                Return Volatile.Read(_running) = 1
            End Get
        End Property

        Public Sub [Stop]()
            PktMonRealtime.StopSession(Me)
        End Sub
    End Class

    ' Start a real-time consumer for the PktMon provider.  The caller
    ' must ALSO have `pktmon start --capture` running (via PktMon.Session)
    ' — the driver only emits events while a capture is active.  It
    ' doesn't matter which process started that capture, only that one
    ' is active.
    '
    ' onPacket is invoked from the consumer thread for every successfully
    ' parsed packet.  If diagnosticDump is True, onDiag receives a
    ' formatted hex dump for every event (including ones we don't parse).
    Public Function Start(onPacket As Action(Of RtPacket),
                          Optional log As Action(Of String) = Nothing,
                          Optional onDiag As Action(Of String) = Nothing,
                          Optional diagnosticDump As Boolean = False) As Session

        Dim s As New Session With {
            ._onPacket = onPacket,
            ._log = log,
            ._onDiag = onDiag,
            ._diagnosticDump = diagnosticDump
        }

        ' Pre-stop leftover session from a previous crash.
        Try
            Dim stopProps = AllocProperties(SessionName)
            Try
                ControlTrace(0UL, SessionName, stopProps, EVENT_TRACE_CONTROL_STOP)
            Finally
                Marshal.FreeHGlobal(stopProps)
            End Try
        Catch
        End Try

        s._propsPtr = AllocProperties(SessionName)

        Dim startErr = StartTrace(s._sessionHandle, SessionName, s._propsPtr)
        If startErr <> ERROR_SUCCESS Then
            Marshal.FreeHGlobal(s._propsPtr)
            s._propsPtr = IntPtr.Zero
            Throw New Win32Exception(startErr,
                $"PktMonRealtime StartTrace failed: {ErrorText(startErr)}")
        End If

        Dim providerGuid = PktMonProviderGuid
        ' MatchAnyKeyword = all-ones  → deliver events with ANY keyword set
        ' MatchAllKeyword = 0         → don't require a specific combination
        '                               (all-ones here would be an AND mask
        '                               and would filter out every event)
        Dim enableErr = EnableTraceEx2(s._sessionHandle, providerGuid,
                                       EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                                       TRACE_LEVEL_VERBOSE,
                                       AllKeywords, 0UL,
                                       0UI, IntPtr.Zero)
        If enableErr <> ERROR_SUCCESS Then
            AppUtils.DebugLog("PktMon", $"EnableTraceEx2 failed: {ErrorText(enableErr)}", log)
            StopSession(s)
            Throw New Win32Exception(enableErr, $"EnableTraceEx2 failed: {ErrorText(enableErr)}")
        End If

        ' Pin the delegates so ETW can call them across the boundary
        ' without a GC-relocated stub tripping us up.
        s._eventCallback = Sub(recPtr As IntPtr) OnEventRecord(s, recPtr)
        s._bufferCallback = Function(bufPtr As IntPtr) 1UI

        Volatile.Write(s._running, 1)

        s._consumerThread = New Thread(Sub() ConsumerLoop(s)) With {
            .IsBackground = True,
            .Name = "PktMonRealtime consumer"
        }
        s._consumerThread.Start()

        Return s
    End Function

    Public Sub StopSession(s As Session)
        If s Is Nothing Then Return
        If Interlocked.Exchange(s._running, 0) = 0 Then Return

        ' Disable the provider first so no more events queue while we
        ' tear the session down.
        Try
            Dim g = PktMonProviderGuid
            EnableTraceEx2(s._sessionHandle, g,
                           EVENT_CONTROL_CODE_DISABLE_PROVIDER,
                           0, 0UL, 0UL, 0UI, IntPtr.Zero)
        Catch
        End Try

        Try
            Dim stopProps = AllocProperties(SessionName)
            Try
                ControlTrace(0UL, SessionName, stopProps, EVENT_TRACE_CONTROL_STOP)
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

    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' Internals
    ' ─────────────────────────────────────────────────────────────────────
    Private Function PropertiesBufferSize(name As String) As Integer
        Return Marshal.SizeOf(GetType(EVENT_TRACE_PROPERTIES)) + (name.Length + 1) * 2
    End Function

    Private Function AllocProperties(name As String) As IntPtr
        Dim size As Integer = PropertiesBufferSize(name)
        Dim p = Marshal.AllocHGlobal(size)
        For i As Integer = 0 To size - 1
            Marshal.WriteByte(p, i, 0)
        Next

        Dim props As New EVENT_TRACE_PROPERTIES
        props.Wnode.BufferSize = CUInt(size)
        props.Wnode.Guid = Guid.NewGuid()               ' any unique GUID; not looked up
        ' ClientContext:
        '   1 = QPC       — highest resolution, but EventHeader.TimeStamp
        '                   becomes a raw performance-counter value that
        '                   the consumer must convert with PerfFreq/BootTime
        '                   from the logfile header.  Not worth the code.
        '   2 = SystemTime — 100ns ticks since 1601 (FILETIME).  Slightly
        '                   coarser (~15 ms on the tick interrupt) BUT
        '                   DateTime.FromFileTimeUtc converts it directly.
        ' We pick 2 so the callback gets a real DateTime without extra math.
        props.Wnode.ClientContext = 2UI
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE
        ' 64 KB buffers, 20 of them — pktmon can burst under load and the
        ' default (4 buffers) drops events under moderate WiFi noise.
        props.BufferSize = 64UI
        props.MinimumBuffers = 20UI
        props.MaximumBuffers = 40UI
        props.FlushTimer = 1UI                          ' 1s max buffer age
        props.LoggerNameOffset = CUInt(Marshal.SizeOf(GetType(EVENT_TRACE_PROPERTIES)))

        Marshal.StructureToPtr(props, p, False)
        Return p
    End Function

    Private Sub ConsumerLoop(s As Session)
        Try
            Dim logfile As New EVENT_TRACE_LOGFILE
            logfile.LoggerName = Marshal.StringToHGlobalUni(SessionName)
            ' PROCESS_TRACE_MODE_EVENT_RECORD asks for the manifest-aware
            ' callback (EVENT_RECORD*) instead of the classic MOF one.
            logfile.LogFileMode = PROCESS_TRACE_MODE_REAL_TIME Or PROCESS_TRACE_MODE_EVENT_RECORD
            logfile.EventRecordCallback = s._eventCallback
            logfile.BufferCallback = s._bufferCallback

            Try
                s._consumerHandle = OpenTrace(logfile)
                If s._consumerHandle = INVALID_PROCESSTRACE_HANDLE Then
                    AppUtils.DebugLog("PktMon", $"OpenTrace failed: {ErrorText(Marshal.GetLastWin32Error())}", s._log)
                    Return
                End If

                Dim handleArr As ULong() = {s._consumerHandle}
                Dim rc = ProcessTrace(handleArr, 1UI, IntPtr.Zero, IntPtr.Zero)
                If rc <> ERROR_SUCCESS AndAlso rc <> ERROR_CANCELLED Then
                    AppUtils.DebugLog("PktMon", $"ProcessTrace returned {ErrorText(rc)}", s._log)
                End If
            Finally
                If logfile.LoggerName <> IntPtr.Zero Then Marshal.FreeHGlobal(logfile.LoggerName)
            End Try
        Catch ex As Exception
            AppUtils.DebugLog("PktMon", $"ConsumerLoop crashed: {ex.GetType().Name}: {ex.Message}", s._log)
        End Try
    End Sub

    ' Event dispatch.  For each arriving EVENT_RECORD we:
    '   * bump raw counter
    '   * skip if the provider guid doesn't match (belt-and-braces)
    '   * copy UserData to managed memory
    '   * try TryParsePacketEvent — if it succeeds, hand a RtPacket to the caller
    '   * on diagnostic mode, dump every event including unparsed ones
    Private Sub OnEventRecord(s As Session, recPtr As IntPtr)
        Try
            Interlocked.Increment(s._rawEventCount)
            Dim rec = Marshal.PtrToStructure(Of EVENT_RECORD)(recPtr)
            If rec.EventHeader.ProviderId <> PktMonProviderGuid Then Return

            Dim udLen As Integer = rec.UserDataLength
            Dim ud As Byte() = Array.Empty(Of Byte)()
            If udLen > 0 AndAlso rec.UserData <> IntPtr.Zero Then
                ReDim ud(udLen - 1)
                Marshal.Copy(rec.UserData, ud, 0, udLen)
            End If

            Dim tsUtc = DateTime.FromFileTimeUtc(rec.EventHeader.TimeStamp)
            Dim pkt = TryParsePacketEvent(rec.EventHeader.Id, ud, tsUtc)
            If pkt IsNot Nothing Then
                Interlocked.Increment(s._parsedPacketCount)
                Try
                    s._onPacket?.Invoke(pkt)
                Catch
                End Try
            End If

            If s._diagnosticDump Then
                Dim line = $"evt id={rec.EventHeader.Id} v={rec.EventHeader.Version} " &
                           $"op={rec.EventHeader.Opcode} kw=0x{rec.EventHeader.Keyword:X} " &
                           $"udlen={udLen} parsed={If(pkt IsNot Nothing, "Y", "N")}" &
                           $"{Environment.NewLine}  {HexPreview(ud, 96)}"
                Try
                    If s._onDiag IsNot Nothing Then
                        s._onDiag(line)
                    Else
                        s._log?.Invoke("pktmon-rt: " & line)
                    End If
                Catch
                End Try
            End If
        Catch
            ' Callbacks must not throw across the ETW boundary.
        End Try
    End Sub

    ' Payload parser for PktMon packet-capture events.
    '
    ' Empirically verified against Win11 23H2 (pktmon 10.0.22621+, WiFi
    ' NIC).  Event id 160 with keyword 0x10 carries the full payload:
    '
    '   +0   u32 packet counter (session-scoped)
    '   +4   u16 pad
    '   +6   u16 ComponentId (pktmon interface number)
    '   +8   u32 endpoint id
    '   +12  u16 edge id
    '   +14  u16 filter id
    '   +16  u32 (unclear)
    '   +20  u32 drop count
    '   +24  u32 (unclear)
    '   +28  u16 pad
    '   +30  u16 CapturedLength   ← header size 34 confirmed: udlen - 34 == this
    '   +32  u16 OriginalLength
    '   +34+ raw frame bytes
    '
    ' Other event ids on this provider are metadata-only and don't carry
    ' packet payload — 120 (kw 0x4) is a flow-endpoint marker, 180 (kw
    ' 0x8) is a truncated packet notification.  We drop them.
    '
    ' Frame link-layer depends on which pktmon component was tapped.
    ' Physical Ethernet NICs emit Ethernet II directly; WiFi NICs emit
    ' 802.11 + LLC/SNAP.  NormalizeToEthernet below detects the SNAP
    ' pattern and unwraps to fake Ethernet II so PacketDissect (which
    ' only knows Ethernet II) works uniformly and the written PCAPNG
    ' opens cleanly in Wireshark.
    Private Const PACKET_EVENT_ID As Integer = 160
    Private Const HEADER_LEN As Integer = 34

    Private Function TryParsePacketEvent(eventId As Integer,
                                         ud As Byte(),
                                         tsUtc As DateTime) As RtPacket
        If eventId <> PACKET_EVENT_ID Then Return Nothing
        If ud Is Nothing OrElse ud.Length <= HEADER_LEN Then Return Nothing

        Try
            ' offset 0 (u32): pktmon-assigned packet id.  In etl2pcap
            ' output this becomes EPB opt_packetid — the driver assigns
            ' the same value when a packet is observed at multiple
            ' components (NIC → NDIS filter → TCPIP), so it's the natural
            ' dedup key.  Empirically only the low 32 bits are used.
            Dim packetId As ULong = ReadU32Le(ud, 0)
            Dim compId As Integer = ReadU16Le(ud, 6)
            ' offset 20 (u32): drop count on this component since the
            ' previous event on it.  Zero in all clean-run samples we
            ' have; if it's wrong once we see real drops, it's a 4-byte
            ' offset adjustment.
            Dim dropCount As UInteger = ReadU32Le(ud, 20)
            Dim capLen As Integer = ReadU16Le(ud, 30)
            Dim origLen As Integer = ReadU16Le(ud, 32)

            If capLen <= 0 OrElse capLen > 65535 Then Return Nothing
            If HEADER_LEN + capLen > ud.Length Then Return Nothing

            Dim rawFrame(capLen - 1) As Byte
            Buffer.BlockCopy(ud, HEADER_LEN, rawFrame, 0, capLen)

            Dim direction As Byte = 0
            Dim frame = NormalizeToEthernet(rawFrame, direction)

            ' We rewrite everything to Ethernet II, so LinkType is
            ' always 1 in the PCAPNG we produce.  OriginalLength is
            ' updated to the normalized length (Wireshark's "on wire"
            ' size would be wrong for the wifi-tapped frames otherwise).
            Return New RtPacket With {
                .TimestampUtc = tsUtc,
                .ComponentId = compId,
                .Direction = direction,
                .OriginalLength = frame.Length,
                .PacketBytes = frame,
                .LinkType = 1,
                .PacketId = packetId,
                .DropCount = dropCount
            }
        Catch
            Return Nothing
        End Try
    End Function

    ' If frame is 802.11 Data + LLC/SNAP, rewrite to Ethernet II so the
    ' downstream dissector doesn't have to know 802.11.  Anything else
    ' (already-Ethernet II, mgmt/ctrl frames, unrecognized encapsulation)
    ' is returned unchanged.
    '
    ' 802.11 Data header (typical, no QoS, no 4-addr WDS):
    '   FC(2) Dur(2) A1(6) A2(6) A3(6) SeqCtl(2)  = 24 bytes
    ' followed by LLC+SNAP+EtherType (8 bytes: AA AA 03 00 00 00 TT TT).
    '
    ' MAC-address role by ToDS/FromDS bits (802.11-2020 Table 9-30):
    '           ToDS=0 FromDS=0   DA=A1  SA=A2   (IBSS/ad-hoc)
    '           ToDS=1 FromDS=0   DA=A3  SA=A2   (STA → AP)
    '           ToDS=0 FromDS=1   DA=A1  SA=A3   (AP → STA)
    '           ToDS=1 FromDS=1   DA=A3  SA=A4   (WDS, 4-addr)
    Private Function NormalizeToEthernet(frame As Byte(), ByRef direction As Byte) As Byte()
        If frame.Length < 14 Then Return frame

        ' Fast-path: already Ethernet II if byte 12/13 is a known EtherType.
        Dim et = (CInt(frame(12)) << 8) Or frame(13)
        Select Case et
            Case &H800, &H86DD, &H806, &H8100, &H88CC
                Return frame
        End Select

        ' 802.11 frame control byte 0: bits 2-3 = type.  Data = 2.
        Dim fc0 As Integer = frame(0)
        Dim fc1 As Integer = frame(1)
        Dim ftype = (fc0 >> 2) And 3
        If ftype <> 2 Then Return frame

        Dim toDs = (fc1 And 1) <> 0
        Dim fromDs = (fc1 And 2) <> 0
        Dim subtype = (fc0 >> 4) And &HF

        Dim hdrLen As Integer = 24
        If toDs AndAlso fromDs Then hdrLen = 30                    ' 4-address WDS
        If (subtype And 8) <> 0 Then hdrLen += 2                   ' QoS Data adds QoS Control

        If frame.Length < hdrLen + 8 Then Return frame

        ' LLC 0xAA 0xAA 0x03 + SNAP OUI 0x00 0x00 0x00 + EtherType.
        If frame(hdrLen) <> &HAA OrElse frame(hdrLen + 1) <> &HAA OrElse
           frame(hdrLen + 2) <> 3 OrElse
           frame(hdrLen + 3) <> 0 OrElse frame(hdrLen + 4) <> 0 OrElse frame(hdrLen + 5) <> 0 Then
            Return frame
        End If

        Dim payloadStart = hdrLen + 8
        Dim payloadLen = frame.Length - payloadStart
        If payloadLen < 0 Then Return frame

        Const A1_OFF As Integer = 4
        Const A2_OFF As Integer = 10
        Const A3_OFF As Integer = 16
        Const A4_OFF As Integer = 24
        Dim daOff, saOff As Integer
        If toDs AndAlso fromDs Then
            daOff = A3_OFF : saOff = A4_OFF
        ElseIf toDs Then
            daOff = A3_OFF : saOff = A2_OFF
        ElseIf fromDs Then
            daOff = A1_OFF : saOff = A3_OFF
        Else
            daOff = A1_OFF : saOff = A2_OFF
        End If

        ' ToDS = station → AP → outbound; FromDS = AP → station → inbound.
        direction = If(toDs, CByte(2), If(fromDs, CByte(1), CByte(0)))

        Dim eth(14 + payloadLen - 1) As Byte
        Buffer.BlockCopy(frame, daOff, eth, 0, 6)
        Buffer.BlockCopy(frame, saOff, eth, 6, 6)
        eth(12) = frame(hdrLen + 6)                                 ' EtherType hi
        eth(13) = frame(hdrLen + 7)                                 ' EtherType lo
        Buffer.BlockCopy(frame, payloadStart, eth, 14, payloadLen)
        Return eth
    End Function

    Private Function ReadU16Le(b As Byte(), off As Integer) As Integer
        Return (CInt(b(off + 1)) << 8) Or b(off)
    End Function

    Private Function ReadU32Le(b As Byte(), off As Integer) As UInteger
        Return (CUInt(b(off + 3)) << 24) Or (CUInt(b(off + 2)) << 16) Or
               (CUInt(b(off + 1)) << 8) Or b(off)
    End Function

    Private Function HexPreview(b As Byte(), max As Integer) As String
        If b Is Nothing OrElse b.Length = 0 Then Return "(empty)"
        Dim n = Math.Min(b.Length, max)
        Dim sb As New StringBuilder(n * 3)
        For i = 0 To n - 1
            sb.AppendFormat("{0:X2} ", b(i))
        Next
        If b.Length > n Then sb.Append("…")
        Return sb.ToString()
    End Function

    Private Function ErrorText(code As Integer) As String
        Select Case code
            Case ERROR_SUCCESS : Return "OK"
            Case ERROR_ALREADY_EXISTS : Return "session already exists (183)"
            Case ERROR_ACCESS_DENIED : Return "access denied — run as Administrator (5)"
            Case ERROR_CANCELLED : Return "cancelled (1223)"
            Case Else : Return $"error {code}"
        End Select
    End Function

End Module
