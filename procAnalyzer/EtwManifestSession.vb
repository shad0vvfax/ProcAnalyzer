Option Strict Off
Option Infer On

Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Threading

' Manifest-ETW plumbing for the Provider Explorer.
'
' This is a separate module from EtwPacketCapture on purpose.  That
' module is a classic ETW consumer locked to the NT Kernel Logger, with
' fixed MOF event structs decoded by hand.  Manifest ETW is a different
' animal:
'   • Providers are registered per-GUID in the WEVT / manifest system,
'     not baked into the kernel.  We ask TDH for the list.
'   • Providers are enabled per-session via EnableTraceEx2 — you pick
'     the GUID, keywords, and level, and Windows plumbs the events into
'     your private session.
'   • Events land as EVENT_RECORDs with schema-driven payloads.  TDH's
'     TdhGetEventInformation returns a TRACE_EVENT_INFO describing the
'     property layout; TdhFormatProperty decodes each field.
'
' Enumeration (this phase) uses a well-supported single call:
' TdhEnumerateProviders.  Keyword/level names live behind
' TdhEnumerateProviderFieldInformation and are queried lazily per
' provider — otherwise a fresh scan does ~2 * N_providers TDH calls
' up front (2000+ on a modern Win11 machine).
Public Module EtwManifestSession

    ' ── TDH return codes ────────────────────────────────────────────
    Private Const ERROR_SUCCESS As Integer = 0
    Private Const ERROR_INSUFFICIENT_BUFFER As Integer = 122
    Private Const ERROR_NOT_FOUND As Integer = 1168

    ' ── Provider enumeration structs (tdh.h) ────────────────────────
    <StructLayout(LayoutKind.Sequential)>
    Private Structure PROVIDER_ENUMERATION_INFO
        Public NumberOfProviders As UInteger
        Public Reserved As UInteger
        ' Followed by TRACE_PROVIDER_INFO[NumberOfProviders]
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure TRACE_PROVIDER_INFO
        Public ProviderGuid As Guid
        Public SchemaSource As UInteger   ' 0 = XML manifest, 1 = MOF (WMI)
        Public ProviderNameOffset As UInteger
    End Structure

    ' EVENT_FIELD_TYPE for TdhEnumerateProviderFieldInformation
    Private Const EventKeywordInformation As Integer = 0
    Private Const EventLevelInformation As Integer = 1
    Private Const EventChannelInformation As Integer = 2
    Private Const EventTaskInformation As Integer = 3
    Private Const EventOpcodeInformation As Integer = 4

    <StructLayout(LayoutKind.Sequential)>
    Private Structure PROVIDER_FIELD_INFOARRAY
        Public NumberOfElements As UInteger
        Public FieldType As UInteger
        ' Followed by PROVIDER_FIELD_INFO[NumberOfElements]
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure PROVIDER_FIELD_INFO
        Public NameOffset As UInteger
        Public DescriptionOffset As UInteger
        Public Value As ULong
    End Structure

    ' ── TDH P/Invokes ───────────────────────────────────────────────
    <DllImport("tdh.dll")>
    Private Function TdhEnumerateProviders(pBuffer As IntPtr, ByRef pBufferSize As UInteger) As Integer
    End Function

    <DllImport("tdh.dll")>
    Private Function TdhEnumerateProviderFieldInformation(ByRef pGuid As Guid,
                                                          EventFieldType As Integer,
                                                          pBuffer As IntPtr,
                                                          ByRef pBufferSize As UInteger) As Integer
    End Function

    ' ── Public shapes ───────────────────────────────────────────────

    Public Class ProviderInfo
        Public Property Name As String = ""
        Public Property ProviderGuid As Guid
        ' True → provider is registered via classic MOF/WMI (kernel
        ' event tracing, wmiquery.dll, older third-party providers).
        ' False → registered via an XML manifest (all modern
        ' Microsoft-Windows-* providers, .NET Runtime, etc).  MOF
        ' providers accept EnableTraceEx2 too, but the payload
        ' decoding path is different (no TDH manifest schema).
        Public Property IsMof As Boolean
    End Class

    Public Class FieldEntry
        Public Property Name As String = ""
        Public Property Description As String = ""
        ' Keyword: bit mask (a single bit per keyword).
        ' Level:   log level (1=Critical..5=Verbose).
        ' Task / Opcode: numeric ID.
        Public Property Value As ULong
    End Class

    ' Enumerate every ETW provider registered on the system.  Fast — a
    ' single TDH call regardless of provider count.  Sorted by name so
    ' the UI can bind directly without a second sort pass.
    Public Function EnumerateProviders() As List(Of ProviderInfo)
        Dim result As New List(Of ProviderInfo)

        ' Two-call idiom: NULL / 0 → ERROR_INSUFFICIENT_BUFFER + size,
        ' then alloc and call again.  size can grow between the two
        ' calls (a provider registering mid-enumeration), so we retry
        ' a small number of times before giving up.
        Dim needed As UInteger = 0UI
        Dim status = TdhEnumerateProviders(IntPtr.Zero, needed)
        If status <> ERROR_INSUFFICIENT_BUFFER OrElse needed = 0UI Then
            AppUtils.Log("ETW", $"TdhEnumerateProviders probe returned {status} / needed={needed}.")
            Return result
        End If

        Dim buf As IntPtr = IntPtr.Zero
        Try
            For attempt As Integer = 0 To 3
                buf = Marshal.AllocHGlobal(CInt(needed))
                status = TdhEnumerateProviders(buf, needed)
                If status = ERROR_SUCCESS Then Exit For
                Marshal.FreeHGlobal(buf)
                buf = IntPtr.Zero
                If status <> ERROR_INSUFFICIENT_BUFFER Then
                    AppUtils.Log("ETW", $"TdhEnumerateProviders failed with 0x{status:X8}.")
                    Return result
                End If
                ' needed was updated by the second call — loop with the
                ' new size.
            Next
            If buf = IntPtr.Zero Then Return result

            Dim header = Marshal.PtrToStructure(Of PROVIDER_ENUMERATION_INFO)(buf)
            Dim tpiSize = Marshal.SizeOf(Of TRACE_PROVIDER_INFO)()
            Dim baseOffset = Marshal.SizeOf(Of PROVIDER_ENUMERATION_INFO)()

            For i As Integer = 0 To CInt(header.NumberOfProviders) - 1
                Dim entryPtr = IntPtr.Add(buf, baseOffset + i * tpiSize)
                Dim tpi = Marshal.PtrToStructure(Of TRACE_PROVIDER_INFO)(entryPtr)
                Dim name As String = ""
                If tpi.ProviderNameOffset <> 0UI Then
                    name = If(Marshal.PtrToStringUni(IntPtr.Add(buf, CInt(tpi.ProviderNameOffset))), "")
                End If
                result.Add(New ProviderInfo With {
                    .Name = If(String.IsNullOrEmpty(name), $"<unnamed {tpi.ProviderGuid:B}>", name),
                    .ProviderGuid = tpi.ProviderGuid,
                    .IsMof = (tpi.SchemaSource = 1UI)
                })
            Next
        Finally
            If buf <> IntPtr.Zero Then Marshal.FreeHGlobal(buf)
        End Try

        result.Sort(Function(a, b) StringComparer.OrdinalIgnoreCase.Compare(a.Name, b.Name))
        Return result
    End Function

    ' Enumerate keywords or levels for a specific provider.  Lazy —
    ' called by the UI when the operator drills into a provider.
    ' fieldType is one of the EventXxxInformation constants above; the
    ' two callers care about Keyword (0) and Level (1).  Returns an
    ' empty list for providers with no defined fields of that type
    ' (very common for MOF providers, which report their events
    ' through classic ETW rather than manifest).
    Public Function EnumerateProviderFields(providerGuid As Guid, fieldType As Integer) As List(Of FieldEntry)
        Dim result As New List(Of FieldEntry)

        Dim guid As Guid = providerGuid
        Dim needed As UInteger = 0UI
        Dim status = TdhEnumerateProviderFieldInformation(guid, fieldType, IntPtr.Zero, needed)
        If status = ERROR_NOT_FOUND Then Return result
        If status <> ERROR_INSUFFICIENT_BUFFER OrElse needed = 0UI Then Return result

        Dim buf As IntPtr = IntPtr.Zero
        Try
            buf = Marshal.AllocHGlobal(CInt(needed))
            status = TdhEnumerateProviderFieldInformation(guid, fieldType, buf, needed)
            If status <> ERROR_SUCCESS Then Return result

            Dim header = Marshal.PtrToStructure(Of PROVIDER_FIELD_INFOARRAY)(buf)
            Dim entrySize = Marshal.SizeOf(Of PROVIDER_FIELD_INFO)()
            Dim baseOffset = Marshal.SizeOf(Of PROVIDER_FIELD_INFOARRAY)()

            For i As Integer = 0 To CInt(header.NumberOfElements) - 1
                Dim entryPtr = IntPtr.Add(buf, baseOffset + i * entrySize)
                Dim fi = Marshal.PtrToStructure(Of PROVIDER_FIELD_INFO)(entryPtr)
                Dim name As String = ""
                Dim desc As String = ""
                If fi.NameOffset <> 0UI Then
                    name = If(Marshal.PtrToStringUni(IntPtr.Add(buf, CInt(fi.NameOffset))), "")
                End If
                If fi.DescriptionOffset <> 0UI Then
                    desc = If(Marshal.PtrToStringUni(IntPtr.Add(buf, CInt(fi.DescriptionOffset))), "")
                End If
                result.Add(New FieldEntry With {.Name = name, .Description = desc, .Value = fi.Value})
            Next
        Finally
            If buf <> IntPtr.Zero Then Marshal.FreeHGlobal(buf)
        End Try

        Return result
    End Function

    Public Function EnumerateKeywords(providerGuid As Guid) As List(Of FieldEntry)
        Return EnumerateProviderFields(providerGuid, EventKeywordInformation)
    End Function

    Public Function EnumerateLevels(providerGuid As Guid) As List(Of FieldEntry)
        Return EnumerateProviderFields(providerGuid, EventLevelInformation)
    End Function

    ' ── Trace session structs (advapi32 / evntrace.h) ───────────────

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

    ' EVENT_TRACE_PROPERTIES followed by the WCHAR logger name (offset
    ' = sizeof(struct)) and optional log file name.  Total buffer size
    ' goes into Wnode.BufferSize.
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

    ' EVENT_HEADER / EVENT_DESCRIPTOR — laid out to match the C header
    ' so ETW writes into the right offsets when it hands us a record.
    <StructLayout(LayoutKind.Sequential)>
    Public Structure EVENT_DESCRIPTOR
        Public Id As UShort
        Public Version As Byte
        Public Channel As Byte
        Public Level As Byte
        Public Opcode As Byte
        Public Task As UShort
        Public Keyword As ULong
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Public Structure EVENT_HEADER
        Public Size As UShort
        Public HeaderType As UShort
        Public Flags As UShort
        Public EventProperty As UShort
        Public ThreadId As UInteger
        Public ProcessId As UInteger
        Public TimeStamp As Long
        Public ProviderId As Guid
        Public EventDescriptor As EVENT_DESCRIPTOR
        Public ProcessorTime As ULong    ' union: KernelTime + UserTime
        Public ActivityId As Guid
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Public Structure ETW_BUFFER_CONTEXT
        Public ProcessorIndex As UShort   ' union w/ ProcessorNumber + Alignment
        Public LoggerId As UShort
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Public Structure EVENT_RECORD
        Public EventHeader As EVENT_HEADER
        Public BufferContext As ETW_BUFFER_CONTEXT
        Public ExtendedDataCount As UShort
        Public UserDataLength As UShort
        Public ExtendedData As IntPtr
        Public UserData As IntPtr
        Public UserContext As IntPtr
    End Structure

    ' EVENT_TRACE_LOGFILE — pre-cursor for OpenTrace.  We only need to
    ' populate LoggerName (real-time session name) + ProcessTraceMode
    ' (LogFileMode union field) + the two callback fields.  The rest
    ' ETW writes to on its own; TIME_ZONE_INFORMATION inside must have
    ' the right size or the callback offsets shift.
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

    ' We use EVENT_TRACE (classic) as a dummy inline to preserve the
    ' offset of the callbacks; ETW doesn't fill it when
    ' PROCESS_TRACE_MODE_EVENT_RECORD is set.
    <StructLayout(LayoutKind.Sequential)>
    Private Structure EVENT_TRACE_HEADER_CLASSIC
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
    Private Structure EVENT_TRACE_CLASSIC
        Public Header As EVENT_TRACE_HEADER_CLASSIC
        Public InstanceId As UInteger
        Public ParentInstanceId As UInteger
        Public ParentGuid As Guid
        Public MofData As IntPtr
        Public MofLength As UInteger
        Public ClientContext As UInteger
    End Structure

    Friend Delegate Sub EventRecordCallback(ByVal record As IntPtr)
    Friend Delegate Function BufferCallback(ByVal buf As IntPtr) As UInteger

    <StructLayout(LayoutKind.Sequential)>
    Private Structure EVENT_TRACE_LOGFILE
        Public LogFileName As IntPtr
        Public LoggerName As IntPtr
        Public CurrentTime As Long
        Public BuffersRead As UInteger
        Public LogFileMode As UInteger              ' union: ProcessTraceMode
        Public CurrentEvent As EVENT_TRACE_CLASSIC
        Public LogfileHeader As TRACE_LOGFILE_HEADER
        Public BufferCallback As BufferCallback
        Public BufferSize As UInteger
        Public Filled As UInteger
        Public EventsLost As UInteger
        Public EventCallback As EventRecordCallback  ' when PROCESS_TRACE_MODE_EVENT_RECORD, EVENT_RECORD*
        Public IsKernelTrace As UInteger
        Public Context As IntPtr
    End Structure

    ' ── Session P/Invokes ───────────────────────────────────────────

    Private Const WNODE_FLAG_TRACED_GUID As UInteger = &H20000UI
    Private Const EVENT_TRACE_REAL_TIME_MODE As UInteger = &H100UI
    Private Const PROCESS_TRACE_MODE_REAL_TIME As UInteger = &H100UI
    Private Const PROCESS_TRACE_MODE_EVENT_RECORD As UInteger = &H10000000UI
    Private Const INVALID_PROCESSTRACE_HANDLE As ULong = &HFFFFFFFFFFFFFFFFUL
    Private Const EVENT_TRACE_CONTROL_STOP As UInteger = 1
    Private Const EVENT_CONTROL_CODE_ENABLE_PROVIDER As UInteger = 1
    Private Const EVENT_CONTROL_CODE_DISABLE_PROVIDER As UInteger = 0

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

    ' ── Public event shape ─────────────────────────────────────────

    ' The "raw arrival" ETW callback fires from a thread-pool thread
    ' owned by ProcessTrace.  Consumers may not touch UI from here and
    ' must NOT retain RecordPointer after the callback returns — ETW
    ' reuses the buffer for the next event.
    Public Class EventArrival
        Public Property Timestamp As DateTime
        Public Property ProviderGuid As Guid
        Public Property ProviderName As String = ""
        Public Property EventId As UShort
        Public Property Level As Byte
        Public Property Opcode As Byte
        Public Property Task As UShort
        Public Property Keyword As ULong
        Public Property ProcessId As UInteger
        Public Property ThreadId As UInteger
        ' Formatted "name=value name=value …" summary of the event's
        ' top-level properties.  Empty when TDH had no schema for the
        ' event (undocumented provider) or decoding failed on every
        ' property.
        Public Property Message As String = ""
    End Class

    ' ── TraceSession ────────────────────────────────────────────────

    Public Class TraceSession
        Friend _sessionHandle As ULong
        Friend _consumerHandle As ULong = INVALID_PROCESSTRACE_HANDLE
        Friend _consumerThread As Thread
        Friend _propsPtr As IntPtr
        Friend _propsSize As Integer
        Friend _running As Integer   ' 0/1
        Friend _sessionName As String = ""
        Friend _enabledProviders As New List(Of Guid)
        Friend _onArrival As Action(Of EventArrival)
        Friend _log As Action(Of String)
        Friend _eventCallback As EventRecordCallback   ' pinned for GC
        Friend _bufferCallback As BufferCallback

        Public ReadOnly Property IsRunning As Boolean
            Get
                Return Volatile.Read(_running) = 1
            End Get
        End Property

        Public ReadOnly Property SessionName As String
            Get
                Return _sessionName
            End Get
        End Property

        Public Sub [Stop]()
            EtwManifestSession.StopSession(Me)
        End Sub
    End Class

    ' Start a real-time private session, enable each provider with
    ' the requested level + keyword mask, and spin up the consumer
    ' thread.  Session name is randomised so multiple explorers can
    ' run concurrently without colliding on the (unique-per-name)
    ' logger table.  Requires admin — StartTrace will return
    ' ERROR_ACCESS_DENIED otherwise.
    Public Function StartSession(providers As IEnumerable(Of Guid),
                                 level As Byte,
                                 matchAnyKeyword As ULong,
                                 onArrival As Action(Of EventArrival),
                                 Optional log As Action(Of String) = Nothing) As TraceSession
        Dim s As New TraceSession With {
            ._onArrival = onArrival,
            ._log = log,
            ._sessionName = $"ProcAnalyzer_ETW_{Guid.NewGuid():N}".Substring(0, 40)
        }

        s._propsPtr = AllocProperties(s._sessionName, s._propsSize)

        Dim startErr As Integer = StartTrace(s._sessionHandle, s._sessionName, s._propsPtr)
        If startErr <> ERROR_SUCCESS Then
            Marshal.FreeHGlobal(s._propsPtr)
            s._propsPtr = IntPtr.Zero
            AppUtils.DebugLog("ETW", $"StartTrace failed: 0x{startErr:X8}", log)
            Throw New System.ComponentModel.Win32Exception(startErr,
                $"StartTrace failed for '{s._sessionName}' (Win32 err 0x{startErr:X8}).  Admin required.")
        End If

        For Each g In providers
            Dim guid As Guid = g
            Dim rc = EnableTraceEx2(s._sessionHandle, guid, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                                     level, matchAnyKeyword, 0UL, 0UI, IntPtr.Zero)
            If rc = ERROR_SUCCESS Then
                s._enabledProviders.Add(g)
            Else
                AppUtils.DebugLog("ETW", $"EnableTraceEx2({g:B}) failed 0x{rc:X8}", log)
            End If
        Next

        s._eventCallback = Sub(recPtr As IntPtr) OnEventRecord(s, recPtr)
        ' Buffer callback returning TRUE (1) tells ETW to keep going;
        ' returning 0 would stop the trace prematurely.
        s._bufferCallback = Function(bufPtr As IntPtr) 1UI

        Volatile.Write(s._running, 1)

        s._consumerThread = New Thread(Sub() ConsumerLoop(s)) With {
            .IsBackground = True,
            .Name = "EtwManifestSession consumer"
        }
        s._consumerThread.Start()

        AppUtils.DebugLog("ETW", $"session '{s._sessionName}' started with {s._enabledProviders.Count} provider(s).", log)
        Return s
    End Function

    ' Re-enable a provider on an already-running session with a new mask.
    ' EnableTraceEx2 for a provider that's already been enabled on this
    ' session replaces its (level, keyword) filter without re-registering,
    ' so callers can start the session with a union mask and then narrow
    ' each provider individually.  Throws a Win32Exception on failure.
    Public Sub EnableProvider(s As TraceSession, providerGuid As Guid, level As Byte, matchAnyKeyword As ULong)
        If s Is Nothing Then Throw New ArgumentNullException(NameOf(s))
        Dim guid As Guid = providerGuid
        Dim rc = EnableTraceEx2(s._sessionHandle, guid, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                                 level, matchAnyKeyword, 0UL, 0UI, IntPtr.Zero)
        If rc <> ERROR_SUCCESS Then
            Throw New System.ComponentModel.Win32Exception(rc,
                $"EnableTraceEx2({providerGuid:B}) failed (Win32 err 0x{rc:X8}).")
        End If
        If Not s._enabledProviders.Contains(providerGuid) Then
            s._enabledProviders.Add(providerGuid)
        End If
    End Sub

    Public Sub StopSession(s As TraceSession)
        If s Is Nothing Then Return
        If Interlocked.Exchange(s._running, 0) = 0 Then Return

        ' Disable each provider before stopping the session — polite
        ' behaviour (some providers keep per-session state that
        ' EnableTraceEx2(DISABLE) will flush).  Failures are logged
        ' but don't block the stop.
        For Each g In s._enabledProviders
            Dim guid As Guid = g
            Try
                EnableTraceEx2(s._sessionHandle, guid, EVENT_CONTROL_CODE_DISABLE_PROVIDER,
                                0, 0UL, 0UL, 0UI, IntPtr.Zero)
            Catch
            End Try
        Next
        s._enabledProviders.Clear()

        Try
            Dim stopProps = AllocProperties(s._sessionName, 0)
            Try
                ControlTrace(0UL, s._sessionName, stopProps, EVENT_TRACE_CONTROL_STOP)
            Finally
                Marshal.FreeHGlobal(stopProps)
            End Try
        Catch
        End Try

        If s._consumerHandle <> INVALID_PROCESSTRACE_HANDLE Then
            Try
                CloseTrace(s._consumerHandle)
            Catch
            End Try
            s._consumerHandle = INVALID_PROCESSTRACE_HANDLE
        End If

        Try
            If s._consumerThread IsNot Nothing Then s._consumerThread.Join(2000)
        Catch
        End Try

        If s._propsPtr <> IntPtr.Zero Then
            Marshal.FreeHGlobal(s._propsPtr)
            s._propsPtr = IntPtr.Zero
        End If

        AppUtils.DebugLog("ETW", $"session '{s._sessionName}' stopped.", s._log)
    End Sub

    ' EVENT_TRACE_PROPERTIES buffer allocation: struct + logger name +
    ' log file name (unused for real-time).  Padded to 1KB total —
    ' plenty for any session name we'd pick.
    Private Function AllocProperties(sessionName As String, ByRef totalSize As Integer) As IntPtr
        Const bufSize As Integer = 1024
        Dim propsSize = Marshal.SizeOf(Of EVENT_TRACE_PROPERTIES)()
        Dim ptr = Marshal.AllocHGlobal(bufSize)
        For i = 0 To bufSize - 1
            Marshal.WriteByte(ptr, i, 0)
        Next

        Dim props As New EVENT_TRACE_PROPERTIES With {
            .Wnode = New WNODE_HEADER With {
                .BufferSize = CUInt(bufSize),
                .Flags = WNODE_FLAG_TRACED_GUID,
                .ClientContext = 1UI     ' QueryPerformanceCounter
            },
            .BufferSize = 64UI,          ' KB per ETW buffer
            .MinimumBuffers = 4UI,
            .MaximumBuffers = 32UI,
            .FlushTimer = 1UI,
            .LogFileMode = EVENT_TRACE_REAL_TIME_MODE,
            .LoggerNameOffset = CUInt(propsSize),
            .LogFileNameOffset = 0UI
        }
        Marshal.StructureToPtr(props, ptr, False)

        ' Write the logger name as a wide string right after the struct.
        Dim nameBytes = Encoding.Unicode.GetBytes(sessionName & Chr(0))
        Marshal.Copy(nameBytes, 0, IntPtr.Add(ptr, propsSize), nameBytes.Length)

        totalSize = bufSize
        Return ptr
    End Function

    ' Consumer thread: OpenTrace on the real-time session, then
    ' ProcessTrace pumps events into _eventCallback.  ProcessTrace
    ' returns only when the session is stopped (ControlTrace + CloseTrace).
    Private Sub ConsumerLoop(s As TraceSession)
        Try
            Dim logfile As New EVENT_TRACE_LOGFILE With {
                .LogFileMode = PROCESS_TRACE_MODE_REAL_TIME Or PROCESS_TRACE_MODE_EVENT_RECORD,
                .EventCallback = s._eventCallback,
                .BufferCallback = s._bufferCallback
            }

            Dim namePtr As IntPtr = Marshal.StringToHGlobalUni(s._sessionName)
            Try
                logfile.LoggerName = namePtr
                s._consumerHandle = OpenTrace(logfile)
                If s._consumerHandle = INVALID_PROCESSTRACE_HANDLE Then
                    Dim err = Marshal.GetLastWin32Error()
                    AppUtils.DebugLog("ETW", $"OpenTrace failed err=0x{err:X8}", s._log)
                    Volatile.Write(s._running, 0)
                    Return
                End If

                Dim traceHandles = New ULong() {s._consumerHandle}
                Dim pt = ProcessTrace(traceHandles, 1UI, IntPtr.Zero, IntPtr.Zero)
                If pt <> ERROR_SUCCESS AndAlso pt <> ERROR_CANCELLED Then
                    AppUtils.DebugLog("ETW", $"ProcessTrace returned 0x{pt:X8}", s._log)
                End If
            Finally
                Marshal.FreeHGlobal(namePtr)
            End Try
        Catch ex As Exception
            AppUtils.DebugLog("ETW", $"ConsumerLoop threw {ex.GetType().Name}: {ex.Message}", s._log)
        Finally
            Volatile.Write(s._running, 0)
        End Try
    End Sub

    ' Per-event dispatch.  Copies the primitive header fields into an
    ' EventArrival, runs the TDH decoder to build a "name=value …"
    ' message, and hands it to the consumer.  The raw record pointer
    ' is NEVER surfaced past this method — ETW reuses the buffer.
    Private Sub OnEventRecord(s As TraceSession, recPtr As IntPtr)
        If recPtr = IntPtr.Zero Then Return
        Try
            Dim rec = Marshal.PtrToStructure(Of EVENT_RECORD)(recPtr)
            Dim providerName As String = ""
            Dim message As String = ""
            Try
                DecodeEvent(recPtr, providerName, message)
            Catch ex As Exception
                message = $"<decode failed: {ex.Message}>"
            End Try

            Dim arrival As New EventArrival With {
                .Timestamp = DateTime.FromFileTimeUtc(rec.EventHeader.TimeStamp).ToLocalTime(),
                .ProviderGuid = rec.EventHeader.ProviderId,
                .ProviderName = providerName,
                .EventId = rec.EventHeader.EventDescriptor.Id,
                .Level = rec.EventHeader.EventDescriptor.Level,
                .Opcode = rec.EventHeader.EventDescriptor.Opcode,
                .Task = rec.EventHeader.EventDescriptor.Task,
                .Keyword = rec.EventHeader.EventDescriptor.Keyword,
                .ProcessId = rec.EventHeader.ProcessId,
                .ThreadId = rec.EventHeader.ThreadId,
                .Message = message
            }
            s._onArrival?.Invoke(arrival)
        Catch ex As Exception
            AppUtils.DebugLog("ETW", $"OnEventRecord threw {ex.GetType().Name}: {ex.Message}", s._log)
        End Try
    End Sub

    ' ── TDH property decoding ───────────────────────────────────────

    Private Const TDH_INTYPE_NULL As UShort = 0
    Private Const TDH_INTYPE_UNICODESTRING As UShort = 1
    Private Const TDH_INTYPE_ANSISTRING As UShort = 2
    Private Const TDH_INTYPE_INT8 As UShort = 3
    Private Const TDH_INTYPE_UINT8 As UShort = 4
    Private Const TDH_INTYPE_INT16 As UShort = 5
    Private Const TDH_INTYPE_UINT16 As UShort = 6
    Private Const TDH_INTYPE_INT32 As UShort = 7
    Private Const TDH_INTYPE_UINT32 As UShort = 8
    Private Const TDH_INTYPE_INT64 As UShort = 9
    Private Const TDH_INTYPE_UINT64 As UShort = 10
    Private Const TDH_INTYPE_FLOAT As UShort = 11
    Private Const TDH_INTYPE_DOUBLE As UShort = 12
    Private Const TDH_INTYPE_BOOLEAN As UShort = 13
    Private Const TDH_INTYPE_BINARY As UShort = 14
    Private Const TDH_INTYPE_GUID As UShort = 15
    Private Const TDH_INTYPE_POINTER As UShort = 16
    Private Const TDH_INTYPE_FILETIME As UShort = 17
    Private Const TDH_INTYPE_SYSTEMTIME As UShort = 18
    Private Const TDH_INTYPE_SID As UShort = 19
    Private Const TDH_INTYPE_HEXINT32 As UShort = 20
    Private Const TDH_INTYPE_HEXINT64 As UShort = 21

    Private Const PropertyStruct As Integer = &H1
    Private Const PropertyParamLength As Integer = &H2
    Private Const PropertyParamCount As Integer = &H4
    Private Const PropertyParamFixedLength As Integer = &H10

    <DllImport("tdh.dll")>
    Private Function TdhGetEventInformation(pEvent As IntPtr,
                                            tdhContextCount As UInteger,
                                            pTdhContext As IntPtr,
                                            pBuffer As IntPtr,
                                            ByRef pBufferSize As UInteger) As Integer
    End Function

    <DllImport("tdh.dll", CharSet:=CharSet.Unicode)>
    Private Function TdhFormatProperty(EventInfo As IntPtr,
                                       MapInfo As IntPtr,
                                       PointerSize As UInteger,
                                       PropertyInType As UShort,
                                       PropertyOutType As UShort,
                                       PropertyLength As UShort,
                                       UserDataLength As UShort,
                                       UserData As IntPtr,
                                       ByRef BufferSize As UInteger,
                                       Buffer As StringBuilder,
                                       ByRef UserDataConsumed As UShort) As Integer
    End Function

    ' Per-thread reusable event-info buffer.  TdhGetEventInformation
    ' allocates outside our control if we pass NULL, so the two-call
    ' idiom is fine — but we cache the buffer across events to avoid
    ' AllocHGlobal on every event of a busy provider.
    <ThreadStatic>
    Private _tdhInfoBuf As IntPtr
    <ThreadStatic>
    Private _tdhInfoBufSize As Integer

    ' Reads TdhGetEventInformation into a thread-local growable buffer,
    ' walks the top-level EVENT_PROPERTY_INFO array, and appends
    ' "Name=Value" for each successfully-formatted property.  Skips
    ' struct / array properties (flagged with a placeholder) — TDH's
    ' recursive shapes are more work than the "quick look" tool needs.
    Private Sub DecodeEvent(recPtr As IntPtr, ByRef providerName As String, ByRef message As String)
        Dim needed As UInteger = 0UI
        Dim status = TdhGetEventInformation(recPtr, 0UI, IntPtr.Zero, IntPtr.Zero, needed)
        If status <> ERROR_INSUFFICIENT_BUFFER OrElse needed = 0UI Then Return

        If _tdhInfoBuf = IntPtr.Zero OrElse _tdhInfoBufSize < CInt(needed) Then
            If _tdhInfoBuf <> IntPtr.Zero Then Marshal.FreeHGlobal(_tdhInfoBuf)
            _tdhInfoBuf = Marshal.AllocHGlobal(CInt(needed))
            _tdhInfoBufSize = CInt(needed)
        End If

        status = TdhGetEventInformation(recPtr, 0UI, IntPtr.Zero, _tdhInfoBuf, needed)
        If status <> ERROR_SUCCESS Then Return

        ' TRACE_EVENT_INFO field offsets — sticking to the fields we
        ' actually care about (no full struct marshalling; the tail
        ' has an ANYSIZE_ARRAY that VB structures can't express).
        '   ProviderGuid(16) + EventGuid(16) + EventDescriptor(16) +
        '   DecodingSource(4) = 52
        '   → ProviderNameOffset at 52
        '   Followed by 8 × ULONG offset fields + 2 × ULONG union pair
        '   + PropertyCount → TopLevelPropertyCount lands at 104
        '   → EventPropertyInfoArray[0] at 112
        Const OFF_PROVIDER_NAME As Integer = 52       ' ProviderNameOffset
        Const OFF_TOP_PROPERTY_COUNT As Integer = 104 ' TopLevelPropertyCount
        Const OFF_PROPERTY_ARRAY As Integer = 112     ' EventPropertyInfoArray[0]
        ' EVENT_PROPERTY_INFO: Flags(4) + NameOffset(4) +
        ' union{InType(2)+OutType(2)+MapNameOffset(4)}(8) + count(2) +
        ' length(2) + Reserved(4) = 24 bytes.
        Const EVENT_PROPERTY_INFO_SIZE As Integer = 24

        ' Provider name — offset from start of TRACE_EVENT_INFO to a
        ' wide string.  Empty when the manifest didn't set a name.
        Dim provNameOff = Marshal.ReadInt32(_tdhInfoBuf, OFF_PROVIDER_NAME)
        If provNameOff > 0 Then
            providerName = If(Marshal.PtrToStringUni(IntPtr.Add(_tdhInfoBuf, provNameOff)), "")
        End If

        Dim topCount = Marshal.ReadInt32(_tdhInfoBuf, OFF_TOP_PROPERTY_COUNT)
        If topCount <= 0 Then Return

        ' Payload cursor — advance by UserDataConsumed after each
        ' successfully-formatted property.
        Dim rec = Marshal.PtrToStructure(Of EVENT_RECORD)(recPtr)
        Dim payload = rec.UserData
        Dim payloadRemaining As Integer = rec.UserDataLength
        Dim pointerSize As UInteger = If((rec.EventHeader.Flags And &H20US) <> 0US, 4UI, 8UI)   ' EVENT_HEADER_FLAG_32_BIT_HEADER

        Dim sb As New StringBuilder(256)
        Dim valueBuf As New StringBuilder(1024)

        For i As Integer = 0 To topCount - 1
            Dim epi = IntPtr.Add(_tdhInfoBuf, OFF_PROPERTY_ARRAY + i * EVENT_PROPERTY_INFO_SIZE)
            Dim flags = Marshal.ReadInt32(epi, 0)
            Dim nameOff = Marshal.ReadInt32(epi, 4)
            Dim inType = CUShort(Marshal.ReadInt16(epi, 8) And &HFFFF)
            Dim outType = CUShort(Marshal.ReadInt16(epi, 10) And &HFFFF)
            Dim propCount = CUShort(Marshal.ReadInt16(epi, 16) And &HFFFF)
            Dim propLength = CUShort(Marshal.ReadInt16(epi, 18) And &HFFFF)

            Dim propName As String = ""
            If nameOff > 0 Then
                propName = If(Marshal.PtrToStringUni(IntPtr.Add(_tdhInfoBuf, nameOff)), "")
            End If

            If sb.Length > 0 Then sb.Append(" ")
            sb.Append(propName).Append("="c)

            ' Anything with the PropertyStruct flag, or a count that
            ' says "array of N" (count > 1 OR flagged param count), or
            ' a variable-length param — fall back to a placeholder.
            ' The single-value fast path covers ~90 % of real events.
            If (flags And PropertyStruct) <> 0 Then
                sb.Append("<struct>")
                Continue For
            End If
            If propCount > 1US OrElse (flags And PropertyParamCount) <> 0 Then
                sb.Append("<array>")
                Continue For
            End If

            Dim formatBufSize As UInteger = CUInt(valueBuf.Capacity)
            Dim consumed As UShort = 0US
            valueBuf.Clear()
            Dim frc = TdhFormatProperty(_tdhInfoBuf, IntPtr.Zero, pointerSize,
                                         inType, outType, propLength,
                                         CUShort(Math.Min(payloadRemaining, UShort.MaxValue)),
                                         payload,
                                         formatBufSize, valueBuf, consumed)
            If frc = ERROR_INSUFFICIENT_BUFFER Then
                valueBuf.Capacity = CInt(formatBufSize) + 16
                frc = TdhFormatProperty(_tdhInfoBuf, IntPtr.Zero, pointerSize,
                                         inType, outType, propLength,
                                         CUShort(Math.Min(payloadRemaining, UShort.MaxValue)),
                                         payload,
                                         formatBufSize, valueBuf, consumed)
            End If
            If frc = ERROR_SUCCESS Then
                sb.Append(valueBuf.ToString())
                payload = IntPtr.Add(payload, consumed)
                payloadRemaining -= consumed
            Else
                sb.Append($"<in={inType} err=0x{frc:X}>")
                ' We can't advance the cursor without knowing the
                ' consumed length — bail out of the loop to avoid
                ' feeding TDH mis-aligned bytes for later properties.
                Exit For
            End If
        Next

        message = sb.ToString()
    End Sub

    Private Const ERROR_ACCESS_DENIED As Integer = 5
    Private Const ERROR_ALREADY_EXISTS As Integer = 183
    Private Const ERROR_CANCELLED As Integer = 1223

End Module
