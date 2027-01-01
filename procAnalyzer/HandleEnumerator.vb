Imports System.Collections.Concurrent
Imports System.ComponentModel
Imports System.Linq
Imports System.Net
Imports System.Net.Http
Imports System.Net.Sockets
Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Text.Json
Imports System.Threading
Imports System.Threading.Tasks

Public Module HandleEnumerator

    ' ─────────────────────────────────────────────────────────────────────────
    ' P/Invoke constants
    ' ─────────────────────────────────────────────────────────────────────────
    Private Const STATUS_SUCCESS As Integer = 0
    Private Const STATUS_INFO_LENGTH_MISMATCH As Integer = &HC0000004
    Private Const SystemExtendedHandleInformation As Integer = 64
    Private Const ObjectNameInformation As Integer = 1
    Private Const PROCESS_DUP_HANDLE As UInteger = &H40UI
    Private Const DUPLICATE_CLOSE_SOURCE As UInteger = &H1UI
    Private Const DUPLICATE_SAME_ACCESS As UInteger = &H2UI
    Private Const ObjectTypeInformation As Integer = 2
    Private Const ObjectAllTypesInformation As Integer = 3
    Private Const FILE_TYPE_UNKNOWN As UInteger = 0UI
    Private Const FILE_TYPE_DISK As UInteger = 1UI
    Private Const FILE_TYPE_CHAR As UInteger = 2UI
    Private Const FILE_TYPE_PIPE As UInteger = 3UI
    ' ─────────────────────────────────────────────────────────────────────────
    ' Tuning constants
    ' ─────────────────────────────────────────────────────────────────────────
    Private Const MaxParallelNameQueries As Integer = 16
    Private Const HandleNameQueryTimeoutMs As Integer = 30000  ' 30 seconds

    ' Per-handle timeout for each NtQueryObject/GetFinalPathNameByHandle query (milliseconds).
    ' 500 ms is generous — a hung pipe/named-object query will be abandoned
    ' quickly enough that the overall scan stays responsive.
    Private Const PerHandleTimeoutMs As Integer = 500

    ' A query that exceeds PerHandleTimeoutMs is abandoned by giving up on the
    ' worker's Thread.Join wait — but the underlying OS thread is still stuck
    ' inside the blocking syscall and CANNOT be safely force-terminated from
    ' user mode (the old Thread.Abort API is unreliable/obsolete and risks
    ' corrupting kernel state). Each stuck query therefore permanently leaks
    ' one background thread for the remaining lifetime of the process.
    ' If an entire class of handles is hanging (e.g. many half-open named
    ' pipes), bail out of further name queries once this many have gone
    ' over time, instead of leaking one thread per remaining handle.
    Private Const MaxStuckHandleQueries As Integer = 8

    ' ─────────────────────────────────────────────────────────────────────────
    ' SYSTEM_HANDLE_INFORMATION_EX layout (64-bit)
    '   Header  : 16 bytes  (NumberOfHandles: ULONG_PTR, Reserved: ULONG_PTR)
    '   Entry   : 40 bytes each
    '     +0   Object          PVOID       (8)
    '     +8   UniqueProcessId ULONG_PTR   (8)
    '     +16  HandleValue     ULONG_PTR   (8)
    '     +24  GrantedAccess   ULONG       (4)
    '     +28  CreatorBackTId  USHORT      (2)
    '     +30  ObjectTypeIndex USHORT      (2)
    '     +32  HandleAttributes ULONG      (4)
    '     +36  Reserved        ULONG       (4)
    ' ─────────────────────────────────────────────────────────────────────────
    Private Const HeaderSize As Int32 = 16
    Private Const EntrySize As Int32 = 40
    Private Const EntryOffPid As Int32 = 8
    Private Const EntryOffHandle As Int32 = 16
    Private Const EntryOffGrantedAccess As Int32 = 24
    Private Const EntryOffTypeIdx As Int32 = 30

    ' ─────────────────────────────────────────────────────────────────────────
    ' UNICODE_STRING pointer offset inside OBJECT_NAME_INFORMATION
    '   32-bit: Length@0, MaxLength@2, Buffer ptr@4  → offset 4
    '   64-bit: Length@0, MaxLength@2, pad@4,  Buffer ptr@8  → offset 8
    ' ─────────────────────────────────────────────────────────────────────────
    Private ReadOnly UniStrBufOffset As Integer = If(IntPtr.Size = 8, 8, 4)

    ' ─────────────────────────────────────────────────────────────────────────
    ' Native thread enumeration via NtQuerySystemInformation(SystemProcessInformation)
    ' ─────────────────────────────────────────────────────────────────────────
    Private Const SystemProcessInformation As Integer = 5

    <StructLayout(LayoutKind.Sequential)>
    Private Structure UNICODE_STRING_NATIVE
        Public Length As UShort
        Public MaximumLength As UShort
        Public Buffer As IntPtr
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure CLIENT_ID_NATIVE
        Public UniqueProcess As IntPtr
        Public UniqueThread As IntPtr
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure SYSTEM_THREAD_INFORMATION_NATIVE
        Public KernelTime As Long
        Public UserTime As Long
        Public CreateTime As Long
        Public WaitTime As UInteger
        Public StartAddress As IntPtr
        Public ClientId As CLIENT_ID_NATIVE
        Public Priority As Integer
        Public BasePriority As Integer
        Public ContextSwitches As UInteger
        Public ThreadState As UInteger
        Public WaitReason As UInteger
    End Structure

    ' This follows the richer/native layout commonly used for SystemProcessInformation.
    ' It is a practical struct for native parsing.
    <StructLayout(LayoutKind.Sequential)>
    Private Structure SYSTEM_PROCESS_INFORMATION_NATIVE
        Public NextEntryOffset As UInteger
        Public NumberOfThreads As UInteger
        Public WorkingSetPrivateSize As Long
        Public HardFaultCount As UInteger
        Public NumberOfThreadsHighWatermark As UInteger
        Public CycleTime As ULong
        Public CreateTime As Long
        Public UserTime As Long
        Public KernelTime As Long
        Public ImageName As UNICODE_STRING_NATIVE
        Public BasePriority As Integer
        Public UniqueProcessId As IntPtr
        Public InheritedFromUniqueProcessId As IntPtr
        Public HandleCount As UInteger
        Public SessionId As UInteger
        Public UniqueProcessKey As IntPtr
        Public PeakVirtualSize As IntPtr
        Public VirtualSize As IntPtr
        Public PageFaultCount As UInteger
        Public PeakWorkingSetSize As IntPtr
        Public WorkingSetSize As IntPtr
        Public QuotaPeakPagedPoolUsage As IntPtr
        Public QuotaPagedPoolUsage As IntPtr
        Public QuotaPeakNonPagedPoolUsage As IntPtr
        Public QuotaNonPagedPoolUsage As IntPtr
        Public PagefileUsage As IntPtr
        Public PeakPagefileUsage As IntPtr
        Public PrivatePageCount As IntPtr
        Public ReadOperationCount As Long
        Public WriteOperationCount As Long
        Public OtherOperationCount As Long
        Public ReadTransferCount As Long
        Public WriteTransferCount As Long
        Public OtherTransferCount As Long
    End Structure

    Public Class NativeThreadInfo
        Public Property ThreadId As UInteger
        Public Property OwnerProcessId As UInteger
        Public Property StartAddress As String
        Public Property Priority As Integer
        Public Property BasePriority As Integer
        Public Property PriorityName As String
        Public Property ContextSwitches As UInteger
        Public Property ThreadState As UInteger
        Public Property ThreadStateName As String
        Public Property WaitReason As UInteger
        Public Property WaitReasonName As String
    End Class

    ' ─────────────────────────────────────────────────────────────────────────
    ' Native thread state / wait reason decoding
    ' Names mirror KTHREAD_STATE and KWAIT_REASON used with
    ' SYSTEM_THREAD_INFORMATION.
    ' ─────────────────────────────────────────────────────────────────────────

    Private Enum KThreadState As UInteger
        Initialized = 0
        Ready = 1
        Running = 2
        Standby = 3
        Terminated = 4
        Waiting = 5
        Transition = 6
        DeferredReady = 7
        GateWaitObsolete = 8
        WaitingForProcessInSwap = 9
        MaximumThreadState = 10
    End Enum

    Private Enum KWaitReason As UInteger
        Executive = 0
        FreePage = 1
        PageIn = 2
        PoolAllocation = 3
        DelayExecution = 4
        Suspended = 5
        UserRequest = 6
        WrExecutive = 7
        WrFreePage = 8
        WrPageIn = 9
        WrPoolAllocation = 10
        WrDelayExecution = 11
        WrSuspended = 12
        WrUserRequest = 13
        WrEventPair = 14
        WrQueue = 15
        WrLpcReceive = 16
        WrLpcReply = 17
        WrVirtualMemory = 18
        WrPageOut = 19
        WrRendezvous = 20
        WrKeyedEvent = 21
        WrTerminated = 22
        WrProcessInSwap = 23
        WrCpuRateControl = 24
        WrCalloutStack = 25
        WrKernel = 26
        WrResource = 27
        WrPushLock = 28
        WrMutex = 29
        WrQuantumEnd = 30
        WrDispatchInt = 31
        WrPreempted = 32
        WrYieldExecution = 33
        WrFastMutex = 34
        WrGuardedMutex = 35
        WrRundown = 36
        WrAlertByThreadId = 37
        WrDeferredPreempt = 38
        WrPhysicalFault = 39
        WrIoRing = 40
        WrMdlCache = 41
        WrRcu = 42
        MaximumWaitReason = 43
    End Enum

    ' ─────────────────────────────────────────────────────────────────────────
    ' Module enumeration (ToolHelp)
    ' ─────────────────────────────────────────────────────────────────────────
    <StructLayout(LayoutKind.Sequential, CharSet:=CharSet.Unicode)>
    Private Structure MODULEENTRY32W
        Public dwSize As UInteger
        Public th32ModuleID As UInteger
        Public th32ProcessID As UInteger
        Public GlblcntUsage As UInteger
        Public ProccntUsage As UInteger
        Public modBaseAddr As IntPtr
        Public modBaseSize As UInteger
        Public hModule As IntPtr

        <MarshalAs(UnmanagedType.ByValTStr, SizeConst:=256)>
        Public szModule As String

        <MarshalAs(UnmanagedType.ByValTStr, SizeConst:=260)>
        Public szExePath As String
    End Structure

    ' ModuleInfo class removed — module enumeration is now unified in
    ' ProcessModuleSnapshot (both the loader list and the manual-map
    ' sweep), returning ProcessModuleSnapshot.ModuleRecord.

    Public Class NativeProcessInfo
        Public Property ProcessId As Integer
        Public Property ParentProcessId As Integer
        Public Property ParentProcessName As String

        Public Property ImageName As String
        Public Property FullPath As String
        Public Property CommandLine As String

        ' Owner / security
        Public Property UserName As String
        Public Property DomainName As String
        Public Property Sid As String
        Public ReadOnly Property Owner As String
            Get
                If String.IsNullOrWhiteSpace(UserName) Then Return ""
                If String.IsNullOrWhiteSpace(DomainName) Then Return UserName
                Return DomainName & "\" & UserName
            End Get
        End Property

        ' Session / start
        Public Property SessionId As UInteger
        Public Property StartTime As DateTime?

        ' Counts
        Public Property ThreadCount As Integer
        Public Property HandleCount As Integer

        ' Memory
        Public Property WorkingSetBytes As Long
        Public ReadOnly Property WorkingSetMB As Double
            Get
                Return Math.Round(WorkingSetBytes / 1024.0 / 1024.0, 2)
            End Get
        End Property

        Public Property PeakWorkingSetBytes As Long
        Public ReadOnly Property PeakWorkingSetMB As Double
            Get
                Return Math.Round(PeakWorkingSetBytes / 1024.0 / 1024.0, 2)
            End Get
        End Property

        Public Property VirtualMemoryBytes As Long
        Public ReadOnly Property VirtualMemoryMB As Double
            Get
                Return Math.Round(VirtualMemoryBytes / 1024.0 / 1024.0, 2)
            End Get
        End Property

        Public Property PeakVirtualMemoryBytes As Long
        Public ReadOnly Property PeakVirtualMemoryMB As Double
            Get
                Return Math.Round(PeakVirtualMemoryBytes / 1024.0 / 1024.0, 2)
            End Get
        End Property

        Public Property PrivateBytes As Long
        Public ReadOnly Property PrivateMB As Double
            Get
                Return Math.Round(PrivateBytes / 1024.0 / 1024.0, 2)
            End Get
        End Property

        Public Property PageFaultCount As UInteger

        Public Property QuotaPagedPoolBytes As Long
        Public Property QuotaNonPagedPoolBytes As Long
        Public Property PagefileUsageBytes As Long
        Public Property PeakPagefileUsageBytes As Long

        ' Priority
        Public Property BasePriority As Integer
        Public Property PriorityClassValue As UInteger
        Public Property PriorityClassName As String

        ' CPU
        Public Property KernelTime100ns As Long
        Public Property UserTime100ns As Long
        Public Property CpuPercent As Double
        Public Property SampleTickMs As Long

        Public ReadOnly Property TotalCpuTime As TimeSpan
            Get
                Dim total100ns As Long = 0
                If KernelTime100ns > 0 Then total100ns += KernelTime100ns
                If UserTime100ns > 0 Then total100ns += UserTime100ns
                Return TimeSpan.FromTicks(total100ns)
            End Get
        End Property

        ' IO
        Public Property ReadOperationCount As Long
        Public Property WriteOperationCount As Long
        Public Property OtherOperationCount As Long

        Public Property ReadTransferBytes As Long
        Public Property WriteTransferBytes As Long
        Public Property OtherTransferBytes As Long
    End Class

    Private Structure CpuSnapshot
        Public TotalCpu100ns As Long
        Public SampleTickMs As Long
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure SID_AND_ATTRIBUTES
        Public Sid As IntPtr
        Public Attributes As UInteger
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure TOKEN_USER
        Public User As SID_AND_ATTRIBUTES
    End Structure

    Private ReadOnly ProcessCpuSnapshots As New Dictionary(Of Integer, CpuSnapshot)
    Private ReadOnly CpuSnapshotLock As New Object()

    Private ReadOnly INVALID_HANDLE_VALUE As IntPtr = New IntPtr(-1)

    Private Const TOKEN_QUERY As UInteger = &H8UI
    Private Const TOKEN_ADJUST_PRIVILEGES As UInteger = &H20UI
    Private Const SE_PRIVILEGE_ENABLED As UInteger = &H2UI
    Private Const TokenUser As Integer = 1
    Private Const ProcessCommandLineInformation As Integer = 60

    ' PROCESS_VM_READ intentionally excluded — not used by enumeration and requires
    ' SeDebugPrivilege to open elevated/PPL processes, causing false "<Access Denied>"
    ' when running without a debugger (VS enables SeDebugPrivilege; standalone does not).
    Private Const PROCESS_QUERY_READ_FLAGS As UInteger =
        PROCESS_QUERY_LIMITED_INFORMATION Or PROCESS_QUERY_INFORMATION

    Private Const PROCESS_NAME_NATIVE As UInteger = &H1UI

    Private Const ABOVE_NORMAL_PRIORITY_CLASS As UInteger = &H8000UI
    Private Const BELOW_NORMAL_PRIORITY_CLASS As UInteger = &H4000UI
    Private Const HIGH_PRIORITY_CLASS As UInteger = &H80UI
    Private Const IDLE_PRIORITY_CLASS As UInteger = &H40UI
    Private Const NORMAL_PRIORITY_CLASS As UInteger = &H20UI
    Private Const REALTIME_PRIORITY_CLASS As UInteger = &H100UI

    ' ─────────────────────────────────────────────────────────────────────────
    ' P/Invoke declarations
    ' ─────────────────────────────────────────────────────────────────────────
    <DllImport("ntdll.dll")>
    Private Function NtQueryInformationProcess(
                        ProcessHandle As IntPtr,
                        ProcessInformationClass As Integer,
                        ProcessInformation As IntPtr,
                        ProcessInformationLength As Integer,
                        ByRef ReturnLength As Integer
                    ) As Integer
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Function OpenProcessToken(
                        ProcessHandle As IntPtr,
                        DesiredAccess As UInteger,
                        ByRef TokenHandle As IntPtr
                    ) As Boolean
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Function GetTokenInformation(
                        TokenHandle As IntPtr,
                        TokenInformationClass As Integer,
                        TokenInformation As IntPtr,
                        TokenInformationLength As Integer,
                        ByRef ReturnLength As Integer
                    ) As Boolean
    End Function

    <DllImport("advapi32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function LookupAccountSid(
                        lpSystemName As String,
                        Sid As IntPtr,
                        Name As StringBuilder,
                        ByRef cchName As Integer,
                        ReferencedDomainName As StringBuilder,
                        ByRef cchReferencedDomainName As Integer,
                        ByRef peUse As Integer
                    ) As Boolean
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Function ConvertSidToStringSid(
                        Sid As IntPtr,
                        ByRef StringSid As IntPtr
                    ) As Boolean
    End Function

    <DllImport("advapi32.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Function LookupPrivilegeValue(
                        lpSystemName As String,
                        lpName As String,
                        ByRef lpLuid As LUID
                    ) As Boolean
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Function AdjustTokenPrivileges(
                        TokenHandle As IntPtr,
                        DisableAllPrivileges As Boolean,
                        ByRef NewState As TOKEN_PRIVILEGES,
                        BufferLength As UInteger,
                        PreviousState As IntPtr,
                        ReturnLength As IntPtr
                    ) As Boolean
    End Function

    <StructLayout(LayoutKind.Sequential)>
    Private Structure LUID
        Public LowPart As UInteger
        Public HighPart As Integer
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure LUID_AND_ATTRIBUTES
        Public Luid As LUID
        Public Attributes As UInteger
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure TOKEN_PRIVILEGES
        Public PrivilegeCount As UInteger
        Public Privileges As LUID_AND_ATTRIBUTES
    End Structure

    <DllImport("kernel32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function QueryFullProcessImageName(
                                    hProcess As IntPtr,
                                    dwFlags As UInteger,
                                    lpExeName As StringBuilder,
                                    ByRef lpdwSize As UInteger
                                ) As Boolean
    End Function

    ' Resolves a PID to its full image path using PROCESS_QUERY_LIMITED_INFORMATION
    ' — the minimum access right that works against Session 0 SYSTEM
    ' processes (wininit, csrss, smss, lsass, services) and most PPL
    ' targets when the caller is elevated with SeDebugPrivilege.
    '
    ' Managed Process.MainModule internally uses EnumProcessModules +
    ' GetModuleFileNameEx, which need PROCESS_VM_READ | PROCESS_QUERY_
    ' INFORMATION and get denied on those same targets — hence this
    ' escape hatch.  Returns Nothing on failure so callers can decide
    ' whether to fall back or prompt for a file path.
    Public Function TryGetImagePath(pid As Integer) As String
        If pid <= 0 Then Return Nothing
        Dim hProc As IntPtr = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If hProc = IntPtr.Zero Then Return Nothing
        Try
            Dim cap As UInteger = 1024UI
            Dim sb As New StringBuilder(CInt(cap))
            If QueryFullProcessImageName(hProc, 0UI, sb, cap) Then
                Return sb.ToString()
            End If
            Return Nothing
        Finally
            CloseHandle(hProc)
        End Try
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function GetPriorityClass(hProcess As IntPtr) As UInteger
    End Function

    <DllImport("kernel32.dll", EntryPoint:="Module32FirstW", CharSet:=CharSet.Unicode, SetLastError:=True, ExactSpelling:=True)>
    Private Function Module32FirstW(hSnapshot As IntPtr,
                                ByRef lpme As MODULEENTRY32W) As Boolean
    End Function

    <DllImport("kernel32.dll", EntryPoint:="Module32NextW", CharSet:=CharSet.Unicode, SetLastError:=True, ExactSpelling:=True)>
    Private Function Module32NextW(hSnapshot As IntPtr,
                               ByRef lpme As MODULEENTRY32W) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function GetFileType(hFile As IntPtr) As UInteger
    End Function

    <DllImport("ntdll.dll")>
    Private Function NtQuerySystemInformation(infoClass As UInteger,
                                          info As IntPtr,
                                          infoLength As UInteger,
                                          ByRef returnLength As UInteger) As Integer
    End Function

    <DllImport("ntdll.dll")>
    Private Function NtQueryObject(hObject As IntPtr,
                               objectInformationClass As UInteger,
                               objectInformation As IntPtr,
                               objectInformationLength As UInteger,
                               ByRef returnLength As UInteger) As Integer
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function DuplicateHandle(hSourceProcess As IntPtr, hSourceHandle As IntPtr, hTargetProcess As IntPtr, ByRef lpTargetHandle As IntPtr, dwDesiredAccess As UInteger, bInheritHandle As Boolean, dwOptions As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll")>
    Private Function GetCurrentProcess() As IntPtr
    End Function

    <DllImport("kernel32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function GetFinalPathNameByHandle(hFile As IntPtr,
                                           lpszFilePath As System.Text.StringBuilder,
                                           cchFilePath As Integer,
                                           dwFlags As Integer) As Integer
    End Function

    ' IP Helper API — used for per-process network connection enumeration.
    <DllImport("iphlpapi.dll", SetLastError:=True)>
    Private Function GetExtendedTcpTable(pTcpTable As IntPtr,
                                     ByRef pdwOutBufLen As UInteger,
                                     bOrder As Boolean,
                                     ulAf As UInteger,
                                     TableClass As Integer,
                                     Reserved As UInteger) As UInteger
    End Function

    <DllImport("iphlpapi.dll", SetLastError:=True)>
    Private Function GetExtendedUdpTable(pUdpTable As IntPtr,
                                     ByRef pdwOutBufLen As UInteger,
                                     bOrder As Boolean,
                                     ulAf As UInteger,
                                     TableClass As Integer,
                                     Reserved As UInteger) As UInteger
    End Function

    ' Legacy (pre-OWNER_PID) row used only to *write* a connection state via
    ' SetTcpEntry — IPv4 only, no IPv6 equivalent exists in IP Helper.
    <StructLayout(LayoutKind.Sequential)>
    Private Structure MIB_TCPROW
        Public dwState As UInteger
        Public dwLocalAddr As UInteger
        Public dwLocalPort As UInteger
        Public dwRemoteAddr As UInteger
        Public dwRemotePort As UInteger
    End Structure

    <DllImport("iphlpapi.dll", SetLastError:=True)>
    Private Function SetTcpEntry(ByRef pTcpRow As MIB_TCPROW) As UInteger
    End Function

    Private Function DecodePriorityClass(priorityClass As UInteger) As String
        If priorityClass = 0UI Then
            Dim err = Marshal.GetLastWin32Error()

            If err <> 0 Then
                Return $"<Error {err}>"
            Else
                Return "<Unavailable>"
            End If
        End If

        Select Case priorityClass
            Case IDLE_PRIORITY_CLASS
                Return "Idle"
            Case BELOW_NORMAL_PRIORITY_CLASS
                Return "Below Normal"
            Case NORMAL_PRIORITY_CLASS
                Return "Normal"
            Case ABOVE_NORMAL_PRIORITY_CLASS
                Return "Above Normal"
            Case HIGH_PRIORITY_CLASS
                Return "High"
            Case REALTIME_PRIORITY_CLASS
                Return "Realtime"
            Case Else
                ' Rare but useful fallback
                Return $"Unknown (0x{priorityClass:X})"
        End Select
    End Function

    Private Function DecodeThreadPriority(priority As Integer) As String
        Select Case priority
            Case -15 : Return "Idle"
            Case -2 : Return "Lowest"
            Case -1 : Return "Below Normal"
            Case 0 : Return "Normal"
            Case 1 : Return "Above Normal"
            Case 2 : Return "Highest"
            Case 15 : Return "Time Critical"
            Case 16 : Return "Realtime Idle"
            Case 17 : Return "Realtime Lowest"
            Case 18 : Return "Realtime Below Normal"
            Case 19 : Return "Realtime Normal"
            Case 20 : Return "Realtime Above Normal"
            Case 21 : Return "Realtime Highest"
            Case 31 : Return "Realtime Time Critical"
            Case Else
                If priority >= 1 AndAlso priority <= 15 Then
                    Return $"Normal+{priority}"
                ElseIf priority >= 16 AndAlso priority <= 31 Then
                    Return $"Realtime+{priority - 16}"
                End If
                Return $"Unknown ({priority})"
        End Select
    End Function

    Private Function ComputeCpuPercent(pid As Integer,
                                   totalCpu100ns As Long,
                                   sampleTickMs As Long) As Double
        SyncLock CpuSnapshotLock
            Dim prev As CpuSnapshot = Nothing
            Dim hasPrev As Boolean = ProcessCpuSnapshots.TryGetValue(pid, prev)

            ProcessCpuSnapshots(pid) = New CpuSnapshot With {
            .TotalCpu100ns = totalCpu100ns,
            .SampleTickMs = sampleTickMs
        }

            If Not hasPrev Then Return 0.0R

            Dim deltaCpu100ns As Long = totalCpu100ns - prev.TotalCpu100ns
            ' Stopwatch.GetTimestamp() is monotonic on all .NET versions and never wraps.
            ' Convert tick delta to milliseconds using Stopwatch.Frequency.
            Dim deltaMs As Long = ((sampleTickMs - prev.SampleTickMs) * 1000L) \ Stopwatch.Frequency

            If deltaCpu100ns < 0 OrElse deltaMs <= 0 Then Return 0.0R

            ' 1 ms = 10,000 × 100ns intervals
            Dim cpuMs As Double = deltaCpu100ns / 10000.0
            Dim logicalCpuCount As Integer = Math.Max(1, Environment.ProcessorCount)

            Dim pct As Double = (cpuMs / (deltaMs * logicalCpuCount)) * 100.0
            Return Math.Round(Math.Max(0.0, pct), 2)
        End SyncLock
    End Function

    Private Function NtTimeToNullableDateTime(ntTime As Long) As DateTime?
        Try
            If ntTime <= 0 Then Return Nothing
            Return DateTime.FromFileTimeUtc(ntTime)
        Catch
            Return Nothing
        End Try
    End Function

    Private Function GetProcessCommandLineSafe(
    hProcess As IntPtr,
    Optional debugAction As Action(Of String) = Nothing
) As String

        If hProcess = IntPtr.Zero Then Return "<Access Denied>"

        Dim pBuf As IntPtr = IntPtr.Zero
        Dim bufSize As Integer = 4096

        Try
            pBuf = Marshal.AllocHGlobal(bufSize)

            Dim retLen As Integer = 0
            Dim status As Integer = NtQueryInformationProcess(
            hProcess,
            ProcessCommandLineInformation,
            pBuf,
            bufSize,
            retLen)

            If status = STATUS_INFO_LENGTH_MISMATCH AndAlso retLen > 0 Then
                Marshal.FreeHGlobal(pBuf)
                pBuf = IntPtr.Zero

                bufSize = retLen + 512
                pBuf = Marshal.AllocHGlobal(bufSize)

                status = NtQueryInformationProcess(
                hProcess,
                ProcessCommandLineInformation,
                pBuf,
                bufSize,
                retLen)
            End If

            If status <> STATUS_SUCCESS Then
                Return "<Access Denied>"
            End If

            Dim value As String = ReadUnicodeStringFromNtBuffer(pBuf)
            If String.IsNullOrWhiteSpace(value) Then
                Return ""
            End If

            Return value
        Catch ex As Exception
            AppUtils.DebugLog("Processes", $"WARNING: GetProcessCommandLineSafe failed: {ex.Message}", debugAction)
            Return "<Access Denied>"
        Finally
            If pBuf <> IntPtr.Zero Then Marshal.FreeHGlobal(pBuf)
        End Try
    End Function

    Private Function GetProcessOwnerInfoSafe(
                        hProcess As IntPtr,
                        ByRef domainName As String,
                        ByRef userName As String,
                        ByRef sidText As String,
                        Optional debugAction As Action(Of String) = Nothing
                    ) As Boolean

        domainName = ""
        userName = ""
        sidText = ""

        If hProcess = IntPtr.Zero Then
            Return False
        End If

        Dim hToken As IntPtr = IntPtr.Zero
        Dim pTokenInfo As IntPtr = IntPtr.Zero

        Try
            If Not OpenProcessToken(hProcess, TOKEN_QUERY, hToken) OrElse hToken = IntPtr.Zero Then
                Return False
            End If

            Dim needed As Integer = 0
            Call GetTokenInformation(hToken, TokenUser, IntPtr.Zero, 0, needed)
            If needed <= 0 Then
                Return False
            End If

            pTokenInfo = Marshal.AllocHGlobal(needed)

            If Not GetTokenInformation(hToken, TokenUser, pTokenInfo, needed, needed) Then
                Return False
            End If

            Dim tu As TOKEN_USER = Marshal.PtrToStructure(Of TOKEN_USER)(pTokenInfo)
            If tu.User.Sid = IntPtr.Zero Then
                Return False
            End If

            ' SID string
            Dim pStringSid As IntPtr = IntPtr.Zero
            If ConvertSidToStringSid(tu.User.Sid, pStringSid) AndAlso pStringSid <> IntPtr.Zero Then
                sidText = Marshal.PtrToStringUni(pStringSid)
                LocalFree(pStringSid)
            End If

            ' Account name
            Dim cchName As Integer = 256
            Dim cchDomain As Integer = 256
            Dim nameSb As New StringBuilder(cchName)
            Dim domainSb As New StringBuilder(cchDomain)
            Dim sidUse As Integer = 0

            If LookupAccountSid(
            Nothing,
            tu.User.Sid,
            nameSb,
            cchName,
            domainSb,
            cchDomain,
            sidUse) Then

                userName = nameSb.ToString()
                domainName = domainSb.ToString()
            Else
                ' SID may be resolvable only as SID text
                userName = ""
                domainName = ""
            End If

            Return True
        Catch ex As Exception
            AppUtils.DebugLog("Processes", $"WARNING: GetProcessOwnerInfoSafe failed: {ex.Message}", debugAction)
            Return False
        Finally
            If pTokenInfo <> IntPtr.Zero Then Marshal.FreeHGlobal(pTokenInfo)
            If hToken <> IntPtr.Zero Then CloseHandle(hToken)
        End Try
    End Function

    Private Sub ResolveParentProcessNames(processes As List(Of NativeProcessInfo))
        If processes Is Nothing OrElse processes.Count = 0 Then Exit Sub

        Dim pidToName As New Dictionary(Of Integer, String)()

        For Each p In processes
            If p Is Nothing Then Continue For
            If Not pidToName.ContainsKey(p.ProcessId) Then
                pidToName(p.ProcessId) = If(String.IsNullOrWhiteSpace(p.ImageName), "", p.ImageName)
            End If
        Next

        For Each p In processes
            If p Is Nothing Then Continue For

            If p.ParentProcessId <= 0 Then
                p.ParentProcessName = ""
            ElseIf pidToName.ContainsKey(p.ParentProcessId) Then
                p.ParentProcessName = pidToName(p.ParentProcessId)
            Else
                p.ParentProcessName = "<Exited>"
            End If
        Next
    End Sub

    ' Enables SeDebugPrivilege in the current process token.
    ' This is what VS does automatically when hosting a debug session.
    ' Allows OpenProcess to succeed against elevated and system processes
    ' that would otherwise return ERROR_ACCESS_DENIED.
    ' Defender does not block this — it is a standard OS operation used by
    ' Task Manager, Process Explorer, and all similar tools.
    ' Returns True if the privilege was successfully enabled.
    Public Function EnableSeDebugPrivilege() As Boolean
        Dim hToken As IntPtr = IntPtr.Zero
        Try
            If Not OpenProcessToken(GetCurrentProcess(),
                                    TOKEN_ADJUST_PRIVILEGES Or TOKEN_QUERY,
                                    hToken) Then
                Return False
            End If

            Dim luid As LUID
            If Not LookupPrivilegeValue(Nothing, "SeDebugPrivilege", luid) Then
                Return False
            End If

            Dim tp As New TOKEN_PRIVILEGES With {
                .PrivilegeCount = 1UI,
                .Privileges = New LUID_AND_ATTRIBUTES With {
                    .Luid = luid,
                    .Attributes = SE_PRIVILEGE_ENABLED
                }
            }

            AdjustTokenPrivileges(hToken, False, tp, 0UI, IntPtr.Zero, IntPtr.Zero)
            ' AdjustTokenPrivileges returns TRUE even on partial failure;
            ' ERROR_NOT_ALL_ASSIGNED (1300) means the privilege wasn't in the token.
            Return Marshal.GetLastWin32Error() = 0
        Finally
            If hToken <> IntPtr.Zero Then CloseHandle(hToken)
        End Try
    End Function

    Public Function EnumerateProcessesNative(
                        Optional includeFullPath As Boolean = True,
                        Optional includePriorityClass As Boolean = True,
                        Optional includeCommandLine As Boolean = True,
                        Optional includeOwner As Boolean = True,
                        Optional debugAction As Action(Of String) = Nothing
                    ) As List(Of NativeProcessInfo)

        Dim result As New List(Of NativeProcessInfo)
        Dim buffer As IntPtr = IntPtr.Zero
        Dim bufSize As UInteger = 1024UI * 1024UI ' 1 MB initial

        Try
            Dim needed As UInteger = 0UI
            Dim status As Integer
            Dim retries As Integer = 0

            Do
                If buffer <> IntPtr.Zero Then
                    Marshal.FreeHGlobal(buffer)
                    buffer = IntPtr.Zero
                End If

                buffer = Marshal.AllocHGlobal(New IntPtr(CLng(bufSize)))

                status = NtQuerySystemInformation(
                CUInt(SystemProcessInformation),
                buffer,
                bufSize,
                needed)

                If status = STATUS_SUCCESS Then Exit Do

                If status <> STATUS_INFO_LENGTH_MISMATCH Then
                    AppUtils.DebugLog("Processes", $"ERROR: NtQuerySystemInformation(SystemProcessInformation) failed, NTSTATUS=0x{status:X8}", debugAction)
                    Return result
                End If

                bufSize = Math.Max(bufSize * 2UI, needed + 65536UI)
                retries += 1

                If retries > 8 Then
                    AppUtils.DebugLog("Processes", "ERROR: Process buffer growth exceeded 8 retries — aborting.", debugAction)
                    Return result
                End If
            Loop

            AppUtils.DebugLog("Processes", $"NtQuerySystemInformation succeeded. Buffer={bufSize \ 1024}KB, retries={retries}", debugAction)

            Dim pCurrent As IntPtr = buffer
            Dim sampleTickMs As Long = Stopwatch.GetTimestamp()

            Do
                Dim spi As SYSTEM_PROCESS_INFORMATION_NATIVE =
                Marshal.PtrToStructure(Of SYSTEM_PROCESS_INFORMATION_NATIVE)(pCurrent)

                Dim pid As Integer = pCurrentProcessIdToInt32(spi.UniqueProcessId)
                Dim parentPid As Integer = pCurrentProcessIdToInt32(spi.InheritedFromUniqueProcessId)

                Dim imageName As String = ""
                If spi.ImageName.Buffer <> IntPtr.Zero AndAlso spi.ImageName.Length > 0 Then
                    imageName = Marshal.PtrToStringUni(spi.ImageName.Buffer, spi.ImageName.Length \ 2)
                End If

                If String.IsNullOrWhiteSpace(imageName) Then
                    imageName = If(pid = 0, "Idle", "System")
                End If

                Dim fullPath As String = imageName
                Dim commandLine As String = ""
                Dim priorityClassVal As UInteger = 0UI
                Dim priorityClassName As String = "<Unavailable>"

                Dim domainName As String = ""
                Dim userName As String = ""
                Dim sidText As String = ""

                If includeFullPath OrElse includePriorityClass OrElse includeCommandLine OrElse includeOwner Then
                    Dim hProc As IntPtr = IntPtr.Zero
                    Try
                        ' First attempt: full query access (covers command line, token, priority class).
                        hProc = OpenProcess(PROCESS_QUERY_READ_FLAGS, False, CUInt(pid))
                        Dim limitedOnly As Boolean = False

                        ' Second attempt: PPL / system processes reject PROCESS_QUERY_INFORMATION but
                        ' allow PROCESS_QUERY_LIMITED_INFORMATION (gives path + priority, not cmd/owner).
                        If hProc = IntPtr.Zero Then
                            hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
                            limitedOnly = True
                        End If

                        If hProc <> IntPtr.Zero Then
                            If includeFullPath Then
                                Dim cap As UInteger = 1024UI
                                Dim sb As New StringBuilder(CInt(cap))
                                If QueryFullProcessImageName(hProc, 0UI, sb, cap) Then
                                    fullPath = sb.ToString()
                                Else
                                    fullPath = "<Access Denied>"
                                End If
                            End If

                            If includePriorityClass Then
                                priorityClassVal = GetPriorityClass(hProc)

                                Dim lastErr As Integer = Marshal.GetLastWin32Error()

                                If priorityClassVal = 0UI Then
                                    priorityClassName = $"<Error {lastErr}>"
                                Else
                                    priorityClassName = DecodePriorityClass(priorityClassVal)
                                End If
                            End If

                            If includeCommandLine AndAlso Not limitedOnly Then
                                commandLine = GetProcessCommandLineSafe(hProc, debugAction)
                            End If

                            If includeOwner AndAlso Not limitedOnly Then
                                Call GetProcessOwnerInfoSafe(hProc, domainName, userName, sidText, debugAction)
                            End If
                        Else
                            If includeFullPath Then fullPath = "<Access Denied>"
                            If includeCommandLine Then commandLine = "<Access Denied>"
                        End If
                    Catch ex As Exception
                        If includeFullPath Then fullPath = "<Access Denied>"
                        If includeCommandLine Then commandLine = "<Access Denied>"
                        AppUtils.DebugLog("Processes", $"WARNING: OpenProcess/extended process info failed for PID {pid}: {ex.Message}", debugAction)
                    Finally
                        If hProc <> IntPtr.Zero Then CloseHandle(hProc)
                    End Try
                End If

                Dim totalCpu100ns As Long = spi.KernelTime + spi.UserTime
                Dim cpuPct As Double = ComputeCpuPercent(pid, totalCpu100ns, sampleTickMs)

                result.Add(New NativeProcessInfo With {
                .ProcessId = pid,
                .ParentProcessId = parentPid,
                .ImageName = imageName,
                .FullPath = fullPath,
                .CommandLine = commandLine,
                .UserName = userName,
                .DomainName = domainName,
                .Sid = sidText,
                .SessionId = spi.SessionId,
                .StartTime = NtTimeToNullableDateTime(spi.CreateTime),
                .ThreadCount = CInt(spi.NumberOfThreads),
                .HandleCount = CInt(spi.HandleCount),
                .WorkingSetBytes = spi.WorkingSetSize.ToInt64(),
                .PeakWorkingSetBytes = spi.PeakWorkingSetSize.ToInt64(),
                .VirtualMemoryBytes = spi.VirtualSize.ToInt64(),
                .PeakVirtualMemoryBytes = spi.PeakVirtualSize.ToInt64(),
                .PrivateBytes = spi.PrivatePageCount.ToInt64(),
                .PageFaultCount = spi.PageFaultCount,
                .QuotaPagedPoolBytes = spi.QuotaPagedPoolUsage.ToInt64(),
                .QuotaNonPagedPoolBytes = spi.QuotaNonPagedPoolUsage.ToInt64(),
                .PagefileUsageBytes = spi.PagefileUsage.ToInt64(),
                .PeakPagefileUsageBytes = spi.PeakPagefileUsage.ToInt64(),
                .BasePriority = spi.BasePriority,
                .PriorityClassValue = priorityClassVal,
                .PriorityClassName = priorityClassName,
                .KernelTime100ns = spi.KernelTime,
                .UserTime100ns = spi.UserTime,
                .CpuPercent = cpuPct,
                .SampleTickMs = sampleTickMs,
                .ReadOperationCount = spi.ReadOperationCount,
                .WriteOperationCount = spi.WriteOperationCount,
                .OtherOperationCount = spi.OtherOperationCount,
                .ReadTransferBytes = spi.ReadTransferCount,
                .WriteTransferBytes = spi.WriteTransferCount,
                .OtherTransferBytes = spi.OtherTransferCount
            })

                If spi.NextEntryOffset = 0UI Then Exit Do
                pCurrent = IntPtr.Add(pCurrent, CInt(spi.NextEntryOffset))
            Loop

            ResolveParentProcessNames(result)

        Catch ex As Exception
            AppUtils.DebugLog("Processes", $"ERROR: EnumerateProcessesNative failed: {ex.GetType.Name}: {ex.Message}", debugAction)
        Finally
            If buffer <> IntPtr.Zero Then Marshal.FreeHGlobal(buffer)
        End Try

        Return result
    End Function

    Private Function GetWin32ErrorMessage() As String
        Dim errorCode As Integer = Marshal.GetLastWin32Error()
        Return New Win32Exception(errorCode).Message
    End Function

    ' EnumerateModules / EnumerateManualMappedImages / TryReadExportName
    ' have moved to ProcessModuleSnapshot.  Callers now use
    ' ProcessModuleSnapshot.Enumerate(pid, hProc, includeManualMapped:=True).
    '
    ' Manual-map detection moved to ProcessModuleSnapshot.  The public
    ' entry point is ProcessModuleSnapshot.Enumerate(..., includeManualMapped:=True).
    ' GetManualMappedExports below stays here — it's a different job (walking
    ' the in-memory export table of a specific manual-mapped image).


    ' Enumerates exports of a manual-mapped DLL by walking its export directory
    ' in the target's own memory.  Returns the same "Name:0xRRRRRRRR" strings
    ' sorted by name that XExeAndXDll.GetDllExportedFunctionsFormatted produces,
    ' so DisplayForm.ViewExportedFunctions can render the result identically.
    '
    ' Design: for a manual map, sections are already relocated in place, so
    ' RVA-to-address is just (remoteBase + rva).  No RvaToOffset step is
    ' needed — that's a file-only concern.  We batch-read the three parallel
    ' arrays (Functions, Names, NameOrdinals) into local buffers so the loops
    ' avoid per-slot ReadProcessMemory calls; only the name strings themselves
    ' require a per-entry read since they are scattered pointers.
    Public Function GetManualMappedExports(pid As Integer,
                                            remoteBase As Long,
                                            Optional debugAction As Action(Of String) = Nothing
                                            ) As String()
        Dim results As New List(Of String)()

        Dim hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION Or PROCESS_VM_READ,
                                False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            AppUtils.DebugLog("MMExports",
                $"OpenProcess failed for PID {pid} " &
                $"(err {Marshal.GetLastWin32Error()})", debugAction)
            Return results.ToArray()
        End If

        Try
            ' ── PE headers: locate export directory + SizeOfImage ────────────
            Dim hdr(&HFFF) As Byte
            Dim bytesRead As Integer = 0
            If Not RpmHE(hProc, New IntPtr(remoteBase), hdr, hdr.Length, bytesRead) OrElse
               bytesRead < &H40 Then
                AppUtils.DebugLog("MMExports",
                    $"could not read headers at 0x{remoteBase:X}", debugAction)
                Return results.ToArray()
            End If

            If hdr(0) <> &H4D OrElse hdr(1) <> &H5A Then
                AppUtils.DebugLog("MMExports", "no MZ at remote base", debugAction)
                Return results.ToArray()
            End If

            Dim e_lfanew As Integer = BitConverter.ToInt32(hdr, &H3C)
            If e_lfanew <= 0 OrElse e_lfanew + &H7C > bytesRead OrElse
               hdr(e_lfanew) <> &H50 OrElse hdr(e_lfanew + 1) <> &H45 Then
                AppUtils.DebugLog("MMExports", "bad NT headers", debugAction)
                Return results.ToArray()
            End If

            ' Optional-header magic tells us where the data directories start:
            ' PE32+ (0x20B) puts DataDirectory[0] at optHdr+112 = e_lfanew+0x88;
            ' PE32  (0x10B) puts it at optHdr+96  = e_lfanew+0x78.  Anything
            ' else and we bail — this is a manual-mapped image, so both should
            ' be seen and neither is exotic enough to warrant special cases.
            Dim optMagic As UShort = BitConverter.ToUInt16(hdr, e_lfanew + &H18)
            Dim expDirOffset As Integer
            Select Case optMagic
                Case &H20BUS : expDirOffset = &H88
                Case &H10BUS : expDirOffset = &H78
                Case Else
                    AppUtils.DebugLog("MMExports",
                        $"unknown optional-header magic 0x{optMagic:X4}",
                        debugAction)
                    Return results.ToArray()
            End Select
            If e_lfanew + expDirOffset + 8 > bytesRead Then
                AppUtils.DebugLog("MMExports",
                    "data directories not fully in the header page",
                    debugAction)
                Return results.ToArray()
            End If

            Dim sizeOfImage As UInteger = BitConverter.ToUInt32(hdr, e_lfanew + &H50)
            Dim expDirRva As UInteger = BitConverter.ToUInt32(hdr, e_lfanew + expDirOffset)
            Dim expDirSize As UInteger = BitConverter.ToUInt32(hdr, e_lfanew + expDirOffset + 4)
            Dim expDirEnd As UInteger = expDirRva + expDirSize

            If expDirRva = 0UI OrElse expDirSize = 0UI OrElse
               CULng(expDirRva) + 40UL > CULng(sizeOfImage) Then
                AppUtils.DebugLog("MMExports",
                    $"no export directory (rva=0x{expDirRva:X}, size=0x{expDirSize:X})",
                    debugAction)
                Return results.ToArray()
            End If

            ' ── IMAGE_EXPORT_DIRECTORY (40 bytes) ────────────────────────────
            '   +16 Base                       (u32)
            '   +20 NumberOfFunctions          (u32)
            '   +24 NumberOfNames              (u32)
            '   +28 AddressOfFunctions         (RVA)
            '   +32 AddressOfNames             (RVA)
            '   +36 AddressOfNameOrdinals      (RVA)
            Dim expDir(39) As Byte
            If Not RpmHE(hProc, New IntPtr(remoteBase + CLng(expDirRva)),
                         expDir, expDir.Length, bytesRead) OrElse bytesRead < 40 Then
                AppUtils.DebugLog("MMExports", "could not read export directory", debugAction)
                Return results.ToArray()
            End If

            Dim ordinalBase As UInteger = BitConverter.ToUInt32(expDir, 16)
            Dim numberOfFunctions As UInteger = BitConverter.ToUInt32(expDir, 20)
            Dim numberOfNames As UInteger = BitConverter.ToUInt32(expDir, 24)
            Dim addressOfFunctions As UInteger = BitConverter.ToUInt32(expDir, 28)
            Dim addressOfNames As UInteger = BitConverter.ToUInt32(expDir, 32)
            Dim addressOfNameOrdinals As UInteger = BitConverter.ToUInt32(expDir, 36)

            If numberOfFunctions = 0UI OrElse numberOfFunctions > 65535UI Then
                AppUtils.DebugLog("MMExports",
                    $"implausible NumberOfFunctions={numberOfFunctions}",
                    debugAction)
                Return results.ToArray()
            End If

            ' ── Batch-read the three parallel arrays ─────────────────────────
            Dim funcTable(CInt(numberOfFunctions) * 4 - 1) As Byte
            If Not RpmHE(hProc, New IntPtr(remoteBase + CLng(addressOfFunctions)),
                         funcTable, funcTable.Length, bytesRead) OrElse
               bytesRead < funcTable.Length Then
                AppUtils.DebugLog("MMExports", "could not read AddressOfFunctions", debugAction)
                Return results.ToArray()
            End If

            Dim nameByOrdinalSlot As New Dictionary(Of UShort, String)()

            If numberOfNames > 0UI AndAlso numberOfNames <= 65535UI Then
                Dim nameTable(CInt(numberOfNames) * 4 - 1) As Byte
                Dim ordTable(CInt(numberOfNames) * 2 - 1) As Byte

                Dim namesOk As Boolean =
                    RpmHE(hProc, New IntPtr(remoteBase + CLng(addressOfNames)),
                          nameTable, nameTable.Length, bytesRead) AndAlso
                    bytesRead >= nameTable.Length
                Dim ordsOk As Boolean =
                    RpmHE(hProc, New IntPtr(remoteBase + CLng(addressOfNameOrdinals)),
                          ordTable, ordTable.Length, bytesRead) AndAlso
                    bytesRead >= ordTable.Length

                If namesOk AndAlso ordsOk Then
                    Dim nameBuf(511) As Byte    ' export names cap at ~512 bytes in practice
                    For i As Integer = 0 To CInt(numberOfNames) - 1
                        Try
                            Dim nameRva As UInteger = BitConverter.ToUInt32(nameTable, i * 4)
                            Dim ordSlot As UShort = BitConverter.ToUInt16(ordTable, i * 2)
                            If nameRva = 0UI OrElse CULng(nameRva) >= CULng(sizeOfImage) Then Continue For

                            Dim got As Integer = 0
                            If Not RpmHE(hProc,
                                         New IntPtr(remoteBase + CLng(nameRva)),
                                         nameBuf, nameBuf.Length, got) OrElse got < 1 Then
                                Continue For
                            End If

                            Dim strLen As Integer = Array.IndexOf(nameBuf, CByte(0), 0, got)
                            If strLen <= 0 Then Continue For

                            Dim funcName = System.Text.Encoding.ASCII.GetString(nameBuf, 0, strLen)
                            If funcName.Length > 0 Then nameByOrdinalSlot(ordSlot) = funcName
                        Catch
                            Continue For
                        End Try
                    Next
                Else
                    AppUtils.DebugLog("MMExports",
                        "could not read Name/NameOrdinal tables; " &
                        "returning ordinal-only exports.", debugAction)
                End If
            End If

            ' ── Walk AddressOfFunctions ──────────────────────────────────────
            ' Named exports:        slot has a matching name in nameByOrdinalSlot
            ' Ordinal-only exports: slot has an RVA but no name entry
            ' Forwarded exports:    RVA falls within the export directory VA range
            Dim forwardedCount As Integer = 0
            Dim ordinalOnlyCount As Integer = 0

            For slot As Integer = 0 To CInt(numberOfFunctions) - 1
                Try
                    Dim functionRva As UInteger = BitConverter.ToUInt32(funcTable, slot * 4)
                    If functionRva = 0UI Then Continue For   ' gap / unimplemented ordinal

                    If functionRva >= expDirRva AndAlso functionRva < expDirEnd Then
                        forwardedCount += 1
                        Continue For
                    End If

                    Dim exportName As String
                    If nameByOrdinalSlot.ContainsKey(CUShort(slot)) Then
                        exportName = nameByOrdinalSlot(CUShort(slot))
                    Else
                        exportName = $"#{ordinalBase + CUInt(slot)}"
                        ordinalOnlyCount += 1
                    End If

                    results.Add($"{exportName}:0x{functionRva:X8}")
                Catch
                    Continue For
                End Try
            Next

            AppUtils.DebugLog("MMExports",
                $"{results.Count} exports " &
                $"({ordinalOnlyCount} ordinal-only, {forwardedCount} forwarded/skipped) " &
                $"from 0x{remoteBase:X}", debugAction)

        Catch ex As Exception
            AppUtils.DebugLog("MMExports",
                $"ERROR: GetManualMappedExports failed for PID {pid} base 0x{remoteBase:X}: " &
                $"{ex.GetType().Name}: {ex.Message}", debugAction)
        Finally
            CloseHandle(hProc)
        End Try

        Return results.OrderBy(Function(f) f.Substring(0, f.IndexOf(":"c)),
                               StringComparer.Ordinal).ToArray()
    End Function

    ' Reads the full mapped image (size bytes starting at remoteBase) of a
    ' module in the target process.  Caller already has size from the
    ' ModuleRecord so we don't re-walk headers for it.  Returns Nothing on
    ' any failure (process gone, protected target, caller lacks RPM rights,
    ' size implausible).  The returned buffer is EXACTLY `size` bytes long —
    ' partial reads are rejected because the hex-view / hash consumer needs
    ' a stable size to show against the module's declared SizeOfImage.
    Public Function ReadMappedImage(pid As Integer,
                                     remoteBase As Long,
                                     size As UInteger,
                                     Optional debugAction As Action(Of String) = Nothing) As Byte()
        If size = 0UI OrElse size > 512UI * 1024UI * 1024UI Then
            AppUtils.DebugLog("MappedImage",
                $"ReadMappedImage: implausible size 0x{size:X} for base 0x{remoteBase:X}",
                debugAction)
            Return Nothing
        End If

        Dim hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION Or PROCESS_VM_READ,
                                False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            AppUtils.DebugLog("MappedImage",
                $"ReadMappedImage: OpenProcess failed for PID {pid} " &
                $"(err {Marshal.GetLastWin32Error()})", debugAction)
            Return Nothing
        End If

        Try
            Dim buf(CInt(size) - 1) As Byte
            Dim bytesRead As Integer = 0
            If Not RpmHE(hProc, New IntPtr(remoteBase), buf, buf.Length, bytesRead) OrElse
               bytesRead < buf.Length Then
                AppUtils.DebugLog("MappedImage",
                    $"ReadMappedImage: partial read at 0x{remoteBase:X} " &
                    $"({bytesRead}/{buf.Length} bytes)", debugAction)
                Return Nothing
            End If
            Return buf
        Catch ex As Exception
            AppUtils.DebugLog("MappedImage",
                $"ReadMappedImage: {ex.GetType().Name}: {ex.Message}", debugAction)
            Return Nothing
        Finally
            CloseHandle(hProc)
        End Try
    End Function

    ' Isolates a single executable section ('.text' when present, else the
    ' first IMAGE_SCN_MEM_EXECUTE section containing the entry point) from a
    ' mapped image in the target process, parsing only enough of the PE
    ' header to find it.  This is the memory-side counterpart of
    ' PeInspector.PickCodeSectionName + DisassembleSection, used for the
    ' "Disassemble .text" action on manual-mapped modules where there is
    ' no on-disk file.  SectionRva is in image-relative terms (ready to be
    ' handed to DisassembleBytes as its startRva); Bitness is 32 or 64.
    Public Class MappedCodeSection
        Public Property SectionBytes As Byte()
        Public Property SectionRva As UInteger
        Public Property Bitness As Integer
        Public Property SectionName As String = ".text"
    End Class

    Public Function ReadMappedCodeSection(pid As Integer,
                                           remoteBase As Long,
                                           Optional debugAction As Action(Of String) = Nothing) As MappedCodeSection
        Dim hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION Or PROCESS_VM_READ,
                                False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            AppUtils.DebugLog("MappedCode",
                $"ReadMappedCodeSection: OpenProcess failed for PID {pid} " &
                $"(err {Marshal.GetLastWin32Error()})", debugAction)
            Return Nothing
        End If

        Try
            ' One header page is enough for every normal PE — section table
            ' sits right after the optional header and section headers are
            ' only 40 bytes each.
            Dim hdr(&HFFF) As Byte
            Dim bytesRead As Integer = 0
            If Not RpmHE(hProc, New IntPtr(remoteBase), hdr, hdr.Length, bytesRead) OrElse
               bytesRead < &H100 Then
                AppUtils.DebugLog("MappedCode", "could not read headers", debugAction)
                Return Nothing
            End If

            If hdr(0) <> &H4D OrElse hdr(1) <> &H5A Then
                AppUtils.DebugLog("MappedCode", "no MZ at remote base", debugAction)
                Return Nothing
            End If

            Dim e_lfanew As Integer = BitConverter.ToInt32(hdr, &H3C)
            If e_lfanew <= 0 OrElse e_lfanew + &H108 > bytesRead OrElse
               hdr(e_lfanew) <> &H50 OrElse hdr(e_lfanew + 1) <> &H45 Then
                AppUtils.DebugLog("MappedCode", "bad NT headers", debugAction)
                Return Nothing
            End If

            Dim numberOfSections As UShort = BitConverter.ToUInt16(hdr, e_lfanew + 6)
            Dim sizeOfOptional As UShort = BitConverter.ToUInt16(hdr, e_lfanew + 20)
            Dim optMagic As UShort = BitConverter.ToUInt16(hdr, e_lfanew + &H18)
            Dim bitness As Integer
            Select Case optMagic
                Case &H10BUS : bitness = 32
                Case &H20BUS : bitness = 64
                Case Else
                    AppUtils.DebugLog("MappedCode",
                        $"unknown optional-header magic 0x{optMagic:X4}", debugAction)
                    Return Nothing
            End Select

            Dim addressOfEntryPoint As UInteger = BitConverter.ToUInt32(hdr, e_lfanew + 40)
            Dim sectionTableOffset As Integer = e_lfanew + 24 + sizeOfOptional
            If sectionTableOffset + 40 * CInt(numberOfSections) > bytesRead Then
                AppUtils.DebugLog("MappedCode", "section table past header page", debugAction)
                Return Nothing
            End If

            ' Prefer '.text' by name; otherwise the first executable section
            ' containing the entry point; otherwise the first executable
            ' section at all.  Mirrors PeInspector.PickCodeSectionName.
            Const IMAGE_SCN_MEM_EXECUTE As UInteger = &H20000000UI
            Dim pickedName As String = Nothing
            Dim pickedRva As UInteger = 0UI
            Dim pickedVSize As UInteger = 0UI
            Dim fallbackName As String = Nothing
            Dim fallbackRva As UInteger = 0UI
            Dim fallbackVSize As UInteger = 0UI

            For i As Integer = 0 To CInt(numberOfSections) - 1
                Dim off As Integer = sectionTableOffset + i * 40
                Dim nameBytes(7) As Byte
                Array.Copy(hdr, off, nameBytes, 0, 8)
                Dim nulIdx As Integer = Array.IndexOf(nameBytes, CByte(0))
                If nulIdx < 0 Then nulIdx = 8
                Dim name As String = Text.Encoding.ASCII.GetString(nameBytes, 0, nulIdx)
                Dim vSize As UInteger = BitConverter.ToUInt32(hdr, off + 8)
                Dim vAddr As UInteger = BitConverter.ToUInt32(hdr, off + 12)
                Dim chars As UInteger = BitConverter.ToUInt32(hdr, off + 36)
                If (chars And IMAGE_SCN_MEM_EXECUTE) = 0UI Then Continue For

                If name.Equals(".text", StringComparison.Ordinal) Then
                    pickedName = name
                    pickedRva = vAddr
                    pickedVSize = vSize
                    Exit For
                End If
                If fallbackName Is Nothing OrElse
                   (addressOfEntryPoint >= vAddr AndAlso addressOfEntryPoint < vAddr + vSize) Then
                    fallbackName = name
                    fallbackRva = vAddr
                    fallbackVSize = vSize
                End If
            Next

            If pickedName Is Nothing Then
                pickedName = fallbackName
                pickedRva = fallbackRva
                pickedVSize = fallbackVSize
            End If
            If pickedName Is Nothing OrElse pickedVSize = 0UI Then
                AppUtils.DebugLog("MappedCode", "no executable section found", debugAction)
                Return Nothing
            End If

            Dim secBuf(CInt(pickedVSize) - 1) As Byte
            If Not RpmHE(hProc, New IntPtr(remoteBase + CLng(pickedRva)),
                         secBuf, secBuf.Length, bytesRead) OrElse
               bytesRead < secBuf.Length Then
                AppUtils.DebugLog("MappedCode",
                    $"partial section read at RVA 0x{pickedRva:X} " &
                    $"({bytesRead}/{secBuf.Length} bytes)", debugAction)
                Return Nothing
            End If

            Return New MappedCodeSection With {
                .SectionBytes = secBuf,
                .SectionRva = pickedRva,
                .Bitness = bitness,
                .SectionName = pickedName
            }
        Catch ex As Exception
            AppUtils.DebugLog("MappedCode",
                $"ReadMappedCodeSection: {ex.GetType().Name}: {ex.Message}", debugAction)
            Return Nothing
        Finally
            CloseHandle(hProc)
        End Try
    End Function

    ' Resolves a thread start address (hex string, e.g. "0x7FFABC123456") to a
    ' human-readable symbol by walking the process module list and export table.
    ' Returns "module!export+offset", "module+offset", or an error string.
    Public Function ResolveThreadStartAddress(pid As Integer, addressHex As String) As String
        Dim va As Long
        Dim addrStr = addressHex.TrimStart("0"c).TrimStart("x"c, "X"c)
        If Not Long.TryParse(addrStr, Globalization.NumberStyles.HexNumber, Nothing, va) Then
            Return $"Could not parse address: {addressHex}"
        End If

        Dim modules = ProcessModuleSnapshot.Enumerate(pid)
        Dim containing As ProcessModuleSnapshot.ModuleRecord = Nothing
        Dim moduleBase As Long = 0

        For Each m In modules
            Dim mBase As Long = m.BaseAddress.ToInt64()
            If mBase <> 0 AndAlso va >= mBase AndAlso va < mBase + CLng(m.Size) Then
                containing = m
                moduleBase = mBase
                Exit For
            End If
        Next

        If containing Is Nothing Then Return $"0x{va:X}  (address not in any loaded module)"

        Dim rva As Long = va - moduleBase
        Dim modName = IO.Path.GetFileName(containing.FullPath)

        If Not String.IsNullOrEmpty(containing.FullPath) AndAlso IO.File.Exists(containing.FullPath) Then
            Try
                Dim pe = PeInspector.ParsePe(containing.FullPath)
                If pe?.ExportDirectory?.Functions IsNot Nothing AndAlso pe.ExportDirectory.Functions.Count > 0 Then
                    Dim bestExp As PeInspector.ExportedFunction = Nothing
                    Dim bestDelta As Long = Long.MaxValue
                    For Each exp In pe.ExportDirectory.Functions
                        If exp.IsForwarder Then Continue For
                        Dim delta = rva - CLng(exp.FunctionRva)
                        If delta >= 0 AndAlso delta < bestDelta Then
                            bestDelta = delta
                            bestExp = exp
                        End If
                    Next
                    If bestExp IsNot Nothing Then
                        Dim sym = If(String.IsNullOrEmpty(bestExp.Name), $"#{bestExp.Ordinal}", bestExp.Name)
                        Return If(bestDelta = 0, $"{modName}!{sym}", $"{modName}!{sym}+0x{bestDelta:X}")
                    End If
                End If
            Catch
                ' Fall through to base+offset
            End Try
        End If

        Return $"{modName}+0x{rva:X}"
    End Function

    Public Function EnumerateThreadsNative(
    pid As Integer,
    Optional debugAction As Action(Of String) = Nothing
) As List(Of NativeThreadInfo)

        Dim result As New List(Of NativeThreadInfo)
        Dim buffer As IntPtr = IntPtr.Zero
        Dim bufSize As UInteger = 1024UI * 1024UI ' 1 MB initial

        Try
            Dim needed As UInteger = 0UI
            Dim status As Integer
            Dim retries As Integer = 0

            Const MAX_BUFFER As Long = 128L * 1024L * 1024L ' 128 MB safety cap

            ' ── STEP 1: Query SystemProcessInformation with growth loop ─────────
            Do
                If buffer <> IntPtr.Zero Then
                    Marshal.FreeHGlobal(buffer)
                    buffer = IntPtr.Zero
                End If

                buffer = Marshal.AllocHGlobal(New IntPtr(CLng(bufSize)))
                status = NtQuerySystemInformation(
                CUInt(SystemProcessInformation),
                buffer,
                bufSize,
                needed)

                If status = STATUS_SUCCESS Then Exit Do

                If status <> STATUS_INFO_LENGTH_MISMATCH Then
                    AppUtils.DebugLog("Threads",
                    $"ERROR: NtQuerySystemInformation(SystemProcessInformation) failed, NTSTATUS=0x{status:X8}",
                    debugAction)
                    Return result
                End If

                Dim grownByNeeded64 As Long = CLng(needed) + 65536L
                Dim grownByDouble64 As Long = CLng(bufSize) * 2L
                Dim newSize64 As Long = Math.Max(grownByNeeded64, grownByDouble64)

                If newSize64 <= 0 OrElse newSize64 > MAX_BUFFER Then
                    AppUtils.DebugLog("Threads",
                    $"ERROR: Required SystemProcessInformation buffer exceeded safety cap ({MAX_BUFFER \ 1024 \ 1024} MB).",
                    debugAction)
                    Return result
                End If

                bufSize = CUInt(newSize64)
                retries += 1

                If retries > 8 Then
                    AppUtils.DebugLog("Threads",
                    "ERROR: SystemProcessInformation buffer growth exceeded 8 retries — aborting.",
                    debugAction)
                    Return result
                End If
            Loop

            AppUtils.DebugLog("Threads",
            $"NtQuerySystemInformation succeeded. Buffer={bufSize \ 1024}KB, retries={retries}",
            debugAction)

            ' ── STEP 2: Walk the variable-length process list ───────────────────
            Dim pCurrent As IntPtr = buffer
            Dim spiSize As Integer = Marshal.SizeOf(GetType(SYSTEM_PROCESS_INFORMATION_NATIVE))
            Dim stiSize As Integer = Marshal.SizeOf(GetType(SYSTEM_THREAD_INFORMATION_NATIVE))

            Dim bufferStart As Long = buffer.ToInt64()
            Dim bufferEnd As Long = bufferStart + CLng(bufSize)

            Do
                Dim currentAddr As Long = pCurrent.ToInt64()

                If currentAddr < bufferStart OrElse currentAddr + spiSize > bufferEnd Then
                    AppUtils.DebugLog("Threads",
                    "ERROR: Process entry pointer is out of buffer bounds while enumerating threads.",
                    debugAction)
                    Exit Do
                End If

                Dim spi As SYSTEM_PROCESS_INFORMATION_NATIVE =
                Marshal.PtrToStructure(Of SYSTEM_PROCESS_INFORMATION_NATIVE)(pCurrent)

                Dim currentPid As Integer = pCurrentProcessIdToInt32(spi.UniqueProcessId)

                If currentPid = pid Then
                    AppUtils.DebugLog("Threads",
                    $"Found target PID {pid}. NumberOfThreads={spi.NumberOfThreads}",
                    debugAction)

                    ' Determine how many bytes belong to this process entry.
                    Dim entryBytes As Long
                    If spi.NextEntryOffset <> 0UI Then
                        entryBytes = CLng(spi.NextEntryOffset)
                    Else
                        entryBytes = bufferEnd - currentAddr
                    End If

                    If entryBytes < spiSize Then
                        AppUtils.DebugLog("Threads",
                        $"ERROR: Process entry for PID {pid} is smaller than SYSTEM_PROCESS_INFORMATION size.",
                        debugAction)
                        Exit Do
                    End If

                    Dim availableThreadBytes As Long = entryBytes - spiSize
                    Dim maxThreadRecords As Integer = 0
                    If availableThreadBytes > 0 Then
                        maxThreadRecords = CInt(availableThreadBytes \ stiSize)
                    End If

                    Dim declaredThreadCount As Integer = CInt(spi.NumberOfThreads)
                    Dim safeThreadCount As Integer = Math.Min(declaredThreadCount, maxThreadRecords)

                    If safeThreadCount <> declaredThreadCount Then
                        AppUtils.DebugLog("Threads",
                        $"WARNING: PID {pid} declared {declaredThreadCount} thread(s), but only {safeThreadCount} record(s) fit in the entry. Clamping.",
                        debugAction)
                    End If

                    Dim pThread As IntPtr = IntPtr.Add(pCurrent, spiSize)

                    For i As Integer = 0 To safeThreadCount - 1
                        Dim threadAddr As Long = pThread.ToInt64()

                        If threadAddr < bufferStart OrElse threadAddr + stiSize > bufferEnd Then
                            AppUtils.DebugLog("Threads",
                            $"WARNING: Thread record {i} for PID {pid} would exceed buffer bounds. Stopping.",
                            debugAction)
                            Exit For
                        End If

                        Dim sti As SYSTEM_THREAD_INFORMATION_NATIVE =
                        Marshal.PtrToStructure(Of SYSTEM_THREAD_INFORMATION_NATIVE)(pThread)

                        result.Add(New NativeThreadInfo With {
                        .ThreadId = CUInt(sti.ClientId.UniqueThread.ToInt64()),
                        .OwnerProcessId = CUInt(currentPid),
                        .StartAddress = "0x" & sti.StartAddress.ToInt64().ToString("X"),
                        .Priority = sti.Priority,
                        .BasePriority = sti.BasePriority,
                        .PriorityName = DecodeThreadPriority(sti.Priority),
                        .ContextSwitches = sti.ContextSwitches,
                        .ThreadState = sti.ThreadState,
                        .ThreadStateName = DecodeThreadState(sti.ThreadState),
                        .WaitReason = sti.WaitReason,
                        .WaitReasonName = DecodeWaitReason(sti.WaitReason)
                    })

                        pThread = IntPtr.Add(pThread, stiSize)
                    Next

                    Exit Do
                End If

                If spi.NextEntryOffset = 0UI Then Exit Do

                Dim nextAddr As Long = currentAddr + CLng(spi.NextEntryOffset)
                If nextAddr <= currentAddr OrElse nextAddr > bufferEnd Then
                    AppUtils.DebugLog("Threads",
                    "ERROR: NextEntryOffset would move outside the buffer while enumerating threads.",
                    debugAction)
                    Exit Do
                End If

                pCurrent = New IntPtr(nextAddr)
            Loop

            AppUtils.DebugLog("Threads", $"PID {pid} returned {result.Count} thread(s).", debugAction)

        Catch ex As Exception
            AppUtils.DebugLog("Threads",
            $"ERROR: Unhandled exception in EnumerateThreadsNative for PID {pid}: {ex.GetType().Name}: {ex.Message}",
            debugAction)
        Finally
            If buffer <> IntPtr.Zero Then
                Marshal.FreeHGlobal(buffer)
            End If
        End Try

        Return result
    End Function

    ' Static arrays — indexed directly by enum value, O(1) decode.
    Private ReadOnly ThreadStateNames As String() = {
        "Initialized", "Ready", "Running", "Standby", "Terminated",
        "Waiting", "Transition", "DeferredReady", "GateWaitObsolete",
        "WaitingForProcessInSwap", "MaximumThreadState"
    }

    Private ReadOnly WaitReasonNames As String() = {
        "Executive", "FreePage", "PageIn", "PoolAllocation", "DelayExecution",
        "Suspended", "UserRequest", "WrExecutive", "WrFreePage", "WrPageIn",
        "WrPoolAllocation", "WrDelayExecution", "WrSuspended", "WrUserRequest",
        "WrEventPair", "WrQueue", "WrLpcReceive", "WrLpcReply",
        "WrVirtualMemory", "WrPageOut", "WrRendezvous", "WrKeyedEvent",
        "WrTerminated", "WrProcessInSwap", "WrCpuRateControl", "WrCalloutStack",
        "WrKernel", "WrResource", "WrPushLock", "WrMutex", "WrQuantumEnd",
        "WrDispatchInt", "WrPreempted", "WrYieldExecution", "WrFastMutex",
        "WrGuardedMutex", "WrRundown", "WrAlertByThreadId", "WrDeferredPreempt",
        "WrPhysicalFault", "WrIoRing", "WrMdlCache", "WrRcu",
        "MaximumWaitReason"
    }

    Private Function DecodeThreadState(value As UInteger) As String
        If value < CUInt(ThreadStateNames.Length) Then Return ThreadStateNames(CInt(value))
        Return $"UnknownThreadState ({value})"
    End Function

    Private Function DecodeWaitReason(value As UInteger) As String
        If value < CUInt(WaitReasonNames.Length) Then Return WaitReasonNames(CInt(value))
        Return $"UnknownWaitReason ({value})"
    End Function

    ' Always use ToInt64() — this module is x64-only (EnumerateHandlesForProcess guards for it)
    ' and the branch on IntPtr.Size is evaluated at JIT time anyway on x64.
    Private Function pCurrentProcessIdToInt32(hProcess As IntPtr) As Integer
        Return CInt(hProcess.ToInt64())
    End Function

    ' ─────────────────────────────────────────────────────────────────────────
    ' Network connection enumeration (IP Helper API: GetExtendedTcpTable /
    ' GetExtendedUdpTable). Maps sockets to their owning PIDs.
    '
    ' Table layout for every *_OWNER_PID table returned by these APIs is:
    '   dwNumEntries : DWORD (4 bytes)
    '   table        : array of fixed-size rows immediately following
    '
    ' Row layouts (all fields are DWORD-aligned, no padding):
    '   MIB_TCPROW_OWNER_PID   (IPv4, 24 bytes):
    '     +0  dwState  +4  dwLocalAddr  +8  dwLocalPort
    '     +12 dwRemoteAddr  +16 dwRemotePort  +20 dwOwningPid
    '   MIB_TCP6ROW_OWNER_PID  (IPv6, 56 bytes):
    '     +0  ucLocalAddr[16]  +16 dwLocalScopeId   +20 dwLocalPort
    '     +24 ucRemoteAddr[16] +40 dwRemoteScopeId  +44 dwRemotePort
    '     +48 dwState          +52 dwOwningPid
    '   MIB_UDPROW_OWNER_PID   (IPv4, 12 bytes):
    '     +0  dwLocalAddr  +4  dwLocalPort  +8  dwOwningPid
    '   MIB_UDP6ROW_OWNER_PID  (IPv6, 28 bytes):
    '     +0  ucLocalAddr[16]  +16 dwLocalScopeId  +20 dwLocalPort  +24 dwOwningPid
    '
    ' Local/remote port DWORDs only use the low 16 bits, stored in network
    ' byte order — they need a byte-swap to read as a normal port number.
    ' Local/remote address DWORDs (IPv4) are already laid out the way
    ' System.Net.IPAddress expects, so no swap is needed there.
    ' ─────────────────────────────────────────────────────────────────────────
    Private Const AF_INET As UInteger = 2UI
    Private Const AF_INET6 As UInteger = 23UI
    Private Const TCP_TABLE_OWNER_PID_ALL As Integer = 5
    Private Const UDP_TABLE_OWNER_PID As Integer = 1
    Private Const ERROR_INSUFFICIENT_BUFFER As UInteger = 122UI

    Private Const Tcp4RowSize As Integer = 24
    Private Const Tcp6RowSize As Integer = 56
    Private Const Udp4RowSize As Integer = 12
    Private Const Udp6RowSize As Integer = 28

    Private ReadOnly TcpStateNames As String() = {
        "", "CLOSED", "LISTENING", "SYN_SENT", "SYN_RCVD", "ESTABLISHED",
        "FIN_WAIT1", "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK",
        "TIME_WAIT", "DELETE_TCB"
    }

    Public Class NetworkConnectionInfo
        Public Property Protocol As String        ' "TCP" or "UDP"
        Public Property LocalAddress As String
        Public Property LocalPort As Integer
        Public Property RemoteAddress As String    ' "" for UDP (connectionless)
        Public Property RemotePort As Integer       ' 0 for UDP
        Public Property State As String             ' TCP state name; "" for UDP
        Public Property OwningPid As Integer
    End Class

    Private Function DecodeTcpState(value As UInteger) As String
        If value < CUInt(TcpStateNames.Length) Then Return TcpStateNames(CInt(value))
        Return $"Unknown ({value})"
    End Function

    ' Marshal.ReadInt32 returns a signed Int32. CUInt() on a negative value
    ' throws OverflowException (VB's numeric conversions are overflow-checked),
    ' and any IPv4 address whose first octet is >= 128 (192.x.x.x, 172.x.x.x,
    ' etc.) reads back as negative once the high bit lands in the sign bit.
    ' This reinterprets the same 4 bytes as UInteger instead of doing a
    ' checked numeric conversion, so no exception is possible.
    Private Function ToUInt32Bits(value As Integer) As UInteger
        Return BitConverter.ToUInt32(BitConverter.GetBytes(value), 0)
    End Function

    ' dwLocalPort/dwRemotePort store only the low WORD, in network byte order.
    Private Function DecodePort(rawPort As UInteger) As Integer
        Dim lo As UInteger = rawPort And &HFFFFUI
        Return CInt(((lo And &HFFUI) << 8) Or ((lo >> 8) And &HFFUI))
    End Function

    ' Inverse of DecodePort: packs a host port number (0-65535) into the
    ' network-byte-order low WORD that MIB_TCPROW's port fields expect.
    Private Function EncodePort(port As Integer) As UInteger
        Dim p As UInteger = CUInt(port) And &HFFFFUI
        Return ((p And &HFFUI) << 8) Or ((p >> 8) And &HFFUI)
    End Function

    Private Function FormatIPv4Address(addr As UInteger) As String
        Try
            Return New IPAddress(CLng(addr)).ToString()
        Catch
            Return addr.ToString()
        End Try
    End Function

    Private Function FormatIPv6Address(addrBytes As Byte(), scopeId As UInteger) As String
        Try
            Dim ip As New IPAddress(addrBytes, CLng(scopeId))
            Return ip.ToString()
        Catch
            Try
                Return New IPAddress(addrBytes).ToString()
            Catch
                Return "::"
            End Try
        End Try
    End Function

    ' Calls the given IP Helper table function with a growing buffer until it
    ' succeeds. Returns an allocated buffer the caller must Marshal.FreeHGlobal,
    ' or IntPtr.Zero on failure.
    Private Function GetIpHelperTable(isTcp As Boolean,
                                  addressFamily As UInteger,
                                  tableClass As Integer,
                                  debugAction As Action(Of String)) As IntPtr

        Dim apiName As String = If(isTcp, "GetExtendedTcpTable", "GetExtendedUdpTable")
        Dim size As UInteger = 0UI

        ' First call with a null buffer just to learn the required size.
        If isTcp Then
            GetExtendedTcpTable(IntPtr.Zero, size, True, addressFamily, tableClass, 0UI)
        Else
            GetExtendedUdpTable(IntPtr.Zero, size, True, addressFamily, tableClass, 0UI)
        End If

        If size = 0UI Then
            AppUtils.DebugLog("Network", $"ERROR: {apiName} returned a zero required size (af={addressFamily}).", debugAction)
            Return IntPtr.Zero
        End If

        Dim buffer As IntPtr = IntPtr.Zero
        Dim retries As Integer = 0

        Do
            buffer = Marshal.AllocHGlobal(New IntPtr(CLng(size)))

            Dim ret As UInteger
            If isTcp Then
                ret = GetExtendedTcpTable(buffer, size, True, addressFamily, tableClass, 0UI)
            Else
                ret = GetExtendedUdpTable(buffer, size, True, addressFamily, tableClass, 0UI)
            End If

            If ret = 0UI Then Return buffer

            Marshal.FreeHGlobal(buffer)
            buffer = IntPtr.Zero

            If ret <> ERROR_INSUFFICIENT_BUFFER Then
                AppUtils.DebugLog("Network", $"ERROR: {apiName} failed, code={ret} (af={addressFamily}).", debugAction)
                Return IntPtr.Zero
            End If

            retries += 1
        Loop While retries <= 4

        AppUtils.DebugLog("Network", $"ERROR: {apiName} buffer growth exceeded retries (af={addressFamily}).", debugAction)
        Return IntPtr.Zero
    End Function

    Private Sub ParseTcp4Table(result As List(Of NetworkConnectionInfo), pid As Integer, debugAction As Action(Of String))
        Dim buffer As IntPtr = GetIpHelperTable(True, AF_INET, TCP_TABLE_OWNER_PID_ALL, debugAction)
        If buffer = IntPtr.Zero Then Return

        Try
            Dim numEntries As Integer = Marshal.ReadInt32(buffer, 0)
            If numEntries < 0 OrElse numEntries > 200_000 Then
                AppUtils.DebugLog("Network", $"ERROR: Implausible TCP4 entry count: {numEntries}", debugAction)
                Return
            End If

            Dim rowBase As IntPtr = IntPtr.Add(buffer, 4)

            For i As Integer = 0 To numEntries - 1
                Dim row As IntPtr = IntPtr.Add(rowBase, i * Tcp4RowSize)

                Dim state As UInteger = ToUInt32Bits(Marshal.ReadInt32(row, 0))
                Dim localAddr As UInteger = ToUInt32Bits(Marshal.ReadInt32(row, 4))
                Dim localPort As UInteger = ToUInt32Bits(Marshal.ReadInt32(row, 8))
                Dim remoteAddr As UInteger = ToUInt32Bits(Marshal.ReadInt32(row, 12))
                Dim remotePort As UInteger = ToUInt32Bits(Marshal.ReadInt32(row, 16))
                Dim owningPid As Integer = Marshal.ReadInt32(row, 20)

                If owningPid <> pid Then Continue For

                result.Add(New NetworkConnectionInfo With {
                    .Protocol = "TCP",
                    .LocalAddress = FormatIPv4Address(localAddr),
                    .LocalPort = DecodePort(localPort),
                    .RemoteAddress = FormatIPv4Address(remoteAddr),
                    .RemotePort = DecodePort(remotePort),
                    .State = DecodeTcpState(state),
                    .OwningPid = owningPid
                })
            Next

        Catch ex As Exception
            AppUtils.DebugLog("Network", $"ERROR: Parsing TCP4 table: {ex.Message}", debugAction)
        Finally
            Marshal.FreeHGlobal(buffer)
        End Try
    End Sub

    Private Sub ParseTcp6Table(result As List(Of NetworkConnectionInfo), pid As Integer, debugAction As Action(Of String))
        Dim buffer As IntPtr = GetIpHelperTable(True, AF_INET6, TCP_TABLE_OWNER_PID_ALL, debugAction)
        If buffer = IntPtr.Zero Then Return

        Try
            Dim numEntries As Integer = Marshal.ReadInt32(buffer, 0)
            If numEntries < 0 OrElse numEntries > 200_000 Then
                AppUtils.DebugLog("Network", $"ERROR: Implausible TCP6 entry count: {numEntries}", debugAction)
                Return
            End If

            Dim rowBase As IntPtr = IntPtr.Add(buffer, 4)

            For i As Integer = 0 To numEntries - 1
                Dim row As IntPtr = IntPtr.Add(rowBase, i * Tcp6RowSize)

                Dim localBytes(15) As Byte
                Marshal.Copy(row, localBytes, 0, 16)
                Dim localScopeId As UInteger = ToUInt32Bits(Marshal.ReadInt32(row, 16))
                Dim localPort As UInteger = ToUInt32Bits(Marshal.ReadInt32(row, 20))

                Dim remoteBytes(15) As Byte
                Marshal.Copy(IntPtr.Add(row, 24), remoteBytes, 0, 16)
                Dim remoteScopeId As UInteger = ToUInt32Bits(Marshal.ReadInt32(row, 40))
                Dim remotePort As UInteger = ToUInt32Bits(Marshal.ReadInt32(row, 44))

                Dim state As UInteger = ToUInt32Bits(Marshal.ReadInt32(row, 48))
                Dim owningPid As Integer = Marshal.ReadInt32(row, 52)

                If owningPid <> pid Then Continue For

                result.Add(New NetworkConnectionInfo With {
                    .Protocol = "TCP",
                    .LocalAddress = FormatIPv6Address(localBytes, localScopeId),
                    .LocalPort = DecodePort(localPort),
                    .RemoteAddress = FormatIPv6Address(remoteBytes, remoteScopeId),
                    .RemotePort = DecodePort(remotePort),
                    .State = DecodeTcpState(state),
                    .OwningPid = owningPid
                })
            Next

        Catch ex As Exception
            AppUtils.DebugLog("Network", $"ERROR: Parsing TCP6 table: {ex.Message}", debugAction)
        Finally
            Marshal.FreeHGlobal(buffer)
        End Try
    End Sub

    Private Sub ParseUdp4Table(result As List(Of NetworkConnectionInfo), pid As Integer, debugAction As Action(Of String))
        Dim buffer As IntPtr = GetIpHelperTable(False, AF_INET, UDP_TABLE_OWNER_PID, debugAction)
        If buffer = IntPtr.Zero Then Return

        Try
            Dim numEntries As Integer = Marshal.ReadInt32(buffer, 0)
            If numEntries < 0 OrElse numEntries > 200_000 Then
                AppUtils.DebugLog("Network", $"ERROR: Implausible UDP4 entry count: {numEntries}", debugAction)
                Return
            End If

            Dim rowBase As IntPtr = IntPtr.Add(buffer, 4)

            For i As Integer = 0 To numEntries - 1
                Dim row As IntPtr = IntPtr.Add(rowBase, i * Udp4RowSize)

                Dim localAddr As UInteger = ToUInt32Bits(Marshal.ReadInt32(row, 0))
                Dim localPort As UInteger = ToUInt32Bits(Marshal.ReadInt32(row, 4))
                Dim owningPid As Integer = Marshal.ReadInt32(row, 8)

                If owningPid <> pid Then Continue For

                result.Add(New NetworkConnectionInfo With {
                    .Protocol = "UDP",
                    .LocalAddress = FormatIPv4Address(localAddr),
                    .LocalPort = DecodePort(localPort),
                    .RemoteAddress = "",
                    .RemotePort = 0,
                    .State = "",
                    .OwningPid = owningPid
                })
            Next

        Catch ex As Exception
            AppUtils.DebugLog("Network", $"ERROR: Parsing UDP4 table: {ex.Message}", debugAction)
        Finally
            Marshal.FreeHGlobal(buffer)
        End Try
    End Sub

    Private Sub ParseUdp6Table(result As List(Of NetworkConnectionInfo), pid As Integer, debugAction As Action(Of String))
        Dim buffer As IntPtr = GetIpHelperTable(False, AF_INET6, UDP_TABLE_OWNER_PID, debugAction)
        If buffer = IntPtr.Zero Then Return

        Try
            Dim numEntries As Integer = Marshal.ReadInt32(buffer, 0)
            If numEntries < 0 OrElse numEntries > 200_000 Then
                AppUtils.DebugLog("Network", $"ERROR: Implausible UDP6 entry count: {numEntries}", debugAction)
                Return
            End If

            Dim rowBase As IntPtr = IntPtr.Add(buffer, 4)

            For i As Integer = 0 To numEntries - 1
                Dim row As IntPtr = IntPtr.Add(rowBase, i * Udp6RowSize)

                Dim localBytes(15) As Byte
                Marshal.Copy(row, localBytes, 0, 16)
                Dim localScopeId As UInteger = ToUInt32Bits(Marshal.ReadInt32(row, 16))
                Dim localPort As UInteger = ToUInt32Bits(Marshal.ReadInt32(row, 20))
                Dim owningPid As Integer = Marshal.ReadInt32(row, 24)

                If owningPid <> pid Then Continue For

                result.Add(New NetworkConnectionInfo With {
                    .Protocol = "UDP",
                    .LocalAddress = FormatIPv6Address(localBytes, localScopeId),
                    .LocalPort = DecodePort(localPort),
                    .RemoteAddress = "",
                    .RemotePort = 0,
                    .State = "",
                    .OwningPid = owningPid
                })
            Next

        Catch ex As Exception
            AppUtils.DebugLog("Network", $"ERROR: Parsing UDP6 table: {ex.Message}", debugAction)
        Finally
            Marshal.FreeHGlobal(buffer)
        End Try
    End Sub

    ' Returns every TCP connection/listener and UDP endpoint owned by pid,
    ' across both IPv4 and IPv6. Safe to call without admin rights — IP Helper
    ' returns owning PIDs for all processes regardless of caller privilege.
    Public Function EnumerateNetworkConnections(pid As Integer,
                                            Optional debugAction As Action(Of String) = Nothing) As List(Of NetworkConnectionInfo)

        Dim result As New List(Of NetworkConnectionInfo)

        Try
            ParseTcp4Table(result, pid, debugAction)
            ParseTcp6Table(result, pid, debugAction)
            ParseUdp4Table(result, pid, debugAction)
            ParseUdp6Table(result, pid, debugAction)

            AppUtils.DebugLog("Network", $"PID {pid} has {result.Count} connection(s)/endpoint(s).", debugAction)

        Catch ex As Exception
            AppUtils.DebugLog("Network", $"ERROR: EnumerateNetworkConnections failed for PID {pid}: {ex.GetType().Name}: {ex.Message}", debugAction)
        End Try

        Return result
    End Function

    ' Forcibly terminates a local IPv4 TCP connection by setting its state to
    ' MIB_TCP_STATE_DELETE_TCB via SetTcpEntry — the legacy IP Helper call
    ' for a "close connection" feature. This
    ' only affects the local machine's TCP stack entry for the connection (the
    ' same one GetExtendedTcpTable reports); it cannot reach across the network
    ' to affect the remote endpoint directly, though the local side closing
    ' will normally cause a reset to be sent.
    ' IPv6 has no equivalent IP Helper entry point, and UDP is connectionless,
    ' so only IPv4 TCP rows are supported. Typically requires running elevated;
    ' SetTcpEntry returns a Win32 error code (0 = success) rather than throwing.
    Public Function CloseTcpConnection(localAddress As String,
                                   localPort As Integer,
                                   remoteAddress As String,
                                   remotePort As Integer,
                                   Optional debugAction As Action(Of String) = Nothing) As Boolean

        Dim localIp As IPAddress = Nothing
        Dim remoteIp As IPAddress = Nothing

        If Not IPAddress.TryParse(localAddress, localIp) OrElse localIp.AddressFamily <> AddressFamily.InterNetwork Then
            AppUtils.DebugLog("Network", $"CloseTcpConnection:local address is not a valid IPv4 address: {localAddress}", debugAction)
            Return False
        End If

        If Not IPAddress.TryParse(remoteAddress, remoteIp) OrElse remoteIp.AddressFamily <> AddressFamily.InterNetwork Then
            AppUtils.DebugLog("Network", $"CloseTcpConnection:remote address is not a valid IPv4 address: {remoteAddress}", debugAction)
            Return False
        End If

        If localPort < 0 OrElse localPort > 65535 OrElse remotePort < 0 OrElse remotePort > 65535 Then
            AppUtils.DebugLog("Network", $"CloseTcpConnection:port out of range (local={localPort}, remote={remotePort}).", debugAction)
            Return False
        End If

        Try
            Dim row As New MIB_TCPROW With {
                .dwState = 12UI, ' MIB_TCP_STATE_DELETE_TCB
                .dwLocalAddr = BitConverter.ToUInt32(localIp.GetAddressBytes(), 0),
                .dwLocalPort = EncodePort(localPort),
                .dwRemoteAddr = BitConverter.ToUInt32(remoteIp.GetAddressBytes(), 0),
                .dwRemotePort = EncodePort(remotePort)
            }

            Dim ret As UInteger = SetTcpEntry(row)

            If ret = 0UI Then
                AppUtils.DebugLog("Network", $"Closed TCP connection {localAddress}:{localPort} -> {remoteAddress}:{remotePort}.", debugAction)
                Return True
            End If

            If ret = 5UI Then
                AppUtils.DebugLog("Network", $"Access denied closing TCP connection {localAddress}:{localPort} -> {remoteAddress}:{remotePort}. Try running elevated.", debugAction)
            Else
                AppUtils.DebugLog("Network", $"SetTcpEntry failed (code={ret}) for {localAddress}:{localPort} -> {remoteAddress}:{remotePort}.", debugAction)
            End If

            Return False

        Catch ex As Exception
            AppUtils.DebugLog("Network", $"CloseTcpConnection failed: {ex.GetType().Name}: {ex.Message}", debugAction)
            Return False
        End Try
    End Function

    Public Class IpGeoInfo
        Public Property Success As Boolean
        Public Property ErrorMessage As String = ""
        Public Property Country As String = ""
        Public Property RegionName As String = ""
        Public Property City As String = ""
        Public Property Isp As String = ""
        Public Property Org As String = ""
        Public Property Asn As String = ""   ' ip-api.com's "as" field, e.g. "AS15169 Google LLC"
    End Class

    ' Shared across lookups — avoids socket exhaustion if several rows get looked
    ' up in quick succession. Short timeout since this is a single small JSON call.
    Private ReadOnly _geoHttpClient As New HttpClient() With {.Timeout = TimeSpan.FromSeconds(10)}

    ' ip-api.com (and IP geolocation services generally) have nothing useful to
    ' say about private, loopback, or link-local addresses — and querying them
    ' would just waste a call against the free tier's rate limit, so we skip the
    ' network round-trip entirely for those.
    Private Function IsPublicRoutableIp(ip As IPAddress) As Boolean
        If IPAddress.IsLoopback(ip) Then Return False
        If ip.IsIPv6LinkLocal OrElse ip.IsIPv6SiteLocal OrElse ip.IsIPv6Multicast OrElse ip.IsIPv6Teredo Then Return False

        Dim bytes = ip.GetAddressBytes()

        If ip.AddressFamily = AddressFamily.InterNetwork Then
            If bytes(0) = 10 Then Return False                                            ' 10.0.0.0/8
            If bytes(0) = 172 AndAlso bytes(1) >= 16 AndAlso bytes(1) <= 31 Then Return False ' 172.16.0.0/12
            If bytes(0) = 192 AndAlso bytes(1) = 168 Then Return False                     ' 192.168.0.0/16
            If bytes(0) = 169 AndAlso bytes(1) = 254 Then Return False                     ' 169.254.0.0/16 (link-local)
        ElseIf ip.AddressFamily = AddressFamily.InterNetworkV6 Then
            If (bytes(0) And &HFE) = &HFC Then Return False                                ' fc00::/7 (unique local)
        End If

        Return True
    End Function

    Private Function GetJsonString(root As JsonElement, propName As String) As String
        Dim el As JsonElement
        If root.TryGetProperty(propName, el) AndAlso el.ValueKind = JsonValueKind.String Then
            Return el.GetString()
        End If
        Return ""
    End Function

    ' Queries ip-api.com's free, keyless JSON endpoint for ISP/org/city/region
    ' info on a public IP address. This is a fundamentally different lookup than
    ' ResolveRemoteHost: it's WHOIS/geolocation-derived (which network block the
    ' address belongs to, and who it's registered to) rather than a DNS PTR
    ' record, so it returns useful results even for addresses with no reverse
    ' DNS configured — which, in practice, is most of them.
    '
    ' Privacy note: this sends the IP address to ip-api.com over plain HTTP —
    ' the free tier doesn't offer HTTPS. Private/loopback/link-local addresses
    ' are rejected before any network call is made. Free tier is rate-limited
    ' to roughly 45 requests/minute per caller IP.
    Public Async Function LookupIpInfoAsync(ipText As String,
                                        Optional debugAction As Action(Of String) = Nothing) As Task(Of IpGeoInfo)

        Dim result As New IpGeoInfo()

        Dim ip As IPAddress = Nothing
        If Not IPAddress.TryParse(ipText, ip) Then
            result.ErrorMessage = "Not a valid IP address."
            AppUtils.DebugLog("IPLookup", $"LookupIpInfoAsync: not a valid IP address: {ipText}", debugAction)
            Return result
        End If

        If Not IsPublicRoutableIp(ip) Then
            result.ErrorMessage = "Private/loopback/link-local addresses have no public geolocation data."
            AppUtils.DebugLog("IPLookup", $"LookupIpInfoAsync: skipping non-public address {ipText}.", debugAction)
            Return result
        End If

        Dim apiBase As String = AppSettings.IpApiBase
        If String.IsNullOrEmpty(apiBase) Then
            result.ErrorMessage = "IP geolocation lookup is disabled in settings (ip_api_base is empty)."
            AppUtils.DebugLog("IPLookup", $"LookupIpInfoAsync: disabled by settings ({ipText}).", debugAction)
            Return result
        End If

        Dim url As String = $"{apiBase}{Uri.EscapeDataString(ipText)}?fields=status,message,country,regionName,city,isp,org,as"

        Try
            Dim json As String = Await _geoHttpClient.GetStringAsync(url).ConfigureAwait(False)

            Using doc = JsonDocument.Parse(json)
                Dim root = doc.RootElement

                Dim statusEl As JsonElement
                Dim status As String = If(root.TryGetProperty("status", statusEl), statusEl.GetString(), "")

                If Not status.Equals("success", StringComparison.OrdinalIgnoreCase) Then
                    Dim msgEl As JsonElement
                    result.ErrorMessage = If(root.TryGetProperty("message", msgEl), msgEl.GetString(), "lookup failed")
                    AppUtils.DebugLog("IPLookup", $"LookupIpInfoAsync: {ipText} -> {result.ErrorMessage}", debugAction)
                    Return result
                End If

                result.Success = True
                result.Country = GetJsonString(root, "country")
                result.RegionName = GetJsonString(root, "regionName")
                result.City = GetJsonString(root, "city")
                result.Isp = GetJsonString(root, "isp")
                result.Org = GetJsonString(root, "org")
                result.Asn = GetJsonString(root, "as")
            End Using

            AppUtils.DebugLog("IPLookup", $"{ipText} -> {result.City}, {result.RegionName}, {result.Country} ({result.Isp})", debugAction)

        Catch ex As HttpRequestException
            If ex.StatusCode = HttpStatusCode.TooManyRequests Then
                result.ErrorMessage = "Rate limited by ip-api.com (free tier allows ~45 requests/minute). Try again shortly."
            Else
                result.ErrorMessage = $"Network error: {ex.Message}"
            End If
            AppUtils.DebugLog("IPLookup", $"LookupIpInfoAsync: {result.ErrorMessage} ({ipText})", debugAction)
        Catch ex As TaskCanceledException
            result.ErrorMessage = "Request timed out."
            AppUtils.DebugLog("IPLookup", $"LookupIpInfoAsync: timeout for {ipText}.", debugAction)
        Catch ex As Exception
            result.ErrorMessage = ex.Message
            AppUtils.DebugLog("IPLookup", $"LookupIpInfoAsync failed for {ipText}: {ex.GetType().Name}: {ex.Message}", debugAction)
        End Try

        Return result
    End Function

    ' ─────────────────────────────────────────────────────────────────────────
    ' Public entry points — see EnumerateHandlesForProcess below.
    ' ─────────────────────────────────────────────────────────────────────────

    ' Static lookup table — O(1) vs the O(n) Select Case it replaces.
    ' Populated once at module load; keys are the ObjectTypeIndex values from
    ' SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX on Windows 10/11 x64.
    Private ReadOnly KnownTypeNames As New Dictionary(Of UShort, String) From {
        {2US, "Type"}, {3US, "Directory"}, {4US, "SymbolicLink"}, {5US, "Token"},
        {6US, "Job"}, {7US, "Process"}, {8US, "Thread"}, {9US, "Partition"},
        {10US, "UserApcReserve"}, {11US, "IoCompletionReserve"},
        {12US, "ActivityReference"}, {13US, "ProcessStateChange"},
        {14US, "ThreadStateChange"}, {15US, "CpuPartition"},
        {16US, "PsSiloContextPaged"}, {17US, "PsSiloContextNonPaged"},
        {18US, "DebugObject"}, {19US, "Event"}, {20US, "Mutant"},
        {21US, "Callback"}, {22US, "Semaphore"}, {23US, "Timer"},
        {24US, "IRTimer"}, {25US, "Profile"}, {26US, "KeyedEvent"},
        {27US, "WindowStation"}, {28US, "Desktop"}, {29US, "Composition"},
        {30US, "RawInputManager"}, {31US, "CoreMessaging"},
        {32US, "ActivationObject"}, {33US, "TpWorkerFactory"},
        {34US, "Adapter"}, {35US, "Controller"}, {36US, "Device"},
        {37US, "Driver"}, {38US, "IoCompletion"}, {39US, "WaitCompletionPacket"},
        {40US, "File"}, {41US, "IoRing"}, {42US, "TmTm"}, {43US, "TmTx"},
        {44US, "TmRm"}, {45US, "TmEn"}, {46US, "Section"}, {47US, "Session"},
        {48US, "Key"}, {49US, "RegistryTransaction"}, {50US, "DmaAdapter"},
        {51US, "ALPC Port"}, {52US, "EnergyTracker"}, {53US, "PowerRequest"},
        {54US, "WmiGuid"}, {55US, "EtwRegistration"},
        {56US, "EtwSessionDemuxEntry"}, {57US, "EtwConsumer"},
        {58US, "CoverageSampler"}, {59US, "PcwObject"},
        {60US, "FilterConnectionPort"}, {61US, "FilterCommunicationPort"},
        {62US, "NdisCmState"}, {63US, "DxgkSharedResource"},
        {64US, "DxgkSharedKeyedMutexObject"}, {65US, "DxgkSharedSyncObject"},
        {66US, "DxgkSharedSwapChainObject"}, {67US, "DxgkDisplayManagerObject"},
        {68US, "DxgkSharedProtectedSessionObject"},
        {69US, "DxgkSharedBundleObject"}, {70US, "DxgkCompositionObject"},
        {71US, "VRegConfigurationContext"}
    }

    ' Runtime-built index→name map via NtQueryObject(ObjectAllTypesInformation).
    ' Kernel object TypeIndex values drift across Windows builds as Microsoft
    ' adds new object types; any hardcoded table goes stale and mislabels whole
    ' classes of handles (e.g. Win11 26xxx shifts everything past index 26 by
    ' +2, so Key→DmaAdapter and File→TmTm in the static fallback).  Building
    ' the map live at first use matches whatever kernel is actually running.
    Private ReadOnly RuntimeTypeNames As New Lazy(Of Dictionary(Of UShort, String))(
        AddressOf BuildRuntimeTypeMap, Threading.LazyThreadSafetyMode.ExecutionAndPublication)

    Private Function BuildRuntimeTypeMap() As Dictionary(Of UShort, String)
        Dim map As New Dictionary(Of UShort, String)
        Dim buf As IntPtr = IntPtr.Zero
        Dim size As UInteger = 65536UI

        Try
            buf = Marshal.AllocHGlobal(CInt(size))
            Dim returnLength As UInteger = 0UI
            Dim status As Integer = NtQueryObject(IntPtr.Zero, CUInt(ObjectAllTypesInformation),
                                                  buf, size, returnLength)

            ' Grow-on-overflow: STATUS_INFO_LENGTH_MISMATCH means the buffer
            ' was too small; returnLength is the required size.  Cap retries
            ' to avoid runaway loops if the driver keeps reporting growth.
            Dim retries As Integer = 0
            While status = STATUS_INFO_LENGTH_MISMATCH AndAlso retries < 4
                Marshal.FreeHGlobal(buf)
                buf = IntPtr.Zero
                size = If(returnLength > size, returnLength + 4096UI, size * 2UI)
                buf = Marshal.AllocHGlobal(CInt(size))
                status = NtQueryObject(IntPtr.Zero, CUInt(ObjectAllTypesInformation),
                                       buf, size, returnLength)
                retries += 1
            End While

            If status <> STATUS_SUCCESS Then Return map

            ' OBJECT_TYPES_INFORMATION header:
            '   +0   ULONG NumberOfTypes
            '   +8   first OBJECT_TYPE_INFORMATION (aligned to pointer size)
            Dim numTypes As Integer = Marshal.ReadInt32(buf, 0)
            Dim ptrSize As Integer = IntPtr.Size
            Dim entryOff As Long = AlignUp(4L, ptrSize)
            Dim curEntry As IntPtr = New IntPtr(buf.ToInt64() + entryOff)

            ' OBJECT_TYPE_INFORMATION layout (x64):
            '   +0x00 UNICODE_STRING TypeName  (USHORT Length, USHORT MaximumLength, PWSTR Buffer)
            '   +0x10..+0x59 counters / flags
            '   +0x5A UCHAR TypeIndex
            '   +0x68 end of struct, name data follows (aligned to ptr size)
            Const EntryStructSize As Integer = &H68
            Const TypeIndexOff As Integer = &H5A

            For i As Integer = 0 To numTypes - 1
                Dim nameLen As UShort = CUShort(Marshal.ReadInt16(curEntry, 0) And &HFFFF)
                Dim nameMaxLen As UShort = CUShort(Marshal.ReadInt16(curEntry, 2) And &HFFFF)
                Dim nameBuf As IntPtr = Marshal.ReadIntPtr(curEntry, 8)

                Dim name As String = ""
                If nameLen > 0 AndAlso nameBuf <> IntPtr.Zero Then
                    Try
                        name = Marshal.PtrToStringUni(nameBuf, nameLen \ 2)
                    Catch
                        name = ""
                    End Try
                End If

                Dim typeIdx As Byte = Marshal.ReadByte(curEntry, TypeIndexOff)
                ' Pre-Win8.1 left TypeIndex zero; fall back to array position
                ' (TypeIndex is 1-based, with index 2 being the first real type —
                ' so position i maps to real index (i+2)).
                If typeIdx = 0 Then typeIdx = CByte((i + 2) And &HFF)

                If Not String.IsNullOrEmpty(name) Then
                    map(CUShort(typeIdx)) = name
                End If

                ' Advance past struct + aligned name buffer.  The name data
                ' sits immediately after the struct and next entry is aligned
                ' to pointer size.
                Dim after As Long = curEntry.ToInt64() + EntryStructSize + CLng(nameMaxLen)
                curEntry = New IntPtr(AlignUp(after, ptrSize))
            Next

            Return map
        Catch
            Return map
        Finally
            If buf <> IntPtr.Zero Then Marshal.FreeHGlobal(buf)
        End Try
    End Function

    Private Function AlignUp(value As Long, alignment As Integer) As Long
        Dim a As Long = CLng(alignment)
        Return (value + a - 1L) And Not (a - 1L)
    End Function

    Private Function GetKnownTypeName(typeIdx As UShort) As String
        Dim name As String = Nothing
        ' Runtime map first: matches whatever Windows build is running.
        Try
            Dim rt = RuntimeTypeNames.Value
            If rt IsNot Nothing AndAlso rt.TryGetValue(typeIdx, name) Then Return name
        Catch
            ' Swallow and fall through to the static table.
        End Try
        ' Static table as a safety net for pre-Win10 builds or syscall failure.
        If KnownTypeNames.TryGetValue(typeIdx, name) Then Return name
        Return $"TypeIndex ({typeIdx})"
    End Function

    Private Function GetFilePathNonOwning(hFile As IntPtr) As String
        If hFile = IntPtr.Zero Then Return Nothing

        Try
            If GetFileType(hFile) <> FILE_TYPE_DISK Then Return Nothing

            Const FILE_NAME_NORMALIZED As Integer = 0

            Dim cap As Integer = 512

            For i As Integer = 0 To 2
                Dim sb As New System.Text.StringBuilder(cap)

                Dim n As Integer = GetFinalPathNameByHandle(
                hFile,
                sb,
                sb.Capacity,
                FILE_NAME_NORMALIZED)

                If n <= 0 Then Return Nothing

                If n >= cap Then
                    cap = n + 1
                    Continue For
                End If

                Return NormalizeFinalPath(sb.ToString())
            Next

        Catch ex As Exception
            ' GetFinalPathNameByHandle or GetFileType raised unexpectedly; treat as no path.

        End Try

        Return Nothing
    End Function


    ' ─────────────────────────────────────────────────────────────────────────
    ' Fast per-process handle enumeration for pollers (DeltaTracker etc.).
    '
    ' Walks NtQueryInformationProcess(ProcessHandleInformation) — Windows 8+
    ' — which returns only the target process's handle table.  Massive win
    ' over the old system-wide enumeration path on busy machines:
    '
    '   * ~8-16 KB buffer instead of 8+ MB (no need to receive the whole
    '     system table just to filter one PID out of it),
    '   * no linear scan of hundreds of thousands of foreign entries,
    '   * no DuplicateHandle / NtQueryObject / per-handle Thread pool for
    '     the name query pass — names are NOT resolved, that's the tradeoff.
    '
    ' On a Chrome-scale target (~600 handles) this drops from ~30-70 ms per
    ' call to well under 1 ms — enough that a 250 ms delta tracker with
    ' Handles enabled stops being visibly expensive.
    '
    ' Callers that need names (the DisplayForm handles view) should stay on
    ' EnumerateHandles.  Callers that key on handle identity for change
    ' detection are fine with what this returns.
    ' ─────────────────────────────────────────────────────────────────────────
    Private Const ProcessHandleInformation As Integer = 51

    ' PROCESS_HANDLE_TABLE_ENTRY_INFO (x64): 40 bytes.
    '   +0   HANDLE      HandleValue
    '   +8   ULONG_PTR   HandleCount
    '   +16  ULONG_PTR   PointerCount
    '   +24  ULONG       GrantedAccess
    '   +28  ULONG       ObjectTypeIndex
    '   +32  ULONG       HandleAttributes
    '   +36  ULONG       Reserved
    Private Const ProcHandleEntrySize As Integer = 40
    Private Const PhEntryOffHandle As Integer = 0
    Private Const PhEntryOffGrantedAccess As Integer = 24
    Private Const PhEntryOffObjectTypeIdx As Integer = 28
    ' PROCESS_HANDLE_SNAPSHOT_INFORMATION header (x64): NumberOfHandles
    ' (ULONG_PTR) + Reserved (ULONG_PTR) = 16 bytes before the entry array.
    Private Const ProcHandleHeaderSize As Integer = 16

    Public Function EnumerateHandlesForProcess(pid As Integer,
                                                Optional includeNames As Boolean = False,
                                                Optional debugAction As Action(Of String) = Nothing) As List(Of HandleInfo)
        Dim result As New List(Of HandleInfo)
        If pid <= 0 Then Return result
        If IntPtr.Size <> 8 Then
            AppUtils.Log("Handles", "ERROR: EnumerateHandlesForProcess currently supports x64 only.")
            Return result
        End If

        ' PROCESS_QUERY_INFORMATION as well as _LIMITED_ — a handful of Windows
        ' versions require the fuller right for ProcessHandleInformation.
        ' OpenProcess ignores extra bits the target doesn't grant so this
        ' doesn't cost us anything on the common path.  PROCESS_DUP_HANDLE
        ' is added when the caller asked for names — the one-shot handle is
        ' reused across the enumeration AND the DuplicateHandle-per-entry
        ' name query, saving a second OpenProcess/CloseHandle cycle.
        Dim access As UInteger = PROCESS_QUERY_INFORMATION Or PROCESS_QUERY_LIMITED_INFORMATION
        If includeNames Then access = access Or PROCESS_DUP_HANDLE
        Dim hProcess As IntPtr = OpenProcess(access, False, CUInt(pid))
        If hProcess = IntPtr.Zero Then
            Dim gle = Marshal.GetLastWin32Error()
            AppUtils.Log("Handles",
                $"EnumerateHandlesForProcess: OpenProcess failed for PID {pid} (err {gle}).")
            AppUtils.DebugLog("Handles",
                $"EnumerateHandlesForProcess: OpenProcess failed for PID {pid} (err {gle}).",
                debugAction)
            Return result
        End If

        Dim buffer As IntPtr = IntPtr.Zero
        Try
            ' 8 KB covers ~200 handles.  ProcessHandleInformation tells us
            ' exactly how much it needs on STATUS_INFO_LENGTH_MISMATCH, so
            ' we're done in ≤ 2 calls plus one safety retry for the case
            ' where the target's handle table grew between them.
            Dim bufSize As Integer = 8 * 1024
            Dim retLen As Integer = 0
            Dim status As Integer
            Dim retries As Integer = 0

            Do
                If buffer <> IntPtr.Zero Then
                    Marshal.FreeHGlobal(buffer)
                    buffer = IntPtr.Zero
                End If
                buffer = Marshal.AllocHGlobal(bufSize)
                status = NtQueryInformationProcess(hProcess, ProcessHandleInformation, buffer, bufSize, retLen)
                If status = 0 Then Exit Do
                If status <> STATUS_INFO_LENGTH_MISMATCH Then
                    AppUtils.Log("Handles",
                        $"EnumerateHandlesForProcess: NtQueryInformationProcess failed NTSTATUS=0x{status:X8} for PID {pid} (bufSize={bufSize}, retLen={retLen})")
                    Return result
                End If
                Dim newSize As Long = CLng(retLen) + 16384L
                ' 128 MB is far above anything a real process's handle
                ' table needs; treat it as a runaway-alloc guard.
                If newSize > 128L * 1024L * 1024L Then
                    AppUtils.Log("Handles",
                        $"EnumerateHandlesForProcess: buffer request {newSize} exceeds 128 MB cap for PID {pid}.")
                    Return result
                End If
                bufSize = CInt(newSize)
                retries += 1
                If retries > 3 Then
                    AppUtils.Log("Handles",
                        $"EnumerateHandlesForProcess: too many buffer-growth retries for PID {pid} (last retLen={retLen}).")
                    Return result
                End If
            Loop

            Dim numHandles As Long = Marshal.ReadInt64(buffer)
            Dim maxByBuffer As Long = (CLng(bufSize) - ProcHandleHeaderSize) \ ProcHandleEntrySize
            If numHandles < 0L OrElse numHandles > maxByBuffer Then
                AppUtils.Log("Handles",
                    $"EnumerateHandlesForProcess: implausible NumberOfHandles={numHandles} for PID {pid} (max by buffer={maxByBuffer}, bufSize={bufSize}, retLen={retLen}).")
                Return result
            End If

            ' Empty result on a real process is suspicious enough to surface
            If numHandles = 0L Then
                AppUtils.Log("Handles",
                    $"EnumerateHandlesForProcess: NtQueryInformationProcess succeeded but NumberOfHandles=0 for PID {pid}. bufSize={bufSize}, retLen={retLen}.")
            End If

            ' Parsed Long values kept in a parallel list so the optional
            ' name-query pass below doesn't have to re-parse the hex we
            ' just formatted for HandleInfo.HandleValue.
            Dim handleVals As New List(Of Long)(CInt(Math.Min(numHandles, 65536L)))
            Dim entryBase As IntPtr = New IntPtr(buffer.ToInt64() + ProcHandleHeaderSize)
            For i As Long = 0L To numHandles - 1L
                Dim entry As IntPtr = New IntPtr(entryBase.ToInt64() + i * ProcHandleEntrySize)
                Dim handleVal As Long = Marshal.ReadInt64(entry, PhEntryOffHandle)
                ' High bit legitimately set for GENERIC_READ etc. — read as
                ' UInteger to avoid sign extension (same reason the
                ' extended-info parser does the CUInt(Marshal.ReadInt32(...)) dance).
                Dim grantedAccess As UInteger = CUInt(Marshal.ReadInt32(entry, PhEntryOffGrantedAccess))
                ' ObjectTypeIndex here is a ULONG (32-bit) rather than the
                ' 16-bit field on SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX — mask
                ' to a UShort before looking up in KnownTypeNames.
                Dim typeIdx As UShort = CUShort(Marshal.ReadInt32(entry, PhEntryOffObjectTypeIdx) And &HFFFF)
                result.Add(New HandleInfo With {
                    .HandleValue = "0x" & handleVal.ToString("X"),
                    .ObjectType = GetKnownTypeName(typeIdx),
                    .Name = "",
                    .AccessMask = grantedAccess,
                    .AccessMaskHex = $"0x{grantedAccess:X}"
                })
                handleVals.Add(handleVal)
            Next

            ' Optional name-query pass — reuses the process handle we
            ' already have open.  Cost scales with N (DuplicateHandle +
            ' NtQueryObject per entry), gated behind a per-handle timeout
            ' to bound the pain when a target holds hung objects.
            If includeNames AndAlso result.Count > 0 Then
                Dim reqList As New List(Of HandleResolveRequest)(result.Count)
                For i As Integer = 0 To result.Count - 1
                    reqList.Add(New HandleResolveRequest With {
                        .Handle = handleVals(i),
                        .TypeHint = result(i).ObjectType
                    })
                Next
                Dim names = ResolveHandleNamesUsingProcess(
                    hProcess, reqList,
                    PerHandleTimeoutMs,       ' per-handle hang guard
                    MaxParallelNameQueries,   ' worker pool width
                    HandleNameQueryTimeoutMs, ' wall-clock cap for the whole batch
                    debugAction)
                If names IsNot Nothing AndAlso names.Count > 0 Then
                    For i As Integer = 0 To result.Count - 1
                        Dim n As String = Nothing
                        If names.TryGetValue(handleVals(i), n) AndAlso Not String.IsNullOrEmpty(n) Then
                            result(i).Name = n
                        End If
                    Next
                End If
            End If

            AppUtils.DebugLog("Handles",
                $"EnumerateHandlesForProcess: PID {pid} → {result.Count} handles (fast path, includeNames={includeNames}).",
                debugAction)
        Catch ex As Exception
            AppUtils.DebugLog("Handles",
                $"EnumerateHandlesForProcess: unhandled {ex.GetType().Name}: {ex.Message}",
                debugAction)
        Finally
            If buffer <> IntPtr.Zero Then Marshal.FreeHGlobal(buffer)
            CloseHandle(hProcess)
        End Try

        Return result
    End Function

    ' Request shape for ResolveHandleNamesUsingProcess.  Kept Private since the
    ' name-resolution API is only reached via EnumerateHandlesForProcess.
    Private Structure HandleResolveRequest
        Public Handle As Long
        Public TypeHint As String   ' "File" gets GetFinalPathNameByHandle; anything else NtQueryObject
    End Structure

    ' Inner name-query worker pool shared with EnumerateHandlesForProcess(includeNames:=True).
    ' Caller owns hProcess (must have been opened with PROCESS_DUP_HANDLE plus
    ' _QUERY_LIMITED_INFORMATION for the rest).  Workers pull requests from a
    ' shared index via Interlocked.Increment — the same pattern the old
    ' the (now-retired) system-wide enumerator used, extracted so the fast
    ' per-process path benefits from the same parallelism.
    '
    ' Two termination signals besides "queue empty":
    '   * batchStopped = 1 — set by either the wall-clock cap (batchTimeoutMs)
    '     or the stuck-queries counter (MaxStuckHandleQueries).  Whichever
    '     worker flips it logs one line and every worker exits at the top of
    '     the next iteration.
    '   * MaxStuckHandleQueries — a target with dozens of hung objects
    '     (half-open pipes, wedged mounts) would otherwise leak one query
    '     thread per remaining handle in the batch.  We cap the pain.
    '
    ' maxParallel <= 1 collapses to a single worker (serial); reqList.Count
    ' clamps numWorkers so tiny batches don't over-spawn Tasks.
    Private Function ResolveHandleNamesUsingProcess(
            hProcess As IntPtr,
            reqList As IList(Of HandleResolveRequest),
            perHandleTimeoutMs As Integer,
            maxParallel As Integer,
            batchTimeoutMs As Integer,
            debugAction As Action(Of String)) As Dictionary(Of Long, String)
        Dim result As New Dictionary(Of Long, String)
        If reqList Is Nothing OrElse reqList.Count = 0 Then Return result
        If maxParallel < 1 Then maxParallel = 1

        Dim reqArray = reqList.ToArray()
        Dim concurrent As New ConcurrentDictionary(Of Long, String)
        Dim queuedIndex As Integer = -1
        Dim stuckCount As Integer = 0
        Dim batchStopped As Integer = 0
        Dim startUtc As DateTime = DateTime.UtcNow

        Dim numWorkers As Integer = Math.Min(maxParallel, reqArray.Length)
        Dim tasks As New List(Of Task)(numWorkers)
        For w As Integer = 0 To numWorkers - 1
            tasks.Add(Task.Run(
                Sub()
                    Do
                        If Interlocked.CompareExchange(batchStopped, 0, 0) = 1 Then Exit Do

                        Dim idx = Interlocked.Increment(queuedIndex)
                        If idx >= reqArray.Length Then Exit Do

                        If batchTimeoutMs > 0 AndAlso
                           (DateTime.UtcNow - startUtc).TotalMilliseconds > batchTimeoutMs Then
                            If Interlocked.Exchange(batchStopped, 1) = 0 Then
                                AppUtils.DebugLog("Handles",
                                    $"ResolveHandleNamesUsingProcess: batch timeout {batchTimeoutMs}ms exceeded, {idx}/{reqArray.Length} attempted",
                                    debugAction)
                            End If
                            Exit Do
                        End If

                        Dim rn = ResolveOneHandleName(hProcess, reqArray(idx), perHandleTimeoutMs)
                        If rn.Timeout Then
                            Dim s = Interlocked.Increment(stuckCount)
                            If s >= MaxStuckHandleQueries Then
                                If Interlocked.Exchange(batchStopped, 1) = 0 Then
                                    AppUtils.DebugLog("Handles",
                                        $"ResolveHandleNamesUsingProcess: aborting after {s} hung queries",
                                        debugAction)
                                End If
                                Exit Do
                            End If
                        ElseIf Not String.IsNullOrEmpty(rn.Name) Then
                            concurrent(reqArray(idx).Handle) = rn.Name
                        End If
                    Loop
                End Sub))
        Next
        Task.WaitAll(tasks.ToArray())

        For Each kv In concurrent
            result(kv.Key) = kv.Value
        Next
        Return result
    End Function

    ' DuplicateHandle + NtQueryObject (or GetFinalPathNameByHandle for File)
    ' for one request, with a Thread+Join(timeout) hang guard.  Returns the
    ' name (or empty string) and whether the timeout tripped — the caller
    ' uses Timeout to bump the stuck-query counter.
    '
    ' NtQueryObject(ObjectNameInformation) can genuinely block forever on
    ' half-open synchronous pipes and wedged network mounts.  Thread.Join
    ' with a timeout is the only way to abandon that call without losing
    ' a shared worker forever.  The abandoned thread is a leak (a background
    ' Thread cannot be force-terminated) but bounded by MaxStuckHandleQueries.
    Private Function ResolveOneHandleName(hProcess As IntPtr,
                                           req As HandleResolveRequest,
                                           perHandleTimeoutMs As Integer) As (Name As String, Timeout As Boolean)
        Dim dupHandle As IntPtr = IntPtr.Zero
        Dim dupOk As Boolean = DuplicateHandle(
            hProcess, New IntPtr(req.Handle),
            GetCurrentProcess(),
            dupHandle, 0UI, False, DUPLICATE_SAME_ACCESS)
        If Not dupOk OrElse dupHandle = IntPtr.Zero Then
            dupHandle = IntPtr.Zero
            dupOk = DuplicateHandle(
                hProcess, New IntPtr(req.Handle),
                GetCurrentProcess(),
                dupHandle, &H80000000UI,   ' GENERIC_READ
                False, 0UI)
        End If
        If Not dupOk OrElse dupHandle = IntPtr.Zero Then Return ("", False)

        Dim capturedHandle As IntPtr = dupHandle
        Dim capturedType As String = req.TypeHint
        Dim nameResult As String = Nothing

        Dim queryThread As New Thread(
            Sub()
                Try
                    If String.Equals(capturedType, "File", StringComparison.OrdinalIgnoreCase) Then
                        nameResult = GetFilePathNonOwning(capturedHandle)
                    Else
                        nameResult = NtQueryObjectStringNonOwning(capturedHandle, CUInt(ObjectNameInformation))
                    End If
                Catch
                End Try
            End Sub)
        queryThread.IsBackground = True
        queryThread.Start()
        Dim finishedInTime As Boolean = queryThread.Join(perHandleTimeoutMs)
        CloseHandleOwned(dupHandle)

        Return (If(nameResult, ""), Not finishedInTime)
    End Function

    ' ─────────────────────────────────────────────────────────────────────────
    ' Helper: close a handle exactly once and zero the local copy
    ' ─────────────────────────────────────────────────────────────────────────
    Private Sub CloseHandleOwned(ByRef h As IntPtr)
        If h = IntPtr.Zero Then Return

        Dim toClose As IntPtr = h
        h = IntPtr.Zero

        Try
            CloseHandle(toClose)
        Catch
            ' Swallow close failures; caller is performing best-effort cleanup only.
        End Try
    End Sub

    ' ─────────────────────────────────────────────────────────────────────────
    ' Helper: read a UNICODE_STRING from an NtQueryObject output buffer
    ' Returns Nothing if the buffer does not contain a valid string.
    ' ─────────────────────────────────────────────────────────────────────────
    Private Function ReadUnicodeStringFromNtBuffer(buffer As IntPtr) As String
        If buffer = IntPtr.Zero Then Return Nothing

        Try
            Dim byteLen As Short = Marshal.ReadInt16(buffer, 0)   ' Length in bytes
            If byteLen <= 0 Then Return Nothing

            Dim strBuf As IntPtr = Marshal.ReadIntPtr(buffer, UniStrBufOffset)
            If strBuf = IntPtr.Zero Then Return Nothing

            Return Marshal.PtrToStringUni(strBuf, byteLen \ 2S)
        Catch
            Return Nothing
        End Try
    End Function

    ' Reads a module's live image bytes from a target process.  Used by
    ' the "Diff Live vs On-Disk" viewer to snapshot memory next to the
    ' file so HexDiffViewerForm can render the differences.  Returns
    ' Nothing on failure — the caller should already have the on-disk
    ' size to know what to expect.
    Public Function ReadModuleImage(pid As UInteger, baseAddress As ULong, size As UInteger) As Byte()
        If size = 0UI Then Return Nothing
        Dim h As IntPtr = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION,
                                       False, pid)
        If h = IntPtr.Zero Then Return Nothing
        Try
            Dim buf(CInt(size) - 1) As Byte
            Dim got As IntPtr = IntPtr.Zero
            ' ERROR_PARTIAL_COPY is acceptable — some pages inside a
            ' module (unmapped debug section, discardable data) may not
            ' be readable but the caller can still diff whatever landed.
            ReadProcessMemory(h, New IntPtr(CLng(baseAddress)), buf, New IntPtr(CInt(size)), got)
            If got.ToInt64() = 0 Then Return Nothing
            If got.ToInt64() < size Then
                Dim trimmed(CInt(got.ToInt64()) - 1) As Byte
                Array.Copy(buf, trimmed, trimmed.Length)
                Return trimmed
            End If
            Return buf
        Finally
            CloseHandle(h)
        End Try
    End Function

    Private Const PROCESS_VM_READ As UInteger = &H10UI

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function ReadProcessMemory(hProc As IntPtr, baseAddr As IntPtr,
                                       buffer As Byte(), size As IntPtr,
                                       ByRef bytesRead As IntPtr) As Boolean
    End Function

    ' ─────────────────────────────────────────────────────────────────────────
    ' Helper: synchronous NtQueryObject string query (NON-OWNING)
    ' Caller retains ownership of hObject and must close it later if needed.
    ' Used for ObjectTypeInformation.
    ' ─────────────────────────────────────────────────────────────────────────
    Private Function NtQueryObjectStringNonOwning(hObject As IntPtr,
                                              infoClass As UInteger) As String
        If hObject = IntPtr.Zero Then Return Nothing

        Dim buf As IntPtr = IntPtr.Zero
        Dim bufSize As UInteger = 4096UI

        Try
            buf = Marshal.AllocHGlobal(New IntPtr(CLng(bufSize)))

            Dim ret As UInteger = 0UI
            Dim status As Integer = NtQueryObject(hObject, infoClass, buf, bufSize, ret)

            If status = STATUS_INFO_LENGTH_MISMATCH AndAlso ret > 0UI Then
                Marshal.FreeHGlobal(buf)
                buf = IntPtr.Zero

                bufSize = ret + 64UI
                buf = Marshal.AllocHGlobal(New IntPtr(CLng(bufSize)))
                status = NtQueryObject(hObject, infoClass, buf, bufSize, ret)
            End If

            If status <> STATUS_SUCCESS Then Return Nothing

            Return ReadUnicodeStringFromNtBuffer(buf)

        Finally
            If buf <> IntPtr.Zero Then
                Marshal.FreeHGlobal(buf)
            End If
        End Try
    End Function

    ' ─────────────────────────────────────────────────────────────────────────
    ' Helper: normalize common Win32 path prefixes returned by
    ' GetFinalPathNameByHandle.
    ' ─────────────────────────────────────────────────────────────────────────
    Private Function NormalizeFinalPath(path As String) As String
        If String.IsNullOrEmpty(path) Then Return path

        If path.StartsWith("\\?\UNC\", StringComparison.OrdinalIgnoreCase) Then
            ' \\?\UNC\server\share\... -> \\server\share\...
            Return "\\" & path.Substring(8)
        End If

        If path.StartsWith("\\?\", StringComparison.OrdinalIgnoreCase) Then
            Return path.Substring(4)
        End If

        Return path
    End Function

    Public Function CloseProcHandle(targetPid As UInteger,
                                hVal As Long,
                                Optional debugAction As Action(Of String) = Nothing) As Boolean

        If hVal = 0 Then
            AppUtils.DebugLog("Handles", $"Invalid handle value 0 for PID {targetPid}.", debugAction)
            Return False
        End If

        Dim hProcess As IntPtr = OpenProcess(
        PROCESS_DUP_HANDLE Or PROCESS_QUERY_LIMITED_INFORMATION,
        False,
        targetPid)

        If hProcess = IntPtr.Zero Then
            Dim err = GetWin32ErrorMessage()
            AppUtils.DebugLog("Handles", $"OpenProcess failed for PID {targetPid}. Error={err}", debugAction)
            Return False
        End If

        Try
            ' DuplicateHandle with DUPLICATE_CLOSE_SOURCE closes the source handle in the
            ' remote process AND creates a duplicate in our process. We must close that
            ' duplicate immediately to avoid a handle leak in our own process.
            Dim dupHandle As IntPtr = IntPtr.Zero

            Dim ok As Boolean = DuplicateHandle(
            hProcess,
            New IntPtr(hVal),
            GetCurrentProcess(),   ' safer than IntPtr.Zero; ensures dupHandle is valid on success
            dupHandle,
            0UI,
            False,
            DUPLICATE_CLOSE_SOURCE)

            If ok AndAlso dupHandle <> IntPtr.Zero Then
                CloseHandle(dupHandle)   ' release the duplicate we received into our process
            End If

            If Not ok Then
                Dim err = GetWin32ErrorMessage()

                If err = 5 Then
                    AppUtils.DebugLog("Handles", $"Access denied closing handle 0x{hVal:X} in PID {targetPid}.", debugAction)
                Else
                    AppUtils.DebugLog("Handles", $"DuplicateHandle failed for PID {targetPid} Handle 0x{hVal:X}. Error={err}", debugAction)
                End If
            Else
                AppUtils.DebugLog("Handles", $"Closed handle 0x{hVal:X} in PID {targetPid}.", debugAction)
            End If

            Return ok

        Finally
            CloseHandle(hProcess)
        End Try
    End Function

    ' ─────────────────────────────────────────────────────────────────────────
    ' Handle acquisition — two DuplicateHandle-based primitives that share
    ' the same "give me a handle to what PID N has open" outcome but differ
    ' in what happens to the source:
    '   * DuplicateHandleFromProc  — non-destructive.  DUPLICATE_SAME_ACCESS
    '     only.  Source keeps its handle; kernel object refcount goes up.
    '     Both handles remain valid.
    '   * StealHandleFromProc      — destructive.  DUPLICATE_SAME_ACCESS |
    '     DUPLICATE_CLOSE_SOURCE.  Source's handle is closed atomically as
    '     part of the same call; only our duplicate survives.  Any code in
    '     the source still using that handle value gets STATUS_INVALID_HANDLE
    '     on next use.
    ' Both land the resulting local handle in the same _stolenHandles
    ' registry so the "Stolen Handles..." dialog treats them uniformly.
    ' Both need SeDebugPrivilege in most real cases — the tool enables that
    ' in MainAppForm's Load handler when running elevated.
    ' Companion to CloseProcHandle above; all three share the same primitive
    ' (kernel32!DuplicateHandle) but with different dwOptions and different
    ' handling of the returned local duplicate.
    ' ─────────────────────────────────────────────────────────────────────────

    Public Class StealResult
        Public Property Succeeded As Boolean
        Public Property LocalHandle As IntPtr
        Public Property SourcePid As UInteger
        Public Property SourceHandle As Long
        Public Property Message As String = ""
        Public Property Win32Error As Integer
    End Class

    Public Class PlantResult
        Public Property Succeeded As Boolean
        Public Property DestPid As UInteger
        Public Property DestHandle As Long
        Public Property Message As String = ""
        Public Property Win32Error As Integer
    End Class

    ' One stolen handle plus the metadata we knew at steal time.  Type +
    ' Name are snapshots (may drift if the source rebinds its handle slot,
    ' but the LocalHandle we hold still refers to the ORIGINAL kernel object
    ' — DuplicateHandle bumps its refcount).
    Public Class StolenHandleEntry
        Public Property SourcePid As UInteger
        Public Property SourceHandle As Long
        Public Property LocalHandle As IntPtr
        Public Property TypeName As String = ""
        Public Property Name As String = ""
        Public Property StolenAt As Date
    End Class

    ' Session-lifetime registry of every handle we've stolen — keyed by the
    ' (source pid, source handle) pair so a re-steal of the same slot can
    ' either reuse the existing local handle or replace it, without leaking
    ' the previous one.  Public via GetStolenHandles / TryGetStolenHandle so
    ' future object-type-specific follow-ups (Process → open in DisplayForm,
    ' Section → dump contents, Token → show privileges) can pick up handles
    ' the analyst has already stolen without re-doing the DuplicateHandle
    ' call.  Handles here live until the process exits; we don't close them
    ' on removal from the dictionary because the point is to keep them
    ' usable for the whole session.
    Private ReadOnly _stolenHandlesLock As New Object()
    Private ReadOnly _stolenHandles As New Dictionary(Of (UInteger, Long), StolenHandleEntry)()

    Public Function DuplicateHandleFromProc(sourcePid As UInteger,
                                            sourceHandle As Long,
                                            Optional typeName As String = "",
                                            Optional name As String = "",
                                            Optional debugAction As Action(Of String) = Nothing) As StealResult
        Dim r As New StealResult With {
            .SourcePid = sourcePid,
            .SourceHandle = sourceHandle
        }

        If sourceHandle = 0 OrElse sourceHandle = -1 Then
            r.Message = $"Refusing to duplicate pseudo/invalid handle 0x{sourceHandle:X}."
            AppUtils.DebugLog("Duplicate", $"{r.Message}", debugAction)
            Return r
        End If

        ' Reuse an existing duplicate if we already have one for this (pid, handle).
        ' Prevents leaking a duplicate every time the analyst right-clicks the
        ' same row twice.  If the source's handle table has since reassigned
        ' that slot to a different object, the caller can release the local
        ' copy explicitly (RemoveStolenHandle) and re-duplicate.
        SyncLock _stolenHandlesLock
            Dim existing As StolenHandleEntry = Nothing
            If _stolenHandles.TryGetValue((sourcePid, sourceHandle), existing) Then
                AppUtils.DebugLog("Duplicate",
                    $"PID {sourcePid} handle 0x{sourceHandle:X} already held " &
                    $"(local 0x{existing.LocalHandle.ToInt64():X}); returning cached copy.", debugAction)
                r.Succeeded = True
                r.LocalHandle = existing.LocalHandle
                r.Message = "already-held (cached)"
                Return r
            End If
        End SyncLock

        Dim hSource As IntPtr = OpenProcess(
            PROCESS_DUP_HANDLE Or PROCESS_QUERY_LIMITED_INFORMATION,
            False, sourcePid)
        If hSource = IntPtr.Zero Then
            r.Win32Error = Marshal.GetLastWin32Error()
            r.Message = $"OpenProcess(PROCESS_DUP_HANDLE) failed for PID {sourcePid}, err=0x{r.Win32Error:X}"
            AppUtils.DebugLog("Duplicate", $"{r.Message}", debugAction)
            Return r
        End If

        Try
            Dim dup As IntPtr = IntPtr.Zero
            Dim ok As Boolean = DuplicateHandle(
                hSource,
                New IntPtr(sourceHandle),
                GetCurrentProcess(),
                dup,
                0UI,
                False,
                DUPLICATE_SAME_ACCESS)
            If Not ok OrElse dup = IntPtr.Zero Then
                r.Win32Error = Marshal.GetLastWin32Error()
                r.Message = $"DuplicateHandle failed, err=0x{r.Win32Error:X} " &
                            "(common causes: source is a protected process, " &
                            "handle is kernel-only, or requested access is denied)."
                AppUtils.DebugLog("Duplicate", $"{r.Message}", debugAction)
                Return r
            End If

            SyncLock _stolenHandlesLock
                _stolenHandles((sourcePid, sourceHandle)) = New StolenHandleEntry With {
                    .SourcePid = sourcePid,
                    .SourceHandle = sourceHandle,
                    .LocalHandle = dup,
                    .TypeName = If(typeName, ""),
                    .Name = If(name, ""),
                    .StolenAt = Date.Now
                }
            End SyncLock

            r.Succeeded = True
            r.LocalHandle = dup
            r.Message = $"Duplicated: PID {sourcePid} handle 0x{sourceHandle:X} → local 0x{dup.ToInt64():X}"
            AppUtils.DebugLog("Duplicate", $"{r.Message}", debugAction)
            Return r
        Finally
            CloseHandle(hSource)
        End Try
    End Function

    ' True steal — DuplicateHandle with DUPLICATE_CLOSE_SOURCE so the source
    ' loses its handle as part of the same atomic call.  We keep the
    ' resulting local duplicate in _stolenHandles just like the non-
    ' destructive Duplicate path.  Deliberately does NOT reuse a cached
    ' non-destructive duplicate from earlier: the caller asked for the
    ' source to lose the handle, and returning a cached copy without
    ' touching the source would silently violate that.  If a prior
    ' non-destructive duplicate exists for the same (pid, handle), we close
    ' our stale local copy, perform the steal fresh, and store the new
    ' duplicate in its slot.
    Public Function StealHandleFromProc(sourcePid As UInteger,
                                        sourceHandle As Long,
                                        Optional typeName As String = "",
                                        Optional name As String = "",
                                        Optional debugAction As Action(Of String) = Nothing) As StealResult
        Dim r As New StealResult With {
            .SourcePid = sourcePid,
            .SourceHandle = sourceHandle
        }

        If sourceHandle = 0 OrElse sourceHandle = -1 Then
            r.Message = $"Refusing to steal pseudo/invalid handle 0x{sourceHandle:X}."
            AppUtils.DebugLog("Steal", $"{r.Message}", debugAction)
            Return r
        End If

        Dim hSource As IntPtr = OpenProcess(
            PROCESS_DUP_HANDLE Or PROCESS_QUERY_LIMITED_INFORMATION,
            False, sourcePid)
        If hSource = IntPtr.Zero Then
            r.Win32Error = Marshal.GetLastWin32Error()
            r.Message = $"OpenProcess(PROCESS_DUP_HANDLE) failed for PID {sourcePid}, err=0x{r.Win32Error:X}"
            AppUtils.DebugLog("Steal", $"{r.Message}", debugAction)
            Return r
        End If

        Try
            Dim dup As IntPtr = IntPtr.Zero
            Dim ok As Boolean = DuplicateHandle(
                hSource,
                New IntPtr(sourceHandle),
                GetCurrentProcess(),
                dup,
                0UI,
                False,
                DUPLICATE_SAME_ACCESS Or DUPLICATE_CLOSE_SOURCE)
            If Not ok OrElse dup = IntPtr.Zero Then
                r.Win32Error = Marshal.GetLastWin32Error()
                r.Message = $"DuplicateHandle(CLOSE_SOURCE) failed, err=0x{r.Win32Error:X} " &
                            "(source's handle is unchanged on failure — see MSDN DuplicateHandle)."
                AppUtils.DebugLog("Steal", $"{r.Message}", debugAction)
                Return r
            End If

            SyncLock _stolenHandlesLock
                ' Replace any stale non-destructive-duplicate entry for this
                ' (pid, handle): close the old local, install the new one.
                Dim existing As StolenHandleEntry = Nothing
                If _stolenHandles.TryGetValue((sourcePid, sourceHandle), existing) Then
                    If existing.LocalHandle <> IntPtr.Zero AndAlso existing.LocalHandle <> dup Then
                        CloseHandle(existing.LocalHandle)
                    End If
                End If
                _stolenHandles((sourcePid, sourceHandle)) = New StolenHandleEntry With {
                    .SourcePid = sourcePid,
                    .SourceHandle = sourceHandle,
                    .LocalHandle = dup,
                    .TypeName = If(typeName, ""),
                    .Name = If(name, ""),
                    .StolenAt = Date.Now
                }
            End SyncLock

            r.Succeeded = True
            r.LocalHandle = dup
            r.Message = $"Stolen: PID {sourcePid} handle 0x{sourceHandle:X} closed in source, " &
                        $"local 0x{dup.ToInt64():X} held here."
            AppUtils.DebugLog("Steal", $"{r.Message}", debugAction)
            Return r
        Finally
            CloseHandle(hSource)
        End Try
    End Function

    ' Planting: DuplicateHandle from OUR process (source) into destPid
    ' (target).  The API writes back the new handle VALUE which is
    ' meaningful in the destination's own handle table — that's what we
    ' return in PlantResult.DestHandle.  Our LOCAL copy of the handle is
    ' left intact; planting is non-destructive, so the same stolen handle
    ' can be planted into multiple destinations.  If you want to stop
    ' holding the local duplicate afterwards, pass it to RemoveStolenHandle.
    Public Function PlantHandleIntoProc(destPid As UInteger,
                                        localHandle As IntPtr,
                                        Optional debugAction As Action(Of String) = Nothing) As PlantResult
        Dim r As New PlantResult With {.DestPid = destPid}

        If localHandle = IntPtr.Zero Then
            r.Message = "Local handle is null."
            AppUtils.DebugLog("Plant", $"{r.Message}", debugAction)
            Return r
        End If

        Dim hDest As IntPtr = OpenProcess(
            PROCESS_DUP_HANDLE Or PROCESS_QUERY_LIMITED_INFORMATION,
            False, destPid)
        If hDest = IntPtr.Zero Then
            r.Win32Error = Marshal.GetLastWin32Error()
            r.Message = $"OpenProcess(PROCESS_DUP_HANDLE) failed for dest PID {destPid}, err=0x{r.Win32Error:X}"
            AppUtils.DebugLog("Plant", $"{r.Message}", debugAction)
            Return r
        End If

        Try
            Dim planted As IntPtr = IntPtr.Zero
            Dim ok As Boolean = DuplicateHandle(
                GetCurrentProcess(),
                localHandle,
                hDest,
                planted,
                0UI,
                False,
                DUPLICATE_SAME_ACCESS)
            If Not ok Then
                r.Win32Error = Marshal.GetLastWin32Error()
                r.Message = $"DuplicateHandle → dest PID {destPid} failed, err=0x{r.Win32Error:X}"
                AppUtils.DebugLog("Plant", $"{r.Message}", debugAction)
                Return r
            End If

            r.Succeeded = True
            r.DestHandle = planted.ToInt64()
            r.Message = $"Planted local 0x{localHandle.ToInt64():X} into PID {destPid} " &
                        $"as handle 0x{r.DestHandle:X}"
            AppUtils.DebugLog("Plant", $"{r.Message}", debugAction)
            Return r
        Finally
            CloseHandle(hDest)
        End Try
    End Function

    ' Snapshot of the current stolen-handle registry — safe to enumerate on
    ' any thread since it's a copy, not the live dictionary.  Future
    ' "stolen handles" viewer / "act on stolen handle" features iterate this.
    Public Function GetStolenHandles() As List(Of StolenHandleEntry)
        Dim snap As New List(Of StolenHandleEntry)()
        SyncLock _stolenHandlesLock
            snap.AddRange(_stolenHandles.Values)
        End SyncLock
        Return snap
    End Function

    Public Function TryGetStolenHandle(sourcePid As UInteger,
                                       sourceHandle As Long,
                                       ByRef entry As StolenHandleEntry) As Boolean
        SyncLock _stolenHandlesLock
            Return _stolenHandles.TryGetValue((sourcePid, sourceHandle), entry)
        End SyncLock
    End Function

    ' Closes our local duplicate and removes it from the session registry.
    ' Use when the analyst is done with a stolen handle — otherwise it lives
    ' until process exit.  Does NOT touch the source's handle.
    Public Function RemoveStolenHandle(sourcePid As UInteger, sourceHandle As Long) As Boolean
        SyncLock _stolenHandlesLock
            Dim existing As StolenHandleEntry = Nothing
            If Not _stolenHandles.TryGetValue((sourcePid, sourceHandle), existing) Then Return False
            _stolenHandles.Remove((sourcePid, sourceHandle))
            If existing.LocalHandle <> IntPtr.Zero Then CloseHandle(existing.LocalHandle)
            Return True
        End SyncLock
    End Function

    ' ─────────────────────────────────────────────────────────────────────────
    ' File access info (DACL/owner) — AccessChk-style permission inspection
    ' ─────────────────────────────────────────────────────────────────────────
    Public Class FileAccessRule
        Public Property AccountName As String = ""
        Public Property Sid As String = ""
        Public Property AceType As String = ""                  ' "Allow" / "Deny" / etc.
        Public Property IsInherited As Boolean
        Public Property InheritanceFlags As New List(Of String)
        Public Property AccessMask As UInteger
        Public Property AccessMaskHex As String = ""
        Public Property Rights As New List(Of String)           ' decoded individual access bits — ground truth
        ' Closest standard Explorer-style preset ("Full control" / "Modify" / "Read & execute" /
        ' "Read" / "Write" / "Special permissions"). An approximation for readability;
        ' Rights and AccessMaskHex above are authoritative.
        Public Property FriendlySummary As String = ""
    End Class

    Public Class FileAccessInfo
        Public Property FilePath As String = ""
        Public Property IsDirectory As Boolean
        Public Property OwnerAccountName As String = ""
        Public Property OwnerSid As String = ""
        Public Property DaclPresent As Boolean
        Public Property Rules As New List(Of FileAccessRule)
        Public Property Note As String = ""           ' informational, non-error context (e.g. no DACL present)
        Public Property ErrorMessage As String = ""
        Public ReadOnly Property Success As Boolean
            Get
                Return String.IsNullOrWhiteSpace(ErrorMessage)
            End Get
        End Property
    End Class

    ' ── P/Invoke + constants for security descriptor / ACL inspection ──────────
    Private Const SE_FILE_OBJECT As Integer = 1

    Private Const OWNER_SECURITY_INFORMATION As UInteger = &H1UI
    Private Const DACL_SECURITY_INFORMATION As UInteger = &H4UI

    Private Const AclSizeInformation As Integer = 2

    Private Const ACE_OBJECT_INHERIT_FLAG As Byte = &H1
    Private Const ACE_CONTAINER_INHERIT_FLAG As Byte = &H2
    Private Const ACE_NO_PROPAGATE_INHERIT_FLAG As Byte = &H4
    Private Const ACE_INHERIT_ONLY_FLAG As Byte = &H8
    Private Const ACE_INHERITED_FLAG As Byte = &H10

    ' Generic rights
    Private Const GENERIC_ALL As UInteger = &H10000000UI
    Private Const GENERIC_EXECUTE As UInteger = &H20000000UI
    Private Const GENERIC_WRITE As UInteger = &H40000000UI
    Private Const GENERIC_READ As UInteger = &H80000000UI

    ' Standard rights
    Private Const DELETE_ACCESS As UInteger = &H10000UI
    Private Const READ_CONTROL_ACCESS As UInteger = &H20000UI
    Private Const WRITE_DAC_ACCESS As UInteger = &H40000UI
    Private Const WRITE_OWNER_ACCESS As UInteger = &H80000UI
    Private Const STANDARD_RIGHTS_REQUIRED As UInteger = DELETE_ACCESS Or READ_CONTROL_ACCESS Or WRITE_DAC_ACCESS Or WRITE_OWNER_ACCESS

    ' File-specific rights (bit values are shared with their directory equivalents)
    Private Const FILE_READ_DATA As UInteger = &H1UI             ' = FILE_LIST_DIRECTORY
    Private Const FILE_WRITE_DATA As UInteger = &H2UI            ' = FILE_ADD_FILE
    Private Const FILE_APPEND_DATA As UInteger = &H4UI           ' = FILE_ADD_SUBDIRECTORY
    Private Const FILE_READ_EA As UInteger = &H8UI
    Private Const FILE_WRITE_EA As UInteger = &H10UI
    Private Const FILE_EXECUTE_OR_TRAVERSE As UInteger = &H20UI
    Private Const FILE_DELETE_CHILD As UInteger = &H40UI
    Private Const FILE_READ_ATTRIBUTES As UInteger = &H80UI
    Private Const FILE_WRITE_ATTRIBUTES As UInteger = &H100UI

    ' Well-known combined rights, used only to recognize the handful of
    ' presets Explorer's security UI shows.
    Private Const FILE_GENERIC_READ As UInteger = READ_CONTROL_ACCESS Or FILE_READ_DATA Or FILE_READ_ATTRIBUTES Or FILE_READ_EA Or SYNCHRONIZE
    Private Const FILE_GENERIC_WRITE As UInteger = READ_CONTROL_ACCESS Or FILE_WRITE_DATA Or FILE_WRITE_ATTRIBUTES Or FILE_WRITE_EA Or FILE_APPEND_DATA Or SYNCHRONIZE
    Private Const FILE_GENERIC_EXECUTE As UInteger = READ_CONTROL_ACCESS Or FILE_EXECUTE_OR_TRAVERSE Or FILE_READ_ATTRIBUTES Or SYNCHRONIZE
    Private Const FILE_ALL_ACCESS As UInteger = STANDARD_RIGHTS_REQUIRED Or SYNCHRONIZE Or &H1FFUI
    Private Const FILE_MODIFY_ACCESS As UInteger = DELETE_ACCESS Or FILE_GENERIC_READ Or FILE_GENERIC_WRITE Or FILE_GENERIC_EXECUTE
    Private Const FILE_READ_EXECUTE_ACCESS As UInteger = FILE_GENERIC_READ Or FILE_GENERIC_EXECUTE

    ' Ordered (bit, name) pairs for DecodeFileAccessMask, walked from
    ' high/composite bits down to the single-bit FILE_* rights so each set
    ' bit in a mask is reported exactly once.
    Private ReadOnly KnownFileAccessBits As UInteger() = {
        GENERIC_ALL, GENERIC_EXECUTE, GENERIC_WRITE, GENERIC_READ,
        WRITE_OWNER_ACCESS, WRITE_DAC_ACCESS, READ_CONTROL_ACCESS, DELETE_ACCESS, SYNCHRONIZE,
        FILE_WRITE_ATTRIBUTES, FILE_READ_ATTRIBUTES, FILE_DELETE_CHILD,
        FILE_EXECUTE_OR_TRAVERSE, FILE_WRITE_EA, FILE_READ_EA,
        FILE_APPEND_DATA, FILE_WRITE_DATA, FILE_READ_DATA
    }
    Private ReadOnly KnownFileAccessNames As String() = {
        "GENERIC_ALL", "GENERIC_EXECUTE", "GENERIC_WRITE", "GENERIC_READ",
        "WRITE_OWNER", "WRITE_DAC", "READ_CONTROL", "DELETE", "SYNCHRONIZE",
        "FILE_WRITE_ATTRIBUTES", "FILE_READ_ATTRIBUTES", "FILE_DELETE_CHILD",
        "FILE_EXECUTE/TRAVERSE", "FILE_WRITE_EA", "FILE_READ_EA",
        "FILE_APPEND_DATA/ADD_SUBDIRECTORY", "FILE_WRITE_DATA/ADD_FILE", "FILE_READ_DATA/LIST_DIRECTORY"
    }

    ' Standard + generic rights only — the subset of an access mask whose bit
    ' meanings are identical for EVERY kernel object type (file, process,
    ' thread, key, section, mutant, ...). Used by DecodeAccessMaskDetailed
    ' for handle types that don't have their own dedicated bit table like
    ' DecodeFileAccessMask does for "File". Kept as its own array (rather than
    ' slicing KnownFileAccessBits above) so it stays correct even if that
    ' File-specific table's ordering or contents change later.
    Private ReadOnly KnownStandardAccessBits As UInteger() = {
        GENERIC_ALL, GENERIC_EXECUTE, GENERIC_WRITE, GENERIC_READ,
        WRITE_OWNER_ACCESS, WRITE_DAC_ACCESS, READ_CONTROL_ACCESS, DELETE_ACCESS, SYNCHRONIZE
    }
    Private ReadOnly KnownStandardAccessNames As String() = {
        "GENERIC_ALL", "GENERIC_EXECUTE", "GENERIC_WRITE", "GENERIC_READ",
        "WRITE_OWNER", "WRITE_DAC", "READ_CONTROL", "DELETE", "SYNCHRONIZE"
    }

    ' Object-type-specific access-right bit tables, used by DecodeAccessMaskDetailed
    ' for any type listed here. Every bit/name pair below comes from a publicly
    ' documented Windows header (winnt.h, ntifs.h, or winuser.h) — composite/preset
    ' values like PROCESS_ALL_ACCESS are deliberately NOT included here, since their
    ' numeric value has changed across Windows versions (e.g. pre-Vista vs. Vista+);
    ' only the individual single-bit rights are decoded, which are stable.
    ' Keys match the exact strings GetKnownTypeName returns (see KnownTypeNames).
    ' Any object type NOT in this dictionary (ALPC Port, ETW*, Dxgk*, Composition,
    ' and other internal/undocumented kernel object types) has no publicly known
    ' bit layout to decode against, so DecodeAccessMaskDetailed correctly leaves
    ' its type-specific bits as raw hex rather than guessing.
    Private ReadOnly TypeSpecificAccessTables As New Dictionary(Of String, (Bits As UInteger(), Names As String()))(StringComparer.OrdinalIgnoreCase) From {
        {"Process", (
            New UInteger() {&H1, &H2, &H4, &H8, &H10, &H20, &H40, &H80, &H100, &H200, &H400, &H800, &H1000, &H2000},
            New String() {
                "PROCESS_TERMINATE", "PROCESS_CREATE_THREAD", "PROCESS_SET_SESSIONID", "PROCESS_VM_OPERATION",
                "PROCESS_VM_READ", "PROCESS_VM_WRITE", "PROCESS_DUP_HANDLE", "PROCESS_CREATE_PROCESS",
                "PROCESS_SET_QUOTA", "PROCESS_SET_INFORMATION", "PROCESS_QUERY_INFORMATION", "PROCESS_SUSPEND_RESUME",
                "PROCESS_QUERY_LIMITED_INFORMATION", "PROCESS_SET_LIMITED_INFORMATION"
            })},
        {"Thread", (
            New UInteger() {&H1, &H2, &H8, &H10, &H20, &H40, &H80, &H100, &H200, &H400, &H800, &H1000},
            New String() {
                "THREAD_TERMINATE", "THREAD_SUSPEND_RESUME", "THREAD_GET_CONTEXT", "THREAD_SET_CONTEXT",
                "THREAD_SET_INFORMATION", "THREAD_QUERY_INFORMATION", "THREAD_SET_THREAD_TOKEN", "THREAD_IMPERSONATE",
                "THREAD_DIRECT_IMPERSONATION", "THREAD_SET_LIMITED_INFORMATION", "THREAD_QUERY_LIMITED_INFORMATION",
                "THREAD_RESUME"
            })},
        {"Key", (
            New UInteger() {&H1, &H2, &H4, &H8, &H10, &H20, &H100, &H200},
            New String() {
                "KEY_QUERY_VALUE", "KEY_SET_VALUE", "KEY_CREATE_SUB_KEY", "KEY_ENUMERATE_SUB_KEYS",
                "KEY_NOTIFY", "KEY_CREATE_LINK", "KEY_WOW64_64KEY", "KEY_WOW64_32KEY"
            })},
        {"Section", (
            New UInteger() {&H1, &H2, &H4, &H8, &H10, &H20},
            New String() {
                "SECTION_QUERY", "SECTION_MAP_WRITE", "SECTION_MAP_READ",
                "SECTION_MAP_EXECUTE", "SECTION_EXTEND_SIZE", "SECTION_MAP_EXECUTE_EXPLICIT"
            })},
        {"Event", (New UInteger() {&H2}, New String() {"EVENT_MODIFY_STATE"})},
        {"Mutant", (New UInteger() {&H1}, New String() {"MUTANT_QUERY_STATE"})},
        {"Semaphore", (New UInteger() {&H2}, New String() {"SEMAPHORE_MODIFY_STATE"})},
        {"Timer", (
            New UInteger() {&H1, &H2},
            New String() {"TIMER_QUERY_STATE", "TIMER_MODIFY_STATE"})},
        {"Job", (
            New UInteger() {&H1, &H2, &H4, &H8, &H10, &H20},
            New String() {
                "JOB_OBJECT_ASSIGN_PROCESS", "JOB_OBJECT_SET_ATTRIBUTES", "JOB_OBJECT_QUERY",
                "JOB_OBJECT_TERMINATE", "JOB_OBJECT_SET_SECURITY_ATTRIBUTES", "JOB_OBJECT_IMPERSONATE"
            })},
        {"Token", (
            New UInteger() {&H1, &H2, &H4, &H8, &H10, &H20, &H40, &H80, &H100},
            New String() {
                "TOKEN_ASSIGN_PRIMARY", "TOKEN_DUPLICATE", "TOKEN_IMPERSONATE", "TOKEN_QUERY",
                "TOKEN_QUERY_SOURCE", "TOKEN_ADJUST_PRIVILEGES", "TOKEN_ADJUST_GROUPS",
                "TOKEN_ADJUST_DEFAULT", "TOKEN_ADJUST_SESSIONID"
            })},
        {"WindowStation", (
            New UInteger() {&H1, &H2, &H4, &H8, &H10, &H20, &H40, &H100, &H200},
            New String() {
                "WINSTA_ENUMDESKTOPS", "WINSTA_READATTRIBUTES", "WINSTA_ACCESSCLIPBOARD", "WINSTA_CREATEDESKTOP",
                "WINSTA_WRITEATTRIBUTES", "WINSTA_ACCESSGLOBALATOMS", "WINSTA_EXITWINDOWS",
                "WINSTA_ENUMERATE", "WINSTA_READSCREEN"
            })},
        {"Desktop", (
            New UInteger() {&H1, &H2, &H4, &H8, &H10, &H20, &H40, &H80, &H100},
            New String() {
                "DESKTOP_READOBJECTS", "DESKTOP_CREATEWINDOW", "DESKTOP_CREATEMENU", "DESKTOP_HOOKCONTROL",
                "DESKTOP_JOURNALRECORD", "DESKTOP_JOURNALPLAYBACK", "DESKTOP_ENUMERATE",
                "DESKTOP_WRITEOBJECTS", "DESKTOP_SWITCHDESKTOP"
            })},
        {"Directory", (
            New UInteger() {&H1, &H2, &H4, &H8},
            New String() {"DIRECTORY_QUERY", "DIRECTORY_TRAVERSE", "DIRECTORY_CREATE_OBJECT", "DIRECTORY_CREATE_SUBDIRECTORY"})},
        {"SymbolicLink", (New UInteger() {&H1}, New String() {"SYMBOLIC_LINK_QUERY"})},
        {"IoCompletion", (
            New UInteger() {&H1, &H2},
            New String() {"IO_COMPLETION_QUERY_STATE", "IO_COMPLETION_MODIFY_STATE"})}
    }

    <StructLayout(LayoutKind.Sequential)>
    Private Structure ACL_SIZE_INFORMATION
        Public AceCount As UInteger
        Public AclBytesInUse As UInteger
        Public AclBytesFree As UInteger
    End Structure

    <DllImport("advapi32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function GetNamedSecurityInfo(
                        pObjectName As String,
                        ObjectType As Integer,
                        SecurityInfo As UInteger,
                        ByRef ppsidOwner As IntPtr,
                        ByRef ppsidGroup As IntPtr,
                        ByRef ppDacl As IntPtr,
                        ByRef ppSacl As IntPtr,
                        ByRef ppSecurityDescriptor As IntPtr
                    ) As Integer   ' returns a Win32 error code directly (0 = ERROR_SUCCESS), not a BOOL
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Function GetAclInformation(
                        pAcl As IntPtr,
                        pAclInformation As IntPtr,
                        nAclInformationLength As UInteger,
                        dwAclInformationClass As Integer
                    ) As Boolean
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Function GetAce(
                        pAcl As IntPtr,
                        dwAceIndex As UInteger,
                        ByRef pAce As IntPtr
                    ) As Boolean
    End Function

    ' ─────────────────────────────────────────────────────────────────────────
    ' Helper: resolve a raw SID pointer to "DOMAIN\Account" plus its S-1-5-...
    ' text form. Reuses the same LookupAccountSid/ConvertSidToStringSid
    ' P/Invokes already declared above for process-owner resolution. Returns
    ' False only on outright failure — a SID that can't be resolved to a
    ' friendly name still yields a SID string.
    ' ─────────────────────────────────────────────────────────────────────────
    Private Function ResolveSidToAccountAndString(sidPtr As IntPtr,
                                               ByRef accountName As String,
                                               ByRef sidString As String) As Boolean
        accountName = Nothing
        sidString = Nothing

        If sidPtr = IntPtr.Zero Then Return False

        Try
            Dim pStringSid As IntPtr = IntPtr.Zero
            If ConvertSidToStringSid(sidPtr, pStringSid) AndAlso pStringSid <> IntPtr.Zero Then
                sidString = Marshal.PtrToStringUni(pStringSid)
                LocalFree(pStringSid)
            End If

            Dim cchName As Integer = 256
            Dim cchDomain As Integer = 256
            Dim nameSb As New StringBuilder(cchName)
            Dim domainSb As New StringBuilder(cchDomain)
            Dim sidUse As Integer = 0

            If LookupAccountSid(Nothing, sidPtr, nameSb, cchName, domainSb, cchDomain, sidUse) Then
                Dim domain As String = domainSb.ToString()
                Dim nm As String = nameSb.ToString()
                accountName = If(String.IsNullOrWhiteSpace(domain), nm, $"{domain}\{nm}")
            End If

            Return True
        Catch
            Return False
        End Try
    End Function

    Private Function DecodeAceTypeName(aceType As Byte) As String
        Select Case aceType
            Case 0 : Return "Allow"
            Case 1 : Return "Deny"
            Case 2 : Return "Audit"
            Case 3 : Return "Alarm"
            Case 5 : Return "Allow (Object)"
            Case 6 : Return "Deny (Object)"
            Case 9 : Return "Allow (Callback)"
            Case 10 : Return "Deny (Callback)"
            Case Else : Return $"Unknown (0x{aceType:X})"
        End Select
    End Function

    Private Function DecodeAceFlags(aceFlags As Byte) As List(Of String)
        Dim list As New List(Of String)
        If (aceFlags And ACE_OBJECT_INHERIT_FLAG) <> 0 Then list.Add("ObjectInherit")
        If (aceFlags And ACE_CONTAINER_INHERIT_FLAG) <> 0 Then list.Add("ContainerInherit")
        If (aceFlags And ACE_NO_PROPAGATE_INHERIT_FLAG) <> 0 Then list.Add("NoPropagateInherit")
        If (aceFlags And ACE_INHERIT_ONLY_FLAG) <> 0 Then list.Add("InheritOnly")
        If (aceFlags And ACE_INHERITED_FLAG) <> 0 Then list.Add("Inherited")
        Return list
    End Function

    ' Decodes every recognized bit in an access mask exactly once; any
    ' leftover bits (vendor-specific or future flags) are reported as a
    ' single raw-hex remainder rather than silently dropped.
    Private Function DecodeFileAccessMask(mask As UInteger) As List(Of String)
        Dim flags As New List(Of String)
        Dim remaining As UInteger = mask

        For i As Integer = 0 To KnownFileAccessBits.Length - 1
            Dim bit As UInteger = KnownFileAccessBits(i)
            If bit <> 0UI AndAlso (remaining And bit) = bit Then
                flags.Add(KnownFileAccessNames(i))
                remaining = remaining And (Not bit)
            End If
        Next

        If remaining <> 0UI Then
            flags.Add($"UNKNOWN_BITS(0x{remaining:X})")
        End If

        Return flags
    End Function

    ' Decodes a raw GrantedAccess mask from the handle table for display in the
    ' "Decode Access Flags" context-menu action. Object-specific access rights
    ' (the low bits below the standard/generic ones) mean something different
    ' for every kernel object type — Process, Thread, Key, Section, Mutant,
    ' Token, etc. all define their own bit layouts. "File" is handled by the
    ' existing DecodeFileAccessMask (shared with the DACL/ACE inspection
    ' feature); every other type listed in TypeSpecificAccessTables above gets
    ' its type-specific bits decoded from that table. Object types with no
    ' entry there (internal/undocumented kernel object types — ALPC Port,
    ' ETW*, Dxgk*, ...) still get their standard/generic rights named
    ' correctly (those bits are universal), with any remaining bits reported
    ' as raw hex rather than guessed — a wrong name would be worse than an
    ' honest "not decoded for this type".
    ' True when DecodeAccessMaskDetailed can fully decode every bit for this
    ' object type (it's "File", or it has an entry in TypeSpecificAccessTables)
    ' rather than falling back to standard-rights-only + raw hex for the rest.
    ' Callers (e.g. the "Decode Access Flags" popup) use this to decide whether
    ' a "not fully decoded for this type" caveat is actually warranted.
    Public Function IsAccessMaskFullyDecodable(objectTypeName As String) As Boolean
        Dim typeNorm As String = If(objectTypeName, "").Trim()
        Return typeNorm.Equals("File", StringComparison.OrdinalIgnoreCase) OrElse
               TypeSpecificAccessTables.ContainsKey(typeNorm)
    End Function

    ' Public accessors for the standard + per-type access-bit tables so
    ' UI code can build "pick which rights to include" dialogs without
    ' redefining the bit → name mapping.  Standard bits come from every
    ' object type; per-type bits are keyed on the same names Handle-view
    ' rows carry in their Type column.
    Public Function GetStandardAccessBits() As (Bits As UInteger(), Names As String())
        Return (KnownStandardAccessBits, KnownStandardAccessNames)
    End Function

    Public Function GetTypeSpecificAccessBits(objectTypeName As String) As (Bits As UInteger(), Names As String())
        Dim typeNorm As String = If(objectTypeName, "").Trim()
        If typeNorm.Equals("File", StringComparison.OrdinalIgnoreCase) Then
            Return (KnownFileAccessBits, KnownFileAccessNames)
        End If
        Dim table As (Bits As UInteger(), Names As String()) = Nothing
        If TypeSpecificAccessTables.TryGetValue(typeNorm, table) Then Return table
        Return (New UInteger() {}, New String() {})
    End Function

    Public Function DecodeAccessMaskDetailed(mask As UInteger, objectTypeName As String) As List(Of String)
        Dim typeNorm As String = If(objectTypeName, "").Trim()

        If typeNorm.Equals("File", StringComparison.OrdinalIgnoreCase) Then
            Return DecodeFileAccessMask(mask)
        End If

        Dim flags As New List(Of String)
        Dim remaining As UInteger = mask

        ' Standard/generic rights first — universal across every object type.
        For i As Integer = 0 To KnownStandardAccessBits.Length - 1
            Dim bit As UInteger = KnownStandardAccessBits(i)
            If bit <> 0UI AndAlso (remaining And bit) = bit Then
                flags.Add(KnownStandardAccessNames(i))
                remaining = remaining And (Not bit)
            End If
        Next

        ' Object-type-specific rights, if this type has a documented bit table.
        Dim hasTypeTable As Boolean = False
        Dim typeTable As (Bits As UInteger(), Names As String()) = Nothing
        If TypeSpecificAccessTables.TryGetValue(typeNorm, typeTable) Then
            hasTypeTable = True
            For i As Integer = 0 To typeTable.Bits.Length - 1
                Dim bit As UInteger = typeTable.Bits(i)
                If bit <> 0UI AndAlso (remaining And bit) = bit Then
                    flags.Add(typeTable.Names(i))
                    remaining = remaining And (Not bit)
                End If
            Next
        End If

        If remaining <> 0UI Then
            If hasTypeTable Then
                ' A documented table exists for this type but some bits still
                ' didn't match anything in it — likely a newer/reserved bit.
                flags.Add($"UNKNOWN_BITS(0x{remaining:X})")
            Else
                flags.Add($"0x{remaining:X} (object-type-specific bits — not decoded for '{typeNorm}')")
            End If
        End If

        Return flags
    End Function

    ' Best-effort match against the handful of presets Explorer's security UI
    ' shows (Full control / Modify / Read & execute / Read / Write). Anything
    ' that doesn't land on one of those exact combinations is reported as
    ' "Special permissions" — callers should treat Rights/AccessMaskHex as
    ' the ground truth, this is only a readability aid.
    Private Function DecodeFriendlySummary(mask As UInteger) As String
        Select Case mask
            Case FILE_ALL_ACCESS : Return "Full control"
            Case FILE_MODIFY_ACCESS : Return "Modify"
            Case FILE_READ_EXECUTE_ACCESS : Return "Read & execute"
            Case FILE_GENERIC_READ : Return "Read"
            Case FILE_GENERIC_WRITE : Return "Write"
            Case 0UI : Return "(none)"
            Case Else : Return "Special permissions"
        End Select
    End Function

    ' ─────────────────────────────────────────────────────────────────────────
    ' GetFileAccessInfo — AccessChk-style DACL/owner inspection for a single
    ' file or directory. Reads the security descriptor via
    ' GetNamedSecurityInfo (no SeSecurityPrivilege/SACL access required) and
    ' decodes the owner plus every Allow/Deny ACE in the DACL. Works without
    ' elevation as long as the caller has READ_CONTROL on the target.
    ' ─────────────────────────────────────────────────────────────────────────
    Public Function GetFileAccessInfo(path As String,
                                  Optional debugAction As Action(Of String) = Nothing) As FileAccessInfo

        Dim result As New FileAccessInfo With {.FilePath = path}

        If String.IsNullOrWhiteSpace(path) Then
            result.ErrorMessage = "Path is empty."
            Return result
        End If

        Dim fileExists As Boolean = System.IO.File.Exists(path)
        Dim dirExists As Boolean = System.IO.Directory.Exists(path)

        If Not fileExists AndAlso Not dirExists Then
            result.ErrorMessage = "Path does not exist."
            AppUtils.DebugLog("AccessInfo", $"ERROR: GetFileAccessInfo: '{path}' does not exist.", debugAction)
            Return result
        End If

        result.IsDirectory = dirExists AndAlso Not fileExists

        Dim pSidOwner As IntPtr = IntPtr.Zero
        Dim pSidGroup As IntPtr = IntPtr.Zero
        Dim pDacl As IntPtr = IntPtr.Zero
        Dim pSacl As IntPtr = IntPtr.Zero
        Dim pSd As IntPtr = IntPtr.Zero   ' must be freed with LocalFree on success

        Try
            Dim secInfo As UInteger = OWNER_SECURITY_INFORMATION Or DACL_SECURITY_INFORMATION

            Dim status As Integer = GetNamedSecurityInfo(
                path,
                SE_FILE_OBJECT,
                secInfo,
                pSidOwner,
                pSidGroup,
                pDacl,
                pSacl,
                pSd)

            If status <> 0 Then  ' GetNamedSecurityInfo returns the Win32 error code directly
                Dim errMsg As String = New Win32Exception(status).Message
                result.ErrorMessage = $"GetNamedSecurityInfo failed: {errMsg} (code {status})"
                AppUtils.DebugLog("AccessInfo", $"ERROR: GetFileAccessInfo: {result.ErrorMessage} for '{path}'.", debugAction)
                Return result
            End If

            If pSidOwner <> IntPtr.Zero Then
                Dim ownerName As String = Nothing
                Dim ownerSidText As String = Nothing
                ResolveSidToAccountAndString(pSidOwner, ownerName, ownerSidText)
                result.OwnerAccountName = If(ownerName, "")
                result.OwnerSid = If(ownerSidText, "")
            End If

            ' A Nothing DACL pointer is a distinct state from an empty DACL:
            ' it means no DACL is present at all, which grants implicit full
            ' access to everyone — surface that explicitly rather than
            ' reporting zero rules and looking like a locked-down file.
            If pDacl = IntPtr.Zero Then
                result.DaclPresent = False
                result.Note = "No DACL present — implicit full access for everyone."
                AppUtils.DebugLog("AccessInfo", $"'{path}': {result.Note}", debugAction)
                Return result
            End If

            result.DaclPresent = True

            Dim aclSizeBuf As IntPtr = IntPtr.Zero
            Try
                Dim aclSizeBytes As UInteger = CUInt(Marshal.SizeOf(GetType(ACL_SIZE_INFORMATION)))
                aclSizeBuf = Marshal.AllocHGlobal(New IntPtr(CLng(aclSizeBytes)))

                If Not GetAclInformation(pDacl, aclSizeBuf, aclSizeBytes, AclSizeInformation) Then
                    Dim err = GetWin32ErrorMessage()
                    result.ErrorMessage = $"GetAclInformation failed: {err}"
                    AppUtils.DebugLog("AccessInfo", $"ERROR: GetFileAccessInfo: {result.ErrorMessage} for '{path}'.", debugAction)
                    Return result
                End If

                Dim sizeInfo As ACL_SIZE_INFORMATION = Marshal.PtrToStructure(Of ACL_SIZE_INFORMATION)(aclSizeBuf)

                If sizeInfo.AceCount > 0UI Then
                    For i As UInteger = 0UI To sizeInfo.AceCount - 1UI
                        Dim pAce As IntPtr = IntPtr.Zero
                        If Not GetAce(pDacl, i, pAce) Then Continue For

                        Try
                            Dim aceType As Byte = Marshal.ReadByte(pAce, 0)
                            Dim aceFlags As Byte = Marshal.ReadByte(pAce, 1)

                            Select Case aceType
                                Case 0, 1, 9, 10   ' Allow / Deny / Allow-Callback / Deny-Callback —
                                    ' the only types where Mask@4 / SID@8 layout applies.
                                    Dim mask As UInteger = CUInt(Marshal.ReadInt32(pAce, 4))
                                    Dim pSid As IntPtr = IntPtr.Add(pAce, 8)

                                    Dim acctName As String = Nothing
                                    Dim sidText As String = Nothing
                                    ResolveSidToAccountAndString(pSid, acctName, sidText)

                                    result.Rules.Add(New FileAccessRule With {
                                        .AccountName = If(String.IsNullOrWhiteSpace(acctName), "<Unresolved SID>", acctName),
                                        .Sid = If(sidText, ""),
                                        .AceType = DecodeAceTypeName(aceType),
                                        .IsInherited = (aceFlags And ACE_INHERITED_FLAG) <> 0,
                                        .InheritanceFlags = DecodeAceFlags(aceFlags),
                                        .AccessMask = mask,
                                        .AccessMaskHex = $"0x{mask:X}",
                                        .Rights = DecodeFileAccessMask(mask),
                                        .FriendlySummary = DecodeFriendlySummary(mask)
                                    })

                                Case Else
                                    ' Object-specific / audit / other uncommon ACE types insert
                                    ' different fields before the mask/SID; rather than risk
                                    ' misreading the SID with the simple layout above, surface
                                    ' that the ACE exists without decoding its contents.
                                    result.Rules.Add(New FileAccessRule With {
                                        .AccountName = "<not decoded — uncommon ACE type>",
                                        .AceType = DecodeAceTypeName(aceType),
                                        .InheritanceFlags = DecodeAceFlags(aceFlags),
                                        .FriendlySummary = "(unsupported ACE layout)"
                                    })
                            End Select
                        Catch ex As Exception
                            AppUtils.DebugLog("AccessInfo", $"WARNING: GetFileAccessInfo: failed to decode ACE #{i} for '{path}': {ex.Message}", debugAction)
                        End Try
                    Next
                End If

            Finally
                If aclSizeBuf <> IntPtr.Zero Then Marshal.FreeHGlobal(aclSizeBuf)
            End Try

            AppUtils.DebugLog("AccessInfo", $"'{path}': owner={result.OwnerAccountName}, {result.Rules.Count} ACE(s).", debugAction)

        Catch ex As Exception
            result.ErrorMessage = $"GetFileAccessInfo: {ex.Message}"
            AppUtils.DebugLog("AccessInfo", $"ERROR: GetFileAccessInfo failed for '{path}': {ex.GetType.Name}: {ex.Message}", debugAction)
        Finally
            If pSd <> IntPtr.Zero Then LocalFree(pSd)
        End Try

        Return result
    End Function

    ' ─────────────────────────────────────────────────────────────────────────
    ' ─────────────────────────────────────────────────────────────────────────
    ' Heap block enumeration (Toolhelp32)
    ' ─────────────────────────────────────────────────────────────────────────
    Private Const TH32CS_SNAPHEAPLIST As UInteger = &H1UI
    Private Const LF32_FIXED As UInteger = &H1UI
    Private Const LF32_FREE As UInteger = &H2UI
    Private Const LF32_MOVEABLE As UInteger = &H4UI

    <StructLayout(LayoutKind.Sequential)>
    Private Structure HEAPLIST32
        Public dwSize As IntPtr
        Public th32ProcessID As UInteger
        Public th32HeapID As IntPtr
        Public dwFlags As UInteger
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure HEAPENTRY32
        Public dwSize As IntPtr
        Public hHandle As IntPtr
        Public dwAddress As IntPtr
        Public dwBlockSize As IntPtr
        Public dwFlags As UInteger
        Public dwLockCount As UInteger
        Public dwResvd As UInteger
        Public th32ProcessID As UInteger
        Public th32HeapID As IntPtr
    End Structure

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function Heap32ListFirst(hSnapshot As IntPtr, ByRef lphl As HEAPLIST32) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function Heap32ListNext(hSnapshot As IntPtr, ByRef lphl As HEAPLIST32) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function Heap32First(ByRef lphe As HEAPENTRY32, th32ProcessID As UInteger, th32HeapID As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function Heap32Next(ByRef lphe As HEAPENTRY32) As Boolean
    End Function

    Public Class HeapBlockInfo
        Public Property HeapId As ULong
        Public Property Address As ULong
        Public Property BlockSize As ULong
        Public Property Flags As UInteger

        ' VirtualQuery-derived VMA metadata for this block, populated post-enum
        ' by AnnotateHeapBlockProtection. 0 means "not queried" or "query failed"
        ' — the annotation pass caches by AllocationBase so 500k blocks are only
        ' a few dozen VirtualQueryEx calls, but a freed page will still fail.
        Public Property Protection As UInteger
        Public Property MemType As UInteger
        Public Property AllocationBase As ULong

        Public ReadOnly Property FlagsText As String
            Get
                Dim parts As New List(Of String)
                If (Flags And LF32_FIXED) <> 0 Then parts.Add("Fixed")
                If (Flags And LF32_FREE) <> 0 Then parts.Add("Free")
                If (Flags And LF32_MOVEABLE) <> 0 Then parts.Add("Moveable")
                Return If(parts.Count > 0, String.Join("|", parts), "0x" & Flags.ToString("X"))
            End Get
        End Property

        ' "RWX" / "RX" / "RW" / "R" / "--X" style label. Empty when unqueried.
        ' MEM_IMAGE tacks on " (image)", MEM_MAPPED on " (mapped)" so a heap
        ' block that unexpectedly falls in an image mapping stands out.
        Public ReadOnly Property ProtectionText As String
            Get
                If Protection = 0UI Then Return ""
                Dim r = FormatPageProtection(Protection)
                If (MemType And MEM_IMAGE_HE) <> 0UI Then
                    r &= " (image)"
                ElseIf (MemType And MEM_MAPPED_HE) <> 0UI Then
                    r &= " (mapped)"
                End If
                Return r
            End Get
        End Property

        Public ReadOnly Property IsExecutable As Boolean
            Get
                Return (Protection And PAGE_EXEC_MASK) <> 0UI
            End Get
        End Property

        Public ReadOnly Property IsWritable As Boolean
            Get
                Return (Protection And PAGE_WRITE_MASK) <> 0UI
            End Get
        End Property
    End Class

    ' Per-heap rollup produced alongside the block list. All byte totals are
    ' post-enum (BusyBytes / FreeBytes / LargestFree tallied from the entry
    ' walk); BytesAllocated / BytesCommitted come from RTL_HEAP_INFORMATION
    ' itself and are zero when only the slow (Toolhelp32) path ran, since
    ' Heap32ListFirst doesn't expose either. FlagsKnown mirrors that.
    Public Class HeapSummary
        Public Property BaseAddress As ULong
        Public Property IsDefault As Boolean
        Public Property Flags As UInteger
        Public Property FlagsKnown As Boolean
        Public Property BytesAllocated As ULong
        Public Property BytesCommitted As ULong
        Public Property BlockCount As Integer
        Public Property BusyBytes As ULong
        Public Property FreeBytes As ULong
        Public Property LargestFree As ULong
        Public Property SegmentCount As Integer

        ' Number of LFH sub-segment "container" entries that were filtered out of
        ' the block tally because their address ranges enclose smaller inner
        ' chunks emitted for the same heap. Non-zero on any heap with active LFH.
        Public Property LfhContainersElided As Integer

        ' True when the entry-walk tally exceeded BytesCommitted and was
        ' clamped against the OS's authoritative committed number. When set,
        ' FreeBytes / LargestFree are the reconciled values, not raw sums.
        Public Property Reconciled As Boolean

        Public ReadOnly Property IsExecutable As Boolean
            Get
                Return FlagsKnown AndAlso (Flags And HEAP_CREATE_ENABLE_EXECUTE) <> 0UI
            End Get
        End Property

        Public ReadOnly Property FlagsText As String
            Get
                If Not FlagsKnown Then Return ""
                Dim parts As New List(Of String)
                If (Flags And HEAP_NO_SERIALIZE) <> 0UI Then parts.Add("NO_SERIALIZE")
                If (Flags And HEAP_GROWABLE) <> 0UI Then parts.Add("GROWABLE")
                If (Flags And HEAP_GENERATE_EXCEPTIONS) <> 0UI Then parts.Add("GENERATE_EXCEPTIONS")
                If (Flags And HEAP_ZERO_MEMORY) <> 0UI Then parts.Add("ZERO_MEMORY")
                If (Flags And HEAP_TAIL_CHECKING_ENABLED) <> 0UI Then parts.Add("TAIL_CHECKING")
                If (Flags And HEAP_FREE_CHECKING_ENABLED) <> 0UI Then parts.Add("FREE_CHECKING")
                If (Flags And HEAP_DISABLE_COALESCE_ON_FREE) <> 0UI Then parts.Add("NO_COALESCE_ON_FREE")
                If (Flags And HEAP_CREATE_SEGMENT_HEAP) <> 0UI Then parts.Add("SEGMENT_HEAP")
                If (Flags And HEAP_CREATE_ENABLE_EXECUTE) <> 0UI Then parts.Add("EXECUTABLE")
                ' Fall back to the raw hex when Flags carries bits we don't decode
                ' (RtlQueryProcessDebugInformation may include internal class bits).
                Dim decodedMask As UInteger =
                    HEAP_NO_SERIALIZE Or HEAP_GROWABLE Or HEAP_GENERATE_EXCEPTIONS Or
                    HEAP_ZERO_MEMORY Or HEAP_TAIL_CHECKING_ENABLED Or HEAP_FREE_CHECKING_ENABLED Or
                    HEAP_DISABLE_COALESCE_ON_FREE Or HEAP_CREATE_SEGMENT_HEAP Or HEAP_CREATE_ENABLE_EXECUTE
                Dim extra As UInteger = Flags And Not decodedMask
                If extra <> 0UI Then parts.Add($"0x{extra:X}")
                Return If(parts.Count = 0, "0x0", String.Join("|", parts))
            End Get
        End Property
    End Class

    ' HeapCreate Flags bits — public because HeapSummary exposes Flags too.
    Public Const HEAP_NO_SERIALIZE As UInteger = &H1UI
    Public Const HEAP_GROWABLE As UInteger = &H2UI
    Public Const HEAP_GENERATE_EXCEPTIONS As UInteger = &H4UI
    Public Const HEAP_ZERO_MEMORY As UInteger = &H8UI
    Public Const HEAP_TAIL_CHECKING_ENABLED As UInteger = &H20UI
    Public Const HEAP_FREE_CHECKING_ENABLED As UInteger = &H40UI
    Public Const HEAP_DISABLE_COALESCE_ON_FREE As UInteger = &H80UI
    Public Const HEAP_CREATE_SEGMENT_HEAP As UInteger = &H100UI
    Public Const HEAP_CREATE_ENABLE_EXECUTE As UInteger = &H40000UI

    ' Local mirrors of the PAGE_* / MEM_* constants XExeAndXDll declares
    ' Private — kept scoped so HeapBlockInfo can decode Protection without
    ' pulling XExeAndXDll into its evaluation graph.
    Private Const PAGE_NOACCESS_HE As UInteger = &H1UI
    Private Const PAGE_READONLY_HE As UInteger = &H2UI
    Private Const PAGE_READWRITE_HE As UInteger = &H4UI
    Private Const PAGE_WRITECOPY_HE As UInteger = &H8UI
    Private Const PAGE_EXECUTE_HE As UInteger = &H10UI
    Private Const PAGE_EXECUTE_READ_HE As UInteger = &H20UI
    Private Const PAGE_EXECUTE_READWRITE_HE As UInteger = &H40UI
    Private Const PAGE_EXECUTE_WRITECOPY_HE As UInteger = &H80UI
    Private Const PAGE_GUARD_HE As UInteger = &H100UI
    Public Const PAGE_EXEC_MASK As UInteger =
        PAGE_EXECUTE_HE Or PAGE_EXECUTE_READ_HE Or PAGE_EXECUTE_READWRITE_HE Or PAGE_EXECUTE_WRITECOPY_HE
    Public Const PAGE_WRITE_MASK As UInteger =
        PAGE_READWRITE_HE Or PAGE_WRITECOPY_HE Or PAGE_EXECUTE_READWRITE_HE Or PAGE_EXECUTE_WRITECOPY_HE
    Private Const MEM_IMAGE_HE As UInteger = &H1000000UI
    Private Const MEM_MAPPED_HE As UInteger = &H40000UI
    Private Const MEM_COMMIT_HE As UInteger = &H1000UI

    Private Function FormatPageProtection(p As UInteger) As String
        ' Strip the modifier bits (PAGE_GUARD / PAGE_NOCACHE / PAGE_WRITECOMBINE)
        ' so the base access mode is what we render.
        Dim base = p And &HFFUI
        Dim r As String
        Select Case base
            Case PAGE_NOACCESS_HE : r = "---"
            Case PAGE_READONLY_HE : r = "R--"
            Case PAGE_READWRITE_HE : r = "RW-"
            Case PAGE_WRITECOPY_HE : r = "RWC"
            Case PAGE_EXECUTE_HE : r = "--X"
            Case PAGE_EXECUTE_READ_HE : r = "R-X"
            Case PAGE_EXECUTE_READWRITE_HE : r = "RWX"
            Case PAGE_EXECUTE_WRITECOPY_HE : r = "RWXC"
            Case Else : r = $"0x{base:X}"
        End Select
        If (p And PAGE_GUARD_HE) <> 0UI Then r &= "+G"
        Return r
    End Function

    ' ─────────────────────────────────────────────────────────────────────────
    ' Diagnostic helpers — turn cryptic NTSTATUS / Win32 codes returned by
    ' the two heap APIs into short cause labels so the log and the title
    ' bar tell the operator *why* it failed instead of just "0 blocks".
    ' Only the codes we actually see in the wild against real targets are
    ' listed; unknown codes fall through to the raw hex form.
    ' ─────────────────────────────────────────────────────────────────────────
    Public Function DescribeNtStatus(status As Integer) As String
        Select Case status
            Case &HC0000022 : Return "STATUS_ACCESS_DENIED — insufficient rights"
            Case &HC000000B : Return "STATUS_INVALID_CID — process died or bad PID"
            Case &HC000000D : Return "STATUS_INVALID_PARAMETER"
            Case &HC0000017 : Return "STATUS_NO_MEMORY — DEBUG_BUFFER too small"
            Case &HC00000BB : Return "STATUS_NOT_SUPPORTED — target refuses heap snapshot"
            Case &HC000010A : Return "STATUS_PROCESS_IS_TERMINATING — target exiting"
            Case &HC0000141 : Return "STATUS_INVALID_ADDRESS — target address invalid"
            Case &HC0000353 : Return "STATUS_DEBUGGER_INACTIVE"
            Case &HC0000354 : Return "STATUS_DELAY_LOAD_FAILED"
            Case &HC0000715 : Return "STATUS_DYNAMIC_CODE_BLOCKED — target mitigation (ACG) blocks the walker thread"
            Case &HC000071C
                ' Observed against Windows 11 targets with strong process
                ' mitigations (ProhibitDynamicCode / RestrictSetThreadContext
                ' / CIG) that block RtlpCreateUserThread from injecting the
                ' helper walker.  ntdll surfaces this instead of one of the
                ' friendlier codes above.
                Return "0xC000071C — target rejected the heap walker (mitigations block cross-process thread injection)"
            Case Else : Return $"NTSTATUS 0x{status:X8}"
        End Select
    End Function

    Public Function DescribeWin32Error(err As Integer) As String
        Select Case err
            Case 5 : Return "ERROR_ACCESS_DENIED — insufficient rights"
            Case 6 : Return "ERROR_INVALID_HANDLE — process handle stale"
            Case 8 : Return "ERROR_NOT_ENOUGH_MEMORY"
            Case 87 : Return "ERROR_INVALID_PARAMETER — target may be protected / PPL or the PID is stale"
            Case Else : Return $"Win32 error {err}"
        End Select
    End Function

    ' Result of the top-level EnumerateHeap orchestrator.  Blocks is empty
    ' (never Nothing) on failure so callers can bind directly; Method
    ' identifies which path produced the data ("fast", "slow", or "" on
    ' failure); ErrorMessage is set to a human-readable reason when the
    ' scan failed or was skipped altogether.
    Public Class HeapEnumResult
        Public Property Blocks As List(Of HeapBlockInfo)
        Public Property Summaries As List(Of HeapSummary) = New List(Of HeapSummary)()
        Public Property Method As String = ""
        Public Property ErrorMessage As String = ""
        Public Property WasTruncated As Boolean
    End Class

    ' Cheap pre-flight: is this PID a protected or PPL process?  Both heap
    ' paths (RtlQueryProcessDebugInformation and Toolhelp32) fail against
    ' protected targets — the fast one needs to inject a helper thread and
    ' the slow one needs to inspect the target's heap metadata; neither
    ' works when the OS blocks cross-process access.  Detecting this up
    ' front lets us return a clean "target is protected" instead of two
    ' cryptic failures.  Returns the friendly protection label ("PPL",
    ' "Protected") when protected, empty string otherwise.
    Private Function GetHeapBlockerReason(pid As Integer) As String
        Try
            Dim sec = ProcessSecurityInfo.Query(pid)
            If sec IsNot Nothing AndAlso sec.Succeeded Then
                If Not String.IsNullOrEmpty(sec.ProtectionTypeName) AndAlso
                   Not sec.ProtectionTypeName.Equals("None", StringComparison.OrdinalIgnoreCase) Then
                    Return sec.ProtectionTypeName
                End If
            End If
        Catch
            ' Non-fatal — worst case we let the heap paths try and report their own failure.
        End Try

        ' Cross-bitness heap enumeration doesn't work from a 64-bit host
        ' against a 32-bit (WOW64) target: RtlQueryProcessDebugInformation
        ' marshals a DEBUG_BUFFER in the caller's bitness and returns
        ' STATUS_INVALID_PARAMETER on mismatch, while Toolhelp32's
        ' Heap32First/Next fails the same way with ERROR_INVALID_PARAMETER.
        ' A real fix needs a 32-bit helper process; pending that, detect
        ' the mismatch up front so the operator gets one clean line
        ' instead of two cryptic INVALID_PARAMETER errors.
        If IntPtr.Size = 8 Then
            Dim hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
            If hProc <> IntPtr.Zero Then
                Try
                    Dim isWow As Boolean = False
                    If IsWow64Process_HE(hProc, isWow) AndAlso isWow Then
                        Return "WOW64 (32-bit)"
                    End If
                Finally
                    CloseHandle(hProc)
                End Try
            End If
        End If

        Return ""
    End Function

    <DllImport("kernel32.dll", EntryPoint:="IsWow64Process", SetLastError:=True)>
    Private Function IsWow64Process_HE(hProc As IntPtr, ByRef wow64Process As Boolean) As Boolean
    End Function

    ' NTSTATUS codes that will defeat both heap enum paths — there is no
    ' point retrying with Toolhelp32 after the fast path returns one of
    ' these; the slow path talks to the same kernel and gets the same
    ' answer, just wrapped in a different error code.  Layout-drift
    ' failures (garbage NumberOfHeaps, bad HeapInformation pointer) are
    ' NOT in this set — those can still succeed on the slow path.
    Private ReadOnly HopelessNtStatuses As HashSet(Of Integer) = New HashSet(Of Integer)() From {
        &HC0000022,   ' ACCESS_DENIED
        &HC000000B,   ' INVALID_CID
        &HC000010A,   ' PROCESS_IS_TERMINATING
        &HC00000BB,   ' NOT_SUPPORTED
        &HC0000715,   ' DYNAMIC_CODE_BLOCKED
        &HC000071C    ' target rejected walker (mitigations)
    }

    ' Top-level heap enumeration.  Does the protection pre-flight, calls
    ' the fast path first, and only falls back to the slow path when the
    ' fast failure is one that leaves room for the slow one to succeed
    ' (layout drift, kernel buffer issues, etc.).  Callers should prefer
    ' this over the two lower-level functions — it produces a single
    ' HeapEnumResult with the reason attached so the UI can surface it.
    Public Function EnumerateHeap(processId As Integer,
                                   Optional maxBlocks As Integer = 500000,
                                   Optional debugAction As Action(Of String) = Nothing,
                                   Optional onProgress As Action(Of Integer) = Nothing) As HeapEnumResult
        Dim result As New HeapEnumResult With {.Blocks = New List(Of HeapBlockInfo)()}

        Dim protection = GetHeapBlockerReason(processId)
        If Not String.IsNullOrEmpty(protection) Then
            ' WOW64 vs. PPL / Protected produce different reasons — the
            ' WOW64 case is a host-bitness limitation on our side, not
            ' an OS block on the target, so word it differently.
            If protection = "WOW64 (32-bit)" Then
                result.ErrorMessage = "target is WOW64 (32-bit) — heap enumeration requires a 32-bit host build"
            Else
                result.ErrorMessage = $"target is {protection} — heap enumeration blocked by the OS"
            End If
            AppUtils.DebugLog("Heap", $"EnumerateHeap: skipped ({result.ErrorMessage})", debugAction)
            Return result
        End If

        ' Fast path.  Returns Nothing on any failure and logs the NTSTATUS
        ' internally; we re-check LastFastNtStatus to decide whether to try
        ' the slow path.
        Dim fastStatus As Integer = 0
        Dim fastSummaries As New List(Of HeapSummary)()
        Dim fast = EnumerateHeapBlocksFast(processId, maxBlocks, debugAction, onProgress, fastStatus, fastSummaries)
        If fast IsNot Nothing Then
            result.Blocks = fast
            result.Summaries = fastSummaries
            AnnotateDefaultHeap(processId, result.Summaries, debugAction)
            result.Method = "fast"
            Return result
        End If

        If fastStatus <> 0 AndAlso HopelessNtStatuses.Contains(fastStatus) Then
            result.ErrorMessage = DescribeNtStatus(fastStatus)
            AppUtils.DebugLog("Heap",
                $"EnumerateHeap: fast path returned {result.ErrorMessage} — skipping slow path (would fail the same way)",
                debugAction)
            Return result
        End If

        AppUtils.DebugLog("Heap", "EnumerateHeap: falling back to Heap32Next.", debugAction)
        Dim slowErr As Integer = 0
        Dim slowSummaries As New List(Of HeapSummary)()
        Dim slow = EnumerateHeapBlocks(processId, Math.Min(maxBlocks, 50000), debugAction, onProgress, slowErr, slowSummaries)
        If slow IsNot Nothing AndAlso slow.Count > 0 Then
            result.Blocks = slow
            result.Summaries = slowSummaries
            AnnotateDefaultHeap(processId, result.Summaries, debugAction)
            result.Method = "slow"
            Return result
        End If

        If slowErr <> 0 Then
            result.ErrorMessage = DescribeWin32Error(slowErr)
        ElseIf fastStatus <> 0 Then
            result.ErrorMessage = DescribeNtStatus(fastStatus)
        Else
            result.ErrorMessage = "no blocks returned"
        End If
        Return result
    End Function

    <StructLayout(LayoutKind.Sequential)>
    Private Structure PBI_HEAP
        Public ExitStatus As IntPtr
        Public PebBaseAddress As IntPtr
        Public AffinityMask As IntPtr
        Public BasePriority As IntPtr
        Public UniqueProcessId As IntPtr
        Public InheritedFromUniqueProcessId As IntPtr
    End Structure

    <DllImport("ntdll.dll", EntryPoint:="NtQueryInformationProcess")>
    Private Function NtQueryInformationProcess_Peb(hProc As IntPtr,
                                                   infoClass As Integer,
                                                   ByRef info As PBI_HEAP,
                                                   infoLen As Integer,
                                                   ByRef returnLen As Integer) As Integer
    End Function

    Private Const ProcessBasicInformation_HE As Integer = 0
    ' PEB.ProcessHeap sits at +0x30 on the 64-bit PEB — stable since Vista.
    ' We only support 64-bit-host / 64-bit-target here: WOW64 targets are
    ' filtered out up front by GetHeapBlockerReason, and the fast enum path
    ' can't walk a WOW64 heap from a 64-bit host anyway.
    Private Const PEB_ProcessHeap_x64_HE As Integer = &H30

    ' Reads PEB.ProcessHeap from the target and stamps IsDefault=True on the
    ' matching summary row so the UI can flag it clearly. Non-fatal on any
    ' failure — a process without a discoverable default heap just renders
    ' every heap without the marker.
    Private Sub AnnotateDefaultHeap(pid As Integer, summaries As List(Of HeapSummary),
                                    debugAction As Action(Of String))
        If summaries Is Nothing OrElse summaries.Count = 0 Then Return
        If IntPtr.Size <> 8 Then Return

        Dim h As IntPtr = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION Or PROCESS_VM_READ,
                                      False, CUInt(pid))
        If h = IntPtr.Zero Then Return

        Try
            Dim pbi As New PBI_HEAP()
            Dim retLen As Integer = 0
            Dim st = NtQueryInformationProcess_Peb(h, ProcessBasicInformation_HE, pbi,
                                                   Marshal.SizeOf(Of PBI_HEAP)(), retLen)
            If st < 0 OrElse pbi.PebBaseAddress = IntPtr.Zero Then Return

            Dim buf(IntPtr.Size - 1) As Byte
            Dim bytesRead As IntPtr = IntPtr.Zero
            If Not ReadProcessMemory(h, IntPtr.Add(pbi.PebBaseAddress, PEB_ProcessHeap_x64_HE),
                                     buf, New IntPtr(IntPtr.Size), bytesRead) Then
                Return
            End If

            Dim defaultHeap As ULong = BitConverter.ToUInt64(buf, 0)
            For Each s In summaries
                If s.BaseAddress = defaultHeap Then
                    s.IsDefault = True
                    Exit For
                End If
            Next
            AppUtils.DebugLog("Heap", $"AnnotateDefaultHeap: PID {pid} default heap = 0x{defaultHeap:X}", debugAction)
        Catch
            ' Non-fatal — the summary is still useful without the marker.
        Finally
            CloseHandle(h)
        End Try
    End Sub

    ' Populates HeapBlockInfo.Protection / MemType / AllocationBase for each
    ' block by running VirtualQueryEx against the block's address. Results are
    ' cached by the containing region's AllocationBase so 500k blocks amount
    ' to a few dozen syscalls — a heap's segments are contiguous VMAs and
    ' every block inside one shares its protection.
    Public Sub AnnotateHeapBlockProtection(blocks As List(Of HeapBlockInfo), pid As Integer,
                                            Optional debugAction As Action(Of String) = Nothing)
        If blocks Is Nothing OrElse blocks.Count = 0 Then Return

        Dim h As IntPtr = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION Or PROCESS_VM_READ,
                                      False, CUInt(pid))
        If h = IntPtr.Zero Then
            AppUtils.DebugLog("Heap",
                $"AnnotateHeapBlockProtection: OpenProcess failed err {Marshal.GetLastWin32Error()}",
                debugAction)
            Return
        End If

        Try
            ' Cache: region base address (region start + size) → (protection, type, allocBase).
            ' The cache holds up to a few dozen entries in practice.
            Dim regionCache As New Dictionary(Of ULong, (prot As UInteger, type As UInteger, allocBase As ULong, regEnd As ULong))()
            Dim mbiSize = Marshal.SizeOf(Of XExeAndXDll.MEMORY_BASIC_INFORMATION)()
            Dim queries As Integer = 0

            For Each b In blocks
                If b.Address = 0UL Then Continue For

                ' Fast path: any cached region whose range contains this block wins.
                Dim hit As Boolean = False
                For Each kv In regionCache
                    If b.Address >= kv.Key AndAlso b.Address < kv.Value.regEnd Then
                        b.Protection = kv.Value.prot
                        b.MemType = kv.Value.type
                        b.AllocationBase = kv.Value.allocBase
                        hit = True
                        Exit For
                    End If
                Next
                If hit Then Continue For

                Dim mbi As New XExeAndXDll.MEMORY_BASIC_INFORMATION()
                Dim n = VirtualQueryEx_Heap(h, New IntPtr(CLng(b.Address)), mbi, New IntPtr(mbiSize))
                queries += 1
                If n.ToInt64() = 0 Then Continue For

                Dim regStart As ULong = CULng(mbi.BaseAddress.ToInt64())
                Dim regSize As ULong = CULng(mbi.RegionSize.ToInt64())
                Dim regEndAddr As ULong = regStart + regSize
                Dim allocBase As ULong = CULng(mbi.AllocationBase.ToInt64())

                b.Protection = mbi.Protect
                b.MemType = mbi.Type
                b.AllocationBase = allocBase

                regionCache(regStart) = (mbi.Protect, mbi.Type, allocBase, regEndAddr)
            Next

            AppUtils.DebugLog("Heap",
                $"AnnotateHeapBlockProtection: {queries} VirtualQueryEx calls for {blocks.Count:N0} blocks", debugAction)
        Finally
            CloseHandle(h)
        End Try
    End Sub

    <DllImport("kernel32.dll", EntryPoint:="VirtualQueryEx", SetLastError:=True)>
    Private Function VirtualQueryEx_Heap(hProcess As IntPtr, lpAddress As IntPtr,
                                          ByRef lpBuffer As XExeAndXDll.MEMORY_BASIC_INFORMATION,
                                          dwLength As IntPtr) As IntPtr
    End Function

    ' Heap32First/Heap32Next (Toolhelp32) is the only supported way to walk another
    ' process's heap from outside it, and it's well known to be slow — each call does
    ' its own internal heap validation, so a process with tens of thousands of live
    ' allocations can take a genuinely long time to enumerate no matter what thread
    ' this runs on. onProgress, when supplied, is invoked periodically (not on every
    ' single block — that would just move the bottleneck to whatever the callback
    ' does) so a caller can show the scan is still moving rather than looking hung.
    Public Function EnumerateHeapBlocks(processId As Integer,
                                         Optional maxBlocks As Integer = 500000,
                                         Optional debugAction As Action(Of String) = Nothing,
                                         Optional onProgress As Action(Of Integer) = Nothing,
                                         Optional ByRef lastWin32Error As Integer = 0,
                                         Optional summaries As List(Of HeapSummary) = Nothing) As List(Of HeapBlockInfo)
        Dim results As New List(Of HeapBlockInfo)()
        Dim truncated As Boolean = False
        Const progressInterval As Integer = 2000

        Dim snap As IntPtr = CreateToolhelp32Snapshot(TH32CS_SNAPHEAPLIST, CUInt(processId))
        If snap = New IntPtr(-1) Then
            lastWin32Error = Marshal.GetLastWin32Error()
            AppUtils.DebugLog("Heap",
                $"EnumerateHeapBlocks: snapshot failed — {DescribeWin32Error(lastWin32Error)}",
                debugAction)
            Return results
        End If

        Try
            Dim hl As New HEAPLIST32()
            hl.dwSize = New IntPtr(Marshal.SizeOf(hl))

            If Heap32ListFirst(snap, hl) Then
                Do
                    Dim he As New HEAPENTRY32()
                    he.dwSize = New IntPtr(Marshal.SizeOf(he))

                    ' Toolhelp32 gives us block enumeration but no per-heap Flags /
                    ' BytesAllocated / BytesCommitted (that comes from the fast
                    ' path's RTL_HEAP_INFORMATION). FlagsKnown stays false so the
                    ' summary UI knows to render "—" instead of a decoded flag list.
                    Dim heapSummary As HeapSummary = Nothing
                    If summaries IsNot Nothing Then
                        heapSummary = New HeapSummary With {
                            .BaseAddress = CULng(hl.th32HeapID.ToInt64())
                        }
                        summaries.Add(heapSummary)
                    End If

                    If Heap32First(he, hl.th32ProcessID, hl.th32HeapID) Then
                        Do
                            Dim size As ULong = CULng(he.dwBlockSize.ToInt64())
                            results.Add(New HeapBlockInfo With {
                                .HeapId = CULng(hl.th32HeapID.ToInt64()),
                                .Address = CULng(he.dwAddress.ToInt64()),
                                .BlockSize = size,
                                .Flags = he.dwFlags
                            })
                            If heapSummary IsNot Nothing Then
                                heapSummary.BlockCount += 1
                                Dim isFree As Boolean = (he.dwFlags And LF32_FREE) <> 0UI
                                If isFree Then
                                    heapSummary.FreeBytes += size
                                    If size > heapSummary.LargestFree Then heapSummary.LargestFree = size
                                Else
                                    heapSummary.BusyBytes += size
                                End If
                            End If
                            If results.Count Mod progressInterval = 0 Then onProgress?.Invoke(results.Count)
                            If results.Count >= maxBlocks Then
                                truncated = True
                                Exit Do
                            End If
                        Loop While Heap32Next(he)
                    End If

                    If truncated Then Exit Do
                Loop While Heap32ListNext(snap, hl)
            End If
        Finally
            CloseHandle(snap)
        End Try

        Dim summary = $"{results.Count} blocks in PID {processId}"
        If truncated Then summary &= $" (truncated at {maxBlocks} — process has more)"
        AppUtils.DebugLog("Heap", summary, debugAction)
        Return results
    End Function

    ' ─────────────────────────────────────────────────────────────────────────
    ' Fast heap enumeration via RtlQueryProcessDebugInformation
    ' ─────────────────────────────────────────────────────────────────────────
    ' Heap32First/Next wraps this same ntdll call but re-drives it per heap and
    ' hides an iterator on top. Calling it directly with PDI_HEAPS|PDI_HEAP_BLOCKS
    ' captures every heap and every block in a single snapshot — the target is
    ' frozen once instead of once-per-heap, and there's no per-block API round-
    ' trip. Returns Nothing on failure so ViewHeap can fall back to the slower
    ' Toolhelp32 path (some sandboxed / protected targets refuse the debug
    ' snapshot with STATUS_ACCESS_DENIED).
    <DllImport("ntdll.dll")>
    Private Function RtlCreateQueryDebugBuffer(Size As UInteger, EventPairClient As Boolean) As IntPtr
    End Function

    <DllImport("ntdll.dll")>
    Private Function RtlDestroyQueryDebugBuffer(DebugBuffer As IntPtr) As Integer
    End Function

    <DllImport("ntdll.dll")>
    Private Function RtlQueryProcessDebugInformation(UniqueProcessId As UInteger,
                                                     Flags As UInteger,
                                                     DebugBuffer As IntPtr) As Integer
    End Function

    Private Const PDI_HEAPS As UInteger = &H4UI
    Private Const PDI_HEAP_BLOCKS As UInteger = &H10UI
    Private Const RTL_HEAP_BUSY As UShort = &H1US
    Private Const RTL_HEAP_SEGMENT As UShort = &H2US
    Private Const RTL_HEAP_UNCOMMITTED_RANGE As UShort = &H100US

    ' Byte offsets into DEBUG_BUFFER for the HeapInformation pointer. This
    ' struct is documented only via reversed ntdll layouts; stable across all
    ' shipping Win10/Win11 builds but treat as fragile if a future OS drift
    ' shifts fields. If ntdll ever moves this, the sanity check on
    ' NumberOfHeaps below will catch it before we walk garbage.
    Private ReadOnly DebugBufferHeapInfoOffset As Integer = If(IntPtr.Size = 8, &H70, &H38)

    ' Layout offsets inside RTL_HEAP_INFORMATION.
    ' Win10 RS3 (2017) added a trailing HeapTag field, growing the aligned
    ' sizeof from 0x58 → 0x60 on x64. Since we don't ship on anything older
    ' than Win10, use the V2 stride. If the OS ever drifts further, the
    ' per-heap sanity check in EnumerateHeapBlocksFast bails cleanly.
    Private ReadOnly RtlHeapInfoSize As Integer = If(IntPtr.Size = 8, &H60, &H40)
    Private ReadOnly RtlHeapInfoFlagsOff As Integer = If(IntPtr.Size = 8, &H8, &H4)
    Private ReadOnly RtlHeapInfoBytesAllocOff As Integer = If(IntPtr.Size = 8, &H10, &HC)
    Private ReadOnly RtlHeapInfoBytesCommitOff As Integer = If(IntPtr.Size = 8, &H18, &H10)
    Private ReadOnly RtlHeapInfoNumEntriesOff As Integer = If(IntPtr.Size = 8, &H24, &H18)
    Private ReadOnly RtlHeapInfoEntriesOff As Integer = If(IntPtr.Size = 8, &H50, &H3C)

    ' Layout offsets inside RTL_HEAP_ENTRY (x64 sizeof = 0x20, x86 = 0x10)
    Private ReadOnly RtlHeapEntrySize As Integer = If(IntPtr.Size = 8, &H20, &H10)
    Private ReadOnly RtlHeapEntryFlagsOff As Integer = If(IntPtr.Size = 8, 8, 4)
    Private ReadOnly RtlHeapEntryFirstBlockOff As Integer = If(IntPtr.Size = 8, &H18, &HC)

    ' Pre-sized DEBUG_BUFFER. The default kernel-picked size (a few MB) is
    ' enough for normal targets but returns STATUS_NO_MEMORY on genuinely
    ' heap-heavy processes (browsers, big server apps). 32 MB comfortably
    ' fits several hundred thousand heap entries and costs nothing extra
    ' when the target's actual footprint is small — the kernel only maps
    ' what it fills in.
    Private Const DebugBufferSize As UInteger = &H2000000UI  ' 32 MB

    ' SIZE_T is 8 bytes on x64, 4 on x86 — Marshal.ReadInt* doesn't have a
    ' pointer-sized read for unsigned values, so gate on IntPtr.Size.
    Private Function ReadSizeT(base As IntPtr, offset As Integer) As ULong
        If IntPtr.Size = 8 Then
            Return CULng(Marshal.ReadInt64(base, offset))
        Else
            Return CULng(CUInt(Marshal.ReadInt32(base, offset)))
        End If
    End Function

    ' Per-heap block entry buffered before the LFH containment filter runs.
    ' Mutable struct — held in a List and mutated by index during filtering.
    Private Structure PendingHeapEntry
        Public Address As ULong
        Public Size As ULong
        Public Busy As Boolean
    End Structure

    ' Removes LFH sub-segment container entries — an entry whose address range
    ' [addr, addr+size) fully encloses at least one other emitted entry for the
    ' same heap is a sub-segment marker, not a real allocation, and its bytes
    ' would double-count against the inner chunks that actually cover the same
    ' memory.
    '
    ' O(N log N): sort by address ASC, size DESC (so a container appears right
    ' before its first inner chunk), then a single stack-based walk marks any
    ' entry whose range strictly contains a subsequent entry.
    Private Function FilterLfhContainers(entries As List(Of PendingHeapEntry),
                                          ByRef containersElided As Integer) As List(Of PendingHeapEntry)
        containersElided = 0
        If entries Is Nothing OrElse entries.Count <= 1 Then Return entries

        ' Preserve original emission order for the leaves so the grid still
        ' reads roughly in walk order — record index-into-entries alongside
        ' each pending entry, sort a projection, mark on the projection, then
        ' filter from the original list.
        Dim sortedIdx(entries.Count - 1) As Integer
        For i = 0 To entries.Count - 1
            sortedIdx(i) = i
        Next
        Array.Sort(sortedIdx, Function(a, b)
                                  Dim ea = entries(a), eb = entries(b)
                                  If ea.Address <> eb.Address Then Return ea.Address.CompareTo(eb.Address)
                                  ' Container-before-content on address tie: larger size wins.
                                  Return eb.Size.CompareTo(ea.Size)
                              End Function)

        Dim isContainer(entries.Count - 1) As Boolean
        ' Stack holds (endAddr, originalIndex) for entries still "open" as
        ' potential containers. Pop when the next entry starts at/after
        ' endAddr — that container can no longer enclose anything else.
        Dim stack As New Stack(Of (endAddr As ULong, idx As Integer))()

        For k = 0 To sortedIdx.Length - 1
            Dim i = sortedIdx(k)
            Dim e = entries(i)
            Dim eEnd As ULong = e.Address + e.Size

            While stack.Count > 0 AndAlso stack.Peek().endAddr <= e.Address
                stack.Pop()
            End While

            ' Anything on the stack strictly encloses this entry (address >=
            ' its start, and eEnd <= endAddr since we haven't popped it).
            ' Only mark the immediate parent — outer containers are already
            ' marked by their own children.
            If stack.Count > 0 AndAlso eEnd <= stack.Peek().endAddr Then
                Dim parentIdx = stack.Peek().idx
                If Not isContainer(parentIdx) Then
                    isContainer(parentIdx) = True
                    containersElided += 1
                End If
            End If

            stack.Push((eEnd, i))
        Next

        Dim leaves As New List(Of PendingHeapEntry)(entries.Count)
        For i = 0 To entries.Count - 1
            If Not isContainer(i) Then leaves.Add(entries(i))
        Next
        Return leaves
    End Function

    Public Function EnumerateHeapBlocksFast(processId As Integer,
                                             Optional maxBlocks As Integer = 500000,
                                             Optional debugAction As Action(Of String) = Nothing,
                                             Optional onProgress As Action(Of Integer) = Nothing,
                                             Optional ByRef lastNtStatus As Integer = 0,
                                             Optional summaries As List(Of HeapSummary) = Nothing) As List(Of HeapBlockInfo)
        Const progressInterval As Integer = 5000

        Dim bufferPtr As IntPtr = RtlCreateQueryDebugBuffer(DebugBufferSize, False)
        If bufferPtr = IntPtr.Zero Then
            AppUtils.DebugLog("Heap", "EnumerateHeapBlocksFast: RtlCreateQueryDebugBuffer failed", debugAction)
            Return Nothing
        End If

        Try
            Dim status As Integer = RtlQueryProcessDebugInformation(
                CUInt(processId), PDI_HEAPS Or PDI_HEAP_BLOCKS, bufferPtr)
            If status < 0 Then
                lastNtStatus = status
                AppUtils.DebugLog("Heap",
                    $"EnumerateHeapBlocksFast: RtlQueryProcessDebugInformation → {DescribeNtStatus(status)}",
                    debugAction)
                Return Nothing
            End If

            Dim bufStart As Long = bufferPtr.ToInt64()
            Dim bufEnd As Long = bufStart + CLng(DebugBufferSize)

            Dim heapsPtr As IntPtr = Marshal.ReadIntPtr(bufferPtr, DebugBufferHeapInfoOffset)
            Dim heapsPtrVal As Long = heapsPtr.ToInt64()
            If heapsPtr = IntPtr.Zero OrElse heapsPtrVal < bufStart OrElse heapsPtrVal + 8L > bufEnd Then
                AppUtils.DebugLog("Heap", "EnumerateHeapBlocksFast: HeapInformation pointer outside debug buffer (layout drift?)", debugAction)
                Return Nothing
            End If

            ' RTL_PROCESS_HEAPS: NumberOfHeaps (ULONG) followed by an array of
            ' RTL_HEAP_INFORMATION starting at the next pointer-aligned offset.
            Dim numHeaps As UInteger = CUInt(Marshal.ReadInt32(heapsPtr))
            If numHeaps = 0UI OrElse numHeaps > 4096UI Then
                ' Sanity check — a real process has fewer than a few dozen heaps.
                ' If we're way outside that range the DEBUG_BUFFER layout has
                ' drifted and we're reading garbage.
                AppUtils.DebugLog("Heap", $"EnumerateHeapBlocksFast: NumberOfHeaps={numHeaps} looks wrong, bailing", debugAction)
                Return Nothing
            End If
            Dim heapArrayBase As Long = heapsPtrVal + CLng(IntPtr.Size)

            Dim results As New List(Of HeapBlockInfo)()
            Dim truncated As Boolean = False

            For i As UInteger = 0 To numHeaps - 1UI
                If truncated Then Exit For
                Dim heapPtrLong As Long = heapArrayBase + CLng(i) * RtlHeapInfoSize
                ' Every field we'll read from this heap descriptor must fit
                ' inside our debug buffer. If it doesn't, RTL_HEAP_INFORMATION
                ' has drifted and we'd AV walking further.
                If heapPtrLong + RtlHeapInfoSize > bufEnd Then
                    AppUtils.DebugLog("Heap", $"EnumerateHeapBlocksFast: heap[{i}] descriptor overruns buffer — stopping", debugAction)
                    Exit For
                End If
                Dim heapPtr As IntPtr = New IntPtr(heapPtrLong)

                Dim baseAddr As IntPtr = Marshal.ReadIntPtr(heapPtr, 0)
                Dim baseVal As Long = baseAddr.ToInt64()
                ' Heap BaseAddress lives in the *target* process. On x64 that's
                ' the low 128 TB of user space (< 0x00007FFF_FFFFFFFF). A value
                ' above that (or negative) means we're reading garbage from a
                ' misaligned stride and further reads would AV.
                If baseVal <= 0L OrElse (IntPtr.Size = 8 AndAlso baseVal >= &H800000000000L) Then
                    AppUtils.DebugLog("Heap", $"EnumerateHeapBlocksFast: heap[{i}] BaseAddress 0x{baseVal:X} implausible — stopping", debugAction)
                    Exit For
                End If

                Dim numEntries As UInteger = CUInt(Marshal.ReadInt32(heapPtr, RtlHeapInfoNumEntriesOff))
                Dim entriesPtr As IntPtr = Marshal.ReadIntPtr(heapPtr, RtlHeapInfoEntriesOff)

                ' Read heap-level Flags/BytesAllocated/BytesCommitted for the summary.
                ' Always emit a summary row (even for zero-entry heaps) so the summary
                ' matches PEB.NumberOfHeaps — an operator can then correlate an empty
                ' heap that showed up in the process without any blocks in the grid.
                Dim heapSummary As HeapSummary = Nothing
                If summaries IsNot Nothing Then
                    heapSummary = New HeapSummary With {
                        .BaseAddress = CULng(baseAddr.ToInt64()),
                        .Flags = CUInt(Marshal.ReadInt32(heapPtr, RtlHeapInfoFlagsOff)),
                        .FlagsKnown = True,
                        .BytesAllocated = ReadSizeT(heapPtr, RtlHeapInfoBytesAllocOff),
                        .BytesCommitted = ReadSizeT(heapPtr, RtlHeapInfoBytesCommitOff)
                    }
                    summaries.Add(heapSummary)
                End If

                If entriesPtr = IntPtr.Zero OrElse numEntries = 0UI Then Continue For

                Dim entriesStart As Long = entriesPtr.ToInt64()
                ' Entries table also lives inside the debug buffer (captured
                ' data). If it doesn't, layout is wrong — skip this heap.
                If entriesStart < bufStart OrElse entriesStart >= bufEnd Then
                    AppUtils.DebugLog("Heap", $"EnumerateHeapBlocksFast: heap[{i}] Entries pointer outside buffer — skipping heap", debugAction)
                    Continue For
                End If
                ' Cap numEntries by what fits in the buffer so a drifted count
                ' can't walk us off the edge.
                Dim maxEntriesFit As Long = (bufEnd - entriesStart) \ CLng(RtlHeapEntrySize)
                If CLng(numEntries) > maxEntriesFit Then numEntries = CUInt(maxEntriesFit)
                If numEntries = 0UI Then Continue For

                ' Each RTL_HEAP_ENTRY has no address field — the address is
                ' derived by seeding from a SEGMENT entry's FirstBlock and
                ' accumulating Size across successive block entries.
                '
                ' LFH-aware pass: buffer this heap's block entries first, then
                ' run a containment filter before emitting them. On LFH-managed
                ' heaps, RtlQueryProcessDebugInformation emits BOTH the LFH
                ' sub-segment "container" entry AND every inner chunk within it,
                ' so naively tallying every entry double-counts the sub-segment's
                ' bytes (which is why a raw Busy+Free could easily exceed the
                ' OS-reported BytesCommitted). FilterLfhContainers below detects
                ' those containers by address-range enclosure and drops them.
                Dim pending As New List(Of PendingHeapEntry)()
                Dim curAddr As ULong = 0UL
                For j As UInteger = 0 To numEntries - 1UI
                    Dim entryPtr As IntPtr = New IntPtr(entriesStart + CLng(j) * RtlHeapEntrySize)
                    Dim size As ULong = If(IntPtr.Size = 8,
                                           CULng(Marshal.ReadInt64(entryPtr, 0)),
                                           CULng(CUInt(Marshal.ReadInt32(entryPtr, 0))))
                    Dim flags As UShort = CUShort(Marshal.ReadInt16(entryPtr, RtlHeapEntryFlagsOff) And &HFFFF)

                    If (flags And RTL_HEAP_SEGMENT) <> 0US Then
                        Dim firstBlock As IntPtr = Marshal.ReadIntPtr(entryPtr, RtlHeapEntryFirstBlockOff)
                        curAddr = CULng(firstBlock.ToInt64())
                        If heapSummary IsNot Nothing Then heapSummary.SegmentCount += 1
                    ElseIf (flags And RTL_HEAP_UNCOMMITTED_RANGE) <> 0US Then
                        ' Uncommitted gap inside a segment — advance the cursor
                        ' but don't emit a row (Heap32Next hides these too).
                        curAddr += size
                    Else
                        pending.Add(New PendingHeapEntry With {
                            .Address = curAddr,
                            .Size = size,
                            .Busy = (flags And RTL_HEAP_BUSY) <> 0US
                        })
                        curAddr += size
                    End If
                Next

                ' Filter LFH containers, then emit leaves and tally them.
                Dim containersElided As Integer = 0
                Dim leaves = FilterLfhContainers(pending, containersElided)
                If heapSummary IsNot Nothing Then
                    heapSummary.LfhContainersElided = containersElided
                End If

                For Each leaf In leaves
                    Dim mappedFlags As UInteger = If(leaf.Busy, LF32_FIXED, LF32_FREE)
                    results.Add(New HeapBlockInfo With {
                        .HeapId = CULng(baseAddr.ToInt64()),
                        .Address = leaf.Address,
                        .BlockSize = leaf.Size,
                        .Flags = mappedFlags
                    })
                    If heapSummary IsNot Nothing Then
                        heapSummary.BlockCount += 1
                        If leaf.Busy Then
                            heapSummary.BusyBytes += leaf.Size
                        Else
                            heapSummary.FreeBytes += leaf.Size
                            If leaf.Size > heapSummary.LargestFree Then heapSummary.LargestFree = leaf.Size
                        End If
                    End If
                    If results.Count Mod progressInterval = 0 Then onProgress?.Invoke(results.Count)
                    If results.Count >= maxBlocks Then
                        truncated = True
                        Exit For
                    End If
                Next

                ' Reconcile against the OS-reported BytesCommitted: the entry
                ' walk still cannot produce a total that exceeds the actual VMA
                ' committed size. If it does (rare edge case where the LFH
                ' filter above missed a container, or the debug buffer reports
                ' phantom entries) clamp Free / LargestFree so the summary
                ' can never lie. Reconciled=True marks the row as adjusted.
                If heapSummary IsNot Nothing AndAlso heapSummary.BytesCommitted > 0UL Then
                    Dim tallied As ULong = heapSummary.BusyBytes + heapSummary.FreeBytes
                    If tallied > heapSummary.BytesCommitted Then
                        Dim newFree As ULong = 0UL
                        If heapSummary.BytesCommitted > heapSummary.BusyBytes Then
                            newFree = heapSummary.BytesCommitted - heapSummary.BusyBytes
                        End If
                        heapSummary.FreeBytes = newFree
                        If heapSummary.LargestFree > newFree Then heapSummary.LargestFree = newFree
                        heapSummary.Reconciled = True
                    End If
                End If
            Next

            Dim summary = $"EnumerateHeapBlocksFast: {results.Count} blocks in PID {processId}"
            If truncated Then summary &= $" (truncated at {maxBlocks} — process has more)"
            If summaries IsNot Nothing Then
                Dim totalElided As Integer = summaries.Sum(Function(s) s.LfhContainersElided)
                Dim reconciled As Integer = summaries.Where(Function(s) s.Reconciled).Count()
                If totalElided > 0 OrElse reconciled > 0 Then
                    summary &= $"; LFH containers elided: {totalElided}; heaps reconciled vs BytesCommitted: {reconciled}"
                End If
            End If
            AppUtils.DebugLog("Heap", summary, debugAction)
            Return results
        Finally
            RtlDestroyQueryDebugBuffer(bufferPtr)
        End Try
    End Function

    ' ─────────────────────────────────────────────────────────────────────────
    ' Process token / privilege inspection
    ' ─────────────────────────────────────────────────────────────────────────
    Private Const TokenPrivileges As Integer = 3
    Private Const TokenIntegrityLevel As Integer = 25
    Private Const TokenSessionId As Integer = 12
    Private Const SE_PRIVILEGE_ENABLED_BY_DEFAULT As UInteger = &H1UI

    <DllImport("advapi32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function LookupPrivilegeNameW(lpSystemName As String,
                                           ByRef lpLuid As Long,
                                           lpName As System.Text.StringBuilder,
                                           ByRef cchName As Integer) As Boolean
    End Function

    Public Class PrivilegeInfo
        Public Property Name As String = ""
        Public Property Enabled As Boolean
        Public Property EnabledDefault As Boolean
    End Class

    Public Class ProcessTokenInfo
        Public Property UserName As String = ""
        Public Property Domain As String = ""
        Public Property Sid As String = ""
        Public Property IntegrityLevel As String = ""
        Public Property SessionId As UInteger
        Public Property TokenTypeName As String = ""
        Public Property Privileges As New List(Of PrivilegeInfo)
        Public Property ErrorMessage As String = ""
        Public ReadOnly Property Success As Boolean
            Get
                Return String.IsNullOrWhiteSpace(ErrorMessage)
            End Get
        End Property
    End Class

    Public Function GetProcessTokenInfo(processId As Integer,
                                         Optional debugAction As Action(Of String) = Nothing) As ProcessTokenInfo
        Dim info As New ProcessTokenInfo()

        Dim hProcess As IntPtr = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(processId))
        If hProcess = IntPtr.Zero Then
            info.ErrorMessage = $"OpenProcess failed (err {Marshal.GetLastWin32Error()})"
            Return info
        End If

        Dim hToken As IntPtr = IntPtr.Zero
        Try
            If Not OpenProcessToken(hProcess, TOKEN_QUERY, hToken) Then
                info.ErrorMessage = $"OpenProcessToken failed (err {Marshal.GetLastWin32Error()})"
                Return info
            End If

            ' ── Token user (SID → account name) ──────────────────────────────
            Dim buf As IntPtr = IntPtr.Zero
            Try
                Dim needed As Integer = 0
                GetTokenInformation(hToken, TokenUser, IntPtr.Zero, 0, needed)
                buf = Marshal.AllocHGlobal(needed)
                If GetTokenInformation(hToken, TokenUser, buf, needed, needed) Then
                    ' TOKEN_USER: first field is SID_AND_ATTRIBUTES with SID pointer at offset 0
                    Dim sidPtr As IntPtr = Marshal.ReadIntPtr(buf)
                    Dim sidStrPtr As IntPtr = IntPtr.Zero
                    If ConvertSidToStringSid(sidPtr, sidStrPtr) Then
                        info.Sid = Marshal.PtrToStringAnsi(sidStrPtr)
                        LocalFree(sidStrPtr)
                    End If

                    Dim nameLen As Integer = 256
                    Dim domainLen As Integer = 256
                    Dim use As Integer = 0
                    Dim nameSb As New System.Text.StringBuilder(256)
                    Dim domainSb As New System.Text.StringBuilder(256)
                    If LookupAccountSid(Nothing, sidPtr, nameSb, nameLen, domainSb, domainLen, use) Then
                        info.UserName = nameSb.ToString()
                        info.Domain = domainSb.ToString()
                    End If
                End If
            Finally
                If buf <> IntPtr.Zero Then Marshal.FreeHGlobal(buf)
                buf = IntPtr.Zero
            End Try

            ' ── Privileges ────────────────────────────────────────────────────
            Try
                Dim needed As Integer = 0
                GetTokenInformation(hToken, TokenPrivileges, IntPtr.Zero, 0, needed)
                buf = Marshal.AllocHGlobal(needed)
                If GetTokenInformation(hToken, TokenPrivileges, buf, needed, needed) Then
                    Dim count As UInteger = CUInt(Marshal.ReadInt32(buf))
                    ' TOKEN_PRIVILEGES: DWORD PrivilegeCount, LUID_AND_ATTRIBUTES Privileges[]
                    ' LUID_AND_ATTRIBUTES: LUID (8 bytes), DWORD Attributes (4 bytes) = 12 bytes each
                    For i As Integer = 0 To CInt(count) - 1
                        Dim offset As Integer = 4 + i * 12
                        Dim luid As Long = Marshal.ReadInt64(buf, offset)
                        Dim attrs As UInteger = CUInt(Marshal.ReadInt32(buf, offset + 8))

                        Dim nameSb As New System.Text.StringBuilder(256)
                        Dim nameLen As Integer = 256
                        LookupPrivilegeNameW(Nothing, luid, nameSb, nameLen)

                        info.Privileges.Add(New PrivilegeInfo With {
                            .Name = nameSb.ToString(),
                            .Enabled = (attrs And SE_PRIVILEGE_ENABLED) <> 0,
                            .EnabledDefault = (attrs And SE_PRIVILEGE_ENABLED_BY_DEFAULT) <> 0
                        })
                    Next
                End If
            Finally
                If buf <> IntPtr.Zero Then Marshal.FreeHGlobal(buf)
                buf = IntPtr.Zero
            End Try

            ' ── Integrity level ───────────────────────────────────────────────
            Try
                Dim needed As Integer = 0
                GetTokenInformation(hToken, TokenIntegrityLevel, IntPtr.Zero, 0, needed)
                buf = Marshal.AllocHGlobal(needed)
                If GetTokenInformation(hToken, TokenIntegrityLevel, buf, needed, needed) Then
                    ' TOKEN_MANDATORY_LABEL: SID_AND_ATTRIBUTES (sidPtr at +0, attrs at +ptrSize)
                    Dim sidPtr As IntPtr = Marshal.ReadIntPtr(buf)
                    ' Last sub-authority of the integrity SID is the RID
                    Dim subCount As Byte = Marshal.ReadByte(New IntPtr(sidPtr.ToInt64() + 1))
                    Dim rid As UInteger = CUInt(Marshal.ReadInt32(New IntPtr(sidPtr.ToInt64() + 8 + (subCount - 1) * 4)))
                    If rid < &H1000UI Then
                        info.IntegrityLevel = "Untrusted"
                    ElseIf rid < &H2000UI Then
                        info.IntegrityLevel = "Low"
                    ElseIf rid < &H3000UI Then
                        info.IntegrityLevel = "Medium"
                    ElseIf rid < &H4000UI Then
                        info.IntegrityLevel = "High"
                    Else
                        info.IntegrityLevel = "System"
                    End If
                End If
            Finally
                If buf <> IntPtr.Zero Then Marshal.FreeHGlobal(buf)
                buf = IntPtr.Zero
            End Try

            ' ── Session ID ────────────────────────────────────────────────────
            Try
                Dim needed As Integer = 4
                buf = Marshal.AllocHGlobal(4)
                If GetTokenInformation(hToken, TokenSessionId, buf, needed, needed) Then
                    info.SessionId = CUInt(Marshal.ReadInt32(buf))
                End If
            Finally
                If buf <> IntPtr.Zero Then Marshal.FreeHGlobal(buf)
                buf = IntPtr.Zero
            End Try

            ' ── Token type (Primary / Impersonation) ─────────────────────────
            Try
                Dim needed As Integer = 4
                buf = Marshal.AllocHGlobal(4)
                If GetTokenInformation(hToken, 8, buf, needed, needed) Then   ' TokenType = 8
                    info.TokenTypeName = If(Marshal.ReadInt32(buf) = 1, "Primary", "Impersonation")
                End If
            Finally
                If buf <> IntPtr.Zero Then Marshal.FreeHGlobal(buf)
            End Try

        Finally
            If hToken <> IntPtr.Zero Then CloseHandle(hToken)
            CloseHandle(hProcess)
        End Try

        Return info
    End Function

    Public Function SetPrivilegeState(processId As Integer, privilegeName As String, enable As Boolean) As String
        Dim hProcess As IntPtr = OpenProcess(PROCESS_QUERY_INFORMATION, False, CUInt(processId))
        If hProcess = IntPtr.Zero Then
            Return $"OpenProcess failed (err {Marshal.GetLastWin32Error()})"
        End If
        Try
            Dim hToken As IntPtr = IntPtr.Zero
            If Not OpenProcessToken(hProcess, TOKEN_ADJUST_PRIVILEGES Or TOKEN_QUERY, hToken) Then
                Return $"OpenProcessToken failed (err {Marshal.GetLastWin32Error()})"
            End If
            Try
                Dim luid As LUID
                If Not LookupPrivilegeValue(Nothing, privilegeName, luid) Then
                    Return $"LookupPrivilegeValue failed (err {Marshal.GetLastWin32Error()})"
                End If

                Dim tp As TOKEN_PRIVILEGES
                tp.PrivilegeCount = 1
                tp.Privileges.Luid = luid
                tp.Privileges.Attributes = If(enable, SE_PRIVILEGE_ENABLED, 0UI)

                Dim ok As Boolean = AdjustTokenPrivileges(hToken, False, tp, 0UI, IntPtr.Zero, IntPtr.Zero)
                Dim lastErr As Integer = Marshal.GetLastWin32Error()
                If Not ok Then Return $"AdjustTokenPrivileges failed (err {lastErr})"
                If lastErr = 1300 Then   ' ERROR_NOT_ALL_ASSIGNED
                    Return $"Privilege '{privilegeName}' could not be assigned (not held by this token)"
                End If
                Return ""
            Finally
                CloseHandle(hToken)
            End Try
        Finally
            CloseHandle(hProcess)
        End Try
    End Function

    ' ─────────────────────────────────────────────────────────────────────────
    ' Window enumeration
    ' ─────────────────────────────────────────────────────────────────────────
    <DllImport("user32.dll")>
    Private Function EnumWindows(lpEnumFunc As EnumWindowsProc, lParam As IntPtr) As Boolean
    End Function

    <DllImport("user32.dll", CharSet:=CharSet.Unicode)>
    Private Function FindWindowExW(hwndParent As IntPtr, hwndChildAfter As IntPtr,
                                    lpszClass As String, lpszWindow As String) As IntPtr
    End Function

    <DllImport("user32.dll")>
    Private Function GetWindowThreadProcessId(hWnd As IntPtr, ByRef lpdwProcessId As UInteger) As UInteger
    End Function

    <DllImport("user32.dll", CharSet:=CharSet.Unicode)>
    Private Function GetWindowTextW(hWnd As IntPtr, lpString As System.Text.StringBuilder, nMaxCount As Integer) As Integer
    End Function

    <DllImport("user32.dll", CharSet:=CharSet.Unicode)>
    Private Function GetClassNameW(hWnd As IntPtr, lpClassName As System.Text.StringBuilder, nMaxCount As Integer) As Integer
    End Function

    <DllImport("user32.dll")>
    Private Function IsWindowVisible(hWnd As IntPtr) As Boolean
    End Function

    <DllImport("user32.dll")>
    Private Function GetWindowRect(hWnd As IntPtr, ByRef lpRect As WINDOW_RECT) As Boolean
    End Function

    <DllImport("user32.dll")>
    Private Function GetWindowLongPtrW(hWnd As IntPtr, nIndex As Integer) As IntPtr
    End Function

    <DllImport("user32.dll")>
    Private Function ShowWindow(hWnd As IntPtr, nCmdShow As Integer) As Boolean
    End Function

    <DllImport("user32.dll")>
    Private Function SetForegroundWindow(hWnd As IntPtr) As Boolean
    End Function

    <DllImport("user32.dll")>
    Private Function BringWindowToTop(hWnd As IntPtr) As Boolean
    End Function

    <DllImport("user32.dll")>
    Private Function PostMessage(hWnd As IntPtr, Msg As UInteger, wParam As IntPtr, lParam As IntPtr) As Boolean
    End Function

    <DllImport("user32.dll")>
    Private Function PrintWindow(hWnd As IntPtr, hdcBlt As IntPtr, nFlags As UInteger) As Boolean
    End Function

    ' WM_SETTEXT is the cross-process-safe way to rename a window: SetWindowTextW
    ' bails for windows owned by another process, but the WM_SETTEXT path is
    ' handled by win32k which marshals the string into the target's address
    ' space itself.  IsWindow() gates on stale HWNDs and the return of
    ' SendMessage is either the app's own WM_SETTEXT reply (TRUE on success)
    ' or 0 if the target refused.
    <DllImport("user32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function SendMessageW(hWnd As IntPtr, Msg As UInteger, wParam As IntPtr, lParam As String) As IntPtr
    End Function

    <DllImport("user32.dll")>
    Private Function IsWindow(hWnd As IntPtr) As Boolean
    End Function

    Private Delegate Function EnumWindowsProc(hWnd As IntPtr, lParam As IntPtr) As Boolean

    <StructLayout(LayoutKind.Sequential)>
    Private Structure WINDOW_RECT
        Public Left As Integer
        Public Top As Integer
        Public Right As Integer
        Public Bottom As Integer
    End Structure

    Public Class ProcessWindowInfo
        Public Property Handle As String = ""
        Public Property Title As String = ""
        Public Property ClassName As String = ""
        Public Property X As Integer
        Public Property Y As Integer
        Public Property Width As Integer
        Public Property Height As Integer
        Public Property IsVisible As Boolean
        Public Property Style As String = ""
        Public Property ExStyle As String = ""
        ' True when this window's parent is HWND_MESSAGE (the message-only
        ' namespace).  Qt / Chromium / most desktop frameworks lean heavily
        ' on these for internal event dispatch (socket notifiers, timers
        ' that don't want a taskbar footprint, cross-thread post targets),
        ' and EnumWindows completely skips them.  We include them in a
        ' second pass so their owning threads are visible to the operator
        ' — those threads are frequently the productive hook targets for
        ' MsgCapture on apps whose top-level HWNDs are stashed off-screen
        ' or minimized to the tray.
        Public Property IsMessageOnly As Boolean
    End Class

    Public Function EnumerateProcessWindows(processId As Integer,
                                             Optional debugAction As Action(Of String) = Nothing) As List(Of ProcessWindowInfo)
        Dim results As New List(Of ProcessWindowInfo)()

        ' Pass 1 — top-level windows (direct desktop children).
        Dim callback As EnumWindowsProc =
            Function(hWnd As IntPtr, lParam As IntPtr) As Boolean
                Dim pid As UInteger = 0
                GetWindowThreadProcessId(hWnd, pid)
                If CInt(pid) <> processId Then Return True
                Dim info = BuildWindowInfo(hWnd, isMessageOnly:=False)
                If info IsNot Nothing Then results.Add(info)
                Return True
            End Function
        EnumWindows(callback, IntPtr.Zero)
        Dim topLevelCount = results.Count

        ' Pass 2 — message-only windows (parented to HWND_MESSAGE = -3).
        ' FindWindowExW iterates message-only children when the parent
        ' argument is HWND_MESSAGE; walk the list with FindWindowExW's
        ' hwndChildAfter parameter until we run out.
        Dim HWND_MESSAGE As New IntPtr(-3)
        Dim child As IntPtr = IntPtr.Zero
        Dim guard As Integer = 0
        Do
            child = FindWindowExW(HWND_MESSAGE, child, Nothing, Nothing)
            If child = IntPtr.Zero Then Exit Do
            Dim pid As UInteger = 0
            GetWindowThreadProcessId(child, pid)
            If CInt(pid) = processId Then
                Dim info = BuildWindowInfo(child, isMessageOnly:=True)
                If info IsNot Nothing Then results.Add(info)
            End If
            ' Belt-and-suspenders bound so a bad HWND handle chain can't
            ' loop forever.  The message-only namespace on a real system
            ' has at most a few thousand windows in total across every
            ' process; per-process is much smaller.
            guard += 1
            If guard > 20000 Then
                AppUtils.DebugLog("Windows", "EnumerateProcessWindows: message-only walk hit iteration cap; aborting sweep.", debugAction)
                Exit Do
            End If
        Loop
        Dim msgOnlyCount = results.Count - topLevelCount

        AppUtils.DebugLog("Windows",
            $"{results.Count} window(s) for PID {processId}  " &
            $"({topLevelCount} top-level, {msgOnlyCount} message-only)",
            debugAction)
        Return results
    End Function

    ' Fills a ProcessWindowInfo from a single HWND.  Extracted from the
    ' top-level EnumWindows callback so the message-only sweep can share
    ' the same field-population code; the only per-source difference is
    ' the IsMessageOnly flag.
    Private Function BuildWindowInfo(hWnd As IntPtr, isMessageOnly As Boolean) As ProcessWindowInfo
        Dim titleSb As New System.Text.StringBuilder(512)
        Dim classSb As New System.Text.StringBuilder(256)
        GetWindowTextW(hWnd, titleSb, 512)
        GetClassNameW(hWnd, classSb, 256)

        Dim rc As WINDOW_RECT
        GetWindowRect(hWnd, rc)

        Const GWL_STYLE As Integer = -16
        Const GWL_EXSTYLE As Integer = -20
        Dim style As IntPtr = GetWindowLongPtrW(hWnd, GWL_STYLE)
        Dim exStyle As IntPtr = GetWindowLongPtrW(hWnd, GWL_EXSTYLE)

        Return New ProcessWindowInfo With {
            .Handle = $"0x{hWnd.ToInt64():X}",
            .Title = titleSb.ToString(),
            .ClassName = classSb.ToString(),
            .X = rc.Left,
            .Y = rc.Top,
            .Width = rc.Right - rc.Left,
            .Height = rc.Bottom - rc.Top,
            .IsVisible = IsWindowVisible(hWnd),
            .Style = $"0x{style.ToInt64():X8}",
            .ExStyle = $"0x{exStyle.ToInt64():X8}",
            .IsMessageOnly = isMessageOnly
        }
    End Function

    Private Function ParseHwnd(hwndHex As String) As IntPtr
        Dim s = hwndHex.TrimStart("0"c).TrimStart("x"c, "X"c)
        Dim v As Long = 0
        If Long.TryParse(s, Globalization.NumberStyles.HexNumber, Nothing, v) Then Return New IntPtr(v)
        Return IntPtr.Zero
    End Function

    Public Function SetWindowVisibility(hwndHex As String, show As Boolean) As String
        Dim hWnd = ParseHwnd(hwndHex)
        If hWnd = IntPtr.Zero Then Return $"Could not parse HWND: {hwndHex}"
        Dim SW_HIDE As Integer = 0
        Dim SW_SHOW As Integer = 5
        ShowWindow(hWnd, If(show, SW_SHOW, SW_HIDE))
        Return ""
    End Function

    Public Sub BringWindowToFront(hwndHex As String)
        Dim hWnd = ParseHwnd(hwndHex)
        If hWnd = IntPtr.Zero Then Return
        SetForegroundWindow(hWnd)
        BringWindowToTop(hWnd)
    End Sub

    Public Function SendWindowClose(hwndHex As String) As String
        Dim hWnd = ParseHwnd(hwndHex)
        If hWnd = IntPtr.Zero Then Return $"Could not parse HWND: {hwndHex}"
        Const WM_CLOSE As UInteger = &H10UI
        If Not PostMessage(hWnd, WM_CLOSE, IntPtr.Zero, IntPtr.Zero) Then
            Return $"PostMessage failed (err {Marshal.GetLastWin32Error()})"
        End If
        Return ""
    End Function

    Public Function SetWindowTitle(hwndHex As String, newTitle As String) As String
        Dim hWnd = ParseHwnd(hwndHex)
        If hWnd = IntPtr.Zero Then Return $"Could not parse HWND: {hwndHex}"
        If Not IsWindow(hWnd) Then Return "Window no longer exists."
        Const WM_SETTEXT As UInteger = &HCUI
        Marshal.SetLastSystemError(0)
        Dim rc = SendMessageW(hWnd, WM_SETTEXT, IntPtr.Zero, If(newTitle, ""))
        If rc = IntPtr.Zero Then
            Dim err = Marshal.GetLastWin32Error()
            If err <> 0 Then Return $"WM_SETTEXT failed (err {err})"
            Return "WM_SETTEXT was rejected by the target window."
        End If
        Return ""
    End Function

    Public Function CaptureWindow(hwndHex As String) As (Image As Drawing.Bitmap, ErrorMessage As String)
        Dim hWnd = ParseHwnd(hwndHex)
        If hWnd = IntPtr.Zero Then Return (Nothing, $"Could not parse HWND: {hwndHex}")

        Dim rc As WINDOW_RECT
        GetWindowRect(hWnd, rc)
        Dim w = rc.Right - rc.Left
        Dim h = rc.Bottom - rc.Top
        If w <= 0 OrElse h <= 0 Then Return (Nothing, "Window has zero or negative dimensions.")

        Const PW_RENDERFULLCONTENT As UInteger = 2UI
        Dim bmp As New Drawing.Bitmap(w, h, Drawing.Imaging.PixelFormat.Format32bppArgb)
        Try
            Using g = Drawing.Graphics.FromImage(bmp)
                Dim hdc = g.GetHdc()
                Try
                    PrintWindow(hWnd, hdc, PW_RENDERFULLCONTENT)
                Finally
                    g.ReleaseHdc(hdc)
                End Try
            End Using
            Return (bmp, "")
        Catch ex As Exception
            bmp.Dispose()
            Return (Nothing, ex.Message)
        End Try
    End Function

    ' ─────────────────────────────────────────────────────────────────────────
    ' Module integrity check — compare live executable sections vs disk bytes
    ' ─────────────────────────────────────────────────────────────────────────
    ' SIZE_T params use IntPtr so the native 8-byte write to the out-param
    ' lands in a correctly-sized managed slot — a `ByRef Integer` here would
    ' make the native kernel scribble 4 bytes past the slot, intermittently
    ' corrupting the adjacent stack and surfacing as ExecutionEngineException.
    ' See XExeAndXDll / VehViewer for the identical fix.
    <DllImport("kernel32.dll", EntryPoint:="ReadProcessMemory", SetLastError:=True)>
    Private Function ReadProcessMemory_HE(hProcess As IntPtr,
                                           lpBaseAddress As IntPtr,
                                           lpBuffer As Byte(),
                                           nSize As IntPtr,
                                           ByRef lpNumberOfBytesRead As IntPtr) As Boolean
    End Function

    ' Int32-friendly wrapper around the SIZE_T-correct P/Invoke above.  All
    ' pre-existing callers used `Dim bytesRead As Integer` and compared it
    ' against byte-array lengths; this preserves that contract while routing
    ' the actual kernel call through the IntPtr out-param so the 8-byte write
    ' no longer stomps managed stack.  The nSize is capped at Int32.MaxValue
    ' which comfortably covers every call site in this file (all read a few
    ' KB at most).
    Private Function RpmHE(hProcess As IntPtr, lpBaseAddress As IntPtr,
                           lpBuffer As Byte(), nSize As Integer,
                           ByRef bytesRead As Integer) As Boolean
        Dim nativeRead As IntPtr = IntPtr.Zero
        Dim ok As Boolean = ReadProcessMemory_HE(hProcess, lpBaseAddress, lpBuffer,
                                                  New IntPtr(nSize), nativeRead)
        bytesRead = CInt(Math.Min(CLng(nSize), nativeRead.ToInt64()))
        Return ok
    End Function

    ' psapi's GetMappedFileNameW / kernel32's QueryDosDeviceW — used to
    ' recover the real backing file for a module whose szExePath was
    ' handed to us in a form that File.Exists can't see (NVIDIA driver
    ' modules loaded from DriverStore\FileRepository\..., WOW64-redirected
    ' System32 paths, side-loaded copies under an alias).  Toolhelp32
    ' hands back whatever string LDR_DATA_TABLE_ENTRY.FullDllName carries,
    ' which for driver-store modules is the DEVICE path, not a DOS one.
    <DllImport("psapi.dll", EntryPoint:="GetMappedFileNameW", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function GetMappedFileNameW_HE(hProcess As IntPtr,
                                            lpv As IntPtr,
                                            lpFilename As Text.StringBuilder,
                                            nSize As UInteger) As UInteger
    End Function

    <DllImport("kernel32.dll", EntryPoint:="QueryDosDeviceW", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function QueryDosDeviceW_HE(lpDeviceName As String,
                                         lpTargetPath As Text.StringBuilder,
                                         ucchMax As UInteger) As UInteger
    End Function

    ' Cache of "\Device\HarddiskVolumeN" → "C:" — built lazily and reused
    ' across every CheckOneModule() call for a scan.  Rebuilding it per
    ' module would fire QueryDosDeviceW ~26x per module, on every scan.
    Private _dosDeviceMap As Dictionary(Of String, String) = Nothing
    Private ReadOnly _dosDeviceMapLock As New Object()

    Private Function BuildDosDeviceMap() As Dictionary(Of String, String)
        Dim map As New Dictionary(Of String, String)(StringComparer.OrdinalIgnoreCase)
        Dim sb As New Text.StringBuilder(1024)
        For i As Integer = Asc("A"c) To Asc("Z"c)
            Dim drive As String = ChrW(i) & ":"
            sb.Length = 0
            sb.EnsureCapacity(1024)
            Dim n = QueryDosDeviceW_HE(drive, sb, CUInt(sb.Capacity))
            If n = 0UI Then Continue For
            Dim target = sb.ToString()
            ' Multi-string result: first NUL-terminated string is the target we want.
            Dim nul = target.IndexOf(ChrW(0))
            If nul >= 0 Then target = target.Substring(0, nul)
            If target.Length > 0 Then map(target) = drive
        Next
        Return map
    End Function

    Private Function GetDosDeviceMap() As Dictionary(Of String, String)
        If _dosDeviceMap IsNot Nothing Then Return _dosDeviceMap
        SyncLock _dosDeviceMapLock
            If _dosDeviceMap Is Nothing Then _dosDeviceMap = BuildDosDeviceMap()
        End SyncLock
        Return _dosDeviceMap
    End Function

    ' Translate a `\Device\HarddiskVolumeN\Windows\...` path back to
    ' `C:\Windows\...` using QueryDosDeviceW's inverse mapping.  Returns
    ' Nothing when the device prefix isn't in our cache (a rare edge:
    ' network redirector devices we don't have letters for).
    Private Function DevicePathToDosPath(devicePath As String) As String
        If String.IsNullOrEmpty(devicePath) Then Return Nothing
        Dim map = GetDosDeviceMap()
        For Each kv In map
            Dim prefix = kv.Key
            If devicePath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) AndAlso
               (devicePath.Length = prefix.Length OrElse devicePath(prefix.Length) = "\"c) Then
                Return kv.Value & devicePath.Substring(prefix.Length)
            End If
        Next
        Return Nothing
    End Function

    ' Ask psapi what file is actually mapped at `remoteBase` in `hProcess`.
    ' Returns the DOS-form path (C:\...) when we can resolve it, else
    ' Nothing.  Used as a fallback when Toolhelp's szExePath doesn't
    ' resolve on disk — the typical culprit is NVIDIA DriverStore modules
    ' whose szExePath is a `\Device\...` form.
    Private Function ResolveMappedFilePath(hProcess As IntPtr, remoteBase As IntPtr) As String
        Dim sb As New Text.StringBuilder(1024)
        Dim n = GetMappedFileNameW_HE(hProcess, remoteBase, sb, CUInt(sb.Capacity))
        If n = 0UI Then Return Nothing
        Dim devicePath = sb.ToString()
        Return DevicePathToDosPath(devicePath)
    End Function

    Private Const IMAGE_SCN_CNT_CODE As UInteger = &H20UI
    Private Const IMAGE_SCN_MEM_EXECUTE As UInteger = &H20000000UI

    Private Function IsExecutableSection(s As PeInspector.SectionHeader) As Boolean
        Return (s.Characteristics And (IMAGE_SCN_CNT_CODE Or IMAGE_SCN_MEM_EXECUTE)) <> 0UI
    End Function

    ' Executable sections that the Windows loader legitimately rewrites at
    ' load time — retpoline / import-optimization / hot-patch thunks. Bytes
    ' inside these sections will always differ from disk on modern Windows,
    ' and are not evidence of tampering.
    '   fothk : Feature Override Thunks (ntdll, kernel32, ucrtbase, …)
    '   RT    : Retpoline Trampolines
    Private ReadOnly LoaderManagedExecSections As HashSet(Of String) =
        New HashSet(Of String)(StringComparer.OrdinalIgnoreCase) From {"fothk", "RT"}

    Private Function IsLoaderManagedSection(s As PeInspector.SectionHeader) As Boolean
        Dim n = If(s.Name, "").Trim(ChrW(0), " "c)
        Return LoaderManagedExecSections.Contains(n)
    End Function

    Public Class ModuleIntegrityResult
        Public Property ModuleName As String = ""
        Public Property ModulePath As String = ""
        Public Property BaseAddress As String = ""
        Public Property IsTampered As Boolean
        Public Property BytesMismatch As Integer
        Public Property BytesChecked As Integer
        Public Property LoaderPatchedBytes As Integer
        Public Property Note As String = ""
    End Class

    Public Function CheckModuleIntegrity(processId As Integer,
                                          Optional debugAction As Action(Of String) = Nothing,
                                          Optional ct As Threading.CancellationToken = Nothing) As List(Of ModuleIntegrityResult)
        Dim results As New List(Of ModuleIntegrityResult)()

        Dim snap As IntPtr = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE Or TH32CS_SNAPMODULE32, CUInt(processId))
        If snap = New IntPtr(-1) Then
            AppUtils.DebugLog("ModIntegrity", $"CheckModuleIntegrity: CreateToolhelp32Snapshot failed (err {Marshal.GetLastWin32Error()})", debugAction)
            Return results
        End If

        Dim hProcess As IntPtr = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION Or PROCESS_VM_READ, False, CUInt(processId))
        If hProcess = IntPtr.Zero Then
            Dim gle = Marshal.GetLastWin32Error()
            CloseHandle(snap)
            AppUtils.DebugLog("ModIntegrity", $"CheckModuleIntegrity: OpenProcess failed (err {gle})", debugAction)
            Return results
        End If

        ' Enumerate modules up-front (snapshot struct is not thread-safe to
        ' iterate), then check them in parallel — PE parsing does disk I/O and
        ' ReadProcessMemory is per-syscall, so parallelism helps on processes
        ' with hundreds of modules.
        Dim modules As New List(Of MODULEENTRY32W)()
        Try
            Dim modEnt As New MODULEENTRY32W()
            modEnt.dwSize = CUInt(Marshal.SizeOf(modEnt))
            If Module32FirstW(snap, modEnt) Then
                Do
                    modules.Add(modEnt)
                Loop While Module32NextW(snap, modEnt)
            End If
        Finally
            CloseHandle(snap)
        End Try

        Dim cancelled As Boolean = False
        Try
            Dim bag As New ConcurrentBag(Of ModuleIntegrityResult)()
            Dim opts As New ParallelOptions With {
                .MaxDegreeOfParallelism = Math.Max(2, Environment.ProcessorCount),
                .CancellationToken = ct
            }
            Try
                Parallel.ForEach(modules, opts,
                    Sub(m)
                        ' Honour cancellation at the start of each unit —
                        ' PE parsing + RPM for a single module can take
                        ' tens of ms, worth short-circuiting on close.
                        opts.CancellationToken.ThrowIfCancellationRequested()
                        bag.Add(CheckOneModule(m, hProcess))
                    End Sub)
            Catch ocex As OperationCanceledException
                cancelled = True
            End Try
            results.AddRange(bag)
        Finally
            CloseHandle(hProcess)
        End Try

        Dim tampered = results.Where(Function(x) x.IsTampered).Count()
        Dim loaderPatched = results.Where(Function(x) Not x.IsTampered AndAlso x.LoaderPatchedBytes > 0).Count()
        Dim cancelNote As String = If(cancelled, " [cancelled]", "")
        AppUtils.DebugLog("ModIntegrity",
            $"CheckModuleIntegrity{cancelNote}: {results.Count} of {modules.Count} module(s) checked, " &
            $"{tampered} tampered, {loaderPatched} loader-patched (clean)",
            debugAction)
        Return results
    End Function

    Private Function CheckOneModule(modEnt As MODULEENTRY32W, hProcess As IntPtr) As ModuleIntegrityResult
        Dim modResult As New ModuleIntegrityResult With {
            .ModuleName = IO.Path.GetFileName(modEnt.szModule),
            .ModulePath = modEnt.szExePath,
            .BaseAddress = $"0x{modEnt.modBaseAddr.ToInt64():X}"
        }

        Dim diskPath As String = modEnt.szExePath
        If Not IO.File.Exists(diskPath) Then
            ' Toolhelp's szExePath doesn't resolve — could be a legitimately
            ' mapped file whose LDR entry carries the device-form path
            ' (typical for NVIDIA modules loaded out of DriverStore\
            ' FileRepository\...), or a genuine manual-mapped image with no
            ' backing file.  Ask the kernel via psapi which file is actually
            ' mapped at this VA before giving up.
            Dim resolved = ResolveMappedFilePath(hProcess, modEnt.modBaseAddr)
            If Not String.IsNullOrEmpty(resolved) AndAlso IO.File.Exists(resolved) Then
                diskPath = resolved
                modResult.ModulePath = resolved
            Else
                modResult.Note = "File not found on disk (manual-mapped?)"
                modResult.IsTampered = True
                Return modResult
            End If
        End If

        Try
            Dim pe = PeInspector.ParsePe(diskPath)
            If Not pe.IsValidPe Then
                modResult.Note = "PE parse failed"
                Return modResult
            End If

            ' Find every executable section — modules can carry more than one
            ' (.text + .code + hot-patch stubs) and tampering in any of them
            ' should surface.
            Dim execSecs = pe.Sections.Where(AddressOf IsExecutableSection).ToList()

            If execSecs.Count = 0 Then
                ' No code section — fall back to comparing the export directory
                ' so forwarder DLLs (sfc.dll, etc.) still get an integrity
                ' check. The primary tamper vector for a forwarder is
                ' rewriting the export forwarder strings.
                Dim fb = CheckExportDirectoryIntegrity(pe, modEnt.modBaseAddr, hProcess)
                modResult.BytesChecked = fb.Checked
                modResult.BytesMismatch = fb.Mismatch
                modResult.IsTampered = fb.Mismatch > 0
                modResult.Note = fb.Note
                Return modResult
            End If

            Dim totalChecked As Integer = 0
            Dim realMismatch As Integer = 0
            Dim loaderPatched As Integer = 0
            Dim dirtyNotes As New List(Of String)()
            Dim loaderNotes As New List(Of String)()
            Dim noteSuffix As String = ""
            Dim anyLiveReadFailed As Boolean = False

            For Each sec In execSecs
                Dim cmp = CompareModuleTextSection(pe, sec, modEnt.modBaseAddr.ToInt64(), hProcess)
                totalChecked += cmp.CheckSize
                If Not cmp.LiveReadOk Then anyLiveReadFailed = True
                ' Reloc annotation from the first section is representative —
                ' delta and reloc coverage are module-wide, not per-section.
                If String.IsNullOrEmpty(noteSuffix) Then noteSuffix = cmp.NoteSuffix

                If IsLoaderManagedSection(sec) Then
                    loaderPatched += cmp.ChosenMismatches
                    If cmp.ChosenMismatches > 0 Then
                        loaderNotes.Add($"{cmp.ChosenMismatches} in {sec.Name}")
                    End If
                Else
                    realMismatch += cmp.ChosenMismatches
                    If cmp.ChosenMismatches > 0 Then
                        dirtyNotes.Add($"{cmp.ChosenMismatches} in {sec.Name}")
                    End If
                End If
            Next

            modResult.BytesChecked = totalChecked
            modResult.BytesMismatch = realMismatch
            modResult.LoaderPatchedBytes = loaderPatched
            ' Only flag as tampered when a non-loader-managed code section
            ' differs from disk. fothk/RT are always modified at load time
            ' and would otherwise produce a false positive on every system DLL.
            modResult.IsTampered = realMismatch > 0

            Dim loaderSuffix As String = ""
            If loaderPatched > 0 Then
                loaderSuffix = $" [+{loaderPatched} loader-patched: {String.Join(", ", loaderNotes)}]"
            End If

            ' High-mismatch-ratio hint: when the "differ" byte count is a
            ' large fraction of the section, this is almost always a
            ' self-decrypting / packed module (Nvidia ShadowPlay's nvspcap64
            ' is the poster child) or a JIT-heavy image — not tampering that
            ' a hook scan would explain.  Surfacing the ratio here saves the
            ' operator from opening a diff view for every such row.
            Dim ratioHint As String = ""
            If totalChecked > 0 AndAlso realMismatch * 2 > totalChecked Then
                Dim pct As Integer = CInt(realMismatch * 100L \ CLng(totalChecked))
                ratioHint = $" [high-mismatch ratio {pct}% — likely packed/self-modifying]"
            End If

            If totalChecked = 0 AndAlso anyLiveReadFailed Then
                modResult.Note = $"Live memory unreadable{noteSuffix}"
            ElseIf realMismatch > 0 Then
                modResult.Note = $"{realMismatch} byte(s) differ ({String.Join(", ", dirtyNotes)}){loaderSuffix}{ratioHint}{noteSuffix}"
            ElseIf loaderPatched > 0 Then
                modResult.Note = $"Clean (loader-patched){loaderSuffix}{noteSuffix}"
            Else
                modResult.Note = $"Clean{noteSuffix}"
            End If
        Catch ex As Exception
            modResult.Note = $"Error: {ex.Message}"
        End Try

        Return modResult
    End Function

    ' Fallback for modules with no code section (typically forwarder DLLs like
    ' sfc.dll). Compares the export directory region byte-for-byte disk vs live,
    ' and — on top — resolves each forwarder string in live memory and diffs it
    ' against the on-disk value so a hijacked forwarder shows up by name.
    Private Function CheckExportDirectoryIntegrity(pe As PeInspector.PeFileInfo,
                                                    modBase As IntPtr,
                                                    hProcess As IntPtr) As (Checked As Integer, Mismatch As Integer, Note As String)
        If pe.DataDirectories Is Nothing OrElse pe.DataDirectories.Count < 1 Then
            Return (0, 0, "No executable section found (no export directory)")
        End If
        Dim dd = pe.DataDirectories(0)
        If Not dd.IsPresent Then
            Return (0, 0, "No executable section found (no export directory)")
        End If

        Dim diskOff As Integer = pe.RvaToOffset(dd.VirtualAddress)
        If diskOff < 0 Then
            Return (0, 0, "No executable section found (export dir RVA unmapped)")
        End If

        Dim size As Integer = CInt(Math.Min(dd.Size, CUInt(65536)))
        If diskOff + size > pe.FileBytes.Length Then
            size = pe.FileBytes.Length - diskOff
        End If
        If size <= 0 Then
            Return (0, 0, "No executable section found (export dir empty)")
        End If

        Dim diskBytes(size - 1) As Byte
        System.Buffer.BlockCopy(pe.FileBytes, diskOff, diskBytes, 0, size)

        Dim liveBytes(size - 1) As Byte
        Dim read As Integer = 0
        Dim expRemote As New IntPtr(modBase.ToInt64() + CLng(dd.VirtualAddress))
        RpmHE(hProcess, expRemote, liveBytes, size, read)
        If read < size Then size = read
        If size <= 0 Then
            Return (0, 0, "Forwarder DLL — export dir unreadable in live memory")
        End If

        Dim mismatches As Integer = 0
        For i As Integer = 0 To size - 1
            If diskBytes(i) <> liveBytes(i) Then mismatches += 1
        Next

        ' Resolve each forwarder string in live memory and compare by name.
        Dim fwdDiffs As New List(Of String)()
        Dim fwdCount As Integer = 0
        If pe.ExportDirectory IsNot Nothing AndAlso pe.ExportDirectory.Functions IsNot Nothing Then
            For Each fn In pe.ExportDirectory.Functions
                If Not fn.IsForwarder Then Continue For
                fwdCount += 1
                Dim liveStr = ReadRemoteAsciiString(hProcess,
                                                    New IntPtr(modBase.ToInt64() + CLng(fn.FunctionRva)),
                                                    512)
                If liveStr Is Nothing Then Continue For
                If Not String.Equals(liveStr, fn.ForwarderString, StringComparison.Ordinal) Then
                    Dim label = If(String.IsNullOrEmpty(fn.Name), $"#{fn.Ordinal}", fn.Name)
                    fwdDiffs.Add($"{label}: '{fn.ForwarderString}' -> '{liveStr}'")
                End If
            Next
        End If

        Dim note As String
        If mismatches > 0 Then
            note = $"Forwarder DLL — {mismatches} byte(s) differ in export dir ({fwdCount} forwarders)"
            If fwdDiffs.Count > 0 Then
                Dim shown = String.Join("; ", fwdDiffs.Take(3))
                Dim extra = If(fwdDiffs.Count > 3, $" (+{fwdDiffs.Count - 3} more)", "")
                note &= $" [{shown}{extra}]"
            End If
        Else
            note = $"Forwarder DLL — export dir clean ({fwdCount} forwarders)"
        End If
        Return (size, mismatches, note)
    End Function

    ' Holds both raw and reloc-applied disk copies plus their mismatch counts
    ' vs. live memory. Callers pick whichever comparison better reflects
    ' reality — some modules (managed .NET assemblies mapped by the CLR,
    ' manually-mapped modules) have the OS loader skip base relocations
    ' entirely, in which case the raw comparison is the correct one and
    ' applying relocs invents false-positive mismatches.
    Private Class TextSectionCompareResult
        Public Property CheckSize As Integer
        Public Property DiskBytesRaw As Byte()
        Public Property DiskBytesReloc As Byte()
        Public Property LiveBytes As Byte()
        Public Property Delta As Long
        Public Property RelocsApplied As Integer
        Public Property RelocsSkipped As Integer
        Public Property RawMismatches As Integer
        Public Property RelocMismatches As Integer
        Public Property UseReloc As Boolean
        Public Property LiveReadOk As Boolean

        Public ReadOnly Property ChosenMismatches As Integer
            Get
                Return If(UseReloc, RelocMismatches, RawMismatches)
            End Get
        End Property

        Public ReadOnly Property ChosenDiskBytes As Byte()
            Get
                Return If(UseReloc, DiskBytesReloc, DiskBytesRaw)
            End Get
        End Property

        ' Auxiliary state so NoteSuffix can distinguish "delta==0, no relocs
        ' needed" from "delta!=0 but the PE has no .reloc" (relocs stripped).
        Public Property HasRelocTable As Boolean

        Public ReadOnly Property NoteSuffix As String
            Get
                If RelocsApplied = 0 AndAlso RelocsSkipped = 0 Then
                    If Delta = 0L Then
                        ' Loaded at preferred base — no fixups needed.
                        Return ""
                    ElseIf Not HasRelocTable Then
                        Return $" [no reloc table, delta=0x{Delta:X} — relocs stripped]"
                    End If
                    Return ""
                End If
                If UseReloc Then
                    Return $" [reloc: {RelocsApplied} applied, {RelocsSkipped} skipped, delta=0x{Delta:X}]"
                End If
                Return $" [reloc: {RelocsApplied} applied but raw disk matched better (loader did not apply relocs?), delta=0x{Delta:X}]"
            End Get
        End Property
    End Class

    Private Function CompareModuleTextSection(pe As PeInspector.PeFileInfo,
                                               textSec As PeInspector.SectionHeader,
                                               modBaseAddr As Long,
                                               hProcess As IntPtr) As TextSectionCompareResult
        Dim result As New TextSectionCompareResult()

        ' Compare the whole raw section — no artificial cap. The disk copy is
        ' already in memory (PeInspector loaded FileBytes) and a single
        ' ReadProcessMemory of a few MB is a cheap syscall. Guard against a
        ' malformed PE whose PointerToRawData/SizeOfRawData walks off the file.
        Dim rawPtr As Long = CLng(textSec.PointerToRawData)
        Dim rawSize As Long = CLng(textSec.SizeOfRawData)
        If rawPtr < 0 OrElse rawSize <= 0 OrElse rawPtr + rawSize > pe.FileBytes.LongLength Then
            Return result
        End If

        Dim checkSize As Integer = CInt(Math.Min(rawSize, CLng(Integer.MaxValue)))
        Dim diskRaw(checkSize - 1) As Byte
        System.Buffer.BlockCopy(pe.FileBytes, CInt(rawPtr), diskRaw, 0, checkSize)

        Dim liveBytes(checkSize - 1) As Byte
        Dim read As Integer = 0
        Dim secRemote As New IntPtr(modBaseAddr + CLng(textSec.VirtualAddress))
        Dim rpmOk As Boolean = RpmHE(hProcess, secRemote, liveBytes, checkSize, read)
        result.LiveReadOk = rpmOk AndAlso read > 0
        If read < checkSize Then checkSize = read

        Dim diskReloc(diskRaw.Length - 1) As Byte
        System.Buffer.BlockCopy(diskRaw, 0, diskReloc, 0, diskRaw.Length)

        Dim delta As Long = modBaseAddr - CLng(pe.OptionalHeader.ImageBase)
        Dim relocsApplied As Integer = 0
        Dim relocsSkipped As Integer = 0
        If delta <> 0L AndAlso pe.BaseRelocations IsNot Nothing Then
            Dim secStart As UInteger = textSec.VirtualAddress
            Dim secEnd As UInteger = secStart + CUInt(checkSize)
            For Each block In pe.BaseRelocations
                If block.PageRva + 4096UI <= secStart Then Continue For
                If block.PageRva >= secEnd Then Continue For
                For Each entry As UShort In block.Entries
                    Dim relocType As Integer = (CInt(entry) >> 12) And &HF
                    Dim relocOffInPage As Integer = CInt(entry) And &HFFF
                    Dim rva As UInteger = block.PageRva + CUInt(relocOffInPage)
                    If rva < secStart OrElse rva >= secEnd Then Continue For
                    Dim off As Integer = CInt(rva - secStart)
                    Select Case relocType
                        Case 0 ' IMAGE_REL_BASED_ABSOLUTE - padding, skip
                        Case 3 ' IMAGE_REL_BASED_HIGHLOW (x86 32-bit)
                            If off + 4 > checkSize Then
                                relocsSkipped += 1
                            Else
                                Dim v32 As UInteger = BitConverter.ToUInt32(diskReloc, off)
                                v32 = CUInt((CLng(v32) + delta) And &HFFFFFFFFL)
                                Dim b32 = BitConverter.GetBytes(v32)
                                System.Buffer.BlockCopy(b32, 0, diskReloc, off, 4)
                                relocsApplied += 1
                            End If
                        Case 10 ' IMAGE_REL_BASED_DIR64 (x64 64-bit)
                            If off + 8 > checkSize Then
                                relocsSkipped += 1
                            Else
                                Dim v64 As ULong = BitConverter.ToUInt64(diskReloc, off)
                                v64 = CULng(CLng(v64) + delta)
                                Dim b64 = BitConverter.GetBytes(v64)
                                System.Buffer.BlockCopy(b64, 0, diskReloc, off, 8)
                                relocsApplied += 1
                            End If
                        Case Else
                            ' HIGH/LOW/HIGHADJ/ARM_MOV32/THUMB_MOV32 etc. - not handled here
                            relocsSkipped += 1
                    End Select
                Next
            Next
        End If

        Dim rawMismatches As Integer = 0
        Dim relocMismatches As Integer = 0
        For i As Integer = 0 To checkSize - 1
            If diskRaw(i) <> liveBytes(i) Then rawMismatches += 1
            If diskReloc(i) <> liveBytes(i) Then relocMismatches += 1
        Next

        result.CheckSize = checkSize
        result.DiskBytesRaw = diskRaw
        result.DiskBytesReloc = diskReloc
        result.LiveBytes = liveBytes
        result.Delta = delta
        result.RelocsApplied = relocsApplied
        result.RelocsSkipped = relocsSkipped
        result.RawMismatches = rawMismatches
        result.RelocMismatches = relocMismatches
        result.HasRelocTable = pe.BaseRelocations IsNot Nothing AndAlso pe.BaseRelocations.Count > 0
        ' Prefer the reloc'd comparison only when it strictly beats raw; on a
        ' tie we pick raw because that's the case where the loader clearly
        ' did not apply relocs (all reloc'd bytes already matched raw disk).
        result.UseReloc = (relocsApplied > 0) AndAlso (relocMismatches < rawMismatches)
        Return result
    End Function

    Private Function ReadRemoteAsciiString(hProcess As IntPtr, remote As IntPtr, maxLen As Integer) As String
        Dim buf(maxLen - 1) As Byte
        Dim read As Integer = 0
        If Not RpmHE(hProcess, remote, buf, maxLen, read) OrElse read <= 0 Then Return Nothing
        Dim n As Integer = 0
        While n < read AndAlso buf(n) <> 0
            n += 1
        End While
        Return Encoding.ASCII.GetString(buf, 0, n)
    End Function

    Public Class ByteDiff
        Public Property Offset As Integer
        Public Property DiskByte As Byte
        Public Property LiveByte As Byte
    End Class

    Public Class TamperedDiffResult
        Public Property ModuleName As String = ""
        Public Property SectionName As String = ""
        Public Property TotalChecked As Integer
        Public Property TotalDiffs As Integer
        Public Property Diffs As New List(Of ByteDiff)()
        Public Property ErrorMessage As String = ""
        Public ReadOnly Property Success As Boolean
            Get
                Return String.IsNullOrWhiteSpace(ErrorMessage)
            End Get
        End Property
    End Class

    ' Re-reads the executable section of a module and returns per-byte diffs
    ' between the on-disk image and the live process memory.
    Public Function GetModuleTamperedDiff(processId As Integer,
                                           modulePath As String,
                                           baseAddressHex As String,
                                           Optional maxDiffs As Integer = 256) As TamperedDiffResult
        Dim result As New TamperedDiffResult() With {.ModuleName = IO.Path.GetFileName(modulePath)}

        If Not IO.File.Exists(modulePath) Then
            result.ErrorMessage = "Module file not found on disk."
            Return result
        End If

        Dim modBase As Long = 0
        If Not Long.TryParse(baseAddressHex.TrimStart("0"c).TrimStart("x"c, "X"c),
                             Globalization.NumberStyles.HexNumber, Nothing, modBase) Then
            result.ErrorMessage = $"Could not parse base address: {baseAddressHex}"
            Return result
        End If

        Dim hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION Or &H10UI, False, CUInt(processId))
        If hProcess = IntPtr.Zero Then
            result.ErrorMessage = $"OpenProcess failed (err {Marshal.GetLastWin32Error()})"
            Return result
        End If

        Try
            Dim pe = PeInspector.ParsePe(modulePath)
            If Not pe.IsValidPe Then
                result.ErrorMessage = "PE parse failed."
                Return result
            End If

            Dim execSecs = pe.Sections.Where(AddressOf IsExecutableSection).ToList()
            If execSecs.Count = 0 Then
                result.ErrorMessage = "No executable section found."
                Return result
            End If

            ' Compare every executable section and show the diff for the first
            ' one that has any mismatches. If none differ, fall back to the
            ' first section so the caller still gets a well-formed result.
            Dim chosenSec As PeInspector.SectionHeader = Nothing
            Dim chosenCmp As TextSectionCompareResult = Nothing
            Dim firstSec As PeInspector.SectionHeader = execSecs(0)
            Dim firstCmp As TextSectionCompareResult = Nothing

            For Each sec In execSecs
                Dim cmp = CompareModuleTextSection(pe, sec, modBase, hProcess)
                If firstCmp Is Nothing Then firstCmp = cmp
                If cmp.ChosenMismatches > 0 Then
                    chosenSec = sec
                    chosenCmp = cmp
                    Exit For
                End If
            Next

            If chosenSec Is Nothing Then
                chosenSec = firstSec
                chosenCmp = firstCmp
            End If

            result.SectionName = chosenSec.Name
            Dim diskBytes = chosenCmp.ChosenDiskBytes
            Dim liveBytes = chosenCmp.LiveBytes
            result.TotalChecked = chosenCmp.CheckSize

            For i As Integer = 0 To chosenCmp.CheckSize - 1
                If diskBytes(i) <> liveBytes(i) Then
                    result.TotalDiffs += 1
                    If result.Diffs.Count < maxDiffs Then
                        result.Diffs.Add(New ByteDiff With {
                            .Offset = i,
                            .DiskByte = diskBytes(i),
                            .LiveByte = liveBytes(i)
                        })
                    End If
                End If
            Next
        Finally
            CloseHandle(hProcess)
        End Try

        Return result
    End Function

End Module

' ─────────────────────────────────────────────────────────────────────────────
' Public result type
' ─────────────────────────────────────────────────────────────────────────────
Public Class HandleInfo
    Public Property HandleValue As String
    Public Property ObjectType As String
    Public Property AccessMask As UInteger
    Public Property AccessMaskHex As String
    Public Property Name As String
End Class
