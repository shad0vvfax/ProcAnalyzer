Option Strict Off
Option Infer On

Imports System.Runtime.InteropServices

' State-changing native calls against a target process — suspend/resume,
' priority class, IO priority, processor affinity.  Read-only enumeration
' still lives in HandleEnumerator; this module is the mutation counterpart
' so callers don't have to reach into raw P/Invokes.  Each Public entry
' opens its own handle with the minimum access it needs, and returns a
' Result carrying either .Succeeded or a human-readable error message.
Public Module ProcessControl

    ' ─── access rights and NT info classes ──────────────────────────
    Private Const PROCESS_SUSPEND_RESUME As UInteger = &H800UI
    Private Const PROCESS_SET_INFORMATION As UInteger = &H200UI
    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI
    Private Const PROCESS_TERMINATE As UInteger = &H1UI

    ' PROCESSINFOCLASS.ProcessIoPriority (from phnt/ntpsapi.h).  Value is a
    ' single ULONG holding an IO_PRIORITY_HINT (0..4; 4 = Critical is not
    ' available to user-mode callers).
    Private Const ProcessIoPriority As Integer = 33

    ' Standard priority-class flags (winbase.h).  Exposed here so the menu
    ' builder doesn't have to reach into raw magic numbers.
    Public Const IDLE_PRIORITY_CLASS As UInteger = &H40UI
    Public Const BELOW_NORMAL_PRIORITY_CLASS As UInteger = &H4000UI
    Public Const NORMAL_PRIORITY_CLASS As UInteger = &H20UI
    Public Const ABOVE_NORMAL_PRIORITY_CLASS As UInteger = &H8000UI
    Public Const HIGH_PRIORITY_CLASS As UInteger = &H80UI
    Public Const REALTIME_PRIORITY_CLASS As UInteger = &H100UI

    ' IO_PRIORITY_HINT values, minus Critical which the kernel rejects
    ' from user mode.
    Public Const IO_PRIORITY_VERY_LOW As Integer = 0
    Public Const IO_PRIORITY_LOW As Integer = 1
    Public Const IO_PRIORITY_NORMAL As Integer = 2
    Public Const IO_PRIORITY_HIGH As Integer = 3

    ' ─── P/Invokes ──────────────────────────────────────────────────
    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function OpenProcess(access As UInteger, inherit As Boolean, pid As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll")>
    Private Function CloseHandle(h As IntPtr) As Boolean
    End Function

    <DllImport("ntdll.dll")>
    Private Function NtSuspendProcess(hProc As IntPtr) As Integer
    End Function

    <DllImport("ntdll.dll")>
    Private Function NtResumeProcess(hProc As IntPtr) As Integer
    End Function

    ' Named Win32TerminateProcess to avoid colliding with the module's
    ' own Public Terminate() wrapper below (which is the preferred entry
    ' point for callers — handles OpenProcess + CloseHandle + mapping to
    ' Result).  Exit code 1 matches what Process.Kill uses by default.
    <DllImport("kernel32.dll", EntryPoint:="TerminateProcess", SetLastError:=True)>
    Private Function Win32TerminateProcess(hProc As IntPtr, exitCode As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function SetPriorityClass(hProc As IntPtr, priorityClass As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function GetPriorityClass(hProc As IntPtr) As UInteger
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function SetProcessAffinityMask(hProc As IntPtr, mask As UIntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function GetProcessAffinityMask(hProc As IntPtr,
                                            ByRef procMask As UIntPtr,
                                            ByRef sysMask As UIntPtr) As Boolean
    End Function

    <DllImport("ntdll.dll")>
    Private Function NtSetInformationProcess(hProc As IntPtr,
                                             infoClass As Integer,
                                             ByRef info As Integer,
                                             infoLen As Integer) As Integer
    End Function

    <DllImport("ntdll.dll")>
    Private Function NtQueryInformationProcess(hProc As IntPtr,
                                               infoClass As Integer,
                                               ByRef info As Integer,
                                               infoLen As Integer,
                                               ByRef returnLen As Integer) As Integer
    End Function

    ' ─── Result envelope ────────────────────────────────────────────
    Public Class Result
        Public Property Succeeded As Boolean
        Public Property Message As String = ""

        Public Shared Function Ok(Optional msg As String = "") As Result
            Return New Result With {.Succeeded = True, .Message = msg}
        End Function

        Public Shared Function Fail(msg As String) As Result
            Return New Result With {.Succeeded = False, .Message = msg}
        End Function
    End Class

    ' ─── Public API ─────────────────────────────────────────────────

    Public Function Suspend(pid As Integer) As Result
        Return WithHandle(pid, PROCESS_SUSPEND_RESUME,
                          Function(h)
                              Dim status = NtSuspendProcess(h)
                              If status < 0 Then Return Result.Fail($"NtSuspendProcess NTSTATUS 0x{status:X8}")
                              Return Result.Ok("Suspended")
                          End Function)
    End Function

    Public Function [Resume](pid As Integer) As Result
        Return WithHandle(pid, PROCESS_SUSPEND_RESUME,
                          Function(h)
                              Dim status = NtResumeProcess(h)
                              If status < 0 Then Return Result.Fail($"NtResumeProcess NTSTATUS 0x{status:X8}")
                              Return Result.Ok("Resumed")
                          End Function)
    End Function

    ' Kills the target with Win32 TerminateProcess + the minimum
    ' PROCESS_TERMINATE access right.  Exit code 1 matches the implicit
    ' value Process.Kill uses so the behavior visible to anyone waiting on
    ' the handle is unchanged from the previous Process.Kill() path.
    ' Caller is still responsible for pre-flighting the critical-process
    ' bugcheck gate — this wrapper is the mechanism only.
    Public Function Terminate(pid As Integer, Optional exitCode As UInteger = 1UI) As Result
        Return WithHandle(pid, PROCESS_TERMINATE,
                          Function(h)
                              If Win32TerminateProcess(h, exitCode) Then Return Result.Ok("Terminated")
                              Return Result.Fail($"TerminateProcess Win32 error {Marshal.GetLastWin32Error()}")
                          End Function)
    End Function

    Public Function SetPriority(pid As Integer, priorityClass As UInteger) As Result
        Return WithHandle(pid, PROCESS_SET_INFORMATION,
                          Function(h)
                              If SetPriorityClass(h, priorityClass) Then Return Result.Ok()
                              Return Result.Fail($"SetPriorityClass Win32 error {Marshal.GetLastWin32Error()}")
                          End Function)
    End Function

    ' ProcessIoPriority takes an IO_PRIORITY_HINT ULONG.  Setting to
    ' IoPriorityCritical (4) fails with STATUS_INVALID_PARAMETER because
    ' the kernel reserves Critical for memory-manager IOs; menu clamps
    ' to 0..3 upstream.
    Public Function SetIoPriority(pid As Integer, ioPriority As Integer) As Result
        Return WithHandle(pid, PROCESS_SET_INFORMATION,
                          Function(h)
                              Dim val As Integer = ioPriority
                              Dim status = NtSetInformationProcess(h, ProcessIoPriority, val, 4)
                              If status < 0 Then Return Result.Fail($"NtSetInformationProcess(ProcessIoPriority) NTSTATUS 0x{status:X8}")
                              Return Result.Ok()
                          End Function)
    End Function

    ' Reads back the current IO_PRIORITY_HINT for a process, so a UI can
    ' preselect the "current" radio button.  Returns Normal on failure —
    ' the default the scheduler uses when nothing was ever set.
    ' Inlined (not via WithHandle) because VB forbids ByRef captures in
    ' the lambda WithHandle takes.
    Public Function GetIoPriority(pid As Integer, ByRef ioPriority As Integer) As Result
        If pid <= 0 Then Return Result.Fail("Invalid PID.")
        Dim h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If h = IntPtr.Zero Then Return Result.Fail($"OpenProcess Win32 error {Marshal.GetLastWin32Error()}")
        Try
            Dim val As Integer, ret As Integer
            Dim status = NtQueryInformationProcess(h, ProcessIoPriority, val, 4, ret)
            If status < 0 Then Return Result.Fail($"NtQueryInformationProcess NTSTATUS 0x{status:X8}")
            ioPriority = val
            Return Result.Ok()
        Finally
            CloseHandle(h)
        End Try
    End Function

    Public Function GetPriority(pid As Integer, ByRef priorityClass As UInteger) As Result
        If pid <= 0 Then Return Result.Fail("Invalid PID.")
        Dim h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If h = IntPtr.Zero Then Return Result.Fail($"OpenProcess Win32 error {Marshal.GetLastWin32Error()}")
        Try
            Dim v = GetPriorityClass(h)
            If v = 0UI Then Return Result.Fail($"GetPriorityClass Win32 error {Marshal.GetLastWin32Error()}")
            priorityClass = v
            Return Result.Ok()
        Finally
            CloseHandle(h)
        End Try
    End Function

    ' procMask is the process's current affinity; sysMask is the CPUs the
    ' scheduler will let the process see (typically all logical processors
    ' in the current processor group).  Both are 64-bit-wide on x64.
    Public Function GetAffinity(pid As Integer, ByRef procMask As ULong, ByRef sysMask As ULong) As Result
        If pid <= 0 Then Return Result.Fail("Invalid PID.")
        Dim h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If h = IntPtr.Zero Then Return Result.Fail($"OpenProcess Win32 error {Marshal.GetLastWin32Error()}")
        Try
            Dim pm As UIntPtr = UIntPtr.Zero
            Dim sm As UIntPtr = UIntPtr.Zero
            If Not GetProcessAffinityMask(h, pm, sm) Then
                Return Result.Fail($"GetProcessAffinityMask Win32 error {Marshal.GetLastWin32Error()}")
            End If
            procMask = pm.ToUInt64()
            sysMask = sm.ToUInt64()
            Return Result.Ok()
        Finally
            CloseHandle(h)
        End Try
    End Function

    Public Function SetAffinity(pid As Integer, procMask As ULong) As Result
        Return WithHandle(pid, PROCESS_SET_INFORMATION,
                          Function(h)
                              If SetProcessAffinityMask(h, New UIntPtr(procMask)) Then Return Result.Ok()
                              Return Result.Fail($"SetProcessAffinityMask Win32 error {Marshal.GetLastWin32Error()}")
                          End Function)
    End Function

    ' ─── Handle-scoping helper ──────────────────────────────────────
    Private Function WithHandle(pid As Integer, access As UInteger, action As Func(Of IntPtr, Result)) As Result
        If pid <= 0 Then Return Result.Fail("Invalid PID.")
        Dim h = OpenProcess(access, False, CUInt(pid))
        If h = IntPtr.Zero Then Return Result.Fail($"OpenProcess Win32 error {Marshal.GetLastWin32Error()}")
        Try
            Return action.Invoke(h)
        Finally
            CloseHandle(h)
        End Try
    End Function

End Module
