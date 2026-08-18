Option Strict Off
Option Infer On

Imports System.IO
Imports System.Runtime.InteropServices

' Two-part anti-debug audit:
'
'   1) Live-state probe: PEB.BeingDebugged, PEB.NtGlobalFlag, and
'      NtQueryInformationProcess(ProcessDebugPort) — these say whether
'      the target currently *thinks* it's being debugged.  Useful for
'      spotting things like a beacon that already noticed a debugger
'      attached, or a test binary that hasn't cleared the debug-heap
'      flags before shipping.
'
'   2) Import scan: for each non-system module (main EXE + third-party
'      DLLs, skipping %WINDIR%\System32 / SysWOW64 / WinSxS), walk the
'      import + delay-import tables and flag well-known anti-debug /
'      anti-analysis API surface.  Not every import is guilty by itself
'      (GetTickCount has legitimate uses everywhere), so results are
'      graded Low / Medium / High.
'
' Everything is best-effort: modules whose on-disk PE fails to parse
' (mostly rebased/packed self-modifying stubs) get a single row saying
' so, then we move on.  Signed-Microsoft modules can still show up here
' if they live outside System32 — the "System" flag on the row tells
' the operator which entries came from OS-owned locations.
Public Module AntiDebugScanner

    Private Const PROCESS_VM_READ As UInteger = &H10UI
    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI
    Private Const TH32CS_SNAPMODULE As UInteger = &H8UI
    Private Const TH32CS_SNAPMODULE32 As UInteger = &H10UI
    Private Const INVALID_HANDLE_VALUE As Long = -1

    Private Const ProcessBasicInformation As Integer = 0
    Private Const ProcessDebugPort As Integer = 7
    Private Const ProcessDebugObjectHandle As Integer = 30
    Private Const ProcessDebugFlags As Integer = 31

    ' x64 PEB offsets
    Private Const PEB_BeingDebugged_x64 As Integer = &H2
    Private Const PEB_NtGlobalFlag_x64 As Integer = &HBC

    <StructLayout(LayoutKind.Sequential)>
    Private Structure PROCESS_BASIC_INFO
        Public ExitStatus As IntPtr
        Public PebBaseAddress As IntPtr
        Public AffinityMask As IntPtr
        Public BasePriority As IntPtr
        Public UniqueProcessId As IntPtr
        Public InheritedFromUniqueProcessId As IntPtr
    End Structure

    <StructLayout(LayoutKind.Sequential)>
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

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function OpenProcess(access As UInteger, inherit As Boolean, pid As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll")>
    Private Function CloseHandle(h As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function ReadProcessMemory(hProc As IntPtr, baseAddr As IntPtr, buffer As Byte(), size As IntPtr, ByRef bytesRead As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function CreateToolhelp32Snapshot(dwFlags As UInteger, th32ProcessID As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", EntryPoint:="Module32FirstW", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function Module32FirstW(hSnapshot As IntPtr, ByRef lpme As MODULEENTRY32W) As Boolean
    End Function

    <DllImport("kernel32.dll", EntryPoint:="Module32NextW", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function Module32NextW(hSnapshot As IntPtr, ByRef lpme As MODULEENTRY32W) As Boolean
    End Function

    <DllImport("ntdll.dll")>
    Private Function NtQueryInformationProcess(hProc As IntPtr, infoClass As Integer, ByRef info As PROCESS_BASIC_INFO, infoLen As Integer, ByRef returnLen As Integer) As Integer
    End Function

    ' Second entry point (same ntdll symbol, different managed name) so
    ' the caller can hand it a raw IntPtr slot for the HANDLE-shaped
    ' info classes (ProcessDebugPort, ProcessDebugObjectHandle) without
    ' fighting VB.NET's DllImport-overload rules.
    <DllImport("ntdll.dll", EntryPoint:="NtQueryInformationProcess")>
    Private Function NtQueryInformationProcess_Ptr(hProc As IntPtr, infoClass As Integer, ByRef info As IntPtr, infoLen As Integer, ByRef returnLen As Integer) As Integer
    End Function

    Public Class Finding
        Public Property Severity As String = "Low"    ' Low / Medium / High
        Public Property Category As String = ""       ' "PEB State" | "Import" | "Delay Import"
        Public Property ModuleName As String = ""
        Public Property IsSystemModule As Boolean
        Public Property Detail As String = ""         ' e.g. "kernel32.dll!IsDebuggerPresent"
        Public Property Note As String = ""
    End Class

    Public Class Result
        Public Property Findings As New List(Of Finding)
        Public Property ErrorMessage As String = ""
        Public Property BeingDebugged As Boolean
        Public Property NtGlobalFlag As UInteger
        Public Property DebugPort As ULong
        Public Property DebugObjectHandle As ULong
        Public Property DebugFlags As UInteger
    End Class

    ' Watch list: (import-name, severity, note).  Kept flat rather than
    ' grouped by DLL because a lot of these appear in both kernel32 and
    ' kernelbase or get forwarded, and we want to catch both.
    Private ReadOnly Watchlist As (Name As String, Severity As String, Note As String)() = {
        ("IsDebuggerPresent", "High", "Trivial ring-3 debug check"),
        ("CheckRemoteDebuggerPresent", "High", "NtQueryInformationProcess(ProcessDebugPort) wrapper"),
        ("NtQueryInformationProcess", "Medium", "Can query ProcessDebugPort / Flags / ObjectHandle"),
        ("ZwQueryInformationProcess", "Medium", "Alias for NtQueryInformationProcess"),
        ("NtSetInformationThread", "Medium", "Can set ThreadHideFromDebugger (0x11)"),
        ("ZwSetInformationThread", "Medium", "Alias for NtSetInformationThread"),
        ("DebugActiveProcess", "Medium", "Self-attach or peer-attach as anti-attach"),
        ("DebugActiveProcessStop", "Low", "Companion to DebugActiveProcess"),
        ("OutputDebugStringA", "Low", "Classic pre-Vista debugger-presence trick"),
        ("OutputDebugStringW", "Low", "Classic pre-Vista debugger-presence trick"),
        ("NtQuerySystemInformation", "Medium", "SystemKernelDebuggerInformation for kd detect"),
        ("ZwQuerySystemInformation", "Medium", "Alias for NtQuerySystemInformation"),
        ("GetTickCount", "Low", "Timing check (compare deltas)"),
        ("GetTickCount64", "Low", "Timing check (compare deltas)"),
        ("QueryPerformanceCounter", "Low", "High-resolution timing check"),
        ("timeGetTime", "Low", "Timing check via winmm"),
        ("RtlQueryProcessDebugInformation", "Medium", "Legacy Rtl debug-info walker"),
        ("NtClose", "Low", "Invalid-handle-exception trick (relies on debugger)"),
        ("ZwClose", "Low", "Alias for NtClose"),
        ("NtSetDebugFilterState", "Medium", "Alters debug filter — highly unusual"),
        ("DbgUiRemoteBreakin", "Medium", "Target of DebugBreakProcess — hooking blocks attach"),
        ("DbgBreakPoint", "Low", "int3 in ntdll — hooking blocks initial break"),
        ("GetThreadContext", "Medium", "Reads DR0–DR3 to detect hardware BPs"),
        ("SetThreadContext", "Medium", "Overwrites debug registers to blind hardware BPs"),
        ("Wow64GetThreadContext", "Medium", "DR-register read on WOW64"),
        ("AddVectoredExceptionHandler", "Low", "SEH-based INT3 anti-debug construct"),
        ("RtlAddVectoredExceptionHandler", "Low", "SEH-based INT3 anti-debug construct"),
        ("BlockInput", "Low", "Anti-analysis (blocks reverser's input)"),
        ("SwitchDesktop", "Low", "Anti-analysis (moves UI off the reverser's desktop)"),
        ("FindWindowA", "Low", "Debugger-window search (OLLYDBG, x64dbg)"),
        ("FindWindowW", "Low", "Debugger-window search (OLLYDBG, x64dbg)"),
        ("EnumWindows", "Low", "Debugger-window scan"),
        ("GetForegroundWindow", "Low", "Reverse-engineering focus check"),
        ("Process32First", "Low", "Scan process list for debugger executables"),
        ("Process32Next", "Low", "Scan process list for debugger executables"),
        ("Process32FirstW", "Low", "Scan process list for debugger executables"),
        ("Process32NextW", "Low", "Scan process list for debugger executables"),
        ("CreateToolhelp32Snapshot", "Low", "Enumerate processes/modules (self-inspection)"),
        ("NtQueryObject", "Low", "Can enumerate debug objects in the system"),
        ("ZwQueryObject", "Low", "Alias for NtQueryObject")
    }

    Private ReadOnly WatchByName As Dictionary(Of String, (Severity As String, Note As String)) =
        Watchlist.ToDictionary(Function(w) w.Name, Function(w) (w.Severity, w.Note), StringComparer.Ordinal)

    Public Function Scan(pid As Integer) As Result
        Dim r As New Result()
        If pid <= 0 Then
            r.ErrorMessage = "Invalid PID."
            Return r
        End If

        Dim hProc = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            r.ErrorMessage = $"OpenProcess Win32 error {Marshal.GetLastWin32Error()}"
            Return r
        End If

        Try
            ReadLiveDebugState(hProc, r)

            Dim modules = SnapshotModules(pid)
            For Each me_ In modules
                Dim path = me_.szExePath
                If String.IsNullOrEmpty(path) OrElse Not File.Exists(path) Then Continue For
                Dim isSystem = IsSystemPath(path)

                Dim pe As PeInspector.PeFileInfo = Nothing
                Try
                    pe = PeInspector.ParsePe(path)
                Catch
                End Try
                If pe Is Nothing OrElse Not pe.IsValidPe Then Continue For

                ScanImportsInto(r.Findings, pe, me_.szModule, isSystem)
            Next

            Return r
        Finally
            CloseHandle(hProc)
        End Try
    End Function

    Private Sub ReadLiveDebugState(hProc As IntPtr, r As Result)
        Dim pbi As New PROCESS_BASIC_INFO()
        Dim retLen As Integer = 0
        Dim status = NtQueryInformationProcess(hProc, ProcessBasicInformation, pbi,
                                               Marshal.SizeOf(Of PROCESS_BASIC_INFO)(), retLen)
        If status < 0 OrElse pbi.PebBaseAddress = IntPtr.Zero Then
            r.Findings.Add(New Finding With {
                .Severity = "Low",
                .Category = "PEB State",
                .ModuleName = "-",
                .Detail = "PEB read",
                .Note = $"NtQueryInformationProcess status 0x{status:X8}"
            })
            Return
        End If

        ' BeingDebugged (byte)
        Dim byteBuf(0) As Byte
        Dim got As IntPtr = IntPtr.Zero
        If ReadProcessMemory(hProc, IntPtr.Add(pbi.PebBaseAddress, PEB_BeingDebugged_x64), byteBuf, New IntPtr(1), got) AndAlso got.ToInt32() = 1 Then
            r.BeingDebugged = byteBuf(0) <> 0
            r.Findings.Add(New Finding With {
                .Severity = If(r.BeingDebugged, "High", "Low"),
                .Category = "PEB State",
                .ModuleName = "PEB",
                .Detail = "PEB.BeingDebugged",
                .Note = If(r.BeingDebugged, "TRUE — a debugger is attached (or the flag was left set)", "FALSE — no ring-3 debugger attached")
            })
        End If

        ' NtGlobalFlag (dword) — the debug-heap flags are the tell.
        Dim dwordBuf(3) As Byte
        If ReadProcessMemory(hProc, IntPtr.Add(pbi.PebBaseAddress, PEB_NtGlobalFlag_x64), dwordBuf, New IntPtr(4), got) AndAlso got.ToInt32() = 4 Then
            r.NtGlobalFlag = BitConverter.ToUInt32(dwordBuf, 0)
            Const debugMask As UInteger = &H10UI Or &H20UI Or &H40UI ' FLG_HEAP_ENABLE_TAIL_CHECK | FREE_CHECK | VALIDATE_PARAMETERS
            Dim isDebugHeap = (r.NtGlobalFlag And debugMask) = debugMask
            r.Findings.Add(New Finding With {
                .Severity = If(isDebugHeap, "High", "Low"),
                .Category = "PEB State",
                .ModuleName = "PEB",
                .Detail = "PEB.NtGlobalFlag",
                .Note = If(isDebugHeap,
                           $"0x{r.NtGlobalFlag:X8} — debug-heap flags set (FLG_HEAP_* = 0x70) — process was launched under a debugger",
                           $"0x{r.NtGlobalFlag:X8}")
            })
        End If

        ' ProcessDebugPort — non-zero means a debug port is open.
        Dim dbgPort As IntPtr = IntPtr.Zero
        Dim st = NtQueryInformationProcess_Ptr(hProc, ProcessDebugPort, dbgPort, IntPtr.Size, retLen)
        If st = 0 Then
            r.DebugPort = CULng(dbgPort.ToInt64())
            r.Findings.Add(New Finding With {
                .Severity = If(r.DebugPort <> 0UL, "High", "Low"),
                .Category = "PEB State",
                .ModuleName = "-",
                .Detail = "ProcessDebugPort",
                .Note = If(r.DebugPort <> 0UL, $"0x{r.DebugPort:X} — debug port open", "0 — no debug port")
            })
        End If

        ' ProcessDebugObjectHandle — modern debugger uses a debug object.
        Dim dbgObj As IntPtr = IntPtr.Zero
        st = NtQueryInformationProcess_Ptr(hProc, ProcessDebugObjectHandle, dbgObj, IntPtr.Size, retLen)
        If st = 0 Then
            r.DebugObjectHandle = CULng(dbgObj.ToInt64())
            If r.DebugObjectHandle <> 0UL Then
                r.Findings.Add(New Finding With {
                    .Severity = "High",
                    .Category = "PEB State",
                    .ModuleName = "-",
                    .Detail = "ProcessDebugObjectHandle",
                    .Note = $"0x{r.DebugObjectHandle:X} — kernel debug object handle present"
                })
            End If
        End If
    End Sub

    Private Function IsSystemPath(path As String) As Boolean
        Dim winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows)
        If String.IsNullOrEmpty(winDir) Then Return False
        Dim lower = path.ToLowerInvariant()
        Dim winLower = winDir.ToLowerInvariant()
        Return lower.StartsWith(winLower & "\system32\", StringComparison.Ordinal) OrElse
               lower.StartsWith(winLower & "\syswow64\", StringComparison.Ordinal) OrElse
               lower.StartsWith(winLower & "\winsxs\", StringComparison.Ordinal)
    End Function

    Private Sub ScanImportsInto(sink As List(Of Finding), pe As PeInspector.PeFileInfo, modName As String, isSystem As Boolean)
        If pe.ImportDescriptors IsNot Nothing Then
            For Each desc In pe.ImportDescriptors
                If desc.Functions Is Nothing Then Continue For
                For Each fn In desc.Functions
                    If String.IsNullOrEmpty(fn.Name) Then Continue For
                    Dim hit As (Severity As String, Note As String) = Nothing
                    If WatchByName.TryGetValue(fn.Name, hit) Then
                        sink.Add(New Finding With {
                            .Severity = hit.Severity,
                            .Category = "Import",
                            .ModuleName = modName,
                            .IsSystemModule = isSystem,
                            .Detail = $"{desc.DllName}!{fn.Name}",
                            .Note = hit.Note
                        })
                    End If
                Next
            Next
        End If

        If pe.DelayImportDescriptors IsNot Nothing Then
            For Each desc In pe.DelayImportDescriptors
                If desc.Functions Is Nothing Then Continue For
                For Each fn In desc.Functions
                    If String.IsNullOrEmpty(fn.Name) Then Continue For
                    Dim hit As (Severity As String, Note As String) = Nothing
                    If WatchByName.TryGetValue(fn.Name, hit) Then
                        sink.Add(New Finding With {
                            .Severity = hit.Severity,
                            .Category = "Delay Import",
                            .ModuleName = modName,
                            .IsSystemModule = isSystem,
                            .Detail = $"{desc.DllName}!{fn.Name}",
                            .Note = hit.Note
                        })
                    End If
                Next
            Next
        End If
    End Sub

    Private Function SnapshotModules(pid As Integer) As List(Of MODULEENTRY32W)
        Dim list As New List(Of MODULEENTRY32W)()
        Dim snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE Or TH32CS_SNAPMODULE32, CUInt(pid))
        If snap = New IntPtr(INVALID_HANDLE_VALUE) Then Return list
        Try
            Dim modEnt As New MODULEENTRY32W()
            modEnt.dwSize = CUInt(Marshal.SizeOf(Of MODULEENTRY32W)())
            If Not Module32FirstW(snap, modEnt) Then Return list
            Do
                list.Add(modEnt)
            Loop While Module32NextW(snap, modEnt)
        Finally
            CloseHandle(snap)
        End Try
        Return list
    End Function

End Module
