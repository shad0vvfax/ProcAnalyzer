Option Strict On
Option Infer On

Imports System.IO
Imports System.Reflection
Imports System.Runtime.InteropServices
Imports System.Threading

' Live API call tracer.
'
' Compiles Includes\snippets\api_tracer.cpp through the existing snippet
' pipeline (CompileAndRun.CompileSnippet — same MSVC + phnt setup every
' other snippet uses), injects the resulting DLL into the target with
' XExeAndXDll.InjectDllEx, then calls its Install export directly through
' CallRemoteFunctionMultiArg — deliberately NOT going through
' CompileAndRun.RunCompiledSnippet, because that wrapper ejects the DLL after
' Run() returns and the tracer must stay resident while hooks are live.
'
' Feature 3 v1 limitations, all worth noting up front:
'   * IAT hooking only.  APIs resolved via GetProcAddress at runtime
'     (very common in packed / dynamically-resolving code) will NOT be caught.
'     An inline-hooking follow-up would fix that.
'   * x64 target processes only (Includes\snippets\api_tracer.cpp is x64).
'   * Six preset APIs; extending the list means adding to g_hooks[] in the
'     .cpp AND the ApiIds enum here.
'   * The tracer DLL cannot be ejected safely if any traced API call is
'     mid-execution inside a hook stub.  Uninstall() empties the hook table
'     and unmaps the shared ring; a brief pause before ejection helps in
'     practice but is not race-free (v2: reference-count each hook stub).
Public Module ApiTracer

    ' Bit indices into the api_bitmap arg passed to Install.  Must match
    ' g_hooks[] ordering in api_tracer.cpp.
    Public Enum ApiId As Integer
        CreateFileW = 0
        WriteFile = 1
        ReadFile = 2
        VirtualAllocEx = 3
        LoadLibraryW = 4
        RegOpenKeyExW = 5
        CreateProcessW = 6
        GetProcAddress = 7
        WriteProcessMemory = 8
        VirtualProtectEx = 9
        RegSetValueExW = 10
        NtCreateFile = 11
        NtReadFile = 12
        NtWriteFile = 13
        NtFsControlFile = 14
        NtOpenKey = 15
        NtOpenKeyEx = 16
        NtCreateKey = 17
        NtQueryValueKey = 18
        NtSetValueKey = 19
        NtEnumerateKey = 20
        NtEnumerateValueKey = 21
        NtDeleteKey = 22
        NtDeleteValueKey = 23
        NtQueryKey = 24
    End Enum

    Public ReadOnly ApiNames As String() = {
        "CreateFileW",
        "WriteFile",
        "ReadFile",
        "VirtualAllocEx",
        "LoadLibraryW",
        "RegOpenKeyExW",
        "CreateProcessW",
        "GetProcAddress",
        "WriteProcessMemory",
        "VirtualProtectEx",
        "RegSetValueExW",
        "NtCreateFile",
        "NtReadFile",
        "NtWriteFile",
        "NtFsControlFile",
        "NtOpenKey",
        "NtOpenKeyEx",
        "NtCreateKey",
        "NtQueryValueKey",
        "NtSetValueKey",
        "NtEnumerateKey",
        "NtEnumerateValueKey",
        "NtDeleteKey",
        "NtDeleteValueKey",
        "NtQueryKey"
    }

    ' Category label per API (parallel to ApiNames).  Used by ApiTraceForm
    ' to group the checklist into collapsible tree nodes.  Adjust freely —
    ' order within a category follows the ApiNames order.
    Public ReadOnly ApiCategories As String() = {
        "File I/O",           ' CreateFileW
        "File I/O",           ' WriteFile
        "File I/O",           ' ReadFile
        "Process/Memory",     ' VirtualAllocEx
        "Loader",             ' LoadLibraryW
        "Registry",           ' RegOpenKeyExW
        "Process/Memory",     ' CreateProcessW
        "Loader",             ' GetProcAddress
        "Process/Memory",     ' WriteProcessMemory
        "Process/Memory",     ' VirtualProtectEx
        "Registry",           ' RegSetValueExW
        "NTDLL",              ' NtCreateFile
        "NTDLL",              ' NtReadFile
        "NTDLL",              ' NtWriteFile
        "NTDLL",              ' NtFsControlFile
        "Registry",           ' NtOpenKey
        "Registry",           ' NtOpenKeyEx
        "Registry",           ' NtCreateKey
        "Registry",           ' NtQueryValueKey
        "Registry",           ' NtSetValueKey
        "Registry",           ' NtEnumerateKey
        "Registry",           ' NtEnumerateValueKey
        "Registry",           ' NtDeleteKey
        "Registry",           ' NtDeleteValueKey
        "Registry"            ' NtQueryKey
    }

    ' Display order for category nodes in the tree.  Not tied to ApiNames
    ' — this is purely presentation.
    Public ReadOnly CategoryOrder As String() = {
        "File I/O", "Registry", "Process/Memory", "Loader", "NTDLL"
    }

    ' Which argument (0..3) holds a string the tracer captured target-side.
    ' -1 = none.  Encoding (LPCWSTR vs LPCSTR) is handled in api_tracer.cpp:
    ' the ANSI path widens each byte into the UTF-16 str_arg slot, so the
    ' VB side always reads UTF-16 regardless of the source API's convention.
    '
    ' NB for Nt* entries: the tracer REPACKS args for these APIs to hold the
    ' four most-diagnostic values regardless of positional index (see the
    ' comment on TraceEvent.args in api_tracer.cpp) — so the "arg index"
    ' here refers to the repacked slot, not the source function's parameter
    ' number.
    Public ReadOnly StringArgIndex As Integer() = {
        0,   ' CreateFileW        arg0 = lpFileName (W)
        -1,  ' WriteFile          no string
        -1,  ' ReadFile           no string
        -1,  ' VirtualAllocEx     no string
        0,   ' LoadLibraryW       arg0 = lpLibFileName (W)
        1,   ' RegOpenKeyExW      arg1 = lpSubKey (W)     (arg0 is HKEY)
        1,   ' CreateProcessW     arg1 = lpCommandLine (W) (arg0 lpAppName usually NULL)
        1,   ' GetProcAddress     arg1 = lpProcName (A)   — ordinal case shows as raw hex
        -1,  ' WriteProcessMemory no string
        -1,  ' VirtualProtectEx   no string
        1,   ' RegSetValueExW     arg1 = lpValueName (W)  (arg0 is HKEY)
        2,   ' NtCreateFile       arg2 = ObjectAttributes*, name extracted from OA.ObjectName
        -1,  ' NtReadFile         no string
        -1,  ' NtWriteFile        no string
        -1,  ' NtFsControlFile    no string
        2,   ' NtOpenKey          arg2 = ObjectAttributes*, key path from OA.ObjectName
        2,   ' NtOpenKeyEx        arg2 = ObjectAttributes*, key path from OA.ObjectName
        2,   ' NtCreateKey        arg2 = ObjectAttributes*, key path from OA.ObjectName
        1,   ' NtQueryValueKey    arg1 = ValueName* (UNICODE_STRING)
        1,   ' NtSetValueKey      arg1 = ValueName* (UNICODE_STRING)
        -1,  ' NtEnumerateKey     no string (Index/InfoClass shown as raw args)
        -1,  ' NtEnumerateValueKey no string (Index/InfoClass shown as raw args)
        -1,  ' NtDeleteKey        no string (just the key handle)
        1,   ' NtDeleteValueKey   arg1 = ValueName* (UNICODE_STRING)
        -1   ' NtQueryKey         no string
    }

    ' ── Human-readable arg formatters ──────────────────────────────────────
    ' Some raw arg values decode into small, well-known enums (REG_DWORD,
    ' OPEN_EXISTING) or bitmasks (PAGE_EXECUTE_READWRITE|PAGE_GUARD) that
    ' are ambiguous or annoying to read as raw hex. GetArgFormatter maps
    ' (apiId, argIdx) → formatter id; FormatArg dispatches on that id.
    '
    ' Every formatter returns Nothing to mean "raw hex fallback please" — so
    ' e.g. HkeyHandle returns Nothing when the arg is a real open key handle
    ' (not a predefined sentinel), keeping the "0x1DA4" style for those.
    '
    ' Output style is uniform: "NAME (0x…)" — e.g. "OPEN_EXISTING (0x3)" —
    ' so power users don't lose fidelity to the raw value.
    Public Enum ArgFormatterId
        None = 0
        HkeyHandle
        CreateDispositionWin32
        CreateDispositionNt
        RegValueType
        PageProtect
        FsCtlCode
    End Enum

    ' Parameter is `apiIdVal` not `apiId` because VB is case-insensitive and
    ' `apiId` would shadow the `ApiId` enum type inside the function body,
    ' making `ApiId.CreateFileW` resolve to a UInteger member access.
    Public Function GetArgFormatter(apiIdVal As UInteger, argIdx As Integer) As ArgFormatterId
        Select Case apiIdVal
            Case CUInt(ApiId.CreateFileW)
                If argIdx = 3 Then Return ArgFormatterId.CreateDispositionWin32
            Case CUInt(ApiId.RegOpenKeyExW)
                If argIdx = 0 Then Return ArgFormatterId.HkeyHandle
            Case CUInt(ApiId.RegSetValueExW)
                If argIdx = 0 Then Return ArgFormatterId.HkeyHandle
                If argIdx = 2 Then Return ArgFormatterId.RegValueType
            Case CUInt(ApiId.VirtualProtectEx)
                If argIdx = 3 Then Return ArgFormatterId.PageProtect
            Case CUInt(ApiId.NtCreateFile)
                If argIdx = 3 Then Return ArgFormatterId.CreateDispositionNt
            Case CUInt(ApiId.NtFsControlFile)
                If argIdx = 1 Then Return ArgFormatterId.FsCtlCode
            Case CUInt(ApiId.NtSetValueKey)
                If argIdx = 2 Then Return ArgFormatterId.RegValueType
        End Select
        Return ArgFormatterId.None
    End Function

    ' Returns "NAME (0xhex)" on match, Nothing for "no format, use raw hex".
    Public Function FormatArg(fmt As ArgFormatterId, val As ULong) As String
        Select Case fmt
            Case ArgFormatterId.HkeyHandle
                Dim s = TryFormatHkeySentinel(val)
                If s Is Nothing Then Return Nothing
                Return $"{s} (0x{val:X})"
            Case ArgFormatterId.CreateDispositionWin32
                Return WithHex(TryFormatCreateDispositionWin32(val), val)
            Case ArgFormatterId.CreateDispositionNt
                Return WithHex(TryFormatCreateDispositionNt(val), val)
            Case ArgFormatterId.RegValueType
                Return WithHex(TryFormatRegValueType(val), val)
            Case ArgFormatterId.PageProtect
                Return WithHex(TryFormatPageProtect(val), val)
            Case ArgFormatterId.FsCtlCode
                Return WithHex(TryFormatFsCtlCode(val), val)
        End Select
        Return Nothing
    End Function

    Private Function WithHex(name As String, val As ULong) As String
        If name Is Nothing Then Return Nothing
        Return $"{name} (0x{val:X})"
    End Function

    Private Function TryFormatCreateDispositionWin32(v As ULong) As String
        Select Case v
            Case 1UL : Return "CREATE_NEW"
            Case 2UL : Return "CREATE_ALWAYS"
            Case 3UL : Return "OPEN_EXISTING"
            Case 4UL : Return "OPEN_ALWAYS"
            Case 5UL : Return "TRUNCATE_EXISTING"
        End Select
        Return Nothing
    End Function

    Private Function TryFormatCreateDispositionNt(v As ULong) As String
        Select Case v
            Case 0UL : Return "FILE_SUPERSEDE"
            Case 1UL : Return "FILE_OPEN"
            Case 2UL : Return "FILE_CREATE"
            Case 3UL : Return "FILE_OPEN_IF"
            Case 4UL : Return "FILE_OVERWRITE"
            Case 5UL : Return "FILE_OVERWRITE_IF"
        End Select
        Return Nothing
    End Function

    Private Function TryFormatRegValueType(v As ULong) As String
        Select Case v
            Case 0UL  : Return "REG_NONE"
            Case 1UL  : Return "REG_SZ"
            Case 2UL  : Return "REG_EXPAND_SZ"
            Case 3UL  : Return "REG_BINARY"
            Case 4UL  : Return "REG_DWORD"
            Case 5UL  : Return "REG_DWORD_BIG_ENDIAN"
            Case 6UL  : Return "REG_LINK"
            Case 7UL  : Return "REG_MULTI_SZ"
            Case 8UL  : Return "REG_RESOURCE_LIST"
            Case 9UL  : Return "REG_FULL_RESOURCE_DESCRIPTOR"
            Case 10UL : Return "REG_RESOURCE_REQUIREMENTS_LIST"
            Case 11UL : Return "REG_QWORD"
        End Select
        Return Nothing
    End Function

    ' PAGE_* protection bitmask. Low byte is mutually-exclusive base
    ' protection (NOACCESS/READONLY/READWRITE/…); high bits are modifier
    ' flags (PAGE_GUARD/PAGE_NOCACHE/PAGE_WRITECOMBINE) that can be OR'd
    ' with any base. Rendered as "BASE|MOD1|MOD2".
    Private Function TryFormatPageProtect(v As ULong) As String
        Dim baseBits As ULong = v And &HFFUL
        Dim modBits As ULong = v And &H700UL
        Dim baseName As String
        Select Case baseBits
            Case &H1UL  : baseName = "PAGE_NOACCESS"
            Case &H2UL  : baseName = "PAGE_READONLY"
            Case &H4UL  : baseName = "PAGE_READWRITE"
            Case &H8UL  : baseName = "PAGE_WRITECOPY"
            Case &H10UL : baseName = "PAGE_EXECUTE"
            Case &H20UL : baseName = "PAGE_EXECUTE_READ"
            Case &H40UL : baseName = "PAGE_EXECUTE_READWRITE"
            Case &H80UL : baseName = "PAGE_EXECUTE_WRITECOPY"
            Case Else : Return Nothing
        End Select
        If modBits = 0UL Then Return baseName
        Dim sb As New Text.StringBuilder(baseName)
        If (modBits And &H100UL) <> 0UL Then sb.Append("|PAGE_GUARD")
        If (modBits And &H200UL) <> 0UL Then sb.Append("|PAGE_NOCACHE")
        If (modBits And &H400UL) <> 0UL Then sb.Append("|PAGE_WRITECOMBINE")
        Return sb.ToString()
    End Function

    ' FSCTL_* codes for NtFsControlFile. Modest set covering the pipe ops
    ' (which dominate this call's real-world traffic) plus a handful of
    ' commonly-seen filesystem control codes. Unknown codes fall back to
    ' raw hex — no attempt to decode the (DeviceType, Function, Method,
    ' Access) sub-fields inline, keeps the cell narrow.
    Private Function TryFormatFsCtlCode(v As ULong) As String
        Select Case v
            Case &H110000UL : Return "FSCTL_PIPE_ASSIGN_EVENT"
            Case &H110004UL : Return "FSCTL_PIPE_DISCONNECT"
            Case &H110008UL : Return "FSCTL_PIPE_LISTEN"
            Case &H11000CUL : Return "FSCTL_PIPE_PEEK"
            Case &H110010UL : Return "FSCTL_PIPE_QUERY_EVENT"
            Case &H110018UL : Return "FSCTL_PIPE_WAIT"
            Case &H110020UL : Return "FSCTL_PIPE_SET_CLIENT_PROCESS"
            Case &H110024UL : Return "FSCTL_PIPE_QUERY_CLIENT_PROCESS"
            Case &H11C017UL : Return "FSCTL_PIPE_TRANSCEIVE"
            Case &H11400CUL : Return "FSCTL_PIPE_PEEK"
            Case &H90000UL  : Return "FSCTL_REQUEST_OPLOCK_LEVEL_1"
            Case &H90018UL  : Return "FSCTL_LOCK_VOLUME"
            Case &H9001CUL  : Return "FSCTL_UNLOCK_VOLUME"
            Case &H90020UL  : Return "FSCTL_DISMOUNT_VOLUME"
            Case &H900A8UL  : Return "FSCTL_GET_REPARSE_POINT"
            Case &H900A4UL  : Return "FSCTL_SET_REPARSE_POINT"
            Case &H90074UL  : Return "FSCTL_SET_SPARSE"
        End Select
        Return Nothing
    End Function

    ' Which repacked arg slot the captured byte payload should be associated
    ' with in the UI.  -1 = no bytes captured for this API.  The bytes
    ' themselves live in TraceEvent.BytesArg / BytesLen regardless of which
    ' arg slot this points at — the index is only for display purposes
    ' (which cell shows the "[N B] xx xx xx ..." preview).
    Public ReadOnly BytesArgIndex As Integer() = {
        -1,  ' CreateFileW
        -1,  ' WriteFile          (kernel32 shim — payload capture happens at Nt layer)
        -1,  ' ReadFile           (kernel32 shim — payload capture happens at Nt layer)
        -1,  ' VirtualAllocEx
        -1,  ' LoadLibraryW
        -1,  ' RegOpenKeyExW
        -1,  ' CreateProcessW
        -1,  ' GetProcAddress
        2,   ' WriteProcessMemory arg2 = buf (pre-call snapshot — the injected payload)
        -1,  ' VirtualProtectEx
        -1,  ' RegSetValueExW
        -1,  ' NtCreateFile
        1,   ' NtReadFile         arg1 = Buffer (post-call snapshot, sync only)
        1,   ' NtWriteFile        arg1 = Buffer (pre-call snapshot)
        2,   ' NtFsControlFile    arg2 = InputBuffer (pre-call snapshot)
        -1,  ' NtOpenKey
        -1,  ' NtOpenKeyEx
        -1,  ' NtCreateKey
        -1,  ' NtQueryValueKey    (v2: post-call snapshot of KeyValueInformation)
        1,   ' NtSetValueKey      arg1 = payload (pre-call snapshot of Data)
        -1,  ' NtEnumerateKey
        -1,  ' NtEnumerateValueKey
        -1,  ' NtDeleteKey
        -1,  ' NtDeleteValueKey
        -1   ' NtQueryKey
    }

    ' If val matches one of the predefined HKEY sentinel handles (either as
    ' a 32-bit unsigned value or its sign-extended 64-bit form on x64),
    ' returns the short label ("HKLM", "HKCU", …). Returns Nothing otherwise.
    ' Real registry key handles come from the kernel handle table (small
    ' integers, well outside the 0x80000000-range), so this check is
    ' collision-free in practice and can be applied to any arg cell.
    Public Function TryFormatHkeySentinel(val As ULong) As String
        ' Mask off the sign-extension bits so 0x80000002 and 0xFFFFFFFF80000002
        ' both hit the same branch.
        Dim low As UInteger = CUInt(val And &HFFFFFFFFUL)
        Dim high As UInteger = CUInt((val >> 32) And &HFFFFFFFFUL)
        If high <> 0UI AndAlso high <> &HFFFFFFFFUI Then Return Nothing
        Select Case low
            Case &H80000000UI : Return "HKCR"
            Case &H80000001UI : Return "HKCU"
            Case &H80000002UI : Return "HKLM"
            Case &H80000003UI : Return "HKU"
            Case &H80000004UI : Return "HKEY_PERFORMANCE_DATA"
            Case &H80000005UI : Return "HKCC"
            Case &H80000006UI : Return "HKEY_DYN_DATA"
            Case &H80000007UI : Return "HKCULS"
            Case &H80000050UI : Return "HKEY_PERFORMANCE_TEXT"
            Case &H80000060UI : Return "HKEY_PERFORMANCE_NLSTEXT"
            Case Else : Return Nothing
        End Select
    End Function

    ' Best-effort wide-string read from the target process at addr.  Returns
    ' Nothing if the address is unreadable, zero, or nothing readable was
    ' found before the first NUL.  Capped at maxChars wide characters (260 is
    ' MAX_PATH; more than enough for the APIs we currently hook).  Called
    ' from ApiTraceForm's poll loop with a long-lived read-only process
    ' handle — do not OpenProcess per event, that's the polling loop's job.
    Public Function ReadRemoteWideString(hProcess As IntPtr, addr As ULong,
                                          Optional maxChars As Integer = 260) As String
        If hProcess = IntPtr.Zero OrElse addr = 0UL Then Return Nothing

        Dim bytes = XExeAndXDll.ReadRemoteBytes(hProcess, New IntPtr(CLng(addr)), maxChars * 2)
        If bytes Is Nothing Then Return Nothing

        ' Walk until the first NUL wchar or the end of the buffer.
        Dim endIdx As Integer = bytes.Length
        For i As Integer = 0 To bytes.Length - 2 Step 2
            If bytes(i) = 0 AndAlso bytes(i + 1) = 0 Then
                endIdx = i
                Exit For
            End If
        Next

        If endIdx = 0 Then Return Nothing
        Return Text.Encoding.Unicode.GetString(bytes, 0, endIdx)
    End Function

    ' Layout mirrors TraceEvent in api_tracer.cpp — 456 bytes exactly.
    ' StrArg / BytesArg are captured target-side inside the hook (before the
    ' caller can race us on stack/heap reuse), so PollEvents just decodes them
    ' as-is; no ReadProcessMemory needed on the reader side for either.
    Public Const StrCharsPerEvent As Integer = 128
    Public Const BytesPerEvent As Integer = 128
    <StructLayout(LayoutKind.Sequential, Pack:=8, CharSet:=CharSet.Unicode)>
    Public Structure TraceEvent
        Public Timestamp As ULong
        Public Tid As UInteger
        Public ApiId As UInteger
        Public Arg0 As ULong
        Public Arg1 As ULong
        Public Arg2 As ULong
        Public Arg3 As ULong
        Public RetAddr As ULong
        Public StrLen As UInteger
        Public Reserved As UInteger
        <MarshalAs(UnmanagedType.ByValTStr, SizeConst:=StrCharsPerEvent)>
        Public StrArg As String
        Public BytesLen As UInteger
        Public Reserved2 As UInteger
        <MarshalAs(UnmanagedType.ByValArray, SizeConst:=BytesPerEvent, ArraySubType:=UnmanagedType.U1)>
        Public BytesArg As Byte()
    End Structure

    Public Const MaxEvents As Integer = 4096
    Public Const RingHeaderSize As Integer = 32   ' writer_index(8) + reader_index(8) + buffer_size(8) + dropped(8)
    Public Const EventSize As Integer = 456       ' must match sizeof(TraceEvent) in api_tracer.cpp
    Public Const RingBufferBytes As Integer = RingHeaderSize + MaxEvents * EventSize   ' ~1.78 MB

    ' ─────────────────────────────────────────────────────────────────────
    ' Session controller
    ' ─────────────────────────────────────────────────────────────────────
    Public Class TraceSession
        Public Property Pid As Integer
        Public Property DllPath As String = String.Empty
        Public Property DllFileName As String = String.Empty
        Public Property EnabledBitmap As UInteger
        Public Property Namespace_ As String = "Global"   ' "Global" or "Local", set after we detect which succeeded
        Friend _hReaderMap As IntPtr = IntPtr.Zero
        Friend _readerView As IntPtr = IntPtr.Zero
        Friend _localReadCursor As ULong = 0UL

        Public ReadOnly Property IsActive As Boolean
            Get
                Return _readerView <> IntPtr.Zero
            End Get
        End Property
    End Class

    ' ─────────────────────────────────────────────────────────────────────
    ' P/Invoke — for the reader-side shared memory mapping
    ' ─────────────────────────────────────────────────────────────────────
    Private Const FILE_MAP_READ As UInteger = &H4UI
    Private Const FILE_MAP_WRITE As UInteger = &H2UI

    <DllImport("kernel32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function OpenFileMappingW(dwDesiredAccess As UInteger,
                                       bInheritHandle As Boolean,
                                       lpName As String) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function MapViewOfFile(hFileMappingObject As IntPtr,
                                    dwDesiredAccess As UInteger,
                                    dwFileOffsetHigh As UInteger,
                                    dwFileOffsetLow As UInteger,
                                    dwNumberOfBytesToMap As UIntPtr) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function UnmapViewOfFile(lpBaseAddress As IntPtr) As Boolean
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Public entry points
    ' ─────────────────────────────────────────────────────────────────────
    Public Function GetTracerSourcePath() As String
        Dim exeDir As String = Path.GetDirectoryName(Assembly.GetEntryAssembly()?.Location)
        Return Path.Combine(exeDir, "Includes\snippets\api_tracer.cpp")
    End Function

    ' Compiles + injects the tracer DLL, calls Install(api_bitmap), and
    ' returns a session handle that ApiTraceForm uses to read events and
    ' later stop tracing.  Session is nothing on failure.
    Public Function StartTracing(pid As Integer, apiBitmap As UInteger,
                                 Optional debugAction As Action(Of String) = Nothing) As TraceSession
        If XExeAndXDll.IsRemoteProcess32Bit(pid) Then
            AppUtils.DebugLog("ApiTracer: target is 32-bit; only x64 targets are supported in v1.", debugAction)
            Return Nothing
        End If

        Dim src As String = GetTracerSourcePath()
        If Not File.Exists(src) Then
            AppUtils.DebugLog($"ApiTracer: tracer source not found at {src}", debugAction)
            Return Nothing
        End If

        AppUtils.DebugLog("ApiTracer: compiling tracer DLL…", debugAction)
        Dim compiled = CompileAndRun.CompileSnippet(src, 8, debugAction)
        If Not compiled.Succeeded Then
            AppUtils.DebugLog($"ApiTracer: compile failed:{Environment.NewLine}{compiled.CompilerStdErr}", debugAction)
            Return Nothing
        End If

        Dim s As New TraceSession With {
            .Pid = pid,
            .DllPath = compiled.OutputDllPath,
            .DllFileName = Path.GetFileName(compiled.OutputDllPath),
            .EnabledBitmap = apiBitmap
        }

        AppUtils.DebugLog($"ApiTracer: injecting {s.DllFileName} into PID {pid}…", debugAction)
        Dim inject = XExeAndXDll.InjectDllEx(pid, s.DllPath, 5000UI, debugAction)
        If Not inject.Succeeded Then
            AppUtils.DebugLog($"ApiTracer: inject failed: {inject.Message}", debugAction)
            Return Nothing
        End If

        Dim hProcess As IntPtr = XExeAndXDll.OpenProcessForWrite(pid)
        If hProcess = IntPtr.Zero Then
            AppUtils.DebugLog("ApiTracer: OpenProcess failed after inject; ejecting.", debugAction)
            XExeAndXDll.EjectDll(pid, s.DllFileName, 5000UI, debugAction)
            Return Nothing
        End If

        Try
            Dim installAddr = XExeAndXDll.GetRemoteFunctionAddr(pid, s.DllFileName, "Install", debugAction)
            If installAddr = IntPtr.Zero Then
                AppUtils.DebugLog("ApiTracer: could not resolve Install export.", debugAction)
                XExeAndXDll.EjectDll(pid, s.DllFileName, 5000UI, debugAction)
                Return Nothing
            End If

            Dim gleAddr = XExeAndXDll.GetRemoteFunctionAddr(pid, "kernel32.dll", "GetLastError", debugAction)
            Dim call1 = XExeAndXDll.CallRemoteFunctionMultiArg(
                hProcess, installAddr,
                New Long() {CLng(apiBitmap)},
                gleAddr, False, debugAction,
                Nothing, XExeAndXDll.CallingConvention32.Cdecl)

            If Not call1.Succeeded OrElse call1.ReturnValue <> 0 Then
                AppUtils.DebugLog($"ApiTracer: Install returned {call1.ReturnValue} (call ok={call1.Succeeded}, LastError=0x{call1.LastError:X})", debugAction)
                XExeAndXDll.EjectDll(pid, s.DllFileName, 5000UI, debugAction)
                Return Nothing
            End If
        Finally
            XExeAndXDll.CloseProcessHandle(hProcess)
        End Try

        ' Open the ring buffer for reading from our side.  Try Global\ first
        ' (matches the tracer's preference) and fall back to Local\.
        If Not OpenReaderMapping(s, debugAction) Then
            AppUtils.DebugLog("ApiTracer: could not open shared ring buffer from host — stopping.", debugAction)
            StopTracing(s, debugAction)
            Return Nothing
        End If

        AppUtils.DebugLog($"ApiTracer: tracing PID {pid} (bitmap=0x{apiBitmap:X})", debugAction)
        Return s
    End Function

    Public Sub StopTracing(session As TraceSession,
                           Optional debugAction As Action(Of String) = Nothing)
        If session Is Nothing Then Return

        ' Call Uninstall so hooks are removed before the DLL goes away.
        Dim hProcess As IntPtr = XExeAndXDll.OpenProcessForWrite(session.Pid)
        If hProcess <> IntPtr.Zero Then
            Try
                Dim addr = XExeAndXDll.GetRemoteFunctionAddr(session.Pid, session.DllFileName, "Uninstall", debugAction)
                If addr <> IntPtr.Zero Then
                    Dim gleAddr = XExeAndXDll.GetRemoteFunctionAddr(session.Pid, "kernel32.dll", "GetLastError", debugAction)
                    XExeAndXDll.CallRemoteFunctionMultiArg(
                        hProcess, addr,
                        New Long() {},
                        gleAddr, False, debugAction,
                        Nothing, XExeAndXDll.CallingConvention32.Cdecl)
                End If
            Catch ex As Exception
                AppUtils.DebugLog($"ApiTracer.StopTracing: Uninstall call failed: {ex.Message}", debugAction)
            Finally
                XExeAndXDll.CloseProcessHandle(hProcess)
            End Try
        End If

        ' Close our reader-side view before ejecting.
        CloseReaderMapping(session)

        ' Give in-flight hook calls a chance to unwind before we tear the
        ' code out from under them (best-effort — see class comment).
        Thread.Sleep(250)

        Try
            XExeAndXDll.EjectDll(session.Pid, session.DllFileName, 5000UI, debugAction)
        Catch ex As Exception
            AppUtils.DebugLog($"ApiTracer.StopTracing: EjectDll failed: {ex.Message}", debugAction)
        End Try

        AppUtils.DebugLog($"ApiTracer: stopped for PID {session.Pid}.", debugAction)
    End Sub

    ' Drains events available since the previous call.  Returns a list of
    ' TraceEvents in write order.  Empty list = no new events.
    Public Function PollEvents(session As TraceSession) As List(Of TraceEvent)
        Dim results As New List(Of TraceEvent)
        If session Is Nothing OrElse session._readerView = IntPtr.Zero Then Return results

        ' Header layout (matches api_tracer.cpp):
        '   +0  writer_index   ULONGLONG
        '   +8  reader_index   ULONGLONG (informational only from our side)
        '   +16 buffer_size    ULONGLONG (== MaxEvents)
        '   +24 dropped        ULONGLONG
        Dim writer As ULong = CULng(Marshal.ReadInt64(session._readerView, 0))
        Dim local As ULong = session._localReadCursor

        If writer = local Then Return results

        ' If the writer is more than MaxEvents ahead of us, we lost some events.
        ' Skip forward so we only read the newest MaxEvents.
        If writer - local > CULng(MaxEvents) Then
            local = writer - CULng(MaxEvents)
        End If

        Dim eventsBase As IntPtr = IntPtr.Add(session._readerView, RingHeaderSize)
        Dim toRead As ULong = writer - local
        For i As ULong = 0UL To toRead - 1UL
            Dim slot As Integer = CInt((local + i) Mod CULng(MaxEvents))
            Dim evPtr As IntPtr = IntPtr.Add(eventsBase, slot * EventSize)
            Dim ev = Marshal.PtrToStructure(Of TraceEvent)(evPtr)
            results.Add(ev)
        Next

        session._localReadCursor = writer
        Return results
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Internals
    ' ─────────────────────────────────────────────────────────────────────
    Private Function OpenReaderMapping(s As TraceSession,
                                        debugAction As Action(Of String)) As Boolean
        Dim tries As String() = {
            $"Global\ProcAnalyzer_ApiTrace_{s.Pid}_Buf",
            $"Local\ProcAnalyzer_ApiTrace_{s.Pid}_Buf"
        }
        For Each name In tries
            Dim h = OpenFileMappingW(FILE_MAP_READ, False, name)
            If h <> IntPtr.Zero Then
                Dim v = MapViewOfFile(h, FILE_MAP_READ, 0UI, 0UI, New UIntPtr(CUInt(RingBufferBytes)))
                If v <> IntPtr.Zero Then
                    s._hReaderMap = h
                    s._readerView = v
                    s.Namespace_ = If(name.StartsWith("Global"), "Global", "Local")
                    AppUtils.DebugLog($"ApiTracer: opened reader mapping {name}", debugAction)
                    Return True
                End If
                CloseHandle(h)
            End If
        Next
        Return False
    End Function

    Private Sub CloseReaderMapping(s As TraceSession)
        If s._readerView <> IntPtr.Zero Then
            UnmapViewOfFile(s._readerView)
            s._readerView = IntPtr.Zero
        End If
        If s._hReaderMap <> IntPtr.Zero Then
            CloseHandle(s._hReaderMap)
            s._hReaderMap = IntPtr.Zero
        End If
    End Sub

    ' Null-safe wrapper for ApiTraceForm's target-exit path, which needs
    ' to drop the ring-buffer view without invoking the full StopTracing
    ' sequence (Uninstall + Eject would just fail against a dead PID).
    Public Sub CloseReaderMappingPublic(s As TraceSession)
        If s Is Nothing Then Return
        CloseReaderMapping(s)
    End Sub

End Module
