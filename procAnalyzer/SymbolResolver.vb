Imports System.Collections.Concurrent
Imports System.Diagnostics
Imports System.IO
Imports System.Runtime.InteropServices
Imports System.Threading
Imports System.Threading.Tasks

' Resolves function parameter information from PDB symbols via DbgHelp.dll and the Microsoft symbol server.
' Requires DbgHelp.dll and symsrv.dll - copy from Debugging Tools for Windows (WinDbg) or Visual Studio.
Public Module SymbolResolver

    ' ── Includes\ folder ───────────────────────────────────────────────
    ' Computed once from the entry-assembly location.  All bundled-file
    ' lookups (dbghelp, symsrv, symbol cache, etc.) are rooted here.
    Private ReadOnly Property IncludesDir As String
        Get
            Dim exeDir = Path.GetDirectoryName(System.Reflection.Assembly.GetEntryAssembly()?.Location)
            Return If(exeDir IsNot Nothing, Path.Combine(exeDir, "Includes"), String.Empty)
        End Get
    End Property

    ' ── Explicit dbghelp.dll / symsrv.dll load from Includes\ ───────────────
    ' LoadLibraryW the bundled copies before any P/Invoke fires so Windows uses
    ' our versions instead of whatever happens to be on the system PATH.
    ' Called once from inside EnsureCaches while _cacheLock is held, so no
    ' separate synchronisation is needed here — the lock that guards the rest
    ' of the one-time initialisation also guards this call.

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Function LoadLibraryW(lpLibFileName As String) As IntPtr
    End Function

    ' 0 = not loaded, 1 = loaded.  Written inside _cacheLock; only read here
    ' as a pre-lock fast-path hint (safe: worst case we enter the lock once extra).
    Private _dbgHelpLoaded As Integer = 0
    ' Module handle captured from LoadLibraryW so GetProcAddress lookups
    ' (StackWalk64 callback pointers) never have to guess which dbghelp.dll
    ' is loaded — GetModuleHandle("dbghelp.dll") can miss when the module
    ' was loaded via a full path and only exists in the process under that
    ' full path's base-name entry.
    Private _dbgHelpModule As IntPtr = IntPtr.Zero

    ' Must be called with _cacheLock already held.
    Private Sub EnsureDbgHelpLoaded()
        If _dbgHelpLoaded <> 0 Then Return
        _dbgHelpLoaded = 1   ' set inside the lock, so no torn write is possible
        Dim inc = IncludesDir
        If String.IsNullOrEmpty(inc) OrElse Not Directory.Exists(inc) Then Return
        ' Load symsrv.dll first — dbghelp.dll depends on it for symbol-server URLs.
        Dim symsrvPath = Path.Combine(inc, "symsrv.dll")
        If File.Exists(symsrvPath) Then LoadLibraryW(symsrvPath)
        Dim dbgPath = Path.Combine(inc, "dbghelp.dll")
        If File.Exists(dbgPath) Then _dbgHelpModule = LoadLibraryW(dbgPath)
    End Sub

    ' ── DbgHelp API ────────────────────────────────────────────────────────────

    <DllImport("dbghelp.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Function SymInitializeW(hProcess As IntPtr, UserSearchPath As String, fInvadeProcess As Boolean) As Boolean
    End Function

    <DllImport("dbghelp.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Function SymLoadModuleExW(hProcess As IntPtr, hFile As IntPtr, ImageName As String, ModuleName As String,
                                      BaseOfDll As ULong, DllSize As UInteger, Data As IntPtr, Flags As UInteger) As ULong
    End Function

    <DllImport("dbghelp.dll", SetLastError:=True)>
    Private Function SymUnloadModule64(hProcess As IntPtr, BaseOfDll As ULong) As Boolean
    End Function

    <DllImport("dbghelp.dll", SetLastError:=True)>
    Private Function SymCleanup(hProcess As IntPtr) As Boolean
    End Function

    <DllImport("dbghelp.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Function SymSetOptions(SymOptions As UInteger) As UInteger
    End Function

    <DllImport("dbghelp.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Function SymEnumSymbolsW(hProcess As IntPtr, BaseOfDll As ULong, Mask As String,
                                     EnumSymbolsCallback As SYM_ENUMERATESYMBOLS_CALLBACK, UserContext As IntPtr) As Boolean
    End Function

    ' SymFromNameW — single-symbol lookup by name.  Symbol.SizeOfStruct must
    ' be pre-set; the name buffer is inline via ByValTStr(1024).  On success,
    ' Symbol.Address is the module-base-relative absolute address.  Used by
    ' VehViewer to find ntdll!LdrpVectorHandlerList and any other one-off
    ' symbol query that would otherwise require SymEnumSymbolsW filtering.
    <DllImport("dbghelp.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Function SymFromNameW(hProcess As IntPtr, Name As String,
                                   ByRef Symbol As SYMBOL_INFOW) As Boolean
    End Function

    <DllImport("dbghelp.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Function SymEnumSymbolsExW(hProcess As IntPtr, BaseOfDll As ULong, Mask As String,
                                       EnumSymbolsCallback As SYM_ENUMERATESYMBOLS_CALLBACK, UserContext As IntPtr,
                                       Options As UInteger) As Boolean
    End Function

    <DllImport("dbghelp.dll", SetLastError:=True)>
    Private Function SymGetTypeInfo(hProcess As IntPtr, ModBase As ULong, TypeId As UInteger,
                                    GType As IMAGEHLP_SYMBOL_TYPE_INFO, pInfo As IntPtr) As Boolean
    End Function

    <DllImport("dbghelp.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function UnDecorateSymbolName(
                                    name As String,
                                    outputString As System.Text.StringBuilder,
                                    maxStringLength As UInteger,
                                    flags As UInteger) As UInteger
    End Function

    ' ── Delegates & Structures ─────────────────────────────────────────────────

    Private Delegate Function SYM_ENUMERATESYMBOLS_CALLBACK(pSymInfo As IntPtr, SymbolSize As UInteger, UserContext As IntPtr) As Boolean

    <StructLayout(LayoutKind.Sequential, CharSet:=CharSet.Unicode)>
    Private Structure SYMBOL_INFOW
        Public SizeOfStruct As UInteger
        Public TypeIndex As UInteger
        Public Reserved1 As ULong
        Public Reserved2 As ULong
        Public Index As UInteger
        Public Size As UInteger
        Public ModBase As ULong
        Public Flags As UInteger
        Public Value As ULong
        Public Address As ULong
        Public Register As UInteger
        Public Scope As UInteger
        Public Tag As UInteger
        Public NameLen As Integer
        Public MaxNameLen As Integer
        <MarshalAs(UnmanagedType.ByValTStr, SizeConst:=1024)>
        Public Name As String
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure TI_FINDCHILDREN_PARAMS
        Public Count As UInteger
        Public Start As UInteger
    End Structure

    ' ── Enums ──────────────────────────────────────────────────────────────────

    Private Enum SymTag As UInteger
        Null = 0
        Exe = 1
        Compiland = 2
        [Function] = 5
        Data = 7
        [Annotation] = 8
        PublicSymbol = 10
        UDT = 11
        [Enum] = 12
        FunctionType = 13
        PointerType = 14
        ArrayType = 15
        BaseType = 16
        Typedef = 17
        FunctionArgType = 20
    End Enum

    Private Enum IMAGEHLP_SYMBOL_TYPE_INFO As UInteger
        TI_GET_SYMTAG = 0
        TI_GET_SYMNAME = 1
        TI_GET_LENGTH = 2
        TI_GET_TYPE = 3
        TI_GET_TYPEID = 4
        TI_GET_BASETYPE = 5
        TI_GET_ARRAYINDEXTYPEID = 6
        TI_FINDCHILDREN = 7
        TI_GET_DATAKIND = 8
        TI_GET_ADDRESSOFFSET = 9
        TI_GET_OFFSET = 10
        TI_GET_VALUE = 11
        TI_GET_COUNT = 12
        TI_GET_CHILDRENCOUNT = 13
        TI_GET_BITPOSITION = 14
        TI_GET_VIRTUALBASECLASS = 15
        TI_GET_VIRTUALTABLESHAPEID = 16
        TI_GET_VIRTUALBASEPOINTEROFFSET = 17
        TI_GET_CLASSPARENTID = 18
        TI_GET_NESTED = 19
        TI_GET_SYMINDEX = 20
        TI_GET_LEXICALPARENT = 21
        TI_GET_ADDRESS = 22
        TI_GET_THISADJUST = 23
        TI_GET_UDTKIND = 24
        TI_GET_CALLING_CONVENTION = 33
    End Enum

    Private Enum BasicType As UInteger
        btNoType = 0
        btVoid = 1
        btChar = 2
        btWChar = 3
        btInt = 6
        btUInt = 7
        btFloat = 8
        btBCD = 9
        btBool = 10
        btLong = 13
        btULong = 14
        btCurrency = 25
        btDate = 26
        btVariant = 27
        btComplex = 28
        btBit = 29
        btBSTR = 30
        btHresult = 31
    End Enum

    ' ── DbgHelp option flags ───────────────────────────────────────────────────

    Private Const SYMOPT_UNDNAME As UInteger = &H2
    Private Const SYMOPT_DEFERRED_LOADS As UInteger = &H4
    Private Const SYMOPT_LOAD_LINES As UInteger = &H10
    Private Const SYMOPT_FAIL_CRITICAL_ERRORS As UInteger = &H200
    Private Const SYMENUM_OPTIONS_DEFAULT As UInteger = 1

    ' ── Public result types ────────────────────────────────────────────────────

    Public Class ResolvedFunction
        Public Property Name As String
        Public Property RVA As UInteger
        Public Property Parameters As List(Of ResolvedParameter)
        Public Property ReturnType As String
        Public Property CallingConvention As String

        Public Sub New()
            Parameters = New List(Of ResolvedParameter)
        End Sub

        Public Overrides Function ToString() As String
            Dim paramStr = String.Join(", ", Parameters.Select(Function(p) $"{p.TypeName} {p.Name}").ToArray())
            ' Omit return type and calling convention when missing or unresolved,
            ' so we get "NtOpenKey(...)" instead of "?  NtOpenKey(...)".
            Dim parts As New List(Of String)()
            If Not String.IsNullOrWhiteSpace(ReturnType) AndAlso ReturnType <> "?" Then
                parts.Add(ReturnType)
            End If
            If Not String.IsNullOrWhiteSpace(CallingConvention) Then
                parts.Add(CallingConvention)
            End If
            parts.Add($"{Name}({paramStr})")
            Return String.Join(" ", parts)
        End Function
    End Class

    Public Class ResolvedParameter
        Public Property Name As String
        Public Property TypeName As String
        Public Property Ordinal As Integer
        ' Full recursive type shape from DbgHelp — struct members (name,
        ' offset, type), pointer chains, and fixed-size arrays — instead of
        ' just the flattened display string above. Nothing when resolution
        ' failed, the type was too deep to walk safely, or this parameter
        ' came from a resolution path that doesn't populate it (e.g. the
        ' SDK-header fallback cache). See InjectDLL.NativeTypeNode and
        ' ResolveTypeTree() below. Every consumer of this property must
        ' treat Nothing as "fall back to the old string-only behaviour" —
        ' nothing about existing resolution paths changes.
        Public Property TypeTree As XExeAndXDll.NativeTypeNode
    End Class

    Private Const UNDNAME_COMPLETE As UInteger = &H0UI
    Private Const UNDNAME_NAME_ONLY As UInteger = &H1000UI
    Private Const UNDNAME_NO_MS_KEYWORDS As UInteger = &H2UI
    Private Const UNDNAME_NO_ACCESS_SPECIFIERS As UInteger = &H80UI
    Private Const UNDNAME_NO_MEMBER_TYPE As UInteger = &H200UI
    Private Const UNDNAME_32_BIT_DECODE As UInteger = &H800UI

    Private Const UNDNAME_DISPLAY As UInteger =
    UNDNAME_NAME_ONLY Or
    UNDNAME_NO_MS_KEYWORDS Or
    UNDNAME_NO_ACCESS_SPECIFIERS Or
    UNDNAME_NO_MEMBER_TYPE Or
    UNDNAME_32_BIT_DECODE

    ' ── Module-level caches ────────────────────────────────────────────────────
    ' All three are populated once and reused for the process lifetime.

    ' ConcurrentDictionary because ParseSdkHeaders populates it in parallel
    ' across cores.  Read-only after EnsureCaches returns; all lookup APIs
    ' (Count, Keys, TryGetValue, indexer) match Dictionary's, so callers
    ' don't care.
    Private _sdkHeaderCache As ConcurrentDictionary(Of String, ResolvedFunction) = Nothing
    Private _sdkPath As String = Nothing           ' "" means "not found"
    Private _ucrtPath As String = Nothing          ' "" means "not found" — ucrt\ sub-dir of SDK
    Private _phntPath As String = Nothing          ' "" means "not found"
    Private _extraDirs As List(Of String) = Nothing
    Private ReadOnly _cacheLock As New Object()

    ' Unique handle counter — DbgHelp uses hProcess as a session key only,
    ' so any distinct non-zero value is valid.
    Private _sessionCounter As Integer = 0

    ' DbgHelp.dll is not thread-safe. All SymInitialize/SymLoadModuleEx/
    ' SymEnumSymbols/SymCleanup calls must be serialised through this lock.
    ' SymSetOptions is global (not per-handle), so concurrent sessions would
    ' clobber each other's options and produce garbage symbol names.
    Private ReadOnly _dbgHelpLock As New Object()

    ' ── Pre-compiled regexes for header parsing ────────────────────────────────
    ' Built once at first use, reused across all ParseSdkHeaders calls.

    Private _rxLineComment As System.Text.RegularExpressions.Regex = Nothing
    Private _rxBlockComment As System.Text.RegularExpressions.Regex = Nothing
    Private _rxPrepro As System.Text.RegularExpressions.Regex = Nothing
    Private _rxWhitespace As System.Text.RegularExpressions.Regex = Nothing
    Private _rxDecl As System.Text.RegularExpressions.Regex = Nothing
    Private _rxSal As System.Text.RegularExpressions.Regex = Nothing   ' SAL strip for params
    Private _rxMacro As System.Text.RegularExpressions.Regex = Nothing ' #define FuncName(params) body — captured before prepro strip

    ' ── Thread-local scalar read/write buffer (eliminates race when two Task.Run
    ' calls enumerate different DLLs concurrently — each thread gets its own 8-byte
    ' allocation so SymGetTypeInfoUInt32/UInt64 never share state).
    ' Every allocation is recorded in _typeInfoBufs so it can be freed on process
    ' exit, preventing the per-thread HGlobal leak noted in the design review.
    <ThreadStatic>
    Private _typeInfoBuf As IntPtr

    ' Collects every _typeInfoBuf pointer allocated across all threads so the
    ' ProcessExit handler can release them all.  Access must be through
    ' _typeInfoBufsLock because multiple threads allocate concurrently.
    Private ReadOnly _typeInfoBufs As New List(Of IntPtr)()
    Private ReadOnly _typeInfoBufsLock As New Object()

    ' Registered once; cleans up all per-thread HGlobal buffers at process exit.
    Private _typeInfoExitHandlerRegistered As Integer = 0   ' 0 = no, 1 = yes

    Private Sub EnsureTypeInfoExitHandler()
        If Interlocked.CompareExchange(_typeInfoExitHandlerRegistered, 1, 0) = 0 Then
            AddHandler AppDomain.CurrentDomain.ProcessExit,
                Sub(s, e)
                    SyncLock _typeInfoBufsLock
                        For Each ptr In _typeInfoBufs
                            If ptr <> IntPtr.Zero Then
                                Try
                                    Marshal.FreeHGlobal(ptr)
                                Catch
                                End Try
                            End If
                        Next
                        _typeInfoBufs.Clear()
                    End SyncLock
                End Sub
        End If
    End Sub

    Public Function DemangleMsvc(mangledName As String,
                              Optional nameOnly As Boolean = False) As String
        If String.IsNullOrEmpty(mangledName) Then Return mangledName
        If Not mangledName.StartsWith("?") Then Return mangledName

        Dim sb As New System.Text.StringBuilder(1024)
        ' When nameOnly=True  → UNDNAME_DISPLAY strips calling-convention noise and
        '                        MS keywords, leaving just the bare symbol name.
        ' When nameOnly=False → UNDNAME_COMPLETE (&H0) produces the full undecorated
        '                        signature.  The value is 0 (no flags), which is the
        '                        default full-expansion mode — explicitly named here so
        '                        the intent is clear and not confused with a missing value.
        Dim flags As UInteger = If(nameOnly, UNDNAME_DISPLAY, UNDNAME_COMPLETE)
        Dim result As UInteger = UnDecorateSymbolName(mangledName, sb, CUInt(sb.Capacity), flags)
        Return If(result > 0UI, sb.ToString(), mangledName)
    End Function

    Private Function GetTypeInfoBuf() As IntPtr
        ' ThreadStatic field: each thread allocates its own 8-byte buffer once.
        ' The pointer is also stored in _typeInfoBufs so the ProcessExit handler
        ' can free it, preventing the per-thread HGlobal leak.
        If _typeInfoBuf = IntPtr.Zero Then
            EnsureTypeInfoExitHandler()
            _typeInfoBuf = Marshal.AllocHGlobal(8)
            SyncLock _typeInfoBufsLock
                _typeInfoBufs.Add(_typeInfoBuf)
            End SyncLock
        End If
        Return _typeInfoBuf
    End Function

    ' ── EnsureCaches: populate all path/header caches on first call ────────────

    Private Sub EnsureCaches(debugAction As Action(Of String))
        ' Fast path — all caches already populated.
        ' Volatile.Read prevents the JIT/CPU from reordering this check above
        ' the reads of _sdkPath/_ucrtPath etc. that were written inside the lock.
        ' On x64 Windows TSO ordering makes this safe in practice, but it would
        ' be fragile on ARM without the barrier.
        If Volatile.Read(_sdkHeaderCache) IsNot Nothing Then Return

        SyncLock _cacheLock
            If _sdkHeaderCache IsNot Nothing Then Return   ' double-check after lock

            ' Load bundled dbghelp.dll / symsrv.dll from Includes\ — done inside the
            ' lock so _dbgHelpLoaded is protected by the same synchronisation as the
            ' rest of the one-time initialisation (fixes NOTE 2: unsynchronised flag).
            EnsureDbgHelpLoaded()

            ' Extra header dirs from settings.json (replaces the old extra_paths.txt).
            _extraDirs = AppSettings.GetExtraHeaderDirs()

            ' Locate SDK (um\), UCRT (ucrt\) and phnt — filesystem search, done once per process
            _sdkPath = FindWindowsSdkIncludePath()
            _ucrtPath = FindWindowsSdkUcrtPath()
            _phntPath = FindPhntPath(_extraDirs)

            If _sdkPath IsNot Nothing Then
                AppUtils.DebugLog("Symbols", $"Windows SDK found: {_sdkPath}", debugAction)
            Else
                AppUtils.DebugLog("Symbols", "Windows SDK not found — will rely on phnt / extra headers", debugAction)
            End If
            If _ucrtPath IsNot Nothing Then
                AppUtils.DebugLog("Symbols", $"Windows SDK UCRT found: {_ucrtPath}", debugAction)
            Else
                AppUtils.DebugLog("Symbols", "Windows SDK UCRT headers not found — CRT functions may not resolve from headers", debugAction)
            End If

            AppUtils.DebugLog("Symbols", "Parsing SDK headers (first call — results cached for this session)...", debugAction)
            EnsureRegexes()
            ' Use Volatile.Write to pair with the Volatile.Read fast-path check above.
            ' On ARM (weak memory ordering) a plain assignment here would allow the JIT
            ' or CPU to reorder the store before the fields it depends on are visible to
            ' other threads, making the lock-free fast path unsafe.  On x64 TSO this is
            ' safe in practice, but the Volatile pair makes the intent explicit and
            ' correct on all architectures.
            Volatile.Write(_sdkHeaderCache, ParseSdkHeaders(_sdkPath, _ucrtPath, _phntPath, _extraDirs, debugAction))
            AppUtils.DebugLog("Symbols", $"Header cache built: {_sdkHeaderCache.Count} function signatures", debugAction)

            ' Parse phnt headers for struct sizes -- fills _phntStructSizeCache
            ' so GetStructSize has offline/cold-cache coverage before hitting DbgHelp.
            ' Also fills _phntStructMemberCache (member names, not just total
            ' size) as a side output of the same parse, for
            ' TryResolveTypeTreeByName's PDB-unavailable fallback.
            _phntStructSizeCache = ParsePhntStructSizes(_phntPath, _extraDirs, debugAction, _phntStructMemberCache)
            AppUtils.DebugLog("Symbols", $"phnt struct size cache built: {_phntStructSizeCache.Count} entries " &
                              $"({_phntStructMemberCache.Count} with member names)", debugAction)
        End SyncLock
    End Sub

    ' ── GetPhntIncludeDir: public accessor for CompileAndRun.vb ────────────────
    ' Lets the snippet compiler point a C/C++ compiler's include path at the
    ' SAME phnt headers this resolver already locates for its own struct-size
    ' lookups and header parsing, instead of re-discovering or duplicating
    ' that search. Triggers the same one-time EnsureCaches initialisation as
    ' every other public accessor below, so it's safe to call first, before
    ' anything else has touched SymbolResolver.
    ' Returns "" (never Nothing) when phnt headers were not found — callers
    ' can test with String.IsNullOrEmpty().
    Public Function GetPhntIncludeDir(Optional debugAction As Action(Of String) = Nothing) As String
        EnsureCaches(debugAction)
        Return If(_phntPath, String.Empty)
    End Function

    ' Public accessor for the Windows SDK's um\ and shared\ include
    ' directories — the real ntstatus.h, winioctl.h, evntrace.h,
    ' minidumpapiset.h, objbase.h etc. that phnt_windows.h unconditionally
    ' pulls in alongside windows.h live there. Lets CompileAndRun.vb point
    ' the snippet compiler's include path at the same SDK this resolver
    ' already located, instead of needing a stub for every one of these in
    ' turn — unlike windowsx.h, most of this chain has real, substantive
    ' content (actual STATUS_* values, real struct definitions) that a stub
    ' would silently go without.
    ' Returns an empty list if the SDK wasn't found.
    Public Function GetSdkIncludeDirs(Optional debugAction As Action(Of String) = Nothing) As List(Of String)
        EnsureCaches(debugAction)
        Dim dirs As New List(Of String)()
        If Not String.IsNullOrEmpty(_sdkPath) Then
            dirs.Add(Path.Combine(_sdkPath, "um"))
            dirs.Add(Path.Combine(_sdkPath, "shared"))
        End If
        Return dirs
    End Function

    ' The SDK's ucrt\ include directory — the real CRT headers (stddef.h, ctype.h, etc.).
    Public Function GetUcrtIncludeDir(Optional debugAction As Action(Of String) = Nothing) As String
        EnsureCaches(debugAction)
        ' _ucrtPath is the Include\<version> folder that CONTAINS a valid
        ' ucrt\ subfolder (that's literally what FindWindowsSdkUcrtPath
        ' checks for to pick the version), not the ucrt\ subfolder itself —
        ' confirmed directly from a real compile log where this was passed
        ' through unchanged and ctype.h still wasn't found.
        If String.IsNullOrEmpty(_ucrtPath) Then Return String.Empty
        Return Path.Combine(_ucrtPath, "ucrt")
    End Function

    ' The SDK's Lib\&lt;version&gt;\um\&lt;arch&gt; and \ucrt\&lt;arch&gt; directories —
    ' where kernel32.lib, user32.lib, ucrt's static libs etc. actually live.
    ' Derived from _sdkPath (the Include\&lt;version&gt; base) by walking up to
    ' the Windows Kits root and back down through Lib\&lt;version&gt; instead of
    ' Include\&lt;version&gt; — standard Windows Kits layout has those as sibling
    ' trees under the same root, same version folder name in both.
    Public Function GetSdkLibDirs(ptrSize As Integer, Optional debugAction As Action(Of String) = Nothing) As List(Of String)
        EnsureCaches(debugAction)
        Dim dirs As New List(Of String)()
        If String.IsNullOrEmpty(_sdkPath) Then Return dirs

        Dim version = Path.GetFileName(_sdkPath)                      ' e.g. "10.0.28000.0"
        Dim includeRoot = Path.GetDirectoryName(_sdkPath)              ' "...\Windows Kits\10\Include"
        If includeRoot Is Nothing Then Return dirs
        Dim kitsRoot = Path.GetDirectoryName(includeRoot)              ' "...\Windows Kits\10"
        If kitsRoot Is Nothing Then Return dirs

        Dim arch = If(ptrSize = 8, "x64", "x86")
        dirs.Add(Path.Combine(kitsRoot, "Lib", version, "um", arch))
        dirs.Add(Path.Combine(kitsRoot, "Lib", version, "ucrt", arch))
        Return dirs
    End Function

    ' ── EnsureRegexes: build compiled regexes once ────────────────────────────
    ' Always called from inside EnsureCaches while _cacheLock is held, so the
    ' early-exit guard below is the only synchronisation needed — concurrent
    ' callers are already serialised by the outer lock (fixes NOTE 3).

    Private Sub EnsureRegexes()
        If _rxDecl IsNot Nothing Then Return

        Dim ro = System.Text.RegularExpressions.RegexOptions.Compiled

        _rxLineComment = New System.Text.RegularExpressions.Regex("//[^\n]*", ro)
        _rxBlockComment = New System.Text.RegularExpressions.Regex("/\*.*?\*/",
            ro Or System.Text.RegularExpressions.RegexOptions.Singleline)
        _rxPrepro = New System.Text.RegularExpressions.Regex("^\s*#[^\n]*",
            ro Or System.Text.RegularExpressions.RegexOptions.Multiline)
        _rxWhitespace = New System.Text.RegularExpressions.Regex("\s+", ro)

        _rxDecl = New System.Text.RegularExpressions.Regex(
            "(?:(?:WINBASEAPI|WINADVAPI|NTSYSAPI|NTSYSCALLAPI|NTKERNELAPI|NTHALAPI|" &
            "NTAPI_COLD|__kernel_entry|DECLSPEC_NOINLINE|DECLSPEC_NORETURN|" &
            "_Must_inspect_result_|_Success_\([^)]*\)|_Check_return_|" &
            "__declspec\s*\([^)]*\)|FORCEINLINE|__forceinline|__inline|inline|" &
            "static|extern|EXTERN_C)\s+)*" &
            "(?<ret>[A-Z_a-z][A-Z_a-z0-9\s*]+?)\s+" &
            "(?<cc>WINAPI|APIENTRY|NTAPI|NTAPIAPI|STDAPICALLTYPE|WSAAPI|PASCAL|" &
            "__cdecl|_cdecl|__stdcall|_stdcall|__fastcall|__thiscall|CDECL)?\s*" &
            "(?<n>[A-Za-z_][A-Za-z0-9_]+)\s*" &
            "\((?<params>[^)]*(?:\([^)]*\)[^)]*)*)\)\s*;", ro)

        ' Matches function-like #define macros that are real exports but have no
        ' function declaration in the headers (e.g. RtlCopyMemory, RtlMoveMemory).
        ' Captures the macro name and its raw parameter list.  Applied to the
        ' original text BEFORE comments/preprocessor lines are stripped so that
        ' the #define lines are still present.
        ' Pattern: #define  Name ( params )  non-empty-body
        ' We require at least one non-whitespace char after the closing paren so we
        ' don't accidentally match #define FOO() /* nothing */ style empty macros.
        _rxMacro = New System.Text.RegularExpressions.Regex(
            "^[ \t]*#[ \t]*define[ \t]+" &
            "(?<n>[A-Za-z_][A-Za-z0-9_]+)" &
            "[ \t]*\((?<params>[^)]*)\)" &
            "[ \t]+\S",
            ro Or System.Text.RegularExpressions.RegexOptions.Multiline)

        ' Single alternation that strips any SAL annotation in one pass per param
        _rxSal = New System.Text.RegularExpressions.Regex(
            "(?:" &
            "_In_reads_bytes_opt_|_Out_writes_bytes_opt_|_In_reads_bytes_|_Out_writes_bytes_to_opt_|_Out_writes_bytes_to_|_Out_writes_bytes_all_opt_|_Out_writes_bytes_all_|_Out_writes_bytes_|" &
            "_Out_writes_to_opt_|_Out_writes_to_|_In_reads_opt_|_Out_writes_all_opt_|_Out_writes_all_|_Out_writes_opt_|" &
            "_In_reads_|_Out_writes_|_Ret_writes_maybenull_|" &
            "_Inout_updates_bytes_all_opt_|_Inout_updates_bytes_all_|_Inout_updates_bytes_opt_|_Inout_updates_bytes_|" &
            "_Inout_updates_all_opt_|_Inout_updates_all_|_Inout_updates_opt_|_Inout_updates_|" &
            "_Out_updates_bytes_all_opt_|_Out_updates_bytes_all_|_Out_updates_bytes_opt_|_Out_updates_bytes_|" &
            "_Out_updates_all_opt_|_Out_updates_all_|_Out_updates_opt_|_Out_updates_|" &
            "_In_updates_bytes_opt_|_In_updates_bytes_|" &
            "_In_opt_|_Out_opt_|_Inout_opt_|_Outptr_opt_|_Deref_out_|_Deref_inout_|" &
            "_Ret_maybenull_|_Ret_notnull_|_Reserved_|_Acquires_lock_|_Releases_lock_|" &
            "_Must_inspect_result_|_Check_return_|_Outptr_|_Inout_z_|_Out_z_|_In_z_|" &
            "_In_|_Out_|_Inout_|_Success_|_When_|_At_|_Post_|_Pre_|" &
            "__RPC__deref_out_opt|__RPC__in_opt|__RPC__out_opt|__RPC__inout|__RPC__in|__RPC__out|" &
            "__drv_aliasesMem|__drv_freesMem|OPTIONAL|(?<![A-Z_])IN(?=[^A-Z_])|(?<![A-Z_])OUT(?=[^A-Z_])" &
            ")(\([^)]*\))?\s*", ro)
    End Sub

    ' ── Main entry point ───────────────────────────────────────────────────────
    Public Function ResolveFunctionParameters(dllPath As String,
                                              Optional functionNames As IEnumerable(Of String) = Nothing,
                                              Optional symbolCachePath As String = Nothing,
                                              Optional debugAction As Action(Of String) = Nothing) As List(Of ResolvedFunction)

        If symbolCachePath Is Nothing Then
            symbolCachePath = AppSettings.SymbolCachePath
        End If

        Dim results As New List(Of ResolvedFunction)

        If Not File.Exists(dllPath) Then
            AppUtils.DebugLog("Symbols", $"ERROR: DLL not found: {dllPath}", debugAction)
            Return results
        End If

        ' Ensure header cache and path cache are populated (no-op after first call)
        EnsureCaches(debugAction)

        Try
            If Not Directory.Exists(symbolCachePath) Then
                Directory.CreateDirectory(symbolCachePath)
                AppUtils.DebugLog("Symbols", $"Created symbol cache directory: {symbolCachePath}", debugAction)
            End If
        Catch ex As Exception
            AppUtils.DebugLog("Symbols", $"WARNING: Could not create symbol cache directory '{symbolCachePath}': {ex.Message}", debugAction)
        End Try

        Dim symPath As String = AppSettings.BuildSymPath(symbolCachePath)

        Dim hProcess As IntPtr = New IntPtr(Interlocked.Increment(_sessionCounter) + 100)

        SyncLock _dbgHelpLock
            Dim symOpts As UInteger = SYMOPT_UNDNAME Or SYMOPT_LOAD_LINES Or SYMOPT_FAIL_CRITICAL_ERRORS
            SymSetOptions(symOpts)

            If Not SymInitializeW(hProcess, symPath, False) Then
                Dim err = Marshal.GetLastWin32Error()
                AppUtils.DebugLog("Symbols", $"ERROR: SymInitialize failed (Win32 error {err}). Is DbgHelp.dll present?", debugAction)
                Return results
            End If

            Dim moduleBase As ULong = 0
            Try
                moduleBase = SymLoadModuleExW(hProcess, IntPtr.Zero, dllPath, Nothing, 0, 0, IntPtr.Zero, 0)
                If moduleBase = 0 Then
                    Dim err = Marshal.GetLastWin32Error()
                    If err <> 0 Then
                        AppUtils.DebugLog("Symbols", $"ERROR: SymLoadModuleEx failed (Win32 error {err}).", debugAction)
                        Return results
                    End If
                End If
                AppUtils.DebugLog("Symbols", $"Module base: 0x{moduleBase:X16} — PDB loading...", debugAction)

                Dim filterSet As HashSet(Of String) = Nothing
                If functionNames IsNot Nothing Then
                    Dim nameList = functionNames.ToList()
                    filterSet = New HashSet(Of String)(nameList, StringComparer.OrdinalIgnoreCase)
                    AppUtils.DebugLog("Symbols", $"Filter: {nameList.Count} name(s)", debugAction)
                End If

                Dim enumResults As New List(Of ResolvedFunction)

                ' ── Pass 1: Private PDB symbols ────────────────────────────────────
                AppUtils.DebugLog("Symbols", "Pass 1: enumerating private PDB symbols...", debugAction)
                Dim pass1Count As Integer = 0
                Dim filteredOut As Integer = 0

                Dim privateCallback As SYM_ENUMERATESYMBOLS_CALLBACK =
                Function(pSymInfo As IntPtr, symbolSize As UInteger, userCtx As IntPtr) As Boolean
                    Try
                        Dim symInfo As SYMBOL_INFOW = Marshal.PtrToStructure(Of SYMBOL_INFOW)(pSymInfo)
                        If symInfo.Tag <> CUInt(SymTag.Function) Then Return True

                        If filterSet IsNot Nothing AndAlso Not filterSet.Contains(symInfo.Name) Then
                            filteredOut += 1
                            Return True
                        End If

                        pass1Count += 1
                        Dim func As New ResolvedFunction()
                        func.Name = symInfo.Name
                        func.RVA = CUInt(symInfo.Address - moduleBase)
                        ' Suppress per-symbol debug noise — only log at summary level
                        ResolveTypeInfo(hProcess, moduleBase, symInfo.TypeIndex, func, Nothing)

                        ' Always keep the entry — even with no type info the RVA is
                        ' useful and the header supplement below will try to fill types.
                        enumResults.Add(func)
                    Catch ex As Exception
                        AppUtils.DebugLog("Symbols", $"WARNING: Exception in private callback: {ex.Message}", debugAction)
                    End Try
                    Return True
                End Function

                If Not SymEnumSymbolsW(hProcess, moduleBase, "*", privateCallback, IntPtr.Zero) Then
                    AppUtils.DebugLog("Symbols", $"WARNING: SymEnumSymbolsW failed (err={Marshal.GetLastWin32Error()})", debugAction)
                End If
                AppUtils.DebugLog("Symbols", $"Pass 1 done: {pass1Count} matched, {filteredOut} filtered, {enumResults.Count} with type info", debugAction)

                ' Drives whether the header-cache upgrade below even attempts
                ' EnrichParametersFromPdb's by-name PDB lookup per parameter.
                ' When this session's PDB clearly has nothing usable, skipping
                ' straight to the phnt fallback avoids doing that lookup —
                ' doomed to fail every single time — for every parameter of
                ' every one of potentially thousands of functions, which is
                ' what was making this step visibly slow.
                Dim pdbHasTypeInfo As Boolean = enumResults.Count > 0

                If enumResults.Count = 0 Then
                    Dim extraContext As String = ""
                    If pass1Count = 0 AndAlso filteredOut > 0 Then
                        ' Worth surfacing, but NOT as a confident diagnosis — this
                        ' exact pattern (Function-tagged symbols present, none of
                        ' them matching the export list by name) has also shown up
                        ' under completely clean conditions (no pre-existing cache
                        ' at all), so it does NOT reliably indicate a wrong or
                        ' stale PDB. It's plausibly just internal/static helper
                        ' functions that are genuinely present in a public PDB but
                        ' were never part of the export table to begin with — said
                        ' as a real possibility here, not as the established cause.
                        extraContext = $" ({filteredOut} symbol(s) were found, " &
                            "but none of their names matched this DLL's exports — plausibly internal " &
                            "helper functions a public PDB can include without them being exports, " &
                            "though that's not certain from this alone.)"
                    End If
                    AppUtils.DebugLog("Symbols",
                        "WARNING: This PDB session has function NAMES but NO parameter type info at all" &
                        extraContext & ". This may simply be the ceiling of what's available: Microsoft's " &
                        "public symbol server has never carried full parameter type info for system DLLs " &
                        "like this one — that requires a private PDB Microsoft doesn't publish. The one " &
                        "thing that would actually confirm whether a real PDB downloaded at all: check " &
                        $"the symbol cache ({AppSettings.SymbolCachePath}) for an ntdll.pdb\<GUID>\ntdll.pdb " &
                        "path and look at its size — tens of MB means a real PDB came down and this is just " &
                        "what it contains; empty or missing points at the download itself failing. " &
                        "Everything below falls back to header text and/or phnt either way.",
                        debugAction)
                End If

                ' ── Header-cache supplement (SDK + phnt + UCRT) ───────────────────
                ' Runs unconditionally after Pass 1 so that:
                '   1. Functions found in Pass 1 with no PDB type info get types from headers.
                '   2. Functions not found at all in the private PDB (e.g. msvcrt.dll,
                '      ucrtbase.dll, any stripped DLL) still resolve from headers.
                Dim resolvedNames As New HashSet(Of String)(StringComparer.OrdinalIgnoreCase)
                If _sdkHeaderCache IsNot Nothing Then
                    Dim headerHits As Integer = 0
                    Dim headerUpgrades As Integer = 0

                    ' Build a name→entry map for what Pass 1 already found
                    Dim pass1ByName As New Dictionary(Of String, ResolvedFunction)(StringComparer.OrdinalIgnoreCase)
                    For Each f In enumResults
                        pass1ByName(f.Name) = f
                        resolvedNames.Add(f.Name)
                    Next

                    ' Determine which names need header lookup:
                    '   – names in the filter set that Pass 1 didn't find at all
                    '   – names that Pass 1 found but with no useful type info
                    Dim namesToCheck As IEnumerable(Of String)
                    If filterSet IsNot Nothing Then
                        namesToCheck = filterSet
                    Else
                        ' No filter — upgrade every untyped Pass-1 result
                        namesToCheck = _sdkHeaderCache.Keys.ToList()
                    End If

                    For Each name In namesToCheck
                        Dim sdkFunc As ResolvedFunction = Nothing
                        If Not _sdkHeaderCache.TryGetValue(name, sdkFunc) Then Continue For

                        Dim existing As ResolvedFunction = Nothing
                        If pass1ByName.TryGetValue(name, existing) Then
                            ' Upgrade: Pass 1 found the symbol but PDB had no type info,
                            ' OR PDB had params but left all type names unresolved ("?").
                            ' We do NOT upgrade when the PDB gave us good named types —
                            ' PDB type info is more precise than header text parsing.
                            Dim noParams = existing.Parameters.Count = 0
                            Dim noRetType = String.IsNullOrEmpty(existing.ReturnType) OrElse existing.ReturnType = "?"
                            Dim allTypesUnknown = existing.Parameters.Count > 0 AndAlso
                                                  existing.Parameters.All(Function(p) p.TypeName = "?" OrElse String.IsNullOrEmpty(p.TypeName))
                            Dim needsUpgrade = (noParams AndAlso noRetType) OrElse allTypesUnknown
                            If needsUpgrade Then
                                existing.ReturnType = sdkFunc.ReturnType
                                existing.CallingConvention = sdkFunc.CallingConvention
                                existing.Parameters = EnrichParametersFromPdb(hProcess, moduleBase, sdkFunc.Parameters, pdbHasTypeInfo, debugAction)
                                headerUpgrades += 1
                            End If
                        Else
                            ' New entry: not found in PDB at all
                            Dim r As New ResolvedFunction()
                            r.Name = name
                            r.ReturnType = sdkFunc.ReturnType
                            r.CallingConvention = sdkFunc.CallingConvention
                            r.Parameters = EnrichParametersFromPdb(hProcess, moduleBase, sdkFunc.Parameters, pdbHasTypeInfo, debugAction)
                            enumResults.Add(r)
                            resolvedNames.Add(name)
                            headerHits += 1
                        End If
                    Next

                    If headerHits > 0 OrElse headerUpgrades > 0 Then
                        AppUtils.DebugLog("Symbols", $"Header supplement: {headerHits} new, {headerUpgrades} upgraded from SDK/phnt/UCRT cache", debugAction)
                    End If
                End If

                ' ── Pass 2: Public symbols ─────────────────────────────────────────
                ' Runs when Pass 1 + header supplement left any filtered names unresolved,
                ' or when there was no filter (resolve-all mode) and Pass 1 was empty.
                Dim pass2Needed As Boolean
                If filterSet IsNot Nothing Then
                    pass2Needed = filterSet.Any(Function(n) Not resolvedNames.Contains(n))
                Else
                    pass2Needed = enumResults.Count = 0
                End If

                If pass2Needed Then
                    AppUtils.DebugLog("Symbols", "Pass 2: trying public symbols for remaining unresolved names...", debugAction)

                    ' Build RVA -> private-function map (unfiltered, silent)
                    Dim privateByRva As New Dictionary(Of UInteger, ResolvedFunction)()
                    Dim allPrivateCallback As SYM_ENUMERATESYMBOLS_CALLBACK =
                    Function(pSymInfo As IntPtr, symbolSize As UInteger, userCtx As IntPtr) As Boolean
                        Try
                            Dim symInfo As SYMBOL_INFOW = Marshal.PtrToStructure(Of SYMBOL_INFOW)(pSymInfo)
                            If symInfo.Tag <> CUInt(SymTag.Function) Then Return True
                            Dim rva = CUInt(symInfo.Address - moduleBase)
                            If Not privateByRva.ContainsKey(rva) Then
                                Dim func As New ResolvedFunction()
                                func.Name = symInfo.Name
                                func.RVA = rva
                                ResolveTypeInfo(hProcess, moduleBase, symInfo.TypeIndex, func, Nothing)
                                privateByRva(rva) = func
                            End If
                        Catch ex As Exception
                            AppUtils.DebugLog("Symbols", $"WARNING: Exception building RVA map: {ex.Message}", debugAction)
                        End Try
                        Return True
                    End Function

                    SymEnumSymbolsW(hProcess, moduleBase, "*", allPrivateCallback, IntPtr.Zero)
                    AppUtils.DebugLog("Symbols", $"  RVA map: {privateByRva.Count} private symbols", debugAction)

                    Dim pass2Added As Integer = 0
                    Dim publicCallback As SYM_ENUMERATESYMBOLS_CALLBACK =
                    Function(pSymInfo As IntPtr, symbolSize As UInteger, userCtx As IntPtr) As Boolean
                        Try
                            Dim symInfo As SYMBOL_INFOW = Marshal.PtrToStructure(Of SYMBOL_INFOW)(pSymInfo)
                            If symInfo.Tag <> CUInt(SymTag.PublicSymbol) Then Return True

                            ' Skip names already resolved
                            If resolvedNames.Contains(symInfo.Name) Then Return True
                            If filterSet IsNot Nothing AndAlso Not filterSet.Contains(symInfo.Name) Then Return True

                            Dim pubRva = CUInt(symInfo.Address - moduleBase)
                            Dim resolved As New ResolvedFunction()
                            resolved.Name = symInfo.Name
                            resolved.RVA = pubRva

                            Dim privateMatch As ResolvedFunction = Nothing
                            If privateByRva.TryGetValue(pubRva, privateMatch) Then
                                ' Clone to avoid aliasing when multiple exports share an RVA
                                resolved.ReturnType = privateMatch.ReturnType
                                resolved.CallingConvention = privateMatch.CallingConvention
                                resolved.Parameters = New List(Of ResolvedParameter)(privateMatch.Parameters)
                            End If

                            ' If still untyped, try header cache
                            If resolved.Parameters.Count = 0 AndAlso
                               (String.IsNullOrEmpty(resolved.ReturnType) OrElse resolved.ReturnType = "?") Then
                                Dim sdkFunc As ResolvedFunction = Nothing
                                If _sdkHeaderCache IsNot Nothing AndAlso
                                   _sdkHeaderCache.TryGetValue(symInfo.Name, sdkFunc) Then
                                    resolved.ReturnType = sdkFunc.ReturnType
                                    resolved.CallingConvention = sdkFunc.CallingConvention
                                    resolved.Parameters = EnrichParametersFromPdb(hProcess, moduleBase, sdkFunc.Parameters, pdbHasTypeInfo, debugAction)
                                End If
                            End If

                            enumResults.Add(resolved)
                            resolvedNames.Add(resolved.Name)
                            pass2Added += 1
                        Catch ex As Exception
                            AppUtils.DebugLog("Symbols", $"WARNING: Exception in public callback: {ex.Message}", debugAction)
                        End Try
                        Return True
                    End Function

                    If Not SymEnumSymbolsExW(hProcess, moduleBase, "*", publicCallback, IntPtr.Zero, SYMENUM_OPTIONS_DEFAULT) Then
                        AppUtils.DebugLog("Symbols", $"WARNING: SymEnumSymbolsExW failed (err={Marshal.GetLastWin32Error()})", debugAction)
                    End If
                    AppUtils.DebugLog("Symbols", $"Pass 2 done: {pass2Added} additional function(s) via public symbols", debugAction)
                End If

                If filterSet IsNot Nothing Then
                    Dim unresolved = filterSet.Where(Function(n) Not resolvedNames.Contains(n)).ToList()
                    If unresolved.Count > 0 Then
                        AppUtils.DebugLog("Symbols", $"  Unresolved ({unresolved.Count}): {String.Join(", ", unresolved.Take(20))}" &
                          If(unresolved.Count > 20, $"... +{unresolved.Count - 20} more", ""), debugAction)
                    End If
                End If

                ' ── Final: drop entries with neither type info nor RVA ─────────────
                ' Keep entries that have at least one of: parameters, return type, or
                ' a non-zero RVA — so the caller always gets back something useful
                ' rather than completely silent misses.
                enumResults = enumResults.Where(
                Function(f) f.Parameters.Count > 0 OrElse
                            (Not String.IsNullOrEmpty(f.ReturnType) AndAlso f.ReturnType <> "?") OrElse
                            f.RVA <> 0).ToList()

                AppUtils.DebugLog("Symbols", $"Total resolved: {enumResults.Count} function(s)", debugAction)
                results = enumResults

            Finally
                If moduleBase <> 0 Then SymUnloadModule64(hProcess, moduleBase)
                SymCleanup(hProcess)
            End Try
        End SyncLock

        Return results
    End Function

    ' ── ResolveTypeInfo ────────────────────────────────────────────────────────
    Private Sub ResolveTypeInfo(hProcess As IntPtr, modBase As ULong, typeIndex As UInteger,
                                func As ResolvedFunction, debugAction As Action(Of String))
        Try
            Dim tag As UInteger = 0
            If Not SymGetTypeInfoUInt32(hProcess, modBase, typeIndex, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_SYMTAG, tag) Then Return

            If CType(tag, SymTag) <> SymTag.FunctionType Then
                Dim funcTypeId As UInteger = 0
                If SymGetTypeInfoUInt32(hProcess, modBase, typeIndex, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_TYPE, funcTypeId) Then
                    ResolveTypeInfo(hProcess, modBase, funcTypeId, func, debugAction)
                End If
                Return
            End If

            Dim callingConv As UInteger = 0
            If SymGetTypeInfoUInt32(hProcess, modBase, typeIndex, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_CALLING_CONVENTION, callingConv) Then
                func.CallingConvention = CallingConventionName(callingConv)
            End If

            Dim returnTypeId As UInteger = 0
            If SymGetTypeInfoUInt32(hProcess, modBase, typeIndex, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_TYPE, returnTypeId) Then
                func.ReturnType = ResolveTypeName(hProcess, modBase, returnTypeId)
            End If
            If String.IsNullOrEmpty(func.ReturnType) Then func.ReturnType = "?"

            Dim childCount As UInteger = 0
            If Not SymGetTypeInfoUInt32(hProcess, modBase, typeIndex, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_CHILDRENCOUNT, childCount) Then Return
            If childCount = 0 Then Return

            Dim structSize As Integer = Marshal.SizeOf(Of TI_FINDCHILDREN_PARAMS)() + CInt(childCount) * 4
            Dim pChildren As IntPtr = Marshal.AllocHGlobal(structSize)
            Try
                Marshal.WriteInt32(pChildren, CInt(childCount))
                Marshal.WriteInt32(pChildren, 4, 0)

                If SymGetTypeInfo(hProcess, modBase, typeIndex, IMAGEHLP_SYMBOL_TYPE_INFO.TI_FINDCHILDREN, pChildren) Then
                    For i As Integer = 0 To CInt(childCount) - 1
                        Dim childId As UInteger = CUInt(Marshal.ReadInt32(pChildren, 8 + i * 4))

                        Dim childTag As UInteger = 0
                        SymGetTypeInfoUInt32(hProcess, modBase, childId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_SYMTAG, childTag)
                        If CType(childTag, SymTag) <> SymTag.Data Then Continue For

                        Dim dataKind As UInteger = 0
                        SymGetTypeInfoUInt32(hProcess, modBase, childId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_DATAKIND, dataKind)
                        If dataKind <> 4 Then Continue For  ' DataIsParam = 4

                        Dim param As New ResolvedParameter()
                        param.Ordinal = i

                        ' Read parameter name via CoTaskMem pointer
                        Dim pName As IntPtr = IntPtr.Zero
                        Dim nameHandle = GCHandle.Alloc(pName, GCHandleType.Pinned)
                        Try
                            If SymGetTypeInfo(hProcess, modBase, childId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_SYMNAME, nameHandle.AddrOfPinnedObject()) Then
                                pName = CType(Marshal.ReadIntPtr(nameHandle.AddrOfPinnedObject()), IntPtr)
                                If pName <> IntPtr.Zero Then
                                    param.Name = Marshal.PtrToStringUni(pName)
                                    Marshal.FreeCoTaskMem(pName)
                                End If
                            End If
                        Finally
                            nameHandle.Free()
                        End Try
                        If String.IsNullOrEmpty(param.Name) Then param.Name = $"param{i}"

                        Dim paramTypeId As UInteger = 0
                        If SymGetTypeInfoUInt32(hProcess, modBase, childId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_TYPE, paramTypeId) Then
                            param.TypeName = ResolveTypeName(hProcess, modBase, paramTypeId)
                            ' Keep the full recursive type-tree too, not just the flattened
                            ' display string. This is what lets SnippetCallForm build a real
                            ' generic struct layout for a parameter type nobody has hand-coded
                            ' a BuildXxxSpec function for yet — see InjectDLL.NativeTypeNode
                            ' and InjectDLL.TryBuildGenericNestedSpec.
                            param.TypeTree = ResolveTypeTree(hProcess, modBase, paramTypeId)
                        End If
                        If String.IsNullOrEmpty(param.TypeName) Then param.TypeName = "?"

                        func.Parameters.Add(param)
                    Next
                End If
            Finally
                Marshal.FreeHGlobal(pChildren)
            End Try

        Catch ex As Exception
            AppUtils.DebugLog("Symbols", $"WARNING: Exception resolving type info for {func.Name}: {ex.Message}", debugAction)
        End Try
    End Sub

    ' ── NormalizeTypeName ──────────────────────────────────────────────────────
    ' Corrects known PDB type-name artifacts where the debug info stores a
    ' truncated or alternate name for a well-known Windows typedef.
    ' These mismatches originate in how the MSVC compiler emits type records
    ' into the PDB for certain enum typedefs (particularly in ntdll.pdb) and
    ' cause downstream misclassification in the UI (e.g. PROCESSFOCLASS being
    ' treated as a pointer type because it starts with 'P').
    '
    ' NOTE: The left-hand strings below are NOT typos in this source file —
    ' they are the literal (truncated) strings that the PDB emits.  The MSVC
    ' toolchain drops the "INFO" segment from several *INFOCLASS enum names
    ' in the debug type records (e.g. PROCESSINFOCLASS → "PROCESSFOCLASS").
    ' The right-hand strings are the correct Win32/NT API names.
    Private Function NormalizeTypeName(name As String) As String
        If String.IsNullOrEmpty(name) Then Return name
        Select Case name
            ' Process / thread info class enums — PDB emits without the "INFO" segment
            Case "PROCESSFOCLASS" : Return "PROCESSINFOCLASS"
            Case "THREADFOCLASS" : Return "THREADINFOCLASS"
            ' Memory / section / key info class enums
            Case "MEMORYFOCLASS" : Return "MEMORY_INFORMATION_CLASS"
            Case "SECTIONFOCLASS" : Return "SECTION_INFORMATION_CLASS"
            Case "KEYFOCLASS" : Return "KEY_INFORMATION_CLASS"
            Case "KEYVALUEFOCLASS" : Return "KEY_VALUE_INFORMATION_CLASS"
            Case "FILEFOCLASS" : Return "FILE_INFORMATION_CLASS"
            Case "FSFOCLASS" : Return "FS_INFORMATION_CLASS"
            Case "OBJECTFOCLASS" : Return "OBJECT_INFORMATION_CLASS"
            Case "TOKENFOCLASS" : Return "TOKEN_INFORMATION_CLASS"
            ' Older PDB versions emit INT32/UINT32 for LONG/ULONG scalars in some builds
            Case "INT32" : Return "LONG"
            Case "UINT32" : Return "ULONG"
            Case Else : Return name
        End Select
    End Function


    Private Function ResolveTypeName(hProcess As IntPtr, modBase As ULong, typeId As UInteger,
                                     Optional depth As Integer = 0) As String
        If depth > 8 Then Return "?"
        Try
            Dim tag As UInteger = 0
            If Not SymGetTypeInfoUInt32(hProcess, modBase, typeId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_SYMTAG, tag) Then Return "?"

            Select Case CType(tag, SymTag)
                Case SymTag.BaseType
                    Dim bt As UInteger = 0
                    Dim length As ULong = 0
                    SymGetTypeInfoUInt32(hProcess, modBase, typeId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_BASETYPE, bt)
                    SymGetTypeInfoUInt64(hProcess, modBase, typeId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_LENGTH, length)
                    Return BaseTypeName(CType(bt, BasicType), length)

                Case SymTag.PointerType
                    Dim pointeeId As UInteger = 0
                    If SymGetTypeInfoUInt32(hProcess, modBase, typeId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_TYPE, pointeeId) Then
                        Return ResolveTypeName(hProcess, modBase, pointeeId, depth + 1) & "*"
                    End If
                    Return "PVOID"

                Case SymTag.ArrayType
                    Dim elemId As UInteger = 0
                    Dim arrLen As ULong = 0
                    SymGetTypeInfoUInt64(hProcess, modBase, typeId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_LENGTH, arrLen)
                    If SymGetTypeInfoUInt32(hProcess, modBase, typeId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_TYPE, elemId) Then
                        Return $"{ResolveTypeName(hProcess, modBase, elemId, depth + 1)}[{arrLen}]"
                    End If
                    Return "Array"

                Case SymTag.Typedef, SymTag.UDT
                    Return NormalizeTypeName(ReadSymName(hProcess, modBase, typeId, "struct"))

                Case SymTag.Enum
                    ' Return the enum's own type name.  NormalizeTypeName corrects PDB
                    ' artifacts like "PROCESSFOCLASS" → "PROCESSINFOCLASS".
                    Dim enumName = NormalizeTypeName(ReadSymName(hProcess, modBase, typeId, "enum"))
                    Return enumName

                Case SymTag.FunctionType
                    Return "FARPROC"

                Case Else
                    Dim name = NormalizeTypeName(ReadSymName(hProcess, modBase, typeId, Nothing))
                    Return If(Not String.IsNullOrEmpty(name), name, "?")
            End Select
        Catch
            Return "?"
        End Try
    End Function

    ' Reads TI_GET_SYMNAME for a type node, returns fallback on failure.
    Private Function ReadSymName(hProcess As IntPtr, modBase As ULong, typeId As UInteger,
                                  fallback As String) As String
        Dim pName As IntPtr = IntPtr.Zero
        Dim h = GCHandle.Alloc(pName, GCHandleType.Pinned)
        Try
            If SymGetTypeInfo(hProcess, modBase, typeId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_SYMNAME, h.AddrOfPinnedObject()) Then
                pName = CType(Marshal.ReadIntPtr(h.AddrOfPinnedObject()), IntPtr)
                If pName <> IntPtr.Zero Then
                    Dim name = Marshal.PtrToStringUni(pName)
                    Marshal.FreeCoTaskMem(pName)
                    If Not String.IsNullOrEmpty(name) Then Return name
                End If
            End If
        Finally
            h.Free()
        End Try
        Return fallback
    End Function

    ' ── ResolveTypeTree / ResolveUdtTree ───────────────────────────────────────
    ' Mirrors ResolveTypeName's recursive walk over SymTag, but instead of
    ' flattening everything down to a display string, builds the actual
    ' recursive shape (InjectDLL.NativeTypeNode): pointer chains keep their
    ' pointee, structs keep their member list (name + PDB offset + type),
    ' arrays keep their element type and length. This is the connective
    ' tissue between DbgHelp (which already has this shape) and
    ' InjectDLL.TryBuildGenericNestedSpec (which builds a real, packable
    ' field list from it) — see the "Generic struct-from-PDB engine" region
    ' in InjectDLL.vb for how this tree gets turned into bytes.
    '
    ' Depth-capped exactly like ResolveTypeName, both to bound pathological
    ' cases (a struct holding a pointer back to itself, e.g. LIST_ENTRY)
    ' and because nothing downstream needs to see further than a handful of
    ' levels deep to decide "is this a pointer to a struct".
    Public Function ResolveTypeTree(hProcess As IntPtr, modBase As ULong, typeId As UInteger,
                                     Optional depth As Integer = 0) As XExeAndXDll.NativeTypeNode
        If depth > 10 Then
            Return New XExeAndXDll.NativeTypeNode With {.Kind = XExeAndXDll.NativeNodeKind.Unknown, .TypeName = "?"}
        End If
        Try
            Dim tag As UInteger = 0
            If Not SymGetTypeInfoUInt32(hProcess, modBase, typeId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_SYMTAG, tag) Then
                Return New XExeAndXDll.NativeTypeNode With {.Kind = XExeAndXDll.NativeNodeKind.Unknown, .TypeName = "?"}
            End If

            Select Case CType(tag, SymTag)

                Case SymTag.BaseType
                    Dim bt As UInteger = 0
                    Dim length As ULong = 0
                    SymGetTypeInfoUInt32(hProcess, modBase, typeId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_BASETYPE, bt)
                    SymGetTypeInfoUInt64(hProcess, modBase, typeId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_LENGTH, length)
                    Return New XExeAndXDll.NativeTypeNode With {
                        .Kind = XExeAndXDll.NativeNodeKind.BaseScalar,
                        .TypeName = BaseTypeName(CType(bt, BasicType), length),
                        .Size = CInt(length)
                    }

                Case SymTag.PointerType
                    Dim pointeeId As UInteger = 0
                    Dim pointee As XExeAndXDll.NativeTypeNode = Nothing
                    If SymGetTypeInfoUInt32(hProcess, modBase, typeId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_TYPE, pointeeId) Then
                        pointee = ResolveTypeTree(hProcess, modBase, pointeeId, depth + 1)
                    End If
                    Dim pointeeName As String = If(pointee IsNot Nothing, pointee.TypeName, "VOID")
                    Return New XExeAndXDll.NativeTypeNode With {
                        .Kind = XExeAndXDll.NativeNodeKind.Pointer,
                        .TypeName = pointeeName & "*",
                        .Pointee = pointee
                    }

                Case SymTag.ArrayType
                    Dim elemId As UInteger = 0
                    Dim arrByteLen As ULong = 0
                    SymGetTypeInfoUInt64(hProcess, modBase, typeId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_LENGTH, arrByteLen)
                    Dim elem As XExeAndXDll.NativeTypeNode = Nothing
                    If SymGetTypeInfoUInt32(hProcess, modBase, typeId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_TYPE, elemId) Then
                        elem = ResolveTypeTree(hProcess, modBase, elemId, depth + 1)
                    End If
                    ' TI_GET_LENGTH on an array TYPE returns its TOTAL byte size,
                    ' not the element count — divide by the element's own size to
                    ' get the count the generic field builder actually needs.
                    Dim elemSize As Integer = If(elem IsNot Nothing AndAlso elem.Size > 0, elem.Size, 1)
                    Dim count As Integer = CInt(arrByteLen \ CULng(elemSize))
                    Return New XExeAndXDll.NativeTypeNode With {
                        .Kind = XExeAndXDll.NativeNodeKind.Array,
                        .TypeName = $"{If(elem IsNot Nothing, elem.TypeName, "?")}[{count}]",
                        .Size = CInt(arrByteLen),
                        .Pointee = elem,
                        .ArrayLength = count
                    }

                Case SymTag.UDT
                    Return ResolveUdtTree(hProcess, modBase, typeId, depth)

                Case SymTag.Typedef
                    ' A typedef just wraps another type-id — unwrap it transparently
                    ' so e.g. a typedef'd ULONG resolves identically whether the PDB
                    ' recorded it directly or via a chain of typedefs.
                    Dim underlyingId As UInteger = 0
                    If SymGetTypeInfoUInt32(hProcess, modBase, typeId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_TYPE, underlyingId) Then
                        Return ResolveTypeTree(hProcess, modBase, underlyingId, depth + 1)
                    End If
                    Return New XExeAndXDll.NativeTypeNode With {.Kind = XExeAndXDll.NativeNodeKind.Unknown, .TypeName = "?"}

                Case SymTag.Enum
                    Dim length As ULong = 0
                    SymGetTypeInfoUInt64(hProcess, modBase, typeId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_LENGTH, length)
                    ' Pack by the enum's real underlying width. The friendly enum
                    ' name (e.g. "PROCESSINFOCLASS") lives in the flattened
                    ' ResolveTypeName() string already — this TypeName is only
                    ' ever fed to GetNativeFieldLayout/SerializeScalarValue for
                    ' packing, so it needs to be a base scalar name those
                    ' functions actually recognise.
                    Dim baseName As String
                    Select Case length
                        Case 1UL : baseName = "INT8"
                        Case 2UL : baseName = "INT16"
                        Case 8UL : baseName = "INT64"
                        Case Else : baseName = "LONG"
                    End Select
                    Return New XExeAndXDll.NativeTypeNode With {
                        .Kind = XExeAndXDll.NativeNodeKind.Enum_,
                        .TypeName = baseName,
                        .Size = CInt(If(length > 0UL, length, 4UL))
                    }

                Case SymTag.FunctionType
                    Return New XExeAndXDll.NativeTypeNode With {
                        .Kind = XExeAndXDll.NativeNodeKind.FunctionPointer,
                        .TypeName = "FARPROC"
                    }

                Case Else
                    Return New XExeAndXDll.NativeTypeNode With {.Kind = XExeAndXDll.NativeNodeKind.Unknown, .TypeName = "?"}
            End Select
        Catch
            Return New XExeAndXDll.NativeTypeNode With {.Kind = XExeAndXDll.NativeNodeKind.Unknown, .TypeName = "?"}
        End Try
    End Function

    ' Walks a UDT (struct/class/union)'s members the same way ResolveTypeInfo
    ' already walks a function's parameters (TI_GET_CHILDRENCOUNT +
    ' TI_FINDCHILDREN over SymTag.Data children) — just pointed at the UDT's
    ' own type-index instead of a function's, and reading TI_GET_OFFSET per
    ' member since a struct member's position is what we actually need here.
    '
    ' Deliberately permissive on TI_GET_DATAKIND: rather than requiring an
    ' exact "this is DataIsMember" constant (the one place this codebase's
    ' existing comment for DataIsParam doesn't match Microsoft's published
    ' enum values, for reasons that aren't fully clear), this only excludes
    ' the two kinds that are documented and unambiguous — DataIsStaticMember
    ' (8) and DataIsConstant (9) — neither of which occupies per-instance
    ' storage and including them would corrupt the layout. Everything else
    ' tagged SymTag.Data under a UDT is, in practice, an instance field.
    Private Function ResolveUdtTree(hProcess As IntPtr, modBase As ULong, typeId As UInteger,
                                     depth As Integer) As XExeAndXDll.NativeTypeNode
        Dim node As New XExeAndXDll.NativeTypeNode With {
            .Kind = XExeAndXDll.NativeNodeKind.Struct,
            .TypeName = NormalizeTypeName(ReadSymName(hProcess, modBase, typeId, "struct")),
            .Members = New List(Of XExeAndXDll.NativeTypeMember)()
        }

        Dim length As ULong = 0
        SymGetTypeInfoUInt64(hProcess, modBase, typeId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_LENGTH, length)
        node.Size = CInt(length)

        ' UdtKind: 0 = struct, 1 = class, 2 = union. A union's members all
        ' share the same storage, which breaks the "fields laid out
        ' sequentially" assumption the generic builder relies on — flagged
        ' here, rejected by InjectDLL.BuildGenericZeroedSpec rather than
        ' silently mis-packed.
        Dim udtKind As UInteger = 0
        If SymGetTypeInfoUInt32(hProcess, modBase, typeId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_UDTKIND, udtKind) Then
            node.IsUnion = (udtKind = 2)
        End If

        Dim childCount As UInteger = 0
        If Not SymGetTypeInfoUInt32(hProcess, modBase, typeId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_CHILDRENCOUNT, childCount) Then
            Return node
        End If
        If childCount = 0 Then Return node

        Dim structSize As Integer = Marshal.SizeOf(Of TI_FINDCHILDREN_PARAMS)() + CInt(childCount) * 4
        Dim pChildren As IntPtr = Marshal.AllocHGlobal(structSize)
        Try
            Marshal.WriteInt32(pChildren, CInt(childCount))
            Marshal.WriteInt32(pChildren, 4, 0)

            If SymGetTypeInfo(hProcess, modBase, typeId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_FINDCHILDREN, pChildren) Then
                For i As Integer = 0 To CInt(childCount) - 1
                    Dim childId As UInteger = CUInt(Marshal.ReadInt32(pChildren, 8 + i * 4))

                    Dim childTag As UInteger = 0
                    SymGetTypeInfoUInt32(hProcess, modBase, childId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_SYMTAG, childTag)
                    If CType(childTag, SymTag) <> SymTag.Data Then Continue For

                    Dim dataKind As UInteger = 0
                    SymGetTypeInfoUInt32(hProcess, modBase, childId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_DATAKIND, dataKind)
                    If dataKind = 8UI OrElse dataKind = 9UI Then Continue For   ' static member / constant — no instance storage

                    ' A bitfield member reports a valid TI_GET_BITPOSITION; an
                    ' ordinary member's lookup fails. Flag it on the parent so
                    ' BuildGenericZeroedSpec refuses rather than packing it as a
                    ' full-width field and corrupting every offset after it.
                    Dim bitPos As UInteger = 0
                    If SymGetTypeInfoUInt32(hProcess, modBase, childId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_BITPOSITION, bitPos) Then
                        node.HasBitfields = True
                    End If

                    Dim memberName As String = ReadSymName(hProcess, modBase, childId, Nothing)
                    If String.IsNullOrEmpty(memberName) Then memberName = $"field{i}"

                    Dim memberOffset As UInteger = 0
                    SymGetTypeInfoUInt32(hProcess, modBase, childId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_OFFSET, memberOffset)

                    Dim memberTypeId As UInteger = 0
                    Dim memberType As XExeAndXDll.NativeTypeNode = Nothing
                    If SymGetTypeInfoUInt32(hProcess, modBase, childId, IMAGEHLP_SYMBOL_TYPE_INFO.TI_GET_TYPE, memberTypeId) Then
                        memberType = ResolveTypeTree(hProcess, modBase, memberTypeId, depth + 1)
                    End If
                    If memberType Is Nothing Then
                        memberType = New XExeAndXDll.NativeTypeNode With {.Kind = XExeAndXDll.NativeNodeKind.Unknown, .TypeName = "?"}
                    End If

                    node.Members.Add(New XExeAndXDll.NativeTypeMember With {
                        .Name = memberName,
                        .Offset = CInt(memberOffset),
                        .Type = memberType
                    })
                Next
            End If
        Finally
            Marshal.FreeHGlobal(pChildren)
        End Try

        Return node
    End Function

    ' ── BaseTypeName / CallingConventionName ───────────────────────────────────

    Private Function BaseTypeName(bt As BasicType, length As ULong) As String
        Select Case bt
            Case BasicType.btVoid : Return "VOID"
            Case BasicType.btChar : Return "CHAR"
            Case BasicType.btWChar : Return "WCHAR"
            Case BasicType.btBool : Return "BOOL"
            Case BasicType.btFloat : Return If(length = 4, "FLOAT", "DOUBLE")
            Case BasicType.btHresult : Return "HRESULT"
            Case BasicType.btInt
                Select Case length
                    Case 1 : Return "INT8"
                    Case 2 : Return "INT16"
                    Case 4 : Return "INT32"
                    Case 8 : Return "INT64"
                    Case Else : Return "INT"
                End Select
            Case BasicType.btUInt
                Select Case length
                    Case 1 : Return "UINT8"
                    Case 2 : Return "UINT16"
                    Case 4 : Return "UINT32"
                    Case 8 : Return "UINT64"
                    Case Else : Return "UINT"
                End Select
            Case BasicType.btLong : Return If(length = 8, "INT64", "LONG")
            Case BasicType.btULong : Return If(length = 8, "UINT64", "ULONG")
            Case BasicType.btBSTR : Return "BSTR"
            Case BasicType.btVariant : Return "VARIANT"
            Case Else : Return $"BASE_{bt}"
        End Select
    End Function

    Private Function CallingConventionName(cv As UInteger) As String
        Select Case cv
            Case 0 : Return ""
            Case 1 : Return "__cdecl"
            Case 2 : Return "__fastcall"
            Case 3 : Return "__pascal"
            Case 4 : Return "__stdcall"
            Case 5 : Return "__thiscall"
            Case 7 : Return "__clrcall"
            Case Else : Return ""
        End Select
    End Function

    ' ── SymGetTypeInfo typed helpers ───────────────────────────────────────────
    ' Use a pre-allocated 8-byte HGlobal buffer instead of GCHandle.Alloc per call.

    Private Function SymGetTypeInfoUInt32(hProcess As IntPtr, modBase As ULong, typeId As UInteger,
                                          gType As IMAGEHLP_SYMBOL_TYPE_INFO, ByRef result As UInteger) As Boolean
        Dim buf = GetTypeInfoBuf()
        Marshal.WriteInt64(buf, 0)   ' zero both halves
        Dim ok = SymGetTypeInfo(hProcess, modBase, typeId, gType, buf)
        result = CUInt(Marshal.ReadInt32(buf))
        Return ok
    End Function

    Private Function SymGetTypeInfoUInt64(hProcess As IntPtr, modBase As ULong, typeId As UInteger,
                                          gType As IMAGEHLP_SYMBOL_TYPE_INFO, ByRef result As ULong) As Boolean
        Dim buf = GetTypeInfoBuf()
        Marshal.WriteInt64(buf, 0)
        Dim ok = SymGetTypeInfo(hProcess, modBase, typeId, gType, buf)
        result = CULng(Marshal.ReadInt64(buf))
        Return ok
    End Function

    ' ── Path discovery (called once, results cached in module-level fields) ────
    ' Search order for every locator:
    '   1. settings.json override (only when the path exists — stale entries
    '      silently fall through so they never break auto-discovery).
    '   2. Auto-discovery (registry for the SDK, well-known scan for phnt).

    ' Kit-root candidates for the Windows 10/11 SDK. Consults the registry
    ' first (SDK installer writes KitsRoot10 there regardless of where the
    ' user chose to install) so non-default install locations Just Work,
    ' then falls back to the Program Files hard-codes for the rare case
    ' where the registry entry is missing or unreadable.
    Private Iterator Function GetSdkKitRootIncludeDirs() As IEnumerable(Of String)
        Dim regRoot = AppSettings.GetKitsRoot10FromRegistry()
        If Not String.IsNullOrEmpty(regRoot) Then
            Yield Path.Combine(regRoot, "Include")
        End If
        Yield "C:\Program Files (x86)\Windows Kits\10\Include"
        Yield "C:\Program Files\Windows Kits\10\Include"
    End Function

    Private Function FindWindowsSdkIncludePath() As String
        Dim ovr = AppSettings.SdkIncludeOverride
        If Not String.IsNullOrEmpty(ovr) AndAlso File.Exists(Path.Combine(ovr, "um\winternl.h")) Then
            Return ovr
        End If

        For Each root In GetSdkKitRootIncludeDirs()
            If Not Directory.Exists(root) Then Continue For
            Dim versions = Directory.GetDirectories(root).
                           Where(Function(d) File.Exists(Path.Combine(d, "um\winternl.h"))).
                           OrderByDescending(Function(d) d).
                           ToArray()
            If versions.Length > 0 Then Return versions(0)
        Next
        Return Nothing
    End Function

    ' Returns the Include\<version> folder that CONTAINS a valid ucrt\
    ' sub-directory (stddef.h, stdio.h, string.h, math.h, etc.). These are
    ' distinct from the um\ Win32 API headers — msvcrt.dll and ucrtbase.dll
    ' functions are declared here.
    Private Function FindWindowsSdkUcrtPath() As String
        Dim ovr = AppSettings.SdkUcrtOverride
        If Not String.IsNullOrEmpty(ovr) AndAlso File.Exists(Path.Combine(ovr, "ucrt\stdio.h")) Then
            Return ovr
        End If

        For Each root In GetSdkKitRootIncludeDirs()
            If Not Directory.Exists(root) Then Continue For
            Dim versions = Directory.GetDirectories(root).
                           Where(Function(d) File.Exists(Path.Combine(d, "ucrt\stdio.h"))).
                           OrderByDescending(Function(d) d).
                           ToArray()
            If versions.Length > 0 Then Return versions(0)
        Next
        Return Nothing
    End Function

    Private Function FindPhntPath(extraDirs As List(Of String)) As String
        Dim sentinels As String() = {"ntnative.h", "phnt.h", "ntapi.h", "ntrtl.h"}

        ' Explicit override wins, but still validated: has to actually contain
        ' one of the sentinel headers to be treated as a phnt root.
        Dim ovr = AppSettings.PhntOverride
        If Not String.IsNullOrEmpty(ovr) AndAlso
           sentinels.Any(Function(s) File.Exists(Path.Combine(ovr, s))) Then
            Return ovr
        End If

        Dim candidates As New List(Of String)

        ' Includes\phnt\ is the canonical bundled location — check it first.
        Dim inc = IncludesDir
        If Not String.IsNullOrEmpty(inc) Then
            candidates.Add(Path.Combine(inc, "phnt"))   ' Includes\phnt\
            candidates.Add(inc)                           ' headers placed directly in Includes\
        End If

        If extraDirs IsNot Nothing Then candidates.AddRange(extraDirs)

        Dim exeDir = Path.GetDirectoryName(System.Reflection.Assembly.GetEntryAssembly()?.Location)
        If exeDir IsNot Nothing Then
            candidates.Add(Path.Combine(exeDir, "phnt"))
            candidates.Add(Path.Combine(exeDir, "..", "phnt"))
            candidates.Add(Path.Combine(exeDir, "include", "phnt"))
            candidates.Add(exeDir)
        End If

        Dim userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
        For Each subPath In {"phnt", "source\phnt", "dev\phnt", "repos\phnt",
                             "github\phnt", "Projects\phnt", "tools\phnt", "source\repos\phnt"}
            candidates.Add(Path.Combine(userProfile, subPath))
        Next

        For Each root In {"C:\phnt", "C:\tools\phnt", "C:\dev\phnt",
                          "C:\source\phnt", "D:\phnt", "D:\tools\phnt"}
            candidates.Add(root)
        Next

        For Each pf In {Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)}
            If pf IsNot Nothing Then candidates.Add(Path.Combine(pf, "phnt"))
        Next

        For Each candidate In candidates
            If String.IsNullOrEmpty(candidate) OrElse Not Directory.Exists(candidate) Then Continue For
            If sentinels.Any(Function(s) File.Exists(Path.Combine(candidate, s))) Then Return candidate
        Next
        Return Nothing
    End Function

    ' ── Header file lists ──────────────────────────────────────────────────────

    Private ReadOnly SdkUmHeaderFiles As String() = {
        "um\winternl.h", "um\winbase.h", "um\memoryapi.h", "um\processthreadsapi.h",
        "um\handleapi.h", "um\synchapi.h", "um\threadpoolapiset.h", "um\fibersapi.h",
        "um\jobapi.h", "um\jobapi2.h", "um\processtopologyapi.h", "um\realtimeapiset.h",
        "um\interlockedapi.h", "um\wow64apiset.h", "um\systemtopologyapi.h", "um\fileapi.h",
        "um\ioapiset.h", "um\namedpipeapi.h", "um\mailslotapi.h", "um\winioctl.h",
        "um\fileextd.h", "um\libloaderapi.h", "um\libloaderapi2.h", "um\heapapi.h",
        "um\securitybaseapi.h", "um\securityappcontainer.h", "um\ntsecapi.h", "um\sddl.h",
        "um\aclapi.h", "um\accctrl.h", "um\wincred.h", "um\wintrust.h", "um\softpub.h",
        "um\mscat.h", "um\wincrypt.h", "um\bcrypt.h", "um\ncrypt.h", "um\dpapi.h",
        "um\winreg.h", "um\winsvc.h", "um\winuser.h", "um\commctrl.h", "um\commdlg.h",
        "um\shellapi.h", "um\shlwapi.h", "um\shlobj.h", "um\shlobj_core.h", "um\shobjidl.h",
        "um\shobjidl_core.h", "um\knownfolders.h", "um\propkey.h", "um\propvarutil.h",
        "um\propsys.h", "um\uxtheme.h", "um\dwmapi.h", "um\magnification.h", "um\wingdi.h",
        "um\winspool.h", "um\winsock2.h", "um\ws2tcpip.h", "um\ws2spi.h", "um\mswsock.h",
        "um\iphlpapi.h", "um\icmpapi.h", "um\netioapi.h", "um\winnls.h", "um\windns.h",
        "um\winhttp.h", "um\wininet.h", "um\urlmon.h", "um\rpc.h", "um\rpcdce.h",
        "um\rpcndr.h", "um\objbase.h", "um\combaseapi.h", "um\ole2.h", "um\oleauto.h",
        "um\oaidl.h", "um\ocidl.h", "um\unknwnbase.h", "um\servprov.h", "um\objidl.h",
        "um\errhandlingapi.h", "um\debugapi.h", "um\dbghelp.h", "um\psapi.h", "um\tlhelp32.h",
        "um\sysinfoapi.h", "um\timezoneapi.h", "um\datetimeapi.h", "um\powerbase.h",
        "um\powrprof.h", "um\winnt.h", "um\evntrace.h", "um\evntprov.h", "um\evntcons.h",
        "um\tdh.h", "um\pdh.h", "um\wbemcli.h", "um\wbemprov.h", "um\wmistr.h",
        "um\processsnapshot.h", "um\appmodel.h", "um\dde.h", "um\ddeml.h", "um\oleacc.h",
        "um\lmaccess.h", "um\lmapibuf.h", "um\lmserver.h", "um\lmshare.h", "um\lmwksta.h",
        "um\wtsapi32.h", "um\userenv.h", "um\setupapi.h", "um\cfgmgr32.h", "um\hidsdi.h",
        "um\hidpi.h", "um\mmsystem.h", "um\mmiscapi.h", "um\audioclient.h",
        "um\endpointvolume.h", "um\mmdeviceapi.h", "um\xinput.h", "um\virtdisk.h",
        "um\ntddscsi.h", "um\ntddstor.h", "um\werapi.h", "um\lzexpand.h", "um\compressapi.h",
        "um\restartmanager.h", "um\pathcch.h", "um\strsafe.h", "um\intsafe.h"
    }

    Private ReadOnly SdkKmHeaderFiles As String() = {
        "km\ntddk.h", "km\ntifs.h", "km\wdm.h", "km\wdmsec.h", "km\aux_klib.h",
        "km\wmilib.h", "km\storport.h", "km\scsi.h", "km\srb.h", "km\ndis.h",
        "km\fwpsk.h", "km\fltKernel.h", "km\ntstrsafe.h", "km\ntintsafe.h",
        "km\miniport.h", "km\hal.h", "km\hdaudio.h", "km\portcls.h", "km\ks.h",
        "km\ksmedia.h", "km\video.h"
    }

    ' UCRT headers — covers msvcrt.dll, ucrtbase.dll, api-ms-win-crt-*.dll exports.
    ' Paths are relative to the SDK version root (same parent as um\ and km\).
    Private ReadOnly SdkUcrtHeaderFiles As String() = {
        "ucrt\stdio.h", "ucrt\stdlib.h", "ucrt\string.h", "ucrt\wchar.h",
        "ucrt\math.h", "ucrt\time.h", "ucrt\locale.h", "ucrt\setjmp.h",
        "ucrt\signal.h", "ucrt\assert.h", "ucrt\ctype.h", "ucrt\wctype.h",
        "ucrt\errno.h", "ucrt\float.h", "ucrt\io.h", "ucrt\fcntl.h",
        "ucrt\sys\stat.h", "ucrt\sys\types.h", "ucrt\direct.h", "ucrt\process.h",
        "ucrt\malloc.h", "ucrt\memory.h", "ucrt\search.h", "ucrt\stddef.h",
        "ucrt\mbstring.h", "ucrt\mbctype.h", "ucrt\corecrt_io.h",
        "ucrt\corecrt_wstdio.h", "ucrt\corecrt_wstring.h", "ucrt\corecrt_math.h",
        "ucrt\corecrt_share.h", "ucrt\corecrt_wtime.h", "ucrt\corecrt_wctype.h",
        "ucrt\corecrt_wdirect.h", "ucrt\corecrt_wprocess.h", "ucrt\fpieee.h",
        "ucrt\intrin.h"
    }

    Private ReadOnly PhntHeaderFiles As String() = {
        "ntnative.h", "phnt.h", "phnt_ntdef.h", "phnt_windows.h", "ntapi.h",
        "ntexapi.h", "ntrtl.h", "ntldr.h", "ntalpc.h", "ntdbg.h", "ntkeapi.h",
        "ntlsa.h", "ntmmapi.h", "ntobapi.h", "ntpsapi.h", "ntregapi.h", "ntseapi.h",
        "ntwow64.h", "ntimage.h", "ntioapi.h", "ntpfapi.h", "ntpnpapi.h", "ntpoapi.h",
        "ntsam.h", "ntsmss.h", "nttmapi.h", "ntxcapi.h", "ntzwapi.h", "ntgdi.h",
        "ntuser.h", "subprocesstag.h"
    }

    ' ── ParseSdkHeaders ────────────────────────────────────────────────────────
    Private Function ParseSdkHeaders(sdkIncludePath As String,
                                     ucrtIncludePath As String,
                                     phntPath As String,
                                     extraDirs As List(Of String),
                                     debugAction As Action(Of String)) As ConcurrentDictionary(Of String, ResolvedFunction)

        ' ConcurrentDictionary so parseFile can run in parallel across
        ' cores.  Semantics preserved: macros use TryAdd (first wins,
        ' won't overwrite a real declaration parsed from another file);
        ' declarations use the indexer (last-writer wins, but the content
        ' is nearly always identical when the same name is declared in
        ' multiple headers).
        Dim cache As New ConcurrentDictionary(Of String, ResolvedFunction)(StringComparer.OrdinalIgnoreCase)

        Dim noisePrefixes As String() = {
                        "WINBASEAPI", "WINADVAPI", "WINUSERAPI",
                        "NTSYSAPI", "NTSYSCALLAPI", "NTKERNELAPI",
                        "NTHALAPI", "DECLSPEC_NOINLINE", "DECLSPEC_NORETURN",
                        "FORCEINLINE", "__forceinline", "__inline", "inline",
                        "static", "extern", "EXTERN_C", "__kernel_entry", "NTAPI_COLD",
                        "_Must_inspect_result_", "_Success_", "_Check_return_", "NTSYSCALLAPI"
                        }
        Dim totalParsed As Integer = 0
        Dim totalFiles As Integer = 0

        Dim parseFile As Action(Of String) =
            Sub(fullPath As String)
                If Not File.Exists(fullPath) Then Return
                Interlocked.Increment(totalFiles)
                Try
                    Dim text = File.ReadAllText(fullPath)

                    ' ── Pass A: harvest function-like #define macros ───────────────
                    ' Must run on the RAW text before comments/preprocessor lines are
                    ' stripped, because those steps would remove the #define lines
                    ' that contain the macro exports we want (e.g. RtlCopyMemory).
                    ' We only add a macro entry when no real declaration for that name
                    ' already exists in the cache, so a proper prototype always wins.
                    For Each mm As System.Text.RegularExpressions.Match In _rxMacro.Matches(text)
                        Dim macroName = mm.Groups("n").Value.Trim()
                        If macroName.Length < 3 Then Continue For
                        ' Skip obvious non-function macros: ALL_CAPS with no lowercase
                        ' (e.g. TRUE, FALSE, NULL, ERROR_SUCCESS) and known type-alias macros.
                        If macroName = macroName.ToUpperInvariant() AndAlso
                                       Not macroName.StartsWith("Rtl") AndAlso
                                       Not macroName.StartsWith("Nt") AndAlso
                                       Not macroName.StartsWith("Zw") AndAlso
                                       Not (macroName.Length > 1 AndAlso macroName(0) = "_"c AndAlso Char.IsLower(macroName(1))) Then Continue For
                        If cache.ContainsKey(macroName) Then Continue For

                        Dim rawParams = mm.Groups("params").Value.Trim()
                        Dim macroFunc As New ResolvedFunction()
                        macroFunc.Name = macroName
                        macroFunc.ReturnType = "?"        ' macros carry no return-type info
                        macroFunc.CallingConvention = ""
                        ' Build synthetic parameters from the macro parameter name list.
                        ' We only have names, not types, so mark each type as "?".
                        If Not String.IsNullOrWhiteSpace(rawParams) AndAlso
                           rawParams <> "VOID" AndAlso rawParams <> "void" Then
                            Dim paramNames = rawParams.Split(","c)
                            For idx As Integer = 0 To paramNames.Length - 1
                                Dim pn = paramNames(idx).Trim()
                                If String.IsNullOrWhiteSpace(pn) OrElse pn = "..." Then Continue For
                                Dim mp As New ResolvedParameter()
                                mp.Ordinal = idx
                                mp.Name = pn
                                mp.TypeName = "?"
                                macroFunc.Parameters.Add(mp)
                            Next
                        End If
                        ' TryAdd instead of indexer: first macro wins, and a
                        ' real declaration from Pass B (below) or from any
                        ' other file overwrites via cache(...) = func.
                        If cache.TryAdd(macroName, macroFunc) Then
                            Interlocked.Increment(totalParsed)
                        End If
                    Next

                    ' ── Pass B: function declarations ──────────────────────────────
                    ' Strip comments, preprocessor directives, collapse whitespace —
                    ' all using pre-compiled module-level regexes
                    text = _rxLineComment.Replace(text, "")
                    text = _rxBlockComment.Replace(text, " ")
                    text = _rxPrepro.Replace(text, "")
                    text = _rxWhitespace.Replace(text, " ")

                    For Each m As System.Text.RegularExpressions.Match In _rxDecl.Matches(text)
                        Dim funcName = m.Groups("n").Value.Trim()
                        If funcName.Length < 3 Then Continue For
                        If funcName = "VOID" OrElse funcName = "BOOLEAN" OrElse
                           funcName = "NTSTATUS" OrElse funcName = "ULONG" Then Continue For

                        Dim retRaw = m.Groups("ret").Value.Trim()
                        Dim cc = m.Groups("cc").Value.Trim()
                        Dim paramsRaw = m.Groups("params").Value.Trim()

                        ' Strip noise prefixes from return type
                        Dim changed = True
                        While changed
                            changed = False
                            For Each noise In noisePrefixes
                                If retRaw.StartsWith(noise & " ", StringComparison.OrdinalIgnoreCase) Then
                                    retRaw = retRaw.Substring(noise.Length).Trim()
                                    changed = True
                                End If
                                If retRaw.StartsWith(noise & "(", StringComparison.OrdinalIgnoreCase) Then
                                    Dim closeIdx = retRaw.IndexOf(")")
                                    If closeIdx > 0 Then
                                        retRaw = retRaw.Substring(closeIdx + 1).Trim()
                                        changed = True
                                    End If
                                End If
                            Next
                        End While

                        If String.IsNullOrWhiteSpace(retRaw) Then Continue For

                        Dim callingConv As String = ""
                        Select Case cc.ToUpperInvariant()
                            Case "WINAPI", "APIENTRY", "STDAPICALLTYPE",
                                 "NTAPI", "NTAPIAPI", "WSAAPI", "PASCAL"
                                callingConv = "__stdcall"
                            Case "__CDECL", "CDECL", "_CDECL" : callingConv = "__cdecl"
                            Case "__STDCALL", "_STDCALL" : callingConv = "__stdcall"
                            Case "__FASTCALL" : callingConv = "__fastcall"
                            Case "__THISCALL" : callingConv = "__thiscall"
                        End Select

                        Dim func As New ResolvedFunction()
                        func.Name = funcName
                        func.ReturnType = retRaw
                        func.CallingConvention = callingConv
                        If paramsRaw <> "VOID" AndAlso paramsRaw <> "void" AndAlso
                           Not String.IsNullOrWhiteSpace(paramsRaw) Then
                            func.Parameters = ParseHeaderParams(paramsRaw)
                        End If

                        cache(funcName) = func   ' ConcurrentDictionary indexer is atomic
                        Interlocked.Increment(totalParsed)
                    Next
                Catch ex As Exception
                    AppUtils.DebugLog("Headers", $"  parse warning ({Path.GetFileName(fullPath)}): {ex.Message}", debugAction)
                End Try
            End Sub

        ' Enumerate every header path up-front, then parseFile in parallel
        ' across cores.  Previously the four batches ran serially on a single
        ' thread, which dominated the startup CPU trace (~11% of the whole
        ' capture spent inside the regex engine).  Order across batches is
        ' preserved in the logs — actual parse order is nondeterministic
        ' but the cache semantics tolerate it (macro TryAdd + declaration
        ' last-writer-wins).
        Dim allFiles As New List(Of String)()

        If sdkIncludePath IsNot Nothing Then
            AppUtils.DebugLog("Headers", "Scanning Windows SDK um\ headers...", debugAction)
            For Each relPath In SdkUmHeaderFiles
                allFiles.Add(Path.Combine(sdkIncludePath, relPath))
            Next

            Dim kmPath = Path.Combine(sdkIncludePath, "km\ntddk.h")
            If File.Exists(kmPath) Then
                AppUtils.DebugLog("Headers", "Scanning Windows SDK km\ (WDK) headers...", debugAction)
                For Each relPath In SdkKmHeaderFiles
                    allFiles.Add(Path.Combine(sdkIncludePath, relPath))
                Next
            End If
        End If

        ' ── UCRT headers (stdio.h, stdlib.h, string.h, etc.) ──────────────────
        ' These cover msvcrt.dll / ucrtbase.dll / api-ms-win-crt-*.dll exports.
        ' They live in ucrt\ which is a sibling of um\ under the SDK version dir,
        ' so ucrtIncludePath points to the same version root as sdkIncludePath.
        If ucrtIncludePath IsNot Nothing Then
            AppUtils.DebugLog("Headers", "Scanning Windows SDK ucrt\ headers (CRT functions)...", debugAction)
            For Each relPath In SdkUcrtHeaderFiles
                allFiles.Add(Path.Combine(ucrtIncludePath, relPath))
            Next
        End If

        If phntPath IsNot Nothing Then
            AppUtils.DebugLog("Headers", $"phnt found at: {phntPath}", debugAction)
            For Each fileName In PhntHeaderFiles
                allFiles.Add(Path.Combine(phntPath, fileName))
            Next
            For Each hFile In Directory.GetFiles(phntPath, "nt*.h")
                Dim fn = Path.GetFileName(hFile)
                If Not PhntHeaderFiles.Any(Function(n) n.Equals(fn, StringComparison.OrdinalIgnoreCase)) Then
                    allFiles.Add(hFile)
                End If
            Next
        Else
            AppUtils.DebugLog("Headers", "phnt not found — install from https://github.com/winsiderss/phnt", debugAction)
        End If

        If extraDirs IsNot Nothing Then
            For Each extraDir In extraDirs
                If phntPath IsNot Nothing AndAlso extraDir.Equals(phntPath, StringComparison.OrdinalIgnoreCase) Then Continue For
                AppUtils.DebugLog("Headers", $"Scanning extra directory: {extraDir}", debugAction)
                For Each hFile In Directory.GetFiles(extraDir, "*.h")
                    allFiles.Add(hFile)
                Next
            Next
        End If

        ' Fan out.  Degree-of-parallelism defaults to ProcessorCount which
        ' is what we want — regex work is CPU-bound, and headers already
        ' sit in the OS file cache after the first pass so File.ReadAllText
        ' rarely blocks on I/O in practice.
        Parallel.ForEach(allFiles, Sub(p) parseFile(p))

        AppUtils.DebugLog("Headers", $"Parsed {totalFiles} header file(s), {cache.Count} unique signatures indexed", debugAction)
        Return cache
    End Function

    ' ── ParseHeaderParams ──────────────────────────────────────────────────────
    Private Function ParseHeaderParams(paramsRaw As String) As List(Of ResolvedParameter)
        Dim result As New List(Of ResolvedParameter)
        If String.IsNullOrWhiteSpace(paramsRaw) Then Return result

        ' Split on commas respecting nested parens
        Dim parts As New List(Of String)
        Dim depth As Integer = 0
        Dim cur As New System.Text.StringBuilder()
        For Each ch As Char In paramsRaw
            Select Case ch
                Case "("c : depth += 1 : cur.Append(ch)
                Case ")"c : depth -= 1 : cur.Append(ch)
                Case ","c
                    If depth = 0 Then
                        parts.Add(cur.ToString().Trim())
                        cur.Clear()
                    Else
                        cur.Append(ch)
                    End If
                Case Else : cur.Append(ch)
            End Select
        Next
        If cur.Length > 0 Then parts.Add(cur.ToString().Trim())

        For ordinal As Integer = 0 To parts.Count - 1
            Dim part = parts(ordinal).Trim()
            If String.IsNullOrWhiteSpace(part) OrElse part = "..." Then Continue For

            ' Strip all SAL annotations in a single compiled regex pass
            part = _rxSal.Replace(part, "").Trim()
            If String.IsNullOrWhiteSpace(part) Then Continue For

            Dim param As New ResolvedParameter()
            param.Ordinal = ordinal

            If part.ToLower() = "void" Then
                param.TypeName = "VOID" : param.Name = "" : result.Add(param) : Continue For
            End If

            Dim tokens = part.Split(New Char() {" "c}, StringSplitOptions.RemoveEmptyEntries)
            If tokens.Length = 0 Then Continue For

            If tokens.Length = 1 Then
                param.TypeName = tokens(0) : param.Name = $"param{ordinal}"
            Else
                Dim lastName = tokens(tokens.Length - 1)
                Dim leadingStars = lastName.Length - lastName.TrimStart("*"c).Length
                Dim cleanName = lastName.TrimStart("*"c)

                ' If the last token is purely pointer stars (e.g. the parameter was
                ' written as "LPWSTR * lpOut" and split into ["LPWSTR", "*", "lpOut"]),
                ' or is otherwise not a valid identifier, treat the whole token list as
                ' the type and synthesise a name.  This prevents the star(s) from being
                ' silently consumed as the parameter name and the extra indirection lost.
                Dim lastIsIdentifier = cleanName.Length > 0 AndAlso
                                       (Char.IsLetter(cleanName(0)) OrElse cleanName(0) = "_"c)
                If Not lastIsIdentifier Then
                    ' Last token is not a name — all tokens are part of the type.
                    param.TypeName = String.Join(" ", tokens).Trim()
                    param.Name = $"param{ordinal}"
                Else
                    ' Strip any trailing array-size suffix (e.g. "szName[256]" → "szName")
                    Dim bracketIdx = cleanName.IndexOf("["c)
                    If bracketIdx > 0 Then cleanName = cleanName.Substring(0, bracketIdx)
                    param.Name = cleanName
                    param.TypeName = (String.Join(" ", tokens.Take(tokens.Length - 1)) &
                                      New String("*"c, leadingStars)).Trim()
                End If
            End If

            If String.IsNullOrWhiteSpace(param.TypeName) Then param.TypeName = "?"
            result.Add(param)
        Next
        Return result
    End Function

    ' ==========================================================================
    ' ParsePhntStructSizes: extract struct sizeof() from phnt / SDK headers
    ' ==========================================================================
    '
    ' Walks every phnt header file (and any extra header directories) and parses
    ' typedef struct { field; field; ... } NAME definitions.  For each struct it
    ' computes sizeof() by summing field sizes and applying natural-alignment
    ' padding, using the same GetNativeFieldLayout logic already used for packing.
    '
    ' Results are returned as (X64, X86) pairs because ULONG_PTR / pointer fields
    ' differ in width.  The dictionary is keyed by the outermost typedef name
    ' (e.g. "PROCESS_BASIC_INFORMATION") as well as the inner tag name
    ' ("_PROCESS_BASIC_INFORMATION") so both lookup styles hit.
    '
    ' This function runs once at EnsureCaches time.  Its results are stored in
    ' _phntStructSizeCache and consulted by GetStructSize before DbgHelp.
    Private Function ParsePhntStructSizes(
            phntPath As String,
            extraDirs As List(Of String),
            debugAction As Action(Of String),
            Optional ByRef memberCache As Dictionary(Of String, XExeAndXDll.NativeTypeNode) = Nothing
    ) As Dictionary(Of String, (X64 As Integer, X86 As Integer))

        Dim result As New Dictionary(Of String, (X64 As Integer, X86 As Integer))(StringComparer.OrdinalIgnoreCase)
        Dim members As New Dictionary(Of String, XExeAndXDll.NativeTypeNode)(StringComparer.OrdinalIgnoreCase)

        ' Regexes for struct parsing -- compiled once per call (this runs once per process).
        ' Pattern: typedef struct [_TAG] { ... } NAME [, *PNAME] ;
        ' We capture the brace body and the trailing typedef name(s).
        Dim ro = System.Text.RegularExpressions.RegexOptions.Singleline
        Dim rxStruct As New System.Text.RegularExpressions.Regex(
            "typedef\s+struct\s*(?:_\w+\s*)?\{(?<body>[^{}]*(?:\{[^{}]*\}[^{}]*)*)\}\s*(?<names>[^;]+);", ro)
        Dim rxField As New System.Text.RegularExpressions.Regex(
            "(?<type>(?:(?:unsigned|signed|const|volatile|struct|union|enum)\s+)*[A-Za-z_]\w*(?:\s*\*+)?)\s+(?<name>[A-Za-z_]\w*)(?:\s*\[\s*(?<arr>\d+)\s*\])?\s*;",
            System.Text.RegularExpressions.RegexOptions.None)

        ' Helper: compute (x64size, x86size, members) for a struct body text.
        ' Uses the same alignment rules as PackStructLocalWithPointers. The
        ' member list is a side effect of the SAME field-by-field walk that
        ' already computes the size — capturing names alongside it is new,
        ' the offset/alignment work itself isn't.
        Dim computeSize As Func(Of String, (Integer, Integer, List(Of XExeAndXDll.NativeTypeMember))) =
            Function(body As String) As (Integer, Integer, List(Of XExeAndXDll.NativeTypeMember))
                Dim off64 As Integer = 0
                Dim off32 As Integer = 0
                Dim fieldMembers As New List(Of XExeAndXDll.NativeTypeMember)()
                For Each fm As System.Text.RegularExpressions.Match In rxField.Matches(body)
                    Dim rawType = fm.Groups("type").Value.Trim()
                    Dim fieldName = fm.Groups("name").Value.Trim()
                    Dim arrTxt = fm.Groups("arr").Value.Trim()
                    Dim arrMul As Integer = If(arrTxt.Length > 0, Math.Max(1, CInt(arrTxt)), 1)

                    ' Strip leading qualifiers that GetNativeFieldLayout doesn't handle
                    For Each q In {"const ", "volatile ", "unsigned ", "signed "}
                        If rawType.StartsWith(q, StringComparison.OrdinalIgnoreCase) Then
                            rawType = rawType.Substring(q.Length).TrimStart()
                        End If
                    Next

                    Dim lay64 = XExeAndXDll.GetNativeFieldLayout(rawType, 8)
                    Dim lay32 = XExeAndXDll.GetNativeFieldLayout(rawType, 4)

                    ' Skip fields whose type wasn't recognised (avoid corrupting the sum)
                    If lay64.DisplayType.StartsWith("unknown/fallback:", StringComparison.OrdinalIgnoreCase) Then Continue For
                    If lay64.Size = 0 Then Continue For

                    ' Align then advance cursor
                    Dim al64 = Math.Max(1, lay64.Alignment)
                    Dim al32 = Math.Max(1, lay32.Alignment)
                    off64 = ((off64 + al64 - 1) \ al64) * al64
                    off32 = ((off32 + al32 - 1) \ al32) * al32

                    ' Record the member at its starting offset, before advancing
                    ' past it — name is all SnippetTemplateBuilder's member-hint
                    ' comment actually reads today, so the field's own Type node
                    ' only needs to be non-Unknown, not deeply accurate. A
                    ' trailing "*" on the (already-stripped) type token is the
                    ' same pointer signal IsPointerKind itself looks for.
                    Dim isFieldPtr = rawType.TrimEnd().EndsWith("*")
                    fieldMembers.Add(New XExeAndXDll.NativeTypeMember With {
                        .Name = If(arrMul > 1, $"{fieldName}[{arrMul}]", fieldName),
                        .Offset = off64,
                        .Type = New XExeAndXDll.NativeTypeNode With {
                            .Kind = If(isFieldPtr, XExeAndXDll.NativeNodeKind.Pointer, XExeAndXDll.NativeNodeKind.BaseScalar),
                            .TypeName = rawType,
                            .Size = lay64.Size
                        }
                    })

                    off64 += lay64.Size * arrMul
                    off32 += lay32.Size * arrMul
                Next

                ' Pad to struct alignment (max field alignment)
                Return (off64, off32, fieldMembers)
            End Function

        ' Helper: parse one header file and add entries to result.
        Dim parseFile As Action(Of String) =
            Sub(fullPath As String)
                If Not File.Exists(fullPath) Then Return
                Try
                    Dim text = File.ReadAllText(fullPath)
                    ' Strip line and block comments before parsing
                    text = System.Text.RegularExpressions.Regex.Replace(text, "//[^
]*", "")
                    text = System.Text.RegularExpressions.Regex.Replace(text, "/\*.*?\*/", " ",
                               System.Text.RegularExpressions.RegexOptions.Singleline)

                    For Each m As System.Text.RegularExpressions.Match In rxStruct.Matches(text)
                        Dim body = m.Groups("body").Value
                        Dim names = m.Groups("names").Value

                        ' Extract typedef names: first non-pointer token = struct name,
                        ' subsequent *-prefixed tokens = pointer typedef aliases.
                        Dim nameTokens = names.Split({","c}, StringSplitOptions.RemoveEmptyEntries).
                                         Select(Function(s) s.Trim().TrimStart("*"c).Trim()).
                                         Where(Function(s) s.Length > 0 AndAlso Char.IsLetter(s(0))).
                                         ToArray()
                        If nameTokens.Length = 0 Then Continue For

                        Dim sizes = computeSize(body)
                        If sizes.Item1 = 0 AndAlso sizes.Item2 = 0 Then Continue For

                        For Each nm In nameTokens
                            If Not result.ContainsKey(nm) Then
                                result(nm) = (sizes.Item1, sizes.Item2)
                            End If
                            If Not members.ContainsKey(nm) Then
                                members(nm) = New XExeAndXDll.NativeTypeNode With {
                                    .Kind = XExeAndXDll.NativeNodeKind.Struct,
                                    .TypeName = nm,
                                    .Size = sizes.Item1,
                                    .Members = sizes.Item3
                                }
                            End If
                        Next
                    Next
                Catch ex As Exception
                    AppUtils.DebugLog("StructSize", $"ParsePhntStructSizes: Warning ({Path.GetFileName(fullPath)}): {ex.Message}", debugAction)
                End Try
            End Sub

        ' Parse phnt headers
        If phntPath IsNot Nothing Then
            For Each fileName In PhntHeaderFiles
                parseFile(Path.Combine(phntPath, fileName))
            Next
            For Each hFile In Directory.GetFiles(phntPath, "nt*.h")
                Dim fn = Path.GetFileName(hFile)
                If Not PhntHeaderFiles.Any(Function(n) n.Equals(fn, StringComparison.OrdinalIgnoreCase)) Then
                    parseFile(hFile)
                End If
            Next
        End If

        ' Parse extra header directories
        If extraDirs IsNot Nothing Then
            For Each extraDir In extraDirs
                If phntPath IsNot Nothing AndAlso extraDir.Equals(phntPath, StringComparison.OrdinalIgnoreCase) Then Continue For
                For Each hFile In Directory.GetFiles(extraDir, "*.h")
                    parseFile(hFile)
                Next
            Next
        End If

        memberCache = members
        AppUtils.DebugLog("StructSize", $"ParsePhntStructSizes: Parsed {result.Count} struct size entries from phnt/extra headers", debugAction)
        Return result
    End Function

    Private ReadOnly _structSizeCache As New Dictionary(Of String, Integer)(StringComparer.OrdinalIgnoreCase)
    Private ReadOnly _structSizeCacheLock As New Object()

    ' Struct sizes parsed from phnt headers at EnsureCaches time.

    ' Consulted by GetStructSize between the _structSizeCache fast-path and
    ' the DbgHelp PDB lookup, giving offline/cold-cache coverage for every
    ' NT struct that phnt defines.
    Private _phntStructSizeCache As Dictionary(Of String, (X64 As Integer, X86 As Integer)) = Nothing

    ' Struct MEMBER info parsed from phnt headers at the same time as
    ' _phntStructSizeCache, by the same field-by-field walk — see
    ' ParsePhntStructSizes. Consulted by TryResolveTypeTreeByName as a
    ' fallback when this session's PDB has no type info at all (a public-
    ' symbols-only PDB, or no PDB downloaded yet), so a struct's real field
    ' NAMES can still show up in SnippetTemplateBuilder's member-hint
    ' comments even with zero usable type info from DbgHelp.
    Private _phntStructMemberCache As Dictionary(Of String, XExeAndXDll.NativeTypeNode) = Nothing

    ' ── GetStructSize: DbgHelp-backed sizeof() for named Win32/NT structs ─────
    '
    ' Called by InjectDLL.GetOutputBufferSize.  Serialises through _dbgHelpLock so it
    ' never runs concurrently with ResolveFunctionParameters.
    '
    ' Results are cached in _structSizeCache (module-level, process lifetime) so
    ' the PDB is only queried once per struct name per session.
    '
    ' Returns 0 when:
    '   • DbgHelp / PDB not available for any of the candidate DLLs
    '   • The struct name is not found in the PDB
    '   • An exception occurs (logged via debugAction when provided)

    Public Function GetStructSize(structName As String,
                                   Optional dllPath As String = Nothing,
                                   Optional debugAction As Action(Of String) = Nothing) As Integer
        If String.IsNullOrWhiteSpace(structName) Then Return 0

        ' Fast path: already cached
        SyncLock _structSizeCacheLock
            Dim cached As Integer
            If _structSizeCache.TryGetValue(structName, cached) Then Return cached
        End SyncLock

        ' Ensure bundled dbghelp.dll / symsrv.dll are loaded (also builds _phntStructSizeCache)
        EnsureCaches(debugAction)

        ' phnt fallback: consult the header-parsed size table before going to DbgHelp.
        ' Gives instant offline results for NT structs defined in phnt headers.
        ' DbgHelp is still attempted below; its result wins when a PDB is available
        ' because PDB sizes include compiler padding and are always authoritative.
        Dim phntPreloadSz As Integer = 0
        If _phntStructSizeCache IsNot Nothing Then
            Dim pairPhnt As (X64 As Integer, X86 As Integer) = Nothing
            If _phntStructSizeCache.TryGetValue(structName, pairPhnt) Then
                ' No ptrSize parameter on this function -- use x64 as the safe default
                ' (larger of the two); pointer-size-sensitive callers adjust externally.
                phntPreloadSz = If(pairPhnt.X64 > 0, pairPhnt.X64, pairPhnt.X86)
            End If
        End If

        Dim sysDir = Environment.GetFolderPath(Environment.SpecialFolder.System)
        Dim dlls As String()
        If dllPath IsNot Nothing Then
            dlls = {dllPath}
        Else
            ' ntdll covers NT structs; kernel32/kernelbase cover Win32 structs
            dlls = {Path.Combine(sysDir, "ntdll.dll"),
                    Path.Combine(sysDir, "kernel32.dll"),
                    Path.Combine(sysDir, "kernelbase.dll")}
        End If

        Dim result As Integer = 0

        ' Serialise with ResolveFunctionParameters through the same DbgHelp lock
        SyncLock _dbgHelpLock
            For Each dll In dlls
                If Not File.Exists(dll) Then Continue For
                Try
                    result = StructSizeFromPdb(structName, dll, debugAction)
                    If result > 0 Then Exit For
                Catch ex As Exception
                    AppUtils.DebugLog("StructSize", $"Error ({Path.GetFileName(dll)}): {ex.Message}", debugAction)
                End Try
            Next
        End SyncLock

        ' If DbgHelp found nothing (no PDB / cold cache), fall back to phnt header size.
        If result = 0 AndAlso phntPreloadSz > 0 Then
            result = phntPreloadSz
            AppUtils.DebugLog("StructSize", $"sizeof({structName}) = {result} bytes (phnt fallback -- PDB unavailable)", debugAction)
        End If

        ' Cache result (0 = not found; avoids repeated PDB loads for missing structs)
        SyncLock _structSizeCacheLock
            _structSizeCache(structName) = result
        End SyncLock

        If result > 0 Then
            AppUtils.DebugLog("StructSize", $"sizeof({structName}) = {result} bytes", debugAction)
        End If
        Return result
    End Function

    ' Inner worker — called with _dbgHelpLock already held.
    ' Opens a separate DbgHelp session (distinct handle) so it doesn't interfere
    ' with an in-progress ResolveFunctionParameters call on the same lock.
    Private Function StructSizeFromPdb(structName As String, dllPath As String,
                                        debugAction As Action(Of String)) As Integer
        ' Symbol cache path — routed through AppSettings so every DbgHelp
        ' caller (ResolveFunctionParameters, LookupSymbolRva, this) uses
        ' the same cache and a download by one benefits every other.
        Dim symCachePath = AppSettings.SymbolCachePath
        Try
            If Not Directory.Exists(symCachePath) Then Directory.CreateDirectory(symCachePath)
        Catch : End Try
        Dim symPath = AppSettings.BuildSymPath(symCachePath)

        ' Use a negative pseudo-handle to avoid colliding with _sessionCounter (which
        ' starts at 101).  Negative IntPtr values are valid non-NULL handles for DbgHelp.
        Static _sizeHandleCounter As Integer = 0
        ' Capture the return value of Interlocked.Decrement atomically instead of
        ' re-reading _sizeHandleCounter in a separate statement, which would be a
        ' non-atomic read and could race with another thread's concurrent decrement.
        Dim hFake As New IntPtr(Interlocked.Decrement(_sizeHandleCounter))

        Dim foundSize As Integer = 0

        Dim symOpts As UInteger = SYMOPT_UNDNAME Or SYMOPT_DEFERRED_LOADS Or SYMOPT_FAIL_CRITICAL_ERRORS
        Dim ssoResult = SymSetOptions(symOpts)

        If Not SymInitializeW(hFake, symPath, False) Then
            AppUtils.DebugLog("StructSize", $"SymInitialize failed (err={System.Runtime.InteropServices.Marshal.GetLastWin32Error()})", debugAction)
            Return 0
        End If

        Try
            Dim modBase As ULong = SymLoadModuleExW(hFake, IntPtr.Zero, dllPath, Nothing, 0, 0, IntPtr.Zero, 0)
            If modBase = 0 Then
                Dim loadErr = System.Runtime.InteropServices.Marshal.GetLastWin32Error()
                If loadErr <> 0 Then
                    ' Genuine failure: SymLoadModuleExW returned 0 with a Win32 error.
                    AppUtils.DebugLog("StructSize", $"SymLoadModuleEx failed (err={loadErr}) for '{IO.Path.GetFileName(dllPath)}'", debugAction)
                    Return 0
                End If
                ' modBase = 0 AND error = 0 means the module was already loaded by a
                ' previous session on this handle; DbgHelp returns the existing base
                ' address only via GetLastWin32Error in this case.  We can still
                ' enumerate symbols, so fall through and proceed with modBase = 0.
                AppUtils.DebugLog("StructSize", $"SymLoadModuleEx returned 0 with no Win32 error for '{IO.Path.GetFileName(dllPath)}' — may already be loaded, continuing", debugAction)
            End If

            Try
                Dim cb As SYM_ENUMERATESYMBOLS_CALLBACK =
                    Function(pInfo As IntPtr, symSz As UInteger, ctx As IntPtr) As Boolean
                        Try
                            Dim si = System.Runtime.InteropServices.Marshal.PtrToStructure(Of SYMBOL_INFOW)(pInfo)
                            ' Size field holds sizeof() for UDT, Typedef, and Enum entries
                            If si.Size > 0 AndAlso CInt(si.Size) > foundSize Then
                                foundSize = CInt(si.Size)
                            End If
                        Catch ex As Exception
                            AppUtils.DebugLog("StructSize", $"StructSizeFromPdb:Callback exception for '{structName}': {ex.Message}", debugAction)
                        End Try
                        Return True
                    End Function

                ' Try the exact name first
                SymEnumSymbolsW(hFake, modBase, structName, cb, IntPtr.Zero)

                ' Some PDBs store structs with a leading underscore
                If foundSize = 0 Then
                    SymEnumSymbolsW(hFake, modBase, "_" & structName, cb, IntPtr.Zero)
                End If
            Finally
                If modBase <> 0 Then SymUnloadModule64(hFake, modBase)
            End Try
        Finally
            SymCleanup(hFake)
        End Try

        Return foundSize
    End Function

    ' ── TryResolveTypeTreeByName / EnrichParametersFromPdb ─────────────────────
    '
    ' ParseSdkHeaders' regex-based header scan recovers a parameter's NAME and
    ' flattened TYPE-NAME STRING well enough (e.g. "POBJECT_ATTRIBUTES"), but
    ' it has no notion of struct layout at all, so parameters that only
    ' resolved through that path (the common case for ordinary system DLLs —
    ' see ResolveFunctionParameters' header-cache upgrade below) never get a
    ' TypeTree. That's what SnippetTemplateBuilder.vb's idiom matching and
    ' member-name hints need for anything beyond the hard-coded idiom table.
    '
    ' The type a parameter references is often still resolvable BY NAME even
    ' when the specific FUNCTION's full signature isn't — struct layouts tend
    ' to show up in a loaded module's PDB type info independently of which
    ' functions reference them. This reuses the exact SymEnumSymbolsW-by-name
    ' pattern StructSizeFromPdb already proves works, rather than introducing
    ' SymGetTypeFromName and a new SYMBOL_INFO (ANSI, not _W) marshaling
    ' struct for the same job.

    ' Resolves typeName's pointee/own type by name against whatever module is
    ' loaded on this session's hProcess/moduleBase. Returns Nothing on any
    ' failure — callers must treat that exactly like "no tree available",
    ' the same as before this existed.
    Private Function TryResolveTypeTreeByName(hProcess As IntPtr, moduleBase As ULong,
                                               typeName As String,
                                               pdbHasTypeInfo As Boolean,
                                               debugAction As Action(Of String)) As XExeAndXDll.NativeTypeNode
        If String.IsNullOrWhiteSpace(typeName) OrElse typeName = "?" Then Return Nothing

        Dim isPtr As Boolean = XExeAndXDll.IsPointerKind(typeName)
        Dim baseName As String = typeName.Trim()

        If isPtr Then
            ' Strip a leading P/LP or trailing * to get the base type name to
            ' actually look up — "POBJECT_ATTRIBUTES" -> "OBJECT_ATTRIBUTES",
            ' "UNICODE_STRING*" -> "UNICODE_STRING", "LPSECURITY_ATTRIBUTES"
            ' -> "SECURITY_ATTRIBUTES". Mirrors IsPointerKind's own naming
            ' conventions so it only strips what IsPointerKind itself matched.
            If baseName.EndsWith("*") Then
                baseName = baseName.TrimEnd("*"c).Trim()
            ElseIf baseName.StartsWith("LP", StringComparison.OrdinalIgnoreCase) AndAlso baseName.Length > 2 Then
                baseName = baseName.Substring(2)
            ElseIf baseName.Length > 1 AndAlso Char.IsUpper(baseName(1)) AndAlso
                   (baseName(0) = "P"c OrElse baseName(0) = "p"c) Then
                baseName = baseName.Substring(1)
            End If
        End If

        If String.IsNullOrWhiteSpace(baseName) Then Return Nothing

        Dim baseNode As XExeAndXDll.NativeTypeNode = Nothing

        ' Skip the PDB attempt ENTIRELY when Pass 1 already established this
        ' session's PDB has no usable type info at all — every one of these
        ' SymEnumSymbolsW-by-name calls would be guaranteed to fail anyway,
        ' and doing it per-parameter across potentially thousands of header-
        ' resolved functions is what was making this step visibly slow for
        ' no benefit. Going straight to the phnt fallback below isn't just
        ' faster, it's the exact same eventual outcome either way.
        If pdbHasTypeInfo Then
            Dim foundTypeIndex As UInteger = 0
            Dim found As Boolean = False

            Dim cb As SYM_ENUMERATESYMBOLS_CALLBACK =
                Function(pInfo As IntPtr, symSz As UInteger, ctx As IntPtr) As Boolean
                    Try
                        Dim si = Marshal.PtrToStructure(Of SYMBOL_INFOW)(pInfo)
                        Dim tag = CType(si.Tag, SymTag)
                        ' Only trust entries that are actual type definitions —
                        ' a same-named function or global variable must never
                        ' satisfy this. First match wins; matches StructSizeFromPdb's
                        ' convention of always returning True and tracking state
                        ' locally rather than relying on the callback's return
                        ' value to stop enumeration early.
                        If Not found AndAlso
                           (tag = SymTag.UDT OrElse tag = SymTag.Typedef OrElse
                            tag = SymTag.BaseType OrElse tag = SymTag.Enum) Then
                            foundTypeIndex = si.TypeIndex
                            found = True
                        End If
                    Catch ex As Exception
                        AppUtils.DebugLog("TypeTree", $"Callback exception for '{baseName}': {ex.Message}", debugAction)
                    End Try
                    Return True
                End Function

            Try
                SymEnumSymbolsW(hProcess, moduleBase, baseName, cb, IntPtr.Zero)
                If Not found Then
                    ' Some PDBs store structs with a leading underscore.
                    SymEnumSymbolsW(hProcess, moduleBase, "_" & baseName, cb, IntPtr.Zero)
                End If
            Catch ex As Exception
                ' Logged, not returned — fall through to the phnt fallback below
                ' exactly as if the PDB had simply not found anything, rather
                ' than giving up entirely just because the PDB-side attempt
                ' itself errored.
                AppUtils.DebugLog("TypeTree", $"SymEnumSymbolsW failed for '{baseName}': {ex.Message}", debugAction)
            End Try

            If found Then
                baseNode = ResolveTypeTree(hProcess, moduleBase, foundTypeIndex)
                If baseNode IsNot Nothing AndAlso baseNode.Kind = XExeAndXDll.NativeNodeKind.Unknown Then baseNode = Nothing
            End If
        End If

        If baseNode Is Nothing AndAlso _phntStructMemberCache IsNot Nothing Then
            ' PDB had nothing for this name (no PDB at all, public-symbols-only,
            ' or just doesn't define this particular struct) — fall back to
            ' whatever phnt's own header text already told us about it. Less
            ' precise than a real PDB (regex-parsed, not compiler-verified),
            ' but still real field names instead of nothing.
            Dim phntNode As XExeAndXDll.NativeTypeNode = Nothing
            If _phntStructMemberCache.TryGetValue(baseName, phntNode) Then baseNode = phntNode
        End If

        If baseNode Is Nothing Then Return Nothing

        If isPtr Then
            Return New XExeAndXDll.NativeTypeNode With {
                .Kind = XExeAndXDll.NativeNodeKind.Pointer,
                .TypeName = baseNode.TypeName & "*",
                .Pointee = baseNode
            }
        End If

        Return baseNode
    End Function

    ' Clones sourceParams (never mutates them — they may be the SAME List(Of
    ' ResolvedParameter) object sitting in the module-level _sdkHeaderCache,
    ' shared and reused across every future resolution call for every DLL.
    ' Enriching that shared copy in place with a TypeTree resolved against
    ' THIS session's module would leak a wrongly-attributed tree into a
    ' completely unrelated DLL's resolution the next time this cache entry
    ' is reused), attempting a fresh by-name TypeTree lookup for each one.
    Private Function EnrichParametersFromPdb(hProcess As IntPtr, moduleBase As ULong,
                                              sourceParams As List(Of ResolvedParameter),
                                              pdbHasTypeInfo As Boolean,
                                              debugAction As Action(Of String)) As List(Of ResolvedParameter)
        Dim result As New List(Of ResolvedParameter)()
        For Each p In sourceParams
            result.Add(New ResolvedParameter With {
                .Name = p.Name,
                .TypeName = p.TypeName,
                .Ordinal = p.Ordinal,
                .TypeTree = TryResolveTypeTreeByName(hProcess, moduleBase, p.TypeName, pdbHasTypeInfo, debugAction)
            })
        Next
        Return result
    End Function

    ' Single-symbol lookup by name — used by VehViewer (ntdll!LdrpVectorHandlerList)
    ' and any other feature that just needs one symbol's RVA.
    '
    ' Uses SymFromNameW inside a fresh DbgHelp session so no other in-flight
    ' ParsePe / ResolveFunctionParameters call is disturbed.  Returns the
    ' address as RVA (relative to the module) — the caller adds it to
    ' whichever base they want (their own ntdll, target's ntdll, etc.).
    Public Function LookupSymbolRva(dllPath As String, symbolName As String,
                                     ByRef rva As ULong,
                                     Optional debugAction As Action(Of String) = Nothing) As Boolean
        rva = 0UL
        If String.IsNullOrEmpty(dllPath) OrElse Not File.Exists(dllPath) Then
            AppUtils.DebugLog("Symbols", $"LookupSymbolRva:DLL not found: {dllPath}", debugAction)
            Return False
        End If

        ' Prime the shared caches — loads the bundled dbghelp.dll / symsrv.dll
        ' from Includes\ before any DbgHelp call.  Without this, a cold session
        ' whose first symbol call is LookupSymbolRva (VEH / SEH viewer opened
        ' before anything else) picks up whatever dbghelp.dll Windows loads by
        ' default, and if its symsrv.dll isn't wired up the symbol-server
        ' download silently falls through.  EnsureCaches is a no-op after the
        ' first call in a session.
        EnsureCaches(debugAction)

        ' Share the same on-disk PDB cache as ResolveFunctionParameters so a
        ' download by one code path benefits every other one.
        Dim symbolCachePath = AppSettings.SymbolCachePath
        Try
            If Not Directory.Exists(symbolCachePath) Then Directory.CreateDirectory(symbolCachePath)
        Catch
        End Try
        Dim symPath As String = AppSettings.BuildSymPath(symbolCachePath)

        Dim hProcess As IntPtr = New IntPtr(Interlocked.Increment(_sessionCounter) + 100)

        SyncLock _dbgHelpLock
            SymSetOptions(SYMOPT_UNDNAME Or SYMOPT_LOAD_LINES Or SYMOPT_FAIL_CRITICAL_ERRORS)
            If Not SymInitializeW(hProcess, symPath, False) Then
                AppUtils.DebugLog("Symbols", $"LookupSymbolRva:SymInitialize failed (err {Marshal.GetLastWin32Error()})", debugAction)
                Return False
            End If
            Try
                Dim modBase As ULong = SymLoadModuleExW(hProcess, IntPtr.Zero, dllPath, Nothing, 0, 0, IntPtr.Zero, 0)
                If modBase = 0 Then
                    Dim err = Marshal.GetLastWin32Error()
                    If err <> 0 Then
                        AppUtils.DebugLog("Symbols", $"LookupSymbolRva:SymLoadModuleEx failed for '{dllPath}' (err {err})", debugAction)
                        Return False
                    End If
                End If

                Dim sym As New SYMBOL_INFOW With {
                    .SizeOfStruct = CUInt(Marshal.SizeOf(GetType(SYMBOL_INFOW)) - 1024),   ' fixed portion; name is inline
                    .MaxNameLen = 1024
                }
                If Not SymFromNameW(hProcess, symbolName, sym) Then
                    AppUtils.DebugLog("Symbols", $"LookupSymbolRva:SymFromNameW('{symbolName}') failed (err {Marshal.GetLastWin32Error()}). PDB missing or symbol stripped from public PDB.", debugAction)
                    Return False
                End If
                rva = sym.Address - modBase
                Return True
            Finally
                SymCleanup(hProcess)
            End Try
        End SyncLock
    End Function

    ' Reverse of LookupSymbolRva: given a module and an RVA, return the
    ' PDB symbol name that covers that RVA plus the offset from the
    ' symbol's start.  Returns False when the PDB is missing / didn't
    ' download, or when the RVA doesn't fall inside a known symbol.
    ' Uses the same one-shot session pattern as LookupSymbolRva so callers
    ' don't disturb a persistent debugger session.
    Public Function LookupSymbolAtRva(dllPath As String, rva As ULong,
                                      ByRef symbolName As String,
                                      ByRef displacement As ULong,
                                      Optional debugAction As Action(Of String) = Nothing) As Boolean
        symbolName = ""
        displacement = 0UL
        If String.IsNullOrEmpty(dllPath) OrElse Not File.Exists(dllPath) Then
            AppUtils.DebugLog("Symbols", $"LookupSymbolAtRva:DLL not found: {dllPath}", debugAction)
            Return False
        End If

        EnsureCaches(debugAction)
        Dim symbolCachePath = AppSettings.SymbolCachePath
        Try
            If Not Directory.Exists(symbolCachePath) Then Directory.CreateDirectory(symbolCachePath)
        Catch
        End Try
        Dim symPath As String = AppSettings.BuildSymPath(symbolCachePath)

        ' Unique fake-process handle so parallel callers don't collide in
        ' DbgHelp's per-hProcess state (same trick LookupSymbolRva uses).
        Dim hProcess As IntPtr = New IntPtr(Interlocked.Increment(_sessionCounter) + 100)

        SyncLock _dbgHelpLock
            SymSetOptions(SYMOPT_UNDNAME Or SYMOPT_LOAD_LINES Or SYMOPT_FAIL_CRITICAL_ERRORS)
            If Not SymInitializeW(hProcess, symPath, False) Then
                AppUtils.DebugLog("Symbols", $"LookupSymbolAtRva:SymInitialize failed (err {Marshal.GetLastWin32Error()})", debugAction)
                Return False
            End If
            Try
                Dim modBase As ULong = SymLoadModuleExW(hProcess, IntPtr.Zero, dllPath, Nothing, 0, 0, IntPtr.Zero, 0)
                If modBase = 0UL Then
                    Dim err = Marshal.GetLastWin32Error()
                    If err <> 0 Then
                        AppUtils.DebugLog("Symbols", $"LookupSymbolAtRva:SymLoadModuleEx failed for '{dllPath}' (err {err})", debugAction)
                        Return False
                    End If
                End If

                Dim modBase2 As ULong = 0UL
                Return SymFromAddrRaw(hProcess, modBase + rva, symbolName, displacement, modBase2)
            Finally
                SymCleanup(hProcess)
            End Try
        End SyncLock
    End Function

    ' Diagnostic sibling of LookupSymbolRva: enumerate every symbol in a
    ' module's PDB whose name matches `mask` (DbgHelp wildcards — "*Dict*"
    ' etc.).  Returns (Name, Rva) pairs; empty when nothing matched or the
    ' PDB couldn't be loaded.  Uses the same one-shot session pattern as
    ' LookupSymbolRva so callers don't disturb a persistent debugger
    ' session.
    Public Function EnumerateMatchingSymbols(dllPath As String, mask As String,
                                             Optional debugAction As Action(Of String) = Nothing) As List(Of (Name As String, Rva As ULong))
        Dim results As New List(Of (Name As String, Rva As ULong))()
        If String.IsNullOrEmpty(dllPath) OrElse Not File.Exists(dllPath) Then Return results
        If String.IsNullOrEmpty(mask) Then Return results

        EnsureCaches(debugAction)
        Dim symbolCachePath = AppSettings.SymbolCachePath
        Try
            If Not Directory.Exists(symbolCachePath) Then Directory.CreateDirectory(symbolCachePath)
        Catch
        End Try
        Dim symPath As String = AppSettings.BuildSymPath(symbolCachePath)

        Dim hProcess As IntPtr = New IntPtr(Interlocked.Increment(_sessionCounter) + 100)

        SyncLock _dbgHelpLock
            SymSetOptions(SYMOPT_UNDNAME Or SYMOPT_LOAD_LINES Or SYMOPT_FAIL_CRITICAL_ERRORS)
            If Not SymInitializeW(hProcess, symPath, False) Then
                AppUtils.DebugLog("Symbols", $"EnumerateMatchingSymbols:SymInitialize failed (err {Marshal.GetLastWin32Error()})", debugAction)
                Return results
            End If
            Try
                Dim modBase As ULong = SymLoadModuleExW(hProcess, IntPtr.Zero, dllPath, Nothing, 0, 0, IntPtr.Zero, 0)
                If modBase = 0 Then
                    Dim err = Marshal.GetLastWin32Error()
                    If err <> 0 Then
                        AppUtils.DebugLog("Symbols", $"EnumerateMatchingSymbols:SymLoadModuleEx failed for '{dllPath}' (err {err})", debugAction)
                        Return results
                    End If
                End If

                Dim collected = results
                Dim cb As SYM_ENUMERATESYMBOLS_CALLBACK =
                    Function(pSymInfo As IntPtr, symSize As UInteger, ctx As IntPtr) As Boolean
                        Try
                            Dim si As SYMBOL_INFOW = Marshal.PtrToStructure(Of SYMBOL_INFOW)(pSymInfo)
                            Dim name = If(si.Name, "")
                            If si.NameLen > 0 AndAlso si.NameLen < name.Length Then
                                name = name.Substring(0, si.NameLen)
                            End If
                            Dim rva As ULong = If(modBase <> 0UL, si.Address - modBase, si.Address)
                            collected.Add((name, rva))
                        Catch
                        End Try
                        Return True   ' keep enumerating
                    End Function

                SymEnumSymbolsW(hProcess, modBase, mask, cb, IntPtr.Zero)
                GC.KeepAlive(cb)
            Finally
                SymCleanup(hProcess)
            End Try
        End SyncLock
        Return results
    End Function

    ' ═══════════════════════════════════════════════════════════════════════════
    ' Persistent-session symbolisation (SymFromAddr, line info, StackWalk64).
    ' Used by the interactive debugger, where the cost of SymInitialize/Cleanup
    ' per call is prohibitive.  Callers open one hSym per debug session, load
    ' modules as they arrive, and reuse the handle across every symbolisation
    ' and stack-walk request until the session ends.
    ' ═══════════════════════════════════════════════════════════════════════════

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Ansi, BestFitMapping:=False, ThrowOnUnmappableChar:=True)>
    Private Function GetProcAddress(hModule As IntPtr, procName As String) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Function GetModuleHandleW(lpModuleName As String) As IntPtr
    End Function

    <DllImport("dbghelp.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Function SymFromAddrW(hProcess As IntPtr, Address As ULong,
                                   ByRef Displacement As ULong,
                                   ByRef Symbol As SYMBOL_INFOW) As Boolean
    End Function

    ' Same entry point as SymFromAddrW above, but takes a raw IntPtr so we
    ' can allocate the SYMBOL_INFOW buffer manually with the correct layout.
    ' The struct-based overload above works for the Address/ModBase fields
    ' but returns a blank Name because the .NET marshaller and DbgHelp
    ' disagree on where the inline Name buffer starts (marshaller thinks
    ' offset 84, DbgHelp writes at offset SizeOfStruct=88+).  See
    ' SymFromAddrRaw() below.
    <DllImport("dbghelp.dll", SetLastError:=True, CharSet:=CharSet.Unicode,
               EntryPoint:="SymFromAddrW")>
    Private Function SymFromAddrW_Raw(hProcess As IntPtr, Address As ULong,
                                       ByRef Displacement As ULong,
                                       pSymbol As IntPtr) As Boolean
    End Function

    ' Correct C-struct layout constants for SYMBOL_INFOW (x64).
    Private Const SYMINFO_SIZEOF As Integer = 88             ' sizeof(SYMBOL_INFOW)
    Private Const SYMINFO_MODBASE_OFF As Integer = 32
    Private Const SYMINFO_MAXNAMELEN_OFF As Integer = 80
    Private Const SYMINFO_NAMELEN_OFF As Integer = 76
    Private Const SYMINFO_NAME_OFF As Integer = 84           ' offset of Name[0]
    Private Const SYMINFO_MAX_NAME_CHARS As Integer = 1024
    Private Const SYMINFO_BUF_SIZE As Integer =
        SYMINFO_SIZEOF + SYMINFO_MAX_NAME_CHARS * 2          ' extra chars beyond Name[0]

    ' Fill a raw buffer with the SYMBOL_INFOW header DbgHelp expects, call
    ' SymFromAddrW, and unmarshal the results by hand.  Returns True when
    ' DbgHelp found a match; symbolName/displacement/moduleBase are only
    ' meaningful on True.
    Private Function SymFromAddrRaw(hSym As IntPtr, address As ULong,
                                     ByRef symbolName As String,
                                     ByRef displacement As ULong,
                                     ByRef moduleBase As ULong) As Boolean
        symbolName = ""
        displacement = 0UL
        moduleBase = 0UL

        Dim buf As IntPtr = Marshal.AllocHGlobal(SYMINFO_BUF_SIZE)
        Try
            ' Zero-init in 8-byte strides — faster than per-byte for a
            ' 2136-byte buffer and enough to satisfy DbgHelp's requirement
            ' that the struct start clean before the call.
            Dim zeros As Long = 0
            Dim strides As Integer = SYMINFO_BUF_SIZE \ 8
            For i As Integer = 0 To strides - 1
                Marshal.WriteInt64(buf, i * 8, zeros)
            Next
            For i As Integer = strides * 8 To SYMINFO_BUF_SIZE - 1
                Marshal.WriteByte(buf, i, 0)
            Next

            Marshal.WriteInt32(buf, 0, SYMINFO_SIZEOF)
            Marshal.WriteInt32(buf, SYMINFO_MAXNAMELEN_OFF, SYMINFO_MAX_NAME_CHARS)

            Dim disp As ULong = 0UL
            If Not SymFromAddrW_Raw(hSym, address, disp, buf) Then Return False

            moduleBase = CULng(Marshal.ReadInt64(buf, SYMINFO_MODBASE_OFF))
            displacement = disp
            Dim nameLen As Integer = Marshal.ReadInt32(buf, SYMINFO_NAMELEN_OFF)
            If nameLen > 0 AndAlso nameLen <= SYMINFO_MAX_NAME_CHARS Then
                symbolName = Marshal.PtrToStringUni(New IntPtr(buf.ToInt64() + SYMINFO_NAME_OFF), nameLen)
            End If
            Return True
        Finally
            Marshal.FreeHGlobal(buf)
        End Try
    End Function

    <DllImport("dbghelp.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Function SymGetLineFromAddrW64(hProcess As IntPtr, Address As ULong,
                                            ByRef Displacement As UInteger,
                                            ByRef Line As IMAGEHLP_LINEW64) As Boolean
    End Function

    <DllImport("dbghelp.dll", SetLastError:=True)>
    Private Function StackWalk64(MachineType As UInteger, hProcess As IntPtr, hThread As IntPtr,
                                  ByRef StackFrame As STACKFRAME64, ContextRecord As IntPtr,
                                  ReadMemoryRoutine As IntPtr,
                                  FunctionTableAccessRoutine As IntPtr,
                                  GetModuleBaseRoutine As IntPtr,
                                  TranslateAddress As IntPtr) As Boolean
    End Function

    <DllImport("dbghelp.dll", SetLastError:=True)>
    Private Function SymGetModuleBase64(hProcess As IntPtr, dwAddr As ULong) As ULong
    End Function

    <DllImport("dbghelp.dll", SetLastError:=True)>
    Private Function SymGetOptions() As UInteger
    End Function

    ' Full path to the on-disk PDB cache — exposed so the UI can offer
    ' "Open cache folder" / "Clear cache" affordances without duplicating
    ' the IncludesDir + "symbols" join logic.
    Public ReadOnly Property SymbolCachePath As String
        Get
            Return AppSettings.SymbolCachePath
        End Get
    End Property

    ' Recursive byte count of the symbol cache.  Cheap enough for the UI to
    ' call before showing a "Delete X MB?" confirmation, even on machines
    ' with thousands of cached PDBs — the per-file stat is metadata-only.
    Public Function GetSymbolCacheSize() As Long
        Dim p = SymbolCachePath
        If String.IsNullOrEmpty(p) OrElse Not Directory.Exists(p) Then Return 0L
        Try
            Dim total As Long = 0
            For Each f In Directory.EnumerateFiles(p, "*", SearchOption.AllDirectories)
                Try
                    total += New FileInfo(f).Length
                Catch
                End Try
            Next
            Return total
        Catch
            Return 0L
        End Try
    End Function

    ' Wipe every PDB from the on-disk cache.  Any active debug session will
    ' keep working — DbgHelp holds its own copies in memory — but subsequent
    ' first-hit queries against a fresh module will re-download from the
    ' symbol server.  Returns (successCount, failCount, message) so the UI
    ' can report exactly what happened without opening a log window.
    Public Function ClearSymbolCache() As (Deleted As Integer, Failed As Integer, Note As String)
        Dim p = SymbolCachePath
        If String.IsNullOrEmpty(p) Then Return (0, 0, "Cache path not configured.")
        If Not Directory.Exists(p) Then Return (0, 0, "Cache directory does not exist yet.")

        ' Count files before deletion so the report is meaningful (recursive
        ' Directory.Delete doesn't tell us how many it removed).
        Dim fileCount As Integer = 0
        Try
            fileCount = Directory.EnumerateFiles(p, "*", SearchOption.AllDirectories).Count()
        Catch
        End Try

        ' Delete every top-level entry with recursive=True.  This wipes both
        ' PDB files and every subdirectory in one call per name.pdb group —
        ' avoids the "empty GUID dir stuck around" issue where individual
        ' Directory.Delete calls silently fail on stale-handle races.
        Dim failed As Integer = 0
        Dim failReason As String = ""
        For Each entry In Directory.EnumerateFileSystemEntries(p).ToList()
            Try
                If Directory.Exists(entry) Then
                    Directory.Delete(entry, recursive:=True)
                Else
                    File.Delete(entry)
                End If
            Catch ex As Exception
                failed += 1
                If String.IsNullOrEmpty(failReason) Then failReason = ex.Message
            End Try
        Next

        Dim note As String = ""
        If failed > 0 Then
            note = $"({failed} entrie(s) could not be deleted; first error: {failReason})"
        End If
        Return (fileCount, failed, note)
    End Function

    <DllImport("dbghelp.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Function SymGetModuleInfoW64(hProcess As IntPtr, dwAddr As ULong,
                                          ByRef ModuleInfo As IMAGEHLP_MODULEW64) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, EntryPoint:="OpenThread")>
    Private Function OpenThread_(dwDesiredAccess As UInteger, bInheritHandle As Boolean, dwThreadId As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, EntryPoint:="CloseHandle")>
    Private Function CloseHandle_(hObject As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, EntryPoint:="SuspendThread")>
    Private Function SuspendThread_(hThread As IntPtr) As UInteger
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, EntryPoint:="ResumeThread")>
    Private Function ResumeThread_(hThread As IntPtr) As UInteger
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, EntryPoint:="GetThreadContext")>
    Private Function GetThreadContext_(hThread As IntPtr, lpContext As IntPtr) As Boolean
    End Function

    ' 32-bit thread context on a 64-bit host — used to walk WoW64 stacks.
    ' Wow64GetThreadContext expects a WOW64_CONTEXT buffer (0x2CC bytes)
    ' with ContextFlags at offset 0.  Do NOT reuse the x64 CONTEXT buffer
    ' here — that's how you get the classic "returns True, populates nothing"
    ' silent-fail we hit in XExeAndXDll.GetThreadRegisters.
    <DllImport("kernel32.dll", SetLastError:=True, EntryPoint:="Wow64GetThreadContext")>
    Private Function Wow64GetThreadContext_(hThread As IntPtr, lpContext As IntPtr) As Boolean
    End Function

    ' ── Constants used only by the walker ───────────────────────────────────
    Private Const IMAGE_FILE_MACHINE_AMD64 As UInteger = &H8664UI
    Private Const IMAGE_FILE_MACHINE_I386 As UInteger = &H14CUI
    Private Const AddrModeFlat As UInteger = 3
    Private Const CTX_FULL As UInteger = &H10000BUI
    Private Const CTX_BUF_SIZE As Integer = 1232
    Private Const CTX_FLAGS_OFF As Integer = &H30
    Private Const CTX_RSP_OFF As Integer = &H98
    Private Const CTX_RBP_OFF As Integer = &HA0
    Private Const CTX_RIP_OFF As Integer = &HF8

    ' WOW64_CONTEXT layout for i386 — ContextFlags at offset 0, Ebp/Eip/Esp
    ' at the offsets below.  CONTEXT_i386_FULL = CONTEXT|CONTROL|INTEGER|SEGMENTS
    ' (0x10007) — CTX_FULL's 0x10000B has extra bits meaningful only on x64.
    Private Const WOW64_CTX_BUF_SIZE As Integer = &H2CC
    Private Const WOW64_CTX_FLAGS_OFF As Integer = &H0
    Private Const WOW64_CTX_FULL As UInteger = &H10007UI
    Private Const WOW64_CTX_EBP_OFF As Integer = &HB4
    Private Const WOW64_CTX_EIP_OFF As Integer = &HB8
    Private Const WOW64_CTX_ESP_OFF As Integer = &HC4

    Private Const THREAD_GET_CTX_ACCESS As UInteger = &H8UI Or &H2UI ' GET_CONTEXT | SUSPEND_RESUME

    ' ── DbgHelp structs used only by the walker ─────────────────────────────
    <StructLayout(LayoutKind.Sequential)>
    Private Structure ADDRESS64
        Public Offset As ULong
        Public Segment As UShort
        Public Mode As UInteger    ' ADDRESS_MODE enum
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure KDHELP64
        Public Thread As ULong
        Public ThCallbackStack As UInteger
        Public ThCallbackBStore As UInteger
        Public NextCallback As UInteger
        Public FramePointer As UInteger
        Public KiCallUserMode As ULong
        Public KeUserCallbackDispatcher As ULong
        Public SystemRangeStart As ULong
        Public KiUserExceptionDispatcher As ULong
        Public StackBase As ULong
        Public StackLimit As ULong
        Public BuildVersion As UInteger
        Public RetpolineStubFunctionTableSize As UInteger
        Public RetpolineStubFunctionTable As ULong
        Public RetpolineStubOffset As UInteger
        Public RetpolineStubSize As UInteger
        <MarshalAs(UnmanagedType.ByValArray, SizeConst:=2)>
        Public Reserved0 As ULong()
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure STACKFRAME64
        Public AddrPC As ADDRESS64
        Public AddrReturn As ADDRESS64
        Public AddrFrame As ADDRESS64
        Public AddrStack As ADDRESS64
        Public AddrBStore As ADDRESS64
        Public FuncTableEntry As IntPtr
        <MarshalAs(UnmanagedType.ByValArray, SizeConst:=4)>
        Public Params As ULong()
        Public Far As Integer
        Public Virtual As Integer
        <MarshalAs(UnmanagedType.ByValArray, SizeConst:=3)>
        Public Reserved As ULong()
        Public KdHelp As KDHELP64
    End Structure

    <StructLayout(LayoutKind.Sequential, CharSet:=CharSet.Unicode)>
    Private Structure IMAGEHLP_LINEW64
        Public SizeOfStruct As UInteger
        Public Key As IntPtr
        Public LineNumber As UInteger
        Public FileName As IntPtr    ' PWSTR owned by DbgHelp
        Public Address As ULong
    End Structure

    <StructLayout(LayoutKind.Sequential, CharSet:=CharSet.Unicode)>
    Private Structure IMAGEHLP_MODULEW64
        Public SizeOfStruct As UInteger
        Public BaseOfImage As ULong
        Public ImageSize As UInteger
        Public TimeDateStamp As UInteger
        Public CheckSum As UInteger
        Public NumSyms As UInteger
        Public SymType As UInteger
        <MarshalAs(UnmanagedType.ByValTStr, SizeConst:=32)>
        Public ModuleName As String
        <MarshalAs(UnmanagedType.ByValTStr, SizeConst:=256)>
        Public ImageName As String
        <MarshalAs(UnmanagedType.ByValTStr, SizeConst:=256)>
        Public LoadedImageName As String
        <MarshalAs(UnmanagedType.ByValTStr, SizeConst:=256)>
        Public LoadedPdbName As String
        Public CVSig As UInteger
        <MarshalAs(UnmanagedType.ByValTStr, SizeConst:=780)>
        Public CVData As String
        Public PdbSig As UInteger
        Public PdbSig70 As Guid
        Public PdbAge As UInteger
        Public PdbUnmatched As Boolean
        Public DbgUnmatched As Boolean
        Public LineNumbers As Boolean
        Public GlobalSymbols As Boolean
        Public TypeInfo As Boolean
        Public SourceIndexed As Boolean
        Public Publics As Boolean
        Public MachineType As UInteger
        Public Reserved As UInteger
    End Structure

    Public Class StackFrameInfo
        Public Property FrameIndex As Integer
        Public Property AddrPc As ULong
        Public Property AddrFrame As ULong
        Public Property AddrStack As ULong
        Public Property AddrReturn As ULong
        Public Property SymbolName As String = ""
        Public Property SymbolDisplacement As ULong
        Public Property ModuleShortName As String = ""
        ' Populated even when SymFromAddr fails (via SymGetModuleBase64), so
        ' the UI can render "davclnt.dll+0x2F4B" instead of just "?" for
        ' frames in modules with no public PDB.  Zero when the address
        ' isn't in any registered module (rare — usually JIT / manually-
        ' mapped code).
        Public Property ModuleBase As ULong
        Public Property FileName As String = ""
        Public Property LineNumber As Integer
    End Class

    ' Session-scoped state.  We track loaded module bases per handle so
    ' UnloadModule can be a no-op when the caller unloads a base we never saw
    ' (which happens for the initial CREATE_PROCESS event races).
    Private ReadOnly _sessionModules As New Dictionary(Of IntPtr, HashSet(Of ULong))()

    ' Cached function pointers for StackWalk64 callbacks.  Resolved once from
    ' dbghelp.dll and reused for every walk.
    Private _pFnTableAccess As IntPtr = IntPtr.Zero
    Private _pFnGetModBase As IntPtr = IntPtr.Zero

    Private Sub EnsureWalkerCallbacks()
        If _pFnTableAccess <> IntPtr.Zero AndAlso _pFnGetModBase <> IntPtr.Zero Then Return
        ' Prefer the handle captured from LoadLibraryW; fall back to a
        ' GetModuleHandle lookup so we still work if EnsureDbgHelpLoaded
        ' was skipped (Includes\ missing) and dbghelp.dll got loaded
        ' implicitly by Windows.
        Dim h As IntPtr = _dbgHelpModule
        If h = IntPtr.Zero Then h = GetModuleHandleW("dbghelp.dll")
        If h = IntPtr.Zero Then Return
        If _pFnTableAccess = IntPtr.Zero Then
            _pFnTableAccess = GetProcAddress(h, "SymFunctionTableAccess64")
        End If
        If _pFnGetModBase = IntPtr.Zero Then
            _pFnGetModBase = GetProcAddress(h, "SymGetModuleBase64")
        End If
    End Sub

    ' Open a persistent DbgHelp handle for a debug session.  Pass the real
    ' target-process handle: StackWalk64 uses it both as the symbol-session
    ' key (fed to SymFunctionTableAccess64 / SymGetModuleBase64 callbacks)
    ' AND as the source for its default ReadProcessMemory stack reads.  A
    ' fake integer key works for LookupSymbolRva (disk-only lookup) but
    ' StackWalk64 fails with ERROR_INVALID_HANDLE at frame 1 without it.
    ' Returns hProcess itself on success (that IS the session handle used
    ' by every subsequent Sym* call), IntPtr.Zero on failure.
    Public Function OpenSymbolSession(hProcess As IntPtr,
                                       Optional debugAction As Action(Of String) = Nothing,
                                       Optional cacheOnly As Boolean = False) As IntPtr
        EnsureCaches(debugAction)
        Dim symbolCachePath = AppSettings.SymbolCachePath
        Try
            If Not Directory.Exists(symbolCachePath) Then Directory.CreateDirectory(symbolCachePath)
        Catch ex As Exception
            AppUtils.DebugLog("SymSession", $"could not create '{symbolCachePath}': {ex.Message}", debugAction)
        End Try

        ' Surface the resolved path + probe status so the user can verify at a
        ' glance where PDBs land and whether the bundled DbgHelp / symsrv are
        ' present.  Without symsrv.dll next to dbghelp.dll the symbol-server
        ' download silently no-ops and every SymFromAddr returns false —
        ' which is what "dll+offset everywhere" looks like from the outside.
        Dim inc = IncludesDir
        Dim dbgPath = If(String.IsNullOrEmpty(inc), "", Path.Combine(inc, "dbghelp.dll"))
        Dim srvPath = If(String.IsNullOrEmpty(inc), "", Path.Combine(inc, "symsrv.dll"))
        AppUtils.DebugLog("SymSession", $"cache path = '{symbolCachePath}'", debugAction)
        AppUtils.DebugLog("SymSession", $"bundled dbghelp.dll = {If(File.Exists(dbgPath), "present", "MISSING → using system copy")}", debugAction)
        AppUtils.DebugLog("SymSession", $"bundled symsrv.dll  = {If(File.Exists(srvPath), "present", "MISSING → PDB downloads will silently no-op")}", debugAction)

        ' cacheOnly=True forces "srv*<cache>" (no upstream URL).  Callers that
        ' don't resolve symbols — the SEH chain walker only needs unwind info
        ' from .pdata (which lives in the PE image, not the PDB) and module
        ' base attribution — should always pass True.  Reason: even with
        ' SYMOPT_DEFERRED_LOADS set, SymLoadModuleExW does a synchronous
        ' PDB-existence probe against symsrv for every module we register,
        ' and on a target with hundreds of modules and modest latency that
        ' probe cost dominates the whole walk (an SEH walk over a 342-module
        ' Notepad target measured 166 s in populate step:walk).  With the
        ' upstream URL stripped, symsrv only checks the local cache and
        ' returns immediately when it's empty — module registration then
        ' costs microseconds each, since .pdata is read straight from the
        ' on-disk PE by DbgHelp's default SymFunctionTableAccess64 later.
        Dim symPath As String = If(cacheOnly,
                                   $"srv*{symbolCachePath}",
                                   AppSettings.BuildSymPath(symbolCachePath))
        If hProcess = IntPtr.Zero Then
            AppUtils.DebugLog("SymSession", "hProcess = 0; refusing to open (StackWalk64 needs a real handle)", debugAction)
            Return IntPtr.Zero
        End If
        Dim hSym As IntPtr = hProcess

        SyncLock _dbgHelpLock
            ' Drop SYMOPT_FAIL_CRITICAL_ERRORS so DbgHelp's own error messages
            ' aren't suppressed — without it a bad symbol path or a network
            ' failure just returns false with no visible cause.  We keep
            ' SYMOPT_DEFERRED_LOADS so per-module registration stays cheap;
            ' pre-warm and lazy first-hit trigger the actual download.
            SymSetOptions(SYMOPT_UNDNAME Or SYMOPT_LOAD_LINES Or SYMOPT_DEFERRED_LOADS)
            If Not SymInitializeW(hSym, symPath, False) Then
                AppUtils.DebugLog("SymSession", $"SymInitialize failed (err {Marshal.GetLastWin32Error()})", debugAction)
                Return IntPtr.Zero
            End If
            EnsureWalkerCallbacks()
            AppUtils.DebugLog("SymSession", $"dbghelp module = 0x{_dbgHelpModule.ToInt64():X}  " &
                              $"SymFunctionTableAccess64 = 0x{_pFnTableAccess.ToInt64():X}  " &
                              $"SymGetModuleBase64 = 0x{_pFnGetModBase.ToInt64():X}", debugAction)
            _sessionModules(hSym) = New HashSet(Of ULong)()
        End SyncLock
        Return hSym
    End Function

    ' Convenience wrapper for one-shot callers (SEH chain walker, ad-hoc
    ' stack traces, anything that isn't a live debug session).  Opens the
    ' symbol session AND registers every currently-loaded module in the
    ' target so StackWalk64's SymFunctionTableAccess64 callback finds the
    ' .pdata it needs and SymGetModuleBase64 can attribute each frame to
    ' its owning module.
    '
    ' Why this isn't the default: the plain OpenSymbolSession is shaped
    ' for DebugSession, which registers modules explicitly on
    ' LOAD_DLL_DEBUG_EVENT so PDB download timing lines up with the right
    ' module (and UNLOAD_DLL_DEBUG_EVENT can drop them precisely).
    ' Auto-invading breaks that model.  One-shot walkers have no event
    ' stream, so they need the "enumerate + register everything up front"
    ' shape instead.
    '
    ' Returns the same handle OpenSymbolSession would; IntPtr.Zero on
    ' failure.  Individual LoadModule failures are logged but not fatal —
    ' a stack that touches a module we couldn't register still walks; that
    ' frame just shows blank symbol / module info.
    Public Function OpenSymbolSessionAndRegisterAll(hProcess As IntPtr, pid As Integer,
                                                     Optional debugAction As Action(Of String) = Nothing,
                                                     Optional preEnumeratedModules As List(Of ProcessModuleSnapshot.ModuleRecord) = Nothing,
                                                     Optional cacheOnly As Boolean = False) As IntPtr
        Dim hSym As IntPtr = OpenSymbolSession(hProcess, debugAction, cacheOnly)
        If hSym = IntPtr.Zero Then Return IntPtr.Zero

        ' Callers that already have a module snapshot (SehChainViewer needs one
        ' anyway to attribute frames to on-disk PE paths) can pass it in and
        ' skip a duplicate Toolhelp32 + full-address-space VirtualQueryEx sweep.
        Dim mods = If(preEnumeratedModules, ProcessModuleSnapshot.Enumerate(pid, IntPtr.Zero, True, debugAction))
        Dim registered As Integer = 0
        For Each mi In mods
            If String.IsNullOrEmpty(mi.FullPath) OrElse Not IO.File.Exists(mi.FullPath) Then Continue For
            Dim baseUL As ULong = CULng(mi.BaseAddress.ToInt64())
            If baseUL = 0UL Then Continue For
            If LoadModule(hSym, mi.FullPath, baseUL, mi.Size, debugAction) Then registered += 1
        Next
        AppUtils.DebugLog("SymSession", $"RegisterAll:registered {registered}/{mods.Count} module(s) for PID {pid}", debugAction)
        Return hSym
    End Function

    Public Sub CloseSymbolSession(hSym As IntPtr)
        If hSym = IntPtr.Zero Then Return
        SyncLock _dbgHelpLock
            Try
                SymCleanup(hSym)
            Catch
            End Try
            _sessionModules.Remove(hSym)
        End SyncLock
    End Sub

    ' Register a module with the session.  imagePath is the on-disk path from
    ' the debug event; baseAddr is where the loader mapped it.  With
    ' SYMOPT_DEFERRED_LOADS set, this is cheap — the PDB isn't touched until
    ' a symbol against this module is actually queried.
    Public Function LoadModule(hSym As IntPtr, imagePath As String, baseAddr As ULong,
                                Optional imageSize As UInteger = 0UI,
                                Optional debugAction As Action(Of String) = Nothing) As Boolean
        If hSym = IntPtr.Zero OrElse String.IsNullOrEmpty(imagePath) Then Return False
        SyncLock _dbgHelpLock
            Dim result As ULong = SymLoadModuleExW(hSym, IntPtr.Zero, imagePath, Nothing,
                                                    baseAddr, imageSize, IntPtr.Zero, 0)
            If result = 0 Then
                Dim err = Marshal.GetLastWin32Error()
                If err <> 0 Then
                    AppUtils.DebugLog("Symbols", $"LoadModule:SymLoadModuleEx('{imagePath}') failed (err {err})", debugAction)
                    Return False
                End If
                ' result=0, err=0 means "file found, no debug info available."
                ' DbgHelp still knows about the module (SymGetModuleBase64 will
                ' answer for its address range) — that's why we return True —
                ' but note it separately so the registered-count in the log
                ' isn't the only signal that this module contributes symbols.
                AppUtils.DebugLog("Symbols", $"LoadModule:{IO.Path.GetFileName(imagePath)} loaded without debug info (file found, no symbols)", debugAction)
            End If
            ' Verify the module is actually queryable after registration.
            ' Silent quirks show up here: SymLoadModuleEx can return 0 with
            ' GetLastError=0 to signal "found the file but no symbols" — and
            ' in some cases the module still isn't findable via
            ' SymGetModuleBase64, which breaks StackWalk64 unwinding into it.
            ' Only log when the check disagrees so happy-path loads stay
            ' quiet (200+ modules per attach).
            Dim verified As ULong = SymGetModuleBase64(hSym, baseAddr)
            If verified <> baseAddr Then
                AppUtils.DebugLog("Symbols", $"LoadModule:{IO.Path.GetFileName(imagePath)} at 0x{baseAddr:X} — SymLoadModuleEx returned 0x{result:X} but SymGetModuleBase64 returned 0x{verified:X}", debugAction)
            End If
            Dim set_ As HashSet(Of ULong) = Nothing
            If _sessionModules.TryGetValue(hSym, set_) Then set_.Add(baseAddr)
        End SyncLock
        Return True
    End Function

    ' Force DbgHelp to fetch this module's PDB now, so later SymFromAddr
    ' queries against it are instant.  Unload the deferred entry, temporarily
    ' clear SYMOPT_DEFERRED_LOADS, and reload — that triggers the synchronous
    ' PDB download.  A plain SymFromAddr(baseAddr) trick doesn't work here
    ' because the base address is the DOS header (no symbol there), so
    ' DbgHelp fails the lookup before triggering the deferred load.
    ' Reports success/failure via debugAction.
    Public Function PrewarmModule(hSym As IntPtr, baseAddr As ULong, imagePath As String,
                                   Optional debugAction As Action(Of String) = Nothing) As Boolean
        If hSym = IntPtr.Zero OrElse baseAddr = 0UL OrElse String.IsNullOrEmpty(imagePath) Then Return False
        ' Announce BEFORE we enter the shared DbgHelp lock so the user sees
        ' which module is being fetched during the wait — cache-hit prewarms
        ' finish in single-digit ms and the two log lines land back-to-back,
        ' but a first-time PDB download can take seconds-to-tens-of-seconds
        ' (network + symsrv unpack) and without this line the log shows a
        ' silent gap of "why is nothing happening".  The "may fetch" hint
        ' distinguishes this from "loading a known-cached PDB" without lying
        ' — we genuinely don't know until symsrv returns.
        AppUtils.DebugLog("Symbols", $"Prewarm {IO.Path.GetFileName(imagePath)}: loading PDB (may fetch)…", debugAction)
        ' Track wait-in-queue separately from actual DbgHelp work — otherwise
        ' a fast module that just got stuck behind a slow one looks slow too.
        Dim swTotal = Stopwatch.StartNew()
        Dim waitMs As Long
        Dim sw As Stopwatch
        Try
            SyncLock _dbgHelpLock
                waitMs = swTotal.ElapsedMilliseconds
                sw = Stopwatch.StartNew()
                Dim savedOpts As UInteger = SymGetOptions()
                SymSetOptions(savedOpts And (Not SYMOPT_DEFERRED_LOADS))
                Try
                    SymUnloadModule64(hSym, baseAddr)
                    Dim reloaded As ULong = SymLoadModuleExW(hSym, IntPtr.Zero, imagePath, Nothing,
                                                              baseAddr, 0UI, IntPtr.Zero, 0)
                    If reloaded = 0UL Then
                        Dim err = Marshal.GetLastWin32Error()
                        If err <> 0 Then
                            AppUtils.DebugLog("Symbols", $"Prewarm {IO.Path.GetFileName(imagePath)}: SymLoadModuleEx failed (err {err}) [work={sw.ElapsedMilliseconds}ms wait={waitMs}ms]", debugAction)
                        End If
                    End If
                Finally
                    SymSetOptions(savedOpts)
                End Try

                Dim mi As New IMAGEHLP_MODULEW64() With {
                    .SizeOfStruct = CUInt(Marshal.SizeOf(GetType(IMAGEHLP_MODULEW64)))
                }
                Dim modName = IO.Path.GetFileName(imagePath)
                If SymGetModuleInfoW64(hSym, baseAddr, mi) Then
                    modName = If(String.IsNullOrEmpty(mi.ModuleName), modName, mi.ModuleName)
                    Dim symTypeText = SymTypeToString(mi.SymType)
                    Dim pdbLoc = If(String.IsNullOrEmpty(mi.LoadedPdbName), "(no PDB path)", mi.LoadedPdbName)
                    ' Elapsed includes any PDB download; > ~50ms usually means
                    ' a network fetch, single-digit ms means disk-cache hit.
                    If mi.SymType = 3UI Then    ' SymPdb — the healthy state
                        AppUtils.DebugLog("Symbols", $"Prewarm {modName}: {symTypeText} [work={sw.ElapsedMilliseconds}ms wait={waitMs}ms]  {pdbLoc}", debugAction)
                    Else
                        AppUtils.DebugLog("Symbols", $"Prewarm {modName}: {symTypeText} [work={sw.ElapsedMilliseconds}ms wait={waitMs}ms]  {pdbLoc}  (unmatched={mi.PdbUnmatched})", debugAction)
                    End If
                Else
                    AppUtils.DebugLog("Symbols", $"Prewarm {modName}: SymGetModuleInfo failed after reload [work={sw.ElapsedMilliseconds}ms wait={waitMs}ms]", debugAction)
                End If
            End SyncLock
        Catch ex As Exception
            AppUtils.DebugLog("Symbols", $"Prewarm 0x{baseAddr:X}: exception {ex.Message} [total={swTotal.ElapsedMilliseconds}ms]", debugAction)
        End Try
        Return True
    End Function

    ' Decode SymGetModuleInfoW64's SymType enum to a short label suitable for
    ' event-log output.  Matches the SYM_TYPE values from dbghelp.h.
    Private Function SymTypeToString(t As UInteger) As String
        Select Case t
            Case 0 : Return "None"           ' SymNone — no symbols
            Case 1 : Return "COFF"
            Case 2 : Return "CodeView"
            Case 3 : Return "PDB"
            Case 4 : Return "Export"         ' export table only — no debug info
            Case 5 : Return "Deferred"       ' load not yet triggered
            Case 6 : Return "SYM"
            Case 7 : Return "DIA"
            Case 8 : Return "Virtual"
            Case Else : Return $"Type={t}"
        End Select
    End Function

    Public Function UnloadModule(hSym As IntPtr, baseAddr As ULong) As Boolean
        If hSym = IntPtr.Zero Then Return False
        SyncLock _dbgHelpLock
            Try
                SymUnloadModule64(hSym, baseAddr)
            Catch
            End Try
            Dim set_ As HashSet(Of ULong) = Nothing
            If _sessionModules.TryGetValue(hSym, set_) Then set_.Remove(baseAddr)
        End SyncLock
        Return True
    End Function

    ' Resolve absolute address → symbol name + displacement + module base.
    ' Returns False when the address isn't in any loaded module or its PDB
    ' can't be obtained.  Fast in steady state (in-memory hash lookup); the
    ' first call against a given module may block briefly while DbgHelp
    ' downloads the PDB — that's a one-time cost per session per module.
    ' lockTimeoutMs: how long to wait for the dbghelp serialisation lock
    ' before giving up and returning False.  -1 (Timeout.Infinite) matches
    ' the old SyncLock semantics and is the right default for background
    ' work (prewarm, stack walks, trace rendering) that must get a correct
    ' answer.  Callers that render into the UI on a stop (DebugSession's
    ' FormatAddr) pass a short bounded timeout so a long prewarm (combase.pdb
    ' can hold the lock for 20+ seconds) doesn't freeze the stop-handler;
    ' they already have a module+offset fallback for the False return.
    Public Function SymbolizeAddress(hSym As IntPtr, address As ULong,
                                      ByRef symbolName As String,
                                      ByRef displacement As ULong,
                                      ByRef moduleBase As ULong,
                                      Optional lockTimeoutMs As Integer = Timeout.Infinite) As Boolean
        symbolName = ""
        displacement = 0UL
        moduleBase = 0UL
        If hSym = IntPtr.Zero OrElse address = 0UL Then Return False

        Dim locked As Boolean = False
        Try
            Monitor.TryEnter(_dbgHelpLock, lockTimeoutMs, locked)
            If Not locked Then Return False
            Return SymFromAddrRaw(hSym, address, symbolName, displacement, moduleBase)
        Finally
            If locked Then Monitor.Exit(_dbgHelpLock)
        End Try
    End Function

    Public Function GetLineForAddress(hSym As IntPtr, address As ULong,
                                       ByRef fileName As String,
                                       ByRef lineNumber As Integer) As Boolean
        fileName = ""
        lineNumber = 0
        If hSym = IntPtr.Zero OrElse address = 0UL Then Return False

        SyncLock _dbgHelpLock
            Dim line As IMAGEHLP_LINEW64
            line.SizeOfStruct = CUInt(Marshal.SizeOf(GetType(IMAGEHLP_LINEW64)))
            Dim disp As UInteger = 0UI
            If Not SymGetLineFromAddrW64(hSym, address, disp, line) Then Return False
            If line.FileName <> IntPtr.Zero Then
                fileName = Marshal.PtrToStringUni(line.FileName)
            End If
            lineNumber = CInt(line.LineNumber)
        End SyncLock
        Return True
    End Function

    ' Return the short module name (e.g. "ntdll.dll") for an already-loaded
    ' module base.  Empty string if the base isn't known to the session.
    ' lockTimeoutMs: same semantics as SymbolizeAddress — -1 for the old
    ' blocking behaviour, or a short bound for UI-side callers that have
    ' a fallback for the "" return.
    Public Function GetModuleShortName(hSym As IntPtr, baseAddr As ULong,
                                        Optional lockTimeoutMs As Integer = Timeout.Infinite) As String
        If hSym = IntPtr.Zero OrElse baseAddr = 0UL Then Return ""
        Dim locked As Boolean = False
        Try
            Monitor.TryEnter(_dbgHelpLock, lockTimeoutMs, locked)
            If Not locked Then Return ""
            Dim mi As New IMAGEHLP_MODULEW64() With {
                .SizeOfStruct = CUInt(Marshal.SizeOf(GetType(IMAGEHLP_MODULEW64)))
            }
            If Not SymGetModuleInfoW64(hSym, baseAddr, mi) Then Return ""
            Dim s = mi.ModuleName
            If String.IsNullOrEmpty(s) Then Return ""
            ' ModuleName has no extension; append .dll unless it already looks like the exe.
            Return s
        Finally
            If locked Then Monitor.Exit(_dbgHelpLock)
        End Try
    End Function

    ' Walk the given thread's stack and return one StackFrameInfo per frame,
    ' symbolised.  Handles both native x64 and WoW64 (32-bit-on-x64) targets;
    ' pass is32=True for the latter so the walker uses Wow64GetThreadContext,
    ' the WOW64_CONTEXT layout, and IMAGE_FILE_MACHINE_I386 to StackWalk64.
    ' Assumes hProcess is the debuggee's process handle opened with
    ' PROCESS_VM_READ | PROCESS_QUERY_INFORMATION.  Callers are expected to
    ' invoke this only when the debug session is stopped so all threads are
    ' already suspended — we still Suspend/Resume defensively.
    ' Returns an empty list on failure; never throws.
    ' lockTimeoutMs: how long to wait for the dbghelp lock before giving
    ' up and returning an empty list.  -1 (Timeout.Infinite) is the right
    ' default for background work (trace rendering, offline analysis).
    ' The UI stop-handler passes a short bound so a long prewarm doesn't
    ' freeze the Call Stack pane; its empty-list fallback is the same
    ' "(no frames)" placeholder it already shows for a dead thread, and
    ' the user can refresh after prewarm finishes.
    Public Function WalkThreadStack(hSym As IntPtr, hProcess As IntPtr, threadId As UInteger,
                                     Optional maxFrames As Integer = 64,
                                     Optional debugAction As Action(Of String) = Nothing,
                                     Optional is32 As Boolean = False,
                                     Optional resolveSymbols As Boolean = True,
                                     Optional lockTimeoutMs As Integer = Timeout.Infinite) As List(Of StackFrameInfo)
        Dim frames As New List(Of StackFrameInfo)()
        If hSym = IntPtr.Zero OrElse hProcess = IntPtr.Zero Then Return frames

        Dim sw = Stopwatch.StartNew()
        Dim hThread As IntPtr = OpenThread_(THREAD_GET_CTX_ACCESS, False, threadId)
        If hThread = IntPtr.Zero Then
            AppUtils.DebugLog("StackWalk", $"OpenThread({threadId}) failed (err {Marshal.GetLastWin32Error()})", debugAction)
            Return frames
        End If

        ' Buffer is sized for x64 CONTEXT since it's the larger of the two;
        ' the WOW64 path uses the first WOW64_CTX_BUF_SIZE bytes.
        Dim rawBuf As IntPtr = Marshal.AllocHGlobal(CTX_BUF_SIZE + 16)
        Dim ctx As IntPtr = New IntPtr((rawBuf.ToInt64() + 15L) And (Not 15L))
        Try
            ' SuspendThread returns (DWORD)-1 on failure — most commonly on a
            ' Protected Process Light (PPL) target that we opened but cannot
            ' suspend.  Log and press on: the walk may still succeed with a
            ' racy context, but the caller needs to know the results are not
            ' from a quiesced thread.
            Dim prevSuspend As UInteger = SuspendThread_(hThread)
            If prevSuspend = &HFFFFFFFFUI Then
                AppUtils.DebugLog("StackWalk", $"SuspendThread({threadId}) failed (err {Marshal.GetLastWin32Error()}); walking a running thread — frames may be unstable", debugAction)
            End If
            Try
                Dim sf As STACKFRAME64
                sf.Params = New ULong() {0UL, 0UL, 0UL, 0UL}
                sf.Reserved = New ULong() {0UL, 0UL, 0UL}
                sf.KdHelp.Reserved0 = New ULong() {0UL, 0UL}
                sf.AddrPC.Mode = AddrModeFlat
                sf.AddrFrame.Mode = AddrModeFlat
                sf.AddrStack.Mode = AddrModeFlat

                Dim machine As UInteger
                If is32 Then
                    For i As Integer = 0 To WOW64_CTX_BUF_SIZE - 1
                        Marshal.WriteByte(ctx, i, 0)
                    Next
                    Marshal.WriteInt32(ctx, WOW64_CTX_FLAGS_OFF, CInt(WOW64_CTX_FULL))
                    If Not Wow64GetThreadContext_(hThread, ctx) Then
                        AppUtils.DebugLog("StackWalk", $"Wow64GetThreadContext failed (err {Marshal.GetLastWin32Error()})", debugAction)
                        Return frames
                    End If
                    ' EIP/EBP/ESP are 32-bit fields — zero-extend into the
                    ' 64-bit STACKFRAME64 slots.  ReadInt32 followed by
                    ' &HFFFFFFFFL mask avoids OverflowException when EIP
                    ' happens to have the high bit set (0x80000000+ user
                    ' addresses on /LARGEADDRESSAWARE processes).
                    sf.AddrPC.Offset = CULng(Marshal.ReadInt32(ctx, WOW64_CTX_EIP_OFF) And &HFFFFFFFFL)
                    sf.AddrFrame.Offset = CULng(Marshal.ReadInt32(ctx, WOW64_CTX_EBP_OFF) And &HFFFFFFFFL)
                    sf.AddrStack.Offset = CULng(Marshal.ReadInt32(ctx, WOW64_CTX_ESP_OFF) And &HFFFFFFFFL)
                    machine = IMAGE_FILE_MACHINE_I386
                Else
                    For i As Integer = 0 To CTX_BUF_SIZE - 1
                        Marshal.WriteByte(ctx, i, 0)
                    Next
                    Marshal.WriteInt32(ctx, CTX_FLAGS_OFF, CInt(CTX_FULL))
                    If Not GetThreadContext_(hThread, ctx) Then
                        AppUtils.DebugLog("StackWalk", $"GetThreadContext failed (err {Marshal.GetLastWin32Error()})", debugAction)
                        Return frames
                    End If
                    sf.AddrPC.Offset = CULng(Marshal.ReadInt64(ctx, CTX_RIP_OFF))
                    sf.AddrFrame.Offset = CULng(Marshal.ReadInt64(ctx, CTX_RBP_OFF))
                    sf.AddrStack.Offset = CULng(Marshal.ReadInt64(ctx, CTX_RSP_OFF))
                    machine = IMAGE_FILE_MACHINE_AMD64
                End If

                Dim lockHeld As Boolean = False
                Try
                    Monitor.TryEnter(_dbgHelpLock, lockTimeoutMs, lockHeld)
                    If Not lockHeld Then
                        AppUtils.DebugLog("StackWalk", $"dbghelp lock not acquired within {lockTimeoutMs}ms (prewarm busy?); walk skipped for TID {threadId}", debugAction)
                        Return frames
                    End If
                    EnsureWalkerCallbacks()
                    If _pFnTableAccess = IntPtr.Zero OrElse _pFnGetModBase = IntPtr.Zero Then
                        AppUtils.DebugLog("StackWalk", $"callback pointers unresolved (TableAccess=0x{_pFnTableAccess.ToInt64():X}, GetModBase=0x{_pFnGetModBase.ToInt64():X}); walk will stop at frame 0", debugAction)
                    End If
                    Dim idx As Integer = 0
                    Do While idx < maxFrames
                        If Not StackWalk64(machine, hSym, hThread, sf,
                                            ctx, IntPtr.Zero,
                                            _pFnTableAccess, _pFnGetModBase, IntPtr.Zero) Then
                            Dim err = Marshal.GetLastWin32Error()
                            ' Walk terminating is expected on every call — natural end of
                            ' stack (err 0) or a corrupted/unreadable frame pointer (err 487)
                            ' for JIT / COM callback / freshly-created thread stacks.  The
                            ' Call Stack pane already shows what we got; a diagnostic per
                            ' walk would flood the log every time the user clicks a thread.
                            Exit Do
                        End If
                        If sf.AddrPC.Offset = 0UL Then
                            ' Walk reached end of stack cleanly — silent, no log noise.
                            Exit Do
                        End If

                        Dim frame As New StackFrameInfo With {
                            .FrameIndex = idx,
                            .AddrPc = sf.AddrPC.Offset,
                            .AddrFrame = sf.AddrFrame.Offset,
                            .AddrStack = sf.AddrStack.Offset,
                            .AddrReturn = sf.AddrReturn.Offset
                        }

                        Dim frameModBase As ULong = 0UL
                        If resolveSymbols Then
                            ' SymFromAddr is the expensive one — first hit against
                            ' a module can trigger a synchronous PDB download from
                            ' symsrv.  Skip entirely for callers (SehChainViewer)
                            ' that only need PC + module base.
                            Dim frameSym As String = ""
                            Dim frameDisp As ULong = 0UL
                            If SymFromAddrRaw(hSym, sf.AddrPC.Offset, frameSym, frameDisp, frameModBase) Then
                                frame.SymbolName = frameSym
                                frame.SymbolDisplacement = frameDisp
                            End If
                        End If

                        ' Always populate ModuleBase / ModuleShortName when the
                        ' address is in ANY registered module, even if SymFromAddr
                        ' failed above (module without a public PDB, address in
                        ' a data section, etc.).  Lets the UI show
                        ' "davclnt.dll+0x2F4B" instead of "?".  A SymGetModuleBase64=0
                        ' return here is common — DbgHelp intermittently loses
                        ' modules from its internal list even after successful
                        ' registration (davclnt.dll, nvwgf2umx.dll, urlmon.dll
                        ' are all frequent offenders).  We stay quiet and let the
                        ' DebugSession-level fallback (_modules lookup) recover;
                        ' it logs only when even that comes up empty.
                        If frameModBase = 0UL Then
                            frameModBase = SymGetModuleBase64(hSym, sf.AddrPC.Offset)
                        End If
                        If frameModBase <> 0UL Then
                            frame.ModuleBase = frameModBase
                            Dim mi As New IMAGEHLP_MODULEW64() With {
                                .SizeOfStruct = CUInt(Marshal.SizeOf(GetType(IMAGEHLP_MODULEW64)))
                            }
                            If SymGetModuleInfoW64(hSym, frameModBase, mi) Then
                                frame.ModuleShortName = mi.ModuleName
                            End If
                        End If

                        If resolveSymbols Then
                            ' SymGetLineFromAddr can also trigger a PDB fetch on
                            ' first hit — same reason to skip when the caller
                            ' doesn't need source info.
                            Dim line As IMAGEHLP_LINEW64
                            line.SizeOfStruct = CUInt(Marshal.SizeOf(GetType(IMAGEHLP_LINEW64)))
                            Dim lineDisp As UInteger = 0UI
                            If SymGetLineFromAddrW64(hSym, sf.AddrPC.Offset, lineDisp, line) Then
                                If line.FileName <> IntPtr.Zero Then
                                    frame.FileName = Marshal.PtrToStringUni(line.FileName)
                                End If
                                frame.LineNumber = CInt(line.LineNumber)
                            End If
                        End If

                        frames.Add(frame)
                        idx += 1
                    Loop
                Finally
                    If lockHeld Then Monitor.Exit(_dbgHelpLock)
                End Try
            Finally
                ResumeThread_(hThread)
            End Try
        Finally
            Marshal.FreeHGlobal(rawBuf)
            CloseHandle_(hThread)
        End Try

        Return frames
    End Function

End Module
