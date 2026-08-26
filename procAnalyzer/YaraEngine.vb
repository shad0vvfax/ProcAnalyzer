Option Strict On
Option Infer On

Imports System.IO
Imports System.Runtime.InteropServices

' ---------------------------------------------------------------------------
' YaraEngine — minimal P/Invoke wrapper around libyara64.dll (built from
' VirusTotal/yara at 4.5.x with PE, dotnet, hash, cuckoo modules and
' OpenSSL/jansson statically linked in).
'
' Scope of this module is Phase 1: rule compilation and byte-buffer scan.
' Higher-level integration (auto-load on startup, wire into ScanPeFile,
' surface matches as Findings, UI tab, exporters) is layered on top in
' MalwareScanner / MalwareScanReportForm.
'
' Threading: yr_rules_scan_mem is synchronous and the callback fires on
' the calling thread before the function returns, so the scan callback's
' closure over the matches list is safe without explicit locking. Global
' yr_initialize / yr_finalize is a process-lifetime one-shot, protected
' by SyncLock in EnsureInitialized.
'
' Native ABI notes: DECLARE_REFERENCE in yr_rules.h resolves to a plain
' pointer for a normal DLL build (the DLL we ship, YR_LINKED / no
' YR_RELATIVE_ADDRESSING), so YR_RULE's identifier and tags fields are
' just pointers at fixed offsets. If a future libyara build ever flips
' to relative addressing, ReadRuleIdentifier below would need to switch
' to reading 32-bit offsets from the same slots.
' ---------------------------------------------------------------------------
Public Module YaraEngine

    Private Const YaraDll As String = "libyara64.dll"

    ' YARA callback message codes — from yara.h
    Private Const CALLBACK_MSG_RULE_MATCHING As Integer = 1
    Private Const CALLBACK_MSG_RULE_NOT_MATCHING As Integer = 2
    Private Const CALLBACK_MSG_IMPORT_MODULE As Integer = 3
    Private Const CALLBACK_MSG_MODULE_IMPORTED As Integer = 4
    Private Const CALLBACK_MSG_SCAN_FINISHED As Integer = 5
    Private Const CALLBACK_MSG_CONSOLE_LOG As Integer = 6
    Private Const CALLBACK_MSG_TOO_MANY_MATCHES As Integer = 7

    Private Const CALLBACK_CONTINUE As Integer = 0
    Private Const CALLBACK_ABORT As Integer = 1
    Private Const CALLBACK_ERROR As Integer = 2

    ' Compiler error levels — from yara.h
    Private Const YARA_ERROR_LEVEL_ERROR As Integer = 0
    Private Const YARA_ERROR_LEVEL_WARNING As Integer = 1

    Private Const ERROR_SUCCESS As Integer = 0

    ' ── P/Invoke declarations ──────────────────────────────────────────────

    <DllImport(YaraDll, CallingConvention:=CallingConvention.Cdecl)>
    Private Function yr_initialize() As Integer
    End Function

    <DllImport(YaraDll, CallingConvention:=CallingConvention.Cdecl)>
    Private Function yr_finalize() As Integer
    End Function

    <DllImport(YaraDll, CallingConvention:=CallingConvention.Cdecl)>
    Private Function yr_compiler_create(ByRef compiler As IntPtr) As Integer
    End Function

    <DllImport(YaraDll, CallingConvention:=CallingConvention.Cdecl)>
    Private Sub yr_compiler_destroy(compiler As IntPtr)
    End Sub

    <DllImport(YaraDll, CallingConvention:=CallingConvention.Cdecl, CharSet:=CharSet.Ansi, BestFitMapping:=False)>
    Private Function yr_compiler_add_string(compiler As IntPtr,
                                            <MarshalAs(UnmanagedType.LPStr)> rulesString As String,
                                            <MarshalAs(UnmanagedType.LPStr)> ns As String) As Integer
    End Function

    ' yr_compiler_add_fd on Windows takes a HANDLE. Using add_fd (rather
    ' than add_string on the file contents) lets YARA resolve `include`
    ' directives relative to the rule file's own path.
    <DllImport(YaraDll, CallingConvention:=CallingConvention.Cdecl, CharSet:=CharSet.Ansi, BestFitMapping:=False)>
    Private Function yr_compiler_add_fd(compiler As IntPtr, fd As IntPtr,
                                        <MarshalAs(UnmanagedType.LPStr)> ns As String,
                                        <MarshalAs(UnmanagedType.LPStr)> fileName As String) As Integer
    End Function

    <DllImport(YaraDll, CallingConvention:=CallingConvention.Cdecl)>
    Private Function yr_compiler_get_rules(compiler As IntPtr, ByRef rules As IntPtr) As Integer
    End Function

    ' UnmanagedFunctionPointer forces cdecl marshalling — a delegate without
    ' this attribute defaults to StdCall on Windows, which is a stack-corrupting
    ' mismatch with libyara's cdecl callbacks on x86. On x64 both conventions
    ' compile to the same Microsoft x64 ABI, so this is defensive there, but
    ' making it explicit avoids the pitfall if a 32-bit build ever ships.
    <UnmanagedFunctionPointer(CallingConvention.Cdecl)>
    Private Delegate Sub YrCompilerCallback(errorLevel As Integer, fileName As IntPtr,
                                             lineNumber As Integer, rule As IntPtr,
                                             message As IntPtr, userData As IntPtr)

    <DllImport(YaraDll, CallingConvention:=CallingConvention.Cdecl)>
    Private Sub yr_compiler_set_callback(compiler As IntPtr, callback As YrCompilerCallback, userData As IntPtr)
    End Sub

    <DllImport(YaraDll, CallingConvention:=CallingConvention.Cdecl)>
    Private Sub yr_rules_destroy(rules As IntPtr)
    End Sub

    <UnmanagedFunctionPointer(CallingConvention.Cdecl)>
    Private Delegate Function YrScanCallback(context As IntPtr, message As Integer,
                                              messageData As IntPtr, userData As IntPtr) As Integer

    <DllImport(YaraDll, CallingConvention:=CallingConvention.Cdecl)>
    Private Function yr_rules_scan_mem(rules As IntPtr,
                                        buffer As Byte(),
                                        bufferSize As UIntPtr,
                                        flags As Integer,
                                        callback As YrScanCallback,
                                        userData As IntPtr,
                                        timeoutSeconds As Integer) As Integer
    End Function

    ' Preloader — Windows resolves DllImport lookups against modules that
    ' are already loaded in the process, so LoadLibraryW-ing the bundled
    ' libyara64.dll from Includes\ before any yr_* call binds every P/Invoke
    ' to that copy rather than searching PATH / System32. Mirrors the
    ' pattern SymbolResolver uses for dbghelp.dll and symsrv.dll.
    <DllImport("kernel32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function LoadLibraryW(lpLibFileName As String) As IntPtr
    End Function

    ' Win32 file APIs used to hand libyara a real HANDLE for yr_compiler_add_fd.
    ' We need this path (rather than the simpler add_string route on file
    ' contents) so YARA can resolve `include` directives relative to the
    ' rule file's own directory.
    <DllImport("kernel32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function CreateFileW(lpFileName As String, dwDesiredAccess As UInteger,
                                  dwShareMode As UInteger, lpSecurityAttributes As IntPtr,
                                  dwCreationDisposition As UInteger, dwFlagsAndAttributes As UInteger,
                                  hTemplateFile As IntPtr) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function CloseHandle(hObject As IntPtr) As Boolean
    End Function

    Private ReadOnly INVALID_HANDLE_VALUE As IntPtr = New IntPtr(-1)
    Private Const GENERIC_READ As UInteger = &H80000000UI
    Private Const FILE_SHARE_READ As UInteger = &H1UI
    Private Const OPEN_EXISTING As UInteger = 3UI
    Private Const FILE_ATTRIBUTE_NORMAL As UInteger = &H80UI

    ' ── Public model ───────────────────────────────────────────────────────

    Public Class YaraMatch
        Public Property RuleName As String = ""
        Public Property [Namespace] As String = ""
        Public Property Tags As New List(Of String)
    End Class

    Public Class LoadedRules
        Implements IDisposable

        Friend RulesPtr As IntPtr

        ' Populated during LoadRulesFromDirectory / -FromString — a mix of
        ' compiler errors (won't produce a rule) and warnings (will).
        ' Surfaced in the report UI so a broken rule file doesn't silently
        ' disappear.
        Public Property CompileMessages As New List(Of String)
        Public Property RuleCount As Integer
        Public Property LoadedFrom As String = ""

        Public Sub Dispose() Implements IDisposable.Dispose
            If RulesPtr <> IntPtr.Zero Then
                Try
                    yr_rules_destroy(RulesPtr)
                Catch
                End Try
                RulesPtr = IntPtr.Zero
            End If
        End Sub
    End Class

    ' ── State ──────────────────────────────────────────────────────────────

    Private _initialized As Boolean
    Private _initLock As New Object()
    Private _dllLoaded As Boolean

    ' When true, LoadRulesFromDirectory emits one log line per rule file
    ' it hands to libyara (plus the post-compile / get_rules step markers).
    ' Off by default because on the full public rule pack it's ~570 log
    ' lines every reload; on when a native libyara crash needs pinpointing
    ' to the exact file that provoked it.
    Public Property VerboseRuleLoading As Boolean = False

    ' The compiler callback is stored in a module-level field for the
    ' duration of a compile so the GC can't collect the delegate while
    ' native code still holds a function pointer to its thunk. Localised
    ' per-compile via LoadRulesFromDirectory's Try/Finally.
    Private _currentCompilerCallback As YrCompilerCallback
    Private _currentCompilerMessages As List(Of String)

    ' ── Init / preload ────────────────────────────────────────────────────

    Private Sub EnsureLibraryLoaded()
        If _dllLoaded Then Return
        SyncLock _initLock
            If _dllLoaded Then Return
            Try
                Dim exeDir = Path.GetDirectoryName(Reflection.Assembly.GetExecutingAssembly().Location)
                If Not String.IsNullOrEmpty(exeDir) Then
                    Dim dllPath As String = Path.Combine(exeDir, "Includes", YaraDll)
                    If File.Exists(dllPath) Then
                        Dim h = LoadLibraryW(dllPath)
                        If h = IntPtr.Zero Then
                            AppUtils.Log("YARA", $"LoadLibraryW of {dllPath} failed (Win32 err {Marshal.GetLastWin32Error()}); DllImport will fall back to search path.")
                        End If
                    Else
                        AppUtils.Log("YARA", $"{dllPath} not found — YARA support will be unavailable.")
                    End If
                End If
            Catch ex As Exception
                AppUtils.Log("YARA", $"EnsureLibraryLoaded failed: {ex.Message}")
            End Try
            _dllLoaded = True
        End SyncLock
    End Sub

    Private Function EnsureInitialized() As Boolean
        If _initialized Then Return True
        EnsureLibraryLoaded()
        SyncLock _initLock
            If _initialized Then Return True
            Try
                Dim rc = yr_initialize()
                If rc <> ERROR_SUCCESS Then
                    AppUtils.Log("YARA", $"yr_initialize failed: {rc}")
                    Return False
                End If
                ' yr_finalize releases global thread-local storage and other
                ' one-shot state — safe to call at process exit; failing to
                ' call it leaks a bit but doesn't crash.
                AddHandler AppDomain.CurrentDomain.ProcessExit,
                    Sub(s As Object, e As EventArgs)
                        Try
                            yr_finalize()
                        Catch
                        End Try
                    End Sub
                _initialized = True
                Return True
            Catch ex As Exception
                AppUtils.Log("YARA", $"EnsureInitialized failed: {ex.Message}")
                Return False
            End Try
        End SyncLock
    End Function

    ' ── Public API ────────────────────────────────────────────────────────

    ' Returns True if libyara64.dll is present and yr_initialize succeeded.
    ' Callers can use this to skip building a YARA UI / feature path when
    ' the DLL wasn't shipped.
    Public Function IsAvailable() As Boolean
        Return EnsureInitialized()
    End Function

    ' ── Process-wide default rule set (Includes\yara_rules\) ──────────────
    '
    ' The malware scanner calls GetDefaultRules() once per scan; we compile
    ' the on-disk rule set exactly once and hold the resulting YR_RULES* for
    ' the rest of the process. Rebuilds cost seconds for large rule packs
    ' (thousands of rules), so re-compiling per scan would make batch mode
    ' unusable.
    '
    ' Rule authors editing files on disk can force a recompile via
    ' ReloadDefaultRules() — hook this up to a menu item / a filesystem
    ' watcher later. For now it's a manual API.

    Private _defaultRules As LoadedRules
    Private _defaultRulesLock As New Object()

    Private Function DefaultRulesDirectory() As String
        Try
            Dim exeDir = Path.GetDirectoryName(Reflection.Assembly.GetExecutingAssembly().Location)
            If String.IsNullOrEmpty(exeDir) Then Return ""
            Return Path.Combine(exeDir, "Includes", "yara_rules")
        Catch
            Return ""
        End Try
    End Function

    ' Lazy-compile the on-disk rule set on first call, then cache. Returns
    ' Nothing when YARA is unavailable, the rule directory is missing, or
    ' a .disabled marker file exists in the rule directory (all non-fatal
    ' — callers just skip the YARA pass).
    '
    ' The .disabled marker is a kill-switch for bisecting a native libyara
    ' crash without editing code: touch Includes\yara_rules\.disabled to
    ' turn YARA off, delete it (and click Reload YARA Rules) to turn it
    ' back on. Handy when a specific rule is fastfail-ing the process and
    ' you need scans working while you narrow down the offender.
    Public Function GetDefaultRules() As LoadedRules
        If _defaultRules IsNot Nothing Then Return _defaultRules
        SyncLock _defaultRulesLock
            If _defaultRules IsNot Nothing Then Return _defaultRules
            If Not EnsureInitialized() Then Return Nothing
            Dim dir = DefaultRulesDirectory()
            If String.IsNullOrEmpty(dir) OrElse Not Directory.Exists(dir) Then
                AppUtils.Log("YARA", $"No rule directory at {dir}; YARA scan pass will be skipped.")
                Return Nothing
            End If
            Dim killSwitch = Path.Combine(dir, ".disabled")
            If File.Exists(killSwitch) Then
                AppUtils.Log("YARA", $"Kill-switch present ({killSwitch}); YARA scan pass will be skipped. Delete the file and reload rules to re-enable.")
                Return Nothing
            End If
            Dim rules = LoadRulesFromDirectory(dir)
            If rules.RulesPtr = IntPtr.Zero Then
                AppUtils.Log("YARA", $"No usable rules compiled from {dir}. First few messages: {String.Join("; ", rules.CompileMessages.Take(5))}")
                Return Nothing
            End If
            AppUtils.Log("YARA", $"Loaded {rules.RuleCount} rule(s) from {dir}" &
                         If(rules.CompileMessages.Count = 0, "",
                            $" ({rules.CompileMessages.Count} compile message(s))."))
            _defaultRules = rules
            Return _defaultRules
        End SyncLock
    End Function

    ' Drops the cached compiled rule set and rebuilds it on the next call.
    ' Safe to call from a UI thread — the rebuild itself happens lazily.
    Public Sub ReloadDefaultRules()
        SyncLock _defaultRulesLock
            Dim old = _defaultRules
            _defaultRules = Nothing
            If old IsNot Nothing Then old.Dispose()
        End SyncLock
    End Sub

    ' Walks dir recursively, compiling every .yar / .yara file into a
    ' single YR_RULES set. Files that fail to compile don't stop the load
    ' — they get logged into CompileMessages and skipped. Rules use the
    ' file's basename as the namespace so two rules with the same name
    ' in different files don't collide.
    Public Function LoadRulesFromDirectory(dir As String,
                                            Optional debugAction As Action(Of String) = Nothing) As LoadedRules
        Dim result As New LoadedRules() With {.LoadedFrom = dir}
        If Not EnsureInitialized() Then
            result.CompileMessages.Add("libyara64.dll not loaded — YARA disabled.")
            Return result
        End If
        If String.IsNullOrEmpty(dir) OrElse Not Directory.Exists(dir) Then
            result.CompileMessages.Add($"Rules directory not found: {dir}")
            Return result
        End If

        Dim compilerPtr As IntPtr
        Dim createRc = yr_compiler_create(compilerPtr)
        If createRc <> ERROR_SUCCESS Then
            result.CompileMessages.Add($"yr_compiler_create failed: {createRc}")
            Return result
        End If

        Try
            Dim messages As New List(Of String)
            _currentCompilerMessages = messages
            _currentCompilerCallback = New YrCompilerCallback(AddressOf CompilerErrorCallback)
            yr_compiler_set_callback(compilerPtr, _currentCompilerCallback, IntPtr.Zero)

            Dim files = Directory.EnumerateFiles(dir, "*.*", SearchOption.AllDirectories).
                        Where(Function(f)
                                  Dim ext = Path.GetExtension(f).ToLowerInvariant()
                                  Return ext = ".yar" OrElse ext = ".yara"
                              End Function).
                        ToList()

            ' Summary line always logs. Per-file / step-marker logs below
            ' are gated behind VerboseRuleLoading — see the property comment
            ' on why. Toggled from MainAppForm's "Debug .yar Loading" menu.
            AppUtils.Log("YARA", $"Compiling {files.Count} rule file(s) from {dir}")

            For Each f In files
                Dim hFile As IntPtr = INVALID_HANDLE_VALUE
                Try
                    If VerboseRuleLoading Then AppUtils.Log("YARA", $"add_fd: {f}")
                    hFile = CreateFileW(f, GENERIC_READ, FILE_SHARE_READ, IntPtr.Zero,
                                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero)
                    If hFile = INVALID_HANDLE_VALUE Then
                        messages.Add($"[open-error] {f}: Win32 err {Marshal.GetLastWin32Error()}")
                        Continue For
                    End If
                    ' The file_name argument here is what YARA uses BOTH for
                    ' error messages AND as the base path for resolving
                    ' `include` directives, so passing the full path is
                    ' required — otherwise an `include "shared.yar"` sibling
                    ' won't be found. Namespace stays scoped to the file so
                    ' two rules with the same name in different files don't
                    ' collide.
                    Dim ns = Path.GetFileNameWithoutExtension(f)
                    Dim addRc = yr_compiler_add_fd(compilerPtr, hFile, ns, f)
                    If addRc > 0 Then
                        AppUtils.DebugLog("YARA", $"{addRc} error(s) in {f}", debugAction)
                    End If
                Catch ex As Exception
                    messages.Add($"[read-error] {f}: {ex.Message}")
                Finally
                    If hFile <> INVALID_HANDLE_VALUE Then
                        Try
                            CloseHandle(hFile)
                        Catch
                        End Try
                    End If
                End Try
            Next

            If VerboseRuleLoading Then AppUtils.Log("YARA", $"compilation phase done; calling yr_compiler_get_rules...")
            Dim rulesPtr As IntPtr
            Dim getRc = yr_compiler_get_rules(compilerPtr, rulesPtr)
            If VerboseRuleLoading Then AppUtils.Log("YARA", $"yr_compiler_get_rules returned {getRc}")
            If getRc <> ERROR_SUCCESS Then
                messages.Add($"yr_compiler_get_rules failed: {getRc}")
            Else
                result.RulesPtr = rulesPtr
                result.RuleCount = CountRules(rulesPtr)
            End If

            result.CompileMessages.AddRange(messages)
        Finally
            _currentCompilerCallback = Nothing
            _currentCompilerMessages = Nothing
            Try
                yr_compiler_destroy(compilerPtr)
            Catch
            End Try
        End Try

        Return result
    End Function

    Public Function LoadRulesFromString(rulesText As String,
                                         Optional namespaceName As String = "default") As LoadedRules
        Dim result As New LoadedRules() With {.LoadedFrom = "<string>"}
        If Not EnsureInitialized() Then
            result.CompileMessages.Add("libyara64.dll not loaded — YARA disabled.")
            Return result
        End If

        Dim compilerPtr As IntPtr
        If yr_compiler_create(compilerPtr) <> ERROR_SUCCESS Then
            result.CompileMessages.Add("yr_compiler_create failed")
            Return result
        End If

        Try
            Dim messages As New List(Of String)
            _currentCompilerMessages = messages
            _currentCompilerCallback = New YrCompilerCallback(AddressOf CompilerErrorCallback)
            yr_compiler_set_callback(compilerPtr, _currentCompilerCallback, IntPtr.Zero)

            yr_compiler_add_string(compilerPtr, rulesText, namespaceName)

            Dim rulesPtr As IntPtr
            If yr_compiler_get_rules(compilerPtr, rulesPtr) = ERROR_SUCCESS Then
                result.RulesPtr = rulesPtr
                result.RuleCount = CountRules(rulesPtr)
            End If
            result.CompileMessages.AddRange(messages)
        Finally
            _currentCompilerCallback = Nothing
            _currentCompilerMessages = Nothing
            Try : yr_compiler_destroy(compilerPtr) : Catch : End Try
        End Try

        Return result
    End Function

    ' Runs every rule in `rules` over `data`. Returns one YaraMatch per
    ' matching rule. Timeout is per-scan (safety net against pathological
    ' rules — 30 s is more than enough for typical PE-size buffers, but a
    ' rule with a runaway regex could still burn through it).
    Public Function ScanBytes(rules As LoadedRules,
                              data As Byte(),
                              Optional timeoutSeconds As Integer = 30) As List(Of YaraMatch)
        Dim matches As New List(Of YaraMatch)
        If rules Is Nothing OrElse rules.RulesPtr = IntPtr.Zero Then Return matches
        If data Is Nothing OrElse data.Length = 0 Then Return matches
        If Not EnsureInitialized() Then Return matches

        ' Local capture keeps the delegate reachable for the duration of
        ' the (synchronous) scan call — the closure references matches
        ' from the outer scope, and the delegate variable itself lives
        ' until yr_rules_scan_mem returns.
        Dim callback As YrScanCallback =
            Function(ctx As IntPtr, message As Integer, messageData As IntPtr, userData As IntPtr) As Integer
                If message = CALLBACK_MSG_RULE_MATCHING Then
                    Try
                        Dim m = ReadMatchedRule(messageData)
                        If m IsNot Nothing Then matches.Add(m)
                    Catch ex As Exception
                        AppUtils.Log("YARA", $"scan callback: {ex.Message}")
                    End Try
                End If
                Return CALLBACK_CONTINUE
            End Function

        Try
            Dim rc = yr_rules_scan_mem(rules.RulesPtr, data, New UIntPtr(CULng(data.Length)),
                                        0, callback, IntPtr.Zero, timeoutSeconds)
            If rc <> ERROR_SUCCESS Then
                AppUtils.Log("YARA", $"yr_rules_scan_mem returned {rc}")
            End If
        Catch ex As Exception
            AppUtils.Log("YARA", $"ScanBytes failed: {ex.Message}")
        Finally
            ' Load-bearing GC.KeepAlive: the JIT can consider a Dim'd delegate
            ' dead as soon as the P/Invoke starts, and under scan-loop GC
            ' pressure the callback thunk gets collected while YARA still
            ' holds its function pointer. When it fires next, CFG kicks in
            ' and the process __fastfails with STATUS_STACK_BUFFER_OVERRUN
            ' (0xC0000409) — uncatchable, VS just sees the exit code, JIT
            ' debugger picks up the corpse. Keeping the delegate reachable
            ' past the call is the fix.
            GC.KeepAlive(callback)
        End Try

        Return matches
    End Function

    ' ── Internals ─────────────────────────────────────────────────────────

    ' YR_RULE layout (YARA 4.5.x, x64, YR_LINKED — the default DLL build):
    '   offset 0 : int32 flags
    '   offset 4 : int32 num_atoms
    '   offset 8 : const char* identifier
    '   offset 16: const char* tags       (series of \0-terminated strings, ended by an extra \0)
    '   offset 24: YR_META* metas
    '   offset 32: YR_STRING* strings
    '   offset 40: YR_NAMESPACE* ns       (YR_NAMESPACE: int32 idx + pad + char* name)
    Private Function ReadMatchedRule(rulePtr As IntPtr) As YaraMatch
        If rulePtr = IntPtr.Zero Then Return Nothing
        Dim m As New YaraMatch()

        Dim identifierPtr = Marshal.ReadIntPtr(rulePtr, 8)
        If identifierPtr <> IntPtr.Zero Then
            m.RuleName = If(Marshal.PtrToStringAnsi(identifierPtr), "")
        End If

        Dim tagsPtr = Marshal.ReadIntPtr(rulePtr, 16)
        If tagsPtr <> IntPtr.Zero Then
            Dim offset As Integer = 0
            ' Cap the walk at a defensive bound to avoid an unbounded read
            ' if a bad/corrupt tags block never has the double-null terminator.
            While offset < 4096
                Dim tag = Marshal.PtrToStringAnsi(IntPtr.Add(tagsPtr, offset))
                If String.IsNullOrEmpty(tag) Then Exit While
                m.Tags.Add(tag)
                offset += tag.Length + 1
            End While
        End If

        Dim nsPtr = Marshal.ReadIntPtr(rulePtr, 40)
        If nsPtr <> IntPtr.Zero Then
            Dim nsNamePtr = Marshal.ReadIntPtr(nsPtr, 8)
            If nsNamePtr <> IntPtr.Zero Then
                m.Namespace = If(Marshal.PtrToStringAnsi(nsNamePtr), "")
            End If
        End If

        Return m
    End Function

    ' Compiler error/warning callback — invoked once per diagnostic. The
    ' delegate itself is held in _currentCompilerCallback for the duration
    ' of the compile; the list it appends into is in _currentCompilerMessages.
    Private Sub CompilerErrorCallback(errorLevel As Integer, fileName As IntPtr,
                                       lineNumber As Integer, rule As IntPtr,
                                       message As IntPtr, userData As IntPtr)
        Dim messages = _currentCompilerMessages
        If messages Is Nothing Then Return
        Try
            Dim msgText = If(Marshal.PtrToStringAnsi(message), "")
            Dim fname = If(fileName <> IntPtr.Zero, Marshal.PtrToStringAnsi(fileName), "")
            Dim level = If(errorLevel = YARA_ERROR_LEVEL_WARNING, "warn", "error")
            messages.Add($"[{level}] {fname}:{lineNumber}: {msgText}")
        Catch
        End Try
    End Sub

    ' Iterates the RULES_LIST_HEAD struct held by YR_RULES to count how
    ' many rules the caller ended up with — YARA doesn't expose a direct
    ' count getter, but the linked list of rules starts at
    ' YR_RULES->rules_list_head. To avoid struct-marshalling complexity
    ' just for a count, run a dry-run scan over a 1-byte buffer and count
    ' CALLBACK_MSG_RULE_NOT_MATCHING invocations — the callback fires once
    ' per rule when SCAN_FLAGS_REPORT_RULES_MATCHING isn't set.
    Private Function CountRules(rulesPtr As IntPtr) As Integer
        If rulesPtr = IntPtr.Zero Then Return 0
        Dim count As Integer = 0
        Dim callback As YrScanCallback =
            Function(ctx As IntPtr, message As Integer, messageData As IntPtr, userData As IntPtr) As Integer
                If message = CALLBACK_MSG_RULE_MATCHING OrElse
                   message = CALLBACK_MSG_RULE_NOT_MATCHING Then
                    count += 1
                End If
                Return CALLBACK_CONTINUE
            End Function
        Try
            Dim probe As Byte() = New Byte(0) {}
            yr_rules_scan_mem(rulesPtr, probe, New UIntPtr(1UI), 0, callback, IntPtr.Zero, 5)
        Catch
        Finally
            GC.KeepAlive(callback)
        End Try
        Return count
    End Function

End Module
