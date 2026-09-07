Option Strict On
Option Infer On

Imports System.IO
Imports System.Diagnostics

' Compiles a user-written snippet (see SnippetContract.h) into a small
' standalone DLL, injects it into the target process using the SAME
' InjectDLL.InjectDllEx() remote-LoadLibrary mechanism already used for
' everything else in this tool, calls its single Run(void*) export via
' InjectDLL.CallRemoteFunctionMultiArg() (shellcode-stub path — real return
' value, GetLastError capture, 30-second timeout, cancellation support), and
' reads the result back through the SAME ReadRemoteBytes()/HexDumpRemote()
' path used for every other output buffer in SnippetCallForm. Nothing about
' remote-process interaction is new here — only the compile step is.
' MSVC + the real SDK + phnt is the
' one combination with no vendor mismatch, because they're the same
' vendor, tested together. CompileSnippet shells out to cl.exe
' (located via MsvcLocator.vb, which uses Microsoft's own vswhere.exe —
' nothing is bundled or downloaded).
' One real gap MSVC introduces: the public Windows
' SDK does not ship ntdll.lib (Microsoft wants undocumented NT APIs
' accessed dynamically, not linked statically), so calling NtOpenFile and
' similar requires a self-generated import library — see
' MsvcLocator.EnsureNtdllLib, which builds one from ntdll.dll's real
' export table the same way build-tcc.bat generated kernel32.def/
' user32.def, just via lib.exe instead of tcc's own archiver. x64-only
' for now — see that function's comments for why.
' RunCompiledSnippet ejects
' the snippet DLL from the target process after every call, success or
' failure — every call compiles and injects a uniquely named DLL, so
' without this every single call would leave one more module permanently
' resident in the target. Output buffer is 65536 bytes, matching
' SNIPPET_OUTBUF_SIZE in SnippetContract.h; SnippetTemplateBuilder.vb
' emits a compile-time SNIPPET_ASSERT_FITS(Result) check so a Result
' struct that's still too big fails to compile instead of overflowing
' into adjacent remote memory at runtime.
' KNOWN LIMITATION — CompileSnippet's stdout/stderr capture uses synchronous
' reads: fine for typically-small diagnostic output, not the fully
' deadlock-safe version for large output.
Public Module CompileAndRun

    ' Cache for the assembled syscall-dispatch .lib — one per bitness per
    ' process lifetime.  Rebuilt if the file goes missing (temp cleanup, etc).
    ' Keyed by ptrSize: 8 → x64 dispatchers (direct + indirect), 4 → x86
    ' Heaven's Gate dispatcher.  Each bundles its .obj files so cl.exe's
    ' linker only pulls in the one(s) referenced by the snippet — critical
    ' for the indirect path where the whole point is to leave the 0F 05
    ' opcode out of the linked DLL.
    Private _syscallDispatchLibByPtrSize As New Dictionary(Of Integer, String)()

    Public Class CompileResult
        Public Property Succeeded As Boolean
        Public Property OutputDllPath As String = String.Empty
        Public Property CompilerStdErr As String = String.Empty

        Public Shared Function Ok(dllPath As String) As CompileResult
            Return New CompileResult With {.Succeeded = True, .OutputDllPath = dllPath}
        End Function

        Public Shared Function Fail(stderrText As String) As CompileResult
            Return New CompileResult With {.Succeeded = False, .CompilerStdErr = stderrText}
        End Function
    End Class

    Private Function IncludeDirectories(ptrSize As Integer, debugAction As Action(Of String)) As List(Of String)
        Dim dirs As New List(Of String)()

        ' The snippet being compiled lives in a temp file (CompileSnippet
        ' writes the editor's current text there, not next to
        ' SnippetContract.h), so a quoted #include "SnippetContract.h"
        ' won't find it via "same directory as the file being compiled" —
        ' it has to be on the search path explicitly.
        Dim exeDir = Path.GetDirectoryName(System.Reflection.Assembly.GetEntryAssembly()?.Location)
        If exeDir IsNot Nothing Then
            Dim includesDir = Path.Combine(exeDir, "Includes\snippets")
            If Directory.Exists(includesDir) Then dirs.Add(includesDir)
        End If

        ' MSVC's own CRT/STL headers — stddef.h, etc. — these are the real
        ' Microsoft ones phnt actually expects, not an adapted MinGW set, so
        ' there's no equivalent of the winapi\ subfolder gotcha from the TCC
        ' version: cl.exe's own toolset already knows where everything it
        ' owns lives once this one directory is on the path.
        Dim msvcInclude = MsvcLocator.GetMsvcIncludeDir(debugAction)
        If Not String.IsNullOrEmpty(msvcInclude) AndAlso Directory.Exists(msvcInclude) Then dirs.Add(msvcInclude)

        ' phnt lives outside both MSVC's own tree and the SDK's.
        Dim phntDir As String = SymbolResolver.GetPhntIncludeDir()
        If Not String.IsNullOrEmpty(phntDir) AndAlso Directory.Exists(phntDir) Then dirs.Add(phntDir)

        ' The real Windows SDK — um\/shared\ for windows.h and everything
        ' phnt_windows.h pulls in alongside it (ntstatus.h, winioctl.h,
        ' evntrace.h, minidumpapiset.h, objbase.h), ucrt\ for the CRT
        ' headers MSVC's own include\ doesn't itself provide.
        For Each sdkDir In SymbolResolver.GetSdkIncludeDirs()
            If Directory.Exists(sdkDir) Then dirs.Add(sdkDir)
        Next
        Dim ucrtDir = SymbolResolver.GetUcrtIncludeDir()
        If Not String.IsNullOrEmpty(ucrtDir) AndAlso Directory.Exists(ucrtDir) Then dirs.Add(ucrtDir)

        Return dirs
    End Function

    Private Function LibDirectories(ptrSize As Integer, debugAction As Action(Of String)) As List(Of String)
        Dim dirs As New List(Of String)()

        Dim msvcLib = MsvcLocator.GetMsvcLibDir(ptrSize, debugAction)
        If Not String.IsNullOrEmpty(msvcLib) AndAlso Directory.Exists(msvcLib) Then dirs.Add(msvcLib)

        For Each sdkLibDir In SymbolResolver.GetSdkLibDirs(ptrSize)
            If Directory.Exists(sdkLibDir) Then dirs.Add(sdkLibDir)
        Next

        Return dirs
    End Function

    ' Maps the actual running Windows build number to the matching phnt
    ' PHNT_VERSION constant, passed in as a /D define rather than left
    ' for phnt's own default — confirmed by a real compile that phnt's
    ' default targets an older Windows version than a current 24H2
    ' machine actually has, which fails phnt's own static_assert checks
    ' on KUSER_SHARED_DATA's real layout.
    ' Reads the build number from the registry
    ' (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\CurrentBuildNumber)
    ' rather than Environment.OSVersion — the latter can be capped to an
    ' older reported version by .NET's own app-compatibility shims unless
    ' the exe has an explicit Windows-10/11 compatible manifest, while the
    ' registry value reflects the real running build unconditionally.
    ' PHNT_WIN11_24H2 (build 26100) is confirmed directly from a real
    ' usage example in winsiderss/systeminformer's own issue tracker. The
    ' other entries are a reasonable mapping for modern Windows versions
    ' this tool would realistically run on, not independently confirmed
    ' the same way — worth a second look if a future Windows version's
    ' build number falls outside every range below and this starts
    ' defaulting to the oldest entry.
    Private Function GetPhntVersionDefine(debugAction As Action(Of String)) As String
        Dim buildNumber As Integer = 0
        Try
            Dim raw = Microsoft.Win32.Registry.GetValue(
                "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "CurrentBuildNumber", Nothing)
            If raw IsNot Nothing Then Integer.TryParse(raw.ToString(), buildNumber)
        Catch ex As Exception
            AppUtils.DebugLog("Compile", $"WARNING: Could not read Windows build number: {ex.Message}", debugAction)
        End Try

        Dim phntVersion As String
        Select Case True
            Case buildNumber >= 26100 : phntVersion = "PHNT_WINDOWS_11_24H2"   ' covers 26100 and 26200 (both = 117)
            Case buildNumber >= 22631 : phntVersion = "PHNT_WINDOWS_11_23H2"
            Case buildNumber >= 22621 : phntVersion = "PHNT_WINDOWS_11_22H2"
            Case buildNumber >= 22000 : phntVersion = "PHNT_WINDOWS_11"
            Case buildNumber >= 19041 : phntVersion = "PHNT_WINDOWS_10_22H2"
            Case Else : phntVersion = "PHNT_WINDOWS_10_22H2"   ' reasonable modern default
        End Select

        AppUtils.DebugLog("Compile", $"Windows build {buildNumber} → PHNT_VERSION={phntVersion}", debugAction)
        Return phntVersion
    End Function

    ' Compiles sourcePath into a standalone DLL matching ptrSize's bitness.
    ' On failure, CompilerStdErr carries cl.exe's own diagnostic text from
    ' stderr — show that directly to the analyst via DebugLog so a bad
    ' snippet is exactly as debuggable as a compile error anywhere else.
    ' Locates ml/ml64 + lib.exe (all siblings of cl.exe when the C++
    ' desktop workload includes MASM) and produces a static library that
    ' bundles the SSN-dispatcher .obj files for the requested bitness.
    ' cl.exe's linker pulls in only the .obj that has the referenced
    ' symbol — so a snippet using only IndirectSyscall never links
    ' direct_syscall.obj, and its DLL's .text ends up with zero 0F 05
    ' (syscall) opcodes.  Two .obj files listed directly on the cl.exe
    ' command line would both be unconditionally linked; that's why we
    ' go through .lib.
    ' Bitness map:
    '   ptrSize=8 → direct_syscall.obj     + indirect_syscall.obj     (ml64)
    '   ptrSize=4 → direct_syscall_x86.obj + indirect_syscall_x86.obj (ml)
    ' The old ptrSize=4 path used heavens_gate.obj — retired because Windows
    ' 11 24H2 kernel hardening fast-fails any thread that crosses x86→x64
    ' mode outside the sanctioned Wow64Transition path.  The x86 dispatchers
    ' now route through wow64cpu.dll's transition thunk (via TEB.WOW64_TIB
    ' at FS:[0xC0]) — kernel accepts it, and the caller still bypasses IAT
    ' hooks + inline hooks on SysWOW64\ntdll.dll's Nt* stubs.
    ' Returns "" when the tooling or .asm sources are missing — snippets
    ' that don't touch the dispatchers still compile fine; snippets that
    ' do get a clean LNK2019.
    Public Function EnsureSyscallDispatchLib(ptrSize As Integer,
                                              clExePath As String,
                                              Optional debugAction As Action(Of String) = Nothing) As String
        If ptrSize <> 4 AndAlso ptrSize <> 8 Then Return String.Empty

        ' Resolve the .asm inputs + assembler name per bitness.  featureLabel
        ' shows up in the "unavailable" log lines so an analyst who lands on
        ' a message like "Direct/IndirectSyscall (x86/WoW64) unavailable"
        ' knows exactly which set of macros just went silent.
        Dim asmDir As String = IO.Path.Combine(AppContext.BaseDirectory, "Includes", "snippets")
        Dim asmSources As New List(Of (Tag As String, Path As String))()
        Dim asmExeName As String
        Dim featureLabel As String
        If ptrSize = 8 Then
            asmSources.Add(("direct", IO.Path.Combine(asmDir, "direct_syscall.asm")))
            asmSources.Add(("indirect", IO.Path.Combine(asmDir, "indirect_syscall.asm")))
            asmExeName = "ml64.exe"
            featureLabel = "Direct/IndirectSyscall (x64)"
        Else
            asmSources.Add(("direct_x86", IO.Path.Combine(asmDir, "direct_syscall_x86.asm")))
            asmSources.Add(("indirect_x86", IO.Path.Combine(asmDir, "indirect_syscall_x86.asm")))
            asmExeName = "ml.exe"
            featureLabel = "Direct/IndirectSyscall (x86/WoW64)"
        End If

        ' Cache check — accept the cached .lib only when it exists AND is
        ' newer than every .asm source.  Prevents the "edited an .asm but
        ' the app is still linking the old .lib" trap: an in-memory cache
        ' entry is otherwise sticky for the entire process lifetime, so
        ' hot-edits to the dispatchers silently no-op until restart.
        Dim cached As String = Nothing
        If _syscallDispatchLibByPtrSize.TryGetValue(ptrSize, cached) AndAlso IO.File.Exists(cached) Then
            Dim libMtime As DateTime = IO.File.GetLastWriteTimeUtc(cached)
            Dim stale As Boolean = False
            For Each src In asmSources
                If IO.File.Exists(src.Path) AndAlso IO.File.GetLastWriteTimeUtc(src.Path) > libMtime Then
                    stale = True
                    AppUtils.DebugLog("Compile",
                        $"Syscall-dispatch .lib is older than {IO.Path.GetFileName(src.Path)} — rebuilding.",
                        debugAction)
                    Exit For
                End If
            Next
            If Not stale Then Return cached
            _syscallDispatchLibByPtrSize.Remove(ptrSize)
            Try : IO.File.Delete(cached) : Catch : End Try
        End If

        For Each src In asmSources
            If Not IO.File.Exists(src.Path) Then
                AppUtils.DebugLog("Compile", $"{IO.Path.GetFileName(src.Path)} missing — {featureLabel} unavailable.", debugAction)
                Return String.Empty
            End If
        Next

        If String.IsNullOrEmpty(clExePath) OrElse Not IO.File.Exists(clExePath) Then Return String.Empty
        Dim toolDir As String = IO.Path.GetDirectoryName(clExePath)
        Dim asmExePath As String = IO.Path.Combine(toolDir, asmExeName)
        Dim libExePath As String = IO.Path.Combine(toolDir, "lib.exe")
        If Not IO.File.Exists(asmExePath) OrElse Not IO.File.Exists(libExePath) Then
            AppUtils.DebugLog("Compile", $"{asmExeName} / lib.exe not found next to cl.exe — install the 'MSVC MASM' component of the C++ workload. {featureLabel} unavailable.", debugAction)
            Return String.Empty
        End If

        ' Suffix the temp path with the bitness so a mixed-bitness session
        ' (some snippets x64, others x86) doesn't have the two libs racing
        ' for the same filename on disk.
        Dim tmpBase As String = IO.Path.Combine(IO.Path.GetTempPath(),
                                                $"procanalyzer_syscall_{ptrSize * 8}_{Guid.NewGuid():N}")
        Dim objPaths As New List(Of String)()
        For Each src In asmSources
            Dim objPath As String = $"{tmpBase}_{src.Tag}.obj"
            If Not RunTool(asmExePath, $"/c /nologo /Fo""{objPath}"" ""{src.Path}""",
                            $"{asmExeName} ({src.Tag})", debugAction) Then Return String.Empty
            objPaths.Add(objPath)
        Next

        Dim outLib As String = tmpBase & ".lib"
        Dim objsQuoted As String = String.Join(" ", objPaths.Select(Function(p) $"""{p}"""))
        If Not RunTool(libExePath, $"/nologo /OUT:""{outLib}"" {objsQuoted}",
                        "lib.exe (bundle)", debugAction) Then Return String.Empty

        If Not IO.File.Exists(outLib) Then Return String.Empty
        _syscallDispatchLibByPtrSize(ptrSize) = outLib
        AppUtils.DebugLog("Compile", $"Syscall-dispatch .lib ({ptrSize * 8}-bit) cached at {outLib}", debugAction)
        Return outLib
    End Function

    ' Called from RunCompiledSnippet after any InjectDllEx failure.  The
    ' original error line already carries what failed (LoadLibraryW returned
    ' NULL, resolver miss, OpenProcess denied, etc.) — this adds the *why*
    ' when the target has a mitigation known to block loader-based injection.
    ' No-op when nothing suspicious is on, so a genuine dependency/arch
    ' failure isn't drowned in irrelevant mitigation output.  ProbeMitigations
    ' is host-side and swallows its own errors, so this call is safe to make
    ' unconditionally after any injection failure.
    Private Sub LogMitigationConcerns(processId As Integer, debugAction As Action(Of String))
        Try
            Dim mitigations = MitigationsProbe.ProbeMitigations(processId, debugAction)
            Dim concerns = mitigations.Where(Function(m) m.InjectionConcern).ToList()
            If concerns.Count = 0 Then Return

            AppUtils.DebugLog("Mitigations",
                $"PID {processId} has {concerns.Count} injection-affecting mitigation(s) active — " &
                "this is likely why the load was rejected:", debugAction)
            For Each m In concerns
                AppUtils.DebugLog("Mitigations", $"    - {m.PolicyName}: {m.Decoded}", debugAction)
            Next
            AppUtils.DebugLog("Mitigations",
                "Right-click the process → 'View Process Mitigations' for the full policy grid.",
                debugAction)
        Catch ex As Exception
            AppUtils.DebugLog("Mitigations", $"Probe failed: {ex.Message}", debugAction)
        End Try
    End Sub

    ' Shells out to any of the MSVC tools with stdout/stderr capture and a
    ' 30-second budget.  Consolidated helper so ml64/lib.exe invocations
    ' don't each duplicate the ProcessStartInfo + error-path boilerplate.
    Private Function RunTool(exePath As String, args As String, label As String,
                              debugAction As Action(Of String)) As Boolean
        AppUtils.DebugLog("Compile", $"{label}: {exePath} {args}", debugAction)
        Dim psi As New ProcessStartInfo(exePath, args) With {
            .UseShellExecute = False,
            .RedirectStandardOutput = True,
            .RedirectStandardError = True,
            .CreateNoWindow = True,
            .WorkingDirectory = IO.Path.GetTempPath()
        }
        Try
            Using proc As Process = Process.Start(psi)
                Dim stderr = proc.StandardError.ReadToEnd()
                Dim stdout = proc.StandardOutput.ReadToEnd()
                If Not proc.WaitForExit(30000) Then
                    Try : proc.Kill() : Catch : End Try
                    AppUtils.DebugLog("Compile", $"{label} timed out after 30 s.", debugAction)
                    Return False
                End If
                If proc.ExitCode <> 0 Then
                    AppUtils.DebugLog("Compile", $"{label} failed (exit {proc.ExitCode}): {stderr}{stdout}", debugAction)
                    Return False
                End If
            End Using
            Return True
        Catch ex As Exception
            AppUtils.DebugLog("Compile", $"{label} launch failed: {ex.Message}", debugAction)
            Return False
        End Try
    End Function

    Public Function CompileSnippet(sourcePath As String, ptrSize As Integer,
                                    Optional debugAction As Action(Of String) = Nothing) As CompileResult
        If Not MsvcLocator.IsAvailable(debugAction) Then
            Return CompileResult.Fail(MsvcLocator.GetUnavailableReason(debugAction))
        End If

        Dim clExePath As String = MsvcLocator.GetClExePath(ptrSize, debugAction)
        AppUtils.DebugLog("Compile", $"cl.exe: {clExePath} (exists={File.Exists(clExePath)})", debugAction)
        If Not File.Exists(clExePath) Then
            Return CompileResult.Fail($"cl.exe not found at '{clExePath}'.")
        End If

        AppUtils.DebugLog("Compile", $"Source: {sourcePath} (exists={File.Exists(sourcePath)})", debugAction)
        If Not File.Exists(sourcePath) Then
            Return CompileResult.Fail($"Snippet source not found: '{sourcePath}'.")
        End If

        Dim includeDirs = IncludeDirectories(ptrSize, debugAction)
        If includeDirs.Count = 0 Then
            AppUtils.DebugLog("Compile", "WARNING: no include directories resolved at all " &
                              "(not even phnt) — SnippetContract.h and any NT headers a snippet " &
                              "#includes will fail to resolve.", debugAction)
        End If
        For Each idir In includeDirs
            AppUtils.DebugLog("Compile", $"/I {idir} (exists={Directory.Exists(idir)})", debugAction)
        Next

        Dim libDirs = LibDirectories(ptrSize, debugAction)
        For Each ldir In libDirs
            AppUtils.DebugLog("Compile", $"LIB {ldir} (exists={Directory.Exists(ldir)})", debugAction)
        Next

        ' ntdll.lib isn't part of the public SDK — see MsvcLocator.EnsureNtdllLib.
        ' kernel32.lib/user32.lib etc. DO ship in the SDK's own lib dirs, so
        ' they resolve via the /LIBPATH: flags built from LibDirs() below,
        ' without needing this.
        Dim ntdllLib As String = String.Empty
        If ptrSize = 8 Then
            ntdllLib = MsvcLocator.EnsureNtdllLib(ptrSize, debugAction)
            AppUtils.DebugLog("Compile", $"ntdll.lib: {If(String.IsNullOrEmpty(ntdllLib), "(not generated)", ntdllLib)}", debugAction)
        End If

        Dim phntVersion As String = GetPhntVersionDefine(debugAction)

        Dim outputDll As String = Path.Combine(Path.GetTempPath(), $"snippet_{Guid.NewGuid():N}.dll")

        ' /MT statically links the CRT — deliberately, so the compiled DLL
        ' doesn't depend on vcruntimeNNN.dll/ucrtbase.dll being loadable in
        ' whatever arbitrary target process it gets injected into.
        ' Build the syscall-dispatch .lib once per session (ml64 assembles the
        ' two .asm files, lib.exe bundles the resulting .obj files).  cl.exe's
        ' linker pulls .obj files from a .lib only when they satisfy unresolved
        ' externals — so a snippet using only IndirectSyscall never links
        ' direct_syscall.obj, and its DLL contains no 0F 05 opcode.
        Dim syscallDispatchLib As String = EnsureSyscallDispatchLib(ptrSize, clExePath, debugAction)

        Dim args As New Text.StringBuilder()
        args.Append("/nologo /LD /MT /D_CRT_SECURE_NO_WARNINGS ")
        args.Append("/DPHNT_VERSION=").Append(phntVersion).Append(" ")
        For Each idir In includeDirs
            args.Append("/I""").Append(idir).Append(""" ")
        Next
        args.Append("""").Append(sourcePath).Append(""" ")
        args.Append("/Fe:""").Append(outputDll).Append(""" ")
        ' /FORCE:MULTIPLE resolves the LNK2005 that arises because ntdll.dll re-exports many
        ' CRT functions (wcslen, memcpy, ...) and our ntdll64.lib therefore brings them in as
        ' imports while /MT also compiles static definitions of the same symbols from libucrt.
        ' The linker picks whichever definition it encounters first; both are correct.
        '
        args.Append("/link /FORCE:MULTIPLE kernel32.lib")
        If Not String.IsNullOrEmpty(ntdllLib) Then args.Append(" """).Append(ntdllLib).Append("""")
        ' Order matters: the syscall-dispatch .lib goes after user libs so the
        ' linker resolves DirectSyscall/IndirectSyscall externals from it only,
        ' not from any stray CRT symbols with matching names.
        If Not String.IsNullOrEmpty(syscallDispatchLib) Then args.Append(" """).Append(syscallDispatchLib).Append("""")
        For Each ldir In libDirs
            args.Append(" /LIBPATH:""").Append(ldir).Append("""")
        Next

        Dim psi As New ProcessStartInfo(clExePath, args.ToString()) With {
            .UseShellExecute = False,
            .RedirectStandardOutput = True,
            .RedirectStandardError = True,
            .CreateNoWindow = True,
            .WorkingDirectory = Path.GetTempPath()
        }

        AppUtils.DebugLog("Compile", $"Compiling: {clExePath} {args}", debugAction)

        Dim stderrText As String = String.Empty
        Dim stdoutText As String = String.Empty
        Dim exitCode As Integer
        Dim hasExited As Boolean

        Using proc As Process = Process.Start(psi)
            ' See SKETCH STATUS above re: synchronous ReadToEnd() ordering.
            stderrText = proc.StandardError.ReadToEnd()
            stdoutText = proc.StandardOutput.ReadToEnd()
            hasExited = proc.WaitForExit(60000)
            If Not hasExited Then
                Try
                    proc.Kill()
                Catch
                End Try
                Return CompileResult.Fail("cl.exe timed out after 60 seconds.")
            End If
            exitCode = proc.ExitCode
        End Using

        ' cl.exe's own diagnostics (errors AND the plain source-filename echo
        ' it prints by default) go to stdout, not stderr — unlike tcc.exe.
        ' Prefer stdout for the failure message because of that.
        If exitCode <> 0 OrElse Not File.Exists(outputDll) Then
            AppUtils.DebugLog("Compile", $"Compile failed (exit {exitCode}): {stdoutText}{stderrText}", debugAction)
            Return CompileResult.Fail(If(String.IsNullOrWhiteSpace(stdoutText), stderrText, stdoutText))
        End If

        If Not String.IsNullOrWhiteSpace(stderrText) Then
            AppUtils.DebugLog("Compile", $"Compiler warnings: {stderrText}", debugAction)
        End If

        AppUtils.DebugLog("Compile", $"Compiled snippet → {outputDll}", debugAction)
        Return CompileResult.Ok(outputDll)
    End Function

    ' Injects the compiled snippet DLL into processId, calls its Run(void*)
    ' export via CallRemoteFunctionMultiArg (shellcode-stub path), reads
    ' whatever the snippet wrote into the output buffer, and unloads the DLL.
    ' CallRemoteFunctionMultiArg is used instead of a raw CreateRemoteThread call because it gives us a real
    ' return value, GetLastError capture, a 30-second timeout instead of
    ' INFINITE, and cancellation support — all without changing the snippet's
    ' own Run(void*) signature.
    ' Run() is compiled as __cdecl (MSVC default for C DLL exports), so
    ' CallingConvention32.Cdecl is passed for 32-bit targets so the stub emits
    ' the correct ADD ESP,4 cleanup after the call.
    ' The EjectDll call at the end matters: every call through this path
    ' compiles a uniquely named DLL, so without unloading it afterward every
    ' snippet call leaves one more module permanently mapped in the target.
    ' EjectDll runs regardless of whether the call itself succeeded.
    Public Function RunCompiledSnippet(processId As Integer, dllPath As String,
                                        Optional is32Bit As Boolean = False,
                                        Optional debugAction As Action(Of String) = Nothing) As Byte()
        Const OutBufSize As UInteger = 65536UI   ' must match SNIPPET_OUTBUF_SIZE in SnippetContract.h

        ' Every snippet has the same entry point: Run(void* outBuf).  Manual-
        ' mapped export resolution is the snippet's own job (via
        ' SnippetManualMap.h) — the host passes no runtime state that depends
        ' on the caller's UI selection, so a loaded snippet behaves
        ' identically regardless of what's highlighted in the functions list.
        Const exportName As String = "Run"

        Dim dllFileName As String = Path.GetFileName(dllPath)

        Dim injectResult = XExeAndXDll.InjectDllEx(processId, dllPath, 5000UI, debugAction)
        If Not injectResult.Succeeded Then
            AppUtils.DebugLog("Snippet", $"injection failed: {injectResult.Message}", debugAction)
            LogMitigationConcerns(processId, debugAction)
            Return Nothing
        End If

        Try
            Dim hProcess As IntPtr = XExeAndXDll.OpenProcessForWrite(processId)
            If hProcess = IntPtr.Zero Then
                AppUtils.DebugLog("Snippet", "run failed: OpenProcess failed.", debugAction)
                Return Nothing
            End If

            Try
                Dim outBuf As IntPtr = XExeAndXDll.AllocRemoteMemory(hProcess, OutBufSize)
                If outBuf = IntPtr.Zero Then
                    AppUtils.DebugLog("Snippet", "run failed: could not allocate the output buffer.", debugAction)
                    Return Nothing
                End If

                Try
                    Dim zeroes(CInt(OutBufSize) - 1) As Byte
                    Dim written As UInteger = 0
                    XExeAndXDll.WriteRemoteMemory(hProcess, outBuf, zeroes, written)

                    Dim funcAddr As IntPtr = XExeAndXDll.GetRemoteFunctionAddr(processId, dllFileName, exportName, debugAction)
                    If funcAddr = IntPtr.Zero Then
                        AppUtils.DebugLog("Snippet", $"run failed: could not resolve '{exportName}' export.", debugAction)
                        Return Nothing
                    End If

                    Dim gleAddr As IntPtr = XExeAndXDll.GetRemoteFunctionAddr(processId, "kernel32.dll", "GetLastError", debugAction)

                    Dim callResult = XExeAndXDll.CallRemoteFunctionMultiArg(
                        hProcess, funcAddr,
                        New Long() {outBuf.ToInt64()},
                        gleAddr,
                        is32Bit,
                        debugAction,
                        Nothing,
                        XExeAndXDll.CallingConvention32.Cdecl)

                    If Not callResult.Succeeded Then
                        Dim reason As String = If(callResult.TimedOut, "timed out (30 s)",
                                               If(callResult.Cancelled, "cancelled", "failed"))
                        AppUtils.DebugLog("Snippet", $"run {reason} (LastError=0x{callResult.LastError:X}).", debugAction)
                        Return Nothing
                    End If

                    AppUtils.DebugLog("Snippet", $"{exportName}() retVal=0x{callResult.ReturnValue:X}  LastError=0x{callResult.LastError:X}", debugAction)
                    Return XExeAndXDll.ReadRemoteBytes(hProcess, outBuf, CInt(OutBufSize), debugAction)
                Finally
                    XExeAndXDll.FreeRemoteMemory(hProcess, outBuf)
                End Try
            Finally
                XExeAndXDll.CloseProcessHandle(hProcess)
            End Try
        Finally
            Dim ejectResult = XExeAndXDll.EjectDll(processId, dllFileName, 5000UI, debugAction)
            If Not ejectResult.Succeeded Then
                AppUtils.DebugLog("Snippet",
                    $"WARNING: Could not unload snippet DLL '{dllFileName}' from PID {processId}: " &
                    $"{ejectResult.Message} — it will stay loaded in the target process until it exits.",
                    debugAction)
            End If
        End Try
    End Function

    ' End to end: compile, inject, run, read back, clean up the temp DLL.
    ' Every snippet uses the same Run(void* outBuf) contract — no per-call
    ' runtime state from the host.  Manual-mapped export lookup is on the
    ' snippet (SnippetManualMap.h) so behavior follows source, not selection.
    Public Function CompileInjectAndRun(sourcePath As String, processId As Integer,
                                         Optional debugAction As Action(Of String) = Nothing) As Byte()
        Dim is32Bit As Boolean = XExeAndXDll.IsRemoteProcess32Bit(processId)
        Dim ptrSize As Integer = If(is32Bit, 4, 8)

        Dim compiled = CompileSnippet(sourcePath, ptrSize, debugAction)
        If Not compiled.Succeeded Then
            AppUtils.DebugLog("Snippet", $"did not compile:{Environment.NewLine}{compiled.CompilerStdErr}", debugAction)
            Return Nothing
        End If

        Try
            Return RunCompiledSnippet(processId, compiled.OutputDllPath, is32Bit, debugAction)
        Finally
            ' /LD leaves an import lib (.lib/.exp) next to the .dll, and cl.exe
            ' leaves a .obj next to the source — none of these are used again
            ' after this call, so clean them all up alongside the .dll instead
            ' of letting them pile up in %TEMP% on every snippet call.
            Dim leftovers As New List(Of String) From {
                compiled.OutputDllPath,
                Path.ChangeExtension(compiled.OutputDllPath, ".lib"),
                Path.ChangeExtension(compiled.OutputDllPath, ".exp"),
                Path.ChangeExtension(sourcePath, ".obj")
            }
            For Each f In leftovers
                Try
                    File.Delete(f)
                Catch
                End Try
            Next
        End Try
    End Function

End Module
