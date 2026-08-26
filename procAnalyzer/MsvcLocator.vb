Option Strict On
Option Infer On

Imports System.Diagnostics
Imports System.IO
Imports System.Linq

' Locates an installed Visual Studio / Build Tools C++ toolset (cl.exe,
' link.exe, lib.exe, and the matching CRT/STL headers and import libs)
' using Microsoft's own vswhere.exe discovery tool — the same mechanism
' Visual Studio's Developer Command Prompt shortcuts and vcvarsall.bat
' rely on, just driven directly instead of through a batch file.
' Deliberately does NOT bundle or download anything: this only finds and
' uses whatever's already installed. SnippetCallForm should call
' IsAvailable() once at load time and warn if nothing is found, rather
' than letting the first compile attempt fail with a confusing error.
' Licensing is the end user's responsibility, not something this code
' tries to gate or enforce — see Microsoft's Visual Studio / Build Tools
' license terms for what's permitted under your own circumstances.
' UNVERIFIED — built directly from Microsoft's own documented, stable
' conventions (vswhere.exe's fixed install path, the
' Microsoft.VisualStudio.Component.VC.Tools.x86.x64 component id, the
' VC\Tools\MSVC\<version>\bin\HostX64\{x64,x86}\ toolset layout, and the
' VCToolsVersion.default.txt convention) but hasn't been run against a
' real installation. If the toolset layout has shifted in whatever VS
' version is actually installed, the paths below are the first thing to
' check.
Public Module MsvcLocator

    Private ReadOnly _lock As New Object()
    Private _loaded As Boolean = False
    Private _vsInstallPath As String = String.Empty   ' "" means "not found"
    Private _msvcToolsetDir As String = String.Empty   ' VC\Tools\MSVC\<version>

    ' vswhere.exe is the one Microsoft-guaranteed fixed path regardless of
    ' where the user chose to install Visual Studio itself — the installer
    ' always drops it here. AppSettings.VsWhereOverride can point elsewhere
    ' for the rare case where even this has been moved.
    Private Const DefaultVsWherePath As String =
        "C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe"

    ' The core "Desktop development with C++" x86/x64 build-tools component —
    ' stable across VS2017 through at least VS2022, the same id Visual
    ' Studio's own installer and tooling use to identify it.
    Private Const VcToolsComponentId As String = "Microsoft.VisualStudio.Component.VC.Tools.x86.x64"

    ' Given a VS install root, resolve the MSVC toolset version directory
    ' (VC\Tools\MSVC\<version>). Prefers the version file Microsoft's own
    ' tooling maintains for exactly this lookup, falls back to the highest
    ' version folder present. Empty string when nothing usable is found.
    Private Function ResolveMsvcToolsetDir(vsInstall As String) As String
        Dim msvcRoot = Path.Combine(vsInstall, "VC", "Tools", "MSVC")
        Dim versionFile = Path.Combine(vsInstall, "VC", "Auxiliary", "Build",
                                        "Microsoft.VCToolsVersion.default.txt")
        Dim version As String = Nothing
        If File.Exists(versionFile) Then
            version = File.ReadAllText(versionFile).Trim()
        End If
        If version IsNot Nothing AndAlso Directory.Exists(Path.Combine(msvcRoot, version)) Then
            Return Path.Combine(msvcRoot, version)
        End If
        If Directory.Exists(msvcRoot) Then
            Dim best = Directory.GetDirectories(msvcRoot).OrderByDescending(Function(d) d).FirstOrDefault()
            If best IsNot Nothing Then Return best
        End If
        Return String.Empty
    End Function

    Private Sub EnsureLoaded(debugAction As Action(Of String))
        SyncLock _lock
            If _loaded Then Return
            _loaded = True
            Try
                ' 1. Explicit MSVC toolset override wins outright — bypasses
                '    both vswhere and version discovery. Common when the
                '    user has a custom / portable toolset install.
                Dim toolsetOverride = AppSettings.MsvcToolsetOverride
                If Not String.IsNullOrEmpty(toolsetOverride) Then
                    _msvcToolsetDir = toolsetOverride
                    ' Best-effort: derive the VS install root by walking up
                    ' from VC\Tools\MSVC\<ver>. Not required for cl/lib/link
                    ' lookups, but kept in sync so GetUnavailableReason etc.
                    ' still report something meaningful.
                    Dim maybeVs = Path.GetFullPath(Path.Combine(toolsetOverride, "..", "..", "..", ".."))
                    If Directory.Exists(maybeVs) Then _vsInstallPath = maybeVs
                    AppUtils.DebugLog("MsvcLocator",
                        $"MSVC toolset override from settings.json: {_msvcToolsetDir}",
                        debugAction)
                    Return
                End If

                ' 2. Explicit VS install override — skip vswhere, still
                '    derive the toolset version from that install root.
                Dim vsOverride = AppSettings.VsInstallOverride
                If Not String.IsNullOrEmpty(vsOverride) Then
                    _vsInstallPath = vsOverride
                    _msvcToolsetDir = ResolveMsvcToolsetDir(vsOverride)
                    If String.IsNullOrEmpty(_msvcToolsetDir) Then
                        AppUtils.DebugLog("MsvcLocator",
                            $"VS install override '{vsOverride}' has no MSVC toolset " &
                            "under VC\Tools\MSVC — check the override or install the C++ build tools component.",
                            debugAction)
                    Else
                        AppUtils.DebugLog("MsvcLocator",
                            $"VS install override from settings.json: {_vsInstallPath} " &
                            $"(toolset {_msvcToolsetDir})", debugAction)
                    End If
                    Return
                End If

                ' 3. Fall back to vswhere. The vswhere path itself is
                '    overridable for the rare case Microsoft's fixed
                '    location has been relocated.
                Dim vsWhereOverride = AppSettings.VsWhereOverride
                Dim vsWherePath = If(String.IsNullOrEmpty(vsWhereOverride), DefaultVsWherePath, vsWhereOverride)

                If Not File.Exists(vsWherePath) Then
                    AppUtils.DebugLog("MsvcLocator",
                        $"vswhere.exe not found at '{vsWherePath}' — no Visual Studio " &
                        "/ Build Tools installation detected. Install ""Build Tools for Visual Studio"" " &
                        "with the ""Desktop development with C++"" workload, or set vs_install_path / " &
                        "msvc_toolset_path in Includes\settings.json to point at a non-default install.",
                        debugAction)
                    Return
                End If

                Dim psi As New ProcessStartInfo(vsWherePath,
                    $"-latest -products * -requires {VcToolsComponentId} -property installationPath") With {
                    .UseShellExecute = False,
                    .RedirectStandardOutput = True,
                    .CreateNoWindow = True
                }

                Dim output As String
                Using proc = Process.Start(psi)
                    output = proc.StandardOutput.ReadToEnd().Trim()
                    proc.WaitForExit(10000)
                End Using

                If String.IsNullOrWhiteSpace(output) OrElse Not Directory.Exists(output) Then
                    AppUtils.DebugLog("MsvcLocator",
                        "vswhere.exe ran, but reported no installation with the C++ " &
                        "x86/x64 build tools component installed.", debugAction)
                    Return
                End If

                _vsInstallPath = output
                AppUtils.DebugLog("MsvcLocator", $"Visual Studio / Build Tools found: {_vsInstallPath}", debugAction)

                _msvcToolsetDir = ResolveMsvcToolsetDir(_vsInstallPath)
                If String.IsNullOrEmpty(_msvcToolsetDir) Then
                    AppUtils.DebugLog("MsvcLocator",
                        $"Visual Studio found, but no MSVC toolset version folder under " &
                        $"'{Path.Combine(_vsInstallPath, "VC", "Tools", "MSVC")}'.", debugAction)
                Else
                    AppUtils.DebugLog("MsvcLocator", $"MSVC toolset: {_msvcToolsetDir}", debugAction)
                End If
            Catch ex As Exception
                AppUtils.DebugLog("MsvcLocator", $"Detection failed: {ex.Message}", debugAction)
            End Try
        End SyncLock
    End Sub

    ' True if a usable MSVC toolset was located.
    Public Function IsAvailable(Optional debugAction As Action(Of String) = Nothing) As Boolean
        EnsureLoaded(debugAction)
        Return Not String.IsNullOrEmpty(_msvcToolsetDir)
    End Function

    ' Human-readable reason IsAvailable() is False, for showing the
    ' analyst a real explanation instead of a bare "not found". Empty
    ' string if MSVC IS available.
    Public Function GetUnavailableReason(Optional debugAction As Action(Of String) = Nothing) As String
        EnsureLoaded(debugAction)
        If Not String.IsNullOrEmpty(_msvcToolsetDir) Then Return String.Empty
        If String.IsNullOrEmpty(_vsInstallPath) Then
            Return "No Visual Studio / Build Tools installation was found. Install ""Build Tools for " &
                   "Visual Studio"" (free for individual use — see Microsoft's license terms for " &
                   "organizational use) with the ""Desktop development with C++"" workload."
        End If
        Return $"Visual Studio was found at '{_vsInstallPath}', but no MSVC toolset version folder " &
               "was found under it — the C++ build tools component may not be fully installed."
    End Function

    ' Host is always x64 — any machine modern enough to run this tool is
    ' 64-bit. Only the TARGET side of bin\HostX64\{x64,x86}\ varies.
    Private Function TargetFolderName(ptrSize As Integer) As String
        Return If(ptrSize = 8, "x64", "x86")
    End Function

    Public Function GetClExePath(ptrSize As Integer, Optional debugAction As Action(Of String) = Nothing) As String
        EnsureLoaded(debugAction)
        If String.IsNullOrEmpty(_msvcToolsetDir) Then Return String.Empty
        Return Path.Combine(_msvcToolsetDir, "bin", "HostX64", TargetFolderName(ptrSize), "cl.exe")
    End Function

    Public Function GetLibExePath(ptrSize As Integer, Optional debugAction As Action(Of String) = Nothing) As String
        EnsureLoaded(debugAction)
        If String.IsNullOrEmpty(_msvcToolsetDir) Then Return String.Empty
        Return Path.Combine(_msvcToolsetDir, "bin", "HostX64", TargetFolderName(ptrSize), "lib.exe")
    End Function

    Public Function GetMsvcIncludeDir(Optional debugAction As Action(Of String) = Nothing) As String
        EnsureLoaded(debugAction)
        If String.IsNullOrEmpty(_msvcToolsetDir) Then Return String.Empty
        Return Path.Combine(_msvcToolsetDir, "include")
    End Function

    Public Function GetMsvcLibDir(ptrSize As Integer, Optional debugAction As Action(Of String) = Nothing) As String
        EnsureLoaded(debugAction)
        If String.IsNullOrEmpty(_msvcToolsetDir) Then Return String.Empty
        Return Path.Combine(_msvcToolsetDir, "lib", TargetFolderName(ptrSize))
    End Function

    ' ── Auto-generated ntdll.lib ─────────────────────────────────────────────
    ' The public Windows SDK deliberately does not ship ntdll.lib — Microsoft
    ' wants undocumented NT APIs accessed dynamically, not linked statically.
    ' The standard, long-established workaround throughout the RE/security
    ' tooling community: generate a minimal one yourself from a .def file
    ' listing ntdll.dll's real exports, the exact same technique
    ' build-tcc.bat already used for kernel32.def/user32.def in
    ' tcc-build64\lib\ — just driven by lib.exe instead of tcc's own
    ' archiver, and sourced from ntdll.dll's REAL export table via
    ' InjectDLL.GetDllExportedFunctions (already used elsewhere for
    ' GetRemoteFunctionAddress/EjectDll) instead of a hand-maintained list.
    '
    ' Built once and cached on disk — regenerating this on every compile
    ' would be wasteful for something that only changes when ntdll.dll
    ' itself does (i.e., a Windows update).
    '
    ' x64-only deliberately for now: x86's __stdcall name decoration
    ' (_Name@N suffixes) makes generating a correctly-matching .def
    ' meaningfully more involved than just listing plain names, and this
    ' tool's snippet testing so far has been exclusively x64. Extend the
    ' .def-line-building loop below with decorated-name support if/when a
    ' 32-bit target actually needs this.
    ' CRT-shaped function names to exclude when generating ntdll64.lib.
    ' ntdll.dll genuinely exports functions under these exact names — leftovers
    ' from its own internal freestanding runtime — which collide with the real
    ' implementations pulled in by /MT's static CRT. Nothing here is an NT-only
    ' API (those are all Nt*/Rtl*/Zw*-prefixed and untouched), so excluding
    ' these from the generated import lib costs no real functionality; the
    ' statically-linked CRT already provides working versions of all of them.
    Private ReadOnly CrtShadowedNames As New HashSet(Of String)(StringComparer.OrdinalIgnoreCase) From {
        "memcpy", "memmove", "memset", "memcmp", "memchr", "memicmp", "_memicmp",
        "strlen", "strcpy", "strcpy_s", "strcat", "strcat_s", "strcmp", "strncmp",
        "strncpy", "strncpy_s", "strchr", "strrchr", "strstr", "strtol", "strtoul",
        "strtok", "strtok_s", "_stricmp", "_strnicmp", "_strdup", "strdup",
        "wcslen", "wcscpy", "wcscpy_s", "wcscat", "wcscat_s", "wcscmp", "wcsncmp",
        "wcsncpy", "wcsncpy_s", "wcschr", "wcsrchr", "wcsstr", "wcstol", "wcstoul",
        "wcstok", "wcstok_s", "_wcsicmp", "_wcsnicmp", "_wcsdup", "wcsdup",
        "sprintf", "sprintf_s", "_snprintf", "_snprintf_s", "vsprintf", "vsprintf_s",
        "_vsnprintf", "_vsnprintf_s", "swprintf", "swprintf_s", "_snwprintf",
        "_snwprintf_s", "vswprintf", "vswprintf_s", "_vsnwprintf", "_vsnwprintf_s",
        "sscanf", "sscanf_s", "swscanf", "swscanf_s",
        "atoi", "atol", "atoll", "_wtoi", "_wtol", "_wtoll",
        "tolower", "toupper", "towlower", "towupper",
        "isspace", "isdigit", "isalpha", "isalnum", "iscntrl", "ispunct",
        "iswspace", "iswdigit", "iswalpha", "iswalnum", "iswcntrl", "iswpunct",
        "rand", "srand", "abs", "labs", "llabs", "qsort", "bsearch",
        "malloc", "free", "calloc", "realloc", "_msize"
    }

    Private Function IsCrtShadowedName(funcName As String) As Boolean
        Return CrtShadowedNames.Contains(funcName)
    End Function

    Public Function EnsureNtdllLib(ptrSize As Integer, Optional debugAction As Action(Of String) = Nothing) As String
        If ptrSize <> 8 Then
            AppUtils.DebugLog("MsvcLocator", $"EnsureNtdllLib only supports x64 right now — " &
                              "32-bit __stdcall name decoration isn't handled yet.", debugAction)
            Return String.Empty
        End If

        Dim exeDir = Path.GetDirectoryName(System.Reflection.Assembly.GetEntryAssembly()?.Location)
        If exeDir Is Nothing Then Return String.Empty

        Dim genDir = Path.Combine(exeDir, "Includes", "generated")
        Dim libPath = Path.Combine(genDir, "ntdll64.lib")
        If File.Exists(libPath) Then Return libPath

        Try
            Directory.CreateDirectory(genDir)

            Dim ntdllPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "ntdll.dll")
            Dim exportNames = XExeAndXDll.GetDllExportedFunctions(ntdllPath, debugAction)
            If exportNames Is Nothing OrElse exportNames.Length = 0 Then
                AppUtils.DebugLog("MsvcLocator", $"Could not read exports from '{ntdllPath}' — " &
                                  "ntdll.lib was not generated.", debugAction)
                Return String.Empty
            End If

            Dim defPath = Path.Combine(genDir, "ntdll64.def")
            Dim defLines As New List(Of String) From {"LIBRARY ntdll.dll", "EXPORTS"}
            Dim skippedCrtNames As Integer = 0
            For Each nameRva In exportNames
                ' GetDllExportedFunctions returns "FunctionName:0xRVA" pairs.
                ' The .def EXPORTS section only wants the bare function name.
                If Not nameRva.StartsWith("#") Then
                    Dim colonIdx = nameRva.IndexOf(":"c)
                    Dim funcName = If(colonIdx >= 0, nameRva.Substring(0, colonIdx), nameRva)
                    If IsCrtShadowedName(funcName) Then
                        skippedCrtNames += 1
                        Continue For
                    End If
                    defLines.Add(funcName)
                End If
            Next
            If skippedCrtNames > 0 Then
                AppUtils.DebugLog("MsvcLocator", $"Excluded {skippedCrtNames} CRT-shaped export(s) " &
                                  "(memcpy, wcslen, strcpy, ...) from ntdll64.lib — ntdll.dll exports " &
                                  "same-named functions as leftovers from its own internal freestanding " &
                                  "runtime, and /FORCE:MULTIPLE would otherwise let the linker silently " &
                                  "pick ntdll's copy over the real, statically-linked (/MT) CRT " &
                                  "implementation for any snippet that calls one of them.", debugAction)
            End If
            File.WriteAllLines(defPath, defLines)

            Dim libExePath = GetLibExePath(ptrSize, debugAction)
            If Not File.Exists(libExePath) Then
                AppUtils.DebugLog("MsvcLocator", $"lib.exe not found at '{libExePath}'.", debugAction)
                Return String.Empty
            End If

            Dim psi As New ProcessStartInfo(libExePath,
                $"/nologo /def:""{defPath}"" /machine:x64 /out:""{libPath}""") With {
                .UseShellExecute = False,
                .RedirectStandardOutput = True,
                .RedirectStandardError = True,
                .CreateNoWindow = True,
                .WorkingDirectory = genDir
            }

            AppUtils.DebugLog("MsvcLocator", $"Generating ntdll.lib from {exportNames.Length} exports: " &
                              $"{libExePath} {psi.Arguments}", debugAction)

            Dim stderrText As String
            Dim exitCode As Integer
            Using proc = Process.Start(psi)
                stderrText = proc.StandardError.ReadToEnd()
                proc.StandardOutput.ReadToEnd()
                proc.WaitForExit(15000)
                exitCode = proc.ExitCode
            End Using

            If exitCode <> 0 OrElse Not File.Exists(libPath) Then
                AppUtils.DebugLog("MsvcLocator", $"lib.exe failed (exit {exitCode}): {stderrText}", debugAction)
                Return String.Empty
            End If

            AppUtils.DebugLog("MsvcLocator", $"ntdll.lib generated: {libPath}", debugAction)
            Return libPath
        Catch ex As Exception
            AppUtils.DebugLog("MsvcLocator", $"EnsureNtdllLib failed: {ex.Message}", debugAction)
            Return String.Empty
        End Try
    End Function

End Module
