Option Strict Off
Option Infer On

Imports System.IO
Imports System.Net.NetworkInformation
Imports System.Runtime.InteropServices
Imports System.Security.Cryptography.X509Certificates
Imports System.Text
Imports System.Text.Json
Imports System.Text.RegularExpressions
Imports Microsoft.Win32

' =============================================================================
' BrowserHijackScanner — heuristic audit of the config surfaces that browser
' hijackers actually live in. Complements MalwareScanner (which triages PE
' files); hijacks almost never ship as a signed EXE — they live in shortcut
' arguments, registry policy keys, browser profile JSON, hosts entries,
' proxy/DNS overrides, sideloaded extensions, and rogue root certificates.
'
' Every check is pure read: nothing is quarantined, reverted, or deleted.
' Callers get a list of Findings with Location + Remediation strings; the
' remediation is a *description* of what to do, not an action taken.
'
' Option Strict Off is intentional — we late-bind WScript.Shell to parse
' .lnk files without adding a COM reference. All other type usage is strict.
' =============================================================================
Public Module BrowserHijackScanner

    Public Enum Severity
        Info = 0
        Low = 1
        Medium = 2
        High = 3
        Critical = 4
    End Enum

    Public Class Finding
        Public Property Category As String = ""
        Public Property Title As String = ""
        Public Property Severity As Severity = Severity.Info
        Public Property Location As String = ""
        Public Property Detail As String = ""
        Public Property Remediation As String = ""
    End Class

    Public Class ScanResult
        Public Property StartedUtc As DateTime = DateTime.UtcNow
        Public Property CompletedUtc As DateTime
        Public Property Findings As New List(Of Finding)

        ' Domain-joined or MDM-enrolled machines legitimately carry the exact
        ' registry policies and root certs that indicate hijack on a home PC.
        ' We still report those findings, but downgrade severity so a work
        ' laptop doesn't light up red end-to-end.
        Public Property IsManagedDevice As Boolean
        Public Property ManagedReason As String = ""

        Public Property InspectedProfiles As New List(Of String)
        Public Property Errors As New List(Of String)

        ' Per-check tallies for the scan-summary finding. Populated by the
        ' individual Check* methods as they run so a clean-machine scan can
        ' still tell the user WHAT was looked at, not just "0 findings".
        Public Property InspectionCounts As New Dictionary(Of String, Integer)()

        Public Sub Bump(key As String, Optional by As Integer = 1)
            Dim cur As Integer = 0
            InspectionCounts.TryGetValue(key, cur)
            InspectionCounts(key) = cur + by
        End Sub

        Public Function CountBySeverity(sev As Severity) As Integer
            Return Findings.Where(Function(f) f.Severity = sev).Count()
        End Function
    End Class

    ' =========================================================================
    ' Entry point
    ' =========================================================================

    Public Function Scan(Optional debugAction As Action(Of String) = Nothing) As ScanResult
        Dim log As Action(Of String) = If(debugAction, Sub(s) AppUtils.Log("BrowserHijack", s))
        Dim r As New ScanResult()

        Try
            r.IsManagedDevice = DetectManagedDevice(r.ManagedReason)
            If r.IsManagedDevice Then
                log($"Managed device detected ({r.ManagedReason}) — policy/CA findings will be downgraded.")
            End If
        Catch ex As Exception
            r.Errors.Add($"managed-device detection: {ex.Message}")
        End Try

        SafeRun(r, "shortcuts", Sub() CheckShortcuts(r, log))
        SafeRun(r, "policies", Sub() CheckPolicies(r, log))
        SafeRun(r, "browser-profiles", Sub() CheckBrowserProfiles(r, log))
        SafeRun(r, "sideloaded-extensions", Sub() CheckSideloadedExtensionKeys(r, log))
        SafeRun(r, "hosts-file", Sub() CheckHostsFile(r, log))
        SafeRun(r, "proxy-settings", Sub() CheckProxySettings(r, log))
        SafeRun(r, "dns-settings", Sub() CheckDnsSettings(r, log))
        SafeRun(r, "browser-autoruns", Sub() CheckBrowserAutoruns(r, log))
        SafeRun(r, "appinit-ifeo", Sub() CheckAppInitAndIfeo(r, log))
        SafeRun(r, "root-certificates", Sub() CheckRootCertificates(r, log))

        EmitScanSummary(r)

        r.CompletedUtc = DateTime.UtcNow
        log($"Scan complete — {r.Findings.Count} finding(s) in {(r.CompletedUtc - r.StartedUtc).TotalSeconds:F1}s.")
        Return r
    End Function

    ' One Info-level finding that names every check that ran and what it saw —
    ' so a clean-machine scan doesn't look like the tool did nothing.
    Private Sub EmitScanSummary(r As ScanResult)
        Dim sb As New StringBuilder()
        sb.AppendLine("What was inspected:")
        sb.AppendLine($"  Shortcuts (.lnk) parsed:       {GetCount(r, "shortcuts")} across {GetCount(r, "shortcutDirs")} folder(s)")
        sb.AppendLine($"  Browser profiles inspected:    {r.InspectedProfiles.Count}")
        For Each p In r.InspectedProfiles
            sb.AppendLine($"      {p}")
        Next
        sb.AppendLine($"  Chromium extensions seen:      {GetCount(r, "chromiumExtensions")}  (only sideloaded/unpacked/policy-installed are reported as findings)")
        sb.AppendLine($"  Firefox add-ons seen:          {GetCount(r, "firefoxAddons")}")
        sb.AppendLine($"  Registry policy keys checked:  {GetCount(r, "policyKeysProbed")}   (of {_policyProfiles.Length * 2} known locations)")
        sb.AppendLine($"  Sideload-registry probes:      {GetCount(r, "sideloadProbes")}")
        sb.AppendLine($"  Hosts-file entries parsed:     {GetCount(r, "hostsEntries")}")
        sb.AppendLine($"  DNS-carrying adapters:         {GetCount(r, "dnsAdapters")}   ({GetCount(r, "dnsServersInspected")} total DNS server(s) seen)")
        sb.AppendLine($"  Autorun values examined:       {GetCount(r, "autorunValues")}")
        sb.AppendLine($"  Root certificates seen:        {GetCount(r, "rootCertsUnique")} unique  ({GetCount(r, "rootCertsRaw")} raw entries across stores)")
        sb.AppendLine($"  Root certs on allowlist:       {GetCount(r, "rootCertsRecognised")}")
        sb.AppendLine($"  AppInit_DLLs / IFEO probes:    {GetCount(r, "appInitIfeoProbes")}")
        sb.AppendLine()
        sb.AppendLine($"Managed device: {r.IsManagedDevice}  {r.ManagedReason}")
        If r.Errors.Count > 0 Then
            sb.AppendLine()
            sb.AppendLine($"{r.Errors.Count} probe error(s) — see the Errors section of the exported report.")
        End If

        Dim summary As New Finding With {
            .Category = "Summary",
            .Title = $"Scan summary — {r.Findings.Count} finding(s) above Info level",
            .Severity = Severity.Info,
            .Location = "(scan-wide)",
            .Detail = sb.ToString().TrimEnd(),
            .Remediation = If(r.Findings.Count = 0,
                              "No hijack indicators found. Clean-machine scans are supposed to look like this.",
                              "Review the findings above by severity.")
        }
        r.Findings.Add(summary)
    End Sub

    Private Function GetCount(r As ScanResult, key As String) As Integer
        Dim v As Integer = 0
        r.InspectionCounts.TryGetValue(key, v)
        Return v
    End Function

    Private Sub SafeRun(r As ScanResult, name As String, body As Action)
        Try
            body()
        Catch ex As Exception
            r.Errors.Add($"{name}: {ex.Message}")
        End Try
    End Sub

    ' =========================================================================
    ' Browser inventory
    ' =========================================================================

    Private Class BrowserInfo
        Public Property Family As String                    ' "Chromium" | "Firefox"
        Public Property DisplayName As String
        Public Property ExeNames As String()                ' filename basenames, case-insensitive
        Public Property UserDataRoot As String              ' path where profile folders live
    End Class

    Private Function EnumerateBrowsers() As List(Of BrowserInfo)
        Dim local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
        Dim roam = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
        Dim out As New List(Of BrowserInfo) From {
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Chrome",
                                  .ExeNames = {"chrome.exe"},
                                  .UserDataRoot = Path.Combine(local, "Google", "Chrome", "User Data")},
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Edge",
                                  .ExeNames = {"msedge.exe"},
                                  .UserDataRoot = Path.Combine(local, "Microsoft", "Edge", "User Data")},
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Brave",
                                  .ExeNames = {"brave.exe"},
                                  .UserDataRoot = Path.Combine(local, "BraveSoftware", "Brave-Browser", "User Data")},
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Vivaldi",
                                  .ExeNames = {"vivaldi.exe"},
                                  .UserDataRoot = Path.Combine(local, "Vivaldi", "User Data")},
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Opera",
                                  .ExeNames = {"opera.exe", "launcher.exe"},
                                  .UserDataRoot = Path.Combine(roam, "Opera Software", "Opera Stable")},
            New BrowserInfo With {.Family = "Firefox", .DisplayName = "Firefox",
                                  .ExeNames = {"firefox.exe"},
                                  .UserDataRoot = Path.Combine(roam, "Mozilla", "Firefox", "Profiles")}
        }
        Return out.Where(Function(b) Directory.Exists(b.UserDataRoot)).ToList()
    End Function

    Private Function AllBrowserExeNames() As HashSet(Of String)
        ' Superset used by shortcut and autorun scanners — matches whether or
        ' not the browser's user-data folder is present on this machine.
        Return New HashSet(Of String)(
            {"chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "opera.exe",
             "firefox.exe", "iexplore.exe", "waterfox.exe", "librewolf.exe",
             "palemoon.exe", "seamonkey.exe", "yandex.exe", "tor.exe"},
            StringComparer.OrdinalIgnoreCase)
    End Function

    ' =========================================================================
    ' 1. Shortcut tampering
    ' =========================================================================
    ' The #1 vector: a .lnk on the desktop or taskbar that points at chrome.exe
    ' but appends a URL, --load-extension, --proxy-server, or an alternate
    ' --user-data-dir. The user double-clicks their normal-looking Chrome icon
    ' and lands on the hijacker's search page every time.

    Private Sub CheckShortcuts(r As ScanResult, log As Action(Of String))
        Dim exes = AllBrowserExeNames()

        Dim roots As New List(Of String) From {
            Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory),
            Environment.GetFolderPath(Environment.SpecialFolder.StartMenu),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu),
            Environment.GetFolderPath(Environment.SpecialFolder.Startup),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                         "Microsoft", "Internet Explorer", "Quick Launch"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                         "Microsoft", "Internet Explorer", "Quick Launch", "User Pinned", "TaskBar"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                         "Microsoft", "Internet Explorer", "Quick Launch", "User Pinned", "StartMenu")
        }

        Dim sh As Object = Nothing
        Try
            sh = CreateObject("WScript.Shell")
        Catch ex As Exception
            r.Errors.Add($"WScript.Shell unavailable: {ex.Message}")
            Return
        End Try

        For Each root In roots.Distinct().Where(Function(p) Not String.IsNullOrEmpty(p) AndAlso Directory.Exists(p))
            r.Bump("shortcutDirs")
            Dim files As IEnumerable(Of String)
            Try
                files = Directory.EnumerateFiles(root, "*.lnk", SearchOption.AllDirectories)
            Catch ex As Exception
                r.Errors.Add($"enum {root}: {ex.Message}")
                Continue For
            End Try

            For Each lnkPath In files
                r.Bump("shortcuts")
                Try
                    Dim lnk = sh.CreateShortcut(lnkPath)
                    Dim target As String = ""
                    Dim args As String = ""
                    Try : target = CStr(lnk.TargetPath) : Catch : End Try
                    Try : args = CStr(lnk.Arguments) : Catch : End Try
                    If String.IsNullOrEmpty(target) Then Continue For

                    Dim exe = Path.GetFileName(target)
                    If Not exes.Contains(exe) Then Continue For
                    If String.IsNullOrWhiteSpace(args) Then Continue For

                    AnalyseShortcutArguments(r, lnkPath, exe, args)
                Catch ex As Exception
                    r.Errors.Add($"parse {lnkPath}: {ex.Message}")
                End Try
            Next
        Next
    End Sub

    Private ReadOnly _urlLike As New Regex(
        "https?://[^\s""']+", RegexOptions.Compiled Or RegexOptions.IgnoreCase)

    Private Sub AnalyseShortcutArguments(r As ScanResult, lnkPath As String,
                                          exeName As String, args As String)
        Dim norm = args.Trim()

        ' A trailing URL is by far the most common form (.../chrome.exe https://ads.tld)
        Dim urlMatch = _urlLike.Match(norm)
        If urlMatch.Success Then
            r.Findings.Add(New Finding With {
                .Category = "Shortcut", .Title = "Browser shortcut opens a specific URL on launch",
                .Severity = Severity.High, .Location = lnkPath,
                .Detail = $"Target: {exeName}   Arguments: {norm}",
                .Remediation = "Right-click the shortcut → Properties → clear the URL from the Target field, " &
                               "or delete the shortcut and pin the browser again."
            })
        End If

        If HasFlag(norm, "--load-extension") OrElse HasFlag(norm, "-load-extension") Then
            r.Findings.Add(New Finding With {
                .Category = "Shortcut", .Title = "Shortcut side-loads an unpacked extension",
                .Severity = Severity.Critical, .Location = lnkPath,
                .Detail = $"Arguments: {norm}",
                .Remediation = "Remove the --load-extension switch from the shortcut and inspect the folder it points to."
            })
        End If

        If HasFlag(norm, "--proxy-server") OrElse HasFlag(norm, "--proxy-pac-url") Then
            r.Findings.Add(New Finding With {
                .Category = "Shortcut", .Title = "Shortcut forces browser through a proxy",
                .Severity = Severity.Critical, .Location = lnkPath,
                .Detail = $"Arguments: {norm}",
                .Remediation = "Remove the --proxy-server / --proxy-pac-url switch — a hijacker uses this to MITM traffic."
            })
        End If

        If HasFlag(norm, "--user-data-dir") Then
            r.Findings.Add(New Finding With {
                .Category = "Shortcut", .Title = "Shortcut points browser at an alternate profile",
                .Severity = Severity.High, .Location = lnkPath,
                .Detail = $"Arguments: {norm}",
                .Remediation = "An alternate --user-data-dir is a common way to hide malicious extensions " &
                               "in a profile the user never opens directly. Remove the switch."
            })
        End If

        If HasFlag(norm, "--disable-web-security") OrElse HasFlag(norm, "--disable-features=IsolateOrigins") OrElse
           HasFlag(norm, "--disable-site-isolation-trials") Then
            r.Findings.Add(New Finding With {
                .Category = "Shortcut", .Title = "Shortcut weakens browser sandbox / same-origin protections",
                .Severity = Severity.Critical, .Location = lnkPath,
                .Detail = $"Arguments: {norm}",
                .Remediation = "Remove security-disabling switches from the shortcut immediately."
            })
        End If

        If HasFlag(norm, "--app=") OrElse norm.IndexOf("--app=http", StringComparison.OrdinalIgnoreCase) >= 0 Then
            r.Findings.Add(New Finding With {
                .Category = "Shortcut", .Title = "Shortcut opens URL as a chrome-less app window",
                .Severity = Severity.Medium, .Location = lnkPath,
                .Detail = $"Arguments: {norm}",
                .Remediation = "Chromium's --app= mode hides the address bar so users can't tell they're on the wrong site. Review or remove."
            })
        End If
    End Sub

    Private Function HasFlag(args As String, flag As String) As Boolean
        Return args.IndexOf(flag, StringComparison.OrdinalIgnoreCase) >= 0
    End Function

    ' =========================================================================
    ' 2. Enterprise policy abuse
    ' =========================================================================
    ' On a home PC, ANYTHING under HKLM\Software\Policies\{Chrome,Edge,...} is
    ' either legit MDM/AD (r.IsManagedDevice = True → downgrade) or a hijacker
    ' abusing the fact that policies override user settings and can't be
    ' cleared from the browser's own UI.

    Private Class PolicyProfile
        Public Property Browser As String
        Public Property SubPath As String
    End Class

    Private ReadOnly _policyProfiles As PolicyProfile() = {
        New PolicyProfile With {.Browser = "Chrome", .SubPath = "Software\Policies\Google\Chrome"},
        New PolicyProfile With {.Browser = "Edge", .SubPath = "Software\Policies\Microsoft\Edge"},
        New PolicyProfile With {.Browser = "Brave", .SubPath = "Software\Policies\BraveSoftware\Brave"},
        New PolicyProfile With {.Browser = "Firefox", .SubPath = "Software\Policies\Mozilla\Firefox"},
        New PolicyProfile With {.Browser = "Opera", .SubPath = "Software\Policies\Opera Software\Opera"}
    }

    ' Values that indicate a hijack when present on an unmanaged machine.
    Private ReadOnly _suspiciousPolicyValues As String() = {
        "HomepageLocation", "HomepageIsNewTabPage",
        "RestoreOnStartup", "NewTabPageLocation", "NewTabPageSearchBox",
        "DefaultSearchProviderEnabled", "DefaultSearchProviderName",
        "DefaultSearchProviderKeyword", "DefaultSearchProviderSearchURL",
        "DefaultSearchProviderSuggestURL", "DefaultSearchProviderIconURL",
        "ManagedBookmarks", "ManagedSearchEngines",
        "IncognitoModeAvailability", "BrowserSignin",
        "PasswordManagerEnabled", "SafeBrowsingProtectionLevel"
    }

    Private ReadOnly _suspiciousPolicySubkeys As String() = {
        "ExtensionInstallForcelist", "ExtensionInstallAllowlist",
        "ExtensionSettings", "RestoreOnStartupURLs",
        "URLBlocklist", "URLAllowlist", "AutoOpenFileTypes"
    }

    Private Sub CheckPolicies(r As ScanResult, log As Action(Of String))
        For Each hive In {RegistryHive.LocalMachine, RegistryHive.CurrentUser}
            Dim base = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64)
            For Each p In _policyProfiles
                r.Bump("policyKeysProbed")
                Try
                    Using k = base.OpenSubKey(p.SubPath)
                        If k Is Nothing Then Continue For
                        InspectPolicyKey(r, hive, p.Browser, p.SubPath, k)
                    End Using
                Catch ex As Exception
                    r.Errors.Add($"policy {hive}\{p.SubPath}: {ex.Message}")
                End Try
            Next
        Next
    End Sub

    Private Sub InspectPolicyKey(r As ScanResult, hive As RegistryHive, browser As String,
                                  subPath As String, k As RegistryKey)
        Dim hiveLabel = If(hive = RegistryHive.LocalMachine, "HKLM", "HKCU")
        Dim baseSeverity = If(r.IsManagedDevice, Severity.Info, Severity.High)

        For Each valueName In k.GetValueNames()
            If _suspiciousPolicyValues.Contains(valueName, StringComparer.OrdinalIgnoreCase) Then
                Dim raw = k.GetValue(valueName)
                r.Findings.Add(New Finding With {
                    .Category = "Policy", .Title = $"{browser} policy overrides '{valueName}'",
                    .Severity = baseSeverity,
                    .Location = $"{hiveLabel}\{subPath}",
                    .Detail = $"{valueName} = {DescribeRegValue(raw)}" &
                              If(r.IsManagedDevice, "  (device is managed — this may be legitimate MDM/AD policy)", ""),
                    .Remediation = "If this machine is not corporate-managed, remove the value with regedit " &
                                   "(policy overrides the browser's own settings UI and can't be undone from there)."
                })
            End If
        Next

        For Each subkeyName In k.GetSubKeyNames()
            If _suspiciousPolicySubkeys.Contains(subkeyName, StringComparer.OrdinalIgnoreCase) Then
                Using sk = k.OpenSubKey(subkeyName)
                    If sk Is Nothing Then Continue For
                    Dim entries As New List(Of String)
                    For Each vn In sk.GetValueNames()
                        entries.Add($"{vn}={DescribeRegValue(sk.GetValue(vn))}")
                    Next
                    Dim sev = baseSeverity
                    If String.Equals(subkeyName, "ExtensionInstallForcelist",
                                     StringComparison.OrdinalIgnoreCase) AndAlso entries.Count > 0 Then
                        sev = If(r.IsManagedDevice, Severity.Low, Severity.Critical)
                    End If
                    r.Findings.Add(New Finding With {
                        .Category = "Policy", .Title = $"{browser} policy: {subkeyName} contains {entries.Count} entry/ies",
                        .Severity = sev,
                        .Location = $"{hiveLabel}\{subPath}\{subkeyName}",
                        .Detail = If(entries.Count = 0, "(empty)", String.Join(vbCrLf, entries)),
                        .Remediation = "Force-installed extensions cannot be removed from the browser's UI — " &
                                       "clear the entries under this registry key, then restart the browser."
                    })
                End Using
            End If
        Next
    End Sub

    Private Function DescribeRegValue(v As Object) As String
        If v Is Nothing Then Return "(null)"
        If TypeOf v Is String() Then Return String.Join(" ; ", CType(v, String()))
        If TypeOf v Is Byte() Then Return $"<{CType(v, Byte()).Length} bytes>"
        Return v.ToString()
    End Function

    ' =========================================================================
    ' 3. Browser profile inspection
    ' =========================================================================

    Private Sub CheckBrowserProfiles(r As ScanResult, log As Action(Of String))
        For Each br In EnumerateBrowsers()
            Try
                If br.Family = "Chromium" Then
                    InspectChromiumBrowser(r, br, log)
                ElseIf br.Family = "Firefox" Then
                    InspectFirefoxBrowser(r, br, log)
                End If
            Catch ex As Exception
                r.Errors.Add($"{br.DisplayName}: {ex.Message}")
            End Try
        Next
    End Sub

    Private Sub InspectChromiumBrowser(r As ScanResult, br As BrowserInfo, log As Action(Of String))
        Dim profiles As New List(Of String)
        ' Opera stores its profile files directly under UserDataRoot; the
        ' other Chromiums use Default / Profile 1 / Profile 2 subfolders.
        If File.Exists(Path.Combine(br.UserDataRoot, "Preferences")) Then
            profiles.Add(br.UserDataRoot)
        Else
            For Each d In Directory.EnumerateDirectories(br.UserDataRoot)
                If File.Exists(Path.Combine(d, "Preferences")) Then profiles.Add(d)
            Next
        End If

        For Each pdir In profiles
            r.InspectedProfiles.Add($"{br.DisplayName}: {pdir}")
            InspectChromiumPreferences(r, br, pdir, Path.Combine(pdir, "Preferences"), False)
            Dim securePrefs = Path.Combine(pdir, "Secure Preferences")
            If File.Exists(securePrefs) Then
                InspectChromiumPreferences(r, br, pdir, securePrefs, True)
            End If
            InspectChromiumExtensionsDir(r, br, pdir)
        Next
    End Sub

    Private Sub InspectChromiumPreferences(r As ScanResult, br As BrowserInfo, profileDir As String,
                                            filePath As String, isSecure As Boolean)
        Dim doc As JsonDocument
        Try
            doc = JsonDocument.Parse(File.ReadAllText(filePath))
        Catch ex As Exception
            r.Errors.Add($"prefs {filePath}: {ex.Message}")
            Return
        End Try

        Using doc
            Dim root = doc.RootElement
            Dim label = If(isSecure, "Secure Preferences", "Preferences")

            ' Homepage / startup URLs
            Dim homepage = TryGetString(root, "homepage")
            If Not String.IsNullOrEmpty(homepage) AndAlso Not IsCommonHomepage(homepage) Then
                r.Findings.Add(New Finding With {
                    .Category = "Profile", .Title = $"{br.DisplayName} homepage set to a non-standard URL",
                    .Severity = Severity.Medium,
                    .Location = $"{filePath}  (homepage)",
                    .Detail = homepage,
                    .Remediation = $"Open {br.DisplayName} → Settings → On startup / Homepage and change to a trusted URL."
                })
            End If

            Dim startupUrls = TryGetStringArray(root, "session", "startup_urls")
            If startupUrls IsNot Nothing AndAlso startupUrls.Count > 0 Then
                For Each u In startupUrls
                    If IsCommonHomepage(u) Then Continue For
                    r.Findings.Add(New Finding With {
                        .Category = "Profile", .Title = $"{br.DisplayName} opens a URL on startup",
                        .Severity = Severity.Medium,
                        .Location = $"{filePath}  (session.startup_urls)",
                        .Detail = u,
                        .Remediation = $"Open {br.DisplayName} → Settings → On startup → clear this URL."
                    })
                Next
            End If

            ' Default search provider
            Dim dspUrl = TryGetString(root, "default_search_provider_data", "template_url_data", "url")
            Dim dspName = TryGetString(root, "default_search_provider_data", "template_url_data", "short_name")
            If String.IsNullOrEmpty(dspUrl) Then
                dspUrl = TryGetString(root, "default_search_provider", "search_url")
                dspName = TryGetString(root, "default_search_provider", "name")
            End If
            If Not String.IsNullOrEmpty(dspUrl) AndAlso Not IsKnownSearchEngineUrl(dspUrl) Then
                r.Findings.Add(New Finding With {
                    .Category = "Profile", .Title = $"{br.DisplayName} default search engine is unfamiliar",
                    .Severity = Severity.High,
                    .Location = $"{filePath}  (default_search_provider)",
                    .Detail = $"Name: {dspName}    URL template: {dspUrl}",
                    .Remediation = $"Open {br.DisplayName} → Settings → Search engine → switch to Google/Bing/DuckDuckGo etc., " &
                                   "then in 'Manage search engines' delete the unfamiliar entry."
                })
            End If

            ' Notification permissions — the popup-spam vector
            InspectChromiumNotificationPerms(r, br, filePath, root)

            ' Extensions
            If Not isSecure Then
                InspectChromiumExtensionsSettings(r, br, filePath, root)
            Else
                InspectChromiumExtensionsSettings(r, br, filePath, root)
            End If
        End Using
    End Sub

    Private Sub InspectChromiumNotificationPerms(r As ScanResult, br As BrowserInfo,
                                                  filePath As String, root As JsonElement)
        Dim node As JsonElement
        If Not TryDescend(root, node, "profile", "content_settings", "exceptions", "notifications") Then Return
        If node.ValueKind <> JsonValueKind.Object Then Return

        Dim allowed As New List(Of String)
        For Each site In node.EnumerateObject()
            Dim setting As Integer = -1
            Dim child As JsonElement
            If TryDescend(site.Value, child, "setting") AndAlso child.ValueKind = JsonValueKind.Number Then
                child.TryGetInt32(setting)
            End If
            ' Chromium setting values: 1 = allow, 2 = block, 3 = ask (default), 4 = session-only
            If setting = 1 Then allowed.Add(site.Name)
        Next

        If allowed.Count = 0 Then Return

        Dim sev As Severity
        If allowed.Count >= 15 Then
            sev = Severity.High
        ElseIf allowed.Count >= 5 Then
            sev = Severity.Medium
        Else
            sev = Severity.Low
        End If

        r.Findings.Add(New Finding With {
            .Category = "Profile", .Title = $"{br.DisplayName}: {allowed.Count} site(s) may send push notifications",
            .Severity = sev,
            .Location = $"{filePath}  (content_settings.exceptions.notifications)",
            .Detail = String.Join(vbCrLf, allowed),
            .Remediation = "This is the source of most ""virus detected"" and ""you've won"" desktop popups. " &
                           $"Open {br.DisplayName} → Settings → Privacy and security → Site settings → Notifications, " &
                           "then Block or Remove any site you don't recognize."
        })
    End Sub

    Private Sub InspectChromiumExtensionsSettings(r As ScanResult, br As BrowserInfo,
                                                   filePath As String, root As JsonElement)
        Dim node As JsonElement
        If Not TryDescend(root, node, "extensions", "settings") Then Return
        If node.ValueKind <> JsonValueKind.Object Then Return

        For Each ext In node.EnumerateObject()
            Dim id = ext.Name
            If id.Length <> 32 Then Continue For    ' component/hosted-app IDs are skipped
            r.Bump("chromiumExtensions")

            Dim locVal As Integer = -1
            Dim locEl As JsonElement
            If TryDescend(ext.Value, locEl, "location") AndAlso locEl.ValueKind = JsonValueKind.Number Then
                locEl.TryGetInt32(locVal)
            End If

            Dim nameEl As JsonElement, name As String = "(unknown)"
            If TryDescend(ext.Value, nameEl, "manifest", "name") AndAlso nameEl.ValueKind = JsonValueKind.String Then
                name = nameEl.GetString()
            End If

            Dim perms As New List(Of String)
            Dim permsEl As JsonElement
            If TryDescend(ext.Value, permsEl, "manifest", "permissions") AndAlso permsEl.ValueKind = JsonValueKind.Array Then
                For Each p In permsEl.EnumerateArray()
                    If p.ValueKind = JsonValueKind.String Then perms.Add(p.GetString())
                Next
            End If

            Dim locLabel = ChromiumLocationLabel(locVal)
            Dim sev As Severity = Severity.Info
            Dim reason As String = ""

            ' Only *install locations* are a hijack signal. Broad permissions on
            ' their own aren't — every password manager, ad-blocker, and VPN
            ' legitimately needs webRequest / <all_urls> / cookies to function.
            ' Reserve findings for locations that indicate the extension arrived
            ' by a route the user didn't drive from the Web Store UI.
            Select Case locVal
                Case 2, 3    ' EXTERNAL_PREF, EXTERNAL_REGISTRY — sideloaded
                    sev = Severity.High
                    reason = "Extension was sideloaded via registry / external prefs, not installed from the Web Store."
                Case 4    ' UNPACKED
                    sev = Severity.High
                    reason = "Extension is loaded unpacked from a folder on disk — normal for developers, suspicious otherwise."
                Case 7, 9    ' EXTERNAL_POLICY_DOWNLOAD, EXTERNAL_POLICY
                    sev = If(r.IsManagedDevice, Severity.Low, Severity.Critical)
                    reason = "Extension is force-installed by an admin policy. On a home PC this is a hijack."
                Case Else
                    ' Internal (1), Component (5), ExternalPrefDownload (6),
                    ' CommandLine (8), ExternalComponent (10) — all normal.
                    Continue For
            End Select

            r.Findings.Add(New Finding With {
                .Category = "Extension", .Title = $"{br.DisplayName}: {name} ({locLabel})",
                .Severity = sev,
                .Location = $"{filePath}  (extensions.settings.{id})",
                .Detail = $"ID: {id}" & vbCrLf &
                          $"Location code: {locVal} ({locLabel})" & vbCrLf &
                          $"Permissions: {String.Join(", ", perms)}" & vbCrLf &
                          $"Reason: {reason}",
                .Remediation = $"Open {br.DisplayName} → Extensions → find '{name}' → Remove. " &
                               "If it can't be removed, check ExtensionInstallForcelist under Policy findings above."
            })
        Next
    End Sub

    Private Function ChromiumLocationLabel(loc As Integer) As String
        Select Case loc
            Case 1 : Return "Internal"
            Case 2 : Return "External prefs"
            Case 3 : Return "External registry"
            Case 4 : Return "Unpacked"
            Case 5 : Return "Component"
            Case 6 : Return "External pref download"
            Case 7 : Return "External policy download"
            Case 8 : Return "Command line"
            Case 9 : Return "External policy"
            Case 10 : Return "External component"
            Case Else : Return $"Unknown ({loc})"
        End Select
    End Function

    Private Sub InspectChromiumExtensionsDir(r As ScanResult, br As BrowserInfo, profileDir As String)
        Dim extRoot = Path.Combine(profileDir, "Extensions")
        If Not Directory.Exists(extRoot) Then Return

        For Each idDir In Directory.EnumerateDirectories(extRoot)
            Dim id = Path.GetFileName(idDir)
            If id.Length <> 32 Then Continue For
            Dim versionDirs = Directory.EnumerateDirectories(idDir).ToArray()
            If versionDirs.Length = 0 Then Continue For
            Dim manifest = Path.Combine(versionDirs.Last(), "manifest.json")
            If Not File.Exists(manifest) Then Continue For
            ' Nothing extra to report here that InspectChromiumExtensionsSettings didn't
            ' — this loop exists so future checks (e.g. mismatched name vs. Web Store)
            ' have a hook point. Left minimal to avoid duplicate findings.
        Next
    End Sub

    ' Firefox stores prefs as JavaScript: user_pref("browser.startup.homepage", "https://...");
    Private Sub InspectFirefoxBrowser(r As ScanResult, br As BrowserInfo, log As Action(Of String))
        For Each pdir In Directory.EnumerateDirectories(br.UserDataRoot)
            r.InspectedProfiles.Add($"{br.DisplayName}: {pdir}")
            Dim prefs = Path.Combine(pdir, "prefs.js")
            Dim userPrefs = Path.Combine(pdir, "user.js")

            For Each pf In {prefs, userPrefs}
                If Not File.Exists(pf) Then Continue For
                Try
                    InspectFirefoxPrefsFile(r, br, pf)
                Catch ex As Exception
                    r.Errors.Add($"firefox {pf}: {ex.Message}")
                End Try
            Next

            InspectFirefoxExtensions(r, br, pdir)
        Next
    End Sub

    Private ReadOnly _ffPref As New Regex(
        "user_pref\(""(?<k>[^""]+)"",\s*(?<v>.+?)\);\s*$",
        RegexOptions.Compiled Or RegexOptions.Multiline)

    Private Sub InspectFirefoxPrefsFile(r As ScanResult, br As BrowserInfo, path As String)
        Dim text = File.ReadAllText(path)
        Dim prefs As New Dictionary(Of String, String)(StringComparer.OrdinalIgnoreCase)
        For Each m As System.Text.RegularExpressions.Match In _ffPref.Matches(text)
            prefs(m.Groups("k").Value) = m.Groups("v").Value.Trim()
        Next

        Dim homepage = GetFfString(prefs, "browser.startup.homepage")
        If Not String.IsNullOrEmpty(homepage) AndAlso Not IsCommonHomepage(homepage) Then
            r.Findings.Add(New Finding With {
                .Category = "Profile", .Title = "Firefox homepage set to non-standard URL",
                .Severity = Severity.Medium, .Location = path,
                .Detail = homepage,
                .Remediation = "Firefox → Settings → Home → change the homepage."
            })
        End If

        Dim newTab = GetFfString(prefs, "browser.newtab.url")
        If Not String.IsNullOrEmpty(newTab) AndAlso Not IsCommonHomepage(newTab) Then
            r.Findings.Add(New Finding With {
                .Category = "Profile", .Title = "Firefox new-tab URL overridden",
                .Severity = Severity.Medium, .Location = path,
                .Detail = newTab,
                .Remediation = "Firefox → about:config → reset browser.newtab.url."
            })
        End If

        ' The pref that stores the current default search engine name is
        ' locked away in search.json.mozlz4, but the keyword shortcut lives here.
        Dim keywordUrl = GetFfString(prefs, "keyword.URL")
        If Not String.IsNullOrEmpty(keywordUrl) AndAlso Not IsKnownSearchEngineUrl(keywordUrl) Then
            r.Findings.Add(New Finding With {
                .Category = "Profile", .Title = "Firefox address-bar keyword search points at unknown engine",
                .Severity = Severity.High, .Location = path,
                .Detail = keywordUrl,
                .Remediation = "Firefox → Settings → Search → set a trusted default engine."
            })
        End If
    End Sub

    Private Function GetFfString(prefs As Dictionary(Of String, String), key As String) As String
        Dim raw As String = Nothing
        If Not prefs.TryGetValue(key, raw) Then Return Nothing
        raw = raw.Trim()
        If raw.Length >= 2 AndAlso raw.StartsWith("""") AndAlso raw.EndsWith("""") Then
            Return raw.Substring(1, raw.Length - 2)
        End If
        Return raw
    End Function

    Private Sub InspectFirefoxExtensions(r As ScanResult, br As BrowserInfo, profileDir As String)
        Dim ext = Path.Combine(profileDir, "extensions.json")
        If Not File.Exists(ext) Then Return
        Try
            Using doc = JsonDocument.Parse(File.ReadAllText(ext))
                Dim addons As JsonElement
                If Not TryDescend(doc.RootElement, addons, "addons") Then Return
                If addons.ValueKind <> JsonValueKind.Array Then Return
                For Each a In addons.EnumerateArray()
                    r.Bump("firefoxAddons")
                    Dim id = TryGetString(a, "id")
                    Dim name = TryGetString(a, "defaultLocale", "name")
                    If String.IsNullOrEmpty(name) Then name = TryGetString(a, "id")
                    Dim location = TryGetString(a, "location")
                    Dim sourceUri = TryGetString(a, "sourceURI")

                    ' Firefox ships a large family of built-in / system add-ons
                    ' (themes, Web Compatibility Interventions, IPP Activator,
                    ' Add-ons Search Detection, ...) at locations that all
                    ' start with "app-" — those are Mozilla-shipped, not
                    ' user-installed, and are not signed the same way. Skip
                    ' them wholesale so the scanner doesn't fire on the
                    ' baseline Firefox install.
                    If Not String.IsNullOrEmpty(location) AndAlso
                       location.StartsWith("app-", StringComparison.OrdinalIgnoreCase) Then
                        Continue For
                    End If

                    ' signedState is stored as a JSON *number* in extensions.json
                    ' (-1 missing, 0 unknown, 1 preliminary, 2 signed, 3 system,
                    ' 4 privileged). TryGetString returns Nothing on a Number,
                    ' which used to leave every add-on looking unsigned — read
                    ' it as an integer directly.
                    Dim signedInt As Integer = 0
                    Dim signedEl As JsonElement
                    If TryDescend(a, signedEl, "signedState") Then
                        If signedEl.ValueKind = JsonValueKind.Number Then
                            signedEl.TryGetInt32(signedInt)
                        ElseIf signedEl.ValueKind = JsonValueKind.String Then
                            Integer.TryParse(signedEl.GetString(), signedInt)
                        End If
                    End If

                    Dim sev As Severity = Severity.Info
                    Dim reason As String = ""

                    If signedInt <= 0 Then
                        sev = Severity.High
                        reason = "Add-on is not signed by Mozilla."
                    End If
                    If String.Equals(location, "winreg-app-global", StringComparison.OrdinalIgnoreCase) OrElse
                       String.Equals(location, "winreg-app-user", StringComparison.OrdinalIgnoreCase) Then
                        If sev < Severity.High Then sev = Severity.High
                        reason = (reason & " Sideloaded via registry.").Trim()
                    End If

                    If sev = Severity.Info Then Continue For
                    r.Findings.Add(New Finding With {
                        .Category = "Extension", .Title = $"Firefox add-on '{name}' — {reason}",
                        .Severity = sev, .Location = ext,
                        .Detail = $"ID: {id}   Location: {location}   SignedState: {signedInt}   Source: {sourceUri}",
                        .Remediation = "Firefox → about:addons → Remove."
                    })
                Next
            End Using
        Catch ex As Exception
            r.Errors.Add($"firefox extensions.json: {ex.Message}")
        End Try
    End Sub

    ' =========================================================================
    ' 4. Sideloaded-extension registry entries
    ' =========================================================================
    ' HKLM\SOFTWARE\{Google\Chrome,Microsoft\Edge}\Extensions\<id> = installer
    ' hint that pre-registers an extension so the browser installs it silently
    ' on next launch. The extension may not yet be in any Preferences file,
    ' but the registry entry is still the smoking gun.

    Private Class SideloadPath
        Public Property Browser As String
        Public Property SubKey As String
    End Class

    Private ReadOnly _sideloadPaths As SideloadPath() = {
        New SideloadPath With {.Browser = "Chrome", .SubKey = "Software\Google\Chrome\Extensions"},
        New SideloadPath With {.Browser = "Edge", .SubKey = "Software\Microsoft\Edge\Extensions"},
        New SideloadPath With {.Browser = "Brave", .SubKey = "Software\BraveSoftware\Brave-Browser\Extensions"},
        New SideloadPath With {.Browser = "Firefox", .SubKey = "Software\Mozilla\Firefox\Extensions"}
    }

    Private Sub CheckSideloadedExtensionKeys(r As ScanResult, log As Action(Of String))
        For Each hive In {RegistryHive.LocalMachine, RegistryHive.CurrentUser}
            For Each view In {RegistryView.Registry64, RegistryView.Registry32}
                Dim base = RegistryKey.OpenBaseKey(hive, view)
                For Each p In _sideloadPaths
                    r.Bump("sideloadProbes")
                    Try
                        Using k = base.OpenSubKey(p.SubKey)
                            If k Is Nothing Then Continue For
                            ' Chrome/Edge use one subkey per extension id (subkey name = 32-char id).
                            ' Firefox uses REG_SZ values (value name = extension id, value = path to XPI).
                            For Each subName In k.GetSubKeyNames()
                                Dim payload As String = ""
                                Using sk = k.OpenSubKey(subName)
                                    If sk IsNot Nothing Then
                                        payload = If(TryCast(sk.GetValue("path"), String), "")
                                        If String.IsNullOrEmpty(payload) Then
                                            payload = If(TryCast(sk.GetValue("update_url"), String), "")
                                        End If
                                    End If
                                End Using
                                r.Findings.Add(BuildSideloadFinding(hive, view, p, subName, payload))
                            Next
                            For Each valName In k.GetValueNames()
                                If String.IsNullOrEmpty(valName) Then Continue For
                                Dim payload = If(TryCast(k.GetValue(valName), String), "")
                                r.Findings.Add(BuildSideloadFinding(hive, view, p, valName, payload))
                            Next
                        End Using
                    Catch ex As Exception
                        r.Errors.Add($"sideload {hive}\{p.SubKey}: {ex.Message}")
                    End Try
                Next
            Next
        Next
    End Sub

    Private Function BuildSideloadFinding(hive As RegistryHive, view As RegistryView,
                                           p As SideloadPath, name As String, payload As String) As Finding
        Return New Finding With {
            .Category = "Extension",
            .Title = $"{p.Browser}: sideloaded extension registered in registry",
            .Severity = Severity.High,
            .Location = $"{HiveLabel(hive)}\{p.SubKey}\{name} ({RegistryViewLabel(view)})",
            .Detail = $"ID / name: {name}" & vbCrLf & $"Payload: {payload}",
            .Remediation = $"Delete the registry key. If the extension has already installed itself into {p.Browser}, remove it via the extensions page too."
        }
    End Function

    Private Function HiveLabel(h As RegistryHive) As String
        Return If(h = RegistryHive.LocalMachine, "HKLM", If(h = RegistryHive.CurrentUser, "HKCU", h.ToString()))
    End Function

    Private Function RegistryViewLabel(v As RegistryView) As String
        Return If(v = RegistryView.Registry64, "64-bit", "32-bit / Wow6432")
    End Function

    ' =========================================================================
    ' 5. Hosts file
    ' =========================================================================

    Private ReadOnly _hijackDomains As String() = {
        "google.com", "www.google.com", "chrome.google.com", "safebrowsing.google.com",
        "www.bing.com", "duckduckgo.com", "www.duckduckgo.com",
        "search.yahoo.com", "www.yahoo.com",
        "addons.mozilla.org", "clients2.google.com",
        "update.googleapis.com", "sb-ssl.google.com",
        "microsoft.com", "www.microsoft.com", "windowsupdate.microsoft.com",
        "malwarebytes.com", "avast.com", "avg.com", "kaspersky.com", "eset.com",
        "bitdefender.com", "sophos.com", "symantec.com", "mcafee.com",
        "virustotal.com", "www.virustotal.com"
    }

    Private Sub CheckHostsFile(r As ScanResult, log As Action(Of String))
        Dim hosts = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
                                 "drivers", "etc", "hosts")
        If Not File.Exists(hosts) Then Return

        Dim entries As New List(Of (ip As String, host As String, line As String))
        For Each raw In File.ReadAllLines(hosts)
            Dim line = raw.Trim()
            If line.Length = 0 OrElse line.StartsWith("#") Then Continue For
            Dim commentIx = line.IndexOf("#"c)
            If commentIx >= 0 Then line = line.Substring(0, commentIx).Trim()
            Dim parts = line.Split({" "c, ControlChars.Tab}, StringSplitOptions.RemoveEmptyEntries)
            If parts.Length < 2 Then Continue For
            For i = 1 To parts.Length - 1
                entries.Add((parts(0), parts(i).ToLowerInvariant(), raw))
            Next
        Next

        r.Bump("hostsEntries", entries.Count)
        If entries.Count = 0 Then Return
        Dim hijackSet = New HashSet(Of String)(_hijackDomains, StringComparer.OrdinalIgnoreCase)

        For Each e In entries
            Dim redir = e.host
            If hijackSet.Contains(redir) OrElse _hijackDomains.Any(Function(d) redir.EndsWith("." & d,
                                                                              StringComparison.OrdinalIgnoreCase)) Then
                Dim toLoopback = e.ip = "0.0.0.0" OrElse e.ip.StartsWith("127.") OrElse e.ip = "::1"
                Dim sev As Severity = If(toLoopback, Severity.High, Severity.Critical)
                Dim what = If(toLoopback, "blocked", "redirected")
                r.Findings.Add(New Finding With {
                    .Category = "Hosts", .Title = $"{e.host} is {what} in the hosts file",
                    .Severity = sev, .Location = hosts,
                    .Detail = $"Line: {e.line}",
                    .Remediation = "Open the hosts file as administrator and remove the line. " &
                                   "Adware often blocks AV / update endpoints or redirects search domains to steal traffic."
                })
            End If
        Next

        If entries.Count > 30 Then
            r.Findings.Add(New Finding With {
                .Category = "Hosts", .Title = $"Hosts file contains {entries.Count} entries",
                .Severity = Severity.Info, .Location = hosts,
                .Detail = "Large hosts files are usually ad-block lists (e.g. StevenBlack) — verify the source.",
                .Remediation = "If you didn't install an ad-blocker that writes to the hosts file, treat this as suspicious."
            })
        End If
    End Sub

    ' =========================================================================
    ' 6. Proxy settings
    ' =========================================================================

    Private Sub CheckProxySettings(r As ScanResult, log As Action(Of String))
        Try
            Using k = Registry.CurrentUser.OpenSubKey("Software\Microsoft\Windows\CurrentVersion\Internet Settings")
                If k Is Nothing Then Return
                Dim enabled = Convert.ToInt32(k.GetValue("ProxyEnable", 0))
                Dim proxy = CStr(k.GetValue("ProxyServer", ""))
                Dim pac = CStr(k.GetValue("AutoConfigURL", ""))

                If enabled <> 0 AndAlso Not String.IsNullOrEmpty(proxy) Then
                    r.Findings.Add(New Finding With {
                        .Category = "Proxy", .Title = "A WinINET proxy is configured",
                        .Severity = Severity.High,
                        .Location = "HKCU\...\Internet Settings\ProxyServer",
                        .Detail = $"ProxyServer = {proxy}",
                        .Remediation = "If you didn't set this proxy yourself, open Windows Settings → Network → Proxy and turn it off. " &
                                       "Malware sets a local proxy to intercept HTTPS after installing a rogue root cert (see the Root CA findings)."
                    })
                End If
                If Not String.IsNullOrEmpty(pac) Then
                    r.Findings.Add(New Finding With {
                        .Category = "Proxy", .Title = "A proxy auto-config (PAC) URL is set",
                        .Severity = Severity.High,
                        .Location = "HKCU\...\Internet Settings\AutoConfigURL",
                        .Detail = $"AutoConfigURL = {pac}",
                        .Remediation = "The PAC script decides which sites go through which proxy at runtime. Clear it if you didn't set it up."
                    })
                End If
            End Using
        Catch ex As Exception
            r.Errors.Add($"proxy: {ex.Message}")
        End Try
    End Sub

    ' =========================================================================
    ' 7. DNS overrides
    ' =========================================================================

    Private ReadOnly _knownPublicDns As String() = {
        "8.8.8.8", "8.8.4.4",
        "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.1.1.3",
        "9.9.9.9", "149.112.112.112",
        "208.67.222.222", "208.67.220.220", "208.67.222.123", "208.67.220.123",
        "76.76.19.19", "76.223.100.101",
        "94.140.14.14", "94.140.15.15",
        "77.88.8.8", "77.88.8.1",
        "185.228.168.9", "185.228.169.9"
    }

    Private Sub CheckDnsSettings(r As ScanResult, log As Action(Of String))
        Dim known = New HashSet(Of String)(_knownPublicDns, StringComparer.OrdinalIgnoreCase)

        For Each nic In NetworkInterface.GetAllNetworkInterfaces()
            If nic.OperationalStatus <> OperationalStatus.Up Then Continue For
            If nic.NetworkInterfaceType = NetworkInterfaceType.Loopback Then Continue For
            Dim props = nic.GetIPProperties()
            If props.DnsAddresses.Count > 0 Then r.Bump("dnsAdapters")
            For Each dns In props.DnsAddresses
                Dim s = dns.ToString()
                r.Bump("dnsServersInspected")
                If IsPrivateOrGateway(s) Then Continue For
                If known.Contains(s) Then Continue For
                r.Findings.Add(New Finding With {
                    .Category = "DNS", .Title = $"{nic.Name}: unusual DNS server {s}",
                    .Severity = Severity.Medium,
                    .Location = nic.Description,
                    .Detail = $"Adapter '{nic.Name}' uses DNS {s}, which is neither a private-network resolver nor a well-known public one.",
                    .Remediation = "Open Windows Settings → Network → adapter properties → DNS server assignment. " &
                                   "If you didn't intentionally set a custom DNS, revert to automatic."
                })
            Next
        Next
    End Sub

    Private Function IsPrivateOrGateway(ip As String) As Boolean
        If ip.StartsWith("10.") Then Return True
        If ip.StartsWith("192.168.") Then Return True
        If ip.StartsWith("127.") Then Return True
        If ip.StartsWith("169.254.") Then Return True
        If ip = "::1" OrElse ip = "::" Then Return True
        If ip.StartsWith("fe80:", StringComparison.OrdinalIgnoreCase) Then Return True
        If ip.StartsWith("fc", StringComparison.OrdinalIgnoreCase) OrElse
           ip.StartsWith("fd", StringComparison.OrdinalIgnoreCase) Then Return True
        ' Windows populates virtual adapters (VMware, Hyper-V, WSL, loopback)
        ' with well-known site-local IPv6 DNS placeholders when no real DNS
        ' is configured. Never a hijack — filter the whole fec0:: block.
        If ip.StartsWith("fec0:", StringComparison.OrdinalIgnoreCase) Then Return True
        If ip.StartsWith("172.") Then
            Dim parts = ip.Split("."c)
            Dim second As Integer
            If parts.Length > 1 AndAlso Integer.TryParse(parts(1), second) Then
                If second >= 16 AndAlso second <= 31 Then Return True
            End If
        End If
        Return False
    End Function

    ' =========================================================================
    ' 8. Browser-launching autoruns
    ' =========================================================================
    ' Complements AutorunsForm. AutorunsForm shows every autorun; this pass
    ' narrowly flags autoruns whose command is (browser exe) + (URL / switch).

    Private Sub CheckBrowserAutoruns(r As ScanResult, log As Action(Of String))
        Dim exes = AllBrowserExeNames()
        Dim runKeys As String() = {
            "Software\Microsoft\Windows\CurrentVersion\Run",
            "Software\Microsoft\Windows\CurrentVersion\RunOnce"
        }
        ' HKCU isn't WOW64-redirected — scanning it twice gets the same values
        ' back twice and produces duplicate findings. Only HKLM has 32/64 split.
        Dim seen As New HashSet(Of String)(StringComparer.OrdinalIgnoreCase)

        For Each hive In {RegistryHive.LocalMachine, RegistryHive.CurrentUser}
            Dim views = If(hive = RegistryHive.LocalMachine,
                           {RegistryView.Registry64, RegistryView.Registry32},
                           {RegistryView.Registry64})
            For Each view In views
                Dim base = RegistryKey.OpenBaseKey(hive, view)
                For Each rk In runKeys
                    Try
                        Using k = base.OpenSubKey(rk)
                            If k Is Nothing Then Continue For
                            For Each name In k.GetValueNames()
                                Dim cmd = CStr(k.GetValue(name, ""))
                                Dim dedupKey = $"{hive}|{rk}|{name}|{cmd}"
                                If Not seen.Add(dedupKey) Then Continue For
                                r.Bump("autorunValues")
                                InspectAutorunCommand(r, exes, $"{HiveLabel(hive)}\{rk}", name, cmd)
                            Next
                        End Using
                    Catch ex As Exception
                        r.Errors.Add($"autoruns {hive}\{rk}: {ex.Message}")
                    End Try
                Next
            Next
        Next
    End Sub

    ' Anything on this list in the argument string is the actual hijack signal.
    ' Bare argument presence isn't — Edge legitimately auto-launches with
    ' "--no-startup-window --win-session-start", Chrome with "--profile-directory",
    ' etc. We're looking for the switches that redirect traffic, inject
    ' extensions, or open specific URLs.
    Private ReadOnly _suspiciousAutorunFlags As String() = {
        "--load-extension", "--proxy-server", "--proxy-pac-url",
        "--user-data-dir", "--disable-web-security",
        "--disable-features=IsolateOrigins", "--disable-site-isolation-trials",
        "--app=http"
    }

    Private Sub InspectAutorunCommand(r As ScanResult, exes As HashSet(Of String),
                                       source As String, name As String, cmd As String)
        If String.IsNullOrWhiteSpace(cmd) Then Return
        Dim exePart As String = cmd
        Dim rest As String = ""

        If cmd.StartsWith("""") Then
            Dim endQ = cmd.IndexOf(""""c, 1)
            If endQ > 0 Then
                exePart = cmd.Substring(1, endQ - 1)
                rest = cmd.Substring(endQ + 1).Trim()
            End If
        Else
            Dim sp = cmd.IndexOf(" "c)
            If sp > 0 Then
                exePart = cmd.Substring(0, sp)
                rest = cmd.Substring(sp + 1).Trim()
            End If
        End If

        Dim exe = Path.GetFileName(exePart).Trim()
        If Not exes.Contains(exe) Then Return
        If String.IsNullOrWhiteSpace(rest) Then Return

        Dim hasUrl = _urlLike.IsMatch(rest)
        Dim flaggedFlag As String = Nothing
        For Each f In _suspiciousAutorunFlags
            If rest.IndexOf(f, StringComparison.OrdinalIgnoreCase) >= 0 Then
                flaggedFlag = f
                Exit For
            End If
        Next
        If Not hasUrl AndAlso flaggedFlag Is Nothing Then Return

        Dim what = If(hasUrl, "opens a specific URL", $"uses {flaggedFlag}")
        r.Findings.Add(New Finding With {
            .Category = "Autorun", .Title = $"Autorun launches {exe} and {what} on login",
            .Severity = Severity.High, .Location = $"{source}\{name}",
            .Detail = $"Command: {cmd}",
            .Remediation = "Delete this autorun entry. A browser being launched with a URL / --load-extension / --proxy-server " &
                           "on every login is a classic hijacker persistence."
        })
    End Sub

    ' =========================================================================
    ' 9. AppInit_DLLs & IFEO on browser exes
    ' =========================================================================

    Private Sub CheckAppInitAndIfeo(r As ScanResult, log As Action(Of String))
        For Each view In {RegistryView.Registry64, RegistryView.Registry32}
            r.Bump("appInitIfeoProbes")
            Try
                Using base = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view),
                      k = base.OpenSubKey("Software\Microsoft\Windows NT\CurrentVersion\Windows")
                    If k IsNot Nothing Then
                        Dim dlls = CStr(k.GetValue("AppInit_DLLs", ""))
                        Dim loadFlag = Convert.ToInt32(k.GetValue("LoadAppInit_DLLs", 0))
                        If Not String.IsNullOrWhiteSpace(dlls) AndAlso loadFlag <> 0 Then
                            r.Findings.Add(New Finding With {
                                .Category = "Injection", .Title = "AppInit_DLLs is set and enabled",
                                .Severity = Severity.Critical,
                                .Location = $"HKLM\...\Windows NT\CurrentVersion\Windows ({RegistryViewLabel(view)})",
                                .Detail = $"AppInit_DLLs = {dlls}    LoadAppInit_DLLs = {loadFlag}",
                                .Remediation = "AppInit_DLLs injects into every user-mode process — including browsers. " &
                                               "Clear AppInit_DLLs, set LoadAppInit_DLLs = 0, and reboot."
                            })
                        End If
                    End If
                End Using
            Catch ex As Exception
                r.Errors.Add($"appinit ({view}): {ex.Message}")
            End Try
        Next

        Dim ifeoRoot = "Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
        Dim browsers = AllBrowserExeNames()
        Try
            Using ifeo = Registry.LocalMachine.OpenSubKey(ifeoRoot)
                If ifeo Is Nothing Then Return
                For Each sub_ In ifeo.GetSubKeyNames()
                    If Not browsers.Contains(sub_) Then Continue For
                    Using sk = ifeo.OpenSubKey(sub_)
                        If sk Is Nothing Then Continue For
                        Dim dbg = CStr(sk.GetValue("Debugger", ""))
                        If Not String.IsNullOrWhiteSpace(dbg) Then
                            r.Findings.Add(New Finding With {
                                .Category = "Injection", .Title = $"IFEO debugger hijack on {sub_}",
                                .Severity = Severity.Critical,
                                .Location = $"HKLM\{ifeoRoot}\{sub_}",
                                .Detail = $"Debugger = {dbg}",
                                .Remediation = $"IFEO reroutes {sub_} through this program instead of launching the browser. " &
                                               "Delete the Debugger value (or the whole subkey)."
                            })
                        End If
                    End Using
                Next
            End Using
        Catch ex As Exception
            r.Errors.Add($"ifeo: {ex.Message}")
        End Try
    End Sub

    ' =========================================================================
    ' 10. Root certificates
    ' =========================================================================
    ' A rogue root CA is how ad-injectors MITM HTTPS after installing a local
    ' proxy (see Proxy findings). We enumerate LocalMachine\Root, match Subject
    ' against a coarse allow-list of known CA operators, and flag anything
    ' unfamiliar as Low. Known-malicious CA names get Critical.

    ' Substrings matched (case-insensitive) against the cert's Subject DN.
    ' Groups: well-known commercial CAs; extra commercial roots earlier
    ' allowlists missed; consumer software local roots; USB-driver autogen
    ' (Zadig / libwdi); analyst-installed security-tool CAs (Burp, Caido,
    ' ZAP, Fiddler); OEM manufacturer cert patterns.
    Private ReadOnly _wellKnownRootIssuers As String() = {
        "DigiCert", "GlobalSign", "Sectigo", "GeoTrust", "thawte", "VeriSign",
        "Symantec", "Entrust", "GoDaddy", "Go Daddy", "Starfield", "Baltimore",
        "Certum", "USERTrust", "COMODO", "ISRG", "Let's Encrypt", "Amazon",
        "IdenTrust", "Microsoft", "T-TeleSec", "QuoVadis", "SwissSign", "Actalis",
        "HARICA", "Buypass", "Chunghwa", "Hongkong Post", "TWCA", "Certigna",
        "TrustCor", "D-TRUST", "TeliaSonera", "Deutsche Telekom", "NetLock",
        "AC Camerfirma", "AffirmTrust", "SecureTrust", "Cybertrust", "Trustis",
        "AC RAIZ", "ePKI", "OISTE", "SwissCom", "TÜBİTAK", "Government Root",
        "E-Tugra", "Autoridad", "Atos TrustedRoot", "Entrust.net",
        "Network Solutions", "GTS Root", "Google Trust Services",
        "SSL.com", "SSL Corporation", "SECOM", "StartCom", "AddTrust",
        "Blizzard Entertainment", "Battle.net",
        "libwdi", "USB\VID_",
        "Caido", "Burp Suite", "OWASP ZAP", "Fiddler",
        "Skytech", "_SFX"
    }

    Private ReadOnly _knownRogueRootNames As String() = {
        "Superfish", "PrivDog", "eDellRoot", "Sendori", "WajamInternet Enhancer",
        "Wajam", "SearchProtect", "InstallCore", "Ad-Aware Web Companion",
        "Adaware", "Genieo", "Vosteran", "Snip.do", "Delta Search",
        "Qihoo", "360 Total Security", "Kometa"
    }

    Private Class CertObservation
        Public Property Cert As X509Certificate2
        Public Property Stores As New List(Of String)
    End Class

    Private Sub CheckRootCertificates(r As ScanResult, log As Action(Of String))
        ' The same root cert typically appears in both LocalMachine\Root and
        ' CurrentUser\Root (CU inherits system trust). Dedup by thumbprint so
        ' we don't report each cert twice.
        Dim seen As New Dictionary(Of String, CertObservation)(StringComparer.OrdinalIgnoreCase)
        CollectCertStore(r, seen, StoreLocation.LocalMachine, StoreName.Root)
        CollectCertStore(r, seen, StoreLocation.CurrentUser, StoreName.Root)
        r.Bump("rootCertsUnique", seen.Count)

        Dim unfamiliar As New List(Of CertObservation)
        For Each obs In seen.Values
            Dim cert = obs.Cert
            Try
                Dim subject = cert.Subject, issuer = cert.Issuer
                If IsWellKnownRoot(subject) Then r.Bump("rootCertsRecognised")
                If IsKnownRogueRoot(subject) OrElse IsKnownRogueRoot(issuer) Then
                    r.Findings.Add(New Finding With {
                        .Category = "RootCA",
                        .Title = $"Known adware root certificate present: {ExtractCn(subject)}",
                        .Severity = Severity.Critical,
                        .Location = String.Join(" + ", obs.Stores),
                        .Detail = $"Subject: {subject}" & vbCrLf &
                                  $"Issuer:  {issuer}" & vbCrLf &
                                  $"Thumbprint: {cert.Thumbprint}" & vbCrLf &
                                  $"Valid: {cert.NotBefore:u} — {cert.NotAfter:u}",
                        .Remediation = "Open certmgr.msc → Trusted Root Certification Authorities → find this cert → Delete. " &
                                       "Any HTTPS site can be silently MITM'd while this remains trusted."
                    })
                    Continue For
                End If
                ' Only self-signed roots are candidates for the unfamiliar list.
                If Not String.Equals(subject, issuer, StringComparison.OrdinalIgnoreCase) Then Continue For
                If IsWellKnownRoot(subject) Then Continue For
                unfamiliar.Add(obs)
            Catch ex As Exception
                r.Errors.Add($"cert {cert.Thumbprint}: {ex.Message}")
            End Try
        Next

        If unfamiliar.Count = 0 Then Return

        ' Collapse into ONE summary finding instead of N rows. Detail lists them
        ' all; the analyst can eyeball for anything unexpected.
        Dim sb As New StringBuilder()
        For Each obs In unfamiliar.OrderBy(Function(o) o.Cert.Subject)
            sb.AppendLine($"[{obs.Cert.Thumbprint}]  {obs.Cert.Subject}")
            sb.AppendLine($"    Valid {obs.Cert.NotBefore:yyyy-MM-dd} — {obs.Cert.NotAfter:yyyy-MM-dd}   " &
                          $"Store(s): {String.Join(", ", obs.Stores)}")
        Next

        r.Findings.Add(New Finding With {
            .Category = "RootCA",
            .Title = $"{unfamiliar.Count} unfamiliar root certificate(s) trusted on this machine",
            .Severity = If(r.IsManagedDevice, Severity.Info, Severity.Low),
            .Location = "Root certificate stores (LocalMachine + CurrentUser)",
            .Detail = sb.ToString().TrimEnd(),
            .Remediation = "Skim the list for anything you don't recognise, then delete via certmgr.msc. " &
                           "Expected here: enterprise / school CAs, AV suites (Kaspersky, ESET, Bitdefender), " &
                           "game launchers (Blizzard, Riot), USB driver tools (Zadig / libwdi), security-research tools " &
                           "(Burp, Caido, ZAP, Fiddler), and OEM manufacturer certs."
        })
    End Sub

    Private Sub CollectCertStore(r As ScanResult, seen As Dictionary(Of String, CertObservation),
                                  loc As StoreLocation, name As StoreName)
        Try
            Using store As New X509Store(name, loc)
                store.Open(OpenFlags.ReadOnly Or OpenFlags.OpenExistingOnly)
                For Each cert As X509Certificate2 In store.Certificates
                    r.Bump("rootCertsRaw")
                    Dim label = $"{loc}\{name}"
                    Dim obs As CertObservation = Nothing
                    If seen.TryGetValue(cert.Thumbprint, obs) Then
                        obs.Stores.Add(label)
                    Else
                        Dim newObs As New CertObservation With {.Cert = cert}
                        newObs.Stores.Add(label)
                        seen(cert.Thumbprint) = newObs
                    End If
                Next
            End Using
        Catch ex As Exception
            r.Errors.Add($"cert store {loc}\{name}: {ex.Message}")
        End Try
    End Sub

    Private Function IsWellKnownRoot(subject As String) As Boolean
        For Each s In _wellKnownRootIssuers
            If subject.IndexOf(s, StringComparison.OrdinalIgnoreCase) >= 0 Then Return True
        Next
        Return False
    End Function

    Private Function IsKnownRogueRoot(name As String) As Boolean
        For Each s In _knownRogueRootNames
            If name.IndexOf(s, StringComparison.OrdinalIgnoreCase) >= 0 Then Return True
        Next
        Return False
    End Function

    Private Function ExtractCn(dn As String) As String
        Dim m As System.Text.RegularExpressions.Match =
            Regex.Match(dn, "CN=([^,]+)", RegexOptions.IgnoreCase)
        Return If(m.Success, m.Groups(1).Value.Trim(), dn)
    End Function

    ' =========================================================================
    ' Helpers — JSON navigation, URL classification, managed-device detection
    ' =========================================================================

    Private Function TryDescend(root As JsonElement, ByRef out As JsonElement, ParamArray path As String()) As Boolean
        Dim cur = root
        For Each seg In path
            If cur.ValueKind <> JsonValueKind.Object Then Return False
            If Not cur.TryGetProperty(seg, cur) Then Return False
        Next
        out = cur
        Return True
    End Function

    Private Function TryGetString(root As JsonElement, ParamArray path As String()) As String
        Dim e As JsonElement
        If Not TryDescend(root, e, path) Then Return Nothing
        If e.ValueKind = JsonValueKind.String Then Return e.GetString()
        Return Nothing
    End Function

    Private Function TryGetStringArray(root As JsonElement, ParamArray path As String()) As List(Of String)
        Dim e As JsonElement
        If Not TryDescend(root, e, path) Then Return Nothing
        If e.ValueKind <> JsonValueKind.Array Then Return Nothing
        Dim out As New List(Of String)
        For Each item In e.EnumerateArray()
            If item.ValueKind = JsonValueKind.String Then out.Add(item.GetString())
        Next
        Return out
    End Function

    Private ReadOnly _commonHomepageHosts As String() = {
        "google.com", "www.google.com", "duckduckgo.com", "www.duckduckgo.com",
        "bing.com", "www.bing.com", "search.brave.com", "start.duckduckgo.com",
        "yahoo.com", "www.yahoo.com", "search.yahoo.com",
        "ecosia.org", "www.ecosia.org", "startpage.com", "www.startpage.com",
        "qwant.com", "www.qwant.com", "mojeek.com", "kagi.com",
        "microsoft.com", "www.microsoft.com", "msn.com", "www.msn.com",
        "chrome://newtab", "about:home", "about:blank", "about:newtab",
        "edge://newtab", "brave://newtab"
    }

    Private Function IsCommonHomepage(url As String) As Boolean
        If String.IsNullOrEmpty(url) Then Return True
        Dim lower = url.ToLowerInvariant()
        For Each h In _commonHomepageHosts
            If lower = h OrElse lower.StartsWith(h) Then Return True
        Next
        Dim host = ExtractHost(lower)
        If String.IsNullOrEmpty(host) Then Return False
        For Each h In _commonHomepageHosts
            If host = h OrElse host.EndsWith("." & h) Then Return True
        Next
        Return False
    End Function

    Private ReadOnly _knownSearchHosts As String() = {
        "google.com", "google.co.uk", "google.ca", "google.com.au", "google.de",
        "google.fr", "google.co.jp", "google.co.in", "google.com.br",
        "bing.com", "duckduckgo.com", "search.brave.com", "yahoo.com",
        "search.yahoo.com", "ecosia.org", "startpage.com", "qwant.com",
        "mojeek.com", "kagi.com", "yandex.com", "yandex.ru", "baidu.com",
        "perplexity.ai", "you.com", "www.you.com", "swisscows.com",
        "search.marginalia.nu"
    }

    Private Function IsKnownSearchEngineUrl(url As String) As Boolean
        If String.IsNullOrEmpty(url) Then Return True
        Dim host = ExtractHost(url.ToLowerInvariant())
        If String.IsNullOrEmpty(host) Then Return False
        For Each h In _knownSearchHosts
            If host = h OrElse host.EndsWith("." & h) Then Return True
        Next
        Return False
    End Function

    Private Function ExtractHost(urlOrTemplate As String) As String
        Try
            Dim s = urlOrTemplate
            Dim schemeIx = s.IndexOf("://", StringComparison.Ordinal)
            If schemeIx < 0 Then Return ""
            Dim after = s.Substring(schemeIx + 3)
            Dim slash = after.IndexOfAny({"/"c, "?"c, "#"c})
            Dim host = If(slash > 0, after.Substring(0, slash), after)
            Dim colon = host.IndexOf(":"c)
            If colon > 0 Then host = host.Substring(0, colon)
            Return host
        Catch
            Return ""
        End Try
    End Function

    Private Function DetectManagedDevice(ByRef reason As String) As Boolean
        Try
            Using k = Registry.LocalMachine.OpenSubKey("System\CurrentControlSet\Services\Tcpip\Parameters")
                If k IsNot Nothing Then
                    Dim dom = CStr(k.GetValue("Domain", ""))
                    If Not String.IsNullOrWhiteSpace(dom) Then
                        reason = $"domain-joined ({dom})"
                        Return True
                    End If
                End If
            End Using
        Catch
        End Try

        Try
            Using k = Registry.LocalMachine.OpenSubKey("SOFTWARE\Microsoft\Enrollments")
                If k IsNot Nothing Then
                    For Each guid In k.GetSubKeyNames()
                        Using sk = k.OpenSubKey(guid)
                            If sk Is Nothing Then Continue For
                            Dim et = Convert.ToInt32(sk.GetValue("EnrollmentType", 0))
                            Dim provider = CStr(sk.GetValue("ProviderID", ""))
                            If et <> 0 AndAlso Not String.IsNullOrWhiteSpace(provider) Then
                                reason = $"MDM-enrolled ({provider})"
                                Return True
                            End If
                        End Using
                    Next
                End If
            End Using
        Catch
        End Try

        reason = ""
        Return False
    End Function

End Module
