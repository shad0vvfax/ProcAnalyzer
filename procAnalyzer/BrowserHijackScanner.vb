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

    ' Machine-readable "how to undo this finding" tag. Default None means the
    ' finding has no safe generic fix — either because it needs a surgical edit
    ' of a shared file (hosts, Chromium Preferences JSON, bookmarks SQLite) or
    ' because the right tool is the browser's own UI (Settings → Default apps).
    ' Everything else is a straight registry / file / schtasks / cert delete.
    ' Target encoding is per-kind; multiple atoms separated by LF:
    '   RegistryValue : <hivePath>|<valueName>        (all registry views tried)
    '   RegistryKey   : <hivePath>                    (subkey tree deleted)
    '   FilePath      : <absolute path>
    '   FolderPath    : <absolute path>
    '   ScheduledTask : <task file under C:\Windows\System32\Tasks\>  or  <task name>
    '   Certificate   : <StoreLocation>\<StoreName>\<Thumbprint>
    Public Enum FixKind
        None = 0
        RegistryValue
        RegistryKey
        FilePath
        FolderPath
        ScheduledTask
        Certificate
    End Enum

    Public Class FixOutcome
        Public Property Success As Boolean
        Public Property Message As String = ""
        ' True when the failure was an access-denied talking to HKLM, the
        ' LocalMachine cert store, or a schtasks operation requiring elevation.
        ' The form uses this to offer a "re-launch procAnalyzer as admin"
        ' suggestion instead of just printing the error.
        Public Property RequiresAdmin As Boolean
    End Class

    Public Class Finding
        Public Property Category As String = ""
        Public Property Title As String = ""
        Public Property Severity As Severity = Severity.Info
        Public Property Location As String = ""
        Public Property Detail As String = ""
        Public Property Remediation As String = ""
        ' Fix-dispatch metadata. Scanner sites that know what undoes a finding
        ' populate these; sites that don't leave FixAction = None so the UI
        ' greys out the "Fix selected item" menu entry for that row.
        Public Property FixAction As FixKind = FixKind.None
        Public Property FixTarget As String = ""
    End Class

    ' Enough of an extension's manifest to put a name next to a bare ID in the
    ' UI/exports. Populated once per scan from any Chromium profile that happens
    ' to carry the extension on disk — so a sideloaded registry key for a 32-char
    ' ID is still resolvable even when Chrome isn't installed, as long as Edge /
    ' Brave / Vivaldi / Opera has that same extension.
    Public Class ExtensionInfo
        Public Property Id As String = ""
        Public Property Name As String = ""
        Public Property Description As String = ""
        Public Property Version As String = ""
        Public Property DefaultLocale As String = ""
        Public Property SourceProfile As String = ""      ' "Edge: Default" / "Brave: Profile 1"
        Public Property ManifestPath As String = ""
    End Class

    Public Class ScanResult
        Public Property StartedUtc As DateTime = DateTime.UtcNow
        Public Property CompletedUtc As DateTime
        Public Property Findings As New List(Of Finding)

        ' id → ExtensionInfo collected by BuildExtensionCatalog before any
        ' Extension finding is emitted. Serialised with the rest of the result
        ' so JSON exports carry it.
        Public Property KnownExtensions As New Dictionary(Of String, ExtensionInfo)(StringComparer.OrdinalIgnoreCase)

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
        ' Build the extension-ID → name catalog first so every Extension finding
        ' that follows can enrich its Detail with a human-readable name.
        SafeRun(r, "extension-catalog", Sub() BuildExtensionCatalog(r, log))
        SafeRun(r, "browser-profiles", Sub() CheckBrowserProfiles(r, log))
        SafeRun(r, "sideloaded-extensions", Sub() CheckSideloadedExtensionKeys(r, log))
        SafeRun(r, "hosts-file", Sub() CheckHostsFile(r, log))
        SafeRun(r, "proxy-settings", Sub() CheckProxySettings(r, log))
        SafeRun(r, "dns-settings", Sub() CheckDnsSettings(r, log))
        SafeRun(r, "browser-autoruns", Sub() CheckBrowserAutoruns(r, log))
        SafeRun(r, "appinit-ifeo", Sub() CheckAppInitAndIfeo(r, log))
        SafeRun(r, "root-certificates", Sub() CheckRootCertificates(r, log))

        ' New checks (added in the second wave, once dependency-free surfaces
        ' were covered).
        SafeRun(r, "scheduled-tasks", Sub() CheckScheduledTasks(r, log))
        SafeRun(r, "url-handlers", Sub() CheckUrlAndFileHandlers(r, log))
        SafeRun(r, "native-messaging-hosts", Sub() CheckNativeMessagingHosts(r, log))
        SafeRun(r, "master-preferences", Sub() CheckChromiumMasterPreferences(r, log))
        SafeRun(r, "external-extensions", Sub() CheckExternalExtensionsFiles(r, log))
        SafeRun(r, "firefox-distribution", Sub() CheckFirefoxDistribution(r, log))
        SafeRun(r, "ie-zonemap", Sub() CheckIeZoneMap(r, log))
        SafeRun(r, "bookmarks-js", Sub() CheckBookmarksJavaScript(r, log))
        SafeRun(r, "chromium-pwas", Sub() CheckChromiumPwas(r, log))
        ' SQLite-backed:
        SafeRun(r, "firefox-permissions-db", Sub() CheckFirefoxPermissionsDb(r, log))
        SafeRun(r, "chromium-search-engines", Sub() CheckChromiumSearchEngines(r, log))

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
        sb.AppendLine($"  Scheduled tasks scanned:       {GetCount(r, "schTasks")}")
        sb.AppendLine($"  URL / file handlers checked:   {GetCount(r, "urlHandlers")}")
        sb.AppendLine($"  Native messaging hosts:        {GetCount(r, "nmHosts")}")
        sb.AppendLine($"  master_preferences files:      {GetCount(r, "masterPrefsFiles")}")
        sb.AppendLine($"  External Extensions files:     {GetCount(r, "extExtFiles")}")
        sb.AppendLine($"  Firefox distribution files:    {GetCount(r, "ffDistFiles")}")
        sb.AppendLine($"  IE Zone Map domains:           {GetCount(r, "zoneMapDomains")}")
        sb.AppendLine($"  Chromium bookmarks scanned:    {GetCount(r, "bookmarksNodes")}")
        sb.AppendLine($"  Chromium PWA folders:          {GetCount(r, "pwaFolders")}   ({GetCount(r, "pwaOrphans")} orphan shim(s) from uninstalled extensions ignored)")
        sb.AppendLine($"  Firefox permissions.sqlite:    {GetCount(r, "ffPermDbs")} DB(s), {GetCount(r, "ffPermRows")} row(s)")
        sb.AppendLine($"  Chromium search engines seen:  {GetCount(r, "searchEngines")} across {GetCount(r, "webDataDbs")} Web Data DB(s)")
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
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Chrome Beta",
                                  .ExeNames = {"chrome.exe"},
                                  .UserDataRoot = Path.Combine(local, "Google", "Chrome Beta", "User Data")},
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Chrome Dev",
                                  .ExeNames = {"chrome.exe"},
                                  .UserDataRoot = Path.Combine(local, "Google", "Chrome Dev", "User Data")},
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Chrome Canary",
                                  .ExeNames = {"chrome.exe"},
                                  .UserDataRoot = Path.Combine(local, "Google", "Chrome SxS", "User Data")},
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Edge",
                                  .ExeNames = {"msedge.exe"},
                                  .UserDataRoot = Path.Combine(local, "Microsoft", "Edge", "User Data")},
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Edge Beta",
                                  .ExeNames = {"msedge.exe"},
                                  .UserDataRoot = Path.Combine(local, "Microsoft", "Edge Beta", "User Data")},
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Edge Dev",
                                  .ExeNames = {"msedge.exe"},
                                  .UserDataRoot = Path.Combine(local, "Microsoft", "Edge Dev", "User Data")},
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Edge Canary",
                                  .ExeNames = {"msedge.exe"},
                                  .UserDataRoot = Path.Combine(local, "Microsoft", "Edge SxS", "User Data")},
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Brave",
                                  .ExeNames = {"brave.exe"},
                                  .UserDataRoot = Path.Combine(local, "BraveSoftware", "Brave-Browser", "User Data")},
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Brave Beta",
                                  .ExeNames = {"brave.exe"},
                                  .UserDataRoot = Path.Combine(local, "BraveSoftware", "Brave-Browser-Beta", "User Data")},
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Brave Nightly",
                                  .ExeNames = {"brave.exe"},
                                  .UserDataRoot = Path.Combine(local, "BraveSoftware", "Brave-Browser-Nightly", "User Data")},
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Brave Dev",
                                  .ExeNames = {"brave.exe"},
                                  .UserDataRoot = Path.Combine(local, "BraveSoftware", "Brave-Browser-Dev", "User Data")},
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Vivaldi",
                                  .ExeNames = {"vivaldi.exe"},
                                  .UserDataRoot = Path.Combine(local, "Vivaldi", "User Data")},
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Opera",
                                  .ExeNames = {"opera.exe", "launcher.exe"},
                                  .UserDataRoot = Path.Combine(roam, "Opera Software", "Opera Stable")},
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Opera GX",
                                  .ExeNames = {"opera.exe", "launcher.exe"},
                                  .UserDataRoot = Path.Combine(roam, "Opera Software", "Opera GX Stable")},
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Opera Beta",
                                  .ExeNames = {"opera.exe", "launcher.exe"},
                                  .UserDataRoot = Path.Combine(roam, "Opera Software", "Opera Beta")},
            New BrowserInfo With {.Family = "Chromium", .DisplayName = "Opera Developer",
                                  .ExeNames = {"opera.exe", "launcher.exe"},
                                  .UserDataRoot = Path.Combine(roam, "Opera Software", "Opera Developer")},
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
        New PolicyProfile With {.Browser = "Opera", .SubPath = "Software\Policies\Opera Software\Opera"},
        New PolicyProfile With {.Browser = "Opera GX", .SubPath = "Software\Policies\Opera Software\Opera GX"}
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
                                   "(policy overrides the browser's own settings UI and can't be undone from there).",
                    .FixAction = FixKind.RegistryValue,
                    .FixTarget = $"{hiveLabel}\{subPath}|{valueName}"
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
                                       "clear the entries under this registry key, then restart the browser.",
                        .FixAction = FixKind.RegistryKey,
                        .FixTarget = $"{hiveLabel}\{subPath}\{subkeyName}"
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

            ' Extensions — both Preferences and Secure Preferences carry an
            ' extensions.settings subtree; let the inspector dedupe. (Earlier
            ' code branched on isSecure but both branches did the same thing.)
            InspectChromiumExtensionsSettings(r, br, filePath, root)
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

            Dim detail As New StringBuilder()
            detail.AppendLine($"ID: {id}")
            detail.AppendLine($"Location code: {locVal} ({locLabel})")
            detail.AppendLine($"Permissions: {String.Join(", ", perms)}")
            detail.AppendLine($"Reason: {reason}")
            AppendCatalogInfo(detail, r, id)
            r.Findings.Add(New Finding With {
                .Category = "Extension", .Title = $"{br.DisplayName}: {name} ({locLabel})",
                .Severity = sev,
                .Location = $"{filePath}  (extensions.settings.{id})",
                .Detail = detail.ToString().TrimEnd(),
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
        New SideloadPath With {.Browser = "Chrome Beta", .SubKey = "Software\Google\Chrome Beta\Extensions"},
        New SideloadPath With {.Browser = "Chrome Dev", .SubKey = "Software\Google\Chrome Dev\Extensions"},
        New SideloadPath With {.Browser = "Chrome Canary", .SubKey = "Software\Google\Chrome SxS\Extensions"},
        New SideloadPath With {.Browser = "Edge", .SubKey = "Software\Microsoft\Edge\Extensions"},
        New SideloadPath With {.Browser = "Edge Beta", .SubKey = "Software\Microsoft\Edge Beta\Extensions"},
        New SideloadPath With {.Browser = "Edge Dev", .SubKey = "Software\Microsoft\Edge Dev\Extensions"},
        New SideloadPath With {.Browser = "Edge Canary", .SubKey = "Software\Microsoft\Edge SxS\Extensions"},
        New SideloadPath With {.Browser = "Brave", .SubKey = "Software\BraveSoftware\Brave-Browser\Extensions"},
        New SideloadPath With {.Browser = "Brave Beta", .SubKey = "Software\BraveSoftware\Brave-Browser-Beta\Extensions"},
        New SideloadPath With {.Browser = "Brave Nightly", .SubKey = "Software\BraveSoftware\Brave-Browser-Nightly\Extensions"},
        New SideloadPath With {.Browser = "Brave Dev", .SubKey = "Software\BraveSoftware\Brave-Browser-Dev\Extensions"},
        New SideloadPath With {.Browser = "Vivaldi", .SubKey = "Software\Vivaldi\Extensions"},
        New SideloadPath With {.Browser = "Opera", .SubKey = "Software\Opera Software\Opera Stable\Extensions"},
        New SideloadPath With {.Browser = "Opera GX", .SubKey = "Software\Opera Software\Opera GX Stable\Extensions"},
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
                                r.Findings.Add(BuildSideloadFinding(r, hive, view, p, subName, payload, isSubKey:=True))
                            Next
                            For Each valName In k.GetValueNames()
                                If String.IsNullOrEmpty(valName) Then Continue For
                                Dim payload = If(TryCast(k.GetValue(valName), String), "")
                                r.Findings.Add(BuildSideloadFinding(r, hive, view, p, valName, payload, isSubKey:=False))
                            Next
                        End Using
                    Catch ex As Exception
                        r.Errors.Add($"sideload {hive}\{p.SubKey}: {ex.Message}")
                    End Try
                Next
            Next
        Next
    End Sub

    Private Function BuildSideloadFinding(r As ScanResult, hive As RegistryHive, view As RegistryView,
                                           p As SideloadPath, name As String, payload As String,
                                           isSubKey As Boolean) As Finding
        Dim payloadHint = InferPayloadKind(payload)
        Dim detail As New StringBuilder()
        detail.AppendLine($"ID / name: {name}")
        detail.AppendLine($"Payload: {If(String.IsNullOrEmpty(payload), "(empty — orphaned key)", payload)}")
        If Not String.IsNullOrEmpty(payloadHint) Then detail.AppendLine($"Payload kind: {payloadHint}")
        AppendCatalogInfo(detail, r, name)
        ' Chrome / Edge store each sideloaded extension as its own SUBKEY under
        ' the sideload root (subkey name = extension id); Firefox stores them as
        ' REG_SZ VALUES on the root key itself (value name = extension id). The
        ' auto-fix needs to know which so it hits the right delete API.
        Dim f As New Finding With {
            .Category = "Extension",
            .Title = $"{p.Browser}: sideloaded extension registered in registry",
            .Severity = Severity.High,
            .Location = $"{HiveLabel(hive)}\{p.SubKey}\{name} ({RegistryViewLabel(view)})",
            .Detail = detail.ToString().TrimEnd(),
            .Remediation = $"Delete the registry key. If the extension has already installed itself into {p.Browser}, remove it via the extensions page too."
        }
        If isSubKey Then
            f.FixAction = FixKind.RegistryKey
            f.FixTarget = $"{HiveLabel(hive)}\{p.SubKey}\{name}"
        Else
            f.FixAction = FixKind.RegistryValue
            f.FixTarget = $"{HiveLabel(hive)}\{p.SubKey}|{name}"
        End If
        Return f
    End Function

    ' Looks at a sideload payload (what the installer wrote under 'path' or
    ' 'update_url') and names it in plain words. Empty values are the common
    ' leftover-installer case; CRX paths and update_url hosts hint at origin.
    Private Function InferPayloadKind(payload As String) As String
        If String.IsNullOrWhiteSpace(payload) Then Return ""
        Dim p = payload.Trim()
        If p.EndsWith(".crx", StringComparison.OrdinalIgnoreCase) Then Return "local CRX file"
        If p.StartsWith("http://", StringComparison.OrdinalIgnoreCase) OrElse
           p.StartsWith("https://", StringComparison.OrdinalIgnoreCase) Then
            Try
                Dim host = New Uri(p).Host
                If host.EndsWith("google.com", StringComparison.OrdinalIgnoreCase) Then
                    Return $"update URL ({host} — official Chrome Web Store)"
                End If
                Return $"update URL ({host} — NOT the Chrome Web Store; investigate)"
            Catch
                Return "update URL"
            End Try
        End If
        If Directory.Exists(p) OrElse File.Exists(p) Then Return "local path"
        Return "unrecognised payload"
    End Function

    ' Appends "Extension name / Description / Version / Seen in" lines when the
    ' id is in the catalog. The caller already supplied the ID line.
    Private Sub AppendCatalogInfo(sb As StringBuilder, r As ScanResult, id As String)
        If r Is Nothing OrElse r.KnownExtensions Is Nothing Then Return
        Dim info As ExtensionInfo = Nothing
        If Not r.KnownExtensions.TryGetValue(id, info) Then Return
        If Not String.IsNullOrEmpty(info.Name) Then sb.AppendLine($"Extension name: {info.Name}")
        If Not String.IsNullOrEmpty(info.Description) Then sb.AppendLine($"Description: {info.Description}")
        If Not String.IsNullOrEmpty(info.Version) Then sb.AppendLine($"Version: {info.Version}")
        If Not String.IsNullOrEmpty(info.SourceProfile) Then sb.AppendLine($"Resolved from: {info.SourceProfile}")
    End Sub

    ' =========================================================================
    ' Extension catalog — maps 32-char IDs to {name, description, version}
    ' by reading manifest.json out of every Chromium profile's Extensions dir.
    ' Resolves __MSG_*__ placeholders through _locales/<default_locale>/messages.json.
    ' Runs once per scan BEFORE any Extension finding is emitted.
    ' =========================================================================
    Private Sub BuildExtensionCatalog(r As ScanResult, log As Action(Of String))
        Dim total = 0
        For Each br In EnumerateBrowsers()
            If br.Family <> "Chromium" Then Continue For
            Dim profileDirs As String()
            Try
                profileDirs = Directory.GetDirectories(br.UserDataRoot)
            Catch
                Continue For
            End Try
            For Each pdir In profileDirs
                Dim extRoot = Path.Combine(pdir, "Extensions")
                If Not Directory.Exists(extRoot) Then Continue For
                Dim profileLabel = $"{br.DisplayName}: {Path.GetFileName(pdir)}"
                Dim idDirs As String()
                Try
                    idDirs = Directory.GetDirectories(extRoot)
                Catch
                    Continue For
                End Try
                For Each idDir In idDirs
                    Dim id = Path.GetFileName(idDir)
                    If id.Length <> 32 Then Continue For
                    ' Each extension carries one or more version subfolders; pick
                    ' the lexicographically-last one as a close-enough "newest".
                    ' Chromium's own semver sort would be more correct but version
                    ' strings here are overwhelmingly simple.
                    Dim versionDirs As String()
                    Try
                        versionDirs = Directory.GetDirectories(idDir)
                    Catch
                        Continue For
                    End Try
                    If versionDirs.Length = 0 Then Continue For
                    Array.Sort(versionDirs, StringComparer.OrdinalIgnoreCase)
                    Dim vdir = versionDirs(versionDirs.Length - 1)
                    Dim manifest = Path.Combine(vdir, "manifest.json")
                    If Not File.Exists(manifest) Then Continue For
                    Try
                        Dim info = ReadExtensionManifest(id, vdir, manifest, profileLabel)
                        If info IsNot Nothing Then
                            ' First profile to carry the ID wins; a later profile
                            ' doesn't overwrite because the first is as good as the
                            ' second for name resolution.
                            If Not r.KnownExtensions.ContainsKey(id) Then
                                r.KnownExtensions(id) = info
                                total += 1
                            End If
                        End If
                    Catch ex As Exception
                        r.Errors.Add($"manifest {manifest}: {ex.Message}")
                    End Try
                Next
            Next
        Next
        r.Bump("catalogEntries", total)
        log($"Extension catalog: {total} ID(s) resolved from local profiles.")
    End Sub

    Private Function ReadExtensionManifest(id As String, versionDir As String,
                                           manifestPath As String, profileLabel As String) As ExtensionInfo
        Dim raw = File.ReadAllText(manifestPath)
        Dim doc = JsonDocument.Parse(raw)
        Dim root = doc.RootElement
        Dim info As New ExtensionInfo With {
            .Id = id, .ManifestPath = manifestPath, .SourceProfile = profileLabel
        }
        Dim el As JsonElement
        If TryDescend(root, el, "name") AndAlso el.ValueKind = JsonValueKind.String Then info.Name = el.GetString()
        If TryDescend(root, el, "description") AndAlso el.ValueKind = JsonValueKind.String Then info.Description = el.GetString()
        If TryDescend(root, el, "version") AndAlso el.ValueKind = JsonValueKind.String Then info.Version = el.GetString()
        If TryDescend(root, el, "default_locale") AndAlso el.ValueKind = JsonValueKind.String Then info.DefaultLocale = el.GetString()
        ' Resolve __MSG_foo__ placeholders. Chromium looks up the current UI
        ' locale and falls back to default_locale; we only have the latter
        ' available offline, which is what Chromium ships as the floor.
        info.Name = ResolveMsgPlaceholder(info.Name, versionDir, info.DefaultLocale)
        info.Description = ResolveMsgPlaceholder(info.Description, versionDir, info.DefaultLocale)
        Return info
    End Function

    Private ReadOnly _msgRe As New Regex("^__MSG_(?<key>[^_][^_]*)__$",
                                          RegexOptions.Compiled Or RegexOptions.IgnoreCase)

    Private Function ResolveMsgPlaceholder(value As String, versionDir As String, defaultLocale As String) As String
        If String.IsNullOrEmpty(value) Then Return value
        Dim m = _msgRe.Match(value)
        If Not m.Success Then Return value
        Dim key = m.Groups("key").Value
        Dim locales = New List(Of String)()
        If Not String.IsNullOrEmpty(defaultLocale) Then locales.Add(defaultLocale)
        locales.Add("en")
        locales.Add("en_US")
        For Each locName In locales.Distinct(StringComparer.OrdinalIgnoreCase)
            Dim msgPath = Path.Combine(versionDir, "_locales", locName, "messages.json")
            If Not File.Exists(msgPath) Then Continue For
            Try
                Using mdoc = JsonDocument.Parse(File.ReadAllText(msgPath))
                    Dim entry As JsonElement
                    If TryDescend(mdoc.RootElement, entry, key, "message") AndAlso
                       entry.ValueKind = JsonValueKind.String Then
                        Return entry.GetString()
                    End If
                    ' Try case-insensitive match — _locales keys are case-sensitive
                    ' in Chromium, but manifests in the wild sometimes drift.
                    For Each prop In mdoc.RootElement.EnumerateObject()
                        If String.Equals(prop.Name, key, StringComparison.OrdinalIgnoreCase) AndAlso
                           prop.Value.ValueKind = JsonValueKind.Object Then
                            Dim msgEl As JsonElement
                            If TryDescend(prop.Value, msgEl, "message") AndAlso
                               msgEl.ValueKind = JsonValueKind.String Then
                                Return msgEl.GetString()
                            End If
                        End If
                    Next
                End Using
            Catch
                ' Fall through to next locale.
            End Try
        Next
        Return value   ' leave the raw __MSG_...__ visible so the user can see we tried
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

                Const IsKey As String = "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
                If enabled <> 0 AndAlso Not String.IsNullOrEmpty(proxy) Then
                    r.Findings.Add(New Finding With {
                        .Category = "Proxy", .Title = "A WinINET proxy is configured",
                        .Severity = Severity.High,
                        .Location = "HKCU\...\Internet Settings\ProxyServer",
                        .Detail = $"ProxyServer = {proxy}",
                        .Remediation = "If you didn't set this proxy yourself, open Windows Settings → Network → Proxy and turn it off. " &
                                       "Malware sets a local proxy to intercept HTTPS after installing a rogue root cert (see the Root CA findings).",
                        .FixAction = FixKind.RegistryValue,
                        .FixTarget = $"{IsKey}|ProxyServer" & vbLf & $"{IsKey}|ProxyEnable"
                    })
                End If
                If Not String.IsNullOrEmpty(pac) Then
                    r.Findings.Add(New Finding With {
                        .Category = "Proxy", .Title = "A proxy auto-config (PAC) URL is set",
                        .Severity = Severity.High,
                        .Location = "HKCU\...\Internet Settings\AutoConfigURL",
                        .Detail = $"AutoConfigURL = {pac}",
                        .Remediation = "The PAC script decides which sites go through which proxy at runtime. Clear it if you didn't set it up.",
                        .FixAction = FixKind.RegistryValue,
                        .FixTarget = $"{IsKey}|AutoConfigURL"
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

        ' Collapse to one finding per unique rogue DNS server. Windows commonly
        ' pushes the same custom DNS onto every active adapter (Ethernet, Wi-Fi,
        ' VPN TUN), which previously produced three identical rows per server.
        Dim bySrv As New Dictionary(Of String, List(Of String))(StringComparer.OrdinalIgnoreCase)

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
                Dim lst As List(Of String) = Nothing
                If Not bySrv.TryGetValue(s, lst) Then
                    lst = New List(Of String)
                    bySrv(s) = lst
                End If
                lst.Add($"{nic.Name} ({nic.Description})")
            Next
        Next

        For Each kv In bySrv
            Dim s = kv.Key
            Dim adapters = kv.Value
            r.Findings.Add(New Finding With {
                .Category = "DNS",
                .Title = $"Unusual DNS server {s} on {adapters.Count} adapter(s)",
                .Severity = Severity.Medium,
                .Location = String.Join("; ", adapters.Distinct()),
                .Detail = $"DNS server {s} is configured on:" & vbCrLf &
                          String.Join(vbCrLf, adapters.Distinct().Select(Function(a) "  " & a)) & vbCrLf &
                          "It is neither a private-network resolver nor a well-known public one.",
                .Remediation = "Open Windows Settings → Network → adapter properties → DNS server assignment. " &
                               "If you didn't intentionally set a custom DNS, revert to automatic."
            })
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
                           "on every login is a classic hijacker persistence.",
            .FixAction = FixKind.RegistryValue,
            .FixTarget = $"{source}|{name}"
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
                            Dim winKey = "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows"
                            r.Findings.Add(New Finding With {
                                .Category = "Injection", .Title = "AppInit_DLLs is set and enabled",
                                .Severity = Severity.Critical,
                                .Location = $"HKLM\...\Windows NT\CurrentVersion\Windows ({RegistryViewLabel(view)})",
                                .Detail = $"AppInit_DLLs = {dlls}    LoadAppInit_DLLs = {loadFlag}",
                                .Remediation = "AppInit_DLLs injects into every user-mode process — including browsers. " &
                                               "Clear AppInit_DLLs, set LoadAppInit_DLLs = 0, and reboot.",
                                .FixAction = FixKind.RegistryValue,
                                .FixTarget = $"{winKey}|AppInit_DLLs" & vbLf & $"{winKey}|LoadAppInit_DLLs"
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
                                               "Delete the Debugger value (or the whole subkey).",
                                .FixAction = FixKind.RegistryValue,
                                .FixTarget = $"HKLM\{ifeoRoot}\{sub_}|Debugger"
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
        "Skytech",
        "Root Agency"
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
        Try
            ' Root: the classic trust anchor set.
            CollectCertStore(r, seen, StoreLocation.LocalMachine, StoreName.Root)
            CollectCertStore(r, seen, StoreLocation.CurrentUser, StoreName.Root)
            ' CA: intermediate CAs — a rogue intermediate that chains to nothing
            ' is still a valid MITM path when the endpoint pins to the intermediate.
            CollectCertStore(r, seen, StoreLocation.LocalMachine, StoreName.CertificateAuthority)
            CollectCertStore(r, seen, StoreLocation.CurrentUser, StoreName.CertificateAuthority)
            ' AuthRoot: pending / third-party roots not fully trusted by default,
            ' but that state can be flipped by policy.
            CollectCertStore(r, seen, StoreLocation.LocalMachine, StoreName.AuthRoot)
            CollectCertStore(r, seen, StoreLocation.CurrentUser, StoreName.AuthRoot)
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
                                       "Any HTTPS site can be silently MITM'd while this remains trusted.",
                        .FixAction = FixKind.Certificate,
                        .FixTarget = String.Join(vbLf, obs.Stores.Select(Function(s) $"{s}\{cert.Thumbprint}"))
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
        Finally
            ' X509Certificate2 holds an unmanaged CSP handle; iterating all root
            ' stores produces hundreds of them. Dispose everything we retained
            ' now that the findings have been built — a prior pass left these to
            ' the finalizer, which could delay handle release for seconds.
            For Each obs In seen.Values
                Try
                    obs.Cert?.Dispose()
                Catch
                End Try
            Next
        End Try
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
                        ' Duplicate across stores — we're already keeping the
                        ' first observation's cert instance, so release this
                        ' store's copy immediately instead of accumulating
                        ' handles the finalizer would otherwise have to close.
                        Try
                            cert.Dispose()
                        Catch
                        End Try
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
        ' First-pass: exact match for the special-scheme / about:/chrome:/
        ' sentinels in the list. StartsWith here was too permissive — it
        ' whitelisted inputs like "about:home-redirect-evil" because they
        ' happened to begin with a known prefix. Allow a trailing "/" only
        ' so "chrome://newtab/" matches "chrome://newtab".
        For Each h In _commonHomepageHosts
            If lower = h OrElse lower = h & "/" Then Return True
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

    ' =========================================================================
    ' 11. Scheduled tasks
    ' =========================================================================
    ' Windows stores scheduled-task definitions as XML under %WINDIR%\System32\
    ' Tasks (mirroring the visible tree in Task Scheduler). Walk the tree,
    ' parse each XML's Actions/Exec/Command, and flag any whose command
    ' resolves to a browser exe plus URL / hijack switch.

    Private Sub CheckScheduledTasks(r As ScanResult, log As Action(Of String))
        Dim exes = AllBrowserExeNames()
        Dim taskRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                                    "System32", "Tasks")
        If Not Directory.Exists(taskRoot) Then Return

        Dim files As IEnumerable(Of String)
        Try
            files = Directory.EnumerateFiles(taskRoot, "*", SearchOption.AllDirectories)
        Catch ex As Exception
            r.Errors.Add($"schtasks enum: {ex.Message}")
            Return
        End Try

        For Each taskFile In files
            r.Bump("schTasks")
            Try
                ' Task XML files have no extension. Read the first bytes to
                ' check they're actually XML before parsing.
                Dim text As String
                Try
                    text = File.ReadAllText(taskFile)
                Catch
                    Continue For
                End Try
                If Not text.TrimStart().StartsWith("<?xml", StringComparison.OrdinalIgnoreCase) Then Continue For

                Dim doc As System.Xml.Linq.XDocument
                Try
                    doc = System.Xml.Linq.XDocument.Parse(text)
                Catch
                    Continue For
                End Try

                ' Task XML uses the "http://schemas.microsoft.com/windows/2004/02/mit/task" namespace.
                Dim ns As System.Xml.Linq.XNamespace = doc.Root.GetDefaultNamespace()
                For Each execEl In doc.Descendants(ns + "Exec")
                    Dim cmd = If(execEl.Element(ns + "Command")?.Value, "").Trim(""""c, " "c)
                    Dim args = If(execEl.Element(ns + "Arguments")?.Value, "").Trim()
                    If String.IsNullOrEmpty(cmd) Then Continue For
                    Dim exe = Path.GetFileName(cmd).Trim()
                    If Not exes.Contains(exe) Then Continue For
                    If String.IsNullOrWhiteSpace(args) Then Continue For

                    Dim hasUrl = _urlLike.IsMatch(args)
                    Dim flag = _suspiciousAutorunFlags.FirstOrDefault(
                        Function(f) args.IndexOf(f, StringComparison.OrdinalIgnoreCase) >= 0)
                    If Not hasUrl AndAlso flag Is Nothing Then Continue For

                    Dim taskName = taskFile.Substring(taskRoot.Length).TrimStart("\"c)
                    r.Findings.Add(New Finding With {
                        .Category = "SchTask",
                        .Title = $"Scheduled task launches {exe} with {If(hasUrl, "a URL", flag)}",
                        .Severity = Severity.High,
                        .Location = taskFile,
                        .Detail = $"Task: {taskName}" & vbCrLf &
                                  $"Command: {cmd}" & vbCrLf &
                                  $"Arguments: {args}",
                        .Remediation = "Open Task Scheduler, find this task, and delete or disable it. " &
                                       "A recurring browser launch with URL/hijack switches is classic adware persistence.",
                        .FixAction = FixKind.ScheduledTask,
                        .FixTarget = taskFile
                    })
                Next
            Catch ex As Exception
                r.Errors.Add($"schtask {taskFile}: {ex.Message}")
            End Try
        Next
    End Sub

    ' =========================================================================
    ' 12. URL protocol & file-association handlers
    ' =========================================================================
    ' HKCR\<proto>\shell\open\command → what program handles opening http://,
    ' https://, .html, etc. Malware redirects these to intercept every "open
    ' in browser" or double-clicked link. Also check the UserChoice per-user
    ' association — Windows honours HKCU\Software\Microsoft\Windows\Shell\
    ' Associations\UrlAssociations before HKCR.

    Private ReadOnly _handlerKeys As String() = {
        "http\shell\open\command", "https\shell\open\command",
        "ChromeHTML\shell\open\command", "MSEdgeHTM\shell\open\command",
        "MSEdgeMHT\shell\open\command", "FirefoxURL\shell\open\command",
        "FirefoxHTML\shell\open\command", "BraveHTML\shell\open\command",
        "OperaStable\shell\open\command", "OperaGXStable\shell\open\command",
        "VivaldiHTM\shell\open\command",
        "htmlfile\shell\open\command"
    }

    Private Sub CheckUrlAndFileHandlers(r As ScanResult, log As Action(Of String))
        Dim exes = AllBrowserExeNames()

        For Each hkcrRel In _handlerKeys
            r.Bump("urlHandlers")
            Try
                Using k = Registry.ClassesRoot.OpenSubKey(hkcrRel)
                    If k Is Nothing Then Continue For
                    Dim cmd = CStr(k.GetValue("", ""))
                    If String.IsNullOrWhiteSpace(cmd) Then Continue For
                    InspectHandlerCommand(r, exes, $"HKCR\{hkcrRel}", cmd)
                End Using
            Catch ex As Exception
                r.Errors.Add($"handler {hkcrRel}: {ex.Message}")
            End Try
        Next

        ' Per-user UserChoice — stores a ProgID that resolves back through
        ' HKCR. Windows adds a hash to make hand-editing hard; malware just
        ' overwrites it and lets Windows silently fall back.
        Dim assoc As String() = {
            "Software\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice",
            "Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice",
            "Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.html\UserChoice",
            "Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.htm\UserChoice"
        }
        For Each rel In assoc
            r.Bump("urlHandlers")
            Try
                Using k = Registry.CurrentUser.OpenSubKey(rel)
                    If k Is Nothing Then Continue For
                    Dim progId = CStr(k.GetValue("ProgId", ""))
                    If String.IsNullOrWhiteSpace(progId) Then Continue For
                    ' Resolve the ProgID to its command line via HKCR.
                    Using k2 = Registry.ClassesRoot.OpenSubKey($"{progId}\shell\open\command")
                        Dim cmd = If(k2 Is Nothing, "(no HKCR mapping)", CStr(k2.GetValue("", "")))
                        InspectHandlerCommand(r, exes, $"HKCU\{rel} (ProgId={progId})", cmd)
                    End Using
                End Using
            Catch ex As Exception
                r.Errors.Add($"userchoice {rel}: {ex.Message}")
            End Try
        Next
    End Sub

    Private Sub InspectHandlerCommand(r As ScanResult, exes As HashSet(Of String),
                                       source As String, cmd As String)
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
        If Not exes.Contains(exe) Then
            ' Anything that isn't a real browser handling http:// or .html is a hijack.
            r.Findings.Add(New Finding With {
                .Category = "Handler",
                .Title = $"URL / file handler doesn't point at a real browser",
                .Severity = Severity.Critical,
                .Location = source,
                .Detail = $"Command: {cmd}",
                .Remediation = "This registry key decides what runs when you click a web link or open an .html file. " &
                               "If it isn't a real browser exe, everything you 'open in browser' is being intercepted. " &
                               "Open Windows Settings → Default apps and reset your web-browser default."
            })
            Return
        End If

        ' A real browser exe isn't itself a hijack — but the ARGS can be.
        ' Registering chrome.exe as the HTTP handler with --proxy-server /
        ' --load-extension / --user-data-dir injected into the command line
        ' is a documented hijack technique that this check previously missed
        ' entirely by shortcut-returning on exe match.
        If String.IsNullOrWhiteSpace(rest) Then Return
        Dim flag = _suspiciousAutorunFlags.FirstOrDefault(
            Function(f) rest.IndexOf(f, StringComparison.OrdinalIgnoreCase) >= 0)
        If flag Is Nothing Then Return

        r.Findings.Add(New Finding With {
            .Category = "Handler",
            .Title = $"URL / file handler injects {flag} into browser launch",
            .Severity = Severity.Critical,
            .Location = source,
            .Detail = $"Command: {cmd}",
            .Remediation = "The handler points at a real browser exe, but passes an argument that redirects traffic, " &
                           "sideloads an extension, or weakens sandbox protections — every link you click runs with that switch. " &
                           "Open Windows Settings → Default apps and reset the browser default; then clear this registry value."
        })
    End Sub

    ' =========================================================================
    ' 13. Native messaging hosts
    ' =========================================================================
    ' A Native Messaging Host is a local exe that browser extensions can
    ' spawn and pipe messages to — the escape hatch out of the sandbox. If
    ' malware registers one, ANY extension the user later installs whose
    ' allowed_origins list matches can drive arbitrary code execution.

    Private ReadOnly _nmhRoots As (browser As String, subKey As String)() = {
        ("Chrome", "Software\Google\Chrome\NativeMessagingHosts"),
        ("Chrome Beta", "Software\Google\Chrome Beta\NativeMessagingHosts"),
        ("Chrome Dev", "Software\Google\Chrome Dev\NativeMessagingHosts"),
        ("Chrome Canary", "Software\Google\Chrome SxS\NativeMessagingHosts"),
        ("Edge", "Software\Microsoft\Edge\NativeMessagingHosts"),
        ("Edge Beta", "Software\Microsoft\Edge Beta\NativeMessagingHosts"),
        ("Edge Dev", "Software\Microsoft\Edge Dev\NativeMessagingHosts"),
        ("Edge Canary", "Software\Microsoft\Edge SxS\NativeMessagingHosts"),
        ("Brave", "Software\BraveSoftware\Brave-Browser\NativeMessagingHosts"),
        ("Brave Beta", "Software\BraveSoftware\Brave-Browser-Beta\NativeMessagingHosts"),
        ("Brave Nightly", "Software\BraveSoftware\Brave-Browser-Nightly\NativeMessagingHosts"),
        ("Brave Dev", "Software\BraveSoftware\Brave-Browser-Dev\NativeMessagingHosts"),
        ("Vivaldi", "Software\Vivaldi\NativeMessagingHosts"),
        ("Opera", "Software\Opera Software\Opera Stable\NativeMessagingHosts"),
        ("Opera GX", "Software\Opera Software\Opera GX Stable\NativeMessagingHosts"),
        ("Firefox", "Software\Mozilla\NativeMessagingHosts")
    }

    ' Substring/prefix match, case-insensitive, against the NMH's host id.
    ' Entries ending in "." are prefix matches for vendor families. Groups:
    ' Google/Chromium; Microsoft (browser SSO, Defender for Endpoint, OneDrive,
    ' Office, Edge); Mozilla; password managers; file-sync / cloud storage;
    ' security vendors; media apps; conferencing; dev / power-user extensions.
    Private ReadOnly _knownNmhIds As String() = {
        "com.google.chrome.", "com.google.native_messaging.",
        "org.chromium.chromoting",
        "com.microsoft.edge.", "com.microsoft.browsercore",
        "com.microsoft.defender.", "com.microsoft.onedrive.",
        "com.microsoft.autoupdate", "com.microsoft.mediakey",
        "com.mozilla.",
        "com.1password.", "com.bitwarden.", "com.dashlane.",
        "com.lastpass.", "com.enpass.", "com.keepassxc.",
        "com.keeper.", "com.siber.roboform",
        "com.dropbox.nmh", "com.tresorit.", "com.box.",
        "com.avast.", "com.avg.", "com.malwarebytes.",
        "com.bitdefender.", "com.eset.",
        "org.videolan.vlc", "com.plex.", "com.spotify.",
        "com.zoom.", "com.cisco.webex.", "com.logitech.",
        "org.jdownloader.", "org.tampermonkey.", "com.anthropic."
    }

    Private Sub CheckNativeMessagingHosts(r As ScanResult, log As Action(Of String))
        ' NMHs are commonly registered under HKLM AND HKCU AND both 32/64-bit
        ' views (installers hedge to cover all Chrome/Edge variants). Emit ONE
        ' finding per (browser, hostName) pair and list every source hive/view
        ' it was found in.
        Dim seen As New Dictionary(Of String, (host As String, browser As String,
                                                manifestPath As String,
                                                sources As List(Of String)))(
            StringComparer.OrdinalIgnoreCase)

        For Each hive In {RegistryHive.LocalMachine, RegistryHive.CurrentUser}
            For Each view In {RegistryView.Registry64, RegistryView.Registry32}
                Dim base = RegistryKey.OpenBaseKey(hive, view)
                For Each nm In _nmhRoots
                    Try
                        Using k = base.OpenSubKey(nm.subKey)
                            If k Is Nothing Then Continue For
                            For Each hostName In k.GetSubKeyNames()
                                r.Bump("nmHosts")
                                Dim manifestPath As String = ""
                                Using sk = k.OpenSubKey(hostName)
                                    manifestPath = If(sk Is Nothing, "", CStr(sk.GetValue("", "")))
                                End Using
                                Dim key = $"{nm.browser}|{hostName}"
                                Dim src = $"{HiveLabel(hive)}\{nm.subKey}\{hostName} ({RegistryViewLabel(view)})"
                                Dim existing As (host As String, browser As String,
                                                  manifestPath As String,
                                                  sources As List(Of String)) = Nothing
                                If seen.TryGetValue(key, existing) Then
                                    existing.sources.Add(src)
                                Else
                                    seen(key) = (hostName, nm.browser, manifestPath,
                                                 New List(Of String) From {src})
                                End If
                            Next
                        End Using
                    Catch ex As Exception
                        r.Errors.Add($"NMH {hive}\{nm.subKey}: {ex.Message}")
                    End Try
                Next
            Next
        Next

        For Each obs In seen.Values
            InspectNativeMessagingHost(r, obs.browser, obs.host, obs.manifestPath, obs.sources)
        Next
    End Sub

    Private Sub InspectNativeMessagingHost(r As ScanResult, browser As String,
                                            hostName As String, manifestPath As String,
                                            sources As List(Of String))
        Dim isKnown = _knownNmhIds.Any(
            Function(k) hostName.StartsWith(k, StringComparison.OrdinalIgnoreCase) OrElse
                        hostName.Equals(k, StringComparison.OrdinalIgnoreCase))

        ' Four distinct failure shapes feed the "Target exe" row — splitting
        ' them makes the finding actionable instead of just "something's off":
        '   • key present but (Default) value is blank      — stub registration,
        '     often the leftover of a half-installed or half-uninstalled host
        '   • path registered but the manifest file is gone — the host was
        '     uninstalled or its install directory moved
        '   • manifest file is there but not valid JSON     — truncated write,
        '     wrong file type, or on-disk corruption
        '   • manifest parses but has no "path" property    — malformed
        '     manifest; the browser would reject it too
        Dim exePath As String
        Dim allowed As String = ""
        If String.IsNullOrWhiteSpace(manifestPath) Then
            exePath = "(no manifest path registered)"
        ElseIf Not File.Exists(manifestPath) Then
            exePath = "(manifest missing on disk)"
        Else
            Try
                Using doc = JsonDocument.Parse(File.ReadAllText(manifestPath))
                    exePath = If(TryGetString(doc.RootElement, "path"), "(no path field in manifest)")
                    Dim origins = TryGetStringArray(doc.RootElement, "allowed_origins")
                    If origins Is Nothing Then origins = TryGetStringArray(doc.RootElement, "allowed_extensions")
                    allowed = If(origins Is Nothing, "(none listed)", String.Join(", ", origins))
                End Using
            Catch ex As Exception
                exePath = $"(manifest parse error: {ex.Message})"
            End Try
        End If

        ' Recognised NMHs are inventory noise — not worth even an Info row per
        ' host once the summary tally shows the total count. Only surface
        ' unknown ones.
        If isKnown Then Return

        Dim sourceList = String.Join(vbCrLf, sources.Select(Function(s) "  " & s))
        ' Each source is formatted as "<hive>\<path>\<hostName> (<view label>)" —
        ' strip the view annotation for the fix target, and TryFix will attempt
        ' both registry views anyway.
        Dim keys = sources.Select(Function(s)
                                      Dim parenIx = s.IndexOf("  (")
                                      Return If(parenIx > 0, s.Substring(0, parenIx), s)
                                  End Function).Distinct()
        r.Findings.Add(New Finding With {
            .Category = "NativeHost",
            .Title = $"{browser} native messaging host: {hostName}",
            .Severity = Severity.High,
            .Location = sources(0) & If(sources.Count > 1, $"  (+ {sources.Count - 1} more registration(s))", ""),
            .Detail = $"Manifest: {manifestPath}" & vbCrLf &
                      $"Target exe: {exePath}" & vbCrLf &
                      $"Allowed origins/extensions: {allowed}" & vbCrLf &
                      $"Registered at:" & vbCrLf & sourceList & vbCrLf &
                      $"Assessment: Unrecognised native messaging host — extensions can spawn this exe outside the sandbox.",
            .Remediation = "Native messaging hosts let extensions run local programs outside the sandbox. " &
                           "If you don't recognise the host id or the target exe, delete the registry key(s) above and the referenced manifest / exe.",
            .FixAction = FixKind.RegistryKey,
            .FixTarget = String.Join(vbLf, keys)
        })
    End Sub

    ' =========================================================================
    ' 14. Chromium master_preferences / initial_preferences
    ' =========================================================================
    ' Sits next to the browser exe. Any settings here become the DEFAULT for
    ' every new profile the browser creates. Hijack persistence for anyone
    ' who ever adds a new Chrome profile.

    Private ReadOnly _chromiumInstallGlobs As String() = {
        "%ProgramFiles%\Google\Chrome\Application",
        "%ProgramFiles(x86)%\Google\Chrome\Application",
        "%ProgramFiles%\Google\Chrome Beta\Application",
        "%ProgramFiles(x86)%\Google\Chrome Beta\Application",
        "%ProgramFiles%\Google\Chrome Dev\Application",
        "%ProgramFiles(x86)%\Google\Chrome Dev\Application",
        "%LOCALAPPDATA%\Google\Chrome SxS\Application",
        "%ProgramFiles%\Microsoft\Edge\Application",
        "%ProgramFiles(x86)%\Microsoft\Edge\Application",
        "%ProgramFiles%\Microsoft\Edge Beta\Application",
        "%ProgramFiles(x86)%\Microsoft\Edge Beta\Application",
        "%ProgramFiles%\Microsoft\Edge Dev\Application",
        "%ProgramFiles(x86)%\Microsoft\Edge Dev\Application",
        "%LOCALAPPDATA%\Microsoft\Edge SxS\Application",
        "%ProgramFiles%\BraveSoftware\Brave-Browser\Application",
        "%ProgramFiles(x86)%\BraveSoftware\Brave-Browser\Application",
        "%ProgramFiles%\BraveSoftware\Brave-Browser-Beta\Application",
        "%ProgramFiles(x86)%\BraveSoftware\Brave-Browser-Beta\Application",
        "%ProgramFiles%\BraveSoftware\Brave-Browser-Nightly\Application",
        "%ProgramFiles(x86)%\BraveSoftware\Brave-Browser-Nightly\Application",
        "%ProgramFiles%\BraveSoftware\Brave-Browser-Dev\Application",
        "%ProgramFiles(x86)%\BraveSoftware\Brave-Browser-Dev\Application",
        "%ProgramFiles%\Vivaldi\Application",
        "%ProgramFiles(x86)%\Vivaldi\Application",
        "%ProgramFiles%\Opera",
        "%ProgramFiles(x86)%\Opera",
        "%ProgramFiles%\Opera GX",
        "%ProgramFiles(x86)%\Opera GX",
        "%LOCALAPPDATA%\Programs\Opera",
        "%LOCALAPPDATA%\Programs\Opera GX",
        "%LOCALAPPDATA%\Programs\Opera Beta",
        "%LOCALAPPDATA%\Programs\Opera Developer"
    }

    Private Sub CheckChromiumMasterPreferences(r As ScanResult, log As Action(Of String))
        For Each glob In _chromiumInstallGlobs
            Dim dir = Environment.ExpandEnvironmentVariables(glob)
            If Not Directory.Exists(dir) Then Continue For
            For Each name In {"master_preferences", "initial_preferences"}
                Dim prefsPath = Path.Combine(dir, name)
                If Not File.Exists(prefsPath) Then Continue For
                r.Bump("masterPrefsFiles")
                Try
                    Using doc = JsonDocument.Parse(File.ReadAllText(prefsPath))
                        InspectMasterPrefs(r, prefsPath, doc.RootElement)
                    End Using
                Catch ex As Exception
                    r.Errors.Add($"master_prefs {prefsPath}: {ex.Message}")
                End Try
            Next
        Next
    End Sub

    Private Sub InspectMasterPrefs(r As ScanResult, path As String, root As JsonElement)
        Dim homepage = TryGetString(root, "homepage")
        If Not String.IsNullOrEmpty(homepage) AndAlso Not IsCommonHomepage(homepage) Then
            r.Findings.Add(New Finding With {
                .Category = "MasterPrefs",
                .Title = "Chromium master_preferences sets a non-standard homepage for all new profiles",
                .Severity = Severity.High, .Location = path,
                .Detail = $"homepage = {homepage}",
                .Remediation = $"Edit or delete {path}. Every new profile created in this browser would otherwise inherit this homepage.",
                .FixAction = FixKind.FilePath, .FixTarget = path
            })
        End If
        Dim startupUrls = TryGetStringArray(root, "session", "startup_urls")
        If startupUrls IsNot Nothing AndAlso startupUrls.Count > 0 Then
            r.Findings.Add(New Finding With {
                .Category = "MasterPrefs",
                .Title = "Chromium master_preferences opens URLs on startup for all new profiles",
                .Severity = Severity.High, .Location = path,
                .Detail = "session.startup_urls: " & String.Join(vbCrLf, startupUrls),
                .Remediation = $"Edit or delete {path}.",
                .FixAction = FixKind.FilePath, .FixTarget = path
            })
        End If
        Dim dspUrl = TryGetString(root, "default_search_provider", "search_url")
        If Not String.IsNullOrEmpty(dspUrl) AndAlso Not IsKnownSearchEngineUrl(dspUrl) Then
            r.Findings.Add(New Finding With {
                .Category = "MasterPrefs",
                .Title = "Chromium master_preferences sets an unknown default search engine",
                .Severity = Severity.High, .Location = path,
                .Detail = $"default_search_provider.search_url = {dspUrl}",
                .Remediation = $"Edit or delete {path}.",
                .FixAction = FixKind.FilePath, .FixTarget = path
            })
        End If
    End Sub

    ' =========================================================================
    ' 15. File-based external extensions
    ' =========================================================================
    ' Parallel to the registry sideload surface. Chromium reads .json manifests
    ' from External Extensions directories at startup and installs whatever
    ' they reference — no user prompt.

    Private Sub CheckExternalExtensionsFiles(r As ScanResult, log As Action(Of String))
        Dim dirs As New List(Of String)
        For Each br In EnumerateBrowsers().Where(Function(b) b.Family = "Chromium")
            dirs.Add(Path.Combine(br.UserDataRoot, "External Extensions"))
        Next
        For Each glob In _chromiumInstallGlobs
            Dim dir = Environment.ExpandEnvironmentVariables(glob)
            If Not Directory.Exists(dir) Then Continue For
            ' Version-named subfolders each carry an "External Extensions" dir
            ' at their level.
            Try
                For Each verDir In Directory.EnumerateDirectories(dir)
                    dirs.Add(Path.Combine(verDir, "External Extensions"))
                Next
                dirs.Add(Path.Combine(dir, "External Extensions"))
            Catch
            End Try
        Next

        For Each d In dirs.Distinct()
            If Not Directory.Exists(d) Then Continue For
            For Each f In Directory.EnumerateFiles(d, "*.json")
                r.Bump("extExtFiles")
                Dim extId = Path.GetFileNameWithoutExtension(f)
                r.Findings.Add(New Finding With {
                    .Category = "Extension",
                    .Title = $"File-based external extension registered: {extId}",
                    .Severity = Severity.High,
                    .Location = f,
                    .Detail = $"Extension ID: {extId}" & vbCrLf &
                              SafeReadFirst(f, 4096),
                    .Remediation = "Delete this JSON file. Chromium reads External Extensions folders " &
                                   "on startup and installs whatever they reference without a user prompt.",
                    .FixAction = FixKind.FilePath,
                    .FixTarget = f
                })
            Next
        Next
    End Sub

    Private Function SafeReadFirst(filePath As String, maxBytes As Integer) As String
        Try
            Using fs As New FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read)
                Dim want = Math.Min(CInt(fs.Length), maxBytes)
                Dim buf(want - 1) As Byte
                Dim read As Integer = 0
                While read < want
                    Dim n = fs.Read(buf, read, want - read)
                    If n <= 0 Then Exit While
                    read += n
                End While
                Return "Contents (truncated): " & System.Text.Encoding.UTF8.GetString(buf, 0, read)
            End Using
        Catch ex As Exception
            Return $"(read failed: {ex.Message})"
        End Try
    End Function

    ' =========================================================================
    ' 16. Firefox distribution / autoconfig
    ' =========================================================================

    Private Sub CheckFirefoxDistribution(r As ScanResult, log As Action(Of String))
        Dim installDirs As New List(Of String) From {
            Environment.ExpandEnvironmentVariables("%ProgramFiles%\Mozilla Firefox"),
            Environment.ExpandEnvironmentVariables("%ProgramFiles(x86)%\Mozilla Firefox")
        }

        For Each install In installDirs.Where(Function(p) Directory.Exists(p))
            Dim policies = Path.Combine(install, "distribution", "policies.json")
            If File.Exists(policies) Then
                r.Bump("ffDistFiles")
                Try
                    Using doc = JsonDocument.Parse(File.ReadAllText(policies))
                        InspectFirefoxPolicies(r, policies, doc.RootElement)
                    End Using
                Catch ex As Exception
                    r.Errors.Add($"ff policies.json: {ex.Message}")
                End Try
            End If

            ' Firefox autoconfig: mozilla.cfg + defaults\pref\autoconfig.js
            Dim mcfg = Path.Combine(install, "mozilla.cfg")
            If File.Exists(mcfg) Then
                r.Bump("ffDistFiles")
                r.Findings.Add(New Finding With {
                    .Category = "FirefoxAutoConfig",
                    .Title = "Firefox mozilla.cfg autoconfig present",
                    .Severity = Severity.Medium, .Location = mcfg,
                    .Detail = SafeReadFirst(mcfg, 8192),
                    .Remediation = "mozilla.cfg is an enterprise-style config that runs at every browser start and " &
                                   "can lockPref() any about:config value. If you're not in an enterprise, review or delete it.",
                    .FixAction = FixKind.FilePath,
                    .FixTarget = mcfg
                })
            End If
        Next
    End Sub

    Private Sub InspectFirefoxPolicies(r As ScanResult, path As String, root As JsonElement)
        Dim sev As Severity = If(r.IsManagedDevice, Severity.Info, Severity.High)
        Dim policies As JsonElement
        If Not TryDescend(root, policies, "policies") Then Return

        For Each p In policies.EnumerateObject()
            Dim flagged = {"Homepage", "OverrideFirstRunPage", "OverridePostUpdatePage",
                           "SearchEngines", "ExtensionSettings", "InstallAddonsPermission",
                           "Extensions", "NewTabPage", "Proxy"}
            If Not flagged.Contains(p.Name, StringComparer.OrdinalIgnoreCase) Then Continue For
            r.Findings.Add(New Finding With {
                .Category = "Policy",
                .Title = $"Firefox distribution policy overrides '{p.Name}'",
                .Severity = sev, .Location = path,
                .Detail = $"{p.Name}: {p.Value.ToString()}" &
                          If(r.IsManagedDevice, "  (device is managed — may be legitimate)", ""),
                .Remediation = "distribution\policies.json is applied every start with no UI. " &
                               "If this machine isn't managed, delete the file.",
                .FixAction = FixKind.FilePath,
                .FixTarget = path
            })
        Next
    End Sub

    ' =========================================================================
    ' 17. IE / WinINET Zone Map
    ' =========================================================================
    ' HKCU\...\Internet Settings\ZoneMap\Domains\<domain>[\<subdomain>] with a
    ' value like http = 2 (dword) puts the domain into the Trusted Sites zone,
    ' which bypasses several security prompts. Very old but still a common
    ' adware surface.

    Private Sub CheckIeZoneMap(r As ScanResult, log As Action(Of String))
        For Each hive In {RegistryHive.LocalMachine, RegistryHive.CurrentUser}
            Try
                Using base = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64),
                      dm = base.OpenSubKey("Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains")
                    If dm Is Nothing Then Continue For
                    For Each domain In dm.GetSubKeyNames()
                        r.Bump("zoneMapDomains")
                        ' Catch per-domain so a single unopenable domain subkey
                        ' (permission denied / concurrent delete) doesn't abort
                        ' enumeration of the remaining domains.
                        Try
                            Using dk = dm.OpenSubKey(domain)
                                If dk Is Nothing Then Continue For
                                InspectZoneMapDomain(r, hive, domain, "", dk)
                                For Each sub_ In dk.GetSubKeyNames()
                                    Using sk = dk.OpenSubKey(sub_)
                                        InspectZoneMapDomain(r, hive, domain, sub_, sk)
                                    End Using
                                Next
                            End Using
                        Catch exDom As Exception
                            r.Errors.Add($"zonemap {hive}\{domain}: {exDom.Message}")
                        End Try
                    Next
                End Using
            Catch ex As Exception
                r.Errors.Add($"zonemap {hive}: {ex.Message}")
            End Try
        Next
    End Sub

    Private Sub InspectZoneMapDomain(r As ScanResult, hive As RegistryHive,
                                      domain As String, subdomain As String, k As RegistryKey)
        If k Is Nothing Then Return
        Dim zoneEntries As New List(Of String)
        For Each vn In k.GetValueNames()
            Dim v As Integer = Convert.ToInt32(k.GetValue(vn, 0))
            zoneEntries.Add($"{vn}={ZoneLabel(v)}")
        Next
        If zoneEntries.Count = 0 Then Return
        Dim host = If(subdomain = "", domain, $"{subdomain}.{domain}")
        Dim maxZone = k.GetValueNames().Select(Function(vn) Convert.ToInt32(k.GetValue(vn, 4))).DefaultIfEmpty(4).Max()
        ' Zone 2 = Trusted, Zone 4 = Restricted. Trusted for an unknown domain
        ' is the hijack; Restricted is defensive and safe to ignore.
        If maxZone <> 2 Then Return
        Dim sev = If(r.IsManagedDevice, Severity.Info, Severity.High)
        Dim managedNote = If(r.IsManagedDevice,
                             "  (device is managed — the trusted-site entry may be a legitimate corporate / school policy)",
                             "")
        Dim fullKey = $"{HiveLabel(hive)}\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains\{domain}" &
                      If(String.IsNullOrEmpty(subdomain), "", $"\{subdomain}")
        r.Findings.Add(New Finding With {
            .Category = "ZoneMap",
            .Title = $"Domain in IE Trusted Sites zone: {host}",
            .Severity = sev,
            .Location = $"{HiveLabel(hive)}\...\ZoneMap\Domains\{domain}" &
                        If(String.IsNullOrEmpty(subdomain), "", $"\{subdomain}"),
            .Detail = String.Join(", ", zoneEntries) & managedNote,
            .Remediation = "Trusted-zone domains bypass IE / Edge (legacy mode) / Office security prompts. " &
                           "Open Internet Options → Security → Trusted Sites → Sites, and remove this entry.",
            .FixAction = FixKind.RegistryKey,
            .FixTarget = fullKey
        })
    End Sub

    Private Function ZoneLabel(v As Integer) As String
        Select Case v
            Case 0 : Return "MyComputer(0)"
            Case 1 : Return "Intranet(1)"
            Case 2 : Return "Trusted(2)"
            Case 3 : Return "Internet(3)"
            Case 4 : Return "Restricted(4)"
            Case Else : Return $"Unknown({v})"
        End Select
    End Function

    ' =========================================================================
    ' 18. Bookmarks with javascript: URLs
    ' =========================================================================

    Private Sub CheckBookmarksJavaScript(r As ScanResult, log As Action(Of String))
        For Each br In EnumerateBrowsers().Where(Function(b) b.Family = "Chromium")
            Dim profiles As New List(Of String)
            If File.Exists(Path.Combine(br.UserDataRoot, "Bookmarks")) Then
                profiles.Add(br.UserDataRoot)
            Else
                For Each d In Directory.EnumerateDirectories(br.UserDataRoot)
                    If File.Exists(Path.Combine(d, "Bookmarks")) Then profiles.Add(d)
                Next
            End If
            For Each pdir In profiles
                Dim bk = Path.Combine(pdir, "Bookmarks")
                Try
                    Using doc = JsonDocument.Parse(File.ReadAllText(bk))
                        WalkBookmarks(r, br.DisplayName, bk, doc.RootElement)
                    End Using
                Catch ex As Exception
                    r.Errors.Add($"bookmarks {bk}: {ex.Message}")
                End Try
            Next
        Next
    End Sub

    Private Sub WalkBookmarks(r As ScanResult, browser As String, path As String, node As JsonElement)
        r.Bump("bookmarksNodes")
        If node.ValueKind = JsonValueKind.Object Then
            Dim urlEl As JsonElement, url As String = ""
            If node.TryGetProperty("url", urlEl) AndAlso urlEl.ValueKind = JsonValueKind.String Then
                url = urlEl.GetString()
            End If
            If Not String.IsNullOrEmpty(url) AndAlso
               url.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase) Then
                Dim name = "(unnamed)"
                Dim nameEl As JsonElement
                If node.TryGetProperty("name", nameEl) AndAlso nameEl.ValueKind = JsonValueKind.String Then
                    name = nameEl.GetString()
                End If
                r.Findings.Add(New Finding With {
                    .Category = "Bookmark",
                    .Title = $"{browser} bookmark contains a javascript: URL",
                    .Severity = Severity.High, .Location = path,
                    .Detail = $"Name: {name}" & vbCrLf & $"URL: {url}",
                    .Remediation = "javascript: bookmarks run arbitrary code in the context of whichever site is open when you click them. " &
                                   "Delete the bookmark unless you know exactly what it does."
                })
            End If
            For Each prop In node.EnumerateObject()
                WalkBookmarks(r, browser, path, prop.Value)
            Next
        ElseIf node.ValueKind = JsonValueKind.Array Then
            For Each item In node.EnumerateArray()
                WalkBookmarks(r, browser, path, item)
            Next
        End If
    End Sub

    ' =========================================================================
    ' 19. Chromium PWAs / Web Applications
    ' =========================================================================
    ' A PWA installed by a hijack site gets its own Start-menu shortcut and a
    ' chrome-less window that looks like a real desktop app. Enumerate the
    ' Web Applications folder and note them.

    Private Sub CheckChromiumPwas(r As ScanResult, log As Action(Of String))
        For Each br In EnumerateBrowsers().Where(Function(b) b.Family = "Chromium")
            Dim profiles As New List(Of String)
            For Each d In Directory.EnumerateDirectories(br.UserDataRoot)
                Dim wa = Path.Combine(d, "Web Applications")
                If Directory.Exists(wa) Then profiles.Add(wa)
            Next

            For Each waRoot In profiles
                Try
                    ' Read the profile's extension name map ONCE per Web
                    ' Applications root, then look up the id extracted from
                    ' each _crx__<id> folder. Falls back to the raw folder
                    ' name when the extension isn't (or is no longer) in
                    ' extensions.settings.
                    Dim profileDir = Path.GetDirectoryName(waRoot)
                    Dim extNames = LoadChromiumExtensionNames(profileDir)

                    For Each appDir In Directory.EnumerateDirectories(waRoot)
                        Dim appName = Path.GetFileName(appDir)
                        ' Edge/Chromium reserve a few names inside Web Applications
                        ' for their own storage — Manifest Resources holds
                        ' icons/manifests for other apps, Temp is a workspace.
                        ' Neither is a PWA anyone installed.
                        If String.Equals(appName, "Manifest Resources", StringComparison.OrdinalIgnoreCase) OrElse
                           String.Equals(appName, "Temp", StringComparison.OrdinalIgnoreCase) OrElse
                           String.Equals(appName, "IconDatabase", StringComparison.OrdinalIgnoreCase) Then
                            Continue For
                        End If

                        ' Skip orphaned shim folders left behind after an extension
                        ' or PWA was uninstalled. Real PWAs carry a manifest.json
                        ' plus assets; orphans typically contain only an .ico/.png
                        ' (with an optional .md5 sidecar) and nothing else.
                        If IsOrphanedPwaFolder(appDir) Then
                            r.Bump("pwaOrphans")
                            Continue For
                        End If

                        r.Bump("pwaFolders")
                        Dim manifest = Path.Combine(appDir, "manifest.json")
                        Dim detail = $"Folder: {appDir}" & vbCrLf
                        If File.Exists(manifest) Then
                            detail &= "Manifest: " & SafeReadFirst(manifest, 1024)
                        End If

                        ' _crx__<32-char-extid>[_<hash>] naming convention Chromium
                        ' uses for extension-hosted apps. Strip prefix and any
                        ' trailing suffix to isolate the id.
                        Dim displayName = appName
                        If appName.StartsWith("_crx__", StringComparison.OrdinalIgnoreCase) Then
                            Dim rest = appName.Substring(6)
                            Dim extId = If(rest.Length >= 32, rest.Substring(0, 32), rest)
                            Dim resolvedName As String = Nothing
                            If extNames.TryGetValue(extId, resolvedName) Then
                                displayName = $"{resolvedName}  ({appName})"
                            End If
                        End If

                        r.Findings.Add(New Finding With {
                            .Category = "PWA",
                            .Title = $"{br.DisplayName} PWA installed: {displayName}",
                            .Severity = Severity.Info,
                            .Location = appDir,
                            .Detail = detail,
                            .Remediation = "PWAs run in a chrome-less window that looks like a real desktop app. " &
                                           $"If you don't recognise it, open {br.DisplayName} → chrome://apps → uninstall."
                        })
                    Next
                Catch ex As Exception
                    r.Errors.Add($"pwa {waRoot}: {ex.Message}")
                End Try
            Next
        Next
    End Sub

    ' =========================================================================
    ' 20. Firefox permissions.sqlite  (needs Microsoft.Data.Sqlite)
    ' =========================================================================
    ' The SQLite equivalent of the notification-permission check we already
    ' do for Chromium. moz_perms table: origin, type, permission (1=allow).

    Private Sub CheckFirefoxPermissionsDb(r As ScanResult, log As Action(Of String))
        Dim ffRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                                  "Mozilla", "Firefox", "Profiles")
        If Not Directory.Exists(ffRoot) Then Return

        For Each pdir In Directory.EnumerateDirectories(ffRoot)
            Dim db = Path.Combine(pdir, "permissions.sqlite")
            If Not File.Exists(db) Then Continue For
            r.Bump("ffPermDbs")

            Dim readable As String = Nothing
            Try
                readable = CopyLockedSqlite(db)
                Dim notifyAllow As New List(Of String)
                Dim allPerms As Integer = 0
                Using conn As New Microsoft.Data.Sqlite.SqliteConnection(
                    $"Data Source={readable};Mode=ReadOnly")
                    conn.Open()
                    Using cmd = conn.CreateCommand()
                        cmd.CommandText = "SELECT origin, type, permission FROM moz_perms"
                        Using rdr = cmd.ExecuteReader()
                            While rdr.Read()
                                allPerms += 1
                                r.Bump("ffPermRows")
                                Dim origin = rdr.GetString(0)
                                Dim type = rdr.GetString(1)
                                Dim perm = rdr.GetInt32(2)
                                If String.Equals(type, "desktop-notification",
                                                 StringComparison.OrdinalIgnoreCase) AndAlso
                                   perm = 1 Then
                                    notifyAllow.Add(origin)
                                End If
                            End While
                        End Using
                    End Using
                End Using

                If notifyAllow.Count > 0 Then
                    Dim sev = If(notifyAllow.Count >= 15, Severity.High,
                                 If(notifyAllow.Count >= 5, Severity.Medium, Severity.Low))
                    r.Findings.Add(New Finding With {
                        .Category = "Profile",
                        .Title = $"Firefox: {notifyAllow.Count} site(s) may send push notifications",
                        .Severity = sev, .Location = db,
                        .Detail = String.Join(vbCrLf, notifyAllow),
                        .Remediation = "Firefox → about:preferences#privacy → Notifications → Settings → " &
                                       "Remove Website / Block any site you don't recognize."
                    })
                End If
            Catch ex As Exception
                r.Errors.Add($"permissions.sqlite {db}: {ex.Message}")
            Finally
                TryDeleteTemp(readable, db)
            End Try
        Next
    End Sub

    ' =========================================================================
    ' 21. Chromium Web Data — search engines beyond the default
    ' =========================================================================
    ' The default search provider we already inspect via Preferences. But a
    ' hijack can *add* extra keywords to the search-engine table that fire
    ' on typo redirects. Web Data is SQLite; keywords table carries them all.

    Private Sub CheckChromiumSearchEngines(r As ScanResult, log As Action(Of String))
        For Each br In EnumerateBrowsers().Where(Function(b) b.Family = "Chromium")
            Dim profiles As New List(Of String)
            For Each d In Directory.EnumerateDirectories(br.UserDataRoot)
                If File.Exists(Path.Combine(d, "Web Data")) Then profiles.Add(d)
            Next
            If File.Exists(Path.Combine(br.UserDataRoot, "Web Data")) Then
                profiles.Add(br.UserDataRoot)
            End If

            For Each pdir In profiles
                Dim db = Path.Combine(pdir, "Web Data")
                r.Bump("webDataDbs")
                Dim readable As String = Nothing
                Try
                    readable = CopyLockedSqlite(db)
                    Using conn As New Microsoft.Data.Sqlite.SqliteConnection(
                        $"Data Source={readable};Mode=ReadOnly")
                        conn.Open()
                        InspectKeywordsTable(r, br, db, conn)
                    End Using
                Catch ex As Exception
                    r.Errors.Add($"Web Data {db}: {ex.Message}")
                Finally
                    TryDeleteTemp(readable, db)
                End Try
            Next
        Next
    End Sub

    ' Chromium's keywords table has grown a lot of provenance columns over
    ' the years — some ship the browser default (Google, Bing), some are the
    ' built-in "@history/@tabs/@favorites" starter-pack shortcuts, some are
    ' OpenSearch-discovered site searches Chromium adds silently when you
    ' visit a site that offers one. None of those are hijacks. Only truly
    ' user-visible unknown engines with a resolvable hostname get reported,
    ' and even then only at Low severity — this is a "you might want to
    ' review these" signal, not a "you've been hijacked" alarm.
    Private Sub InspectKeywordsTable(r As ScanResult, br As BrowserInfo,
                                      dbPath As String,
                                      conn As Microsoft.Data.Sqlite.SqliteConnection)
        Dim cols As New HashSet(Of String)(StringComparer.OrdinalIgnoreCase)
        Using pragma = conn.CreateCommand()
            pragma.CommandText = "PRAGMA table_info(keywords)"
            Using rdr = pragma.ExecuteReader()
                While rdr.Read()
                    cols.Add(rdr.GetString(1))
                End While
            End Using
        End Using
        If cols.Count = 0 Then Return    ' Table missing on this schema version.
        If Not cols.Contains("url") OrElse Not cols.Contains("short_name") Then Return

        Dim wants = {"short_name", "keyword", "url",
                     "prepopulate_id", "starter_pack_id", "is_active",
                     "created_by_policy", "safe_for_autoreplace"}
        Dim take = wants.Where(Function(c) cols.Contains(c)).ToList()

        Using cmd = conn.CreateCommand()
            cmd.CommandText = "SELECT " & String.Join(", ", take) & " FROM keywords"
            Using rdr = cmd.ExecuteReader()
                Dim ord As New Dictionary(Of String, Integer)(StringComparer.OrdinalIgnoreCase)
                For i = 0 To rdr.FieldCount - 1
                    ord(rdr.GetName(i)) = i
                Next

                While rdr.Read()
                    r.Bump("searchEngines")
                    Dim shortName = SqlStr(rdr, ord, "short_name")
                    Dim keyword = SqlStr(rdr, ord, "keyword")
                    Dim url = SqlStr(rdr, ord, "url")
                    Dim prepopId = SqlInt(rdr, ord, "prepopulate_id")
                    Dim starterPack = SqlInt(rdr, ord, "starter_pack_id")
                    Dim byPolicy = SqlInt(rdr, ord, "created_by_policy")
                    ' is_active is Integer NOT NULL DEFAULT 1 in modern schemas;
                    ' in older schemas the column is absent — treat missing as active.
                    Dim isActive As Integer = 1
                    If ord.ContainsKey("is_active") Then isActive = SqlInt(rdr, ord, "is_active")

                    ' 1. Shipped-with-the-browser engines (prepopulate_id != 0) —
                    '    Google=1, Yahoo=2, Bing=3, etc. Their URLs use runtime
                    '    template placeholders ({google:baseURL}...) that won't
                    '    match a hostname allowlist. Skip.
                    If prepopId <> 0 Then Continue While
                    ' 2. Built-in Edge/Chrome starter-pack keywords (@history,
                    '    @tabs, @favorites, @copilot). Skip.
                    If starterPack <> 0 Then Continue While
                    ' 3. Inactive keywords (hidden/deleted from the UI). Skip.
                    If isActive = 0 Then Continue While
                    ' 4. Policy-installed engines on managed devices are almost
                    '    always corporate SharePoint/intranet site searches.
                    If byPolicy <> 0 AndAlso r.IsManagedDevice Then Continue While
                    ' 5. Internal-scheme URLs (edge://, chrome://, etc.) — never
                    '    hijacks.
                    If url.StartsWith("edge://", StringComparison.OrdinalIgnoreCase) OrElse
                       url.StartsWith("chrome://", StringComparison.OrdinalIgnoreCase) OrElse
                       url.StartsWith("brave://", StringComparison.OrdinalIgnoreCase) OrElse
                       url.StartsWith("about:", StringComparison.OrdinalIgnoreCase) Then Continue While
                    ' 6. Template-only URLs with no resolvable host ({vendor:baseURL}...).
                    If url.StartsWith("{") Then Continue While
                    ' 7. Recognised search-engine hosts.
                    If IsKnownSearchEngineUrl(url) Then Continue While

                    ' Remainder: user-added site search, or OpenSearch that
                    ' Chromium auto-discovered when the user visited the site.
                    ' Almost always legitimate; surface at Low so a suspicious
                    ' one still shows up but the ad-blocker or work-tool
                    ' additions don't scream.
                    r.Findings.Add(New Finding With {
                        .Category = "SearchEngine",
                        .Title = $"{br.DisplayName}: user-added site search '{shortName}'",
                        .Severity = Severity.Low,
                        .Location = $"{dbPath}  (keywords)",
                        .Detail = $"Name: {shortName}" & vbCrLf &
                                  $"Keyword: {keyword}" & vbCrLf &
                                  $"URL: {url}",
                        .Remediation = $"Chromium auto-adds a keyword whenever you visit a site that offers an OpenSearch descriptor, " &
                                       $"and stores anything you set up via '+' in {br.DisplayName} → Settings → Search engine → Site search. " &
                                       "If you don't recognise the site, delete the entry there."
                    })
                End While
            End Using
        End Using
    End Sub

    Private Function SqlStr(rdr As Microsoft.Data.Sqlite.SqliteDataReader,
                             ord As Dictionary(Of String, Integer), name As String) As String
        Dim i As Integer
        If Not ord.TryGetValue(name, i) Then Return ""
        If rdr.IsDBNull(i) Then Return ""
        Return rdr.GetString(i)
    End Function

    Private Function SqlInt(rdr As Microsoft.Data.Sqlite.SqliteDataReader,
                             ord As Dictionary(Of String, Integer), name As String) As Integer
        Dim i As Integer
        If Not ord.TryGetValue(name, i) Then Return 0
        If rdr.IsDBNull(i) Then Return 0
        Try
            Return rdr.GetInt32(i)
        Catch
            Return 0
        End Try
    End Function

    ' A "real" PWA folder has a manifest.json plus something more than icons.
    ' Uninstall usually removes the extension entry from Preferences but
    ' leaves the Web Applications\_crx__<id> shim behind with just the icon.
    Private ReadOnly _pwaIconExts As String() = {".ico", ".png", ".jpg", ".jpeg",
                                                  ".webp", ".gif", ".md5"}

    Private Function IsOrphanedPwaFolder(appDir As String) As Boolean
        Try
            If File.Exists(Path.Combine(appDir, "manifest.json")) Then Return False
            Dim allFiles = Directory.GetFiles(appDir, "*", SearchOption.AllDirectories)
            If allFiles.Length = 0 Then Return True
            For Each f In allFiles
                If Not _pwaIconExts.Contains(Path.GetExtension(f), StringComparer.OrdinalIgnoreCase) Then
                    Return False
                End If
            Next
            Return True
        Catch
            Return False
        End Try
    End Function

    ' Returns a case-insensitive map of extension-id → display name, drawn
    ' from both Preferences and Secure Preferences for the given Chromium
    ' profile. Used by the PWA check to turn "_crx__jdklklfpinionkg..." into
    ' the human-readable extension name. Best-effort: returns an empty dict
    ' on any failure so callers can just fall back to the raw folder name.
    Private Function LoadChromiumExtensionNames(profileDir As String) As Dictionary(Of String, String)
        Dim out As New Dictionary(Of String, String)(StringComparer.OrdinalIgnoreCase)
        For Each name In {"Preferences", "Secure Preferences"}
            Dim p = Path.Combine(profileDir, name)
            If Not File.Exists(p) Then Continue For
            Try
                Using doc = JsonDocument.Parse(File.ReadAllText(p))
                    Dim settingsEl As JsonElement
                    If Not TryDescend(doc.RootElement, settingsEl, "extensions", "settings") Then Continue For
                    If settingsEl.ValueKind <> JsonValueKind.Object Then Continue For
                    For Each ext In settingsEl.EnumerateObject()
                        Dim nameEl As JsonElement
                        If TryDescend(ext.Value, nameEl, "manifest", "name") AndAlso
                           nameEl.ValueKind = JsonValueKind.String Then
                            out(ext.Name) = nameEl.GetString()
                        End If
                    Next
                End Using
            Catch
                ' Best-effort; skip a corrupt or unreadable prefs file.
            End Try
        Next
        Return out
    End Function

    ' Chromium holds an exclusive lock on Web Data while the browser is
    ' running. Firefox is friendlier but permissions.sqlite can occasionally
    ' be locked mid-write too. Copy to %TEMP% and open the copy — this is
    ' the same trick every forensic browser-parser uses. Returns the path
    ' the caller should actually open (either the copy or the original if
    ' copying failed and the original happens to be openable anyway).
    Private Function CopyLockedSqlite(originalPath As String) As String
        Try
            Dim tmpDir = Path.Combine(Path.GetTempPath(), "ProcAnalyzer_BHS")
            Directory.CreateDirectory(tmpDir)
            Dim tmp = Path.Combine(tmpDir, $"{Guid.NewGuid():N}_{Path.GetFileName(originalPath)}")
            File.Copy(originalPath, tmp, overwrite:=True)
            ' -wal / -shm sidecars have to come along or SQLite complains
            ' the DB is inconsistent (WAL journal missing).
            For Each suffix In {"-wal", "-shm"}
                Dim side = originalPath & suffix
                If File.Exists(side) Then File.Copy(side, tmp & suffix, overwrite:=True)
            Next
            Return tmp
        Catch
            Return originalPath
        End Try
    End Function

    Private Sub TryDeleteTemp(copyPath As String, originalPath As String)
        If String.IsNullOrEmpty(copyPath) OrElse copyPath = originalPath Then Return
        For Each suffix In {"", "-wal", "-shm"}
            Try
                Dim p = copyPath & suffix
                If File.Exists(p) Then File.Delete(p)
            Catch
            End Try
        Next
    End Sub

    ' =========================================================================
    ' Fix dispatcher
    ' =========================================================================
    ' TryFix is the single public entry-point for applying the auto-fix tagged
    ' on a Finding. It is a pure DELETE engine — the per-kind helpers remove
    ' registry values/keys, files, scheduled tasks, or certificates. Nothing
    ' here edits the contents of a shared file (hosts, Chromium Preferences
    ' JSON, Web Data sqlite): those categories leave FixAction = None and the
    ' UI tells the user to open the location and fix by hand.
    '
    ' Every helper is defensive: a target that is already gone is counted as
    ' success (idempotent re-apply), and partial failures across a multi-atom
    ' target produce a mixed outcome message rather than aborting the first
    ' time something trips. UnauthorizedAccessException / SecurityException
    ' bubble up as RequiresAdmin = True so the form can tell the user to
    ' re-launch elevated instead of just printing the raw Win32 error.

    Public Function TryFix(f As Finding) As FixOutcome
        If f Is Nothing OrElse f.FixAction = FixKind.None Then
            Return New FixOutcome With {.Success = False,
                .Message = "This finding type has no automatic fix. Use 'Open location' and fix it manually."}
        End If
        Try
            Select Case f.FixAction
                Case FixKind.RegistryValue : Return FixRegistryValues(f.FixTarget)
                Case FixKind.RegistryKey : Return FixRegistryKeys(f.FixTarget)
                Case FixKind.FilePath : Return FixFiles(f.FixTarget)
                Case FixKind.FolderPath : Return FixFolders(f.FixTarget)
                Case FixKind.ScheduledTask : Return FixScheduledTasks(f.FixTarget)
                Case FixKind.Certificate : Return FixCertificates(f.FixTarget)
                Case Else : Return New FixOutcome With {.Success = False, .Message = $"Unknown fix kind: {f.FixAction}"}
            End Select
        Catch ex As UnauthorizedAccessException
            Return New FixOutcome With {.Success = False, .RequiresAdmin = True, .Message = ex.Message}
        Catch ex As Security.SecurityException
            Return New FixOutcome With {.Success = False, .RequiresAdmin = True, .Message = ex.Message}
        Catch ex As Exception
            Return New FixOutcome With {.Success = False, .Message = ex.Message}
        End Try
    End Function

    ' Human-readable preview of what TryFix will do to this finding, for the
    ' Yes/No confirmation dialog. Returns a short list of concrete actions
    ' ("Delete registry value HKCU\...\ProxyServer", "Remove scheduled task
    ' \Run RoboForm Process") so the user can see the blast radius before
    ' agreeing. Returns an empty list if the finding carries no fix.
    Public Function DescribeFix(f As Finding) As List(Of String)
        Dim lines As New List(Of String)
        If f Is Nothing OrElse f.FixAction = FixKind.None Then Return lines
        For Each atom In SplitFixTarget(f.FixTarget)
            Select Case f.FixAction
                Case FixKind.RegistryValue
                    Dim pipeIx = atom.LastIndexOf("|"c)
                    If pipeIx > 0 Then
                        lines.Add($"Delete registry value: {atom.Substring(0, pipeIx)}\{atom.Substring(pipeIx + 1)}")
                    Else
                        lines.Add($"Delete registry value: {atom}")
                    End If
                Case FixKind.RegistryKey
                    lines.Add($"Delete registry key (whole subtree): {atom}")
                Case FixKind.FilePath
                    lines.Add($"Delete file: {atom}")
                Case FixKind.FolderPath
                    lines.Add($"Delete folder (recursive): {atom}")
                Case FixKind.ScheduledTask
                    lines.Add($"Remove scheduled task: {TaskNameFromTarget(atom)}")
                Case FixKind.Certificate
                    Dim parts = atom.Split("\"c)
                    If parts.Length >= 3 Then
                        lines.Add($"Remove certificate {parts(parts.Length - 1)} from {parts(0)}\{parts(1)}")
                    Else
                        lines.Add($"Remove certificate: {atom}")
                    End If
            End Select
        Next
        Return lines
    End Function

    Private Function SplitFixTarget(target As String) As String()
        If String.IsNullOrEmpty(target) Then Return Array.Empty(Of String)()
        Return target.Split({vbCrLf, vbLf, ChrW(10)}, StringSplitOptions.RemoveEmptyEntries)
    End Function

    ' HKCU\Software\Foo → (CurrentUser, "Software\Foo"). Returns False for
    ' malformed input (no backslash, unknown hive prefix) so callers can
    ' surface a diagnostic instead of silently doing nothing.
    Private Function ParseHivePath(hivePath As String, ByRef hive As RegistryHive,
                                    ByRef subKey As String) As Boolean
        If String.IsNullOrEmpty(hivePath) Then Return False
        Dim ix = hivePath.IndexOf("\"c)
        If ix < 1 Then Return False
        Dim prefix = hivePath.Substring(0, ix).ToUpperInvariant()
        subKey = hivePath.Substring(ix + 1)
        Select Case prefix
            Case "HKLM", "HKEY_LOCAL_MACHINE" : hive = RegistryHive.LocalMachine
            Case "HKCU", "HKEY_CURRENT_USER" : hive = RegistryHive.CurrentUser
            Case "HKCR", "HKEY_CLASSES_ROOT" : hive = RegistryHive.ClassesRoot
            Case "HKU", "HKEY_USERS" : hive = RegistryHive.Users
            Case Else : Return False
        End Select
        Return True
    End Function

    Private Function FixRegistryValues(targets As String) As FixOutcome
        Dim actions As New List(Of String)
        Dim failures As New List(Of String)
        Dim adminNeeded As Boolean
        For Each atom In SplitFixTarget(targets)
            Dim pipeIx = atom.LastIndexOf("|"c)
            If pipeIx < 0 Then failures.Add($"malformed target: {atom}") : Continue For
            Dim keyPath = atom.Substring(0, pipeIx)
            Dim valueName = atom.Substring(pipeIx + 1)
            Dim hive As RegistryHive
            Dim sub_ As String = ""
            If Not ParseHivePath(keyPath, hive, sub_) Then
                failures.Add($"unrecognised hive prefix: {keyPath}") : Continue For
            End If
            ' Try both views — HKLM installer-writes of the same policy
            ' commonly end up in 32-bit view only on 64-bit Windows, and the
            ' scanner reported whichever view it enumerated first.
            Dim any As Boolean = False
            For Each view In {RegistryView.Registry64, RegistryView.Registry32}
                Try
                    Using baseKey = RegistryKey.OpenBaseKey(hive, view),
                          k = baseKey.OpenSubKey(sub_, writable:=True)
                        If k Is Nothing Then Continue For
                        k.DeleteValue(valueName, throwOnMissingValue:=False)
                        any = True
                    End Using
                Catch ex As UnauthorizedAccessException
                    adminNeeded = True
                    failures.Add($"{keyPath}\{valueName} ({view}): access denied")
                Catch ex As Security.SecurityException
                    adminNeeded = True
                    failures.Add($"{keyPath}\{valueName} ({view}): {ex.Message}")
                Catch ex As Exception
                    failures.Add($"{keyPath}\{valueName} ({view}): {ex.Message}")
                End Try
            Next
            If any Then actions.Add($"Deleted {valueName} under {keyPath}")
        Next
        Return BuildOutcome(actions, failures, adminNeeded)
    End Function

    Private Function FixRegistryKeys(targets As String) As FixOutcome
        Dim actions As New List(Of String)
        Dim failures As New List(Of String)
        Dim adminNeeded As Boolean
        For Each atom In SplitFixTarget(targets)
            Dim hive As RegistryHive
            Dim sub_ As String = ""
            If Not ParseHivePath(atom, hive, sub_) Then
                failures.Add($"unrecognised hive prefix: {atom}") : Continue For
            End If
            Dim any As Boolean = False
            For Each view In {RegistryView.Registry64, RegistryView.Registry32}
                Try
                    Using baseKey = RegistryKey.OpenBaseKey(hive, view)
                        ' DeleteSubKeyTree throws if the subkey doesn't exist
                        ' regardless of throwOnMissingSubKey when a parent is
                        ' missing — double-check via OpenSubKey first.
                        Using probe = baseKey.OpenSubKey(sub_)
                            If probe Is Nothing Then Continue For
                        End Using
                        baseKey.DeleteSubKeyTree(sub_, throwOnMissingSubKey:=False)
                        any = True
                    End Using
                Catch ex As UnauthorizedAccessException
                    adminNeeded = True
                    failures.Add($"{atom} ({view}): access denied")
                Catch ex As Security.SecurityException
                    adminNeeded = True
                    failures.Add($"{atom} ({view}): {ex.Message}")
                Catch ex As Exception
                    failures.Add($"{atom} ({view}): {ex.Message}")
                End Try
            Next
            If any Then actions.Add($"Removed registry key {atom}")
        Next
        Return BuildOutcome(actions, failures, adminNeeded)
    End Function

    Private Function FixFiles(targets As String) As FixOutcome
        Dim actions As New List(Of String)
        Dim failures As New List(Of String)
        Dim adminNeeded As Boolean
        For Each path In SplitFixTarget(targets)
            Try
                If File.Exists(path) Then
                    File.Delete(path)
                    actions.Add($"Deleted file {path}")
                Else
                    actions.Add($"File already gone: {path}")
                End If
            Catch ex As UnauthorizedAccessException
                adminNeeded = True
                failures.Add($"{path}: access denied")
            Catch ex As Exception
                failures.Add($"{path}: {ex.Message}")
            End Try
        Next
        Return BuildOutcome(actions, failures, adminNeeded)
    End Function

    Private Function FixFolders(targets As String) As FixOutcome
        Dim actions As New List(Of String)
        Dim failures As New List(Of String)
        Dim adminNeeded As Boolean
        For Each path In SplitFixTarget(targets)
            Try
                If Directory.Exists(path) Then
                    Directory.Delete(path, recursive:=True)
                    actions.Add($"Deleted folder {path}")
                Else
                    actions.Add($"Folder already gone: {path}")
                End If
            Catch ex As UnauthorizedAccessException
                adminNeeded = True
                failures.Add($"{path}: access denied")
            Catch ex As Exception
                failures.Add($"{path}: {ex.Message}")
            End Try
        Next
        Return BuildOutcome(actions, failures, adminNeeded)
    End Function

    Private Const SchTaskRoot As String = "C:\Windows\System32\Tasks\"

    Private Function TaskNameFromTarget(target As String) As String
        Dim n = target
        If n.StartsWith(SchTaskRoot, StringComparison.OrdinalIgnoreCase) Then
            n = n.Substring(SchTaskRoot.Length).Replace("/"c, "\"c)
        End If
        Return "\" & n.TrimStart("\"c)
    End Function

    Private Function FixScheduledTasks(targets As String) As FixOutcome
        Dim actions As New List(Of String)
        Dim failures As New List(Of String)
        Dim adminNeeded As Boolean
        For Each raw In SplitFixTarget(targets)
            Dim name = TaskNameFromTarget(raw).TrimStart("\"c)
            Try
                Dim psi As New ProcessStartInfo("schtasks.exe", $"/Delete /TN ""{name}"" /F") With {
                    .UseShellExecute = False, .CreateNoWindow = True,
                    .RedirectStandardError = True, .RedirectStandardOutput = True
                }
                Using p = Process.Start(psi)
                    If Not p.WaitForExit(15000) Then
                        failures.Add($"{name}: schtasks timed out")
                        Continue For
                    End If
                    If p.ExitCode = 0 Then
                        actions.Add($"Removed scheduled task \{name}")
                    Else
                        Dim err = p.StandardError.ReadToEnd().Trim()
                        If err.IndexOf("Access is denied", StringComparison.OrdinalIgnoreCase) >= 0 OrElse
                           err.IndexOf("ERROR: The user", StringComparison.OrdinalIgnoreCase) >= 0 Then
                            adminNeeded = True
                        End If
                        failures.Add($"{name}: schtasks exit {p.ExitCode}: {err}")
                    End If
                End Using
            Catch ex As Exception
                failures.Add($"{name}: {ex.Message}")
            End Try
        Next
        Return BuildOutcome(actions, failures, adminNeeded)
    End Function

    Private Function FixCertificates(targets As String) As FixOutcome
        Dim actions As New List(Of String)
        Dim failures As New List(Of String)
        Dim adminNeeded As Boolean
        For Each atom In SplitFixTarget(targets)
            Dim parts = atom.Split("\"c)
            If parts.Length < 3 Then failures.Add($"malformed cert target: {atom}") : Continue For
            Dim locStr = parts(0)
            Dim nameStr = parts(1)
            Dim thumb = parts(parts.Length - 1)
            Dim loc As StoreLocation
            If Not [Enum].TryParse(Of StoreLocation)(locStr, True, loc) Then
                failures.Add($"unknown store location: {locStr}") : Continue For
            End If
            Try
                Using store As New X509Store(nameStr, loc)
                    store.Open(OpenFlags.ReadWrite)
                    Dim matches = store.Certificates.Find(X509FindType.FindByThumbprint, thumb, validOnly:=False)
                    If matches.Count = 0 Then
                        actions.Add($"Certificate {thumb} already removed from {locStr}\{nameStr}")
                    Else
                        For Each c As X509Certificate2 In matches
                            store.Remove(c)
                        Next
                        actions.Add($"Removed certificate {thumb} from {locStr}\{nameStr}")
                    End If
                End Using
            Catch ex As UnauthorizedAccessException
                adminNeeded = True
                failures.Add($"{locStr}\{nameStr}\{thumb}: access denied (writing LocalMachine stores needs admin)")
            Catch ex As Security.SecurityException
                adminNeeded = True
                failures.Add($"{locStr}\{nameStr}\{thumb}: {ex.Message}")
            Catch ex As Exception
                failures.Add($"{locStr}\{nameStr}\{thumb}: {ex.Message}")
            End Try
        Next
        Return BuildOutcome(actions, failures, adminNeeded)
    End Function

    Private Function BuildOutcome(actions As List(Of String), failures As List(Of String),
                                   adminNeeded As Boolean) As FixOutcome
        If actions.Count = 0 AndAlso failures.Count > 0 Then
            Return New FixOutcome With {.Success = False, .RequiresAdmin = adminNeeded,
                .Message = String.Join(vbCrLf, failures)}
        End If
        Dim msg As String = String.Join(vbCrLf, actions)
        If failures.Count > 0 Then
            msg &= vbCrLf & vbCrLf & "Some steps failed:" & vbCrLf & String.Join(vbCrLf, failures)
        End If
        Return New FixOutcome With {.Success = actions.Count > 0, .RequiresAdmin = adminNeeded, .Message = msg}
    End Function

End Module
