Option Strict On
Option Infer On

Imports System.IO
Imports System.Text.Json
Imports System.Text.Json.Serialization
Imports Microsoft.Win32

' Central settings store for ProcAnalyzer.
'
' Loads Includes\settings.json (beside the exe) with an optional overlay at
' %AppData%\ProcAnalyzer\settings.json — user overrides win. Both files are
' optional; every key inside them is optional. Missing / null / empty-string
' values fall back to the built-in defaults so the app runs identically
' without any settings file present.
'
' Path overrides that name a directory or file are only honored when that
' path actually exists on disk — a stale entry silently falls through to
' auto-discovery instead of breaking downstream lookups.
'
' Comments (// and /* */) are permitted in the JSON so the shipped template
' can explain each key inline.
Public Module AppSettings

    ' ── Data shape ─────────────────────────────────────────────────────────
    ' All properties nullable — missing keys stay Nothing, and the accessors
    ' below treat Nothing / empty / non-existent paths identically.
    Private Class SettingsData
        <JsonPropertyName("sdk_include_path")>
        Public Property SdkIncludePath As String

        <JsonPropertyName("sdk_ucrt_path")>
        Public Property SdkUcrtPath As String

        <JsonPropertyName("phnt_path")>
        Public Property PhntPath As String

        <JsonPropertyName("extra_header_dirs")>
        Public Property ExtraHeaderDirs As List(Of String)

        <JsonPropertyName("vswhere_path")>
        Public Property VsWherePath As String

        <JsonPropertyName("vs_install_path")>
        Public Property VsInstallPath As String

        <JsonPropertyName("msvc_toolset_path")>
        Public Property MsvcToolsetPath As String

        <JsonPropertyName("symbol_server_url")>
        Public Property SymbolServerUrl As String

        <JsonPropertyName("symbol_cache_path")>
        Public Property SymbolCachePath As String

        <JsonPropertyName("virustotal_api_base")>
        Public Property VirusTotalApiBase As String

        <JsonPropertyName("virustotal_gui_base")>
        Public Property VirusTotalGuiBase As String

        <JsonPropertyName("malware_bazaar_api")>
        Public Property MalwareBazaarApi As String

        <JsonPropertyName("ip_api_base")>
        Public Property IpApiBase As String

        <JsonPropertyName("mitre_technique_base")>
        Public Property MitreTechniqueBase As String

        ' Cap on strings PeInspector.ExtractStrings collects before stopping
        ' early.  Nullable so "key not set" is distinguishable from "set to 0"
        ' (which the caller treats as "no limit").
        <JsonPropertyName("max_strings")>
        Public Property MaxStrings As Integer?

        ' Port numbers the port scanner should SKIP banner-grabbing on.
        ' Services like HTTP(S), SMB, RDP, LDAP, Kerberos, WinRM etc. don't
        ' greet the client, so a banner read would just burn the full banner
        ' timeout per open port with nothing to show for it.  Null → defaults
        ' below; an explicit empty list → "always try the banner".
        <JsonPropertyName("portscan_no_banner_ports")>
        Public Property PortScanNoBannerPorts As List(Of Integer)

        ' Milliseconds the port scanner waits for a greeting banner on an
        ' open port before giving up.  Services that greet do so in under
        ' ~50ms; the default caps the wait low enough that a full non-greeter
        ' doesn't noticeably slow the scan.  Null → built-in default below.
        <JsonPropertyName("portscan_banner_timeout_ms")>
        Public Property PortScanBannerTimeoutMs As Integer?

        ' Seconds a row flipped red by the live poll stays in Dgv1 before it
        ' is removed.  Null → built-in default (30); 0 or negative → never
        ' trim (red rows stay until the next full Enum Procs rebuild).
        <JsonPropertyName("dead_process_retention_seconds")>
        Public Property DeadProcessRetentionSeconds As Integer?

        ' Seconds a newly appeared row stays tinted green before the
        ' highlight fades back to the grid default.  Null → built-in
        ' default (15); 0 or negative → never fade.
        <JsonPropertyName("new_process_highlight_seconds")>
        Public Property NewProcessHighlightSeconds As Integer?

        ' Memory budgets (in MB) for the in-memory event rings backing
        ' VirtualMode DGVs.  See AppUtils RingPolicy for which forms each
        ' category covers.  Null → built-in default; values outside the
        ' [MinRingBudgetMb, MaxRingBudgetMb] range are clamped at read
        ' time (the accessor logs the clamp, caller's cap is unchanged).
        ' Takes effect at next form open — already-open forms keep their
        ' current cap, since the ring is sized at form construction.
        <JsonPropertyName("live_ring_budget_mb")>
        Public Property LiveRingBudgetMb As Integer?

        <JsonPropertyName("forensic_ring_budget_mb")>
        Public Property ForensicRingBudgetMb As Integer?
    End Class

    Private Const DefaultSymbolServerUrl As String = "https://msdl.microsoft.com/download/symbols"
    Private Const DefaultVirusTotalApiBase As String = "https://www.virustotal.com/api/v3/files/"
    Private Const DefaultVirusTotalGuiBase As String = "https://www.virustotal.com/gui/file/"
    Private Const DefaultMalwareBazaarApi As String = "https://mb-api.abuse.ch/api/v1/"
    Private Const DefaultIpApiBase As String = "http://ip-api.com/json/"
    Private Const DefaultMitreTechniqueBase As String = "https://attack.mitre.org/techniques/"
    Private Const DefaultMaxStrings As Integer = 250000

    ' Default banner-grab timeout.  Real greeters respond in well under 50ms;
    ' the headroom here keeps the scan honest on a lossy link without wasting
    ' time on non-greeters.
    Private Const DefaultPortScanBannerTimeoutMs As Integer = 100
    Private Const DefaultDeadProcessRetentionSeconds As Integer = 30
    Private Const DefaultNewProcessHighlightSeconds As Integer = 15

    ' Ring-buffer memory budgets.  See AppUtils RingPolicy — these back
    ' AppUtils.LiveRingBudgetBytes and AppUtils.ForensicRingBudgetBytes.
    ' Defaults match what the hand-tuned per-form caps used to work out
    ' to: 16 MB for live-preview rings (packet / provider / delta / pktmon
    ' live), 64 MB for forensic rings (API trace, msg capture).
    Private Const DefaultLiveRingBudgetMb As Integer = 16
    Private Const DefaultForensicRingBudgetMb As Integer = 64

    ' Clamp bounds for the ring budgets.
    '   Min  4 MB — below this a scrollback ring is too shallow to be
    '               useful for any diagnostic workflow.
    '   Max 1024 MB — above this the DGV close-dispose lag we fixed in
    '               Hex/Disassembler/HexDiff comes back in a visible way,
    '               and the forensic budget is 2×-multiplied in ApiTrace
    '               so 1024 means ApiTrace sits on 2 GB.  Hard stop.
    Private Const MinRingBudgetMb As Integer = 4
    Private Const MaxRingBudgetMb As Integer = 1024

    ' Services at these ports do not send a greeting banner on connect, so
    ' the scanner would otherwise burn the full banner timeout per open port
    ' with nothing to show for it.  Users can override in settings.json.
    Private ReadOnly DefaultPortScanNoBannerPorts As Integer() = {
        53, 80, 88, 135, 139, 389, 443, 445, 464, 593, 636,
        3268, 3269, 3389, 5985, 5986,
        8000, 8008, 8080, 8081, 8088, 8443, 8888
    }

    ' ── Load-once state ────────────────────────────────────────────────────
    ' Populated on first access; guarded by the same double-check pattern
    ' EnsureCaches uses so cold callers pay one lock, everyone else runs lock-free.
    Private ReadOnly _lock As New Object()
    Private _loaded As Boolean = False
    Private _merged As SettingsData = New SettingsData()

    Private ReadOnly Property ExeDir As String
        Get
            Return Path.GetDirectoryName(System.Reflection.Assembly.GetEntryAssembly()?.Location)
        End Get
    End Property

    Private ReadOnly Property IncludesDir As String
        Get
            Dim d = ExeDir
            Return If(d Is Nothing, String.Empty, Path.Combine(d, "Includes"))
        End Get
    End Property

    ' Where the shipped template lives. Exposed so a "reveal config" UI
    ' affordance (future) can point the user at the right file.
    Public ReadOnly Property PrimarySettingsFilePath As String
        Get
            Dim inc = IncludesDir
            Return If(String.IsNullOrEmpty(inc), String.Empty, Path.Combine(inc, "settings.json"))
        End Get
    End Property

    ' Per-user overlay location — layered on top of the primary file so a
    ' per-user override can win against a machine-wide / shared install
    ' without having to edit the file next to the exe.
    Public ReadOnly Property UserOverlaySettingsFilePath As String
        Get
            Return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                                "ProcAnalyzer", "settings.json")
        End Get
    End Property

    Private Sub EnsureLoaded()
        If _loaded Then Return
        SyncLock _lock
            If _loaded Then Return

            Dim primary = TryLoadFile(PrimarySettingsFilePath)
            Dim overlay = TryLoadFile(UserOverlaySettingsFilePath)

            ' Overlay wins per key. Both may be Nothing.
            _merged = Merge(primary, overlay)
            _loaded = True
        End SyncLock
    End Sub

    ' Invalidate the load-once cache so the next accessor re-reads
    ' Includes\settings.json + the user overlay from disk.  Called by
    ' the settings editor after Save so an edit takes effect without an
    ' app restart.  Cheap — the actual work happens lazily on the next
    ' Get* call, not here.
    Public Sub Reload()
        SyncLock _lock
            _loaded = False
            _merged = New SettingsData()
        End SyncLock
    End Sub

    ' Returns the shipped default settings.json content (with all keys
    ' commented out) — useful for a "Restore Defaults" flow when the
    ' user has deleted or mangled the on-disk file.  The template is
    ' embedded in the assembly at build time so it's available even
    ' when nothing exists beside the exe.  Returns "" if the resource
    ' is somehow missing.
    Public Function LoadDefaultTemplate() As String
        Try
            Using stream = System.Reflection.Assembly.GetExecutingAssembly() _
                    .GetManifestResourceStream("ProcAnalyzer.DefaultSettings.json")
                If stream Is Nothing Then Return String.Empty
                Using reader As New StreamReader(stream, System.Text.Encoding.UTF8)
                    Return reader.ReadToEnd()
                End Using
            End Using
        Catch
            Return String.Empty
        End Try
    End Function

    Private Function TryLoadFile(path As String) As SettingsData
        Try
            If String.IsNullOrEmpty(path) OrElse Not File.Exists(path) Then Return Nothing
            Dim opts As New JsonSerializerOptions() With {
                .ReadCommentHandling = JsonCommentHandling.Skip,
                .AllowTrailingCommas = True,
                .PropertyNameCaseInsensitive = True
            }
            Return JsonSerializer.Deserialize(Of SettingsData)(File.ReadAllText(path), opts)
        Catch
            ' Malformed JSON must never break the app — a broken settings
            ' file falls through to defaults exactly like a missing one.
            Return Nothing
        End Try
    End Function

    Private Function Merge(base As SettingsData, overlay As SettingsData) As SettingsData
        Dim result As New SettingsData()
        If base IsNot Nothing Then
            result.SdkIncludePath = base.SdkIncludePath
            result.SdkUcrtPath = base.SdkUcrtPath
            result.PhntPath = base.PhntPath
            result.ExtraHeaderDirs = base.ExtraHeaderDirs
            result.VsWherePath = base.VsWherePath
            result.VsInstallPath = base.VsInstallPath
            result.MsvcToolsetPath = base.MsvcToolsetPath
            result.SymbolServerUrl = base.SymbolServerUrl
            result.SymbolCachePath = base.SymbolCachePath
            result.VirusTotalApiBase = base.VirusTotalApiBase
            result.VirusTotalGuiBase = base.VirusTotalGuiBase
            result.MalwareBazaarApi = base.MalwareBazaarApi
            result.IpApiBase = base.IpApiBase
            result.MitreTechniqueBase = base.MitreTechniqueBase
            result.MaxStrings = base.MaxStrings
            result.PortScanNoBannerPorts = base.PortScanNoBannerPorts
            result.PortScanBannerTimeoutMs = base.PortScanBannerTimeoutMs
            result.DeadProcessRetentionSeconds = base.DeadProcessRetentionSeconds
            result.NewProcessHighlightSeconds = base.NewProcessHighlightSeconds
            result.LiveRingBudgetMb = base.LiveRingBudgetMb
            result.ForensicRingBudgetMb = base.ForensicRingBudgetMb
        End If
        If overlay IsNot Nothing Then
            If Not String.IsNullOrWhiteSpace(overlay.SdkIncludePath) Then result.SdkIncludePath = overlay.SdkIncludePath
            If Not String.IsNullOrWhiteSpace(overlay.SdkUcrtPath) Then result.SdkUcrtPath = overlay.SdkUcrtPath
            If Not String.IsNullOrWhiteSpace(overlay.PhntPath) Then result.PhntPath = overlay.PhntPath
            If overlay.ExtraHeaderDirs IsNot Nothing AndAlso overlay.ExtraHeaderDirs.Count > 0 Then result.ExtraHeaderDirs = overlay.ExtraHeaderDirs
            If Not String.IsNullOrWhiteSpace(overlay.VsWherePath) Then result.VsWherePath = overlay.VsWherePath
            If Not String.IsNullOrWhiteSpace(overlay.VsInstallPath) Then result.VsInstallPath = overlay.VsInstallPath
            If Not String.IsNullOrWhiteSpace(overlay.MsvcToolsetPath) Then result.MsvcToolsetPath = overlay.MsvcToolsetPath
            ' SymbolServerUrl deliberately allows explicit empty string ("") through:
            ' users setting it to "" want offline mode (no upstream), which is different
            ' from "unset → use default".
            If overlay.SymbolServerUrl IsNot Nothing Then result.SymbolServerUrl = overlay.SymbolServerUrl
            If Not String.IsNullOrWhiteSpace(overlay.SymbolCachePath) Then result.SymbolCachePath = overlay.SymbolCachePath
            ' Endpoint URLs deliberately allow explicit empty string ("") through the
            ' same way SymbolServerUrl does: "" means "disable this feature", which is
            ' different from "unset → use default".
            If overlay.VirusTotalApiBase IsNot Nothing Then result.VirusTotalApiBase = overlay.VirusTotalApiBase
            If overlay.VirusTotalGuiBase IsNot Nothing Then result.VirusTotalGuiBase = overlay.VirusTotalGuiBase
            If overlay.MalwareBazaarApi IsNot Nothing Then result.MalwareBazaarApi = overlay.MalwareBazaarApi
            If overlay.IpApiBase IsNot Nothing Then result.IpApiBase = overlay.IpApiBase
            If overlay.MitreTechniqueBase IsNot Nothing Then result.MitreTechniqueBase = overlay.MitreTechniqueBase
            ' 0 and negative are legitimate values ("no limit"), so the test
            ' is HasValue rather than a positive-threshold check.
            If overlay.MaxStrings.HasValue Then result.MaxStrings = overlay.MaxStrings
            ' An explicit empty list in the overlay DOES win — the user who
            ' wrote "[]" wants banner-grab attempted on every port.  Only a
            ' missing / null key falls through to the base/default.
            If overlay.PortScanNoBannerPorts IsNot Nothing Then result.PortScanNoBannerPorts = overlay.PortScanNoBannerPorts
            If overlay.PortScanBannerTimeoutMs.HasValue Then result.PortScanBannerTimeoutMs = overlay.PortScanBannerTimeoutMs
            ' 0 and negative are legitimate ("never trim" / "never fade"), so
            ' HasValue is the gate rather than a positive-threshold check.
            If overlay.DeadProcessRetentionSeconds.HasValue Then result.DeadProcessRetentionSeconds = overlay.DeadProcessRetentionSeconds
            If overlay.NewProcessHighlightSeconds.HasValue Then result.NewProcessHighlightSeconds = overlay.NewProcessHighlightSeconds
            If overlay.LiveRingBudgetMb.HasValue Then result.LiveRingBudgetMb = overlay.LiveRingBudgetMb
            If overlay.ForensicRingBudgetMb.HasValue Then result.ForensicRingBudgetMb = overlay.ForensicRingBudgetMb
        End If
        Return result
    End Function

    ' ── Accessors ──────────────────────────────────────────────────────────
    ' Each returns the effective value after applying overrides + fallbacks.
    ' Callers should treat "" / Nothing as "use the built-in auto-discovery"
    ' — the accessors marked "Override" return an empty string when the user
    ' didn't set one (or set one that doesn't exist), so the existing
    ' auto-discovery keeps running unchanged.

    Public ReadOnly Property SdkIncludeOverride As String
        Get
            EnsureLoaded()
            Return ValidatedDir(_merged.SdkIncludePath)
        End Get
    End Property

    Public ReadOnly Property SdkUcrtOverride As String
        Get
            EnsureLoaded()
            Return ValidatedDir(_merged.SdkUcrtPath)
        End Get
    End Property

    Public ReadOnly Property PhntOverride As String
        Get
            EnsureLoaded()
            Return ValidatedDir(_merged.PhntPath)
        End Get
    End Property

    Public Function GetExtraHeaderDirs() As List(Of String)
        EnsureLoaded()
        Dim result As New List(Of String)
        If _merged.ExtraHeaderDirs Is Nothing Then Return result
        For Each raw In _merged.ExtraHeaderDirs
            If String.IsNullOrWhiteSpace(raw) Then Continue For
            Dim trimmed = raw.Trim()
            If Not Directory.Exists(trimmed) Then Continue For
            If result.Any(Function(r) r.Equals(trimmed, StringComparison.OrdinalIgnoreCase)) Then Continue For
            result.Add(trimmed)
        Next
        Return result
    End Function

    Public ReadOnly Property VsWhereOverride As String
        Get
            EnsureLoaded()
            Return ValidatedFile(_merged.VsWherePath)
        End Get
    End Property

    Public ReadOnly Property VsInstallOverride As String
        Get
            EnsureLoaded()
            Return ValidatedDir(_merged.VsInstallPath)
        End Get
    End Property

    Public ReadOnly Property MsvcToolsetOverride As String
        Get
            EnsureLoaded()
            Return ValidatedDir(_merged.MsvcToolsetPath)
        End Get
    End Property

    ' Symbol server URL used to build the srv*<cache>*<url> DbgHelp path.
    ' Returns the Microsoft default when not set. An explicit empty string
    ' means "offline / no upstream" — callers should skip the *<url> suffix
    ' in that case, producing a cache-only srv path.
    Public ReadOnly Property SymbolServerUrl As String
        Get
            EnsureLoaded()
            If _merged.SymbolServerUrl Is Nothing Then Return DefaultSymbolServerUrl
            Return _merged.SymbolServerUrl
        End Get
    End Property

    ' Effective on-disk PDB cache path.  Defaults to
    ' %AppData%\ProcAnalyzer\symbols — a per-user location that is always
    ' writable regardless of where the exe is installed.  The old default
    ' (<exe>\Includes\symbols) is silently unwritable on any Program Files
    ' install, and symsrv fails quietly in that case: SymFromNameW then
    ' returns ERROR_MOD_NOT_FOUND for every symbol because the PDB was
    ' never cached.  An explicit `symbol_cache_path` in settings.json still
    ' wins over this default so an operator with a shared symbol share can
    ' point at it.
    Public ReadOnly Property SymbolCachePath As String
        Get
            EnsureLoaded()
            If Not String.IsNullOrWhiteSpace(_merged.SymbolCachePath) Then
                Return _merged.SymbolCachePath.Trim()
            End If
            Dim appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
            If String.IsNullOrEmpty(appData) Then Return String.Empty
            Return Path.Combine(appData, "ProcAnalyzer", "symbols")
        End Get
    End Property

    ' Endpoint URLs used by scanners / lookups. Same tri-state semantics as
    ' SymbolServerUrl: missing/null → built-in default; explicit "" → feature
    ' disabled (callers short-circuit); any other value → verbatim override.
    ' Trailing slash is expected on the "base" URLs — callers concatenate the
    ' per-request path onto them directly.
    Public ReadOnly Property VirusTotalApiBase As String
        Get
            EnsureLoaded()
            If _merged.VirusTotalApiBase Is Nothing Then Return DefaultVirusTotalApiBase
            Return _merged.VirusTotalApiBase
        End Get
    End Property

    Public ReadOnly Property VirusTotalGuiBase As String
        Get
            EnsureLoaded()
            If _merged.VirusTotalGuiBase Is Nothing Then Return DefaultVirusTotalGuiBase
            Return _merged.VirusTotalGuiBase
        End Get
    End Property

    Public ReadOnly Property MalwareBazaarApi As String
        Get
            EnsureLoaded()
            If _merged.MalwareBazaarApi Is Nothing Then Return DefaultMalwareBazaarApi
            Return _merged.MalwareBazaarApi
        End Get
    End Property

    Public ReadOnly Property IpApiBase As String
        Get
            EnsureLoaded()
            If _merged.IpApiBase Is Nothing Then Return DefaultIpApiBase
            Return _merged.IpApiBase
        End Get
    End Property

    Public ReadOnly Property MitreTechniqueBase As String
        Get
            EnsureLoaded()
            If _merged.MitreTechniqueBase Is Nothing Then Return DefaultMitreTechniqueBase
            Return _merged.MitreTechniqueBase
        End Get
    End Property

    ' Cap on strings PeInspector.ExtractStrings collects before stopping
    ' early.  Missing/null → built-in default (250 000).  0 or negative in
    ' the settings file is passed through verbatim and interpreted by the
    ' extractor as "no limit".  Any positive value overrides the default
    ' and is used as-is.
    Public ReadOnly Property MaxStrings As Integer
        Get
            EnsureLoaded()
            If _merged.MaxStrings.HasValue Then Return _merged.MaxStrings.Value
            Return DefaultMaxStrings
        End Get
    End Property

    ' Set of port numbers the port scanner should NOT banner-grab on.
    ' Missing / null key → built-in defaults (common non-greeting services).
    ' Explicit empty list → never skip (try the banner on every open port).
    ' A HashSet is returned for O(1) lookup during the scan hot path.
    Public Function GetPortScanNoBannerPorts() As HashSet(Of Integer)
        EnsureLoaded()
        Dim set_ As New HashSet(Of Integer)()
        Dim src As IEnumerable(Of Integer) = If(_merged.PortScanNoBannerPorts, DirectCast(DefaultPortScanNoBannerPorts, IEnumerable(Of Integer)))
        For Each p In src
            If p > 0 AndAlso p <= 65535 Then set_.Add(p)
        Next
        Return set_
    End Function

    ' Milliseconds the port scanner waits for a greeting banner on an open
    ' port.  Missing / null / non-positive key → built-in default (100ms).
    Public ReadOnly Property PortScanBannerTimeoutMs As Integer
        Get
            EnsureLoaded()
            If _merged.PortScanBannerTimeoutMs.HasValue AndAlso _merged.PortScanBannerTimeoutMs.Value > 0 Then
                Return _merged.PortScanBannerTimeoutMs.Value
            End If
            Return DefaultPortScanBannerTimeoutMs
        End Get
    End Property

    ' Seconds a red (dead) row lives in the live-poll view before being
    ' removed from Dgv1.  Missing / null → built-in default (30).  0 or
    ' negative → never trim (red rows linger until the next full rebuild).
    Public ReadOnly Property DeadProcessRetentionSeconds As Integer
        Get
            EnsureLoaded()
            If _merged.DeadProcessRetentionSeconds.HasValue Then Return _merged.DeadProcessRetentionSeconds.Value
            Return DefaultDeadProcessRetentionSeconds
        End Get
    End Property

    ' Seconds a green (newly appeared) row stays tinted before fading back
    ' to the grid default.  Missing / null → built-in default (15).  0 or
    ' negative → never fade.
    Public ReadOnly Property NewProcessHighlightSeconds As Integer
        Get
            EnsureLoaded()
            If _merged.NewProcessHighlightSeconds.HasValue Then Return _merged.NewProcessHighlightSeconds.Value
            Return DefaultNewProcessHighlightSeconds
        End Get
    End Property

    ' Returns a ring-budget value in BYTES, clamped to [Min, Max] MB.
    ' Shared by the two ring-budget accessors below so clamp + logging
    ' lives in one place.  tagForLog identifies which budget is being
    ' read, so a clamp message in the log is useful.
    Private Function ResolveRingBudgetBytes(raw As Integer?, defaultMb As Integer, tagForLog As String) As Long
        Dim mb As Integer = If(raw.HasValue, raw.Value, defaultMb)
        If mb < MinRingBudgetMb Then
            Log("Settings", $"{tagForLog} ({mb} MB) is below the minimum {MinRingBudgetMb} MB — clamping.")
            mb = MinRingBudgetMb
        ElseIf mb > MaxRingBudgetMb Then
            Log("Settings", $"{tagForLog} ({mb} MB) is above the maximum {MaxRingBudgetMb} MB — clamping. Larger budgets reintroduce close-dispose lag on big captures.")
            mb = MaxRingBudgetMb
        End If
        Return CLng(mb) * 1024L * 1024L
    End Function

    ' Live-ring memory budget in BYTES.  Backs AppUtils.LiveRingBudgetBytes;
    ' size for EtwPacketCapture / EtwProviderExplorer / DeltaTracker /
    ' PktMonCapture derives from this via AppUtils.CapFromBudget.
    Public ReadOnly Property LiveRingBudgetBytes As Long
        Get
            EnsureLoaded()
            Return ResolveRingBudgetBytes(_merged.LiveRingBudgetMb, DefaultLiveRingBudgetMb, "live_ring_budget_mb")
        End Get
    End Property

    ' Forensic-ring memory budget in BYTES.  Backs AppUtils.ForensicRingBudgetBytes;
    ' size for MsgCapture derives directly, and ApiTrace derives from 2× this.
    Public ReadOnly Property ForensicRingBudgetBytes As Long
        Get
            EnsureLoaded()
            Return ResolveRingBudgetBytes(_merged.ForensicRingBudgetMb, DefaultForensicRingBudgetMb, "forensic_ring_budget_mb")
        End Get
    End Property

    ' Builds the DbgHelp symbol path string (srv*<cache>[*<url>]).
    ' Consolidates the 4 places SymbolResolver used to hand-format this.
    Public Function BuildSymPath(cachePath As String) As String
        Dim url = SymbolServerUrl
        If String.IsNullOrEmpty(url) Then
            ' Offline mode — cache-only, no downstream fetch.
            Return $"srv*{cachePath}"
        End If
        Return $"srv*{cachePath}*{url}"
    End Function

    ' ── Registry helper (SDK) ──────────────────────────────────────────────
    ' HKLM\SOFTWARE\Microsoft\Windows Kits\Installed Roots\KitsRoot10 is the
    ' authoritative Windows 10/11 SDK install root the SDK installer writes.
    ' Reads on the 64-bit view first, then 32-bit as a fallback so we work
    ' regardless of process bitness. Returns Nothing on any failure.
    Public Function GetKitsRoot10FromRegistry() As String
        For Each view In {RegistryView.Registry64, RegistryView.Registry32}
            Try
                Using base = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view)
                    Using key = base.OpenSubKey("SOFTWARE\Microsoft\Windows Kits\Installed Roots")
                        If key Is Nothing Then Continue For
                        Dim v = TryCast(key.GetValue("KitsRoot10"), String)
                        If Not String.IsNullOrWhiteSpace(v) AndAlso Directory.Exists(v) Then Return v
                    End Using
                End Using
            Catch
                ' Registry access can fail on locked-down systems — treat as "not present".
            End Try
        Next
        Return Nothing
    End Function

    ' ── Path validators ────────────────────────────────────────────────────

    Private Function ValidatedDir(raw As String) As String
        If String.IsNullOrWhiteSpace(raw) Then Return String.Empty
        Dim trimmed = raw.Trim()
        If Directory.Exists(trimmed) Then Return trimmed
        Return String.Empty
    End Function

    Private Function ValidatedFile(raw As String) As String
        If String.IsNullOrWhiteSpace(raw) Then Return String.Empty
        Dim trimmed = raw.Trim()
        If File.Exists(trimmed) Then Return trimmed
        Return String.Empty
    End Function

End Module
