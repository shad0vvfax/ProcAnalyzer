Option Strict On
Option Infer On

Imports System.IO
Imports System.Text.Json
Imports System.Text.Json.Serialization
Imports System.Threading

' UUID → friendly-name database for the RPC viewer.  Two-file overlay,
' matching AppSettings.vb's convention:
'
'   Shipped baseline (optional):  <exe>\Includes\rpc-uuids.json
'   User overlay (writable):      %AppData%\ProcAnalyzer\rpc-uuids.json
'
' Load merges the two with user-overlay winning.  Save writes ONLY the user
' overlay, so the shipped baseline stays pristine and updates are portable
' across install locations.  A missing baseline or overlay is fine — the
' viewer starts empty and the "Import mapper annotations" affordance is how
' the user builds it out.  The whole point of an external file is that the
' Windows build ships new interfaces every couple of months and the app
' doesn't need to rebuild to learn them.
'
' Schema is a flat array so it stays trivial to hand-edit and diff:
'
'   {
'     "schemaVersion": 1,
'     "windowsBuild": "10.0.26200",
'     "generatedAt": "2026-09-05T15:00:00Z",
'     "entries": [
'       { "uuid": "…", "name": "AppInfoService", "source": "epmapper", "notes": "" },
'       …
'     ]
'   }
Public Module RpcWellKnownUuids

    Public Const CurrentSchemaVersion As Integer = 1

    ' Source strings — free-form, but keep the vocabulary small so the UI
    ' can style / sort by them if that ever becomes useful.
    Public Const SourceManual As String = "manual"
    Public Const SourceMapper As String = "epmapper"
    Public Const SourceShipped As String = "shipped"
    Public Const SourceBuiltIn As String = "built-in"

    ' Built-in lookup for the ~30 UUIDs the walker will bump into
    ' constantly: base COM IIDs (IUnknown / IClassFactory / IMarshal etc.),
    ' the OLE/COM+ activation set (IRemUnknown, IObjectExporter, IRundown),
    ' the well-known RPC DCE UUIDs (management IF, mapper), and a handful of
    ' widely-registered service interfaces that keep showing up in ThreadListHead
    ' output.  User overlay entries always win; this table just avoids
    ' shipping empty on a fresh install.
    Private ReadOnly _builtIn As Dictionary(Of Guid, String) = BuildBuiltInDb()

    Private Function BuildBuiltInDb() As Dictionary(Of Guid, String)
        Dim d As New Dictionary(Of Guid, String)()
        Dim add = Sub(uuid As String, name As String)
                      Dim g As Guid
                      If Guid.TryParse(uuid, g) Then d(g) = name
                  End Sub

        ' Base COM interfaces in the C000-…-46 family (system-registered
        ' since NT 3.5; MSDN "Well-known IIDs").
        add("00000000-0000-0000-C000-000000000046", "IUnknown")
        add("00000001-0000-0000-C000-000000000046", "IClassFactory")
        add("00000002-0000-0000-C000-000000000046", "IMalloc")
        add("00000003-0000-0000-C000-000000000046", "IMarshal")
        add("00000006-0000-0000-C000-000000000046", "IMallocSpy")
        add("00000007-0000-0000-C000-000000000046", "IStdMarshalInfo")
        add("00000009-0000-0000-C000-000000000046", "IExternalConnection")
        add("0000000C-0000-0000-C000-000000000046", "IStream")
        add("0000000D-0000-0000-C000-000000000046", "IEnumSTATSTG")
        add("0000000E-0000-0000-C000-000000000046", "IStorage")
        add("00000010-0000-0000-C000-000000000046", "IBindCtx")
        add("00000012-0000-0000-C000-000000000046", "IRunningObjectTable")
        add("00000018-0000-0000-C000-000000000046", "IEnumUnknown")
        add("0000001B-0000-0000-C000-000000000046", "IMonikerProxy")
        add("00000100-0000-0000-C000-000000000046", "IEnumString")
        add("00000102-0000-0000-C000-000000000046", "ILockBytes")
        add("00000103-0000-0000-C000-000000000046", "IEnumFORMATETC")
        add("00000104-0000-0000-C000-000000000046", "IEnumSTATDATA")
        add("00000105-0000-0000-C000-000000000046", "IRootStorage")
        add("00000106-0000-0000-C000-000000000046", "IAdviseSink")
        add("00000109-0000-0000-C000-000000000046", "IPersistStream")
        add("00000112-0000-0000-C000-000000000046", "IOleObject")
        add("0000011E-0000-0000-C000-000000000046", "IDataObject")

        ' OLE / COM+ activation + remoting core (ole32 / combase private,
        ' surfaces constantly in ObjectTable and per-thread contexts).
        add("00000131-0000-0000-C000-000000000046", "IRemUnknown")
        add("00000134-0000-0000-C000-000000000046", "IRundown")
        add("00000136-0000-0000-C000-000000000046", "IObjectExporter")
        add("00000143-0000-0000-C000-000000000046", "IRemUnknown2")
        add("00000144-0000-0000-C000-000000000046", "IOrCallback")

        ' DCE RPC well-knowns.
        add("AFA8BD80-7D8A-11C9-BEF4-08002B102989", "DCE RPC management IF (ep resolution)")
        add("E1AF8308-5D1F-11C9-91A4-08002B14A0FA", "DCE RPC epmapper IF (IEpMapper)")
        add("8A885D04-1CEB-11C9-9FE8-08002B104860", "DCE RPC transfer syntax (NDR 2.0)")
        add("71710533-BEBA-4937-8319-B5DBEF9CCC36", "NDR64 transfer syntax")

        ' Widely-registered per-service IFs that appear in ThreadListHead.
        add("E60C73E6-88F9-11CF-9AF1-0020AF6E72F4", "IRundown (activation callback)")

        ' Extended OLE / COM base interfaces (000001XX-0000-0000-C000-000000000046 family)
        ' from unknwn.h / objidl.h / oleidl.h.  Common in DCOM traffic; the
        ' 0x100–0x14F block is the marshaling / channel / advise-sink core.
        add("0000010B-0000-0000-C000-000000000046", "IPersistFile")
        add("0000010C-0000-0000-C000-000000000046", "IPersist")
        add("0000010D-0000-0000-C000-000000000046", "IViewObject")
        add("00000110-0000-0000-C000-000000000046", "IParseDisplayName")
        add("00000111-0000-0000-C000-000000000046", "IOleContainer")
        add("00000112-0000-0000-C000-000000000046", "IOleClientSite")
        add("00000113-0000-0000-C000-000000000046", "IOleInPlaceUIWindow")
        add("00000114-0000-0000-C000-000000000046", "IOleInPlaceObject")
        add("00000115-0000-0000-C000-000000000046", "IOleInPlaceSite")
        add("00000116-0000-0000-C000-000000000046", "IOleInPlaceFrame")
        add("00000117-0000-0000-C000-000000000046", "IOleInPlaceActiveObject")
        add("00000118-0000-0000-C000-000000000046", "IOleClientSite")
        add("00000119-0000-0000-C000-000000000046", "IOleInPlaceSite")
        add("0000011E-0000-0000-C000-000000000046", "IViewObject2")
        add("0000011F-0000-0000-C000-000000000046", "IAdviseSink2")
        add("00000121-0000-0000-C000-000000000046", "IDropSource")
        add("00000122-0000-0000-C000-000000000046", "IDropTarget")
        add("00000126-0000-0000-C000-000000000046", "IRpcChannelBuffer")
        add("00000127-0000-0000-C000-000000000046", "IRpcProxyBuffer")
        add("00000128-0000-0000-C000-000000000046", "IRpcStubBuffer")
        add("00000129-0000-0000-C000-000000000046", "IPSFactoryBuffer")
        add("0000012A-0000-0000-C000-000000000046", "IChannelHook")
        add("0000012B-0000-0000-C000-000000000046", "IClientSecurity")
        add("0000012C-0000-0000-C000-000000000046", "IServerSecurity")
        add("00000140-0000-0000-C000-000000000046", "IRpcChannelBuffer2")
        add("00000142-0000-0000-C000-000000000046", "IObjectContext")
        add("00000145-0000-0000-C000-000000000046", "IComThreadingInfo")

        ' DCOM activation surface (combase / rpcss).  Public interface IDs
        ' documented in MS-DCOM protocol spec.
        add("000001A0-0000-0000-C000-000000000046", "ISystemActivator")
        add("4D9F4AB8-7D1C-11CF-861E-0020AF6E7C57", "IActivation")
        add("000001B8-0000-0000-C000-000000000046", "ISCMActivator")
        add("000001A2-0000-0000-C000-000000000046", "IRemoteSCMActivator")
        add("894DE0C0-0D55-11D3-A322-00C04FA321A1", "IInitializeSpy")

        ' Windows RPC / DCE-registered services (public protocol IDs from
        ' Microsoft Open Specifications — MS-LSAD, MS-SAMR, MS-RPRN, etc.).
        ' Same on every install.
        add("12345778-1234-ABCD-EF00-0123456789AB", "LSARPC (MS-LSAD)")
        add("12345778-1234-ABCD-EF00-0123456789AC", "SAMR (MS-SAMR)")
        add("12345678-1234-ABCD-EF00-0123456789AB", "SPOOLSS (MS-RPRN)")
        add("4B324FC8-1670-01D3-1278-5A47BF6EE188", "SRVSVC (MS-SRVS)")
        add("6BFFD098-A112-3610-9833-46C3F87E345A", "WKSSVC (MS-WKST)")
        add("338CD001-2244-31F1-AAAA-900038001003", "WINREG (MS-RRP)")
        add("367ABB81-9844-35F1-AD32-98F038001003", "SVCCTL (MS-SCMR)")
        add("82273FDC-E32A-18C3-3F78-827929DC23EA", "EVENTLOG (MS-EVEN)")
        add("F6BEAFF7-1E19-4FBB-9F8F-B89E2018337C", "EventLog6 (MS-EVEN6)")
        add("6099FC12-3EEC-4828-B014-F332F8E7B79E", "TaskScheduler (MS-TSCH)")
        add("86D35949-83C9-4044-B424-DB363231FD0C", "TaskScheduler v2 (MS-TSCH)")
        add("378E52B0-C0A9-11CF-822D-00AA0051E40F", "TaskScheduler legacy (ITaskScheduler)")
        add("50ABC2A4-574D-40B3-9D66-EE4FD5FBA076", "DNSSRV (MS-DNSP)")
        add("E1AF8308-5D1F-11C9-91A4-08002B12A5D3", "atsvc (MS-TSCH — legacy)")
        add("00000000-0000-0000-0000-000000000000", "(NULL UUID)")

        ' WMI (winmgmt) COM interfaces.
        add("9556DC99-828C-11CF-A37E-00AA003240C7", "IWbemServices")
        add("DC12A681-737F-11CF-884D-00AA004B2E24", "IWbemClassObject")
        add("7C857801-7381-11CF-884D-00AA004B2E24", "IWbemObjectSink")
        add("027947E1-D731-11CE-A357-000000000001", "IEnumWbemClassObject")

        Return d
    End Function

    Public Class UuidEntry
        <JsonPropertyName("uuid")>
        Public Property Uuid As String

        <JsonPropertyName("name")>
        Public Property Name As String

        <JsonPropertyName("source")>
        Public Property Source As String

        <JsonPropertyName("notes")>
        Public Property Notes As String
    End Class

    Private Class DbFile
        <JsonPropertyName("schemaVersion")>
        Public Property SchemaVersion As Integer

        <JsonPropertyName("windowsBuild")>
        Public Property WindowsBuild As String

        <JsonPropertyName("generatedAt")>
        Public Property GeneratedAt As String

        <JsonPropertyName("entries")>
        Public Property Entries As List(Of UuidEntry)
    End Class

    ' ── Paths ────────────────────────────────────────────────────────────
    Private ReadOnly Property ExeDir As String
        Get
            Return Path.GetDirectoryName(Reflection.Assembly.GetEntryAssembly()?.Location)
        End Get
    End Property

    Public ReadOnly Property ShippedPath As String
        Get
            Dim d = ExeDir
            If String.IsNullOrEmpty(d) Then Return String.Empty
            Return Path.Combine(d, "Includes", "rpc-uuids.json")
        End Get
    End Property

    Public ReadOnly Property UserOverlayPath As String
        Get
            Dim appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
            If String.IsNullOrEmpty(appData) Then Return String.Empty
            Return Path.Combine(appData, "ProcAnalyzer", "rpc-uuids.json")
        End Get
    End Property

    ' ── In-memory state ─────────────────────────────────────────────────
    Private ReadOnly _lock As New Object()
    Private _loaded As Boolean = False
    ' Merged view keyed by Guid; user overlay entries have overwritten shipped
    ' ones during load.  All public reads snapshot through _lock.
    Private _entries As New Dictionary(Of Guid, UuidEntry)()

    ' Serializer options reused by both read and write.  ReadCommentHandling
    ' matches AppSettings so a hand-edited baseline can carry comments.
    Private ReadOnly _readOpts As New JsonSerializerOptions() With {
        .ReadCommentHandling = JsonCommentHandling.Skip,
        .AllowTrailingCommas = True,
        .PropertyNameCaseInsensitive = True
    }
    Private ReadOnly _writeOpts As New JsonSerializerOptions() With {
        .WriteIndented = True
    }

    ' ── Public API ──────────────────────────────────────────────────────

    ' Force a re-read.  Cheap enough (JSON files usually a few tens of KB)
    ' that the viewer calls it after Save so the merge is always fresh.
    Public Sub Reload()
        SyncLock _lock
            _loaded = False
            _entries.Clear()
            EnsureLoadedLocked()
        End SyncLock
    End Sub

    Public Function Lookup(uuid As Guid) As String
        Dim e = GetEntry(uuid)
        If e IsNot Nothing Then Return If(e.Name, String.Empty)
        ' User DB miss — fall back to the built-in table so a fresh install
        ' already recognises the base COM interfaces / DCE UUIDs.
        Dim builtIn As String = Nothing
        If _builtIn.TryGetValue(uuid, builtIn) Then Return builtIn
        Return String.Empty
    End Function

    ' Same fallback semantics as Lookup but returns the source too so callers
    ' can badge "manual" vs "built-in" in the UI.
    Public Function LookupWithSource(uuid As Guid) As (Name As String, Source As String)
        Dim e = GetEntry(uuid)
        If e IsNot Nothing AndAlso Not String.IsNullOrEmpty(e.Name) Then
            Return (e.Name, If(e.Source, SourceManual))
        End If
        Dim builtIn As String = Nothing
        If _builtIn.TryGetValue(uuid, builtIn) Then Return (builtIn, SourceBuiltIn)
        Return (String.Empty, String.Empty)
    End Function

    Public Function GetEntry(uuid As Guid) As UuidEntry
        SyncLock _lock
            EnsureLoadedLocked()
            Dim v As UuidEntry = Nothing
            _entries.TryGetValue(uuid, v)
            Return v
        End SyncLock
    End Function

    Public Function All() As List(Of UuidEntry)
        SyncLock _lock
            EnsureLoadedLocked()
            Return _entries.Values.ToList()
        End SyncLock
    End Function

    ' Insert-or-update a single entry, then persist the whole user overlay.
    ' name/notes may be Nothing — omitted fields keep whatever the merged view
    ' had before.  Source can only escalate the trust of an existing entry
    ' (shipped < epmapper < manual) so a bulk mapper import never clobbers a
    ' hand-authored name.
    Public Sub Upsert(uuid As Guid, name As String, source As String, notes As String)
        SyncLock _lock
            EnsureLoadedLocked()

            Dim existing As UuidEntry = Nothing
            _entries.TryGetValue(uuid, existing)

            If existing IsNot Nothing AndAlso Not SourceCanOverride(source, existing.Source) Then
                ' Lower-trust source is only allowed to fill in blanks the
                ' higher-trust entry left empty (e.g., notes).
                If String.IsNullOrWhiteSpace(existing.Notes) AndAlso Not String.IsNullOrWhiteSpace(notes) Then
                    existing.Notes = notes
                    SaveLocked()
                End If
                Return
            End If

            Dim upd = If(existing, New UuidEntry() With {.Uuid = uuid.ToString("D").ToLowerInvariant()})
            If name IsNot Nothing Then upd.Name = name
            If notes IsNot Nothing Then upd.Notes = notes
            If Not String.IsNullOrEmpty(source) Then upd.Source = source
            _entries(uuid) = upd

            SaveLocked()
        End SyncLock
    End Sub

    ' Bulk import from the endpoint mapper output.  Every entry whose
    ' Annotation is non-empty and whose UUID isn't already known at a higher
    ' trust level (manual > epmapper) is added or refreshed with source
    ' "epmapper".  Returns the number of entries added or updated.
    Public Function ImportFromMapper(mapperEntries As IEnumerable(Of RpcEnumerator.RpcEndpointEntry)) As Integer
        If mapperEntries Is Nothing Then Return 0

        Dim changed As Integer = 0
        SyncLock _lock
            EnsureLoadedLocked()

            For Each me_ In mapperEntries
                If me_.InterfaceUuid = Guid.Empty Then Continue For
                Dim annot = If(me_.Annotation, "").Trim()
                If String.IsNullOrEmpty(annot) Then Continue For

                Dim existing As UuidEntry = Nothing
                _entries.TryGetValue(me_.InterfaceUuid, existing)
                If existing Is Nothing Then
                    _entries(me_.InterfaceUuid) = New UuidEntry() With {
                        .Uuid = me_.InterfaceUuid.ToString("D").ToLowerInvariant(),
                        .Name = annot,
                        .Source = SourceMapper,
                        .Notes = String.Empty
                    }
                    changed += 1
                ElseIf SourceCanOverride(SourceMapper, existing.Source) AndAlso
                       Not String.Equals(existing.Name, annot, StringComparison.Ordinal) Then
                    existing.Name = annot
                    existing.Source = SourceMapper
                    changed += 1
                End If
            Next

            If changed > 0 Then SaveLocked()
        End SyncLock
        Return changed
    End Function

    ' Explicit save entrypoint for callers that mutated entries returned
    ' from All() and want the file rewritten.  Reload() is usually preferable.
    Public Sub Save()
        SyncLock _lock
            EnsureLoadedLocked()
            SaveLocked()
        End SyncLock
    End Sub

    ' ── Internals ───────────────────────────────────────────────────────

    ' Trust ordering: manual > epmapper > shipped > (unknown/empty).  A
    ' write with `newSource` may overwrite an existing entry only if it is
    ' at the same level or higher.
    Private Function SourceTrust(source As String) As Integer
        If String.IsNullOrEmpty(source) Then Return 0
        Select Case source
            Case SourceManual : Return 3
            Case SourceMapper : Return 2
            Case SourceShipped : Return 1
            Case Else : Return 0
        End Select
    End Function

    Private Function SourceCanOverride(newSource As String, existingSource As String) As Boolean
        Return SourceTrust(newSource) >= SourceTrust(existingSource)
    End Function

    Private Sub EnsureLoadedLocked()
        If _loaded Then Return
        _loaded = True

        ' Shipped baseline first — it seeds the map with the lowest-trust
        ' source.  Then user overlay overwrites where it has entries.
        LoadFileInto(ShippedPath, SourceShipped)
        LoadFileInto(UserOverlayPath, Nothing) ' preserve whatever source the overlay recorded
    End Sub

    Private Sub LoadFileInto(path As String, sourceOverride As String)
        If String.IsNullOrEmpty(path) OrElse Not File.Exists(path) Then Return
        Try
            Dim db = JsonSerializer.Deserialize(Of DbFile)(File.ReadAllText(path), _readOpts)
            If db Is Nothing OrElse db.Entries Is Nothing Then Return
            For Each e In db.Entries
                If e Is Nothing OrElse String.IsNullOrWhiteSpace(e.Uuid) Then Continue For
                Dim g As Guid
                If Not Guid.TryParse(e.Uuid, g) Then Continue For
                e.Uuid = g.ToString("D").ToLowerInvariant()
                If sourceOverride IsNot Nothing AndAlso String.IsNullOrEmpty(e.Source) Then
                    e.Source = sourceOverride
                End If
                _entries(g) = e
            Next
        Catch ex As Exception
            AppUtils.Log("Rpc", $"Failed to load UUID database '{path}': {ex.Message}")
        End Try
    End Sub

    ' Writes the merged in-memory view to the user overlay only.  Shipped
    ' entries land there too — that's fine, they cost a few bytes each and
    ' it keeps the overlay self-contained across install moves.
    Private Sub SaveLocked()
        Dim overlayPath = UserOverlayPath
        If String.IsNullOrEmpty(overlayPath) Then Return
        Try
            Directory.CreateDirectory(Path.GetDirectoryName(overlayPath))
            Dim db As New DbFile() With {
                .SchemaVersion = CurrentSchemaVersion,
                .WindowsBuild = Environment.OSVersion.Version.ToString(),
                .GeneratedAt = DateTime.UtcNow.ToString("o"),
                .Entries = _entries.Values _
                    .OrderBy(Function(x) If(x.Name, ""), StringComparer.OrdinalIgnoreCase) _
                    .ThenBy(Function(x) x.Uuid, StringComparer.OrdinalIgnoreCase) _
                    .ToList()
            }
            File.WriteAllText(overlayPath, JsonSerializer.Serialize(db, _writeOpts))
        Catch ex As Exception
            AppUtils.Log("Rpc", $"Failed to save UUID database '{overlayPath}': {ex.Message}")
        End Try
    End Sub

End Module
