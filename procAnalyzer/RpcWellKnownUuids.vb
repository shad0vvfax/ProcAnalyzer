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
        Return If(e IsNot Nothing, e.Name, String.Empty)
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
