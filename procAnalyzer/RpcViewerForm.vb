Option Strict Off
Option Infer On

Imports System.IO
Imports System.Text

' Phase-1 RPC viewer.  Front-end for RpcEnumerator: shows every entry the
' local endpoint mapper knows about, and lets the user bind to any listener
' to ask for its full interface list, its server principal name, or its
' RPC-runtime stats.  A phase-2 tab will host the per-process rpcrt4
' internal walker once that lands.
'
' Code-only form (no .Designer.vb) so it slots in the same way
' ObjectNamespaceForm and DecompilerForm do.
Public Class RpcViewerForm
    Inherits Form

    Private ReadOnly _dgv As DataGridView
    Private ReadOnly _txtHost As TextBox
    Private ReadOnly _txtFilter As TextBox
    Private ReadOnly _btnRefresh As Button
    Private ReadOnly _btnQueryIfIds As Button
    Private ReadOnly _btnPrincName As Button
    Private ReadOnly _btnStats As Button
    Private ReadOnly _btnImportNames As Button
    Private ReadOnly _btnExport As Button
    Private ReadOnly _txtDetails As TextBox
    Private ReadOnly _lblStatus As Label

    ' Cache of the last full enumeration so the filter box can filter in-
    ' memory without re-hitting the endpoint mapper.  Rebuilt on Refresh.
    Private _all As List(Of RpcEnumerator.RpcEndpointEntry) = New List(Of RpcEnumerator.RpcEndpointEntry)()

    Public Sub New()
        Me.Text = "RPC Endpoint Mapper Viewer"
        Me.Size = New Size(1200, 720)
        Me.MinimumSize = New Size(800, 480)

        Dim tbl As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 1,
            .RowCount = 4,
            .Padding = New Padding(6)
        }
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 60.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 40.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        Me.Controls.Add(tbl)

        ' ── Toolbar row ────────────────────────────────────────────────
        ' Host TextBox is blank by default (local endpoint mapper).  Anything
        ' else is fed straight to RpcEnumerator.EnumerateEndpointMapper as an
        ' ncacn_ip_tcp target.
        Dim toolbar As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 11,
            .RowCount = 1,
            .AutoSize = True,
            .Margin = New Padding(0, 0, 0, 4)
        }
        toolbar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))       ' Host label
        toolbar.ColumnStyles.Add(New ColumnStyle(SizeType.Absolute, 180.0!)) ' Host TextBox
        toolbar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))       ' Refresh
        toolbar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))       ' Filter label
        toolbar.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!)) ' Filter TextBox
        toolbar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))       ' Query IfIds
        toolbar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))       ' Princ Name
        toolbar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))       ' Stats
        toolbar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))       ' Import Names
        toolbar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))       ' Export

        Dim lblHost As New Label() With {.Text = "Host:", .AutoSize = True, .Anchor = AnchorStyles.Left, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(0, 0, 6, 0)}
        _txtHost = New TextBox() With {
            .Anchor = AnchorStyles.Left Or AnchorStyles.Right,
            .Font = New Font("Consolas", 9.0!),
            .PlaceholderText = "(blank = local)"
        }
        _btnRefresh = New Button() With {.Text = "Refresh", .AutoSize = True, .Anchor = AnchorStyles.Left, .Margin = New Padding(6, 0, 0, 0)}
        Dim lblFilter As New Label() With {.Text = "Filter:", .AutoSize = True, .Anchor = AnchorStyles.Left, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 0, 6, 0)}
        _txtFilter = New TextBox() With {.Anchor = AnchorStyles.Left Or AnchorStyles.Right, .Font = New Font("Consolas", 9.0!)}
        _btnQueryIfIds = New Button() With {.Text = "Query IfIds", .AutoSize = True, .Anchor = AnchorStyles.Left, .Margin = New Padding(6, 0, 4, 0)}
        _btnPrincName = New Button() With {.Text = "Princ Name", .AutoSize = True, .Anchor = AnchorStyles.Left, .Margin = New Padding(0, 0, 4, 0)}
        _btnStats = New Button() With {.Text = "Stats", .AutoSize = True, .Anchor = AnchorStyles.Left, .Margin = New Padding(0, 0, 4, 0)}
        _btnImportNames = New Button() With {.Text = "Learn Names", .AutoSize = True, .Anchor = AnchorStyles.Left, .Margin = New Padding(0, 0, 4, 0)}
        _btnExport = New Button() With {.Text = "Export…", .AutoSize = True, .Anchor = AnchorStyles.Left, .Margin = New Padding(6, 0, 0, 0)}

        toolbar.Controls.Add(lblHost, 0, 0)
        toolbar.Controls.Add(_txtHost, 1, 0)
        toolbar.Controls.Add(_btnRefresh, 2, 0)
        toolbar.Controls.Add(lblFilter, 3, 0)
        toolbar.Controls.Add(_txtFilter, 4, 0)
        toolbar.Controls.Add(_btnQueryIfIds, 5, 0)
        toolbar.Controls.Add(_btnPrincName, 6, 0)
        toolbar.Controls.Add(_btnStats, 7, 0)
        toolbar.Controls.Add(_btnImportNames, 8, 0)
        toolbar.Controls.Add(_btnExport, 9, 0)
        tbl.Controls.Add(toolbar, 0, 0)

        ' ── Endpoint mapper grid ───────────────────────────────────────
        _dgv = New DataGridView() With {
            .Dock = DockStyle.Fill,
            .ReadOnly = True,
            .AllowUserToAddRows = False,
            .AllowUserToDeleteRows = False,
            .AllowUserToResizeRows = False,
            .MultiSelect = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            .RowHeadersVisible = False,
            .AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.None,
            .Font = New Font("Consolas", 9.0!),
            .ClipboardCopyMode = DataGridViewClipboardCopyMode.EnableWithoutHeaderText
        }
        AppUtils.EnableDoubleBuffering(_dgv)
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colIfUuid", .HeaderText = "Interface UUID", .Width = 280})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colVer", .HeaderText = "Ver", .Width = 50})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colName", .HeaderText = "Name (DB)", .Width = 200})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colAnnot", .HeaderText = "Annotation", .Width = 220})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colProt", .HeaderText = "Protseq", .Width = 100})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colEp", .HeaderText = "Endpoint", .Width = 220})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colAddr", .HeaderText = "NetworkAddr", .Width = 100})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colObjUuid", .HeaderText = "Object UUID", .Width = 260})
        tbl.Controls.Add(_dgv, 0, 1)

        ' ── Details pane (per-row query output) ────────────────────────
        _txtDetails = New TextBox() With {
            .Dock = DockStyle.Fill,
            .Multiline = True,
            .ReadOnly = True,
            .ScrollBars = ScrollBars.Both,
            .WordWrap = False,
            .Font = New Font("Consolas", 9.0!),
            .Text = "Select a row, then Query IfIds / Princ Name / Stats — or right-click a row for the same options."
        }
        tbl.Controls.Add(_txtDetails, 0, 2)

        ' ── Bottom status ──────────────────────────────────────────────
        _lblStatus = New Label() With {
            .Dock = DockStyle.Fill,
            .AutoEllipsis = True,
            .Text = "Ready.",
            .TextAlign = ContentAlignment.MiddleLeft,
            .Margin = New Padding(0, 4, 0, 0)
        }
        tbl.Controls.Add(_lblStatus, 0, 3)

        ' ── Context menu on the grid ───────────────────────────────────
        Dim ctx As New ContextMenuStrip()
        Dim miIfIds = ctx.Items.Add("Query IfIds on selected binding")
        Dim miPrinc = ctx.Items.Add("Query Server Principal Name")
        Dim miStats = ctx.Items.Add("Query RPC stats")
        ctx.Items.Add(New ToolStripSeparator())
        Dim miEditName = ctx.Items.Add("Edit UUID name…")
        Dim miImportNames = ctx.Items.Add("Learn names from mapper annotations")
        Dim miRevealDb = ctx.Items.Add("Reveal UUID database file")
        ctx.Items.Add(New ToolStripSeparator())
        Dim miCopyBinding = ctx.Items.Add("Copy string binding")
        Dim miCopyUuid = ctx.Items.Add("Copy interface UUID")
        AddHandler miIfIds.Click, Sub(s, e) DoQueryIfIds()
        AddHandler miPrinc.Click, Sub(s, e) DoQueryPrincName()
        AddHandler miStats.Click, Sub(s, e) DoQueryStats()
        AddHandler miEditName.Click, Sub(s, e) DoEditName()
        AddHandler miImportNames.Click, Sub(s, e) DoImportNames()
        AddHandler miRevealDb.Click, Sub(s, e) DoRevealDb()
        AddHandler miCopyBinding.Click, Sub(s, e) CopyCurrentField(Function(ent) ent.StringBinding)
        AddHandler miCopyUuid.Click, Sub(s, e) CopyCurrentField(Function(ent) RpcEnumerator.FormatUuidForDisplay(ent.InterfaceUuid))
        _dgv.ContextMenuStrip = ctx

        ' ── Wiring ─────────────────────────────────────────────────────
        AddHandler _btnRefresh.Click, Sub(s, e) RefreshEndpoints()
        AddHandler _btnQueryIfIds.Click, Sub(s, e) DoQueryIfIds()
        AddHandler _btnPrincName.Click, Sub(s, e) DoQueryPrincName()
        AddHandler _btnStats.Click, Sub(s, e) DoQueryStats()
        AddHandler _btnImportNames.Click, Sub(s, e) DoImportNames()
        AddHandler _btnExport.Click, AddressOf OnExport
        AddHandler _txtFilter.TextChanged, Sub(s, e) ApplyFilter()
        AddHandler _txtHost.KeyDown, Sub(s, e)
                                         If e.KeyCode = Keys.Enter Then
                                             e.SuppressKeyPress = True
                                             RefreshEndpoints()
                                         End If
                                     End Sub
        AddHandler _dgv.CellDoubleClick, Sub(s, e)
                                             If e.RowIndex < 0 Then Return
                                             _dgv.CurrentCell = _dgv.Rows(e.RowIndex).Cells(0)
                                             DoEditName()
                                         End Sub
        AddHandler Me.Shown, Sub(s, e) RefreshEndpoints()
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' Endpoint-mapper enumeration
    ' ─────────────────────────────────────────────────────────────────────

    Private Sub RefreshEndpoints()
        _dgv.Rows.Clear()
        Dim host = _txtHost.Text?.Trim()
        Dim target = If(String.IsNullOrEmpty(host), "local", host)
        _lblStatus.Text = $"Enumerating endpoint mapper on {target}…"
        Application.DoEvents()

        Dim err As String = Nothing
        Dim entries = RpcEnumerator.EnumerateEndpointMapper(host, err)
        If entries Is Nothing Then
            _lblStatus.Text = $"Endpoint mapper enumeration ({target}) failed: {err}"
            AppUtils.Log("Rpc", $"EnumerateEndpointMapper({target}) failed: {err}")
            Return
        End If

        ' Stable sort: annotation (dedup-friendly), then endpoint, then UUID.
        _all = entries.OrderBy(Function(x) x.Annotation, StringComparer.OrdinalIgnoreCase) _
                      .ThenBy(Function(x) x.Endpoint, StringComparer.OrdinalIgnoreCase) _
                      .ThenBy(Function(x) RpcEnumerator.FormatUuidForDisplay(x.InterfaceUuid), StringComparer.OrdinalIgnoreCase) _
                      .ToList()

        ApplyFilter()
        AppUtils.Log("Rpc", $"Endpoint mapper: {_all.Count} entries.")
    End Sub

    Private Sub ApplyFilter()
        _dgv.SuspendLayout()
        Try
            _dgv.Rows.Clear()
            Dim needle = _txtFilter.Text?.Trim()
            Dim useFilter = Not String.IsNullOrEmpty(needle)
            Dim shown = 0
            For Each e In _all
                If useFilter AndAlso Not RowMatches(e, needle) Then Continue For
                Dim dbName = RpcWellKnownUuids.Lookup(e.InterfaceUuid)
                Dim idx = _dgv.Rows.Add(
                    RpcEnumerator.FormatUuidForDisplay(e.InterfaceUuid),
                    e.InterfaceVersion,
                    dbName,
                    e.Annotation,
                    e.Protseq,
                    e.Endpoint,
                    e.NetworkAddr,
                    RpcEnumerator.FormatUuidForDisplay(e.ObjectUuid))
                _dgv.Rows(idx).Tag = e
                shown += 1
            Next
            _lblStatus.Text = If(useFilter,
                                 $"Showing {shown:N0} of {_all.Count:N0} endpoint mapper entries (filter: {needle}).",
                                 $"Showing {_all.Count:N0} endpoint mapper entries.")
        Finally
            _dgv.ResumeLayout()
        End Try
    End Sub

    Private Shared Function RowMatches(e As RpcEnumerator.RpcEndpointEntry, needle As String) As Boolean
        Dim cmp = StringComparison.OrdinalIgnoreCase
        If e.Annotation IsNot Nothing AndAlso e.Annotation.IndexOf(needle, cmp) >= 0 Then Return True
        If e.Endpoint IsNot Nothing AndAlso e.Endpoint.IndexOf(needle, cmp) >= 0 Then Return True
        If e.Protseq IsNot Nothing AndAlso e.Protseq.IndexOf(needle, cmp) >= 0 Then Return True
        If e.NetworkAddr IsNot Nothing AndAlso e.NetworkAddr.IndexOf(needle, cmp) >= 0 Then Return True
        If e.StringBinding IsNot Nothing AndAlso e.StringBinding.IndexOf(needle, cmp) >= 0 Then Return True
        If RpcEnumerator.FormatUuidForDisplay(e.InterfaceUuid).IndexOf(needle, cmp) >= 0 Then Return True
        If RpcEnumerator.FormatUuidForDisplay(e.ObjectUuid).IndexOf(needle, cmp) >= 0 Then Return True
        Dim dbName = RpcWellKnownUuids.Lookup(e.InterfaceUuid)
        If Not String.IsNullOrEmpty(dbName) AndAlso dbName.IndexOf(needle, cmp) >= 0 Then Return True
        Return False
    End Function

    Private Function CurrentEntry() As RpcEnumerator.RpcEndpointEntry
        If _dgv.CurrentRow Is Nothing Then Return Nothing
        Return TryCast(_dgv.CurrentRow.Tag, RpcEnumerator.RpcEndpointEntry)
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Per-binding actions
    ' ─────────────────────────────────────────────────────────────────────

    Private Sub DoQueryIfIds()
        Dim ent = CurrentEntry()
        If ent Is Nothing Then Return

        _txtDetails.Text = $"Binding: {ent.StringBinding}" & Environment.NewLine &
                           "Querying RpcMgmtInqIfIds…"
        Application.DoEvents()

        Dim err As String = Nothing
        Dim ids = RpcEnumerator.QueryInterfacesForStringBinding(ent.StringBinding, err)
        Dim sb As New StringBuilder()
        sb.AppendLine($"Binding: {ent.StringBinding}")
        sb.AppendLine($"Endpoint mapper says: {ent.Annotation}")
        sb.AppendLine()
        If ids Is Nothing Then
            sb.AppendLine($"RpcMgmtInqIfIds failed: {err}")
            _lblStatus.Text = $"Query IfIds: {err}"
        Else
            ' Annotate interfaces from two sources, in order of trust:
            '   1. The UUID database (may include hand-authored names)
            '   2. Any mapper entry for this same UUID (so a server whose UUID
            '      only appears in one mapper row still shows the annotation)
            Dim annotBy = _all.Where(Function(x) Not String.IsNullOrWhiteSpace(x.Annotation)) _
                              .GroupBy(Function(x) x.InterfaceUuid) _
                              .ToDictionary(Function(g) g.Key, Function(g) g.First().Annotation)
            sb.AppendLine($"Registered interfaces ({ids.Count}):")
            For Each iid In ids.OrderBy(Function(x) RpcEnumerator.FormatUuidForDisplay(x.Uuid))
                Dim dbName = RpcWellKnownUuids.Lookup(iid.Uuid)
                Dim annot As String = Nothing
                annotBy.TryGetValue(iid.Uuid, annot)
                Dim label = If(Not String.IsNullOrEmpty(dbName), dbName, annot)
                If Not String.IsNullOrEmpty(label) Then
                    sb.AppendLine($"  {RpcEnumerator.FormatUuidForDisplay(iid.Uuid)} v{iid.Version}   [{label}]")
                Else
                    sb.AppendLine($"  {RpcEnumerator.FormatUuidForDisplay(iid.Uuid)} v{iid.Version}")
                End If
            Next
            _lblStatus.Text = $"Query IfIds: {ids.Count} interface(s)."
        End If
        _txtDetails.Text = sb.ToString()
    End Sub

    Private Sub DoQueryPrincName()
        Dim ent = CurrentEntry()
        If ent Is Nothing Then Return

        Dim sb As New StringBuilder()
        sb.AppendLine($"Binding: {ent.StringBinding}")
        sb.AppendLine()
        sb.AppendLine("Server principal name by authn service:")

        ' Probe the four authn services people usually care about: NONE gives
        ' the unauthenticated princ name (usually empty), the other three
        ' cover the identities the server may have registered for security
        ' negotiations.
        Dim probes As (Label As String, Svc As UInteger)() = {
            ("NONE (unauth)", RpcEnumerator.RPC_C_AUTHN_NONE),
            ("NTLM", RpcEnumerator.RPC_C_AUTHN_WINNT),
            ("Negotiate", RpcEnumerator.RPC_C_AUTHN_GSS_NEGOTIATE),
            ("Kerberos", RpcEnumerator.RPC_C_AUTHN_GSS_KERBEROS)
        }
        ' Tally the exact status codes so the diagnostic footer can name the
        ' pattern precisely instead of scraping the error string.
        Dim statuses As New List(Of Integer)()
        Dim anySuccess = False
        For Each p In probes
            Dim err As String = Nothing
            Dim st As Integer = RpcEnumerator.RPC_S_OK
            Dim name = RpcEnumerator.QueryServerPrincName(ent.StringBinding, p.Svc, err, st)
            statuses.Add(st)
            If name Is Nothing Then
                sb.AppendLine($"  {p.Label,-16} — {err}")
            Else
                anySuccess = True
                sb.AppendLine($"  {p.Label,-16} — {If(String.IsNullOrWhiteSpace(name), "(empty)", name)}")
            End If
        Next

        Dim allEqual = Function(code As Integer) statuses.All(Function(s) s = code)

        If Not anySuccess Then
            sb.AppendLine()
            If allEqual(1717) Then
                sb.AppendLine("Note: every probe returned RPC_S_UNKNOWN_IF (1717).  The server did not")
                sb.AppendLine("register the RPC management interface, which is common for hardened")
                sb.AppendLine("ncalrpc listeners — the server explicitly disabled it via a security")
                sb.AppendLine("callback on RpcServerRegisterIfEx / RpcServerRegisterIf3.  There is no")
                sb.AppendLine("public API path to get a princ name in that case; phase 2's per-process")
                sb.AppendLine("walker can read the same info out of the server's own rpcrt4 state.")
            ElseIf allEqual(1747) Then
                sb.AppendLine("Note: every probe returned RPC_S_UNKNOWN_AUTHN_SERVICE (1747).  The")
                sb.AppendLine("server registered no principal name for any of the authn services we")
                sb.AppendLine("checked — either it doesn't authenticate its clients at all (many")
                sb.AppendLine("ncalrpc COM/OLE endpoints work this way) or it uses an authn service")
                sb.AppendLine("outside the four we probe here.  The RPC management interface itself")
                sb.AppendLine("is up (calls got through and were answered), just with no SPNs to")
                sb.AppendLine("report.")
            End If
        ElseIf statuses(0) = 1747 AndAlso statuses.Skip(1).All(Function(s) s = RpcEnumerator.RPC_S_OK) Then
            ' The extremely common "no unauth SPN, but NTLM/Negotiate/Kerberos
            ' all agree" shape — worth naming since the raw output looks like
            ' a partial failure when it's actually the healthy case.
            sb.AppendLine()
            sb.AppendLine("Note: NONE returning 1747 while NTLM/Negotiate/Kerberos succeed is the")
            sb.AppendLine("expected shape for an authenticated server — there is no such thing as")
            sb.AppendLine("an ""unauth"" principal name, so the server simply hasn't registered one.")
        End If
        _txtDetails.Text = sb.ToString()
        _lblStatus.Text = "Query Princ Name: complete."
    End Sub

    Private Sub DoQueryStats()
        Dim ent = CurrentEntry()
        If ent Is Nothing Then Return

        Dim err As String = Nothing
        Dim stats = RpcEnumerator.QueryStats(ent.StringBinding, err)
        Dim sb As New StringBuilder()
        sb.AppendLine($"Binding: {ent.StringBinding}")
        sb.AppendLine()
        If stats Is Nothing Then
            sb.AppendLine($"RpcMgmtInqStats failed: {err}")
            _lblStatus.Text = $"Query stats: {err}"
        Else
            sb.AppendLine("RPC runtime stats:")
            sb.AppendLine($"  Calls in    : {stats.CallsIn:N0}")
            sb.AppendLine($"  Calls out   : {stats.CallsOut:N0}")
            sb.AppendLine($"  Packets in  : {stats.PacketsIn:N0}")
            sb.AppendLine($"  Packets out : {stats.PacketsOut:N0}")
            _lblStatus.Text = "Query stats: complete."
        End If
        _txtDetails.Text = sb.ToString()
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' UUID database maintenance (learn / edit / reveal)
    ' ─────────────────────────────────────────────────────────────────────

    Private Sub DoEditName()
        Dim ent = CurrentEntry()
        If ent Is Nothing OrElse ent.InterfaceUuid = Guid.Empty Then Return

        Dim existing = RpcWellKnownUuids.GetEntry(ent.InterfaceUuid)
        Dim initialName = If(existing?.Name, ent.Annotation)   ' pre-fill with mapper annotation for new entries
        Dim initialNotes = If(existing?.Notes, "")
        Dim initialSource = If(existing?.Source, "")

        Using dlg As New RpcUuidEditForm(ent.InterfaceUuid, initialName, initialNotes, initialSource)
            If dlg.ShowDialog(Me) <> DialogResult.OK Then Return
            RpcWellKnownUuids.Upsert(ent.InterfaceUuid, dlg.ResultName, RpcWellKnownUuids.SourceManual, dlg.ResultNotes)
            AppUtils.Log("Rpc", $"UUID {RpcEnumerator.FormatUuidForDisplay(ent.InterfaceUuid)} → '{dlg.ResultName}' (manual)")
            ApplyFilter()  ' refresh Name column
            _lblStatus.Text = $"Saved: {RpcEnumerator.FormatUuidForDisplay(ent.InterfaceUuid)} → {dlg.ResultName}"
        End Using
    End Sub

    Private Sub DoImportNames()
        If _all Is Nothing OrElse _all.Count = 0 Then Return
        Dim added = RpcWellKnownUuids.ImportFromMapper(_all)
        AppUtils.Log("Rpc", $"Imported mapper annotations into UUID database: {added} entries added/updated.")
        ApplyFilter()
        _lblStatus.Text = $"UUID database: {added} entries added/updated from mapper annotations."
    End Sub

    Private Sub DoRevealDb()
        Dim path = RpcWellKnownUuids.UserOverlayPath
        If String.IsNullOrEmpty(path) Then
            _lblStatus.Text = "UUID database path unavailable."
            Return
        End If
        Try
            Dim dir = System.IO.Path.GetDirectoryName(path)
            If Not String.IsNullOrEmpty(dir) Then System.IO.Directory.CreateDirectory(dir)

            ' Prefer selecting the file if it exists; otherwise open the
            ' containing folder so the user can see where the writable copy
            ' will land the next time they save.
            If System.IO.File.Exists(path) Then
                Process.Start(New ProcessStartInfo("explorer.exe", $"/select,""{path}""") With {.UseShellExecute = True})
            Else
                Process.Start(New ProcessStartInfo("explorer.exe", $"""{dir}""") With {.UseShellExecute = True})
            End If
            _lblStatus.Text = $"UUID database overlay: {path}"
        Catch ex As Exception
            _lblStatus.Text = $"Reveal failed: {ex.Message}"
        End Try
    End Sub

    Private Sub CopyCurrentField(picker As Func(Of RpcEnumerator.RpcEndpointEntry, String))
        Dim ent = CurrentEntry()
        If ent Is Nothing Then Return
        Dim value = picker(ent)
        If String.IsNullOrEmpty(value) Then Return
        Try
            Clipboard.SetText(value)
            _lblStatus.Text = $"Copied: {value}"
        Catch ex As Exception
            _lblStatus.Text = $"Clipboard error: {ex.Message}"
        End Try
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' Export
    ' ─────────────────────────────────────────────────────────────────────

    Private Sub OnExport(sender As Object, e As EventArgs)
        Using sfd As New SaveFileDialog()
            sfd.Title = "Export Endpoint Mapper Listing"
            sfd.Filter = "CSV (*.csv)|*.csv|Text (*.txt)|*.txt"
            sfd.FileName = "rpc-epmapper.csv"
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return

            Dim sb As New StringBuilder()
            sb.AppendLine("InterfaceUuid,Version,Name,Annotation,Protseq,Endpoint,NetworkAddr,ObjectUuid,StringBinding")
            For Each row As DataGridViewRow In _dgv.Rows
                Dim ent = TryCast(row.Tag, RpcEnumerator.RpcEndpointEntry)
                If ent Is Nothing Then Continue For
                sb.AppendLine(String.Join(",",
                    CsvEscape(RpcEnumerator.FormatUuidForDisplay(ent.InterfaceUuid)),
                    CsvEscape(ent.InterfaceVersion),
                    CsvEscape(RpcWellKnownUuids.Lookup(ent.InterfaceUuid)),
                    CsvEscape(ent.Annotation),
                    CsvEscape(ent.Protseq),
                    CsvEscape(ent.Endpoint),
                    CsvEscape(ent.NetworkAddr),
                    CsvEscape(RpcEnumerator.FormatUuidForDisplay(ent.ObjectUuid)),
                    CsvEscape(ent.StringBinding)))
            Next
            File.WriteAllText(sfd.FileName, sb.ToString())
            AppUtils.Log("Rpc", $"Exported {_dgv.Rows.Count} endpoint mapper entries → {sfd.FileName}")
            _lblStatus.Text = $"Exported {_dgv.Rows.Count} rows → {sfd.FileName}"
        End Using
    End Sub

    Private Shared Function CsvEscape(s As String) As String
        If s Is Nothing Then Return ""
        If s.IndexOfAny({","c, """"c, ControlChars.Lf, ControlChars.Cr}) < 0 Then Return s
        Return """" & s.Replace("""", """""") & """"
    End Function

End Class
