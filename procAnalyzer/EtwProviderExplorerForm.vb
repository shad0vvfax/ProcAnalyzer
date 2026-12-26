Option Strict Off
Option Infer On

Imports System.Collections.Concurrent
Imports System.Text
Imports System.Threading.Tasks

' ETW Provider Explorer — top pane lists every registered provider on
' the system; bottom pane (in later phases) will stream decoded events
' from selected providers.  Enumeration is instantaneous (single TDH
' call); the [Enable] checkbox becomes actionable once trace-session
' plumbing lands in Phase E3.
Public Class EtwProviderExplorerForm
    Inherits Form
    Implements IHeapReportable

    Private ReadOnly _split As SplitContainer
    Private ReadOnly _dgvProviders As DataGridView
    Private ReadOnly _dgvEvents As DataGridView
    Private ReadOnly _txtFilter As TextBox
    Private ReadOnly _btnRefresh As Button
    Private ReadOnly _btnStart As Button
    Private ReadOnly _btnStop As Button
    Private ReadOnly _btnClearEvents As Button
    Private ReadOnly _btnExport As Button
    Private ReadOnly _chkFollowTail As CheckBox
    Private ReadOnly _chkOnlyChecked As CheckBox
    Private ReadOnly _cboLevel As ComboBox
    Private ReadOnly _txtKeywordMask As TextBox
    Private ReadOnly _lblStatus As Label
    Private ReadOnly _providerCtx As New ContextMenuStrip()

    ' Full unfiltered provider list, kept as the source of truth.
    ' _dgvProviders' Rows collection is just a filtered projection.
    Private _providers As New List(Of EtwManifestSession.ProviderInfo)

    ' Which providers the operator has ticked. Lives on the form (not on
    ' grid rows) so filtering / re-enumerating doesn't drop the selection.
    ' Rows re-hydrate their checkbox from this set every RepopulateProviders.
    Private ReadOnly _checkedGuids As New HashSet(Of Guid)

    ' Per-provider keyword-mask overrides. Empty entry (or missing) → use
    ' the toolbar's default mask. Populated as the user edits the Keywords
    ' column; survives Refresh / filter changes for the same reason
    ' _checkedGuids does.
    Private ReadOnly _keywordOverrides As New Dictionary(Of Guid, String)

    ' Set by OnFormClosing so a Timer.Tick that was already queued by the
    ' message pump before we called Stop bails out instead of touching a
    ' half-disposed grid. Timer.Stop stops FUTURE ticks but doesn't cancel
    ' the one currently in the queue.
    Private _isClosing As Boolean = False

    ' Active trace session — Nothing when stopped.  All start/stop
    ' logic mutates this field on the UI thread; the consumer callback
    ' never touches it.
    Private _session As EtwManifestSession.TraceSession = Nothing

    ' Consumer thread enqueues arrivals; a UI Timer drains into the
    ' event grid every DrainIntervalMs.  Decouples the ETW consumer
    ' from the UI thread so bursts don't stall event delivery.
    Private ReadOnly _pending As New ConcurrentQueue(Of EtwManifestSession.EventArrival)()
    Private ReadOnly _drainTimer As New Timer()
    Private Const DrainIntervalMs As Integer = 150
    Private Const DrainBatchCap As Integer = 500

    ' Row size: EventArrival carries ProviderName, EventId, Level, Keywords,
    ' timestamp, pid/tid, and a payload dictionary + resolved display name.
    ' ~400 B average on real captures.
    Private Const ApproxEventBytes As Integer = 400

    ' Live ring — DGV is VirtualMode, so the only memory cost of a deeper
    ' backlog is the List itself.  Sized from the shared live-ring budget
    ' (settings.json: live_ring_budget_mb) rather than the old hand-picked
    ' 10K; depth here matters for pause-and-scroll diagnostics on busy
    ' providers.
    Private Shared ReadOnly EventRingCap As Integer =
        AppUtils.CapFromBudget(AppUtils.LiveRingBudgetBytes, ApproxEventBytes)

    ' Backing store for the virtualized events grid. Holding the raw
    ' EventArrival (not pre-formatted strings) keeps every field around for
    ' the details dialog and export, at the cost of formatting inside
    ' CellValueNeeded on every scroll — still O(visible-rows), cheap.
    Private ReadOnly _events As New List(Of EventArrival)(EventRingCap)

    ' A single arrival plus the resolved display name — we resolve the name
    ' once on drain (needs _nameByGuid, a UI-thread field) so the per-cell
    ' pump doesn't have to.
    Friend Structure EventArrival
        Public Data As EtwManifestSession.EventArrival
        Public DisplayProviderName As String
    End Structure

    ' Populated at Start-time so ProviderName lookup for events from
    ' providers with no manifest-published name falls back to the
    ' user-facing name TDH listed in the top pane.
    Private ReadOnly _nameByGuid As New Dictionary(Of Guid, String)()

    ' Rolling counters for the "N events (Δ/s)" status readout. Reset on
    ' Start; updated on every drain tick.
    Private _totalEvents As Long = 0
    Private _windowEvents As Integer = 0
    Private _windowStart As DateTime = DateTime.MinValue

    Public Sub New()
        Me.Text = "ETW Provider Explorer"
        Me.Size = New Drawing.Size(1400, 800)
        ' The two-row toolbar shrinks gracefully to about this width; below
        ' it the buttons on row 1 start to get clipped.  Height minimum is
        ' set high enough that both toolbar rows + a usable slice of both
        ' grid panes fit even on the smallest form.
        Me.MinimumSize = New Drawing.Size(760, 520)

        Dim tbl As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 1,
            .RowCount = 3,
            .Padding = New Padding(6)
        }
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        Me.Controls.Add(tbl)

        ' ── Toolbar (two rows) ─────────────────────────────────────
        ' Row 1: actions (Refresh / Start / Stop / Clear / Export) + view toggles.
        ' Row 2: session settings (Level, Keyword mask) + Filter that fills any
        ' remaining width.  Splitting the controls across two rows keeps every
        ' button reachable even when the form is narrowed close to its minimum
        ' width — the old single-row layout crushed the Filter box first and
        ' clipped everything to its right once the ComboBox stopped fitting.
        Dim toolbarHost As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 1,
            .RowCount = 2,
            .AutoSize = True,
            .Margin = New Padding(0, 0, 0, 6)
        }
        toolbarHost.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        toolbarHost.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        toolbarHost.RowStyles.Add(New RowStyle(SizeType.AutoSize))

        Dim toolbarRow1 As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 8,
            .RowCount = 1,
            .AutoSize = True,
            .Margin = New Padding(0, 0, 0, 4)
        }
        For Each st In New SizeType() {SizeType.AutoSize, SizeType.AutoSize, SizeType.AutoSize,
                                       SizeType.AutoSize, SizeType.AutoSize, SizeType.AutoSize,
                                       SizeType.AutoSize, SizeType.Percent}
            toolbarRow1.ColumnStyles.Add(New ColumnStyle(st, 100.0!))
        Next
        toolbarRow1.RowStyles.Add(New RowStyle(SizeType.AutoSize))

        Dim toolbarRow2 As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 6,
            .RowCount = 1,
            .AutoSize = True,
            .Margin = New Padding(0)
        }
        For Each st In New SizeType() {SizeType.AutoSize, SizeType.AutoSize, SizeType.AutoSize,
                                       SizeType.AutoSize, SizeType.AutoSize, SizeType.Percent}
            toolbarRow2.ColumnStyles.Add(New ColumnStyle(st, 100.0!))
        Next
        toolbarRow2.RowStyles.Add(New RowStyle(SizeType.AutoSize))

        _btnRefresh = New Button() With {.Text = "Refresh Providers", .AutoSize = True, .Margin = New Padding(0, 0, 6, 0)}
        ' Start is enabled iff at least one provider is in _checkedGuids
        ' (kept in sync by the CellValueChanged handler below).  Initial
        ' state is "no checks yet" → disabled.
        _btnStart = New Button() With {.Text = "Start Trace", .AutoSize = True, .Enabled = False, .Margin = New Padding(0, 0, 6, 0)}
        _btnStop = New Button() With {.Text = "Stop Trace", .AutoSize = True, .Enabled = False, .Margin = New Padding(0, 0, 12, 0)}
        _btnClearEvents = New Button() With {.Text = "Clear Events", .AutoSize = True, .Margin = New Padding(0, 0, 6, 0)}
        _btnExport = New Button() With {.Text = "Export CSV…", .AutoSize = True, .Margin = New Padding(0, 0, 12, 0)}
        _chkFollowTail = New CheckBox() With {
            .Text = "Follow tail",
            .Checked = True,
            .AutoSize = True,
            .Anchor = AnchorStyles.Left,
            .Margin = New Padding(0, 6, 12, 0)
        }
        _chkOnlyChecked = New CheckBox() With {
            .Text = "Only checked",
            .Checked = False,
            .AutoSize = True,
            .Anchor = AnchorStyles.Left,
            .Margin = New Padding(0, 6, 12, 0)
        }
        AddHandler _chkOnlyChecked.CheckedChanged, Sub() RepopulateProviders()
        AddHandler _btnExport.Click, AddressOf OnExportCsv

        Dim lblLevel As New Label() With {.Text = "Level:", .AutoSize = True, .Anchor = AnchorStyles.Left, .TextAlign = Drawing.ContentAlignment.MiddleLeft, .Margin = New Padding(0, 6, 4, 0)}
        _cboLevel = New ComboBox() With {
            .DropDownStyle = ComboBoxStyle.DropDownList,
            .Width = 130,
            .Anchor = AnchorStyles.Left,
            .Margin = New Padding(0, 2, 12, 0)
        }
        _cboLevel.Items.AddRange(New Object() {
            "1 - Critical",
            "2 - Error",
            "3 - Warning",
            "4 - Informational",
            "5 - Verbose"
        })
        _cboLevel.SelectedIndex = 3   ' Informational

        Dim lblKw As New Label() With {.Text = "Keyword mask:", .AutoSize = True, .Anchor = AnchorStyles.Left, .TextAlign = Drawing.ContentAlignment.MiddleLeft, .Margin = New Padding(0, 6, 4, 0)}
        _txtKeywordMask = New TextBox() With {.Text = "0xFFFFFFFFFFFFFFFF", .Width = 180, .Anchor = AnchorStyles.Left, .Margin = New Padding(0, 2, 12, 0)}

        AddHandler _btnRefresh.Click, Sub() RefreshAsync().FireAndForget()
        AddHandler _btnClearEvents.Click, Sub()
                                              _events.Clear()
                                              _totalEvents = 0
                                              _dgvEvents.RowCount = 0
                                          End Sub
        AddHandler _btnStart.Click, AddressOf OnStartTrace
        AddHandler _btnStop.Click, AddressOf OnStopTrace

        _drainTimer.Interval = DrainIntervalMs
        AddHandler _drainTimer.Tick, AddressOf DrainPending

        ' Row 1: actions on the left, view toggles on the right.
        toolbarRow1.Controls.Add(_btnRefresh, 0, 0)
        toolbarRow1.Controls.Add(_btnStart, 1, 0)
        toolbarRow1.Controls.Add(_btnStop, 2, 0)
        toolbarRow1.Controls.Add(_btnClearEvents, 3, 0)
        toolbarRow1.Controls.Add(_btnExport, 4, 0)
        toolbarRow1.Controls.Add(_chkFollowTail, 5, 0)
        toolbarRow1.Controls.Add(_chkOnlyChecked, 6, 0)
        ' Column 7 is Percent-sized and left empty — it absorbs any extra
        ' width so the row stays anchored to the left as the form grows.

        ' Row 2: session settings on the left, Filter fills remainder.
        _txtFilter = New TextBox() With {.Dock = DockStyle.Fill, .PlaceholderText = "Filter providers (name or GUID contains…)", .Margin = New Padding(0, 2, 0, 0)}
        AddHandler _txtFilter.TextChanged, Sub() RepopulateProviders()

        toolbarRow2.Controls.Add(lblLevel, 0, 0)
        toolbarRow2.Controls.Add(_cboLevel, 1, 0)
        toolbarRow2.Controls.Add(lblKw, 2, 0)
        toolbarRow2.Controls.Add(_txtKeywordMask, 3, 0)
        ' Column 4 is a small spacer between the mask box and Filter so
        ' the Filter TextBox doesn't kiss the keyword mask.
        toolbarRow2.Controls.Add(New Label() With {.Text = "", .AutoSize = True, .Margin = New Padding(0)}, 4, 0)
        toolbarRow2.Controls.Add(_txtFilter, 5, 0)

        toolbarHost.Controls.Add(toolbarRow1, 0, 0)
        toolbarHost.Controls.Add(toolbarRow2, 0, 1)
        tbl.Controls.Add(toolbarHost, 0, 0)

        ' ── Split: providers (top) + events (bottom) ───────────────
        _split = New SplitContainer() With {
            .Dock = DockStyle.Fill,
            .Orientation = Orientation.Horizontal
        }

        _dgvProviders = New DataGridView() With {
            .Dock = DockStyle.Fill,
            .AllowUserToAddRows = False,
            .AllowUserToDeleteRows = False,
            .AllowUserToResizeRows = False,
            .MultiSelect = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            .RowHeadersVisible = False,
            .AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.None,
            .Font = New Drawing.Font("Consolas", 9.0!),
            .ClipboardCopyMode = DataGridViewClipboardCopyMode.EnableWithoutHeaderText
        }
        AppUtils.EnableDoubleBuffering(_dgvProviders)

        ' Checkbox column so the user can flag providers to enable when
        ' the trace session starts.  Read-only for MOF providers in the
        ' current phase (MOF payloads decode differently and we don't
        ' handle them yet — flagged in the Type column so the operator
        ' knows).
        _dgvProviders.Columns.Add(New DataGridViewCheckBoxColumn() With {.Name = "colEnable", .HeaderText = "", .Width = 30})
        _dgvProviders.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colName", .HeaderText = "Name", .Width = 500, .ReadOnly = True})
        _dgvProviders.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colGuid", .HeaderText = "GUID", .Width = 300, .ReadOnly = True})
        _dgvProviders.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colType", .HeaderText = "Type", .Width = 90, .ReadOnly = True})
        ' Per-provider keyword mask override; blank means "use the toolbar
        ' default mask".  Keyword bits are provider-specific — using one
        ' global mask across every provider is a lie that happens to work
        ' because 0xFFFF... enables everything.  This column lets the
        ' operator narrow individually without touching a shared field.
        _dgvProviders.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colKeyword", .HeaderText = "Keywords (override)", .Width = 180})
        ' The Notes column doubles as an on-demand "View Keywords / Levels"
        ' target: right-click a row → we populate this cell for that row.
        _dgvProviders.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colNotes", .HeaderText = "Notes", .Width = 500, .ReadOnly = True})

        _providerCtx.Items.Add("View Keywords & Levels", Nothing, AddressOf ProviderMenu_ViewFields)
        _providerCtx.Items.Add("Copy GUID", Nothing, AddressOf ProviderMenu_CopyGuid)
        _providerCtx.Items.Add("Copy Name", Nothing, AddressOf ProviderMenu_CopyName)
        _dgvProviders.ContextMenuStrip = _providerCtx
        AddHandler _dgvProviders.MouseDown, AddressOf Providers_MouseDown

        ' A DataGridViewCheckBoxColumn cell doesn't commit its new
        ' Value until it loses focus, so clicking a check-box wouldn't
        ' fire CellValueChanged synchronously.  Force the commit while
        ' the cell is still current so we can toggle the Start button
        ' on the same click.
        AddHandler _dgvProviders.CurrentCellDirtyStateChanged, Sub(sender_, e_)
                                                                   If TypeOf _dgvProviders.CurrentCell Is DataGridViewCheckBoxCell Then
                                                                       _dgvProviders.CommitEdit(DataGridViewDataErrorContexts.Commit)
                                                                   End If
                                                               End Sub
        AddHandler _dgvProviders.CellValueChanged, AddressOf Providers_CellValueChanged

        _split.Panel1.Controls.Add(_dgvProviders)

        _dgvEvents = New DataGridView() With {
            .Dock = DockStyle.Fill,
            .ReadOnly = True,
            .AllowUserToAddRows = False,
            .AllowUserToDeleteRows = False,
            .AllowUserToResizeRows = False,
            .MultiSelect = True,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            .RowHeadersVisible = False,
            .AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.None,
            .Font = New Drawing.Font("Consolas", 9.0!),
            .ClipboardCopyMode = DataGridViewClipboardCopyMode.EnableWithoutHeaderText,
            .VirtualMode = True
        }
        AppUtils.EnableDoubleBuffering(_dgvEvents)
        AddHandler _dgvEvents.CellValueNeeded, AddressOf Events_CellValueNeeded
        AddHandler _dgvEvents.CellDoubleClick, AddressOf Events_CellDoubleClick
        AddHandler _dgvEvents.KeyDown, Sub(sender_ As Object, e_ As KeyEventArgs)
                                           If e_.KeyCode = Keys.Enter Then
                                               ShowSelectedEventDetails()
                                               e_.Handled = True
                                           End If
                                       End Sub
        _dgvEvents.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colTs", .HeaderText = "Time", .Width = 100})
        _dgvEvents.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colProv", .HeaderText = "Provider", .Width = 260})
        _dgvEvents.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colEid", .HeaderText = "Event ID", .Width = 70})
        _dgvEvents.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colLvl", .HeaderText = "Level", .Width = 60})
        _dgvEvents.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colPid", .HeaderText = "PID", .Width = 60})
        _dgvEvents.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colTid", .HeaderText = "TID", .Width = 60})
        ' Message uses a fixed (but generous) initial width instead of
        ' AutoSizeColumnMode.Fill.  Fill would auto-expand to take any leftover
        ' width, but it also LOCKS the column to that width — the user can't
        ' drag it wider to make a horizontal scrollbar appear.  A plain Width
        ' keeps drag-to-resize working, and the value is large enough that
        ' most decoded RPC/Wininet payloads fit without immediate scrolling.
        _dgvEvents.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colMsg",
            .HeaderText = "Message",
            .Width = 900,
            .MinimumWidth = 100
        })
        _split.Panel2.Controls.Add(_dgvEvents)

        tbl.Controls.Add(_split, 0, 1)

        ' AutoSize + Dock.Fill inside an AutoSize row would collapse the row
        ' to the label's minimum; explicit AutoSize + left dock keeps the
        ' label sized to its text and lets long status lines truncate with
        ' AutoEllipsis when there isn't room.
        _lblStatus = New Label() With {
            .AutoSize = True,
            .AutoEllipsis = True,
            .Dock = DockStyle.Left,
            .MaximumSize = New Drawing.Size(0, 0),
            .Text = "Click Refresh Providers to enumerate."
        }
        tbl.Controls.Add(_lblStatus, 0, 2)

        AddHandler Me.Shown, Sub(s, e)
                                 ' Give the split a sensible 60/40 top/bottom now
                                 ' that the container has a real ClientSize.
                                 Try
                                     _split.SplitterDistance = CInt(_split.ClientSize.Height * 0.6)
                                 Catch
                                 End Try
                                 RefreshAsync().FireAndForget()
                             End Sub
    End Sub

    ' Right-click hit-tests: select the row under the cursor so the
    ' context menu's ProviderMenu_* handlers see the intended target
    ' rather than whatever was previously current.
    Private Sub Providers_MouseDown(sender As Object, e As MouseEventArgs)
        If e.Button <> MouseButtons.Right Then Return
        Dim hit = _dgvProviders.HitTest(e.X, e.Y)
        If hit.RowIndex >= 0 Then
            Try
                _dgvProviders.CurrentCell = _dgvProviders.Rows(hit.RowIndex).Cells("colName")
            Catch
            End Try
        End If
    End Sub

    ' Central handler for check-state and keyword-mask edits on the provider
    ' grid.  Mirrors both into the form-level stores (_checkedGuids /
    ' _keywordOverrides) so they survive Repopulate — the row-collection is
    ' just a filtered view onto _providers and gets torn down every filter
    ' change.
    Private Sub Providers_CellValueChanged(sender As Object, e As DataGridViewCellEventArgs)
        If e.RowIndex < 0 Then Return
        Dim row = _dgvProviders.Rows(e.RowIndex)
        Dim p = TryCast(row.Tag, EtwManifestSession.ProviderInfo)
        If p Is Nothing Then Return

        Select Case e.ColumnIndex
            Case _dgvProviders.Columns("colEnable").Index
                If CBool(row.Cells("colEnable").Value) Then
                    _checkedGuids.Add(p.ProviderGuid)
                Else
                    _checkedGuids.Remove(p.ProviderGuid)
                End If
                UpdateStartButtonEnabled()
            Case _dgvProviders.Columns("colKeyword").Index
                Dim txt As String = If(row.Cells("colKeyword").Value?.ToString().Trim(), "")
                If txt.Length = 0 Then
                    _keywordOverrides.Remove(p.ProviderGuid)
                Else
                    _keywordOverrides(p.ProviderGuid) = txt
                End If
        End Select
    End Sub

    Private Async Function RefreshAsync() As Task
        _btnRefresh.Enabled = False
        Me.Cursor = Cursors.WaitCursor
        _lblStatus.Text = "Enumerating providers…"

        Try
            _providers = Await Task.Run(Function() EtwManifestSession.EnumerateProviders())
        Catch ex As Exception
            _lblStatus.Text = $"Enumeration failed: {ex.Message}"
            Me.Cursor = Cursors.Default
            _btnRefresh.Enabled = True
            Return
        End Try

        RepopulateProviders()
        _lblStatus.Text = $"{_providers.Count} providers registered.  Right-click a row for keywords / levels."

        Me.Cursor = Cursors.Default
        _btnRefresh.Enabled = True
    End Function

    Private Sub RepopulateProviders()
        _dgvProviders.SuspendLayout()
        Try
            _dgvProviders.Rows.Clear()
            Dim filter = _txtFilter.Text
            Dim onlyChecked = _chkOnlyChecked.Checked
            Dim src As IEnumerable(Of EtwManifestSession.ProviderInfo) = _providers
            If Not String.IsNullOrWhiteSpace(filter) Then
                src = src.Where(Function(p)
                                    Return p.Name.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0 OrElse
                                           p.ProviderGuid.ToString().IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0
                                End Function)
            End If
            If onlyChecked Then
                src = src.Where(Function(p) _checkedGuids.Contains(p.ProviderGuid))
            End If

            For Each p In src
                Dim isChecked As Boolean = _checkedGuids.Contains(p.ProviderGuid)
                Dim kw As String = Nothing
                _keywordOverrides.TryGetValue(p.ProviderGuid, kw)
                Dim idx = _dgvProviders.Rows.Add(isChecked, p.Name, p.ProviderGuid.ToString("B"),
                                                  If(p.IsMof, "MOF", "Manifest"),
                                                  If(kw, ""), "")
                _dgvProviders.Rows(idx).Tag = p
                If p.IsMof Then
                    _dgvProviders.Rows(idx).DefaultCellStyle.ForeColor = Drawing.Color.SlateGray
                End If
            Next
        Finally
            _dgvProviders.ResumeLayout()
        End Try
        UpdateStartButtonEnabled()
    End Sub

    ' Populates the Notes cell of the currently-selected provider row
    ' with its keyword and level lists.  Kept lazy so a fresh
    ' enumeration doesn't stall on ~2000 TDH calls up-front.
    Private Async Sub ProviderMenu_ViewFields(sender As Object, e As EventArgs)
        Dim row = _dgvProviders.CurrentRow
        If row Is Nothing Then Return
        Dim p = TryCast(row.Tag, EtwManifestSession.ProviderInfo)
        If p Is Nothing Then Return

        Me.Cursor = Cursors.WaitCursor
        row.Cells("colNotes").Value = "Enumerating…"

        Dim kws As List(Of EtwManifestSession.FieldEntry) = Nothing
        Dim lvls As List(Of EtwManifestSession.FieldEntry) = Nothing
        Dim guid As Guid = p.ProviderGuid
        Try
            Await Task.Run(Sub()
                               kws = EtwManifestSession.EnumerateKeywords(guid)
                               lvls = EtwManifestSession.EnumerateLevels(guid)
                           End Sub)
        Catch ex As Exception
            row.Cells("colNotes").Value = $"Enumeration failed: {ex.Message}"
            Me.Cursor = Cursors.Default
            Return
        Finally
            Me.Cursor = Cursors.Default
        End Try

        Dim sb As New StringBuilder()
        If kws IsNot Nothing AndAlso kws.Count > 0 Then
            sb.Append("Keywords: ")
            sb.Append(String.Join(", ", kws.Select(Function(k) $"{k.Name}=0x{k.Value:X}")))
        Else
            sb.Append("Keywords: (none published)")
        End If
        sb.Append("   |   ")
        If lvls IsNot Nothing AndAlso lvls.Count > 0 Then
            sb.Append("Levels: ")
            sb.Append(String.Join(", ", lvls.Select(Function(l) $"{l.Name}={l.Value}")))
        Else
            sb.Append("Levels: (none published — default 1..5 apply)")
        End If

        row.Cells("colNotes").Value = sb.ToString()
    End Sub

    Private Sub ProviderMenu_CopyGuid(sender As Object, e As EventArgs)
        Dim row = _dgvProviders.CurrentRow
        If row Is Nothing Then Return
        Try
            Clipboard.SetText(row.Cells("colGuid").Value.ToString())
        Catch
        End Try
    End Sub

    Private Sub ProviderMenu_CopyName(sender As Object, e As EventArgs)
        Dim row = _dgvProviders.CurrentRow
        If row Is Nothing Then Return
        Try
            Clipboard.SetText(row.Cells("colName").Value.ToString())
        Catch
        End Try
    End Sub

    ' Kick off a trace against every checked provider.  Requires
    ' admin — StartTrace throws Win32Exception with err 0x5 (access
    ' denied) otherwise; we surface that as a message-box.
    Private Sub OnStartTrace(sender As Object, e As EventArgs)
        If _session IsNot Nothing Then Return

        ' Pull straight from _checkedGuids (source of truth) rather than
        ' the possibly-filtered row collection.  Cross-check against
        ' _providers so a stale checked GUID from a previous enumeration
        ' — one whose provider deregistered — is dropped silently.
        ' TDH can list the same GUID more than once (e.g. a provider with
        ' both a manifest and a MOF registration, or aliases under
        ' different names); keep the first entry rather than throwing on
        ' the duplicate.
        Dim byGuid As New Dictionary(Of Guid, EtwManifestSession.ProviderInfo)
        For Each pi In _providers
            If Not byGuid.ContainsKey(pi.ProviderGuid) Then
                byGuid.Add(pi.ProviderGuid, pi)
            End If
        Next
        Dim providers As New List(Of EtwManifestSession.ProviderInfo)
        _nameByGuid.Clear()
        For Each g In _checkedGuids
            Dim pi As EtwManifestSession.ProviderInfo = Nothing
            If byGuid.TryGetValue(g, pi) Then
                providers.Add(pi)
                _nameByGuid(g) = pi.Name
            End If
        Next

        If providers.Count = 0 Then
            _lblStatus.Text = "Check at least one provider before starting."
            Return
        End If

        Dim level As Byte = 4   ' Informational
        If _cboLevel.SelectedIndex >= 0 Then level = CByte(_cboLevel.SelectedIndex + 1)

        Dim defaultMask As ULong = &HFFFFFFFFFFFFFFFFUL
        If Not TryParseKeywordMask(_txtKeywordMask.Text, defaultMask) Then
            _lblStatus.Text = $"Bad default keyword mask '{_txtKeywordMask.Text}' — expected 0x… hex or decimal."
            Return
        End If

        ' Resolve each provider's effective mask up-front so we can surface
        ' a bad override before touching ETW.  StartSession itself doesn't
        ' vary per-provider today, so drive it row-by-row via a small
        ' helper that reuses the same session handle underneath.
        Dim maskByGuid As New Dictionary(Of Guid, ULong)
        For Each pi In providers
            Dim overrideTxt As String = Nothing
            Dim effective As ULong = defaultMask
            If _keywordOverrides.TryGetValue(pi.ProviderGuid, overrideTxt) Then
                If Not TryParseKeywordMask(overrideTxt, effective) Then
                    _lblStatus.Text = $"Bad keyword override for {pi.Name}: '{overrideTxt}'"
                    Return
                End If
            End If
            maskByGuid(pi.ProviderGuid) = effective
        Next

        Try
            _session = StartSessionPerProvider(providers, level, maskByGuid,
                                                Sub(a) _pending.Enqueue(a),
                                                AddressOf AppUtils.Log)
        Catch ex As Exception
            MessageBox.Show(Me, ex.Message, "Start Trace Failed",
                            MessageBoxButtons.OK, MessageBoxIcon.Warning)
            _lblStatus.Text = $"Start failed: {ex.Message}"
            _session = Nothing
            Return
        End Try

        ' Reset the rolling counters before the first drain hits.
        _totalEvents = 0
        _windowEvents = 0
        _windowStart = DateTime.UtcNow
        _drainTimer.Start()
        SetTraceUiRunning(True)
        _lblStatus.Text = $"Tracing {providers.Count} provider(s).  Session: {_session.SessionName}"
    End Sub

    ' Per-provider mask needs distinct EnableTraceEx2 calls; the shared
    ' StartSession API takes a single mask.  Simplest workaround: start
    ' the session with the widest mask (union of every provider's mask),
    ' then immediately re-enable each provider with its own mask.
    ' EnableTraceEx2 for an already-enabled provider replaces its
    ' settings, so the second call narrows the delivery filter without
    ' re-registering.
    Private Function StartSessionPerProvider(providers As List(Of EtwManifestSession.ProviderInfo),
                                             level As Byte,
                                             maskByGuid As Dictionary(Of Guid, ULong),
                                             onArrival As Action(Of EtwManifestSession.EventArrival),
                                             log As Action(Of String)) As EtwManifestSession.TraceSession
        Dim union As ULong = 0UL
        For Each kv In maskByGuid
            union = union Or kv.Value
        Next
        Dim guids = providers.Select(Function(p) p.ProviderGuid).ToList()
        Dim s = EtwManifestSession.StartSession(guids, level, union, onArrival, log)
        For Each pi In providers
            Dim per As ULong = union
            maskByGuid.TryGetValue(pi.ProviderGuid, per)
            If per <> union Then
                Try
                    EtwManifestSession.EnableProvider(s, pi.ProviderGuid, level, per)
                Catch ex As Exception
                    AppUtils.Log("ETW", $"Per-provider mask for {pi.Name} failed: {ex.Message}")
                End Try
            End If
        Next
        Return s
    End Function

    Private Sub OnStopTrace(sender As Object, e As EventArgs)
        If _session Is Nothing Then Return
        Dim toStop = _session
        _session = Nothing
        _drainTimer.Stop()
        Try
            toStop.Stop()
        Catch ex As Exception
            AppUtils.Log("ETW", $"Stop threw {ex.Message}")
        End Try
        ' One last drain in case the consumer thread queued rows
        ' between the last Tick and the Stop.
        DrainPending(Nothing, EventArgs.Empty)
        SetTraceUiRunning(False)
        _lblStatus.Text = $"Trace stopped.  {_totalEvents:#,0} event(s) captured ({_dgvEvents.RowCount} in view)."
    End Sub

    ' Freeze provider selection + Refresh while a trace is live so
    ' the operator can't check a new provider without restarting the
    ' session (EnableTraceEx2 works post-Start too, but that's out of
    ' scope for the current UI).  When stopping, we let
    ' UpdateStartButtonEnabled decide the Start button state based on
    ' the current selection.
    Private Sub SetTraceUiRunning(running As Boolean)
        _btnStop.Enabled = running
        _btnRefresh.Enabled = Not running
        _dgvProviders.Columns("colEnable").ReadOnly = running
        _dgvProviders.Columns("colKeyword").ReadOnly = running
        _cboLevel.Enabled = Not running
        _txtKeywordMask.Enabled = Not running
        If running Then
            _btnStart.Enabled = False
        Else
            UpdateStartButtonEnabled()
        End If
    End Sub

    ' Toggle Start based on whether at least one provider is in
    ' _checkedGuids.  Reads the set (not the grid rows) so filtering out
    ' every checked row doesn't accidentally disable Start.  Guarded so
    ' Start stays disabled while a trace is already running.
    Private Sub UpdateStartButtonEnabled()
        _btnStart.Enabled = (_session Is Nothing) AndAlso (_checkedGuids.Count > 0)
    End Sub

    ' Dequeue up to DrainBatchCap events per tick and append them to
    ' the backing list.  When we would exceed EventRingCap rows, drop
    ' the oldest so the ring stays bounded by the shared live-ring
    ' memory budget — AppUtils.FormatRingFill surfaces wrap-drops in
    ' the status bar so the operator knows depth is being lost.
    Private Sub DrainPending(sender As Object, e As EventArgs)
        ' Bail if the form is tearing down — a queued Tick could still fire
        ' between Timer.Stop and OnFormClosing returning.
        If _isClosing Then Return

        Dim added As Integer = 0
        Dim batch As New List(Of EventArrival)(DrainBatchCap)
        Dim raw As EtwManifestSession.EventArrival = Nothing

        While added < DrainBatchCap AndAlso _pending.TryDequeue(raw)
            batch.Add(New EventArrival With {
                .Data = raw,
                .DisplayProviderName = ResolveProviderName(raw)
            })
            added += 1
        End While

        _totalEvents += added
        _windowEvents += added
        UpdateRunningStatus()

        If batch.Count = 0 Then Return

        ' Trim the ring first — a single RemoveRange is O(n) once; the
        ' virtual grid's RowCount setter updates in O(1) below.
        Dim overflow = _events.Count + batch.Count - EventRingCap
        If overflow > 0 Then
            _events.RemoveRange(0, Math.Min(overflow, _events.Count))
        End If
        _events.AddRange(batch)
        _dgvEvents.RowCount = _events.Count

        ' Auto-scroll pinned to the bottom (only when the checkbox is on).
        ' Skipped when the user is dragging the selection — grabbing the
        ' scroll thumb should freeze the view.
        If _chkFollowTail.Checked AndAlso _dgvEvents.RowCount > 0 Then
            Try
                _dgvEvents.FirstDisplayedScrollingRowIndex = _dgvEvents.RowCount - 1
            Catch
            End Try
        End If
    End Sub

    Private Function ResolveProviderName(a As EtwManifestSession.EventArrival) As String
        If Not String.IsNullOrEmpty(a.ProviderName) Then Return a.ProviderName
        Dim cached As String = Nothing
        If _nameByGuid.TryGetValue(a.ProviderGuid, cached) Then Return cached
        Return a.ProviderGuid.ToString("B")
    End Function

    Private Sub UpdateRunningStatus()
        If _session Is Nothing Then Return
        Dim elapsed = (DateTime.UtcNow - _windowStart).TotalSeconds
        If elapsed < 1.0 Then Return   ' Update once/second, not once/tick.
        Dim rate = _windowEvents / elapsed
        _lblStatus.Text =
            $"Tracing.  Events: {_totalEvents:#,0} ({rate:0.#}/s).  Session: {_session.SessionName}" &
            AppUtils.FormatRingFill(_totalEvents, _events.Count, EventRingCap)
        _windowEvents = 0
        _windowStart = DateTime.UtcNow
    End Sub

    ' Virtual-mode value pump — the grid asks per visible cell, we format
    ' the requested column of the requested row.  RowIndex is bounded by
    ' RowCount but guard anyway in case a trim races a queued paint.
    Private Sub Events_CellValueNeeded(sender As Object, e As DataGridViewCellValueEventArgs)
        If e.RowIndex < 0 OrElse e.RowIndex >= _events.Count Then Return
        Dim ev = _events(e.RowIndex)
        Dim d = ev.Data
        Select Case e.ColumnIndex
            Case 0 : e.Value = d.Timestamp.ToString("HH:mm:ss.fff")
            Case 1 : e.Value = ev.DisplayProviderName
            Case 2 : e.Value = d.EventId.ToString()
            Case 3 : e.Value = LevelName(d.Level)
            Case 4 : e.Value = d.ProcessId.ToString()
            Case 5 : e.Value = d.ThreadId.ToString()
            Case 6 : e.Value = d.Message
        End Select
    End Sub

    Private Sub Events_CellDoubleClick(sender As Object, e As DataGridViewCellEventArgs)
        If e.RowIndex < 0 Then Return
        ShowSelectedEventDetails()
    End Sub

    Private Sub ShowSelectedEventDetails()
        Dim row = _dgvEvents.CurrentRow
        If row Is Nothing Then Return
        If row.Index < 0 OrElse row.Index >= _events.Count Then Return
        Dim ev = _events(row.Index)
        Using dlg As New EventDetailsDialog(ev)
            dlg.ShowDialog(Me)
        End Using
    End Sub

    Private Sub OnExportCsv(sender As Object, e As EventArgs)
        If _events.Count = 0 Then
            _lblStatus.Text = "No events to export."
            Return
        End If

        Using sfd As New SaveFileDialog() With {
            .Title = "Export ETW events",
            .Filter = "CSV (comma-separated) (*.csv)|*.csv|TSV (tab-separated) (*.tsv)|*.tsv|All files (*.*)|*.*",
            .FileName = $"etw-{DateTime.Now:yyyyMMdd-HHmmss}.csv"
        }
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return

            Dim sep As String = If(sfd.FilterIndex = 2, vbTab, ",")
            Dim useCsv As Boolean = (sep = ",")
            Try
                Using w As New System.IO.StreamWriter(sfd.FileName, False, New UTF8Encoding(True))
                    w.WriteLine(String.Join(sep, {"Time", "Provider", "EventID", "Level",
                                                    "PID", "TID", "Keyword", "Opcode",
                                                    "Task", "Message"}))
                    ' Snapshot the list — DrainPending may fire while we
                    ' write.  ToArray is a shallow copy of the reference
                    ' array, cheap even at 10k rows.
                    For Each ev In _events.ToArray()
                        Dim d = ev.Data
                        Dim cols = {
                            d.Timestamp.ToString("O"),
                            ev.DisplayProviderName,
                            d.EventId.ToString(),
                            LevelName(d.Level),
                            d.ProcessId.ToString(),
                            d.ThreadId.ToString(),
                            $"0x{d.Keyword:X}",
                            d.Opcode.ToString(),
                            d.Task.ToString(),
                            d.Message
                        }
                        If useCsv Then
                            w.WriteLine(String.Join(sep, cols.Select(AddressOf CsvEscape)))
                        Else
                            w.WriteLine(String.Join(sep, cols.Select(Function(c) c.Replace(vbTab, " "c).Replace(vbCr, " "c).Replace(vbLf, " "c))))
                        End If
                    Next
                End Using
                _lblStatus.Text = $"Exported {_events.Count} event(s) → {sfd.FileName}"
            Catch ex As Exception
                MessageBox.Show(Me, ex.Message, "Export failed",
                                MessageBoxButtons.OK, MessageBoxIcon.Warning)
            End Try
        End Using
    End Sub

    Private Shared Function CsvEscape(s As String) As String
        If s Is Nothing Then Return ""
        If s.IndexOfAny(New Char() {","c, """"c, ChrW(13), ChrW(10)}) < 0 Then Return s
        Return """" & s.Replace("""", """""") & """"
    End Function

    Private Shared Function LevelName(level As Byte) As String
        Select Case level
            Case 1 : Return "Crit"
            Case 2 : Return "Err"
            Case 3 : Return "Warn"
            Case 4 : Return "Info"
            Case 5 : Return "Verb"
            Case Else : Return level.ToString()
        End Select
    End Function

    Private Shared Function TryParseKeywordMask(text As String, ByRef mask As ULong) As Boolean
        If String.IsNullOrWhiteSpace(text) Then
            mask = &HFFFFFFFFFFFFFFFFUL
            Return True
        End If
        text = text.Trim()
        If text.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then
            Return ULong.TryParse(text.Substring(2), Globalization.NumberStyles.HexNumber,
                                   Globalization.CultureInfo.InvariantCulture, mask)
        End If
        Return ULong.TryParse(text, mask)
    End Function

    Protected Overrides Sub OnFormClosing(e As FormClosingEventArgs)
        ' Set _isClosing FIRST so any Tick that's already queued in the
        ' message pump exits early instead of touching disposed controls.
        _isClosing = True
        Try
            _drainTimer.Stop()
        Catch
        End Try
        ' Always stop the session before the form's controls unwind —
        ' StopSession joins the consumer thread (up to 2s) so onArrival
        ' can't fire after this returns.
        If _session IsNot Nothing Then
            Try
                _session.Stop()
            Catch
            End Try
            _session = Nothing
        End If
        MyBase.OnFormClosing(e)
    End Sub

    ' Heap-breakdown participation (see HeapReporter.vb).  The events
    ' list is the obvious memory sink on busy providers; _providers +
    ' _nameByGuid typically sum to <1 MiB but worth reporting so a
    ' runaway manifest-enum doesn't hide in the global total.
    Private Sub HeapRegister(sender As Object, e As EventArgs) Handles MyBase.Load
        HeapReporter.Register(Me)
    End Sub

    Private Sub HeapUnregister(sender As Object, e As FormClosedEventArgs) Handles MyBase.FormClosed
        HeapReporter.Unregister(Me)
    End Sub

    Public Sub LogHeapBreakdown() Implements IHeapReportable.LogHeapBreakdown
        Try
            AppUtils.Log("Heap", "EtwProviderExplorerForm field sizes:")
            Dim eventsBytes As Long = CLng(_events.Count) * ApproxEventBytes
            AppUtils.Log("Heap", $"  _events: {_events.Count:N0}/{EventRingCap:N0} rows (approx {HeapFormat.Bytes(eventsBytes)})")
            AppUtils.Log("Heap", $"  _pending (consumer queue): {_pending.Count:N0} events")
            AppUtils.Log("Heap", $"  _providers (full enum snapshot): {_providers.Count:N0} entries")
            AppUtils.Log("Heap", $"  _nameByGuid: {_nameByGuid.Count:N0} entries")
            AppUtils.Log("Heap", $"  _checkedGuids / _keywordOverrides: {_checkedGuids.Count:N0} / {_keywordOverrides.Count:N0}")
            AppUtils.Log("Heap", $"  _totalEvents (lifetime counter): {_totalEvents:N0}")
        Catch ex As Exception
            AppUtils.Log("Heap", $"LogHeapBreakdown error: {ex.Message}")
        End Try
    End Sub

End Class

' ---------------------------------------------------------------------------
' EventDetailsDialog — shows every field of a captured EventArrival in a
' resizable dialog.  The events grid truncates Message and hides
' Keyword/Opcode/Task entirely; this is the escape hatch for reading the
' full payload without exporting.
' ---------------------------------------------------------------------------
Friend Class EventDetailsDialog
    Inherits Form

    Public Sub New(ev As EtwProviderExplorerForm.EventArrival)
        Me.Text = $"Event {ev.Data.EventId} — {ev.DisplayProviderName}"
        Me.StartPosition = FormStartPosition.CenterParent
        Me.Size = New Drawing.Size(720, 520)
        Me.MinimumSize = New Drawing.Size(400, 300)
        Me.ShowInTaskbar = False

        Dim d = ev.Data
        Dim header As New TableLayoutPanel() With {
            .Dock = DockStyle.Top,
            .AutoSize = True,
            .ColumnCount = 2,
            .Padding = New Padding(10)
        }
        header.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        header.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))

        AddRow(header, "Timestamp:", d.Timestamp.ToString("yyyy-MM-dd HH:mm:ss.fff"))
        AddRow(header, "Provider:", $"{ev.DisplayProviderName}  {d.ProviderGuid:B}")
        AddRow(header, "Event ID:", d.EventId.ToString())
        AddRow(header, "Level:", $"{d.Level} ({LevelName(d.Level)})")
        AddRow(header, "Opcode / Task:", $"{d.Opcode} / {d.Task}")
        AddRow(header, "Keyword:", $"0x{d.Keyword:X16}")
        AddRow(header, "Process ID:", d.ProcessId.ToString())
        AddRow(header, "Thread ID:", d.ThreadId.ToString())

        Dim lblMsg As New Label() With {
            .Text = "Message:",
            .AutoSize = True,
            .Padding = New Padding(10, 4, 10, 2),
            .Dock = DockStyle.Top
        }
        Dim txtMsg As New TextBox() With {
            .Multiline = True,
            .ReadOnly = True,
            .ScrollBars = ScrollBars.Both,
            .WordWrap = True,
            .Font = New Drawing.Font("Consolas", 9.0!),
            .Text = If(String.IsNullOrEmpty(d.Message), "(no formatted payload)", d.Message),
            .Dock = DockStyle.Fill
        }
        Dim btnClose As New Button() With {
            .Text = "Close",
            .DialogResult = DialogResult.OK,
            .Dock = DockStyle.Bottom,
            .Height = 32
        }

        Me.Controls.Add(txtMsg)
        Me.Controls.Add(lblMsg)
        Me.Controls.Add(header)
        Me.Controls.Add(btnClose)
        Me.AcceptButton = btnClose
        Me.CancelButton = btnClose
    End Sub

    Private Shared Sub AddRow(t As TableLayoutPanel, label As String, value As String)
        Dim l As New Label() With {.Text = label, .AutoSize = True, .Padding = New Padding(0, 2, 8, 2)}
        Dim v As New TextBox() With {
            .Text = value,
            .ReadOnly = True,
            .BorderStyle = BorderStyle.None,
            .BackColor = SystemColors.Control,
            .Dock = DockStyle.Fill,
            .Font = New Drawing.Font("Consolas", 9.0!)
        }
        t.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        t.Controls.Add(l)
        t.Controls.Add(v)
    End Sub

    Private Shared Function LevelName(level As Byte) As String
        Select Case level
            Case 1 : Return "Critical"
            Case 2 : Return "Error"
            Case 3 : Return "Warning"
            Case 4 : Return "Informational"
            Case 5 : Return "Verbose"
            Case Else : Return level.ToString()
        End Select
    End Function
End Class
