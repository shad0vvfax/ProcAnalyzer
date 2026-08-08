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

    Private ReadOnly _split As SplitContainer
    Private ReadOnly _dgvProviders As DataGridView
    Private ReadOnly _dgvEvents As DataGridView
    Private ReadOnly _txtFilter As TextBox
    Private ReadOnly _btnRefresh As Button
    Private ReadOnly _btnStart As Button
    Private ReadOnly _btnStop As Button
    Private ReadOnly _btnClearEvents As Button
    Private ReadOnly _cboLevel As ComboBox
    Private ReadOnly _txtKeywordMask As TextBox
    Private ReadOnly _lblStatus As Label
    Private ReadOnly _providerCtx As New ContextMenuStrip()

    ' Full unfiltered provider list, kept as the source of truth.
    ' _dgvProviders' Rows collection is just a filtered projection.
    Private _providers As New List(Of EtwManifestSession.ProviderInfo)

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
    Private Const EventRingCap As Integer = 10000
    ' Populated at Start-time so ProviderName lookup for events from
    ' providers with no manifest-published name falls back to the
    ' user-facing name TDH listed in the top pane.
    Private ReadOnly _nameByGuid As New Dictionary(Of Guid, String)()

    Public Sub New()
        Me.Text = "ETW Provider Explorer"
        Me.Size = New Drawing.Size(1400, 800)
        Me.MinimumSize = New Drawing.Size(900, 500)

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

        ' ── Toolbar ────────────────────────────────────────────────
        Dim toolbar As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 7,
            .RowCount = 1,
            .AutoSize = True,
            .Margin = New Padding(0, 0, 0, 6)
        }
        For Each st In New SizeType() {SizeType.AutoSize, SizeType.AutoSize, SizeType.AutoSize,
                                       SizeType.AutoSize, SizeType.AutoSize, SizeType.AutoSize,
                                       SizeType.Percent}
            toolbar.ColumnStyles.Add(New ColumnStyle(st, 100.0!))
        Next
        toolbar.RowStyles.Add(New RowStyle(SizeType.AutoSize))

        _btnRefresh = New Button() With {.Text = "Refresh Providers", .AutoSize = True, .Margin = New Padding(0, 0, 6, 0)}
        ' Start is enabled iff at least one provider row is checked
        ' (kept in sync by Providers_CellValueChanged / _CurrentCellDirtyStateChanged
        ' below).  Initial state is "no checks yet" → disabled.
        _btnStart = New Button() With {.Text = "Start Trace", .AutoSize = True, .Enabled = False, .Margin = New Padding(0, 0, 6, 0)}
        _btnStop = New Button() With {.Text = "Stop Trace", .AutoSize = True, .Enabled = False, .Margin = New Padding(0, 0, 12, 0)}
        _btnClearEvents = New Button() With {.Text = "Clear Events", .AutoSize = True, .Margin = New Padding(0, 0, 12, 0)}

        Dim lblLevel As New Label() With {.Text = "Level:", .AutoSize = True, .Anchor = AnchorStyles.Left Or AnchorStyles.Right, .TextAlign = Drawing.ContentAlignment.MiddleLeft, .Margin = New Padding(0, 4, 4, 0)}
        ' Anchor = None centres the ComboBox in its TableLayoutPanel
        ' cell.  Default (Top | Left) would sit it flush at the top,
        ' which visually stagger-lifts it above the AutoSize buttons
        ' whose taller natural height sets the row's baseline.
        _cboLevel = New ComboBox() With {
            .DropDownStyle = ComboBoxStyle.DropDownList,
            .Width = 130,
            .Anchor = AnchorStyles.None,
            .Margin = New Padding(0, 0, 12, 0)
        }
        _cboLevel.Items.AddRange(New Object() {
            "1 - Critical",
            "2 - Error",
            "3 - Warning",
            "4 - Informational",
            "5 - Verbose"
        })
        _cboLevel.SelectedIndex = 3   ' Informational

        Dim lblKw As New Label() With {.Text = "Keyword mask:", .AutoSize = True, .Anchor = AnchorStyles.Left Or AnchorStyles.Right, .TextAlign = Drawing.ContentAlignment.MiddleLeft, .Margin = New Padding(0, 4, 4, 0)}
        _txtKeywordMask = New TextBox() With {.Text = "0xFFFFFFFFFFFFFFFF", .Width = 180}

        AddHandler _btnRefresh.Click, Sub() RefreshAsync().FireAndForget()
        AddHandler _btnClearEvents.Click, Sub() _dgvEvents.Rows.Clear()
        AddHandler _btnStart.Click, AddressOf OnStartTrace
        AddHandler _btnStop.Click, AddressOf OnStopTrace

        _drainTimer.Interval = DrainIntervalMs
        AddHandler _drainTimer.Tick, AddressOf DrainPending

        toolbar.Controls.Add(_btnRefresh, 0, 0)
        toolbar.Controls.Add(_btnStart, 1, 0)
        toolbar.Controls.Add(_btnStop, 2, 0)
        toolbar.Controls.Add(_btnClearEvents, 3, 0)
        toolbar.Controls.Add(lblLevel, 4, 0)
        toolbar.Controls.Add(_cboLevel, 5, 0)
        Dim rightGroup As New TableLayoutPanel() With {.Dock = DockStyle.Fill, .AutoSize = True, .ColumnCount = 3, .RowCount = 1}
        rightGroup.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        rightGroup.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        rightGroup.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        rightGroup.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        _txtFilter = New TextBox() With {.Dock = DockStyle.Fill, .PlaceholderText = "Filter providers (name or GUID contains…)"}
        AddHandler _txtFilter.TextChanged, Sub() RepopulateProviders()
        rightGroup.Controls.Add(_txtFilter, 0, 0)
        rightGroup.Controls.Add(lblKw, 1, 0)
        rightGroup.Controls.Add(_txtKeywordMask, 2, 0)
        toolbar.Controls.Add(rightGroup, 6, 0)
        tbl.Controls.Add(toolbar, 0, 0)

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
        ' The Notes column doubles as an on-demand "View Keywords / Levels"
        ' target: right-click a row → we populate this cell for that row.
        _dgvProviders.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colNotes", .HeaderText = "Notes", .AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill, .ReadOnly = True})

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
        AddHandler _dgvProviders.CellValueChanged, Sub(sender_, e_)
                                                       If e_.ColumnIndex = _dgvProviders.Columns("colEnable").Index Then
                                                           UpdateStartButtonEnabled()
                                                       End If
                                                   End Sub

        _split.Panel1.Controls.Add(_dgvProviders)

        ' Events grid — layout only in this phase; population comes in E5.
        _dgvEvents = New DataGridView() With {
            .Dock = DockStyle.Fill,
            .ReadOnly = True,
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
        AppUtils.EnableDoubleBuffering(_dgvEvents)
        _dgvEvents.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colTs", .HeaderText = "Time", .Width = 100})
        _dgvEvents.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colProv", .HeaderText = "Provider", .Width = 260})
        _dgvEvents.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colEid", .HeaderText = "Event ID", .Width = 70})
        _dgvEvents.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colLvl", .HeaderText = "Level", .Width = 60})
        _dgvEvents.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colPid", .HeaderText = "PID", .Width = 60})
        _dgvEvents.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colTid", .HeaderText = "TID", .Width = 60})
        _dgvEvents.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colMsg", .HeaderText = "Message", .AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill})
        _split.Panel2.Controls.Add(_dgvEvents)

        tbl.Controls.Add(_split, 0, 1)

        _lblStatus = New Label() With {.Dock = DockStyle.Fill, .AutoEllipsis = True, .Text = "Click Refresh Providers to enumerate."}
        tbl.Controls.Add(_lblStatus, 0, 2)

        AddHandler Me.Shown, Sub(s, e)
                                 ' Give the split a sensible 60/40 top/bottom now
                                 ' that the container has a real ClientSize.
                                 Try
                                     _split.SplitterDistance = CInt(_split.ClientSize.Height * 0.6)
                                 Catch
                                 End Try
                                 AppUtils.FreezeFillColumn(_dgvProviders.Columns("colNotes"))
                                 AppUtils.FreezeFillColumn(_dgvEvents.Columns("colMsg"))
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
                _dgvProviders.CurrentCell = _dgvProviders.Rows(hit.RowIndex).Cells(1)
            Catch
            End Try
        End If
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
        _dgvProviders.Rows.Clear()
        Dim filter = _txtFilter.Text
        Dim src = If(String.IsNullOrWhiteSpace(filter),
                     _providers.AsEnumerable(),
                     _providers.Where(Function(p)
                                          Return p.Name.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0 OrElse
                                                 p.ProviderGuid.ToString().IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0
                                      End Function))
        For Each p In src
            Dim idx = _dgvProviders.Rows.Add(False, p.Name, p.ProviderGuid.ToString("B"), If(p.IsMof, "MOF", "Manifest"), "")
            _dgvProviders.Rows(idx).Tag = p
            If p.IsMof Then
                ' Manifest-driven decoding won't work for MOF payloads;
                ' the checkbox stays actionable (Phase E3+ can still
                ' enable them into a session, they just won't render
                ' nicely).  Colour the row to warn.
                _dgvProviders.Rows(idx).DefaultCellStyle.ForeColor = Drawing.Color.SlateGray
            End If
        Next
    End Sub

    ' Populates the Notes cell of the currently-selected provider row
    ' with its keyword and level lists.  Kept lazy so a fresh
    ' enumeration doesn't stall on ~2000 TDH calls up-front.
    Private Sub ProviderMenu_ViewFields(sender As Object, e As EventArgs)
        Dim row = _dgvProviders.CurrentRow
        If row Is Nothing Then Return
        Dim p = TryCast(row.Tag, EtwManifestSession.ProviderInfo)
        If p Is Nothing Then Return

        Me.Cursor = Cursors.WaitCursor
        Dim kws As List(Of EtwManifestSession.FieldEntry) = Nothing
        Dim lvls As List(Of EtwManifestSession.FieldEntry) = Nothing
        Try
            kws = EtwManifestSession.EnumerateKeywords(p.ProviderGuid)
            lvls = EtwManifestSession.EnumerateLevels(p.ProviderGuid)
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

        Dim guids As New List(Of Guid)
        _nameByGuid.Clear()
        For Each row As DataGridViewRow In _dgvProviders.Rows
            If CBool(row.Cells("colEnable").Value) Then
                Dim p = TryCast(row.Tag, EtwManifestSession.ProviderInfo)
                If p IsNot Nothing Then
                    guids.Add(p.ProviderGuid)
                    _nameByGuid(p.ProviderGuid) = p.Name
                End If
            End If
        Next

        If guids.Count = 0 Then
            _lblStatus.Text = "Check at least one provider before starting."
            Return
        End If

        Dim level As Byte = 4   ' Informational
        If _cboLevel.SelectedIndex >= 0 Then level = CByte(_cboLevel.SelectedIndex + 1)

        Dim mask As ULong = &HFFFFFFFFFFFFFFFFUL
        If Not TryParseKeywordMask(_txtKeywordMask.Text, mask) Then
            _lblStatus.Text = $"Bad keyword mask '{_txtKeywordMask.Text}' — expected 0x… hex or decimal."
            Return
        End If

        Try
            _session = EtwManifestSession.StartSession(
                guids, level, mask,
                Sub(a) _pending.Enqueue(a),
                AddressOf AppUtils.Log)
        Catch ex As Exception
            MessageBox.Show(Me, ex.Message, "Start Trace Failed",
                            MessageBoxButtons.OK, MessageBoxIcon.Warning)
            _lblStatus.Text = $"Start failed: {ex.Message}"
            _session = Nothing
            Return
        End Try

        _drainTimer.Start()
        SetTraceUiRunning(True)
        _lblStatus.Text = $"Tracing {guids.Count} provider(s).  Session: {_session.SessionName}"
    End Sub

    Private Sub OnStopTrace(sender As Object, e As EventArgs)
        If _session Is Nothing Then Return
        Dim toStop = _session
        _session = Nothing
        _drainTimer.Stop()
        Try
            toStop.Stop()
        Catch ex As Exception
            AppUtils.Log($"[ETW] Stop threw {ex.Message}")
        End Try
        ' One last drain in case the consumer thread queued rows
        ' between the last Tick and the Stop.
        DrainPending(Nothing, EventArgs.Empty)
        SetTraceUiRunning(False)
        _lblStatus.Text = $"Trace stopped.  {_dgvEvents.RowCount} event(s) captured."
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
        _cboLevel.Enabled = Not running
        _txtKeywordMask.Enabled = Not running
        If running Then
            _btnStart.Enabled = False
        Else
            UpdateStartButtonEnabled()
        End If
    End Sub

    ' Toggle Start based on whether at least one provider row is
    ' checked.  Called on every check-box commit and on trace stop.
    Private Sub UpdateStartButtonEnabled()
        Dim anyChecked As Boolean = False
        For Each row As DataGridViewRow In _dgvProviders.Rows
            If CBool(row.Cells("colEnable").Value) Then
                anyChecked = True
                Exit For
            End If
        Next
        _btnStart.Enabled = anyChecked
    End Sub

    ' Dequeue up to DrainBatchCap events per tick and append them to
    ' the event grid.  When we would exceed EventRingCap rows, drop
    ' the oldest so the grid stays bounded (busy providers can push
    ' thousands per second — the human can't read faster than the
    ' ring wraps, but the RECENT view stays live).
    Private Sub DrainPending(sender As Object, e As EventArgs)
        Dim added As Integer = 0
        Dim batch As New List(Of Object())(DrainBatchCap)
        Dim arrival As EtwManifestSession.EventArrival = Nothing

        While added < DrainBatchCap AndAlso _pending.TryDequeue(arrival)
            Dim provName As String = arrival.ProviderName
            If String.IsNullOrEmpty(provName) Then
                Dim cached As String = Nothing
                If _nameByGuid.TryGetValue(arrival.ProviderGuid, cached) Then
                    provName = cached
                Else
                    provName = arrival.ProviderGuid.ToString("B")
                End If
            End If
            batch.Add(New Object() {
                arrival.Timestamp.ToString("HH:mm:ss.fff"),
                provName,
                arrival.EventId.ToString(),
                LevelName(arrival.Level),
                arrival.ProcessId.ToString(),
                arrival.ThreadId.ToString(),
                arrival.Message
            })
            added += 1
        End While

        If batch.Count = 0 Then Return

        _dgvEvents.SuspendLayout()
        Try
            ' Trim the ring first — Rows.Add is cheaper than
            ' Rows.RemoveAt for large row counts, so front-trim in a
            ' single pass.
            Dim overflow = _dgvEvents.RowCount + batch.Count - EventRingCap
            If overflow > 0 Then
                Dim rows As New List(Of DataGridViewRow)(overflow)
                For i As Integer = 0 To Math.Min(overflow, _dgvEvents.RowCount) - 1
                    rows.Add(_dgvEvents.Rows(i))
                Next
                For Each r In rows
                    _dgvEvents.Rows.Remove(r)
                Next
            End If
            For Each cells In batch
                _dgvEvents.Rows.Add(cells)
            Next
        Finally
            _dgvEvents.ResumeLayout()
        End Try
    End Sub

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
        ' Always stop the session before the form's controls unwind —
        ' the consumer thread has a delegate reference to a member
        ' method, and letting the form disappear underneath it would
        ' crash the next event dispatch.
        If _session IsNot Nothing Then
            Try
                _drainTimer.Stop()
                _session.Stop()
            Catch
            End Try
            _session = Nothing
        End If
        MyBase.OnFormClosing(e)
    End Sub

End Class
