Option Strict On
Option Infer On

Imports System.Drawing
Imports System.Windows.Forms

' Session-scoped picker for handles we've stolen via
' HandleEnumerator.StealHandleFromProc.  Opens with the *destination* PID
' snapshotted from whatever DisplayForm invoked it — that's the target
' that "Plant" writes into.  If you want to plant into a different PID,
' close and reopen from that process's view.
'
' Programmatically built rather than backed by a Designer/.resx so the
' dialog stays self-contained (adding one Form file to the project also
' means updating .vbproj, adding a .Designer.vb, an optional .resx —
' overkill for a two-column picker with one action).
Public Class StolenHandlesForm
    Inherits Form

    Private ReadOnly _destPid As Integer
    Private ReadOnly _grid As DataGridView
    Private ReadOnly _lblStatus As Label
    Private ReadOnly _btnPlant As Button
    Private ReadOnly _btnRefresh As Button
    Private ReadOnly _btnClose As Button
    Private ReadOnly _btnCloseHandle As Button

    Public Sub New(destPid As Integer)
        _destPid = destPid

        Me.Text = $"Stolen Handles — plant destination: PID {destPid}"
        Dim dpi = Me.DeviceDpi / 96.0!
        Me.Size = New Size(CInt(920 * dpi), CInt(400 * dpi))
        Me.MinimumSize = New Size(CInt(600 * dpi), CInt(240 * dpi))
        Me.StartPosition = FormStartPosition.CenterParent
        Me.MinimizeBox = False
        Me.MaximizeBox = True
        Me.ShowInTaskbar = False
        Me.AutoScaleMode = AutoScaleMode.Dpi

        Dim tbl As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 1,
            .RowCount = 3,
            .Padding = New Padding(8)
        }
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))       ' status
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 100))   ' grid
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))       ' buttons
        Me.Controls.Add(tbl)

        _lblStatus = New Label() With {
            .Text = "Loading...",
            .AutoSize = True,
            .Margin = New Padding(0, 0, 0, 6)
        }
        tbl.Controls.Add(_lblStatus, 0, 0)

        _grid = New DataGridView() With {
            .Dock = DockStyle.Fill,
            .AllowUserToAddRows = False,
            .AllowUserToDeleteRows = False,
            .AllowUserToResizeRows = False,
            .ReadOnly = True,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            .MultiSelect = False,
            .RowHeadersVisible = False,
            .AutoGenerateColumns = False,
            .BackgroundColor = SystemColors.Window
        }
        _grid.Columns.Add(New DataGridViewTextBoxColumn() With {.HeaderText = "Src PID", .Width = 70})
        _grid.Columns.Add(New DataGridViewTextBoxColumn() With {.HeaderText = "Src Handle", .Width = 110})
        _grid.Columns.Add(New DataGridViewTextBoxColumn() With {.HeaderText = "Local Handle", .Width = 120})
        _grid.Columns.Add(New DataGridViewTextBoxColumn() With {.HeaderText = "Type", .Width = 130})
        _grid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colName", .HeaderText = "Name", .AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill})
        _grid.Columns.Add(New DataGridViewTextBoxColumn() With {.HeaderText = "Stolen", .Width = 140})
        AppUtils.EnableDoubleBuffering(_grid)
        tbl.Controls.Add(_grid, 0, 1)

        Dim buttonBar As New FlowLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .FlowDirection = FlowDirection.RightToLeft,
            .AutoSize = True,
            .Margin = New Padding(0, 6, 0, 0)
        }
        tbl.Controls.Add(buttonBar, 0, 2)

        _btnClose = New Button() With {.Text = "Close", .AutoSize = True}
        AddHandler _btnClose.Click, Sub() Me.Close()
        buttonBar.Controls.Add(_btnClose)

        _btnCloseHandle = New Button() With {.Text = "Release Local Copy", .AutoSize = True}
        AddHandler _btnCloseHandle.Click, AddressOf OnCloseHandleClick
        buttonBar.Controls.Add(_btnCloseHandle)

        _btnRefresh = New Button() With {.Text = "Refresh", .AutoSize = True}
        AddHandler _btnRefresh.Click, Sub() LoadRows()
        buttonBar.Controls.Add(_btnRefresh)

        _btnPlant = New Button() With {.Text = $"Plant into PID {destPid}", .AutoSize = True}
        AddHandler _btnPlant.Click, AddressOf OnPlantClick
        buttonBar.Controls.Add(_btnPlant)

        AddHandler Me.Load, Sub(s, e) LoadRows()
        AddHandler Me.Shown, Sub(s, e) AppUtils.FreezeFillColumn(_grid.Columns("colName"))
    End Sub

    Private Sub LoadRows()
        _grid.Rows.Clear()
        Dim rows = HandleEnumerator.GetStolenHandles()

        For Each h In rows
            Dim r As New DataGridViewRow()
            r.CreateCells(_grid,
                          h.SourcePid.ToString(),
                          $"0x{h.SourceHandle:X}",
                          $"0x{h.LocalHandle.ToInt64():X}",
                          h.TypeName,
                          h.Name,
                          h.StolenAt.ToString("HH:mm:ss"))
            _grid.Rows.Add(r)
        Next

        _lblStatus.Text = $"{rows.Count} stolen handle(s) held this session. " &
                          $"Selected row's local handle will be duplicated into PID {_destPid}."
        _btnPlant.Enabled = (rows.Count > 0)
        _btnCloseHandle.Enabled = (rows.Count > 0)
    End Sub

    Private Function GetSelectedEntry() As HandleEnumerator.StolenHandleEntry
        If _grid.CurrentRow Is Nothing Then Return Nothing

        ' Grid cells are strings; look up the live entry by (SrcPid, SrcHandle)
        ' so we don't have to reparse the hex or store the entry in the row's
        ' Tag (which risks getting out of sync with the registry).
        Dim srcPid As UInteger
        Dim srcHandle As Long
        If Not UInteger.TryParse(_grid.CurrentRow.Cells(0).Value?.ToString(), srcPid) Then Return Nothing
        Dim srcHexStr = _grid.CurrentRow.Cells(1).Value?.ToString()
        If String.IsNullOrEmpty(srcHexStr) Then Return Nothing
        If srcHexStr.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then
            srcHexStr = srcHexStr.Substring(2)
        End If
        If Not Long.TryParse(srcHexStr, Globalization.NumberStyles.HexNumber,
                             Globalization.CultureInfo.InvariantCulture, srcHandle) Then Return Nothing

        Dim entry As HandleEnumerator.StolenHandleEntry = Nothing
        If HandleEnumerator.TryGetStolenHandle(srcPid, srcHandle, entry) Then Return entry
        Return Nothing
    End Function

    Private Sub OnPlantClick(sender As Object, e As EventArgs)
        Dim entry = GetSelectedEntry()
        If entry Is Nothing Then
            AppUtils.Log("[Plant] No stolen handle selected.")
            Return
        End If

        Dim r = HandleEnumerator.PlantHandleIntoProc(CUInt(_destPid), entry.LocalHandle,
                                                      Sub(m) AppUtils.Log(m))
        If r.Succeeded Then
            AppUtils.Log(
                $"[+] Planted src PID {entry.SourcePid} handle 0x{entry.SourceHandle:X} " &
                $"(Type={entry.TypeName}) into PID {_destPid} as handle 0x{r.DestHandle:X}. " &
                "Note: the destination process will see this handle appear in its handle table.")
        Else
            AppUtils.Log($"[-] Plant failed: {r.Message}")
        End If
    End Sub

    Private Sub OnCloseHandleClick(sender As Object, e As EventArgs)
        Dim entry = GetSelectedEntry()
        If entry Is Nothing Then Return

        Dim confirm = MessageBox.Show(
            Me,
            $"Release our local duplicate of PID {entry.SourcePid} handle 0x{entry.SourceHandle:X}?" &
            vbCrLf & vbCrLf &
            "This closes our copy only — the source's original handle is untouched.  " &
            "Any handles previously planted into other processes remain valid.",
            "Release local copy?",
            MessageBoxButtons.YesNo, MessageBoxIcon.Question)
        If confirm <> DialogResult.Yes Then Return

        If HandleEnumerator.RemoveStolenHandle(entry.SourcePid, entry.SourceHandle) Then
            AppUtils.Log($"[Steal] Released local copy of PID {entry.SourcePid} handle 0x{entry.SourceHandle:X}.")
            LoadRows()
        End If
    End Sub

End Class
