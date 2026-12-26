Option Strict On
Option Infer On

Imports System.ComponentModel
Imports System.Threading
Imports System.Threading.Tasks

Public Class HexEditorForm
    Implements IHeapReportable

    ' Either a HexFileProvider (file-backed) or a HexMemoryProvider (byte array).
    ' Both expose GetRow, WriteBytes, TotalRows, HasUnsavedEdits, and Dispose.
    ' We store them as Object and dispatch via TypeOf so we don't need a shared
    ' interface (avoids modifying HexFileProvider's public surface).
    Private _provider As Object      ' HexFileProvider | HexMemoryProvider | Nothing
    Private _isMemoryMode As Boolean ' True when loaded from a live memory snapshot
    ' True when the buffer has no writable backing (memory view loaded with
    ' processId = 0, e.g. a snippet's transient output buffer). Suppresses the
    ' "Edit Bytes..." context menu so we don't prompt the user with the live-
    ' patch confirmation for a write that would silently no-op.
    Private _isReadOnly As Boolean
    Private Const BytesPerRow As Integer = 16

    ' Instance-owned GDI / UI resources that WinForms does not auto-dispose:
    ' Control.Font and ContextMenuStrip bound to Control.ContextMenuStrip
    ' both leak unless we release them explicitly in OnFormClosing.
    Private _gridFont As Font
    Private _ctxMenu As ContextMenuStrip

    ' Shared GDI cache for CellPainting.  Selection paint fires ~50×33 cells
    ' per visible redraw; allocating fresh brushes / pen / StringFormat per
    ' cell was burning ~5000 small GDI objects per scroll tick.  Shared
    ' ReadOnly so a user who opens multiple hex editors doesn't allocate N
    ' copies of the same four handles.
    Private Shared ReadOnly SelectionBack As Color = Color.FromArgb(0, 120, 215)
    Private Shared ReadOnly SelectionBorder As Color = Color.FromArgb(0, 90, 180)
    Private Shared ReadOnly SelectionBrush As New SolidBrush(SelectionBack)
    Private Shared ReadOnly SelectionBorderPen As New Pen(SelectionBorder)
    ' Pane-divider separator — redrawn under a highlight so the pane
    ' boundary stays visible.  Matches the DGV's default GridColor
    ' (SystemColors.ControlDark); if the GridColor is ever customized
    ' here, swap this for an instance Pen refreshed when it changes.
    Private Shared ReadOnly DividerPen As New Pen(SystemColors.ControlDark)
    Private Shared ReadOnly CenteredFormat As New StringFormat() With {
        .Alignment = StringAlignment.Center,
        .LineAlignment = StringAlignment.Center
    }

    ' Cancellation for background Find scans — a new search cancels the
    ' previous one, and OnFormClosing cancels + disposes the last outstanding
    ' CTS so a running scan on a thread-pool worker finishes quickly.
    Private _searchCts As CancellationTokenSource

    ' ── Public entry points ──────────────────────────────────────────────────

    Public Sub LoadFile(filePath As String)
        If String.IsNullOrWhiteSpace(filePath) Then
            AppUtils.Log("HexEditor", "No file path provided.")
            Return
        End If

        If Not System.IO.File.Exists(filePath) Then
            AppUtils.Log("HexEditor", $"File not found: {filePath}")
            Return
        End If

        _isMemoryMode = False
        _isReadOnly = False
        Dim fileBytes As Long = New System.IO.FileInfo(filePath).Length
        Me.Text = $"Hex Editor — {System.IO.Path.GetFileName(filePath)}  ({fileBytes:#,0} bytes)"
        Me.Cursor = Cursors.WaitCursor
        Try
            OpenHexFile(filePath)
        Catch ex As Exception
            ' FileNotFound (lost between the Exists check and the open),
            ' UnauthorizedAccess (ACL denied), IO (file locked exclusively).
            ' Log and leave the grid empty instead of crashing the handler.
            AppUtils.Log("HexEditor", $"Failed to open '{filePath}': {ex.Message}")
            DataGridView1.RowCount = 0
            Me.Text = "Hex Editor"
        Finally
            Me.Cursor = Cursors.Default
        End Try
    End Sub

    ' Loads a raw byte array from a live memory region into the hex editor.
    ' baseAddress is the virtual address of data(0) in the target process,
    ' used as the starting value for the Offset column.
    ' processId is the PID of the source process; edits will be written live
    ' via WriteProcessMemory.  Pass 0 to disable live write-back.
    Public Sub LoadBytes(data() As Byte,
                         Optional title As String = "",
                         Optional baseAddress As Long = 0,
                         Optional processId As Integer = 0)
        If data Is Nothing OrElse data.Length = 0 Then
            AppUtils.Log("HexEditor", "No data provided.")
            Return
        End If

        _isMemoryMode = True
        ' No live process to write back to → treat the view as read-only. This
        ' covers e.g. a snippet's transient output buffer where editing bytes
        ' would only mutate an in-memory copy that dies with the form.
        _isReadOnly = (processId = 0)
        Dim displayTitle As String = If(String.IsNullOrEmpty(title), "Memory Region", title)
        Dim readOnlySuffix As String = If(_isReadOnly, "  [read-only]", "")
        Me.Text = $"Hex Editor — {displayTitle}  ({data.Length:#,0} bytes){readOnlySuffix}"

        DataGridView1.Visible = True

        DisposeProvider()
        ClearByteSelection()

        Dim mp As New HexMemoryProvider(data, BytesPerRow, baseAddress, processId)
        _provider = mp

        If mp.TotalRows > Integer.MaxValue Then
            AppUtils.Log("HexEditor", "Region is too large for full-row virtualization.")
            DataGridView1.RowCount = 0
            Return
        End If

        DataGridView1.RowCount = CInt(mp.TotalRows)
        DataGridView1.Refresh()

        AppUtils.Log("HexEditor", $"Loaded {data.Length} bytes into memory view.")
    End Sub

    ' Scroll the grid to a specific byte offset and highlight length bytes
    ' starting there. Offset is a 0-based index into the currently-loaded
    ' buffer — not a virtual address, so callers looking at PE RVAs must
    ' translate first (PeInspector.RvaToOffset). Clamps silently to the
    ' provider's total length; a 0/negative offset scrolls to the top.
    ' No-op if no data is loaded.
    Public Sub SeekToOffset(offset As Long, Optional length As Integer = 1)
        If _provider Is Nothing Then Return
        Dim total As Long = ProviderTotalLength()
        If total <= 0 Then Return
        If offset < 0 Then offset = 0
        If offset >= total Then offset = total - 1
        If length < 1 Then length = 1
        If offset + length > total Then length = CInt(total - offset)

        Dim targetRow As Integer = CInt(offset \ BytesPerRow)
        If targetRow < 0 Then targetRow = 0
        If targetRow >= DataGridView1.RowCount Then targetRow = DataGridView1.RowCount - 1

        ' Same linear-byte-index space the mouse-drag selection uses, so the
        ' existing CellPainting highlight applies without any special case.
        _selAnchorByte = offset
        _selCurrentByte = offset + length - 1

        Try
            ' Scroll so the target row sits about a third of the way down the
            ' visible area — same feel as most editors' "Go to line": the hit
            ' isn't glued to the top edge, and there's a little context above.
            Dim displayed As Integer = DataGridView1.DisplayedRowCount(includePartialRow:=False)
            Dim padding As Integer = Math.Max(0, displayed \ 3)
            Dim firstRow As Integer = Math.Max(0, targetRow - padding)
            If firstRow < DataGridView1.RowCount Then
                DataGridView1.FirstDisplayedScrollingRowIndex = firstRow
            End If
            ' Move the current cell so keyboard focus lands at the target,
            ' but leave the grid's own multi-cell selection off — the custom
            ' paint we drew above is doing the highlight.
            Dim col As Integer = HexColStart + CInt(offset Mod BytesPerRow)
            If col >= 0 AndAlso col < DataGridView1.ColumnCount Then
                DataGridView1.CurrentCell = DataGridView1.Rows(targetRow).Cells(col)
            End If
        Catch
        End Try

        DataGridView1.Invalidate()
        UpdateInspector()
    End Sub

    Private Sub SetupGrid()
        ' Single tracked Font instance — WinForms doesn't dispose Control.Font
        ' during Dispose, so the one allocated here lives in _gridFont and is
        ' released in OnFormClosing.
        _gridFont = New Font("Consolas", 10)
        With DataGridView1
            .Font = _gridFont
            ' 24px matches HexDiffViewerForm — overrides the designer's 28
            ' so the two widgets stay in lockstep across designer regens.
            .RowTemplate.Height = 24
            .CellBorderStyle = DataGridViewCellBorderStyle.None
            .AllowUserToResizeColumns = False

            .Columns.Clear()

            .Columns.Add("Offset", "Offset")
            For i As Integer = 0 To BytesPerRow - 1
                .Columns.Add($"Byte{i}", i.ToString("X1"))
            Next
            For i As Integer = 0 To BytesPerRow - 1
                .Columns.Add($"Ascii{i}", i.ToString("X1"))
            Next

            .Columns("Offset").Width = 150
            For i As Integer = 0 To BytesPerRow - 1
                .Columns($"Byte{i}").Width = 26
                .Columns($"Byte{i}").HeaderCell.Style.Alignment = DataGridViewContentAlignment.MiddleCenter
            Next
            For i As Integer = 0 To BytesPerRow - 1
                .Columns($"Ascii{i}").Width = 16
                .Columns($"Ascii{i}").HeaderCell.Style.Alignment = DataGridViewContentAlignment.MiddleCenter
            Next

            ' Thicker dividers mark the boundary between the three panes
            ' (Offset | Hex | ASCII) now that ASCII is itself many columns.
            .Columns("Offset").DividerWidth = 1
            .Columns($"Byte{BytesPerRow - 1}").DividerWidth = 1

            ' The highlight is painted by DataGridView1_CellPainting; the grid's
            ' own selection model is used only for click/drag hit-testing.
            ' Disable native multi-cell rectangle select to avoid two competing
            ' visuals.
            .SelectionMode = DataGridViewSelectionMode.CellSelect
            .MultiSelect = False

            ' Kill the DGV's built-in selection tint by matching its colours
            ' to the unselected background/foreground. CurrentCell defaults
            ' to (0,0) on init so DGV would otherwise paint that cell blue
            ' before the user has clicked anything — a stale visual that
            ' has nothing to do with our own selection state.
            .DefaultCellStyle.SelectionBackColor = .DefaultCellStyle.BackColor
            .DefaultCellStyle.SelectionForeColor = .DefaultCellStyle.ForeColor
        End With

        ' Context menu for editing.  Tracked in _ctxMenu so OnFormClosing
        ' can Dispose it — Control.Dispose does not cascade-dispose a
        ' ContextMenuStrip assigned via Control.ContextMenuStrip.
        _ctxMenu = New ContextMenuStrip()
        Dim editItem As New ToolStripMenuItem("Edit Bytes...")
        AddHandler editItem.Click, AddressOf EditBytes_Click
        _ctxMenu.Items.Add(editItem)

        ' "Resolve as API hash…" — treats the current selection (or the
        ' 4 bytes at the cursor if nothing is selected) as a 32-bit LE hash
        ' and opens the resolver with it prefilled.  Available in read-only
        ' views too, since resolving a constant doesn't need write access.
        Dim hashItem As New ToolStripMenuItem("Resolve as API hash…")
        AddHandler hashItem.Click, AddressOf ResolveAsApiHash_Click
        _ctxMenu.Items.Add(hashItem)

        AddHandler _ctxMenu.Opening, AddressOf DgvContextMenu_Opening
        DataGridView1.ContextMenuStrip = _ctxMenu
    End Sub

    ' ── Continuous byte-range selection ──────────────────────────────────────
    '
    ' DataGridView's built-in CellSelect mode only supports rectangular
    ' multi-cell selection (same column range on every row), which can't
    ' represent "byte 5 of row 2 through byte 3 of row 5" — a hex editor needs
    ' a linear/staircase range instead (rest of the first row, full middle
    ' rows, start of the last row). So selection is tracked here as two plain
    ' linear byte indices (row * BytesPerRow + column) rather than through the
    ' grid's own .Selected state, and the highlight is custom-painted in
    ' DataGridView1_CellPainting based on whether a cell's linear index falls
    ' between them. This also means selection survives scrolling/virtualization
    ' for free — no per-cell flags to maintain, just two Long values.

    Private _selAnchorByte As Long = -1   ' linear byte index where the selection started
    Private _selCurrentByte As Long = -1  ' linear byte index of the other end of the selection
    Private _isDraggingSelection As Boolean = False

    ' Column ranges for the two selectable panes. Both map onto the same
    ' linear byte-index space so a selection drawn from either pane (or
    ' dragged from one into the other) highlights consistently in both —
    ' that's what lets clicking/dragging in the ASCII pane work exactly
    ' like clicking/dragging in the Hex pane.
    Private Const HexColStart As Integer = 1
    Private Const HexColEnd As Integer = BytesPerRow
    Private Const AsciiColStart As Integer = BytesPerRow + 1
    Private Const AsciiColEnd As Integer = BytesPerRow * 2

    Private Function IsByteColumn(columnIndex As Integer) As Boolean
        Return (columnIndex >= HexColStart AndAlso columnIndex <= HexColEnd) OrElse
               (columnIndex >= AsciiColStart AndAlso columnIndex <= AsciiColEnd)
    End Function

    Private Function CellToByteIndex(rowIndex As Integer, columnIndex As Integer) As Long
        If columnIndex >= HexColStart AndAlso columnIndex <= HexColEnd Then
            Return CLng(rowIndex) * BytesPerRow + (columnIndex - HexColStart)
        ElseIf columnIndex >= AsciiColStart AndAlso columnIndex <= AsciiColEnd Then
            Return CLng(rowIndex) * BytesPerRow + (columnIndex - AsciiColStart)
        Else
            Return -1
        End If
    End Function

    Private Sub ClearByteSelection()
        _selAnchorByte = -1
        _selCurrentByte = -1
        DataGridView1.Invalidate()
        UpdateInspector()
    End Sub

    Private Sub DataGridView1_MouseDown(sender As Object, e As MouseEventArgs) Handles DataGridView1.MouseDown
        If e.Button <> MouseButtons.Left Then Return
        Dim hit = DataGridView1.HitTest(e.X, e.Y)

        ' Row-header or Offset-column click — convenience shortcut to select
        ' an entire row's worth of bytes in one click.  Row headers are
        ' hidden by default so the Offset column is the only reachable
        ' trigger today; the row-header branch stays wired in case headers
        ' get turned back on.
        If hit.RowIndex >= 0 AndAlso (hit.ColumnIndex = -1 OrElse hit.ColumnIndex = 0) Then
            Dim rowStart As Long = CLng(hit.RowIndex) * BytesPerRow
            Dim rowEnd As Long = rowStart + BytesPerRow - 1
            If (Control.ModifierKeys And Keys.Shift) = Keys.Shift AndAlso _selAnchorByte >= 0 Then
                _selCurrentByte = If(rowEnd >= _selAnchorByte, rowEnd, rowStart)
            Else
                _selAnchorByte = rowStart
                _selCurrentByte = rowEnd
            End If
            _isDraggingSelection = True
            DataGridView1.ClearSelection()
            DataGridView1.Invalidate()
            UpdateInspector()
            Return
        End If

        If hit.RowIndex < 0 OrElse Not IsByteColumn(hit.ColumnIndex) Then
            ' Click outside both panes (Offset, headers, blank area) — clear selection.
            ClearByteSelection()
            Return
        End If

        Dim byteIdx As Long = CellToByteIndex(hit.RowIndex, hit.ColumnIndex)

        If (Control.ModifierKeys And Keys.Shift) = Keys.Shift AndAlso _selAnchorByte >= 0 Then
            _selCurrentByte = byteIdx   ' extend the existing selection
        Else
            _selAnchorByte = byteIdx    ' start a brand-new selection
            _selCurrentByte = byteIdx
        End If

        _isDraggingSelection = True
        DataGridView1.ClearSelection()
        DataGridView1.Invalidate()
        UpdateInspector()
    End Sub

    Private Sub DataGridView1_MouseMove(sender As Object, e As MouseEventArgs) Handles DataGridView1.MouseMove
        If Not _isDraggingSelection Then Return

        Dim hit = DataGridView1.HitTest(e.X, e.Y)
        If hit.RowIndex < 0 Then Return

        ' Clamp to the combined Hex+Ascii range so dragging into the Offset
        ' column (or slightly past the grid edge) still extends sensibly,
        ' and dragging from one pane straight into the other just works —
        ' there's no gap column between them.
        Dim col As Integer = hit.ColumnIndex
        If col < HexColStart Then
            col = HexColStart
        ElseIf col > AsciiColEnd Then
            col = AsciiColEnd
        End If

        Dim byteIdx As Long = CellToByteIndex(hit.RowIndex, col)
        If byteIdx <> _selCurrentByte Then
            _selCurrentByte = byteIdx
            DataGridView1.Invalidate()
            UpdateInspector()
        End If
    End Sub

    Private Sub DataGridView1_MouseUp(sender As Object, e As MouseEventArgs) Handles DataGridView1.MouseUp
        _isDraggingSelection = False
        UpdateInspector()
    End Sub

    Private Sub DataGridView1_CellPainting(sender As Object, e As DataGridViewCellPaintingEventArgs) Handles DataGridView1.CellPainting
        If e.RowIndex < 0 OrElse _selAnchorByte < 0 Then Return

        Dim lo As Long = Math.Min(_selAnchorByte, _selCurrentByte)
        Dim hi As Long = Math.Max(_selAnchorByte, _selCurrentByte)

        ' DividerWidth > 0 on the Offset col and the last Hex col — exclude
        ' those pixels from the fill so the pane boundary separator stays
        ' visible under the selection highlight.
        Dim colDivider As Integer = DataGridView1.Columns(e.ColumnIndex).DividerWidth
        Dim fillRect As Rectangle = e.CellBounds
        If colDivider > 0 Then
            fillRect = New Rectangle(fillRect.X, fillRect.Y,
                                      Math.Max(0, fillRect.Width - colDivider), fillRect.Height)
        End If

        ' Offset column gets a solid highlight on any row that contains
        ' part of the selection — same anchor cue the diff viewer uses.
        If e.ColumnIndex = 0 Then
            Dim rowFirst As Long = CLng(e.RowIndex) * BytesPerRow
            Dim rowLast As Long = rowFirst + BytesPerRow - 1
            If rowLast < lo OrElse rowFirst > hi Then Return

            e.Graphics.FillRectangle(SelectionBrush, fillRect)
            Dim text As String = If(e.Value?.ToString(), "")
            e.Graphics.DrawString(text, e.CellStyle.Font, Brushes.White,
                                   CType(fillRect, RectangleF), CenteredFormat)
            If colDivider > 0 Then
                Dim x As Integer = e.CellBounds.Right - colDivider
                e.Graphics.DrawLine(DividerPen, x, e.CellBounds.Y, x, e.CellBounds.Bottom - 1)
            End If
            e.Handled = True
            Return
        End If

        If Not IsByteColumn(e.ColumnIndex) Then Return

        Dim byteIdx As Long = CellToByteIndex(e.RowIndex, e.ColumnIndex)
        If byteIdx < lo OrElse byteIdx > hi Then Return

        ' Manual paint: fill, draw the value in white for contrast, outline.
        e.Graphics.FillRectangle(SelectionBrush, fillRect)
        Dim text2 As String = If(e.Value?.ToString(), "")
        e.Graphics.DrawString(text2, e.CellStyle.Font, Brushes.White,
                               CType(fillRect, RectangleF), CenteredFormat)
        e.Graphics.DrawRectangle(SelectionBorderPen, fillRect.X, fillRect.Y,
                                  fillRect.Width - 1, fillRect.Height - 1)
        If colDivider > 0 Then
            Dim x As Integer = e.CellBounds.Right - colDivider
            e.Graphics.DrawLine(DividerPen, x, e.CellBounds.Y, x, e.CellBounds.Bottom - 1)
        End If
        e.Handled = True
    End Sub

    Private Sub DgvContextMenu_Opening(sender As Object, e As System.ComponentModel.CancelEventArgs)
        ' Suppress entirely if no data is loaded — there is nothing sensible
        ' any menu item can do.  Otherwise show the menu and per-item enable
        ' state is decided by the individual handlers (Edit Bytes needs both
        ' a selection and a writable backing; Resolve as API hash only needs
        ' the buffer to exist).
        If _provider Is Nothing Then
            e.Cancel = True
            Return
        End If
        Dim menu As ContextMenuStrip = CType(sender, ContextMenuStrip)
        For Each item As ToolStripItem In menu.Items
            Select Case item.Text
                Case "Edit Bytes..."
                    item.Enabled = (_selAnchorByte >= 0 AndAlso Not _isReadOnly)
                Case "Resolve as API hash…"
                    item.Enabled = True
            End Select
        Next
    End Sub

    ' Reads up to 4 bytes at the current selection (or the cursor if the
    ' selection is a single byte), reassembles them as a little-endian
    ' UInt32, and hands that to the API-hash resolver as a preset target.
    ' Little-endian because that's how a stored 32-bit constant appears in
    ' memory on x86/x64 — matches how the user actually sees hashes embedded
    ' in shellcode.
    Private Sub ResolveAsApiHash_Click(sender As Object, e As EventArgs)
        If _provider Is Nothing Then Return

        Dim seed As String = ""
        If _selAnchorByte >= 0 Then
            Dim lo As Long = Math.Min(_selAnchorByte, _selCurrentByte)
            Dim hi As Long = Math.Max(_selAnchorByte, _selCurrentByte)
            Dim count As Integer = CInt(Math.Min(4L, hi - lo + 1))
            Dim buf(3) As Byte
            For i As Integer = 0 To count - 1
                Dim linear As Long = lo + i
                Dim r As Integer = CInt(linear \ BytesPerRow)
                Dim c As Integer = CInt(linear Mod BytesPerRow)
                Dim rd As HexRow = GetRowFromProvider(r)
                buf(i) = If(c < rd.Bytes.Length, rd.Bytes(c), CByte(0))
            Next
            Dim v As UInteger = BitConverter.ToUInt32(buf, 0)
            seed = $"0x{v:X8}"
        End If

        ProcessActions.ShowApiHashResolver(Me, "", seed, -1)
    End Sub

    Private Sub EditBytes_Click(sender As Object, e As EventArgs)
        If _provider Is Nothing OrElse _selAnchorByte < 0 Then Return
        If _isReadOnly Then
            AppUtils.Log("HexEditor", "This buffer has no writable target — edits are disabled.")
            Return
        End If

        Dim loByte As Long = Math.Min(_selAnchorByte, _selCurrentByte)
        Dim hiByte As Long = Math.Max(_selAnchorByte, _selCurrentByte)
        Dim byteCount As Integer = CInt(hiByte - loByte + 1)

        ' The first selected byte's row tells us the absolute offset/address
        ' to start writing at — its Offset cell plus the in-row column gives
        ' the exact byte, same idea as before but now works for any byte,
        ' not just row 0 of a selection.
        Dim firstRow As Integer = CInt(loByte \ BytesPerRow)
        Dim firstCol As Integer = CInt(loByte Mod BytesPerRow)

        Dim firstOffsetStr As String = DataGridView1.Rows(firstRow).Cells("Offset").Value?.ToString().Trim()
        Dim rowOffset As Long
        If Not Long.TryParse(firstOffsetStr, Globalization.NumberStyles.HexNumber,
                             Globalization.CultureInfo.InvariantCulture, rowOffset) Then
            AppUtils.Log("HexEditor", $"Could not parse row offset '{firstOffsetStr}'.")
            Return
        End If
        Dim offset As Long = rowOffset + firstCol

        ' Read the current bytes for the selected range straight from the
        ' provider (not the grid's display text), so a selection that starts
        ' or ends mid-row still gets exactly the right bytes.
        Dim currentBytes(byteCount - 1) As Byte
        For i As Integer = 0 To byteCount - 1
            Dim linearIdx As Long = loByte + i
            Dim r As Integer = CInt(linearIdx \ BytesPerRow)
            Dim c As Integer = CInt(linearIdx Mod BytesPerRow)
            Dim rd As HexRow = GetRowFromProvider(r)
            currentBytes(i) = If(c < rd.Bytes.Length, rd.Bytes(c), CByte(0))
        Next

        ' How many bytes actually exist from this offset to the end of the
        ' file/memory region. HexEditDialog uses this to flag an over-long
        ' edit with a specific, actionable message instead of letting the
        ' write fail later on a generic "exceeds boundaries" exception.
        ' loByte is always a 0-based index into the provider data, which is
        ' what we need here. In memory mode `offset` is an absolute virtual
        ' address, so ProviderTotalLength() - offset would underflow to a
        ' large negative and Math.Max would clamp it to 0.
        Dim maxAvailable As Long = Math.Max(0L, ProviderTotalLength() - loByte)

        Using dlg As New HexEditDialog(offset, currentBytes, maxAvailable)
            If dlg.ShowDialog(Me) = DialogResult.OK Then

                ' Warn before patching live process memory — this cannot be undone.
                If _isMemoryMode Then
                    Dim confirm As DialogResult = MessageBox.Show(
                        Me,
                        $"Write {dlg.EditedBytes.Length} byte(s) to 0x{offset:X16} in the live process?{vbCrLf}{vbCrLf}" &
                        "This patches process memory directly and cannot be undone.",
                        "Confirm Memory Patch",
                        MessageBoxButtons.YesNo,
                        MessageBoxIcon.Warning)
                    If confirm <> DialogResult.Yes Then Return
                End If

                Try
                    WriteBytesToProvider(offset, dlg.EditedBytes)
                    ' Invalidate every row touched by the write (the byte count
                    ' may have changed from the original selection length).
                    Dim lastWrittenRow As Integer = CInt((loByte + Math.Max(1, dlg.EditedBytes.Length) - 1) \ BytesPerRow)
                    For r As Integer = firstRow To lastWrittenRow
                        DataGridView1.InvalidateRow(r)
                    Next
                    UpdateInspector()
                    Dim dest As String = If(_isMemoryMode, "live process memory", "file")
                    AppUtils.Log("HexEditor", $"Wrote {dlg.EditedBytes.Length} byte(s) to 0x{offset:X16} in {dest}.")
                Catch ex As Exception
                    AppUtils.Log("HexEditor", $"Write failed at 0x{offset:X16}: {ex.Message}")
                End Try
            End If
        End Using
    End Sub

    Private Sub ToolStripButtonOpen_Click(sender As Object, e As EventArgs) Handles ToolStripButtonOpen.Click
        Using ofd As New OpenFileDialog()
            ofd.Title = "Open file"
            ofd.Filter = "All Files (*.*)|*.*"

            If ofd.ShowDialog(Me) = DialogResult.OK Then
                LoadFile(ofd.FileName)
            End If
        End Using
    End Sub

    ' ── Find / Find Next ────────────────────────────────────────────────────
    '
    ' Prompts for a pattern and scans the loaded buffer (file-backed or
    ' memory-backed; both go through the provider dispatchers).  Three input
    ' forms, same shape as DisplayForm.ParseScanPattern so muscle-memory
    ' carries between the two tools:
    '
    '   • Hex bytes with wildcards:  48 8B ?? 24
    '   • ASCII literal:             "kernel32"
    '   • UTF-16LE literal:          L"Program"   (or W"…")
    '
    ' Pattern + mask are cached in _searchNeedle / _searchMask so Find Next
    ' (F3) and the toolbar button can keep walking without reprompting.
    Private _searchNeedle As Byte() = Nothing
    Private _searchMask As Boolean() = Nothing
    Private _lastSearchText As String = ""

    Private Sub ToolStripButtonFind_Click(sender As Object, e As EventArgs) Handles ToolStripButtonFind.Click
        PromptAndFindAsync().FireAndForget()
    End Sub

    Private Sub ToolStripButtonFindNext_Click(sender As Object, e As EventArgs) Handles ToolStripButtonFindNext.Click
        FindNextFromCurrentAsync().FireAndForget()
    End Sub

    ' Target width of the inspector pane (Panel2) when visible.  Sized to fit
    ' the longest value the inspector renders — a formatted GUID like
    ' "{E0D4114C-2EA2-14EB-F5D2-BDA7E48D8D09}" at Consolas 10pt — plus the
    ' Name column, the separator and a vertical scrollbar.  SplitContainer is
    ' configured with FixedPanel.Panel2, so this width is preserved across
    ' subsequent form resizes until the user drags the splitter manually.
    Private Const InspectorPaneWidth As Integer = 420

    ' SplitContainer.Panel2Collapsed hides the inspector pane entirely and
    ' gives its space back to the hex grid, so the toggle doubles as a "more
    ' room for hex" shortcut.  When showing the inspector, grow the form by
    ' the pane's width (clamped to the work area) so the hex / ASCII columns
    ' keep their current width instead of being squeezed; when hiding, give
    ' that width back so the window returns to its previous size.
    Private Sub ToolStripButtonInspector_Click(sender As Object, e As EventArgs) Handles ToolStripButtonInspector.Click
        Dim show As Boolean = ToolStripButtonInspector.Checked
        Dim paneDelta As Integer = InspectorPaneWidth + SplitContainerMain.SplitterWidth

        SplitContainerMain.SuspendLayout()
        Try
            If show Then
                SplitContainerMain.Panel2Collapsed = False
                ' SplitterDistance is the width of Panel1; set it so Panel2
                ' ends up at InspectorPaneWidth.  Clamped to the container's
                ' current width to avoid an out-of-range throw if the form is
                ' narrower than the pane itself.
                Dim target As Integer = Math.Max(0, SplitContainerMain.Width - paneDelta)
                If target > 0 AndAlso target < SplitContainerMain.Width Then
                    SplitContainerMain.SplitterDistance = target
                End If

                ' Grow the form so the hex grid keeps its width.  Clamp to the
                ' current screen's working area so we don't push the right
                ' edge off-screen on a small display or a side monitor.
                Dim screen As Screen = Screen.FromControl(Me)
                Dim maxRight As Integer = screen.WorkingArea.Right
                Dim desired As Integer = Me.Width + paneDelta
                Dim newWidth As Integer = Math.Min(desired, Math.Max(Me.Width, maxRight - Me.Left))
                If newWidth > Me.Width Then
                    Me.Width = newWidth
                End If
            Else
                ' Shrink the form by the pane width before collapsing so the
                ' hex grid doesn't briefly grow to the full form width and
                ' then stay there once the pane is hidden.
                Dim newWidth As Integer = Math.Max(Me.MinimumSize.Width, Me.Width - paneDelta)
                If newWidth < Me.Width Then
                    Me.Width = newWidth
                End If
                SplitContainerMain.Panel2Collapsed = True
            End If
        Finally
            SplitContainerMain.ResumeLayout()
        End Try
    End Sub

    Private Async Function PromptAndFindAsync() As Task
        If _provider Is Nothing Then
            AppUtils.Log("HexEditor", "Find: no data loaded.")
            Return
        End If

        Dim pattern = Microsoft.VisualBasic.Interaction.InputBox(
            "Pattern to find." & vbCrLf & vbCrLf &
            "  • Hex bytes: 48 8B ?? 24  (?? = wildcard)" & vbCrLf &
            "  • ASCII: enclose in double quotes:  ""kernel32""" & vbCrLf &
            "  • UTF-16LE (wide): prefix with L or W:  L""Program""",
            "Find", _lastSearchText)
        If String.IsNullOrWhiteSpace(pattern) Then Return

        Dim needle As Byte() = Nothing
        Dim mask As Boolean() = Nothing
        If Not ParseSearchPattern(pattern, needle, mask) Then
            AppUtils.Log("HexEditor", "Find: pattern parse failed.")
            Return
        End If

        _searchNeedle = needle
        _searchMask = mask
        _lastSearchText = pattern

        ' Start the search from the beginning of the selection if there is
        ' one (so re-running Find with a tweaked pattern re-tries at the same
        ' spot), otherwise from the top of the buffer.
        Dim startAt As Long = 0
        If _selAnchorByte >= 0 Then
            startAt = Math.Min(_selAnchorByte, _selCurrentByte)
        End If

        Dim hit As Long = Await RunFindAsync(startAt)
        If Me.IsDisposed Then Return
        If hit < 0 Then
            AppUtils.Log("HexEditor", $"Find: no match for '{pattern}'.")
            Return
        End If
        SeekToOffset(hit, needle.Length)
        AppUtils.Log("HexEditor", $"Find: match at 0x{hit:X} ({needle.Length} byte(s)).")
    End Function

    Private Async Function FindNextFromCurrentAsync() As Task
        If _provider Is Nothing Then Return
        If _searchNeedle Is Nothing OrElse _searchNeedle.Length = 0 Then
            ' First-time F3 with no cached pattern: fall through to the prompt
            ' so the shortcut always does something sensible.
            Await PromptAndFindAsync()
            Return
        End If

        ' Advance past the current anchor (if any) by one byte so Find Next
        ' doesn't just re-hit the match we're already parked on.
        Dim startAt As Long = 0
        If _selAnchorByte >= 0 Then
            startAt = Math.Min(_selAnchorByte, _selCurrentByte) + 1
        End If

        Dim hit As Long = Await RunFindAsync(startAt)
        If Me.IsDisposed Then Return
        If hit < 0 Then
            AppUtils.Log("HexEditor", $"Find Next: no further match for '{_lastSearchText}'.")
            Return
        End If
        SeekToOffset(hit, _searchNeedle.Length)
        AppUtils.Log("HexEditor", $"Find Next: match at 0x{hit:X}.")
    End Function

    ' Dispatches the scan onto a thread-pool worker so the UI stays
    ' responsive during a multi-GB file search; the previous CTS is
    ' cancelled first so stacking F3 presses doesn't pile up multiple
    ' concurrent workers racing the same provider.  Returns -2 if the
    ' scan was cancelled (caller treats as "no result", same as -1).
    Private Async Function RunFindAsync(startByte As Long) As Task(Of Long)
        _searchCts?.Cancel()
        _searchCts?.Dispose()
        Dim cts As New CancellationTokenSource()
        _searchCts = cts
        Dim ct = cts.Token

        ' Snapshot the pattern + mask on the UI thread so the worker
        ' doesn't race a concurrent PromptAndFind replacing _searchNeedle.
        Dim needle = _searchNeedle
        Dim mask = _searchMask
        Dim total As Long = ProviderTotalLength()

        Me.Cursor = Cursors.WaitCursor
        Try
            Return Await Task.Run(Function() FindNextMatchCore(needle, mask, total, startByte, ct))
        Catch ex As OperationCanceledException
            Return -2L
        Catch ex As Exception
            AppUtils.Log("HexEditor", $"Find: scan failed: {ex.Message}")
            Return -1L
        Finally
            If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
        End Try
    End Function

    ' Linear scan over the loaded buffer using provider-backed row reads.
    ' Walks the buffer in 16 KB chunks with a (needleLen-1) overlap so
    ' matches that straddle a chunk boundary aren't missed. Not Boyer-Moore
    ' or anything fancy — a hex editor's "find next" is user-triggered and
    ' the pattern is typically short enough that a plain scan is instant.
    ' Runs on a thread-pool worker: all provider access is serialised by
    ' HexFileProvider._lock, so a concurrent CellValueNeeded from the UI
    ' thread sees a consistent cache.
    Private Function FindNextMatchCore(needle As Byte(), mask As Boolean(),
                                        total As Long, startByte As Long,
                                        ct As CancellationToken) As Long
        If needle Is Nothing OrElse needle.Length = 0 Then Return -1
        If total <= 0 Then Return -1
        Dim needleLen As Integer = needle.Length
        If startByte < 0 Then startByte = 0
        If startByte + needleLen > total Then Return -1

        Const ChunkBytes As Integer = 16 * 1024
        Dim pos As Long = startByte

        While pos + needleLen <= total
            ct.ThrowIfCancellationRequested()
            Dim remain As Long = total - pos
            Dim toRead As Integer = CInt(Math.Min(CLng(ChunkBytes), remain))
            Dim buf = ReadRangeFromProvider(pos, toRead)
            If buf.Length < needleLen Then Return -1

            Dim lastStart As Integer = buf.Length - needleLen
            For i As Integer = 0 To lastStart
                Dim ok As Boolean = True
                For j As Integer = 0 To needleLen - 1
                    If mask(j) AndAlso buf(i + j) <> needle(j) Then
                        ok = False
                        Exit For
                    End If
                Next
                If ok Then Return pos + i
            Next

            ' Advance so the next chunk overlaps by (needleLen-1) bytes.
            pos += (buf.Length - (needleLen - 1))
            If buf.Length < toRead Then Exit While ' hit EOF
        End While
        Return -1
    End Function

    ' Stitches a contiguous byte range together out of successive GetRow
    ' calls — the only read API the provider abstraction exposes.  Both
    ' providers cache internally (HexFileProvider pages the file, the
    ' memory one is already in RAM), so chunked row reads are cheap even on
    ' large files.
    Private Function ReadRangeFromProvider(startByte As Long, count As Integer) As Byte()
        Dim total As Long = ProviderTotalLength()
        If startByte >= total OrElse count <= 0 Then Return Array.Empty(Of Byte)()
        If startByte + count > total Then count = CInt(total - startByte)

        Dim result(count - 1) As Byte
        Dim readSoFar As Integer = 0
        Dim rowIdx As Long = startByte \ BytesPerRow
        Dim colInRow As Integer = CInt(startByte Mod BytesPerRow)

        While readSoFar < count
            Dim row As HexRow = GetRowFromProvider(rowIdx)
            If row.Bytes Is Nothing OrElse row.Bytes.Length = 0 Then Exit While
            If colInRow >= row.Bytes.Length Then Exit While
            Dim takeLen As Integer = Math.Min(row.Bytes.Length - colInRow, count - readSoFar)
            Buffer.BlockCopy(row.Bytes, colInRow, result, readSoFar, takeLen)
            readSoFar += takeLen
            rowIdx += 1
            colInRow = 0
        End While

        If readSoFar = count Then Return result
        Dim trimmed(readSoFar - 1) As Byte
        Array.Copy(result, trimmed, readSoFar)
        Return trimmed
    End Function

    ' Mirror of DisplayForm.ParseScanPattern — kept in sync so the two
    ' tools accept the same syntax (same hex-wildcard form, same quoted
    ' ASCII and L""/W"" wide literals).  Small enough that duplication
    ' beats hoisting it into AppUtils for a single extra caller.
    Private Function ParseSearchPattern(pattern As String, ByRef bytes As Byte(), ByRef mask As Boolean()) As Boolean
        pattern = pattern.Trim()
        If pattern.Length >= 3 AndAlso (pattern(0) = "L"c OrElse pattern(0) = "l"c OrElse pattern(0) = "W"c OrElse pattern(0) = "w"c) _
           AndAlso pattern(1) = """"c AndAlso pattern.EndsWith("""") Then
            Dim s = pattern.Substring(2, pattern.Length - 3)
            bytes = System.Text.Encoding.Unicode.GetBytes(s)
            mask = Enumerable.Repeat(True, bytes.Length).ToArray()
            Return bytes.Length > 0
        End If
        If pattern.StartsWith("""") AndAlso pattern.EndsWith("""") AndAlso pattern.Length >= 2 Then
            Dim s = pattern.Substring(1, pattern.Length - 2)
            bytes = System.Text.Encoding.ASCII.GetBytes(s)
            mask = Enumerable.Repeat(True, bytes.Length).ToArray()
            Return bytes.Length > 0
        End If
        Dim toks = pattern.Split(New Char() {" "c, ","c, "-"c}, StringSplitOptions.RemoveEmptyEntries)
        If toks.Length = 0 Then Return False
        Dim bl As New List(Of Byte)
        Dim ml As New List(Of Boolean)
        For Each t In toks
            If t = "??" OrElse t = "?" Then
                bl.Add(0)
                ml.Add(False)
            Else
                Dim b As Byte
                If Not Byte.TryParse(t, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, b) Then
                    Return False
                End If
                bl.Add(b)
                ml.Add(True)
            End If
        Next
        bytes = bl.ToArray()
        mask = ml.ToArray()
        Return True
    End Function

    Private Sub OpenHexFile(path As String)
        DisposeProvider()
        ClearByteSelection()

        Dim fp As New HexFileProvider(path, BytesPerRow)
        _provider = fp

        ' DataGridView.RowCount is Integer, so this works well for many large files.
        ' For extremely huge files, a page-based UI would be better.
        If fp.TotalRows > Integer.MaxValue Then
            AppUtils.Log("HexEditor", "File is too large for full-row virtualization in DataGridView.")
            DataGridView1.RowCount = 0
            Return
        End If

        DataGridView1.RowCount = CInt(fp.TotalRows)
        DataGridView1.Refresh()
    End Sub

    Private Sub DataGridView1_CellValueNeeded(sender As Object, e As DataGridViewCellValueEventArgs) Handles DataGridView1.CellValueNeeded
        If _provider Is Nothing Then Return

        Dim rowData As HexRow = GetRowFromProvider(e.RowIndex)

        If e.ColumnIndex = 0 Then
            e.Value = rowData.OffsetText
        ElseIf e.ColumnIndex >= HexColStart AndAlso e.ColumnIndex <= HexColEnd Then
            Dim byteCol As Integer = e.ColumnIndex - HexColStart
            e.Value = If(byteCol < rowData.Bytes.Length, rowData.Bytes(byteCol).ToString("X2"), "")
        ElseIf e.ColumnIndex >= AsciiColStart AndAlso e.ColumnIndex <= AsciiColEnd Then
            Dim asciiCol As Integer = e.ColumnIndex - AsciiColStart
            If asciiCol < rowData.Bytes.Length Then
                Dim b As Byte = rowData.Bytes(asciiCol)
                ' Strict printable ASCII only (0x20-0x7E).  Matches AppUtils.BytesToAscii,
                ' so what the ASCII column shows lines up with what a copy-out via the
                ' provider produces.  Bytes 0xA0-0xFF used to render as Latin-1 chars
                ' (ÿ, þ, ë, etc.) but those are meaningless glyphs on binary data and
                ' two of them (0xA0 NBSP, 0xAD soft hyphen) rendered as invisible slots.
                Dim ch As Char = If(b >= 32 AndAlso b <= 126, ChrW(b), "."c)
                e.Value = ch.ToString()
            Else
                e.Value = ""
            End If
        End If
    End Sub

    ' ── Provider dispatch helpers ────────────────────────────────────────────

    'Routes GetRow to whichever provider type is currently loaded.</summary>
    Private Function GetRowFromProvider(rowIndex As Long) As HexRow
        If TypeOf _provider Is HexFileProvider Then
            Return DirectCast(_provider, HexFileProvider).GetRow(rowIndex)
        ElseIf TypeOf _provider Is HexMemoryProvider Then
            Return DirectCast(_provider, HexMemoryProvider).GetRow(rowIndex)
        End If
        Return New HexRow(0, "", "")
    End Function

    'Routes WriteBytes to whichever provider type is currently loaded.</summary>
    Private Sub WriteBytesToProvider(offset As Long, data() As Byte)
        If TypeOf _provider Is HexFileProvider Then
            DirectCast(_provider, HexFileProvider).WriteBytes(offset, data)
        ElseIf TypeOf _provider Is HexMemoryProvider Then
            DirectCast(_provider, HexMemoryProvider).WriteBytes(offset, data)
        End If
    End Sub

    'Returns HasUnsavedEdits for whichever provider type is currently loaded.</summary>
    Private Function ProviderHasUnsavedEdits() As Boolean
        If TypeOf _provider Is HexFileProvider Then
            Return DirectCast(_provider, HexFileProvider).HasUnsavedEdits
        ElseIf TypeOf _provider Is HexMemoryProvider Then
            Return DirectCast(_provider, HexMemoryProvider).HasUnsavedEdits
        End If
        Return False
    End Function

    'Returns the total addressable length (FileLength or DataLength) for
    'whichever provider type is currently loaded. Used to tell HexEditDialog
    'how many bytes are actually available from a given offset, so it can
    'reject an over-long edit with a specific message instead of letting the
    'whole multi-row write fail later on a generic out-of-range exception.</summary>
    Private Function ProviderTotalLength() As Long
        If TypeOf _provider Is HexFileProvider Then
            Return DirectCast(_provider, HexFileProvider).FileLength
        ElseIf TypeOf _provider Is HexMemoryProvider Then
            Return DirectCast(_provider, HexMemoryProvider).DataLength
        End If
        Return 0
    End Function

    'Disposes whichever provider is currently loaded and clears the field.</summary>
    Private Sub DisposeProvider()
        If TypeOf _provider Is HexFileProvider Then
            DirectCast(_provider, HexFileProvider).Dispose()
        ElseIf TypeOf _provider Is HexMemoryProvider Then
            DirectCast(_provider, HexMemoryProvider).Dispose()
        End If
        _provider = Nothing
    End Sub

    Protected Overrides Sub OnFormClosing(e As FormClosingEventArgs)
        ' Cancel any outstanding find scan FIRST, before we yank the provider
        ' out from under it.  The worker polls the token at each 16 KB chunk
        ' and unwinds cleanly; without this it would race DisposeProvider and
        ' throw ObjectDisposedException deep inside GetRow.
        Try
            _searchCts?.Cancel()
            _searchCts?.Dispose()
            _searchCts = Nothing
        Catch
        End Try

        ' Collapse the DataGridView to zero rows before the base-class
        ' Dispose cascade.  For a large file the grid can hold 800K+
        ' virtual rows and WinForms teardown walks per-row bookkeeping
        ' (selection flags, scrollbar metrics, accessibility nodes); on a
        ' 13 MB file this visibly stalls the UI thread for a few seconds.
        ' Zeroing the count up front turns that into a no-op.  Null-check
        ' because this can run before Form.Load in edge cases.
        Try
            If DataGridView1 IsNot Nothing AndAlso DataGridView1.RowCount > 0 Then
                DataGridView1.RowCount = 0
            End If
        Catch
        End Try

        If _provider IsNot Nothing Then
            If ProviderHasUnsavedEdits() Then
                If _isMemoryMode Then
                    AppUtils.Log("HexEditor", "closed. All edits were written directly to process memory.")
                Else
                    AppUtils.Log("HexEditor", "closed. All edits were written directly to the file.")
                End If
            End If
            DisposeProvider()
        End If
        ' Release instance-owned GDI / UI resources that WinForms doesn't
        ' auto-dispose via the control cascade.
        Try
            _ctxMenu?.Dispose()
            _ctxMenu = Nothing
        Catch
        End Try
        Try
            _gridFont?.Dispose()
            _gridFont = Nothing
        Catch
        End Try
        MyBase.OnFormClosing(e)
    End Sub

    Private Sub Form4_Load(sender As Object, e As EventArgs) Handles Me.Load
        EnableDoubleBuffering(DataGridView1)
        SetupGrid()
        SetupInspector()
        ' Hidden by default — most hex-editor work doesn't need the inspector,
        ' and keeping it collapsed hands the full form width to the grid. The
        ' toolbar's "Data Inspector" toggle brings it back on demand.
        SplitContainerMain.Panel2Collapsed = True
        ' KeyPreview lets the form see Ctrl+F / F3 before the DataGridView
        ' eats them (the grid absorbs most unmodified keys for editing).
        Me.KeyPreview = True
    End Sub

    ' ── Data Inspector ───────────────────────────────────────────────────────
    '
    ' Side panel that re-interprets the bytes at the current selection anchor
    ' through a fixed list of common primitive and composite types (ints of
    ' various widths, floats, bool, printable chars, short UTF-8 / UTF-16LE
    ' strings, Unix timestamps, GUID).  Single-byte selection = use that byte
    ' as the starting point; a drag selection just uses its lower end — the
    ' inspector always reads forward from there, like a struct overlay.
    '
    ' Rows are created once at Load so Update is a tight SubItems(1).Text set
    ' with BeginUpdate/EndUpdate.  Rows read up to InspectorReadBytes from the
    ' provider so the String rows have something to work with even near EOF;
    ' for short reads, type rows that need more bytes than available render as
    ' "—" rather than silently zero-extending.
    Private Const InspectorReadBytes As Integer = 64

    Private Shared ReadOnly InspectorRowNames As String() = {
        "Binary", "int8_t", "uint8_t",
        "int16_t (LE)", "uint16_t (LE)",
        "int32_t (LE)", "uint32_t (LE)",
        "int64_t (LE)", "uint64_t (LE)",
        "half float (LE)", "float (LE)", "double (LE)",
        "bool", "char (ASCII)", "wchar_t (UTF-16LE)",
        "UTF-8 String", "UTF-16LE String",
        "time32_t (Unix)", "time64_t (Unix)",
        "FILETIME (Win32)",
        "DOS Date", "DOS Time",
        "GUID"
    }

    Private Sub SetupInspector()
        ' ListView.DoubleBuffered is protected, so flip it via reflection — same
        ' trick AppUtils.EnableDoubleBuffering uses for the DataGridView. The
        ' inspector repaints on every drag-move tick, so without this the rows
        ' flicker as subitem text redraws.
        Try
            Dim pi = GetType(ListView).GetProperty(
                "DoubleBuffered",
                Reflection.BindingFlags.NonPublic Or Reflection.BindingFlags.Instance)
            pi?.SetValue(ListViewInspector, True, Nothing)
        Catch
        End Try

        ' Widen the Value column to fit the longest formatted row — a bracketed
        ' GUID at Consolas 10pt is 38 chars, ~310px.  The designer default of
        ' 200px clipped GUIDs, double / half-float scientific notation, and the
        ' UTF-8 / UTF-16 string previews.  Set here (not the designer) so the
        ' two column widths stay matched to InspectorPaneWidth in one place.
        ColHdrInspValue.Width = 260

        ListViewInspector.BeginUpdate()
        Try
            ListViewInspector.Items.Clear()
            For Each name As String In InspectorRowNames
                Dim it As New ListViewItem(name)
                it.UseItemStyleForSubItems = False
                it.SubItems.Add("")
                ListViewInspector.Items.Add(it)
            Next
        Finally
            ListViewInspector.EndUpdate()
        End Try
    End Sub

    Private Sub UpdateInspector()
        If ListViewInspector Is Nothing OrElse ListViewInspector.Items.Count = 0 Then Return

        ' No data or no anchor → every row blank.  (The anchor is set on the
        ' first click; before that, there's genuinely nothing to inspect.)
        If _provider Is Nothing OrElse _selAnchorByte < 0 Then
            SetAllInspectorValues("")
            Return
        End If

        Dim startByte As Long = Math.Min(_selAnchorByte, _selCurrentByte)
        Dim endByte As Long = Math.Max(_selAnchorByte, _selCurrentByte)
        If startByte < 0 Then startByte = 0
        Dim total As Long = ProviderTotalLength()
        If startByte >= total Then
            SetAllInspectorValues("")
            Return
        End If

        Dim want As Integer = InspectorReadBytes
        If startByte + want > total Then want = CInt(total - startByte)
        Dim buf As Byte() = ReadRangeFromProvider(startByte, want)
        Dim n As Integer = buf.Length

        ' ImHex-style hybrid: numeric rows run forward from the cursor (match
        ' HxD / 010 Editor — an int64 one byte before EOF still shows a value
        ' as long as 8 bytes exist after it). String rows are clamped to the
        ' selection length so selecting "kernel32" shows exactly "kernel32"
        ' instead of running past the end of the selection.
        Dim selLen As Long = endByte - startByte + 1
        Dim strLen As Integer = CInt(Math.Min(CLng(n), selLen))
        Dim strBuf As Byte()
        If strLen = n Then
            strBuf = buf
        ElseIf strLen > 0 Then
            ReDim strBuf(strLen - 1)
            Buffer.BlockCopy(buf, 0, strBuf, 0, strLen)
        Else
            strBuf = Array.Empty(Of Byte)()
        End If

        ListViewInspector.BeginUpdate()
        Try
            Dim idx As Integer = 0

            SetInspRow(idx, If(n >= 1, "0b" & Convert.ToString(buf(0), 2).PadLeft(8, "0"c), "—")) : idx += 1
            ' Reinterpret the byte as a signed 8-bit integer without an overflow
            ' check — a direct CSByte(0xFF) would throw under Option Strict.
            SetInspRow(idx, If(n >= 1, (If(buf(0) >= CByte(128), CInt(buf(0)) - 256, CInt(buf(0)))).ToString(), "—")) : idx += 1
            SetInspRow(idx, If(n >= 1, buf(0).ToString(), "—")) : idx += 1

            SetInspRow(idx, If(n >= 2, BitConverter.ToInt16(buf, 0).ToString(), "—")) : idx += 1
            SetInspRow(idx, If(n >= 2, BitConverter.ToUInt16(buf, 0).ToString(), "—")) : idx += 1

            SetInspRow(idx, If(n >= 4, BitConverter.ToInt32(buf, 0).ToString(), "—")) : idx += 1
            SetInspRow(idx, If(n >= 4, BitConverter.ToUInt32(buf, 0).ToString(), "—")) : idx += 1

            SetInspRow(idx, If(n >= 8, BitConverter.ToInt64(buf, 0).ToString(), "—")) : idx += 1
            SetInspRow(idx, If(n >= 8, BitConverter.ToUInt64(buf, 0).ToString(), "—")) : idx += 1

            SetInspRow(idx, If(n >= 2, FormatHalf(buf), "—")) : idx += 1
            SetInspRow(idx, If(n >= 4, FormatFloat(BitConverter.ToSingle(buf, 0)), "—")) : idx += 1
            SetInspRow(idx, If(n >= 8, FormatFloat(BitConverter.ToDouble(buf, 0)), "—")) : idx += 1

            SetInspRow(idx, If(n >= 1, (buf(0) <> 0).ToString().ToLowerInvariant(), "—")) : idx += 1
            SetInspRow(idx, If(n >= 1, FormatAsciiChar(buf(0)), "—")) : idx += 1
            SetInspRow(idx, If(n >= 2, FormatUtf16Char(buf), "—")) : idx += 1

            SetInspRow(idx, If(strLen >= 1, FormatUtf8String(strBuf), "—")) : idx += 1
            SetInspRow(idx, If(strLen >= 2, FormatUtf16String(strBuf), "—")) : idx += 1

            SetInspRow(idx, If(n >= 4, FormatUnixTime(CLng(BitConverter.ToUInt32(buf, 0))), "—")) : idx += 1
            SetInspRow(idx, If(n >= 8, FormatUnixTime(BitConverter.ToInt64(buf, 0)), "—")) : idx += 1

            SetInspRow(idx, If(n >= 8, FormatFileTime(BitConverter.ToInt64(buf, 0)), "—")) : idx += 1

            SetInspRow(idx, If(n >= 2, FormatDosDate(BitConverter.ToUInt16(buf, 0)), "—")) : idx += 1
            SetInspRow(idx, If(n >= 2, FormatDosTime(BitConverter.ToUInt16(buf, 0)), "—")) : idx += 1

            SetInspRow(idx, If(n >= 16, New Guid(buf.AsSpan(0, 16)).ToString("B").ToUpperInvariant(), "—")) : idx += 1
        Finally
            ListViewInspector.EndUpdate()
        End Try
    End Sub

    Private Sub SetInspRow(index As Integer, value As String)
        If index < 0 OrElse index >= ListViewInspector.Items.Count Then Return
        ListViewInspector.Items(index).SubItems(1).Text = value
    End Sub

    Private Sub SetAllInspectorValues(value As String)
        ListViewInspector.BeginUpdate()
        Try
            For Each it As ListViewItem In ListViewInspector.Items
                it.SubItems(1).Text = value
            Next
        Finally
            ListViewInspector.EndUpdate()
        End Try
    End Sub

    ' Short, lossless float rendering — "R" round-trips through BitConverter
    ' so the user can tell e.g. 1.0 from 1.0000001, but we trim a trailing
    ' ".0" that "R" leaves on integer-valued floats purely for readability.
    Private Shared Function FormatFloat(v As Single) As String
        If Single.IsNaN(v) Then Return "NaN"
        If Single.IsPositiveInfinity(v) Then Return "+∞"
        If Single.IsNegativeInfinity(v) Then Return "-∞"
        Return v.ToString("R", Globalization.CultureInfo.InvariantCulture)
    End Function

    Private Shared Function FormatFloat(v As Double) As String
        If Double.IsNaN(v) Then Return "NaN"
        If Double.IsPositiveInfinity(v) Then Return "+∞"
        If Double.IsNegativeInfinity(v) Then Return "-∞"
        Return v.ToString("R", Globalization.CultureInfo.InvariantCulture)
    End Function

    Private Shared Function FormatHalf(buf As Byte()) As String
        ' .NET 5+ has System.Half; BitConverter.ToHalf(ReadOnlySpan(Of Byte))
        ' is the cheapest path and avoids a stackalloc dance.
        Dim h As Half = BitConverter.ToHalf(buf.AsSpan(0, 2))
        Dim d As Double = CDbl(h)
        If Double.IsNaN(d) Then Return "NaN"
        If Double.IsPositiveInfinity(d) Then Return "+∞"
        If Double.IsNegativeInfinity(d) Then Return "-∞"
        Return d.ToString("R", Globalization.CultureInfo.InvariantCulture)
    End Function

    ' Show printable ASCII literally in quotes; name the common control
    ' characters so the user doesn't have to decode "0x0A" by eye.
    Private Shared Function FormatAsciiChar(b As Byte) As String
        Select Case b
            Case 0 : Return "'\0' (NUL)"
            Case 7 : Return "'\a' (BEL)"
            Case 8 : Return "'\b' (BS)"
            Case 9 : Return "'\t' (TAB)"
            Case 10 : Return "'\n' (LF)"
            Case 13 : Return "'\r' (CR)"
            Case 27 : Return "'\e' (ESC)"
            Case 32 : Return "' ' (SPACE)"
            Case 127 : Return "(DEL)"
            Case Else
                If b >= 33 AndAlso b <= 126 Then
                    Return $"'{ChrW(b)}'"
                Else
                    Return $"(0x{b:X2})"
                End If
        End Select
    End Function

    Private Shared Function FormatUtf16Char(buf As Byte()) As String
        Dim code As UShort = BitConverter.ToUInt16(buf, 0)
        ' Surrogate halves and controls aren't printable as a single char.
        If code < 32 OrElse code = 127 OrElse (code >= &HD800US AndAlso code <= &HDFFFUS) Then
            Return $"(U+{code:X4})"
        End If
        Return $"'{ChrW(code)}' (U+{code:X4})"
    End Function

    ' Read up to 32 UTF-8 chars (or until a NUL / decode failure).  The
    ' buffer is at most InspectorReadBytes bytes, which is plenty for a
    ' quick "does this look like a string" check — not for extracting a
    ' full embedded strings table (use Find for that).
    Private Shared Function FormatUtf8String(buf As Byte()) As String
        Dim end_ As Integer = buf.Length
        For i As Integer = 0 To buf.Length - 1
            If buf(i) = 0 Then
                end_ = i
                Exit For
            End If
        Next
        If end_ = 0 Then Return """"""
        Try
            Dim s As String = System.Text.Encoding.UTF8.GetString(buf, 0, end_)
            Return QuoteForInspector(s)
        Catch
            Return "(invalid UTF-8)"
        End Try
    End Function

    Private Shared Function FormatUtf16String(buf As Byte()) As String
        Dim pairs As Integer = buf.Length \ 2
        Dim end_ As Integer = pairs
        For i As Integer = 0 To pairs - 1
            Dim code As UShort = BitConverter.ToUInt16(buf, i * 2)
            If code = 0 Then
                end_ = i
                Exit For
            End If
        Next
        If end_ = 0 Then Return """"""
        Try
            Dim s As String = System.Text.Encoding.Unicode.GetString(buf, 0, end_ * 2)
            Return QuoteForInspector(s)
        Catch
            Return "(invalid UTF-16)"
        End Try
    End Function

    ' Quote and escape the preview so a stray CR / LF in the bytes doesn't
    ' mangle the single-line row.  Clips long results — the inspector is a
    ' at-a-glance view, not a text extractor.
    Private Shared Function QuoteForInspector(s As String) As String
        Dim sb As New System.Text.StringBuilder(s.Length + 2)
        sb.Append(""""c)
        Dim shown As Integer = 0
        For Each ch As Char In s
            If shown >= 32 Then
                sb.Append("…")
                Exit For
            End If
            Select Case ch
                Case ControlChars.Cr : sb.Append("\r")
                Case ControlChars.Lf : sb.Append("\n")
                Case ControlChars.Tab : sb.Append("\t")
                Case ControlChars.NullChar : sb.Append("\0")
                Case """"c : sb.Append("\""")
                Case "\"c : sb.Append("\\")
                Case Else
                    If Char.IsControl(ch) Then
                        sb.AppendFormat("\u{0:X4}", AscW(ch))
                    Else
                        sb.Append(ch)
                    End If
            End Select
            shown += 1
        Next
        sb.Append(""""c)
        Return sb.ToString()
    End Function

    ' Documented range of DateTimeOffset.FromUnixTimeSeconds — [DateTimeOffset.MinValue,
    ' DateTimeOffset.MaxValue] expressed as seconds since 1970-01-01.  Baked in
    ' as constants so the inspector can range-check before the call instead of
    ' letting the BCL throw ArgumentOutOfRangeException: scrubbing over binary
    ' data produces an out-of-range value on nearly every row, and each throw
    ' was both a first-chance-exception spam in the debugger and a non-trivial
    ' cost on the hot UpdateInspector path.
    Private Const UnixSecondsMin As Long = -62_135_596_800L
    Private Const UnixSecondsMax As Long = 253_402_300_799L

    ' Interpret the value as seconds since the Unix epoch and render in UTC.
    Private Shared Function FormatUnixTime(seconds As Long) As String
        If seconds < UnixSecondsMin OrElse seconds > UnixSecondsMax Then
            Return "(out of range)"
        End If
        Dim dto As DateTimeOffset = DateTimeOffset.FromUnixTimeSeconds(seconds)
        Return dto.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", Globalization.CultureInfo.InvariantCulture)
    End Function

    ' Win32 FILETIME: 100-ns ticks since 1601-01-01 UTC.  The native timestamp
    ' for process/thread start times, registry key last-write, NTFS entries,
    ' PE debug dirs — far more common in a process-analysis context than Unix
    ' time.  Valid range for DateTime.FromFileTimeUtc is [0, MaxValue - 1601 epoch];
    ' pre-checked here (rather than caught) for the same reason as FormatUnixTime.
    Private Shared ReadOnly FileTimeMax As Long = (DateTime.MaxValue - New DateTime(1601, 1, 1, 0, 0, 0, DateTimeKind.Utc)).Ticks

    Private Shared Function FormatFileTime(ticks As Long) As String
        If ticks = 0 Then Return "(zero / never)"
        If ticks < 0 OrElse ticks > FileTimeMax Then Return "(out of range)"
        Dim dt As DateTime = DateTime.FromFileTimeUtc(ticks)
        Return dt.ToString("yyyy-MM-dd HH:mm:ss.fff 'UTC'", Globalization.CultureInfo.InvariantCulture)
    End Function

    ' DOS date/time (MS-DOS FAT format, also used in ZIP, CAB, LFN entries):
    '   Date word  bits 15-9 = year-1980, 8-5 = month (1-12), 4-0 = day (1-31)
    '   Time word  bits 15-11 = hour (0-23), 10-5 = minute (0-59), 4-0 = seconds/2
    ' Component validity is checked explicitly — garbage input routinely produces
    ' month 0 / day 0, and DateTime's constructor would throw on those.
    Private Shared Function FormatDosDate(w As UShort) As String
        Dim day As Integer = w And &H1F
        Dim month As Integer = (w >> 5) And &HF
        Dim year As Integer = 1980 + ((w >> 9) And &H7F)
        ' Month 1-12, then day against the real days-in-month (so Feb 30 /
        ' Apr 31 fail here instead of inside the DateTime ctor).  Year is
        ' 1980..2107 by construction — safely inside DateTime's 1..9999.
        If month < 1 OrElse month > 12 OrElse day < 1 OrElse day > DateTime.DaysInMonth(year, month) Then
            Return $"(invalid: 0x{w:X4})"
        End If
        Return (New DateTime(year, month, day)).ToString("yyyy-MM-dd", Globalization.CultureInfo.InvariantCulture)
    End Function

    Private Shared Function FormatDosTime(w As UShort) As String
        Dim secs As Integer = (w And &H1F) * 2
        Dim mins As Integer = (w >> 5) And &H3F
        Dim hrs As Integer = (w >> 11) And &H1F
        If hrs > 23 OrElse mins > 59 OrElse secs > 59 Then
            Return $"(invalid: 0x{w:X4})"
        End If
        Return $"{hrs:D2}:{mins:D2}:{secs:D2}"
    End Function

    Protected Overrides Function ProcessCmdKey(ByRef msg As Message, keyData As Keys) As Boolean
        ' Ctrl+F → Find prompt;  F3 → Find Next.  ProcessCmdKey fires before
        ' the DataGridView's own key handling, so these work no matter which
        ' control currently has focus.
        If keyData = (Keys.Control Or Keys.F) Then
            PromptAndFindAsync().FireAndForget()
            Return True
        ElseIf keyData = Keys.F3 Then
            FindNextFromCurrentAsync().FireAndForget()
            Return True
        End If
        Return MyBase.ProcessCmdKey(msg, keyData)
    End Function

    ' Heap-breakdown participation (see HeapReporter.vb).  HexFileProvider
    ' streams from disk with a small page cache (tens of KiB), so the
    ' per-form managed footprint stays small even on multi-GiB files.
    ' HexMemoryProvider owns the full snapshot byte array — that's the
    ' one case where the provider itself is the memory sink.
    Private Sub HeapRegister(sender As Object, e As EventArgs) Handles MyBase.Load
        HeapReporter.Register(Me)
    End Sub

    Private Sub HeapUnregister(sender As Object, e As FormClosedEventArgs) Handles MyBase.FormClosed
        HeapReporter.Unregister(Me)
    End Sub

    Public Sub LogHeapBreakdown() Implements IHeapReportable.LogHeapBreakdown
        Try
            AppUtils.Log("Heap", $"HexEditorForm '{Me.Text}' field sizes:")
            If _provider Is Nothing Then
                AppUtils.Log("Heap", "  _provider: Nothing (no buffer loaded)")
                Return
            End If

            Dim fileProv = TryCast(_provider, HexFileProvider)
            If fileProv IsNot Nothing Then
                AppUtils.Log("Heap", $"  _provider: HexFileProvider, file {HeapFormat.Bytes(fileProv.FileLength)} (streamed, small page cache)")
                Return
            End If

            ' HexMemoryProvider owns the full snapshot byte array outright,
            ' so DataLength is essentially its managed footprint.  Cast
            ' through its typed interface — _provider is declared Object
            ' and Option Strict On rejects late-bound .DataLength here.
            Dim memProv = TryCast(_provider, HexMemoryProvider)
            Dim memBytes As Long = If(memProv IsNot Nothing, memProv.DataLength, 0L)
            AppUtils.Log("Heap", $"  _provider: HexMemoryProvider, data {HeapFormat.Bytes(memBytes)} (byte-array backed)")
        Catch ex As Exception
            AppUtils.Log("Heap", $"LogHeapBreakdown error: {ex.Message}")
        End Try
    End Sub
End Class

' ---------------------------------------------------------------------------
' HexEditDialog — lightweight in-code dialog, no designer file required.
'
' Edits a single contiguous run of bytes starting at a given absolute offset.
' Shown as one multi-line TextBox of space-separated hex pairs, pre-filled
' with the current bytes. The byte count may be changed by adding/removing
' pairs. On OK, the parsed bytes are exposed via EditedBytes.
' ---------------------------------------------------------------------------
Public Class HexEditDialog
    Inherits Form

    ' Absolute file offset / virtual address of the first byte being edited.
    Private ReadOnly _offset As Long

    ' Byte count of the original selection — used only to flag a count
    ' mismatch in the status label, not to constrain input.
    Private ReadOnly _originalByteCount As Integer

    ' Maximum number of bytes the caller can actually accept (e.g. remaining
    ' file/memory-region length from _offset). Long.MaxValue means unlimited.
    Private ReadOnly _maxTotalBytes As Long

    Private _txtBytes As TextBox
    Private _txtAscii As TextBox
    Private _lblStatus As Label
    Private _btnOk As Button
    Private _btnCancel As Button

    ' The dialog's own Font — Form.Font isn't disposed by Form.Dispose, so
    ' hold a reference and release it in OnFormClosed.
    Private _dialogFont As Font

    <Browsable(False)>
    <DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)>
    Public Property EditedBytes() As Byte()

    ' Layout constants
    Private Const DlgWidth As Integer = 700
    Private Const TxtBoxHeight As Integer = 90
    Private Const AsciiBoxHeight As Integer = TxtBoxHeight

    ' Set while one textbox is being programmatically updated from the other,
    ' so the TextChanged handler we just triggered doesn't bounce the value
    ' back and re-normalize what the user actually typed (e.g. round-tripping
    ' any non-printable ASCII char through '.').
    Private _suppressSync As Boolean = False

    Public Sub New(offset As Long, currentBytes() As Byte,
                   Optional maxTotalBytes As Long = Long.MaxValue)
        _offset = offset
        _originalByteCount = currentBytes.Length
        _maxTotalBytes = maxTotalBytes
        InitDialog(currentBytes)
    End Sub

    Private Sub InitDialog(currentBytes() As Byte)
        Me.Text = $"Edit Bytes — {_originalByteCount} byte(s) at 0x{_offset:X8}"
        Me.FormBorderStyle = FormBorderStyle.FixedDialog
        Me.MaximizeBox = False
        Me.MinimizeBox = False
        Me.StartPosition = FormStartPosition.CenterParent
        Me.AutoScaleMode = AutoScaleMode.Dpi   ' let the OS scale device pixels so the dialog is the right size at any DPI
        _dialogFont = New Font("Consolas", 10)
        Me.Font = _dialogFont

        ' ── header label ─────────────────────────────────────────────────────
        Dim lblHeader As New Label() With {
            .Text = "Edit bytes (space-separated hex pairs) — you may add or remove bytes:",
            .AutoSize = False,
            .Size = New Size(DlgWidth - 24, 20),
            .Location = New Point(12, 12)
        }

        ' ── single textbox holding the whole contiguous run ──────────────────
        Dim hexString As String = String.Join(" ", currentBytes.Select(Function(b) b.ToString("X2")))

        _txtBytes = New TextBox() With {
            .Location = New Point(12, 38),
            .Size = New Size(DlgWidth - 24, TxtBoxHeight),
            .Multiline = True,
            .ScrollBars = ScrollBars.Vertical,
            .Text = hexString,
            .CharacterCasing = CharacterCasing.Upper,
            .WordWrap = True
        }
        AddHandler _txtBytes.TextChanged, AddressOf Txt_TextChanged

        ' ── ASCII pane (editable, two-way synced with the hex box) ──────────
        ' Mirrors the parsed bytes as printable ASCII so the user can eyeball
        ' what a string edit is producing without decoding hex in their head.
        ' Editing here rewrites the hex box: each typed character becomes one
        ' byte (chars > 0xFF are clamped to '.'). Non-printable bytes coming
        ' *from* the hex side still render as '.' to match the main grid's
        ' ASCII pane (HexEditorForm.CellValueNeeded, same 0x20-0x7E filter).
        Dim asciiHeaderTop As Integer = 38 + TxtBoxHeight + 6
        Dim lblAsciiHeader As New Label() With {
            .Text = "ASCII:",
            .AutoSize = False,
            .Size = New Size(DlgWidth - 24, 16),
            .Location = New Point(12, asciiHeaderTop)
        }

        Dim asciiBoxTop As Integer = asciiHeaderTop + 18
        _txtAscii = New TextBox() With {
            .Location = New Point(12, asciiBoxTop),
            .Size = New Size(DlgWidth - 24, AsciiBoxHeight),
            .Multiline = True,
            .ScrollBars = ScrollBars.Vertical,
            .WordWrap = True
        }
        AddHandler _txtAscii.TextChanged, AddressOf TxtAscii_TextChanged

        ' ── status label ──────────────────────────────────────────────────────
        Dim statusTop As Integer = asciiBoxTop + AsciiBoxHeight + 8
        _lblStatus = New Label() With {
            .Location = New Point(12, statusTop),
            .Size = New Size(DlgWidth - 24, 20),
            .Text = ""
        }

        ' ── buttons ──────────────────────────────────────────────────────────
        Dim btnTop As Integer = statusTop + 26
        _btnOk = New Button() With {
            .Text = "Write",
            .DialogResult = DialogResult.None,
            .Location = New Point(DlgWidth - 225, btnTop),
            .Size = New Size(100, 28)
        }
        AddHandler _btnOk.Click, AddressOf BtnOk_Click

        _btnCancel = New Button() With {
            .Text = "Cancel",
            .DialogResult = DialogResult.Cancel,
            .Location = New Point(DlgWidth - 115, btnTop),
            .Size = New Size(100, 28)
        }

        Me.ClientSize = New Size(DlgWidth, btnTop + 38)
        Me.Controls.AddRange({lblHeader, _txtBytes, lblAsciiHeader, _txtAscii,
                              _lblStatus, _btnOk, _btnCancel})
        Me.AcceptButton = _btnOk
        Me.CancelButton = _btnCancel

        RefreshStatus()
    End Sub

    ' ── hex parsing helper ──────────────────────────────────────────────────

    Private Function TryParseHex(input As String, ByRef bytes() As Byte) As Boolean
        Dim tokens = input.Trim().Split(New Char() {" "c, ControlChars.Cr, ControlChars.Lf, ControlChars.Tab},
                                         StringSplitOptions.RemoveEmptyEntries)
        If tokens.Length = 0 Then Return False

        Dim result(tokens.Length - 1) As Byte
        For i As Integer = 0 To tokens.Length - 1
            Dim b As Byte
            If Not Byte.TryParse(tokens(i), Globalization.NumberStyles.HexNumber, Nothing, b) Then
                Return False
            End If
            result(i) = b
        Next
        bytes = result
        Return True
    End Function

    ' ── live validation ───────────────────────────────────────────────────────

    Private Sub Txt_TextChanged(sender As Object, e As EventArgs)
        If _suppressSync Then Return
        RefreshStatus(syncAscii:=True)
    End Sub

    Private Sub TxtAscii_TextChanged(sender As Object, e As EventArgs)
        If _suppressSync Then Return

        ' ASCII → bytes: one char per byte, verbatim. Anything beyond 0xFF
        ' (e.g. a pasted em-dash) gets clamped to '.' so the byte count still
        ' matches the character count the user sees.
        Dim s As String = _txtAscii.Text
        Dim bytes(s.Length - 1) As Byte
        For i As Integer = 0 To s.Length - 1
            Dim c As Integer = AscW(s(i))
            bytes(i) = If(c >= 0 AndAlso c <= 255, CByte(c), CByte(AscW("."c)))
        Next

        _suppressSync = True
        Try
            _txtBytes.Text = String.Join(" ", bytes.Select(Function(b) b.ToString("X2")))
        Finally
            _suppressSync = False
        End Try

        UpdateStatusForBytes(bytes)
    End Sub

    Private Sub RefreshStatus(Optional syncAscii As Boolean = True)
        Dim parsed() As Byte = Nothing
        Dim parseOk As Boolean = TryParseHex(_txtBytes.Text, parsed)

        If Not parseOk Then
            _lblStatus.Text = "Invalid hex — use space-separated pairs (e.g. 4D 5A 90)"
            _lblStatus.ForeColor = Color.Firebrick
        Else
            UpdateStatusForBytes(parsed)
        End If

        If syncAscii Then
            _suppressSync = True
            Try
                _txtAscii.Text = If(parseOk, BytesToPreviewAscii(parsed), "")
            Finally
                _suppressSync = False
            End Try
        End If
    End Sub

    Private Sub UpdateStatusForBytes(bytes() As Byte)
        If bytes.Length > _maxTotalBytes Then
            _lblStatus.Text = $"{bytes.Length} byte(s) entered, but only {_maxTotalBytes} byte(s) are available from this offset"
            _lblStatus.ForeColor = Color.Firebrick
        Else
            Dim note As String = If(bytes.Length <> _originalByteCount, $" (selection was {_originalByteCount})", "")
            _lblStatus.Text = $"{bytes.Length} byte(s) — valid{note}"
            _lblStatus.ForeColor = Color.Green
        End If
    End Sub

    ' Same printable-ASCII filter as the main grid's ASCII pane
    ' (HexEditorForm.CellValueNeeded): 0x20-0x7E verbatim, everything else '.'.
    Private Shared Function BytesToPreviewAscii(bytes() As Byte) As String
        Dim sb As New System.Text.StringBuilder(bytes.Length)
        For Each b As Byte In bytes
            sb.Append(If(b >= 32 AndAlso b <= 126, ChrW(b), "."c))
        Next
        Return sb.ToString()
    End Function

    ' ── commit ───────────────────────────────────────────────────────────────

    Private Sub BtnOk_Click(sender As Object, e As EventArgs)
        Dim parsed() As Byte = Nothing
        If Not TryParseHex(_txtBytes.Text, parsed) Then
            AppUtils.Log("HexEditor", "Invalid hex input — please fix before writing.")
            Return
        End If

        If parsed.Length > _maxTotalBytes Then
            AppUtils.Log("HexEditor",
                $"{parsed.Length} byte(s) entered but only {_maxTotalBytes} byte(s) " &
                "are available from this offset to the end of the file/region.")
            Return
        End If

        If parsed.Length <> _originalByteCount Then
            AppUtils.Log("HexEditor", $"Entered {parsed.Length} byte(s), selection was {_originalByteCount}. Writing {parsed.Length} byte(s).")
        End If

        EditedBytes = parsed
        Me.DialogResult = DialogResult.OK
        Me.Close()
    End Sub

    Protected Overrides Sub OnFormClosed(e As FormClosedEventArgs)
        Try
            _dialogFont?.Dispose()
            _dialogFont = Nothing
        Catch
        End Try
        MyBase.OnFormClosed(e)
    End Sub
End Class
