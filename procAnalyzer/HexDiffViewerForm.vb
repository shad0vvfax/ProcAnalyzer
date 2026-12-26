Option Strict On
Option Infer On

Imports System.IO

' ---------------------------------------------------------------------------
' HexDiffViewerForm — WinMerge-style side-by-side hex comparison of two
' files.  Read-only; edits are not supported here (use HexEditorForm for
' that).  Both sides use HexFileProvider so the same virtualization/page
' cache the hex editor relies on carries over — a diff of two 200MB files
' is bounded by whatever the visible rows touch.
'
' Diff model: byte-by-byte at the same offset.  A byte is flagged as
' "different" when the values at that offset differ, or when only one of
' the two files has data at that offset (the shorter file's tail-to-EOF
' region is treated as all-different, painted with a distinct "missing"
' colour so it's obvious where the sizes diverge).
'
' Layout: SplitContainer(Vertical), one HexFileProvider + DataGridView per
' side; vertical scroll is mirrored so both sides always show the same
' offset.  Selection is shared — a click or drag in either grid mirrors
' the same byte range on the other side, so you can immediately see the
' corresponding bytes in the other file.  Editing is not wired (use
' HexEditorForm for that).
' ---------------------------------------------------------------------------
Public Class HexDiffViewerForm
    Inherits Form
    Implements IHeapReportable

    Private Const BytesPerRow As Integer = 16

    ' Same column layout HexEditorForm uses: [Offset] [16 hex] [16 ascii].
    Private Const HexColStart As Integer = 1
    Private Const HexColEnd As Integer = BytesPerRow
    Private Const AsciiColStart As Integer = BytesPerRow + 1
    Private Const AsciiColEnd As Integer = BytesPerRow * 2

    Private _providerA As HexFileProvider
    Private _providerB As HexFileProvider

    Private _dgvA As DataGridView
    Private _dgvB As DataGridView
    Private _lblA As Label
    Private _lblB As Label
    Private _btnOpenA As Button
    Private _btnOpenB As Button
    Private _lblStatus As Label
    Private _split As SplitContainer

    ' Prevents the Scroll → sync → Scroll re-entrancy loop when we mirror
    ' one grid's row position onto the other.
    Private _syncingScroll As Boolean

    ' Shared byte-range selection (see HexEditorForm's selection block for
    ' the model: two linear byte indices, staircase highlight).  The two
    ' grids share one range because both are indexed by the same offset
    ' space — dragging in either pane naturally highlights the same bytes
    ' in the other.
    Private _selAnchorByte As Long = -1
    Private _selCurrentByte As Long = -1
    Private _isDraggingSelection As Boolean = False

    ' Selection highlight colours — same values HexEditorForm uses so the
    ' two views feel like the same widget.
    Private Shared ReadOnly SelectionBack As Color = Color.FromArgb(0, 120, 215)
    Private Shared ReadOnly SelectionBorder As Color = Color.FromArgb(0, 90, 180)

    ' Per-row diff mask cache: rowIndex → BytesPerRow booleans (True where
    ' the two files differ at that byte, or where only one side has data).
    ' Populated lazily on paint; cleared whenever either file changes.
    ' Bounded to keep memory reasonable for very large files.
    Private ReadOnly _diffMaskCache As New Dictionary(Of Integer, Boolean())()
    Private Const DiffMaskCacheCap As Integer = 8192

    ' Colours picked to be readable in both hex and ASCII panes without
    ' fighting the default row background too hard.
    Private Shared ReadOnly DiffByteBack As Color = Color.FromArgb(255, 210, 210)
    Private Shared ReadOnly MissingHereBack As Color = Color.FromArgb(230, 230, 230)
    Private Shared ReadOnly ExtraHereBack As Color = Color.FromArgb(210, 240, 210)

    ' GDI object cache.  CellPainting fires ~1600 times per visible scroll
    ' tick (50 rows × 33 cols); allocating a fresh SolidBrush + StringFormat
    ' per paint burns ~3300 small GDI objects per redraw.  These shared
    ' instances live for the app lifetime — Shared ReadOnly rather than
    ' instance fields so a user who opens multiple diff windows isn't
    ' allocating N copies of the same four brushes.
    Private Shared ReadOnly DiffByteBrush As New SolidBrush(DiffByteBack)
    Private Shared ReadOnly MissingHereBrush As New SolidBrush(MissingHereBack)
    Private Shared ReadOnly ExtraHereBrush As New SolidBrush(ExtraHereBack)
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

    ' Instance-owned GDI / UI resources that aren't auto-disposed by the
    ' Form's control cascade — WinForms does not dispose a Control's Font
    ' property, nor a ContextMenuStrip assigned to a Control's
    ' ContextMenuStrip property.  Tracked explicitly and released in
    ' OnFormClosed.
    Private _gridFont As Font
    Private _contextMenuA As ContextMenuStrip
    Private _contextMenuB As ContextMenuStrip

    Public Sub New()
        InitializeUi()
    End Sub

    ' ── Public entry ─────────────────────────────────────────────────────────

    ' Loads both sides at once.  Either path may be blank/missing — the
    ' corresponding side simply stays unloaded and the diff mask treats
    ' its length as zero (so every byte on the loaded side lights up as
    ' "extra").
    Public Sub LoadFiles(pathA As String, pathB As String)
        LoadSide(pathA, isA:=True, refreshCounts:=False)
        LoadSide(pathB, isA:=False, refreshCounts:=False)
        RebindRowCounts()
        RefreshStatus()
    End Sub

    ' ── UI construction ──────────────────────────────────────────────────────

    Private Sub InitializeUi()
        Me.Text = "Hex Diff Viewer"
        Me.StartPosition = FormStartPosition.CenterScreen
        Me.ClientSize = New Size(1600, 900)
        Me.MinimumSize = New Size(900, 500)

        ' One Font shared across both DGVs — previously MakeGrid allocated
        ' a fresh "Consolas 10" per side, and neither was disposed on form
        ' close (WinForms doesn't walk Control.Font during Dispose).
        _gridFont = New Font("Consolas", 10)

        _lblStatus = New Label() With {
            .Dock = DockStyle.Bottom,
            .Height = 22,
            .Padding = New Padding(8, 4, 0, 0),
            .Text = "No files loaded.",
            .BorderStyle = BorderStyle.FixedSingle
        }

        _split = New SplitContainer() With {
            .Dock = DockStyle.Fill,
            .Orientation = Orientation.Vertical
        }

        _btnOpenA = New Button() With {.Text = "Open...", .Size = New Size(80, 26)}
        _btnOpenB = New Button() With {.Text = "Open...", .Size = New Size(80, 26)}
        _lblA = New Label() With {.Text = "(no file)", .AutoEllipsis = True, .TextAlign = ContentAlignment.MiddleLeft}
        _lblB = New Label() With {.Text = "(no file)", .AutoEllipsis = True, .TextAlign = ContentAlignment.MiddleLeft}
        _dgvA = MakeGrid()
        _dgvB = MakeGrid()

        _split.Panel1.Controls.Add(BuildSidePanel(_dgvA, _lblA, _btnOpenA))
        _split.Panel2.Controls.Add(BuildSidePanel(_dgvB, _lblB, _btnOpenB))

        ' Add in Fill → Bottom order so DockStyle.Bottom claims its band
        ' first (last-added-docks-innermost rule of WinForms docking).
        Me.Controls.Add(_split)
        Me.Controls.Add(_lblStatus)

        SetupGridColumns(_dgvA)
        SetupGridColumns(_dgvB)

        AddHandler _btnOpenA.Click, Sub(s, e) PromptAndLoadSide(isA:=True)
        AddHandler _btnOpenB.Click, Sub(s, e) PromptAndLoadSide(isA:=False)

        AddHandler _dgvA.CellValueNeeded, AddressOf DgvA_CellValueNeeded
        AddHandler _dgvB.CellValueNeeded, AddressOf DgvB_CellValueNeeded
        AddHandler _dgvA.CellPainting, AddressOf DgvA_CellPainting
        AddHandler _dgvB.CellPainting, AddressOf DgvB_CellPainting
        AddHandler _dgvA.Scroll, AddressOf DgvA_Scroll
        AddHandler _dgvB.Scroll, AddressOf DgvB_Scroll

        AddHandler _dgvA.MouseDown, Sub(s, e) HandleMouseDown(_dgvA, e)
        AddHandler _dgvB.MouseDown, Sub(s, e) HandleMouseDown(_dgvB, e)
        AddHandler _dgvA.MouseMove, Sub(s, e) HandleMouseMove(_dgvA, e)
        AddHandler _dgvB.MouseMove, Sub(s, e) HandleMouseMove(_dgvB, e)
        AddHandler _dgvA.MouseUp, Sub(s, e) _isDraggingSelection = False
        AddHandler _dgvB.MouseUp, Sub(s, e) _isDraggingSelection = False

        AttachContextMenu(_dgvA)
        AttachContextMenu(_dgvB)

        AppUtils.EnableDoubleBuffering(_dgvA)
        AppUtils.EnableDoubleBuffering(_dgvB)

        ' Splitter starts in the middle after the form has its real size.
        AddHandler Me.Shown, Sub(s, e) _split.SplitterDistance = _split.Width \ 2
    End Sub

    Private Function BuildSidePanel(dgv As DataGridView, header As Label, openBtn As Button) As Control
        Dim t As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 1,
            .RowCount = 2
        }
        ' Header row auto-sizes to the button — at 144 DPI a fixed 34px
        ' row clips the bottom edge of the button, and AutoSize keeps it
        ' correct at any scale.
        t.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        t.RowStyles.Add(New RowStyle(SizeType.Percent, 100))

        openBtn.AutoSize = True
        openBtn.Margin = New Padding(4)

        header.AutoSize = False
        header.Height = openBtn.PreferredSize.Height
        header.Margin = New Padding(6, 4, 4, 4)

        Dim headerPanel As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .AutoSize = True,
            .AutoSizeMode = AutoSizeMode.GrowAndShrink,
            .ColumnCount = 2,
            .RowCount = 1
        }
        headerPanel.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        headerPanel.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100))
        headerPanel.RowStyles.Add(New RowStyle(SizeType.AutoSize))

        headerPanel.Controls.Add(openBtn, 0, 0)
        headerPanel.Controls.Add(header, 1, 0)
        header.Dock = DockStyle.Fill

        dgv.Dock = DockStyle.Fill

        t.Controls.Add(headerPanel, 0, 0)
        t.Controls.Add(dgv, 0, 1)
        Return t
    End Function

    Private Function MakeGrid() As DataGridView
        Dim g As New DataGridView() With {
            .Dock = DockStyle.Fill,
            .AllowUserToAddRows = False,
            .AllowUserToDeleteRows = False,
            .AllowUserToResizeRows = False,
            .AllowUserToResizeColumns = False,
            .ReadOnly = True,
            .RowHeadersVisible = False,
            .VirtualMode = True,
            .Font = _gridFont,
            .CellBorderStyle = DataGridViewCellBorderStyle.None,
            .SelectionMode = DataGridViewSelectionMode.CellSelect,
            .MultiSelect = False,
            .ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize
        }
        ' 24px keeps both hex widgets reading as one — tight enough to
        ' avoid wasted vertical space, enough padding to not look cramped
        ' at Consolas 10 (base glyph ~16px).  HexEditorForm overrides its
        ' designer-set 28 to the same value in SetupGrid.
        g.RowTemplate.Height = 24

        ' Kill the DGV's built-in selection tint by matching its colours to
        ' the unselected background/foreground.  CurrentCell defaults to
        ' (0,0) on init, and any grid the user hasn't clicked into keeps a
        ' phantom blue-highlighted (0,0) cell that our own selection paint
        ' would otherwise have to fight against.
        g.DefaultCellStyle.SelectionBackColor = g.DefaultCellStyle.BackColor
        g.DefaultCellStyle.SelectionForeColor = g.DefaultCellStyle.ForeColor
        Return g
    End Function

    Private Sub SetupGridColumns(g As DataGridView)
        With g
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
            .Columns("Offset").DividerWidth = 1
            .Columns($"Byte{BytesPerRow - 1}").DividerWidth = 1
        End With
    End Sub

    ' ── Loading ──────────────────────────────────────────────────────────────

    Private Sub PromptAndLoadSide(isA As Boolean)
        Using ofd As New OpenFileDialog()
            ofd.Title = If(isA, "Select first file (left)", "Select second file (right)")
            ofd.Filter = "All Files (*.*)|*.*"
            If ofd.ShowDialog(Me) = DialogResult.OK Then
                LoadSide(ofd.FileName, isA, refreshCounts:=True)
                RefreshStatus()
            End If
        End Using
    End Sub

    Private Sub LoadSide(path As String, isA As Boolean, Optional refreshCounts As Boolean = True)
        If String.IsNullOrWhiteSpace(path) Then Return
        If Not File.Exists(path) Then
            AppUtils.Log("HexDiff", $"File not found: {path}")
            Return
        End If

        Try
            Dim fp As New HexFileProvider(path, BytesPerRow)
            If isA Then
                _providerA?.Dispose()
                _providerA = fp
                _lblA.Text = path
            Else
                _providerB?.Dispose()
                _providerB = fp
                _lblB.Text = path
            End If
        Catch ex As Exception
            AppUtils.Log("HexDiff", $"Failed to open '{path}': {ex.Message}")
            Return
        End Try

        ' A new file on either side changes every diff decision, so start
        ' from an empty mask cache rather than trying to prune selectively.
        _diffMaskCache.Clear()

        If refreshCounts Then RebindRowCounts()
    End Sub

    Private Sub RebindRowCounts()
        Dim rowsA As Long = If(_providerA IsNot Nothing, _providerA.TotalRows, 0L)
        Dim rowsB As Long = If(_providerB IsNot Nothing, _providerB.TotalRows, 0L)
        Dim rows As Long = Math.Max(rowsA, rowsB)
        If rows > Integer.MaxValue Then
            AppUtils.Log("HexDiff", "One or both files are too large for full-row virtualization.")
            rows = Integer.MaxValue
        End If

        _dgvA.RowCount = CInt(rows)
        _dgvB.RowCount = CInt(rows)
        _dgvA.Invalidate()
        _dgvB.Invalidate()
    End Sub

    Private Sub RefreshStatus()
        Dim aInfo As String = If(_providerA IsNot Nothing, $"A: {_providerA.FileLength:#,0} bytes", "A: (none)")
        Dim bInfo As String = If(_providerB IsNot Nothing, $"B: {_providerB.FileLength:#,0} bytes", "B: (none)")
        Dim eqNote As String = ""
        If _providerA IsNot Nothing AndAlso _providerB IsNot Nothing Then
            eqNote = If(_providerA.FileLength = _providerB.FileLength, "  same length", "  size differs")
        End If
        _lblStatus.Text = $"{aInfo}    |    {bInfo}{eqNote}"
        Me.Text = $"Hex Diff Viewer — {Path.GetFileName(If(_lblA.Text, ""))}  ⟷  {Path.GetFileName(If(_lblB.Text, ""))}"
    End Sub

    ' ── Virtual value supply ────────────────────────────────────────────────

    Private Sub DgvA_CellValueNeeded(sender As Object, e As DataGridViewCellValueEventArgs)
        SupplyCellValue(_providerA, e)
    End Sub

    Private Sub DgvB_CellValueNeeded(sender As Object, e As DataGridViewCellValueEventArgs)
        SupplyCellValue(_providerB, e)
    End Sub

    Private Sub SupplyCellValue(provider As HexFileProvider, e As DataGridViewCellValueEventArgs)
        If provider Is Nothing Then
            ' No file on this side — every visible row past 0 is "missing here".
            ' Show the offset column so the two grids still line up visually,
            ' but leave the byte/ascii cells blank; CellPainting shades them.
            If e.ColumnIndex = 0 Then
                e.Value = (CLng(e.RowIndex) * BytesPerRow).ToString("X16")
            Else
                e.Value = ""
            End If
            Return
        End If

        Dim rowData As HexRow = provider.GetRow(e.RowIndex)
        If e.ColumnIndex = 0 Then
            e.Value = rowData.OffsetText
        ElseIf e.ColumnIndex >= HexColStart AndAlso e.ColumnIndex <= HexColEnd Then
            Dim byteCol As Integer = e.ColumnIndex - HexColStart
            e.Value = If(byteCol < rowData.Bytes.Length, rowData.Bytes(byteCol).ToString("X2"), "")
        ElseIf e.ColumnIndex >= AsciiColStart AndAlso e.ColumnIndex <= AsciiColEnd Then
            Dim asciiCol As Integer = e.ColumnIndex - AsciiColStart
            If asciiCol < rowData.Bytes.Length Then
                Dim b As Byte = rowData.Bytes(asciiCol)
                Dim ch As Char = If(b >= 32 AndAlso b <= 126, ChrW(b), "."c)
                e.Value = ch.ToString()
            Else
                e.Value = ""
            End If
        End If
    End Sub

    ' ── Diff highlight paint ─────────────────────────────────────────────────

    Private Sub DgvA_CellPainting(sender As Object, e As DataGridViewCellPaintingEventArgs)
        PaintDiffCell(_dgvA, isA:=True, e:=e)
    End Sub

    Private Sub DgvB_CellPainting(sender As Object, e As DataGridViewCellPaintingEventArgs)
        PaintDiffCell(_dgvB, isA:=False, e:=e)
    End Sub

    Private Sub PaintDiffCell(dgv As DataGridView, isA As Boolean, e As DataGridViewCellPaintingEventArgs)
        If e.RowIndex < 0 Then Return
        If e.ColumnIndex < 0 OrElse e.ColumnIndex > AsciiColEnd Then Return
        If _providerA Is Nothing AndAlso _providerB Is Nothing AndAlso _selAnchorByte < 0 Then Return

        ' DividerWidth > 0 on the Offset col and the last Hex col — pass
        ' it so our fill doesn't overwrite the pane boundary separator.
        Dim colDivider As Integer = dgv.Columns(e.ColumnIndex).DividerWidth

        ' Offset column gets a lighter tint on any row that contains part
        ' of the selection.  Painted on BOTH grids so the offset value in
        ' the non-clicked side visually anchors to the selected row — that
        ' was the whole reason the offset column ever ended up in the paint
        ' path here.
        If e.ColumnIndex = 0 Then
            If _selAnchorByte < 0 Then Return
            Dim lo As Long = Math.Min(_selAnchorByte, _selCurrentByte)
            Dim hi As Long = Math.Max(_selAnchorByte, _selCurrentByte)
            Dim rowFirst As Long = CLng(e.RowIndex) * BytesPerRow
            Dim rowLast As Long = rowFirst + BytesPerRow - 1
            If rowLast < lo OrElse rowFirst > hi Then Return
            PaintCellFilled(e, SelectionBrush, Brushes.White, colDivider)
            e.Handled = True
            Return
        End If

        Dim byteCol As Integer
        If e.ColumnIndex >= HexColStart AndAlso e.ColumnIndex <= HexColEnd Then
            byteCol = e.ColumnIndex - HexColStart
        Else
            byteCol = e.ColumnIndex - AsciiColStart
        End If

        Dim absOffset As Long = CLng(e.RowIndex) * BytesPerRow + byteCol

        ' Selection wins visually — same as HexEditorForm. Diff colours are
        ' still legible immediately around a selected range, so overriding
        ' the diff tint on the selected cells themselves is fine.
        If _selAnchorByte >= 0 Then
            Dim lo As Long = Math.Min(_selAnchorByte, _selCurrentByte)
            Dim hi As Long = Math.Max(_selAnchorByte, _selCurrentByte)
            If absOffset >= lo AndAlso absOffset <= hi Then
                PaintCellFilled(e, SelectionBrush, Brushes.White, colDivider)
                e.Graphics.DrawRectangle(SelectionBorderPen, e.CellBounds.X, e.CellBounds.Y,
                                          e.CellBounds.Width - 1 - colDivider, e.CellBounds.Height - 1)
                e.Handled = True
                Return
            End If
        End If

        If _providerA Is Nothing AndAlso _providerB Is Nothing Then Return

        Dim mask As Boolean() = GetOrBuildDiffMask(e.RowIndex)
        If mask Is Nothing Then Return

        ' Which per-side condition applies at this byte?  A missing side
        ' still needs its "missing" tint even if mask(byteCol) is True;
        ' distinguishing that visually is the whole point of the two tones.
        Dim lenA As Long = If(_providerA IsNot Nothing, _providerA.FileLength, 0L)
        Dim lenB As Long = If(_providerB IsNot Nothing, _providerB.FileLength, 0L)
        Dim hasHere As Boolean = If(isA, absOffset < lenA, absOffset < lenB)
        Dim hasOther As Boolean = If(isA, absOffset < lenB, absOffset < lenA)

        Dim backBrush As Brush
        If Not hasHere AndAlso Not hasOther Then
            Return  ' past EOF on both — nothing to highlight
        ElseIf Not hasHere Then
            backBrush = MissingHereBrush
        ElseIf Not hasOther Then
            backBrush = ExtraHereBrush
        ElseIf mask(byteCol) Then
            backBrush = DiffByteBrush
        Else
            Return  ' identical byte — let the grid paint it normally
        End If

        PaintCellFilled(e, backBrush, Brushes.Black, colDivider)
        e.Handled = True
    End Sub

    ' Fills the cell with a background brush and re-draws its text centred
    ' in the given text brush.  Both brushes are expected to be callers'
    ' Shared ReadOnly cache instances; this method never allocates.
    '
    ' dividerWidth > 0: the column has a DGV DividerWidth that would
    ' otherwise be overwritten by our fill.  We leave those pixels on the
    ' right edge alone and re-draw a 1px separator line in the DGV's
    ' GridColor so the pane boundary stays visible under the highlight.
    Private Shared Sub PaintCellFilled(e As DataGridViewCellPaintingEventArgs,
                                        backBrush As Brush, textBrush As Brush,
                                        Optional dividerWidth As Integer = 0)
        Dim fillRect As Rectangle = e.CellBounds
        If dividerWidth > 0 Then
            fillRect = New Rectangle(fillRect.X, fillRect.Y,
                                      Math.Max(0, fillRect.Width - dividerWidth), fillRect.Height)
        End If
        e.Graphics.FillRectangle(backBrush, fillRect)
        Dim text As String = If(e.Value?.ToString(), "")
        e.Graphics.DrawString(text, e.CellStyle.Font, textBrush, CType(fillRect, RectangleF), CenteredFormat)
        If dividerWidth > 0 Then
            Dim x As Integer = e.CellBounds.Right - dividerWidth
            e.Graphics.DrawLine(DividerPen, x, e.CellBounds.Y, x, e.CellBounds.Bottom - 1)
        End If
    End Sub

    ' ── Selection (shared across both sides) ─────────────────────────────────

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
        _dgvA.Invalidate()
        _dgvB.Invalidate()
    End Sub

    Private Sub HandleMouseDown(dgv As DataGridView, e As MouseEventArgs)
        If e.Button <> MouseButtons.Left Then Return
        Dim hit = dgv.HitTest(e.X, e.Y)

        ' Offset-column (or row-header, if ever re-enabled) click selects
        ' the whole row's 16 bytes.  Same convenience as HexEditorForm.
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
            dgv.ClearSelection()
            _dgvA.Invalidate()
            _dgvB.Invalidate()
            Return
        End If

        If hit.RowIndex < 0 OrElse Not IsByteColumn(hit.ColumnIndex) Then
            ClearByteSelection()
            Return
        End If

        Dim byteIdx As Long = CellToByteIndex(hit.RowIndex, hit.ColumnIndex)

        If (Control.ModifierKeys And Keys.Shift) = Keys.Shift AndAlso _selAnchorByte >= 0 Then
            _selCurrentByte = byteIdx
        Else
            _selAnchorByte = byteIdx
            _selCurrentByte = byteIdx
        End If

        _isDraggingSelection = True
        dgv.ClearSelection()
        _dgvA.Invalidate()
        _dgvB.Invalidate()
    End Sub

    Private Sub HandleMouseMove(dgv As DataGridView, e As MouseEventArgs)
        If Not _isDraggingSelection Then Return
        Dim hit = dgv.HitTest(e.X, e.Y)
        If hit.RowIndex < 0 Then Return

        ' Clamp to the byte-column range so dragging into the Offset column
        ' (or slightly off the right edge) still extends sensibly — mirrors
        ' HexEditorForm's behaviour.
        Dim col As Integer = hit.ColumnIndex
        If col < HexColStart Then
            col = HexColStart
        ElseIf col > AsciiColEnd Then
            col = AsciiColEnd
        End If

        Dim byteIdx As Long = CellToByteIndex(hit.RowIndex, col)
        If byteIdx <> _selCurrentByte Then
            _selCurrentByte = byteIdx
            _dgvA.Invalidate()
            _dgvB.Invalidate()
        End If
    End Sub

    ' ── Context menu ────────────────────────────────────────────────────────

    ' Both grids get the same menu shape, but each one gets its own instance
    ' so ContextMenuStrip.SourceControl tells us which side was right-clicked
    ' (the "Resolve as API hash…" handler reads bytes from that side's
    ' provider — the natural mental model given you can see both sides).
    Private Sub AttachContextMenu(dgv As DataGridView)
        Dim ctx As New ContextMenuStrip()
        Dim hashItem As New ToolStripMenuItem("Resolve as API hash…")
        AddHandler hashItem.Click, AddressOf ResolveAsApiHash_Click
        ctx.Items.Add(hashItem)
        AddHandler ctx.Opening, AddressOf DiffContextMenu_Opening
        dgv.ContextMenuStrip = ctx
        ' Keep a reference per side so OnFormClosed can dispose them —
        ' Control.Dispose does not cascade-dispose a ContextMenuStrip
        ' assigned via Control.ContextMenuStrip.
        If dgv Is _dgvA Then
            _contextMenuA = ctx
        Else
            _contextMenuB = ctx
        End If
    End Sub

    Private Sub DiffContextMenu_Opening(sender As Object, e As System.ComponentModel.CancelEventArgs)
        Dim menu As ContextMenuStrip = CType(sender, ContextMenuStrip)
        Dim srcGrid As DataGridView = TryCast(menu.SourceControl, DataGridView)
        Dim provider As HexFileProvider = If(srcGrid Is _dgvA, _providerA, _providerB)

        If provider Is Nothing Then
            e.Cancel = True
            Return
        End If

        For Each item As ToolStripItem In menu.Items
            If item.Text = "Resolve as API hash…" Then
                item.Enabled = (_selAnchorByte >= 0)
            End If
        Next
    End Sub

    ' Reads up to 4 bytes at the current selection from the right-clicked
    ' side's provider, reassembles them as a little-endian UInt32, and
    ' hands that to the API-hash resolver.  Mirrors HexEditorForm's version
    ' — same rationale (little-endian matches how 32-bit constants live in
    ' memory on x86/x64).
    Private Sub ResolveAsApiHash_Click(sender As Object, e As EventArgs)
        Dim item As ToolStripMenuItem = TryCast(sender, ToolStripMenuItem)
        If item Is Nothing Then Return
        Dim menu As ContextMenuStrip = TryCast(item.Owner, ContextMenuStrip)
        If menu Is Nothing Then Return
        Dim srcGrid As DataGridView = TryCast(menu.SourceControl, DataGridView)
        Dim provider As HexFileProvider = If(srcGrid Is _dgvA, _providerA, _providerB)
        If provider Is Nothing OrElse _selAnchorByte < 0 Then Return

        Dim lo As Long = Math.Min(_selAnchorByte, _selCurrentByte)
        Dim hi As Long = Math.Max(_selAnchorByte, _selCurrentByte)
        Dim count As Integer = CInt(Math.Min(4L, hi - lo + 1))
        Dim buf(3) As Byte
        For i As Integer = 0 To count - 1
            Dim linear As Long = lo + i
            Dim r As Integer = CInt(linear \ BytesPerRow)
            Dim c As Integer = CInt(linear Mod BytesPerRow)
            If CLng(r) < provider.TotalRows Then
                Dim rd As HexRow = provider.GetRow(r)
                buf(i) = If(c < rd.Bytes.Length, rd.Bytes(c), CByte(0))
            End If
        Next
        Dim v As UInteger = BitConverter.ToUInt32(buf, 0)
        Dim seed As String = $"0x{v:X8}"

        ProcessActions.ShowApiHashResolver(Me, "", seed, -1)
    End Sub

    ' Returns a 16-slot boolean array where True means "this byte differs".
    ' A byte counts as different if the two files disagree at that offset OR
    ' if exactly one file has data there.  Cached per row; cache is size-
    ' capped and simply cleared wholesale on overflow (see class header for
    ' why the naive strategy is fine given how CellPainting drives access).
    Private Function GetOrBuildDiffMask(rowIndex As Integer) As Boolean()
        Dim cached As Boolean() = Nothing
        If _diffMaskCache.TryGetValue(rowIndex, cached) Then Return cached

        Dim mask(BytesPerRow - 1) As Boolean
        Dim rowStart As Long = CLng(rowIndex) * BytesPerRow

        Dim aBytes As Byte() = FetchRowBytes(_providerA, rowIndex)
        Dim bBytes As Byte() = FetchRowBytes(_providerB, rowIndex)

        For i As Integer = 0 To BytesPerRow - 1
            Dim aHas As Boolean = (i < aBytes.Length)
            Dim bHas As Boolean = (i < bBytes.Length)
            If aHas <> bHas Then
                mask(i) = True                     ' one side ended, one didn't
            ElseIf aHas AndAlso bHas Then
                mask(i) = (aBytes(i) <> bBytes(i)) ' true byte-level diff
            Else
                mask(i) = False                    ' past EOF on both — no diff
            End If
        Next

        If _diffMaskCache.Count >= DiffMaskCacheCap Then _diffMaskCache.Clear()
        _diffMaskCache(rowIndex) = mask
        Return mask
    End Function

    Private Function FetchRowBytes(provider As HexFileProvider, rowIndex As Integer) As Byte()
        If provider Is Nothing Then Return Array.Empty(Of Byte)()
        If CLng(rowIndex) >= provider.TotalRows Then Return Array.Empty(Of Byte)()
        Return provider.GetRow(rowIndex).Bytes
    End Function

    ' ── Synchronized scrolling ───────────────────────────────────────────────

    Private Sub DgvA_Scroll(sender As Object, e As ScrollEventArgs)
        MirrorScroll(fromGrid:=_dgvA, toGrid:=_dgvB, e:=e)
    End Sub

    Private Sub DgvB_Scroll(sender As Object, e As ScrollEventArgs)
        MirrorScroll(fromGrid:=_dgvB, toGrid:=_dgvA, e:=e)
    End Sub

    Private Sub MirrorScroll(fromGrid As DataGridView, toGrid As DataGridView, e As ScrollEventArgs)
        If _syncingScroll Then Return
        If e.ScrollOrientation <> ScrollOrientation.VerticalScroll Then Return

        _syncingScroll = True
        Try
            Dim idx As Integer = fromGrid.FirstDisplayedScrollingRowIndex
            If idx >= 0 AndAlso idx < toGrid.RowCount Then
                toGrid.FirstDisplayedScrollingRowIndex = idx
            End If
        Finally
            _syncingScroll = False
        End Try
    End Sub

    ' ── Cleanup ─────────────────────────────────────────────────────────────

    Protected Overrides Sub OnFormClosed(e As FormClosedEventArgs)
        ' Drop both virtual-grid row counts BEFORE the base dispose cascade.
        ' Each side can hold tens of millions of virtual rows for large
        ' files (clamped to Integer.MaxValue in RebindRowCounts), and
        ' letting Dispose run against that count on two grids is what
        ' makes the close noticeably lag the main app — same pattern we
        ' hit on HexEditorForm and DisassemblerForm.
        Try
            _dgvA.RowCount = 0
        Catch
        End Try
        Try
            _dgvB.RowCount = 0
        Catch
        End Try

        Try
            _providerA?.Dispose()
            _providerB?.Dispose()
            _providerA = Nothing
            _providerB = Nothing
        Catch
        End Try
        Try
            _contextMenuA?.Dispose()
            _contextMenuB?.Dispose()
            _contextMenuA = Nothing
            _contextMenuB = Nothing
        Catch
        End Try
        Try
            _gridFont?.Dispose()
            _gridFont = Nothing
        Catch
        End Try
        MyBase.OnFormClosed(e)
    End Sub

    ' Heap-breakdown participation (see HeapReporter.vb).  HexFileProvider
    ' streams bytes from disk through a small cached page, so even huge
    ' files cost only a few KiB of managed memory here.  The diff-mask
    ' cache is the one bounded-but-growable buffer worth reporting.
    Private Sub HeapRegister(sender As Object, e As EventArgs) Handles MyBase.Load
        HeapReporter.Register(Me)
    End Sub

    Private Sub HeapUnregister(sender As Object, e As FormClosedEventArgs) Handles MyBase.FormClosed
        HeapReporter.Unregister(Me)
    End Sub

    Public Sub LogHeapBreakdown() Implements IHeapReportable.LogHeapBreakdown
        Try
            AppUtils.Log("Heap", "HexDiffViewerForm field sizes:")
            Dim lenA As Long = If(_providerA IsNot Nothing, _providerA.FileLength, 0L)
            Dim lenB As Long = If(_providerB IsNot Nothing, _providerB.FileLength, 0L)
            AppUtils.Log("Heap", $"  _providerA file length: {HeapFormat.Bytes(lenA)} (streamed, small in-memory cache)")
            AppUtils.Log("Heap", $"  _providerB file length: {HeapFormat.Bytes(lenB)} (streamed, small in-memory cache)")
            AppUtils.Log("Heap", $"  _diffMaskCache: {_diffMaskCache.Count:N0}/{DiffMaskCacheCap:N0} rows (approx {HeapFormat.Bytes(CLng(_diffMaskCache.Count) * CLng(BytesPerRow))})")
        Catch ex As Exception
            AppUtils.Log("Heap", $"LogHeapBreakdown error: {ex.Message}")
        End Try
    End Sub

End Class
