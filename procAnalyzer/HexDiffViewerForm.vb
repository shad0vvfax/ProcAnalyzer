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
' offset.  No selection / editing wiring — this is a viewer.
' ---------------------------------------------------------------------------
Public Class HexDiffViewerForm
    Inherits Form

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

    ' Per-row diff mask cache: rowIndex → BytesPerRow booleans (True where
    ' the two files differ at that byte, or where only one side has data).
    ' Populated lazily on paint; cleared whenever either file changes.
    ' Bounded to keep memory reasonable for very large files.
    Private ReadOnly _diffMaskCache As New Dictionary(Of Long, Boolean())()
    Private Const DiffMaskCacheCap As Integer = 8192

    ' Colours picked to be readable in both hex and ASCII panes without
    ' fighting the default row background too hard.
    Private Shared ReadOnly DiffByteBack As Color = Color.FromArgb(255, 210, 210)
    Private Shared ReadOnly MissingHereBack As Color = Color.FromArgb(230, 230, 230)
    Private Shared ReadOnly ExtraHereBack As Color = Color.FromArgb(210, 240, 210)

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
            .Font = New Font("Consolas", 10),
            .CellBorderStyle = DataGridViewCellBorderStyle.None,
            .SelectionMode = DataGridViewSelectionMode.CellSelect,
            .MultiSelect = False,
            .ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize
        }
        g.RowTemplate.Height = 22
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
            AppUtils.Log($"Hex Diff Viewer: File not found: {path}")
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
            AppUtils.Log($"Hex Diff Viewer: Failed to open '{path}': {ex.Message}")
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
            AppUtils.Log("Hex Diff Viewer: One or both files are too large for full-row virtualization.")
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
        If e.ColumnIndex < HexColStart OrElse e.ColumnIndex > AsciiColEnd Then Return
        If _providerA Is Nothing AndAlso _providerB Is Nothing Then Return

        Dim byteCol As Integer
        If e.ColumnIndex >= HexColStart AndAlso e.ColumnIndex <= HexColEnd Then
            byteCol = e.ColumnIndex - HexColStart
        Else
            byteCol = e.ColumnIndex - AsciiColStart
        End If

        Dim mask As Boolean() = GetOrBuildDiffMask(e.RowIndex)
        If mask Is Nothing Then Return

        ' Which per-side condition applies at this byte?  A missing side
        ' still needs its "missing" tint even if mask(byteCol) is True;
        ' distinguishing that visually is the whole point of the two tones.
        Dim rowStart As Long = CLng(e.RowIndex) * BytesPerRow
        Dim absOffset As Long = rowStart + byteCol
        Dim lenA As Long = If(_providerA IsNot Nothing, _providerA.FileLength, 0L)
        Dim lenB As Long = If(_providerB IsNot Nothing, _providerB.FileLength, 0L)
        Dim hasHere As Boolean = If(isA, absOffset < lenA, absOffset < lenB)
        Dim hasOther As Boolean = If(isA, absOffset < lenB, absOffset < lenA)

        Dim back As Color
        If Not hasHere AndAlso Not hasOther Then
            Return  ' past EOF on both — nothing to highlight
        ElseIf Not hasHere Then
            back = MissingHereBack
        ElseIf Not hasOther Then
            back = ExtraHereBack
        ElseIf mask(byteCol) Then
            back = DiffByteBack
        Else
            Return  ' identical byte — let the grid paint it normally
        End If

        Using bg As New SolidBrush(back)
            e.Graphics.FillRectangle(bg, e.CellBounds)
        End Using

        Dim text As String = If(e.Value?.ToString(), "")
        Dim alignRight As Boolean = (e.ColumnIndex >= HexColStart AndAlso e.ColumnIndex <= HexColEnd)
        Using fmt As New StringFormat() With {
                .Alignment = If(alignRight, StringAlignment.Center, StringAlignment.Center),
                .LineAlignment = StringAlignment.Center}
            e.Graphics.DrawString(text, e.CellStyle.Font, Brushes.Black, e.CellBounds, fmt)
        End Using

        e.Handled = True
    End Sub

    ' Returns a 16-slot boolean array where True means "this byte differs".
    ' A byte counts as different if the two files disagree at that offset OR
    ' if exactly one file has data there.  Cached per row; cache is size-
    ' capped and simply cleared wholesale on overflow (see class header for
    ' why the naive strategy is fine given how CellPainting drives access).
    Private Function GetOrBuildDiffMask(rowIndex As Integer) As Boolean()
        Dim key As Long = rowIndex
        Dim cached As Boolean() = Nothing
        If _diffMaskCache.TryGetValue(key, cached) Then Return cached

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
        _diffMaskCache(key) = mask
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
        _providerA?.Dispose()
        _providerB?.Dispose()
        _providerA = Nothing
        _providerB = Nothing
        MyBase.OnFormClosed(e)
    End Sub

End Class
