Imports System.Windows.Forms.DataVisualization.Charting

' ---------------------------------------------------------------------------
' PeChartsForm — visual PE analysis window in the spirit of Detect It Easy:
'   • Entropy tab   — per-block Shannon entropy across the whole file, with
'                     each section's span overlaid as a coloured strip so
'                     packed/encrypted regions are obvious at a glance.
'   • Sections tab  — a clustered bar chart comparing each section's raw vs.
'                     virtual size, with per-section entropy plotted on a
'                     secondary axis, plus a detail grid underneath.
'
' This used to be a tab on Form4 (the hex editor). It's been split out here
' because it's PE-specific (sections, entropy-per-section) rather than a
' generic hex-editing concern, and is now reachable from Form2's "PEInfo"
' context menu instead — any PE Info view, not just ones opened in the hex
' editor, can get a chart.
'
' No separate Designer.vb — built entirely in code, same approach as
' HexEditDialog in Form4.vb.
' ---------------------------------------------------------------------------
Public Class PeChartsForm
    Inherits Form

    Private ReadOnly _pe As PeInspector.PeFileInfo

    Private _tabs As TabControl
    Private _lblSummary As Label
    Private _cmbBlockSize As ComboBox
    Private _entropyChart As Chart
    Private _sectionsChart As Chart
    Private _sectionsGrid As DataGridView
    Private _lblLegend As FlowLayoutPanel

    ' Section-category colour legend — shared between the entropy strips,
    ' the section bar chart, and the little legend strip under it, so the
    ' same colour always means the same thing everywhere in this form.
    Private ReadOnly _colorCode As Color = Color.FromArgb(0, 120, 215)     ' executable (RX)
    Private ReadOnly _colorWritable As Color = Color.FromArgb(255, 140, 0) ' writable data (RW)
    Private ReadOnly _colorReadOnly As Color = Color.FromArgb(40, 167, 69) ' read-only data (R)
    Private ReadOnly _colorRwx As Color = Color.FromArgb(220, 53, 69)      ' executable AND writable (suspicious)

    Public Sub New(pe As PeInspector.PeFileInfo)
        _pe = pe
        BuildLayout()

        If _pe Is Nothing OrElse Not _pe.IsValidPe Then
            _lblSummary.Text = "No valid PE data to chart."
            Return
        End If

        PopulateSummary()
        BuildEntropyTab(4096)
        BuildSectionsTab()
    End Sub

    ' ── Layout (no designer file — built in code) ────────────────────────────

    Private Sub BuildLayout()
        Dim fileName As String = If(_pe IsNot Nothing, IO.Path.GetFileName(_pe.FilePath), "")
        Me.Text = $"PE Charts — {fileName}"
        Me.Size = New Size(1180, 820)
        Me.MinimumSize = New Size(760, 480)
        Me.StartPosition = FormStartPosition.Manual
        Me.AutoScaleMode = AutoScaleMode.Dpi
        Me.AutoScaleDimensions = New SizeF(96.0!, 96.0!)

        ' ── top summary bar ──────────────────────────────────────────────────
        Dim topPanel As New Panel() With {
            .Dock = DockStyle.Top,
            .Height = 34,
            .Padding = New Padding(8, 6, 8, 0)
        }
        _lblSummary = New Label() With {
            .Dock = DockStyle.Fill,
            .TextAlign = ContentAlignment.MiddleLeft,
            .Font = New Font(Me.Font, FontStyle.Bold)
        }
        topPanel.Controls.Add(_lblSummary)
        Me.Controls.Add(topPanel)

        ' ── tabs ──────────────────────────────────────────────────────────────
        _tabs = New TabControl() With {.Dock = DockStyle.Fill}
        Me.Controls.Add(_tabs)

        Dim tabEntropy As New TabPage("Entropy")
        Dim tabSections As New TabPage("Sections")
        _tabs.TabPages.Add(tabEntropy)
        _tabs.TabPages.Add(tabSections)

        ' ── Entropy tab: block-size picker + chart ───────────────────────────
        Dim entropyToolbar As New FlowLayoutPanel() With {
            .Dock = DockStyle.Top,
            .Height = 32,
            .Padding = New Padding(6, 4, 6, 4),
            .FlowDirection = FlowDirection.LeftToRight
        }
        entropyToolbar.Controls.Add(New Label() With {
            .Text = "Block size:",
            .AutoSize = True,
            .Margin = New Padding(0, 6, 6, 0)
        })
        _cmbBlockSize = New ComboBox() With {
            .DropDownStyle = ComboBoxStyle.DropDownList,
            .Width = 90
        }
        _cmbBlockSize.Items.AddRange({"512", "1024", "2048", "4096", "8192", "16384", "32768"})
        _cmbBlockSize.SelectedItem = "4096"
        AddHandler _cmbBlockSize.SelectedIndexChanged, AddressOf BlockSize_Changed
        entropyToolbar.Controls.Add(_cmbBlockSize)
        tabEntropy.Controls.Add(entropyToolbar)

        _entropyChart = New Chart() With {.Dock = DockStyle.Fill}
        Dim caEntropy As New ChartArea("Main")
        _entropyChart.ChartAreas.Add(caEntropy)
        AddHandler _entropyChart.PostPaint, AddressOf EntropyChart_PostPaint
        tabEntropy.Controls.Add(_entropyChart)

        ' ── Sections tab: chart on top, detail grid + legend underneath ──────
        Dim split As New SplitContainer() With {
            .Dock = DockStyle.Fill,
            .Orientation = Orientation.Horizontal
        }
        tabSections.Controls.Add(split)

        _sectionsChart = New Chart() With {.Dock = DockStyle.Fill}
        Dim caSections As New ChartArea("Main")
        _sectionsChart.ChartAreas.Add(caSections)
        Dim legend As New Legend("SeriesLegend") With {.Docking = Docking.Top}
        _sectionsChart.Legends.Add(legend)
        split.Panel1.Controls.Add(_sectionsChart)

        Dim bottomPanel As New Panel() With {.Dock = DockStyle.Fill}
        split.Panel2.Controls.Add(bottomPanel)

        _lblLegend = New FlowLayoutPanel() With {
            .Dock = DockStyle.Bottom,
            .Height = 28,
            .FlowDirection = FlowDirection.LeftToRight,
            .Padding = New Padding(6, 4, 6, 4)
        }
        bottomPanel.Controls.Add(_lblLegend)
        _lblLegend.Controls.Add(New Label() With {
            .Text = "Darker bar = Raw Size, lighter bar = Virtual Size, line = Entropy.  Colour:",
            .AutoSize = True,
            .Margin = New Padding(0, 7, 4, 0)
        })
        AddCategoryLegendSwatch("Code (RX)", _colorCode)
        AddCategoryLegendSwatch("Writable data (RW)", _colorWritable)
        AddCategoryLegendSwatch("Read-only data (R)", _colorReadOnly)
        AddCategoryLegendSwatch("Executable + writable (RWX — unusual)", _colorRwx)

        _sectionsGrid = New DataGridView() With {
            .Dock = DockStyle.Fill,
            .ReadOnly = True,
            .AllowUserToAddRows = False,
            .AllowUserToDeleteRows = False,
            .AllowUserToResizeRows = False,
            .RowHeadersVisible = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            .MultiSelect = False,
            .AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill
        }
        AppUtils.EnableDoubleBuffering(_sectionsGrid)
        AddHandler _sectionsGrid.CellClick, AddressOf SectionsGrid_CellClick
        bottomPanel.Controls.Add(_sectionsGrid)

        split.SplitterDistance = 420
    End Sub

    Private Sub AddCategoryLegendSwatch(label As String, c As Color)
        Dim swatch As New Panel() With {
            .Size = New Size(14, 14),
            .BackColor = c,
            .Margin = New Padding(10, 7, 4, 0)
        }
        Dim lbl As New Label() With {
            .Text = label,
            .AutoSize = True,
            .Margin = New Padding(0, 7, 0, 0)
        }
        _lblLegend.Controls.Add(swatch)
        _lblLegend.Controls.Add(lbl)
    End Sub

    Private Sub PopulateSummary()
        Dim fileLen As Long = If(_pe.FileBytes IsNot Nothing, _pe.FileBytes.LongLength, 0L)
        Dim sizeText As String = FormatSize(CULng(fileLen))
        _lblSummary.Text = $"File size: {sizeText}   •   {_pe.Sections.Count} section(s)"
    End Sub

    ' ── Entropy tab ───────────────────────────────────────────────────────────

    Private Sub BlockSize_Changed(sender As Object, e As EventArgs)
        Dim blockSize As Integer
        If Integer.TryParse(_cmbBlockSize.SelectedItem?.ToString(), blockSize) AndAlso blockSize > 0 Then
            BuildEntropyTab(blockSize)
        End If
    End Sub

    Private Sub BuildEntropyTab(blockSize As Integer)
        If _pe Is Nothing OrElse Not _pe.IsValidPe Then Return

        Dim entropy = PeInspector.AnalyzeBinaryEntropy(_pe.FileBytes, _pe.FilePath, blockSize)

        Dim ca = _entropyChart.ChartAreas("Main")
        _entropyChart.Series.Clear()
        ca.AxisX.StripLines.Clear()

        If Not entropy.Success Then
            AppUtils.Log($"PE Charts: Entropy analysis failed: {entropy.ErrorMessage}")
            Return
        End If

        Dim s = _entropyChart.Series.Add("Entropy")
        s.ChartType = SeriesChartType.Line
        s.BorderWidth = 2
        s.Color = Color.FromArgb(30, 30, 30)
        For Each p In entropy.Points
            s.Points.AddXY(p.Offset, p.Entropy)
        Next

        ca.AxisX.Title = "File Offset"
        ca.AxisX.Minimum = 0
        ca.AxisX.Maximum = CDbl(Math.Max(entropy.FileSize, 1L))
        ca.AxisY.Title = "Entropy (0–8)"
        ca.AxisY.Minimum = 0
        ca.AxisY.Maximum = 8

        ' Overlay each section's span as a translucent, colour-coded strip
        ' along the X axis — this is what gives the chart its "where in the
        ' file is this happening" context, the same trick Detect It Easy and
        ' similar PE viewers use to line entropy spikes up with sections.
        '
        ' This only paints the background bands. The section *labels* are
        ' deliberately not drawn here — StripLine.Text can't guarantee
        ' collision-free placement for narrow, closely-packed sections.
        ' EntropyChart_PostPaint draws them instead, with an actual
        ' overlap-avoidance algorithm (see comment there).
        For Each sec In _pe.Sections
            If sec.SizeOfRawData = 0UI Then Continue For

            Dim band As New StripLine() With {
                .IntervalOffset = CDbl(sec.PointerToRawData),
                .StripWidth = CDbl(sec.SizeOfRawData),
                .BackColor = Color.FromArgb(55, GetSectionColor(sec))
            }
            ca.AxisX.StripLines.Add(band)
        Next

        Dim flag As String = If(entropy.OverallEntropy >= 7.2,
                                "  ⚠ Overall entropy is high — file may be packed, compressed, or encrypted.",
                                "")
        _lblSummary.Text = $"File size: {FormatSize(CULng(entropy.FileSize))}   •   " &
                           $"{_pe.Sections.Count} section(s)   •   Overall entropy: {entropy.OverallEntropy:F2} / 8.00{flag}"
    End Sub

    ' Draws each section's name as vertical text anchored near the bottom of
    ' the chart (the entropy line tends to ride higher up, so the bottom is
    ' usually the clearer real estate) — with an actual guarantee that no
    ' two labels overlap, computed fresh on every paint so it stays correct
    ' across resizing and zooming. Neither StripLine.Text nor a fixed-row
    ' Annotation can promise that on their own (a StripLine centres across
    ' its whole span, and a fixed row count just lowers the odds), so this
    ' draws labels by hand instead, using a small interval-scheduling trick:
    '
    '   1. Walk sections left to right by their pixel X position.
    '   2. Give each one the first "lane" whose last occupant doesn't reach
    '      as far right as this label's left edge — two labels sharing a
    '      lane are therefore guaranteed not to overlap horizontally.
    '   3. Stack lanes upward from the bottom edge, spaced by (longest
    '      label's length + a margin), so even the longest possible label
    '      in one lane can never reach far enough to touch the lane above.
    '
    ' Between those two guarantees, no two labels — regardless of how
    ' tightly the sections themselves are packed — can ever visually
    ' overlap. The only trade-off: if there are enough tightly-clustered
    ' sections that the lanes run out of vertical room, the highest ones
    ' are clipped to the plot area rather than left to collide with
    ' something.
    Private Sub EntropyChart_PostPaint(sender As Object, e As ChartPaintEventArgs)
        If _pe Is Nothing OrElse Not _pe.IsValidPe Then Return

        Dim ca = _entropyChart.ChartAreas("Main")
        If e.ChartElement IsNot ca Then Return

        Dim sections = _pe.Sections.
            Where(Function(sec) sec.SizeOfRawData <> 0UI).
            OrderBy(Function(sec) sec.PointerToRawData).
            ToList()
        If sections.Count = 0 Then Return

        Dim gfx = e.ChartGraphics.Graphics

        ' Plot rectangle in pixels, from the axis extremes — used to clip
        ' drawing to the chart area and as the bottom edge labels stack up
        ' from. Recomputed every call so it tracks resizing/zooming.
        Dim relTopLeft As New PointF(CSng(ca.AxisX.ValueToPosition(ca.AxisX.Minimum)),
                                     CSng(ca.AxisY.ValueToPosition(ca.AxisY.Maximum)))
        Dim relBottomRight As New PointF(CSng(ca.AxisX.ValueToPosition(ca.AxisX.Maximum)),
                                         CSng(ca.AxisY.ValueToPosition(ca.AxisY.Minimum)))
        Dim absTopLeft As PointF = e.ChartGraphics.GetAbsolutePoint(relTopLeft)
        Dim absBottomRight As PointF = e.ChartGraphics.GetAbsolutePoint(relBottomRight)
        Dim plotRect As New RectangleF(
            Math.Min(absTopLeft.X, absBottomRight.X),
            Math.Min(absTopLeft.Y, absBottomRight.Y),
            Math.Abs(absBottomRight.X - absTopLeft.X),
            Math.Abs(absBottomRight.Y - absTopLeft.Y))

        Dim fixedRelY As Single = relTopLeft.Y
        Dim PixelX = Function(xValue As Double) As Single
                         Dim relX As Single = CSng(ca.AxisX.ValueToPosition(xValue))
                         Return e.ChartGraphics.GetAbsolutePoint(New PointF(relX, fixedRelY)).X
                     End Function

        Using font As New Font(Me.Font.FontFamily, 9.0!, FontStyle.Bold)
            Dim maxLabelLength As Single = 0.0F
            For Each sec In sections
                maxLabelLength = Math.Max(maxLabelLength, gfx.MeasureString(sec.Name, font).Width)
            Next
            Dim laneStep As Single = maxLabelLength + 12.0F
            Dim thickness As Single = font.GetHeight(gfx) + 3.0F

            Dim laneRightEdge As New List(Of Single)
            Dim savedClip As Region = gfx.Clip
            Try
                gfx.SetClip(plotRect)

                For Each sec In sections
                    Dim rawX As Single = PixelX(CDbl(sec.PointerToRawData))

                    ' Nudge a few pixels into the section, away from the
                    ' boundary seam with the section before it — anchoring
                    ' exactly at the start otherwise puts the label right on
                    ' the dividing line between two colours, making it look
                    ' like it could belong to either one. Then clamp against
                    ' both plot edges so the first section's label isn't
                    ' pushed past the left edge, and the rightward-growing
                    ' thickness of a label on the very last section can't
                    ' spill past the right edge either.
                    Dim x As Single = rawX + thickness * 0.3F
                    x = Math.Max(x, plotRect.Left + 2.0F)
                    x = Math.Min(x, plotRect.Right - thickness - 4.0F)

                    Dim lane As Integer = -1
                    For i = 0 To laneRightEdge.Count - 1
                        If laneRightEdge(i) <= x Then
                            lane = i
                            Exit For
                        End If
                    Next
                    If lane = -1 Then
                        lane = laneRightEdge.Count
                        laneRightEdge.Add(0.0F)
                    End If
                    laneRightEdge(lane) = x + thickness + 2.0F

                    ' Anchored near the bottom edge; lanes needed for
                    ' collision avoidance stack upward from there.
                    Dim y As Single = plotRect.Bottom - 4.0F - lane * laneStep

                    Dim state = gfx.Save()
                    Try
                        gfx.TranslateTransform(x, y)
                        gfx.RotateTransform(-90.0F)
                        Using brush As New SolidBrush(Darken(GetSectionColor(sec), 0.55))
                            gfx.DrawString(sec.Name, font, brush, 0.0F, 0.0F)
                        End Using
                    Finally
                        gfx.Restore(state)
                    End Try
                Next
            Finally
                gfx.Clip = savedClip
                savedClip.Dispose()
            End Try
        End Using
    End Sub

    ' ── Sections tab ──────────────────────────────────────────────────────────

    Private Sub BuildSectionsTab()
        If _pe Is Nothing OrElse Not _pe.IsValidPe Then Return

        Dim ca = _sectionsChart.ChartAreas("Main")
        _sectionsChart.Series.Clear()

        Dim sRaw = _sectionsChart.Series.Add("Raw Size (KB)")
        sRaw.ChartType = SeriesChartType.Column
        sRaw.YAxisType = AxisType.Primary
        sRaw.IsValueShownAsLabel = False
        ' Each bar is coloured per-section (by category), not by series, so a
        ' single legend swatch for this series would be misleading — the
        ' category legend strip under the grid explains the colours instead.
        sRaw.IsVisibleInLegend = False

        Dim sVirt = _sectionsChart.Series.Add("Virtual Size (KB)")
        sVirt.ChartType = SeriesChartType.Column
        sVirt.YAxisType = AxisType.Primary
        sVirt.IsVisibleInLegend = False

        Dim sEntropy = _sectionsChart.Series.Add("Entropy")
        sEntropy.ChartType = SeriesChartType.Line
        sEntropy.YAxisType = AxisType.Secondary
        sEntropy.BorderWidth = 2
        sEntropy.Color = Color.FromArgb(60, 60, 60)
        sEntropy.MarkerStyle = MarkerStyle.Circle
        sEntropy.MarkerSize = 8

        For Each sec In _pe.Sections
            Dim name As String = If(String.IsNullOrWhiteSpace(sec.Name), "(unnamed)", sec.Name)
            Dim baseColor = GetSectionColor(sec)

            Dim rawKb As Double = sec.SizeOfRawData / 1024.0
            Dim virtKb As Double = sec.VirtualSize / 1024.0

            Dim ptRaw = sRaw.Points.AddXY(name, rawKb)
            sRaw.Points(ptRaw).Color = baseColor

            Dim ptVirt = sVirt.Points.AddXY(name, virtKb)
            sVirt.Points(ptVirt).Color = Lighten(baseColor, 0.45)

            Dim ptEnt = sEntropy.Points.AddXY(name, sec.Entropy)
            sEntropy.Points(ptEnt).MarkerColor = GetEntropyColor(sec.Entropy)
        Next

        ca.AxisX.Title = "Section"
        ca.AxisX.Interval = 1
        ca.AxisY.Title = "Size (KB)"
        ca.AxisY2.Title = "Entropy (0–8)"
        ca.AxisY2.Minimum = 0
        ca.AxisY2.Maximum = 8
        ca.AxisY2.LineColor = Color.Gray

        PopulateSectionsGrid()
    End Sub

    Private Sub PopulateSectionsGrid()
        _sectionsGrid.Columns.Clear()
        _sectionsGrid.Rows.Clear()

        _sectionsGrid.Columns.Add("colCategory", "")
        _sectionsGrid.Columns.Add("colName", "Name")
        _sectionsGrid.Columns.Add("colVA", "Virtual Address")
        _sectionsGrid.Columns.Add("colVSize", "Virtual Size")
        _sectionsGrid.Columns.Add("colRawOff", "Raw Offset")
        _sectionsGrid.Columns.Add("colRawSize", "Raw Size")
        _sectionsGrid.Columns.Add("colEntropy", "Entropy")
        _sectionsGrid.Columns.Add("colFlags", "Characteristics")

        ' Manually-populated rows aren't backed by a sortable data source —
        ' disable click-to-sort so row order (and the Tag-based section
        ' lookup in SectionsGrid_CellClick) can't drift out of sync with it.
        For Each col As DataGridViewColumn In _sectionsGrid.Columns
            col.SortMode = DataGridViewColumnSortMode.Programmatic
        Next

        _sectionsGrid.Columns("colCategory").Width = 18
        _sectionsGrid.Columns("colCategory").AutoSizeMode = DataGridViewAutoSizeColumnMode.None
        _sectionsGrid.Columns("colEntropy").AutoSizeMode = DataGridViewAutoSizeColumnMode.None
        _sectionsGrid.Columns("colEntropy").Width = 80

        For Each sec In _pe.Sections
            Dim name As String = If(String.IsNullOrWhiteSpace(sec.Name), "(unnamed)", sec.Name)
            Dim rowIdx = _sectionsGrid.Rows.Add(
                "",
                name,
                $"0x{sec.VirtualAddress:X8}",
                FormatSize(sec.VirtualSize),
                $"0x{sec.PointerToRawData:X8}",
                FormatSize(sec.SizeOfRawData),
                sec.Entropy.ToString("F2"),
                sec.CharacteristicsDecoded?.ToString()
            )

            Dim row = _sectionsGrid.Rows(rowIdx)
            row.Tag = sec
            row.Cells("colCategory").Style.BackColor = GetSectionColor(sec)

            If sec.Entropy >= 7.2 Then
                row.Cells("colEntropy").Style.ForeColor = _colorRwx
                row.Cells("colEntropy").Style.Font = New Font(_sectionsGrid.Font, FontStyle.Bold)
            ElseIf sec.Entropy >= 6.8 Then
                row.Cells("colEntropy").Style.ForeColor = Color.FromArgb(150, 100, 0)
            End If
        Next
    End Sub

    ' Clicking a section row jumps to the Entropy tab and zooms its X axis
    ' to that section's byte range — quick way to correlate "this section
    ' has high entropy" with "here's exactly where that shows up".
    Private Sub SectionsGrid_CellClick(sender As Object, e As DataGridViewCellEventArgs)
        If e.RowIndex < 0 OrElse e.RowIndex >= _sectionsGrid.Rows.Count Then Return

        Dim sec = TryCast(_sectionsGrid.Rows(e.RowIndex).Tag, PeInspector.SectionHeader)
        If sec Is Nothing OrElse sec.SizeOfRawData = 0UI Then Return

        _tabs.SelectedIndex = 0 ' Entropy tab

        Try
            Dim ca = _entropyChart.ChartAreas("Main")
            Dim padding As Double = Math.Max(sec.SizeOfRawData * 0.1, 256)
            Dim lo As Double = Math.Max(0.0, CDbl(sec.PointerToRawData) - padding)
            Dim hi As Double = CDbl(sec.PointerToRawData) + sec.SizeOfRawData + padding
            ca.AxisX.ScaleView.Zoom(lo, hi)
        Catch
            ' Zooming is a convenience, not critical — ignore failures (e.g.
            ' chart not yet laid out) rather than interrupting navigation.
        End Try
    End Sub

    ' ── Shared helpers ────────────────────────────────────────────────────────

    Private Function GetSectionColor(sec As PeInspector.SectionHeader) As Color
        Dim flags = sec.CharacteristicsDecoded?.Flags
        Dim isExec As Boolean = flags IsNot Nothing AndAlso flags.Contains("MEM_EXECUTE")
        Dim isWrite As Boolean = flags IsNot Nothing AndAlso flags.Contains("MEM_WRITE")

        If isExec AndAlso isWrite Then Return _colorRwx
        If isExec Then Return _colorCode
        If isWrite Then Return _colorWritable
        Return _colorReadOnly
    End Function

    Private Function GetEntropyColor(entropy As Double) As Color
        If entropy >= 7.2 Then Return _colorRwx
        If entropy >= 6.8 Then Return Color.FromArgb(230, 160, 0)
        Return _colorReadOnly
    End Function

    Private Function Lighten(c As Color, factor As Double) As Color
        Dim r = CInt(c.R + (255 - c.R) * factor)
        Dim g = CInt(c.G + (255 - c.G) * factor)
        Dim b = CInt(c.B + (255 - c.B) * factor)
        Return Color.FromArgb(Math.Min(255, r), Math.Min(255, g), Math.Min(255, b))
    End Function

    ' Used for the strip-line section labels — a darkened version of the same
    ' category colour reads clearly against that category's translucent band
    ' (unlike a single flat grey, which washes out on the lighter bands).
    Private Function Darken(c As Color, factor As Double) As Color
        Dim r = CInt(c.R * (1.0 - factor))
        Dim g = CInt(c.G * (1.0 - factor))
        Dim b = CInt(c.B * (1.0 - factor))
        Return Color.FromArgb(Math.Max(0, r), Math.Max(0, g), Math.Max(0, b))
    End Function

    Private Function FormatSize(bytes As ULong) As String
        If bytes >= 1024UL * 1024UL Then
            Return $"{bytes / (1024.0 * 1024.0):F2} MB"
        ElseIf bytes >= 1024UL Then
            Return $"{bytes / 1024.0:F2} KB"
        Else
            Return $"{bytes} B"
        End If
    End Function

End Class
