Option Strict On
Option Infer On

Imports System.Windows.Forms

' Per-heap rollup for a target process.  Populated once from the same
' HeapEnumResult that drives the block grid in DisplayForm.ViewHeap so
' this window shows exactly what the operator is looking at — no second
' enumeration, no risk of the two views disagreeing.
'
' Lives in its own top-level Form (like SehChainForm / WaitChainForm)
' rather than sharing DisplayForm.Dgv2, because Dgv2 is the reusable
' data grid shared by every DisplayForm view mode.  Multiple summary
' windows for different PIDs can coexist without stepping on each other.
Public Class HeapSummaryForm
    Inherits Form

    Private ReadOnly _pid As Integer
    Private ReadOnly _summaries As List(Of HandleEnumerator.HeapSummary)
    Private ReadOnly _dgv As New DataGridView() With {
        .Dock = DockStyle.Fill,
        .AllowUserToAddRows = False,
        .AllowUserToDeleteRows = False,
        .AllowUserToResizeRows = False,
        .ReadOnly = True,
        .RowHeadersVisible = False,
        .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
        .MultiSelect = False,
        .AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None
    }
    Private ReadOnly _banner As New Label() With {
        .Dock = DockStyle.Top,
        .Height = 26,
        .TextAlign = ContentAlignment.MiddleLeft,
        .Padding = New Padding(8, 0, 0, 0)
    }

    Public Sub New(pid As Integer, summaries As List(Of HandleEnumerator.HeapSummary))
        _pid = pid
        _summaries = If(summaries, New List(Of HandleEnumerator.HeapSummary)())
        Me.Text = $"Heap Summary — PID {pid}"
        Me.Width = 1180
        Me.Height = 420
        Me.MinimumSize = New Size(720, 240)
        Me.StartPosition = FormStartPosition.CenterParent

        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colBase", .HeaderText = "Heap Base", .Width = 160})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colDefault", .HeaderText = "Default", .Width = 65})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colBlocks", .HeaderText = "Blocks", .Width = 80,
            .DefaultCellStyle = New DataGridViewCellStyle() With {.Alignment = DataGridViewContentAlignment.MiddleRight}})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colCommitted", .HeaderText = "Committed", .Width = 110,
            .DefaultCellStyle = New DataGridViewCellStyle() With {.Alignment = DataGridViewContentAlignment.MiddleRight}})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colAllocated", .HeaderText = "Allocated", .Width = 110,
            .DefaultCellStyle = New DataGridViewCellStyle() With {.Alignment = DataGridViewContentAlignment.MiddleRight}})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colBusy", .HeaderText = "Busy", .Width = 110,
            .DefaultCellStyle = New DataGridViewCellStyle() With {.Alignment = DataGridViewContentAlignment.MiddleRight}})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colFree", .HeaderText = "Free", .Width = 110,
            .DefaultCellStyle = New DataGridViewCellStyle() With {.Alignment = DataGridViewContentAlignment.MiddleRight}})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colBusyPct", .HeaderText = "Busy%", .Width = 65,
            .DefaultCellStyle = New DataGridViewCellStyle() With {.Alignment = DataGridViewContentAlignment.MiddleRight}})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colLargestFree", .HeaderText = "Largest Free", .Width = 110,
            .DefaultCellStyle = New DataGridViewCellStyle() With {.Alignment = DataGridViewContentAlignment.MiddleRight}})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colFlags", .HeaderText = "Flags", .MinimumWidth = 200, .Width = 300})

        AppUtils.EnableDoubleBuffering(_dgv)

        AddHandler _dgv.CellFormatting, AddressOf Dgv_CellFormatting

        Me.Controls.Add(_dgv)
        Me.Controls.Add(_banner)

        Populate()
    End Sub

    Private Sub Populate()
        _dgv.Rows.Clear()

        If _summaries.Count = 0 Then
            _banner.Text = $"No heap summaries available (target may be protected or the fast enumeration path was skipped)."
            Return
        End If

        Dim executableHeaps As Integer = 0
        Dim totalCommitted As ULong = 0UL
        Dim totalBusy As ULong = 0UL
        Dim totalContainersElided As Integer = 0
        Dim heapsReconciled As Integer = 0

        ' Sort default-first, then largest-first so the interesting rows are at the top.
        ' Busy% uses BytesCommitted (authoritative) as denominator, falling back
        ' to the tallied Busy+Free only when the fast path didn't run — that
        ' keeps the percentage meaningful even after LFH filtering trimmed the
        ' Free side.
        For Each s In _summaries.OrderByDescending(Function(x) x.IsDefault).
                                 ThenByDescending(Function(x) x.BytesCommitted).
                                 ThenByDescending(Function(x) x.BusyBytes)
            Dim busyPct As String
            Dim denom As ULong = If(s.BytesCommitted > 0UL, s.BytesCommitted, s.BusyBytes + s.FreeBytes)
            If denom > 0UL Then
                busyPct = ((CDbl(s.BusyBytes) / CDbl(denom)) * 100.0).ToString("F1") & "%"
            Else
                busyPct = "—"
            End If

            ' Suffix Free with † when it was clamped against BytesCommitted so
            ' the banner note ties back visually to specific rows.
            Dim freeText = FormatBytes(s.FreeBytes)
            If s.Reconciled Then freeText &= " †"

            Dim idx = _dgv.Rows.Add(
                $"0x{s.BaseAddress:X}",
                If(s.IsDefault, "★", ""),
                s.BlockCount.ToString("N0"),
                If(s.BytesCommitted > 0UL, FormatBytes(s.BytesCommitted), "—"),
                If(s.BytesAllocated > 0UL, FormatBytes(s.BytesAllocated), "—"),
                FormatBytes(s.BusyBytes),
                freeText,
                busyPct,
                FormatBytes(s.LargestFree),
                If(s.FlagsKnown, s.FlagsText, "—"))
            _dgv.Rows(idx).Tag = s

            If s.IsExecutable Then executableHeaps += 1
            totalCommitted += s.BytesCommitted
            totalBusy += s.BusyBytes
            totalContainersElided += s.LfhContainersElided
            If s.Reconciled Then heapsReconciled += 1
        Next

        Dim bannerText = $"{_summaries.Count} heap(s)  |  " &
                         $"total committed {FormatBytes(totalCommitted)}, busy {FormatBytes(totalBusy)}"
        If totalContainersElided > 0 Then
            bannerText &= $"  |  LFH sub-segments filtered: {totalContainersElided:N0}"
        End If
        If heapsReconciled > 0 Then
            bannerText &= $"  |  {heapsReconciled} row(s) clamped vs BytesCommitted (†)"
        End If
        If executableHeaps > 0 Then
            bannerText &= $"  |  ⚠ {executableHeaps} heap(s) marked EXECUTABLE"
            _banner.ForeColor = Color.Firebrick
        End If
        _banner.Text = bannerText
    End Sub

    ' Bold + red for an executable heap — same visual weight ModuleIntegrity
    ' uses for tampered rows so the analyst pattern-matches immediately.
    Private _boldFont As Font

    Private Sub Dgv_CellFormatting(sender As Object, e As DataGridViewCellFormattingEventArgs)
        If e.RowIndex < 0 OrElse e.RowIndex >= _dgv.RowCount Then Return
        Dim s = TryCast(_dgv.Rows(e.RowIndex).Tag, HandleEnumerator.HeapSummary)
        If s Is Nothing Then Return

        If s.IsExecutable Then
            e.CellStyle.ForeColor = Color.Firebrick
            If _boldFont Is Nothing Then
                _boldFont = New Font(_dgv.Font, FontStyle.Bold)
            End If
            e.CellStyle.Font = _boldFont
        End If
    End Sub

    Private Shared Function FormatBytes(n As ULong) As String
        If n = 0UL Then Return "0"
        If n < 1024UL Then Return $"{n} B"
        If n < 1024UL * 1024UL Then Return $"{n / 1024.0:F1} KB"
        If n < 1024UL * 1024UL * 1024UL Then Return $"{n / (1024.0 * 1024.0):F1} MB"
        Return $"{n / (1024.0 * 1024.0 * 1024.0):F2} GB"
    End Function
End Class
