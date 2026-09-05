Option Strict Off
Option Infer On

Imports System.Text
Imports System.Threading.Tasks
Imports ScintillaNET

' Phase-2b: SIMPLE_DICT walker for one root pointer in one target process.
' Opened from RpcProcessViewerForm's "Walk selected …" toolbar buttons;
' constructed with the interpretation the user asked for:
'
'   "pointer"  — dictVa is *(PVOID*)rootVa (typical for AssociationDict)
'   "embedded" — dictVa IS the SIMPLE_DICT header (typical for AddressList
'                shape globals where the struct lives inline in .data)
'
' The walker reads the header, sanity-checks it, then reads up to N entry
' pointers and a 32-byte peek at each entry.  No type-specific
' interpretation of the entries yet — that's phase 2c work (per-entry
' cast to LRPC_ASSOCIATION / RPC_ADDRESS / RPC_SERVER_INTERFACE) and it
' needs another round of PDB-guided offset investigation first.
'
' Code-only form.  Log + hex use Scintilla (via CodeEditor factories) for
' consistent styling with the rest of the app.
Public Class RpcDictViewerForm
    Inherits Form

    Private ReadOnly _pid As Integer
    Private ReadOnly _label As String
    Private ReadOnly _rootVa As ULong
    Private ReadOnly _interpretation As String

    Private ReadOnly _txtHeader As TextBox
    Private ReadOnly _entriesGrid As DataGridView
    Private ReadOnly _hexPane As Scintilla
    Private ReadOnly _btnRefresh As Button
    Private ReadOnly _lblStatus As Label

    Private _lastDict As RpcProcessWalker.SimpleDict

    Public Sub New(pid As Integer, label As String, rootVa As ULong, interpretation As String)
        _pid = pid
        _label = label
        _rootVa = rootVa
        _interpretation = interpretation

        Me.Text = $"SIMPLE_DICT walker — PID {pid} · {label} · {interpretation}"
        Me.Size = New Size(1180, 720)
        Me.MinimumSize = New Size(760, 460)

        Dim tbl As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 1,
            .RowCount = 5,
            .Padding = New Padding(6)
        }
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))         ' toolbar
        tbl.RowStyles.Add(New RowStyle(SizeType.Absolute, 110.0!)) ' header
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 55.0!))   ' entries grid
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 45.0!))   ' hex pane
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))         ' status
        Me.Controls.Add(tbl)

        ' ── Toolbar ────────────────────────────────────────────────────
        Dim toolbar As New FlowLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .AutoSize = True,
            .WrapContents = False,
            .Margin = New Padding(0, 0, 0, 4)
        }
        _btnRefresh = New Button() With {.Text = "Re-walk", .AutoSize = True}
        toolbar.Controls.Add(_btnRefresh)
        tbl.Controls.Add(toolbar, 0, 0)

        ' ── Header (dict metadata) ─────────────────────────────────────
        _txtHeader = New TextBox() With {
            .Dock = DockStyle.Fill,
            .Multiline = True,
            .ReadOnly = True,
            .ScrollBars = ScrollBars.Vertical,
            .Font = New Font("Consolas", 9.0!),
            .Text = $"Walking {label} in PID {pid}…"
        }
        tbl.Controls.Add(_txtHeader, 0, 1)

        ' ── Entries grid ───────────────────────────────────────────────
        _entriesGrid = New DataGridView() With {
            .Dock = DockStyle.Fill,
            .ReadOnly = True,
            .AllowUserToAddRows = False,
            .AllowUserToDeleteRows = False,
            .AllowUserToResizeRows = False,
            .MultiSelect = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            .RowHeadersVisible = False,
            .Font = New Font("Consolas", 9.0!),
            .ClipboardCopyMode = DataGridViewClipboardCopyMode.EnableWithoutHeaderText
        }
        AppUtils.EnableDoubleBuffering(_entriesGrid)
        _entriesGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colIdx", .HeaderText = "Idx", .Width = 60})
        _entriesGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSlot", .HeaderText = "Slot VA", .Width = 180})
        _entriesGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colPtr", .HeaderText = "Entry Ptr", .Width = 180})
        _entriesGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colFirst", .HeaderText = "First 8 bytes (as ptr)", .Width = 180})
        _entriesGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colStatus", .HeaderText = "Status", .Width = 300})
        tbl.Controls.Add(_entriesGrid, 0, 2)

        ' ── Hex pane for the selected entry ────────────────────────────
        _hexPane = CodeEditor.CreateLogView()
        tbl.Controls.Add(_hexPane, 0, 3)
        CodeEditor.SetText(_hexPane, "Select an entry to see its first 32 bytes.")

        ' ── Status ─────────────────────────────────────────────────────
        _lblStatus = New Label() With {
            .Dock = DockStyle.Fill,
            .AutoEllipsis = True,
            .Text = "Ready.",
            .TextAlign = ContentAlignment.MiddleLeft,
            .Margin = New Padding(0, 4, 0, 0)
        }
        tbl.Controls.Add(_lblStatus, 0, 4)

        ' ── Wiring ─────────────────────────────────────────────────────
        AddHandler _btnRefresh.Click, Sub(s, e) RunWalk()
        AddHandler _entriesGrid.SelectionChanged, Sub(s, e) RenderHexForSelectedEntry()
        AddHandler Me.Shown, Sub(s, e) RunWalk()
    End Sub

    Private Async Sub RunWalk()
        _btnRefresh.Enabled = False
        _entriesGrid.Rows.Clear()
        CodeEditor.SetText(_hexPane, "")
        _txtHeader.Text = $"Walking {_label} at 0x{_rootVa:X16} ({_interpretation})…"
        _lblStatus.Text = "Walking…"

        Dim dict As RpcProcessWalker.SimpleDict = Nothing
        Try
            dict = Await Task.Run(Function() RpcProcessWalker.WalkSimpleDict(_pid, _rootVa, _interpretation, 256))
        Catch ex As Exception
            _txtHeader.Text = $"WalkSimpleDict threw: {ex.GetType().Name}: {ex.Message}"
            _lblStatus.Text = "Walk failed."
            _btnRefresh.Enabled = True
            Return
        End Try

        _lastDict = dict
        RenderHeader(dict)
        RenderEntries(dict)
        _btnRefresh.Enabled = True

        If dict.LooksSane Then
            _lblStatus.Text = $"{dict.Entries.Count:N0} of {dict.Used:N0} slots walked (Size={dict.Size:N0})."
        ElseIf dict.ReadError IsNot Nothing Then
            _lblStatus.Text = $"Read failure: {dict.ReadError}"
        Else
            _lblStatus.Text = $"Not a SIMPLE_DICT: {dict.SanityNote}"
        End If

        ' Auto-select first entry so the hex pane populates.
        If _entriesGrid.Rows.Count > 0 Then
            _entriesGrid.CurrentCell = _entriesGrid.Rows(0).Cells(0)
        End If
    End Sub

    Private Sub RenderHeader(dict As RpcProcessWalker.SimpleDict)
        Dim sb As New StringBuilder()
        sb.AppendLine($"Root VA:        0x{_rootVa:X16}   (interpretation: {_interpretation})")
        sb.AppendLine($"Dict struct at: 0x{dict.SourceVa:X16}")
        sb.AppendLine($"Array = 0x{dict.ArrayPtr:X16}   Size = {dict.Size:N0}   Used = {dict.Used:N0}   SizeIncrement = {dict.SizeIncrement}")
        If Not dict.LooksSane Then
            sb.AppendLine()
            If dict.ReadError IsNot Nothing Then
                sb.AppendLine($"Read error: {dict.ReadError}")
            End If
            If dict.SanityNote IsNot Nothing Then
                sb.AppendLine($"Sanity: {dict.SanityNote}")
            End If
        End If
        _txtHeader.Text = sb.ToString()
    End Sub

    Private Sub RenderEntries(dict As RpcProcessWalker.SimpleDict)
        _entriesGrid.Rows.Clear()
        If dict.Entries Is Nothing Then Return
        For Each e In dict.Entries
            Dim firstPtr As String = ""
            If e.Peek IsNot Nothing AndAlso e.Peek.Length >= 8 Then
                firstPtr = $"0x{BitConverter.ToUInt64(e.Peek, 0):X16}"
            End If
            Dim status = If(e.ReadError, If(e.EntryPtr = 0UL, "(null slot)", "ok"))
            Dim idx = _entriesGrid.Rows.Add(
                e.Index,
                $"0x{e.SlotVa:X16}",
                $"0x{e.EntryPtr:X16}",
                firstPtr,
                status)
            _entriesGrid.Rows(idx).Tag = e
        Next
    End Sub

    Private Sub RenderHexForSelectedEntry()
        If _entriesGrid.CurrentRow Is Nothing Then
            CodeEditor.SetText(_hexPane, "")
            Return
        End If

        Dim e = TryCast(_entriesGrid.CurrentRow.Tag, RpcProcessWalker.SimpleDictEntry)
        If e Is Nothing Then Return

        Dim sb As New StringBuilder()
        sb.AppendLine($"── entry #{e.Index} @ 0x{e.EntryPtr:X16} ──")
        sb.AppendLine()
        If e.Peek Is Nothing Then
            If e.EntryPtr = 0UL Then
                sb.AppendLine("(null pointer in this slot)")
            ElseIf e.ReadError IsNot Nothing Then
                sb.AppendLine($"read error: {e.ReadError}")
            Else
                sb.AppendLine("(no data)")
            End If
        Else
            AppendHexDump(sb, e.Peek, e.EntryPtr)
        End If
        CodeEditor.SetText(_hexPane, sb.ToString())
    End Sub

    Private Shared Sub AppendHexDump(sb As StringBuilder, bytes As Byte(), baseVa As ULong)
        If bytes Is Nothing OrElse bytes.Length = 0 Then Return
        Dim i As Integer = 0
        While i < bytes.Length
            Dim rowLen = Math.Min(16, bytes.Length - i)
            sb.Append($"0x{baseVa + CULng(i):X16}  ")

            Dim hex As New StringBuilder(16 * 3 + 2)
            Dim ascii As New StringBuilder(16)
            For j As Integer = 0 To 15
                If j = 8 Then hex.Append(" ")
                If j < rowLen Then
                    Dim b = bytes(i + j)
                    hex.Append(b.ToString("X2"))
                    hex.Append(" ")
                    ascii.Append(If(b >= 32 AndAlso b < 127, ChrW(b), "."c))
                Else
                    hex.Append("   ")
                    ascii.Append(" ")
                End If
            Next
            sb.Append(hex.ToString())
            sb.Append(" ")
            sb.AppendLine(ascii.ToString())
            i += rowLen
        End While
    End Sub

End Class
