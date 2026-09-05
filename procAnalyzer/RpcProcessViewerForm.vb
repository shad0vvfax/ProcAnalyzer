Option Strict Off
Option Infer On

Imports System.Text
Imports System.Threading.Tasks
Imports ScintillaNET

' Phase-2a viewer for the per-process rpcrt4 walker.  Constructed against a
' specific PID (launched from the process-grid context menu via
' ProcMenuBuilder), auto-attaches on Shown, shows the target-space
' addresses of the rpcrt4 globals RpcView cares about — resolved via PDB,
' dereferenced via ReadProcessMemory — and adds a 64-byte hex-window peek
' at both the embedded and pointed-to memory of each global.
'
' Log and hex panes are Scintilla (via CodeEditor.CreateLogView) for
' virtualised rendering and consistent monospace styling with the rest of
' the app.
'
' Phase-2b affordance: "Walk selected as SIMPLE_DICT" opens a sibling form
' that walks the dict and lists its entries with per-entry peeks.
'
' Code-only form.  Mirrors ObjectNamespaceForm / RpcViewerForm so it slots
' in the same way.
Public Class RpcProcessViewerForm
    Inherits Form

    Private ReadOnly _pid As Integer

    Private ReadOnly _globalsGrid As DataGridView
    Private ReadOnly _btnReattach As Button
    Private ReadOnly _btnWalkPointer As Button
    Private ReadOnly _btnWalkEmbedded As Button
    Private ReadOnly _btnDumpSymbols As Button
    Private ReadOnly _txtHeader As TextBox
    Private ReadOnly _hexPane As Scintilla
    Private ReadOnly _logPane As Scintilla
    Private ReadOnly _lblStatus As Label

    ' Latest attachment cached so the hex pane can re-render when the
    ' user changes the selection without re-attaching.
    Private _lastAttachment As RpcProcessWalker.RpcProcessAttachment

    Public Sub New(pid As Integer)
        _pid = pid
        Me.Text = $"RPC Process Walker — PID {pid} (phase 2a)"
        Me.Size = New Size(1200, 780)
        Me.MinimumSize = New Size(820, 500)

        Dim tbl As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 1,
            .RowCount = 6,
            .Padding = New Padding(6)
        }
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))         ' toolbar
        tbl.RowStyles.Add(New RowStyle(SizeType.Absolute, 130.0!)) ' header
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 42.0!))   ' globals grid
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 30.0!))   ' hex pane
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 28.0!))   ' log pane
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))         ' status bar
        Me.Controls.Add(tbl)

        ' ── Toolbar ────────────────────────────────────────────────────
        ' Uniform button height + consistent horizontal padding.  The
        ' vertical separator visually groups "attach" vs "walk selected"
        ' actions so the two Walk buttons read as a pair.
        Dim toolbar As New FlowLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .AutoSize = True,
            .WrapContents = False,
            .FlowDirection = FlowDirection.LeftToRight,
            .Margin = New Padding(0, 0, 0, 4)
        }
        Dim buttonSize = New Size(0, 28)   ' width auto, height uniform
        Dim buttonMargin = New Padding(0, 0, 6, 0)

        _btnReattach = New Button() With {
            .Text = "Re-attach && re-probe",
            .AutoSize = True,
            .MinimumSize = buttonSize,
            .Margin = buttonMargin
        }
        Dim sep As New Label() With {
            .AutoSize = False,
            .Size = New Size(2, 24),
            .BorderStyle = BorderStyle.Fixed3D,
            .Margin = New Padding(6, 2, 12, 2)
        }
        _btnWalkPointer = New Button() With {
            .Text = "Walk selected: *(SIMPLE_DICT*)VA",
            .AutoSize = True,
            .MinimumSize = buttonSize,
            .Margin = buttonMargin
        }
        _btnWalkEmbedded = New Button() With {
            .Text = "Walk selected: embedded SIMPLE_DICT",
            .AutoSize = True,
            .MinimumSize = buttonSize,
            .Margin = buttonMargin
        }
        Dim sep2 As New Label() With {
            .AutoSize = False,
            .Size = New Size(2, 24),
            .BorderStyle = BorderStyle.Fixed3D,
            .Margin = New Padding(6, 2, 12, 2)
        }
        _btnDumpSymbols = New Button() With {
            .Text = "Dump rpcrt4 symbols…",
            .AutoSize = True,
            .MinimumSize = buttonSize,
            .Margin = buttonMargin
        }
        toolbar.Controls.Add(_btnReattach)
        toolbar.Controls.Add(sep)
        toolbar.Controls.Add(_btnWalkPointer)
        toolbar.Controls.Add(_btnWalkEmbedded)
        toolbar.Controls.Add(sep2)
        toolbar.Controls.Add(_btnDumpSymbols)
        tbl.Controls.Add(toolbar, 0, 0)

        ' ── Header ─────────────────────────────────────────────────────
        _txtHeader = New TextBox() With {
            .Dock = DockStyle.Fill,
            .Multiline = True,
            .ReadOnly = True,
            .ScrollBars = ScrollBars.Vertical,
            .Font = New Font("Consolas", 9.0!),
            .Text = $"Attaching to PID {pid}…"
        }
        tbl.Controls.Add(_txtHeader, 0, 1)

        ' ── Globals grid ───────────────────────────────────────────────
        _globalsGrid = New DataGridView() With {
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
        AppUtils.EnableDoubleBuffering(_globalsGrid)
        _globalsGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colLabel", .HeaderText = "Global", .Width = 120})
        _globalsGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSym", .HeaderText = "Matched Symbol", .Width = 200})
        _globalsGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colRva", .HeaderText = "RVA", .Width = 100})
        _globalsGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colVa", .HeaderText = "Target VA", .Width = 160})
        _globalsGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colDeref", .HeaderText = "*(PVOID*)VA", .Width = 160})
        _globalsGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colStatus", .HeaderText = "Status", .Width = 260})
        tbl.Controls.Add(_globalsGrid, 0, 2)

        ' ── Hex pane (Scintilla, monospace, read-only) ────────────────
        _hexPane = CodeEditor.CreateLogView()
        tbl.Controls.Add(_hexPane, 0, 3)
        CodeEditor.SetText(_hexPane, "Select a row to see the 64-byte peek at its target VA (and, when the deref pointer is non-null, at *VA too).")

        ' ── Log pane (Scintilla, virtualised) ─────────────────────────
        _logPane = CodeEditor.CreateLogView()
        tbl.Controls.Add(_logPane, 0, 4)

        ' ── Bottom status ──────────────────────────────────────────────
        _lblStatus = New Label() With {
            .Dock = DockStyle.Fill,
            .AutoEllipsis = True,
            .Text = "Ready.",
            .TextAlign = ContentAlignment.MiddleLeft,
            .Margin = New Padding(0, 4, 0, 0)
        }
        tbl.Controls.Add(_lblStatus, 0, 5)

        ' ── Wiring ─────────────────────────────────────────────────────
        AddHandler _btnReattach.Click, Sub(s, e) RunAttach()
        AddHandler _btnWalkPointer.Click, Sub(s, e) OpenDictWalker("pointer")
        AddHandler _btnWalkEmbedded.Click, Sub(s, e) OpenDictWalker("embedded")
        AddHandler _btnDumpSymbols.Click, Sub(s, e) RunDumpSymbols()
        AddHandler _globalsGrid.SelectionChanged, Sub(s, e) RenderHexPaneForSelection()
        AddHandler Me.Shown, Sub(s, e) RunAttach()
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' On-demand rpcrt4 symbol enumeration.  Runs the same broad search the
    ' post-lookup diagnostic runs (feature + prefix masks, plain-C globals
    ' only for feature masks), but decoupled from the "nothing resolved"
    ' trigger — useful when 5/5 globals resolved but the walked dicts are
    ' all empty and we want to hunt for the actual busy roots.
    ' ─────────────────────────────────────────────────────────────────────
    Private Async Sub RunDumpSymbols()
        If _lastAttachment Is Nothing OrElse String.IsNullOrEmpty(_lastAttachment.Rpcrt4Path) Then
            _lblStatus.Text = "Attach first."
            Return
        End If
        Dim rpcrt4Path = _lastAttachment.Rpcrt4Path

        _btnDumpSymbols.Enabled = False
        CodeEditor.AppendLog(_logPane, Environment.NewLine & "── rpcrt4 symbol dump ──" & Environment.NewLine)
        _lblStatus.Text = "Enumerating rpcrt4 symbols…"

        Dim sb As New StringBuilder()
        Try
            Await Task.Run(Sub() EnumerateRpcrt4Symbols(rpcrt4Path, sb))
        Catch ex As Exception
            sb.AppendLine($"Enumeration threw: {ex.GetType().Name}: {ex.Message}")
        End Try

        CodeEditor.AppendLog(_logPane, sb.ToString())
        _btnDumpSymbols.Enabled = True
        _lblStatus.Text = "Symbol dump complete."
    End Sub

    Private Shared Sub EnumerateRpcrt4Symbols(rpcrt4Path As String, sb As StringBuilder)
        ' Feature masks — filter to plain-C globals (no ::, <, `) so we
        ' see data-like symbols instead of C++ methods.
        Dim featureMasks = {"*Dict*", "*ddress*", "*nterface*", "*List*", "*Hash*", "*Table*"}
        For Each mask In featureMasks
            Dim hits = SymbolResolver.EnumerateMatchingSymbols(rpcrt4Path, mask, Nothing)
            Dim globals = hits.Where(Function(h)
                                         If String.IsNullOrEmpty(h.Name) Then Return False
                                         If h.Name.Contains("::") Then Return False
                                         If h.Name.Contains("<") Then Return False
                                         If h.Name.Contains("`") Then Return False
                                         Return True
                                     End Function).ToList()
            sb.AppendLine($"'{mask}': {hits.Count} total, {globals.Count} plain-C globals")
            For Each h In globals.OrderBy(Function(x) x.Rva)
                sb.AppendLine($"  0x{h.Rva:X6}  {h.Name}")
            Next
            sb.AppendLine()
        Next

        ' Prefix masks — unfiltered.  Catches whole-symbol families.
        Dim prefixMasks = {"Rpcp*", "g_*", "gp*", "Async*"}
        For Each mask In prefixMasks
            Dim hits = SymbolResolver.EnumerateMatchingSymbols(rpcrt4Path, mask, Nothing)
            sb.AppendLine($"'{mask}': {hits.Count} matches")
            For Each h In hits.OrderBy(Function(x) x.Rva).Take(60)
                sb.AppendLine($"  0x{h.Rva:X6}  {h.Name}")
            Next
            sb.AppendLine()
        Next
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' Attach + probe
    ' ─────────────────────────────────────────────────────────────────────

    Private Async Sub RunAttach()
        If _pid <= 0 Then
            _lblStatus.Text = "Invalid PID."
            Return
        End If

        _btnReattach.Enabled = False
        _btnWalkPointer.Enabled = False
        _btnWalkEmbedded.Enabled = False
        _txtHeader.Text = $"Attaching to PID {_pid}, resolving symbols…" & Environment.NewLine &
                          "(first attach downloads the rpcrt4 PDB — 10-30 s on a cold cache)."
        _globalsGrid.Rows.Clear()
        CodeEditor.ClearLog(_logPane)
        CodeEditor.SetText(_hexPane, "")
        _lblStatus.Text = $"Working on PID {_pid}…"

        Dim logSb As New StringBuilder()
        Dim log As Action(Of String) = Sub(msg) logSb.AppendLine(msg)

        Dim att As RpcProcessWalker.RpcProcessAttachment = Nothing
        Try
            ' Symbol download blocks — hand it to the pool so the UI can
            ' repaint while we wait.
            att = Await Task.Run(Function() RpcProcessWalker.AttachAndProbe(_pid, Nothing, log))
        Catch ex As Exception
            _txtHeader.Text = $"Attach threw: {ex.GetType().Name}: {ex.Message}"
            _lblStatus.Text = "Attach failed."
            _btnReattach.Enabled = True
            Return
        End Try

        _lastAttachment = att
        RenderAttachment(att)
        CodeEditor.AppendLog(_logPane, logSb.ToString())
        _btnReattach.Enabled = True
        _btnWalkPointer.Enabled = True
        _btnWalkEmbedded.Enabled = True

        Dim resolvedOk = att.Globals.Where(Function(g) g.ResolveError Is Nothing AndAlso g.ReadError Is Nothing).Count()
        _lblStatus.Text = $"PID {att.Pid} ({att.ProcessName}): {resolvedOk}/{att.Globals.Count} globals fully resolved."
        AppUtils.Log("RpcWalker", $"PID {att.Pid} {att.ProcessName}: {resolvedOk}/{att.Globals.Count} rpcrt4 globals resolved.")

        ' Auto-select the first resolved row so the hex pane populates
        ' without an extra click.  Setting CurrentCell to a row that is
        ' already current (row 0 after Rows.Add) doesn't fire
        ' SelectionChanged, so we force the render explicitly.
        For i As Integer = 0 To _globalsGrid.Rows.Count - 1
            Dim g = TryCast(_globalsGrid.Rows(i).Tag, RpcProcessWalker.ResolvedGlobal)
            If g IsNot Nothing AndAlso g.ResolveError Is Nothing Then
                _globalsGrid.CurrentCell = _globalsGrid.Rows(i).Cells(0)
                Exit For
            End If
        Next
        RenderHexPaneForSelection()
    End Sub

    Private Sub RenderAttachment(att As RpcProcessWalker.RpcProcessAttachment)
        Dim sb As New StringBuilder()
        sb.AppendLine($"PID:            {att.Pid}   ({att.ProcessName})")
        If Not String.IsNullOrEmpty(att.AttachError) Then
            sb.AppendLine($"AttachError:    {att.AttachError}")
        End If
        If att.Rpcrt4Base <> 0UL Then
            sb.AppendLine($"rpcrt4.dll:     base=0x{att.Rpcrt4Base:X16}  size=0x{att.Rpcrt4Size:X}   ({att.Rpcrt4Path})")
        End If
        sb.AppendLine($"Target arch:    " &
                      If(att.IsWow64, "WOW64 (x86 in x64)",
                         If(att.IsTargetX64, "x64 native", "non-x64 (proceeding best-effort)")))
        sb.AppendLine($"Symbol cache:   {AppSettings.SymbolCachePath}")
        _txtHeader.Text = sb.ToString()

        _globalsGrid.Rows.Clear()
        For Each g In att.Globals
            Dim status As String
            If g.ResolveError IsNot Nothing Then
                status = "PDB: " & g.ResolveError
            ElseIf g.ReadError IsNot Nothing Then
                status = "RPM: " & g.ReadError
            Else
                status = "ok"
            End If
            Dim idx = _globalsGrid.Rows.Add(
                g.Label,
                If(String.IsNullOrEmpty(g.SymbolName), $"(tried: {g.CandidatesTried})", g.SymbolName),
                If(g.Rva = 0UL, "", $"0x{g.Rva:X}"),
                If(g.TargetVa = 0UL, "", $"0x{g.TargetVa:X16}"),
                If(g.DereferencedPtr = 0UL AndAlso g.ReadError IsNot Nothing, "", $"0x{g.DereferencedPtr:X16}"),
                status)
            _globalsGrid.Rows(idx).Tag = g
        Next
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' Hex-window rendering for the selected row
    ' ─────────────────────────────────────────────────────────────────────

    Private Sub RenderHexPaneForSelection()
        Dim g = CurrentGlobal()
        If g Is Nothing Then
            CodeEditor.SetText(_hexPane, "")
            Return
        End If

        Dim sb As New StringBuilder()
        sb.AppendLine($"── {g.Label}  ({If(String.IsNullOrEmpty(g.SymbolName), "(unresolved)", g.SymbolName)}) ──")
        sb.AppendLine()

        If g.PeekBytes IsNot Nothing AndAlso g.TargetVa <> 0UL Then
            sb.AppendLine($"@ TargetVa = 0x{g.TargetVa:X16}   (embedded view)")
            AppendHexDump(sb, g.PeekBytes, g.TargetVa)
            sb.AppendLine()
        End If

        If g.DereferencedPeek IsNot Nothing AndAlso g.DereferencedPtr <> 0UL Then
            sb.AppendLine($"@ *(PVOID*)TargetVa = 0x{g.DereferencedPtr:X16}   (pointed-to view)")
            AppendHexDump(sb, g.DereferencedPeek, g.DereferencedPtr)
        ElseIf g.DereferencedPtr = 0UL Then
            sb.AppendLine("(deref pointer is NULL — either embedded-struct global, or nothing allocated yet)")
        End If

        CodeEditor.SetText(_hexPane, sb.ToString())
    End Sub

    ' 16-byte-per-line hex dump.  Format:
    '   0x00007FFA8ED04410  00 00 00 00 00 00 00 00 ..  ................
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

    Private Function CurrentGlobal() As RpcProcessWalker.ResolvedGlobal
        If _globalsGrid.CurrentRow Is Nothing Then Return Nothing
        Return TryCast(_globalsGrid.CurrentRow.Tag, RpcProcessWalker.ResolvedGlobal)
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Phase 2b entry: open the dict walker on the selected global
    ' ─────────────────────────────────────────────────────────────────────

    Private Sub OpenDictWalker(interpretation As String)
        Dim g = CurrentGlobal()
        If g Is Nothing OrElse g.TargetVa = 0UL Then
            _lblStatus.Text = "Select a resolved row first."
            Return
        End If

        Dim f As New RpcDictViewerForm(_pid, g.Label, g.TargetVa, interpretation) With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Me.Left + 40, Me.Top + 40)
        }
        f.Show()
    End Sub

End Class
