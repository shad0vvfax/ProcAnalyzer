Option Strict Off
Option Infer On

Imports System.IO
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
    Private ReadOnly _btnWalkTyped As Button
    Private ReadOnly _btnDumpReport As Button
    Private ReadOnly _btnDumpSymbols As Button
    Private ReadOnly _txtHeader As TextBox
    Private ReadOnly _hexPane As Scintilla
    Private ReadOnly _logPane As Scintilla
    Private ReadOnly _lblStatus As Label

    ' Latest attachment cached so the hex pane can re-render when the
    ' user changes the selection without re-attaching.
    Private _lastAttachment As RpcProcessWalker.RpcProcessAttachment

    ' Elapsed-time ticker for the initial attach — gives the user feedback
    ' during the first cold PDB download (10–30s on fresh install) and
    ' later during symbol-cache misses.
    Private _attachTimer As Timer
    Private _attachStartUtc As DateTime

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
        _btnWalkTyped = New Button() With {
            .Text = "Walk typed (auto)",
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
        _btnDumpReport = New Button() With {
            .Text = "Dump full report…",
            .AutoSize = True,
            .MinimumSize = buttonSize,
            .Margin = buttonMargin,
            .Enabled = False
        }
        _btnDumpSymbols = New Button() With {
            .Text = "Dump rpcrt4 symbols…",
            .AutoSize = True,
            .MinimumSize = buttonSize,
            .Margin = buttonMargin,
            .Enabled = False
        }
        toolbar.Controls.Add(_btnReattach)
        toolbar.Controls.Add(sep)
        toolbar.Controls.Add(_btnWalkTyped)
        toolbar.Controls.Add(sep2)
        toolbar.Controls.Add(_btnDumpReport)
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

        ' Manual walks live on the row's right-click menu — useful when
        ' investigating a global that doesn't have a typed decoder yet, or
        ' when confirming that a global whose auto-walk failed sanity is
        ' actually a different container kind.  One submenu per container
        ' kind avoids the old "SimpleDict is the only option" default that
        ' silently mislabelled non-dict globals (RPC_SERVER_INTERFACE etc.)
        ' with a SimpleDict header even after the sanity check refused.
        ' Attached AFTER _globalsGrid is instantiated.
        Dim gridCtx As New ContextMenuStrip()

        Dim miSimple = New ToolStripMenuItem("Walk as SIMPLE_DICT")
        Dim miSimpleP = miSimple.DropDownItems.Add("… *(SIMPLE_DICT*)VA (pointer)")
        Dim miSimpleE = miSimple.DropDownItems.Add("… embedded at VA")
        AddHandler miSimpleP.Click, Sub(s, e) OpenGenericWalker(RpcProcessWalker.ContainerKind.SimpleDict, "pointer")
        AddHandler miSimpleE.Click, Sub(s, e) OpenGenericWalker(RpcProcessWalker.ContainerKind.SimpleDict, "embedded")

        Dim miList = New ToolStripMenuItem("Walk as LIST_ENTRY chain")
        Dim miListE = miList.DropDownItems.Add("… head embedded at VA")
        Dim miListP = miList.DropDownItems.Add("… head at *(LIST_ENTRY*)VA (pointer)")
        AddHandler miListE.Click, Sub(s, e) OpenGenericWalker(RpcProcessWalker.ContainerKind.ListEntry, "embedded")
        AddHandler miListP.Click, Sub(s, e) OpenGenericWalker(RpcProcessWalker.ContainerKind.ListEntry, "pointer")

        Dim miHash = New ToolStripMenuItem("Walk as hash directory")
        Dim miHashE = miHash.DropDownItems.Add("… buckets embedded at VA")
        Dim miHashP = miHash.DropDownItems.Add("… buckets at *(PVOID*)VA (pointer)")
        AddHandler miHashE.Click, Sub(s, e) OpenGenericWalker(RpcProcessWalker.ContainerKind.HashDirectory, "embedded")
        AddHandler miHashP.Click, Sub(s, e) OpenGenericWalker(RpcProcessWalker.ContainerKind.HashDirectory, "pointer")

        Dim miCs = New ToolStripMenuItem("Inspect as RTL_CRITICAL_SECTION")
        Dim miCsE = miCs.DropDownItems.Add("… embedded at VA")
        Dim miCsP = miCs.DropDownItems.Add("… at *(RTL_CS*)VA (pointer)")
        AddHandler miCsE.Click, Sub(s, e) OpenGenericWalker(RpcProcessWalker.ContainerKind.CriticalSection, "embedded")
        AddHandler miCsP.Click, Sub(s, e) OpenGenericWalker(RpcProcessWalker.ContainerKind.CriticalSection, "pointer")

        gridCtx.Items.Add(miSimple)
        gridCtx.Items.Add(miList)
        gridCtx.Items.Add(miHash)
        gridCtx.Items.Add(miCs)
        _globalsGrid.ContextMenuStrip = gridCtx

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
        AddHandler _btnWalkTyped.Click, Sub(s, e) OpenTypedWalker()
        AddHandler _btnDumpReport.Click, Sub(s, e) RunDumpReport()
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

        ' Symbol enumeration takes seconds on a cold cache; the form may
        ' have closed under us. Match the guard pattern used by the log
        ' callback in RunAttach.
        If Me.IsDisposed Then Return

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
        _btnWalkTyped.Enabled = False
        _btnDumpReport.Enabled = False
        _txtHeader.Text = $"Attaching to PID {_pid}, resolving symbols…" & Environment.NewLine &
                          "(first attach downloads the rpcrt4 PDB — 10-30 s on a cold cache)."
        _globalsGrid.Rows.Clear()
        CodeEditor.ClearLog(_logPane)
        CodeEditor.SetText(_hexPane, "")
        _lblStatus.Text = $"Working on PID {_pid}…"
        StartAttachTimer()

        ' Live log — marshal each line to the UI thread so the log pane
        ' fills as the attach progresses (symbol cache probe, module
        ' enumeration, per-symbol lookups) instead of staying silent
        ' until the whole blocking Task.Run returns.
        Dim log As Action(Of String) = Sub(msg)
                                           Try
                                               If Me.IsDisposed OrElse Not Me.IsHandleCreated Then Return
                                               Me.BeginInvoke(Sub()
                                                                  If Me.IsDisposed Then Return
                                                                  CodeEditor.AppendLog(_logPane, msg & Environment.NewLine)
                                                              End Sub)
                                           Catch
                                           End Try
                                       End Sub

        Dim att As RpcProcessWalker.RpcProcessAttachment = Nothing
        Try
            ' Symbol download blocks — hand it to the pool so the UI can
            ' repaint while we wait.
            att = Await Task.Run(Function() RpcProcessWalker.AttachAndProbe(_pid, Nothing, log))
        Catch ex As Exception
            ' Form may have closed while a 10–30s cold-cache PDB download
            ' was in flight; AttachAndProbe has no cancellation of its own
            ' and runs to completion on the pool. Bail cleanly if we lost
            ' the race rather than touching disposed controls.
            If Me.IsDisposed Then Return
            StopAttachTimer()
            _txtHeader.Text = $"Attach threw: {ex.GetType().Name}: {ex.Message}"
            _lblStatus.Text = "Attach failed."
            _btnReattach.Enabled = True
            Return
        End Try

        If Me.IsDisposed Then Return

        StopAttachTimer()
        _lastAttachment = att
        RenderAttachment(att)
        _btnReattach.Enabled = True

        ' Only enable the walk / dump actions when we actually attached and
        ' at least found rpcrt4 — otherwise clicking them would just report
        ' "select a resolved row first" or "attach first".
        Dim canOperate = String.IsNullOrEmpty(att.AttachError) AndAlso att.Rpcrt4Base <> 0UL
        _btnWalkTyped.Enabled = canOperate
        _btnDumpReport.Enabled = canOperate
        _btnDumpSymbols.Enabled = canOperate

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

        ' Only report the arch when the attach actually succeeded — the
        ' bitness fields are left at their defaults (both False) when
        ' OpenProcess fails, and reporting that as "non-x64 proceeding
        ' best-effort" is misleading.
        If String.IsNullOrEmpty(att.AttachError) Then
            sb.AppendLine($"Target arch:    " &
                          If(att.IsWow64, "WOW64 (x86 in x64)",
                             If(att.IsTargetX64, "x64 native", "non-x64 (proceeding best-effort)")))
        Else
            sb.AppendLine("Target arch:    (unknown — attach failed)")
        End If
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

    ' Manual walk: caller picked BOTH the container kind and the pointer
    ' interpretation via the context menu, so we don't have to guess.  For
    ' the "pointer" mode on non-SimpleDict kinds we pre-dereference here so
    ' the sub-form always receives a "root VA already resolved" address
    ' regardless of container kind — the SimpleDict walker still handles
    ' its own deref internally, so we keep that path unchanged.
    Private Sub OpenGenericWalker(kind As RpcProcessWalker.ContainerKind, interpretation As String)
        Dim g = CurrentGlobal()
        If g Is Nothing OrElse g.TargetVa = 0UL Then
            _lblStatus.Text = "Select a resolved row first."
            Return
        End If

        Dim rootVa As ULong = g.TargetVa
        Dim effectiveInterp As String = interpretation

        ' SimpleDict walker consumes the interpretation itself; every other
        ' walker takes an already-resolved root VA.  So for those kinds,
        ' translate "pointer" into a pre-dereferenced rootVa here.
        If kind <> RpcProcessWalker.ContainerKind.SimpleDict AndAlso
           String.Equals(interpretation, "pointer", StringComparison.OrdinalIgnoreCase) Then
            If g.DereferencedPtr = 0UL Then
                _lblStatus.Text = $"Cannot walk as {kind} via pointer — *(PVOID*)VA is NULL."
                Return
            End If
            rootVa = g.DereferencedPtr
            effectiveInterp = "embedded"
        End If

        ' Manual walks default to "plain PVOID slot" stride, which shrinks
        ' with target arch.  Only SimpleDict actually uses stride; the
        ' other kinds ignore it, but we still pass the arch-correct value
        ' so the header prints truthfully.
        Dim isWow64 = _lastAttachment IsNot Nothing AndAlso _lastAttachment.IsWow64
        Dim manualStride = If(isWow64, 4, 8)

        Dim f As New RpcDictViewerForm(_pid, g.Label, rootVa, effectiveInterp,
                                       entryStride:=manualStride,
                                       decoderKind:=Nothing,
                                       containerKind:=kind) With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Me.Left + 40, Me.Top + 40)
        }
        f.Show()
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' Full-report dump — one file that captures everything the operator
    ' would otherwise gather by clicking through the UI and screenshotting.
    ' Writes: attachment header → per-global metadata + 64-byte hex peeks
    ' → typed walk (with per-entry hex + walker log) for each of the three
    ' known dicts.  Runs on the pool so the UI stays responsive; the file
    ' path is what the user picked in the SaveFileDialog.
    ' ─────────────────────────────────────────────────────────────────────
    Private Async Sub RunDumpReport()
        If _lastAttachment Is Nothing OrElse _lastAttachment.Rpcrt4Base = 0UL Then
            _lblStatus.Text = "Attach first."
            Return
        End If

        Dim outPath As String = Nothing
        Using sfd As New SaveFileDialog()
            sfd.Title = "Save RPC walker report"
            sfd.Filter = "Text (*.txt)|*.txt|All files (*.*)|*.*"
            sfd.FileName = $"rpc-report-pid{_pid}-{DateTime.Now:yyyyMMdd-HHmmss}.txt"
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return
            outPath = sfd.FileName
        End Using

        _btnDumpReport.Enabled = False
        _lblStatus.Text = "Building full report…"

        Dim att = _lastAttachment
        Try
            Await Task.Run(Sub()
                               Dim sb As New StringBuilder()
                               BuildFullReport(sb, att)
                               File.WriteAllText(outPath, sb.ToString())
                           End Sub)
            ' Full report walks every known container and can take several
            ' seconds; the form may have closed by the time Task.Run returns.
            If Me.IsDisposed Then
                AppUtils.Log("RpcWalker", $"Full report written after form close: {outPath}")
                Return
            End If
            _lblStatus.Text = $"Report written: {outPath}"
            AppUtils.Log("RpcWalker", $"Full report written: {outPath}")
            CodeEditor.AppendLog(_logPane, Environment.NewLine & $"── report saved → {outPath} ──" & Environment.NewLine)
        Catch ex As Exception
            If Not Me.IsDisposed Then
                _lblStatus.Text = $"Report failed: {ex.Message}"
            End If
            AppUtils.Log("RpcWalker", $"Report failed: {ex.GetType().Name}: {ex.Message}")
        Finally
            If Not Me.IsDisposed Then
                _btnDumpReport.Enabled = True
            End If
        End Try
    End Sub

    ' Runs on the thread pool.  Must not touch UI controls.
    Private Sub BuildFullReport(sb As StringBuilder, att As RpcProcessWalker.RpcProcessAttachment)
        sb.AppendLine("═══════════════════════════════════════════════════════════════")
        sb.AppendLine("  RPC PROCESS WALKER — FULL REPORT")
        sb.AppendLine("═══════════════════════════════════════════════════════════════")
        sb.AppendLine($"Generated:    {DateTime.Now:yyyy-MM-dd HH:mm:ss}")
        sb.AppendLine($"PID:          {att.Pid}  ({att.ProcessName})")
        Dim archStr = If(att.IsWow64, "WOW64 (x86 in x64)",
                         If(att.IsTargetX64, "x64 native", "non-x64"))
        sb.AppendLine($"Target arch:  {archStr}")
        If Not String.IsNullOrEmpty(att.AttachError) Then
            sb.AppendLine($"AttachError:  {att.AttachError}")
        End If
        sb.AppendLine($"rpcrt4.dll:   base=0x{att.Rpcrt4Base:X16}  size=0x{att.Rpcrt4Size:X}")
        sb.AppendLine($"              path={att.Rpcrt4Path}")
        sb.AppendLine($"Symbol cache: {AppSettings.SymbolCachePath}")
        sb.AppendLine()

        ' Section 1: per-global inventory
        sb.AppendLine("═══════════════════════════════════════════════════════════════")
        sb.AppendLine("  RPCRT4 GLOBALS (resolved + 64-byte hex peeks)")
        sb.AppendLine("═══════════════════════════════════════════════════════════════")
        For Each g In att.Globals
            DumpGlobalSection(sb, g)
        Next

        ' Section 2: typed walks — only for the three known dicts, in a
        ' fixed order so the report shape is stable across attaches.
        sb.AppendLine("═══════════════════════════════════════════════════════════════")
        sb.AppendLine("  TYPED DICT WALKS")
        sb.AppendLine("═══════════════════════════════════════════════════════════════")
        ' Each walk plan says how to interpret one global for the report.
        ' Container kind picks the walker; the remaining fields feed the
        ' walker's params.  Order is deliberate — root types first
        ' (associations / objects), then providers, then per-thread, then
        ' the leaf lock at the end.
        ' Arch-specific tweaks:
        '  • ProviderList slot stride is the tagged-record width (16 on x64,
        '    8 on x86 — the u64/u64 pair shrinks to u32/u32)
        '  • ObjectTable is a hash directory on x64 (starts at +0x18) but
        '    inline LIST_ENTRY-only header on WOW64 (walk head @ deref, no
        '    decoder — nothing to decode when the list is empty)
        Dim providerStride = If(att.IsWow64, 8, 16)
        Dim pvoidStride = If(att.IsWow64, 4, 8)
        Dim walkPlan = New(Label As String,
                           Container As RpcProcessWalker.ContainerKind,
                           Interp As String,
                           Stride As Integer,
                           Kind As String,
                           RootOffset As ULong,
                           UseDeref As Boolean)() {
            ("AddressList", RpcProcessWalker.ContainerKind.SimpleDict, "pointer", pvoidStride, RpcProcessWalker.DecoderKindAddress, 0UL, False),
            ("AssociationDict", RpcProcessWalker.ContainerKind.SimpleDict, "pointer", pvoidStride, RpcProcessWalker.DecoderKindAssociation, 0UL, False),
            If(att.IsWow64,
                ("ObjectTable", RpcProcessWalker.ContainerKind.ListEntry, "pointer", 8, CType(Nothing, String), 0UL, True),
                ("ObjectTable", RpcProcessWalker.ContainerKind.HashDirectory, "pointer", 8, RpcProcessWalker.DecoderKindObject, &H18UL, True)),
            ("TransportTable", RpcProcessWalker.ContainerKind.FixedArray, "embedded", 16, RpcProcessWalker.DecoderKindTransport, 0UL, False),
            ("ProviderList", RpcProcessWalker.ContainerKind.SimpleDict, "embedded", providerStride, RpcProcessWalker.DecoderKindProvider, 0UL, False),
            ("ThreadListHead", RpcProcessWalker.ContainerKind.ListEntry, "pointer", 8, RpcProcessWalker.DecoderKindThread, 0UL, False),
            ("GlobalMgmtInterface", RpcProcessWalker.ContainerKind.RpcServerInterface, "embedded", 0, CType(Nothing, String), 0UL, False),
            ("FwRtIfDict", RpcProcessWalker.ContainerKind.SimpleDict, "embedded", pvoidStride, RpcProcessWalker.DecoderKindFirewall, 0UL, False),
            ("pFirewallTable", RpcProcessWalker.ContainerKind.SimpleDict, "pointer", pvoidStride, RpcProcessWalker.DecoderKindFirewall, 0UL, False),
            ("AsyncCallsMade", RpcProcessWalker.ContainerKind.Scalar, "embedded", 0, CType(Nothing, String), 0UL, False),
            ("AsyncCallsReceived", RpcProcessWalker.ContainerKind.Scalar, "embedded", 0, CType(Nothing, String), 0UL, False),
            ("AsyncPipeCallsMade", RpcProcessWalker.ContainerKind.Scalar, "embedded", 0, CType(Nothing, String), 0UL, False),
            ("AsyncPipeCallsReceived", RpcProcessWalker.ContainerKind.Scalar, "embedded", 0, CType(Nothing, String), 0UL, False),
            ("AddressListLock", RpcProcessWalker.ContainerKind.CriticalSection, "pointer", 8, Nothing, 0UL, False)
        }
        For Each plan In walkPlan
            Dim g = att.Globals.FirstOrDefault(Function(x) x.Label = plan.Label)
            If g Is Nothing OrElse g.TargetVa = 0UL OrElse g.ResolveError IsNot Nothing Then
                sb.AppendLine("───────────────────────────────────────────────────────────────")
                sb.AppendLine($"Skipping {plan.Label}: not resolved on this target.")
                sb.AppendLine()
                Continue For
            End If
            Dim baseVa = If(plan.UseDeref, g.DereferencedPtr, g.TargetVa)
            If plan.UseDeref AndAlso g.DereferencedPtr = 0UL Then
                sb.AppendLine("───────────────────────────────────────────────────────────────")
                sb.AppendLine($"Skipping {plan.Label}: deref pointer is NULL, nothing to walk.")
                sb.AppendLine()
                Continue For
            End If
            Dim rootVa = baseVa + plan.RootOffset
            DumpTypedWalkSection(sb, plan.Label, plan.Container, plan.Interp, plan.Stride, plan.Kind, rootVa)
        Next
    End Sub

    Private Sub DumpGlobalSection(sb As StringBuilder, g As RpcProcessWalker.ResolvedGlobal)
        sb.AppendLine("───────────────────────────────────────────────────────────────")
        sb.AppendLine($"Global:    {g.Label}")
        sb.AppendLine($"Symbol:    {If(String.IsNullOrEmpty(g.SymbolName), $"(tried: {g.CandidatesTried})", g.SymbolName)}")
        If g.Rva <> 0UL Then sb.AppendLine($"RVA:       0x{g.Rva:X}")
        If g.TargetVa <> 0UL Then sb.AppendLine($"TargetVA:  0x{g.TargetVa:X16}")
        sb.AppendLine($"*(PVOID*): 0x{g.DereferencedPtr:X16}")

        If g.ResolveError IsNot Nothing Then
            sb.AppendLine($"Status:    PDB: {g.ResolveError}")
        ElseIf g.ReadError IsNot Nothing Then
            sb.AppendLine($"Status:    RPM: {g.ReadError}")
        Else
            sb.AppendLine("Status:    ok")
        End If

        If g.PeekBytes IsNot Nothing AndAlso g.TargetVa <> 0UL Then
            sb.AppendLine()
            sb.AppendLine($"Embedded view (64 bytes @ TargetVa):")
            AppendReportHexDump(sb, g.PeekBytes, g.TargetVa, "")
        End If
        If g.DereferencedPeek IsNot Nothing AndAlso g.DereferencedPtr <> 0UL Then
            sb.AppendLine()
            sb.AppendLine($"Pointed-to view (64 bytes @ *(PVOID*)VA):")
            AppendReportHexDump(sb, g.DereferencedPeek, g.DereferencedPtr, "")
        ElseIf g.DereferencedPtr = 0UL AndAlso g.ResolveError Is Nothing Then
            sb.AppendLine("Pointed-to view: (deref pointer is NULL)")
        End If
        sb.AppendLine()
    End Sub

    Private Sub DumpTypedWalkSection(sb As StringBuilder,
                                     label As String,
                                     container As RpcProcessWalker.ContainerKind,
                                     interp As String,
                                     stride As Integer,
                                     kind As String,
                                     rootVa As ULong)
        sb.AppendLine("───────────────────────────────────────────────────────────────")
        sb.AppendLine($"Walking {label}   (container={container}, interp={interp}, stride={stride}, decoder={If(kind, "(none)")})")
        sb.AppendLine($"Root VA:   0x{rootVa:X16}")

        Dim logLines As New List(Of String)()
        Dim log As Action(Of String) = Sub(msg) logLines.Add(msg)
        Dim dict = RpcProcessWalker.WalkContainer(_pid, container, rootVa, interp, stride, kind, 256, log)

        If Not String.IsNullOrEmpty(dict.Verdict) Then
            sb.AppendLine($"VERDICT:   {dict.Verdict}")
        End If
        sb.AppendLine($"Struct at: 0x{dict.SourceVa:X16}")
        Select Case dict.Kind
            Case RpcProcessWalker.ContainerKind.SimpleDict
                sb.AppendLine($"Array=0x{dict.ArrayPtr:X16}  Size={dict.Size}  Used={dict.Used}  SizeIncrement={dict.SizeIncrement}  LooksSane={dict.LooksSane}")
            Case RpcProcessWalker.ContainerKind.ListEntry
                sb.AppendLine($"First entry (Flink)=0x{dict.ArrayPtr:X16}  Walked={dict.Used}  LooksSane={dict.LooksSane}")
            Case RpcProcessWalker.ContainerKind.HashDirectory
                sb.AppendLine($"Sentinel=0x{dict.ArrayPtr:X16}  BucketsScanned={dict.Size}  NonEmptyBuckets={dict.Used}  LooksSane={dict.LooksSane}")
            Case RpcProcessWalker.ContainerKind.CriticalSection
                sb.AppendLine("(leaf: RTL_CRITICAL_SECTION — see decoded entry below)")
            Case RpcProcessWalker.ContainerKind.Scalar
                sb.AppendLine("(leaf: ULONG counter — see decoded entry below)")
            Case RpcProcessWalker.ContainerKind.RpcServerInterface
                sb.AppendLine("(leaf: RPC_SERVER_INTERFACE — see decoded entry below)")
            Case RpcProcessWalker.ContainerKind.FixedArray
                sb.AppendLine($"Records={dict.Used}  Stride={dict.SizeIncrement} bytes  LooksSane={dict.LooksSane}")
        End Select
        If Not dict.LooksSane AndAlso Not String.IsNullOrEmpty(dict.SanityNote) Then
            sb.AppendLine($"SanityNote: {dict.SanityNote}")
        End If
        If Not String.IsNullOrEmpty(dict.ReadError) Then
            sb.AppendLine($"ReadError:  {dict.ReadError}")
        End If

        If dict.SourcePeek IsNot Nothing Then
            sb.AppendLine()
            sb.AppendLine($"Struct raw (128 bytes @ SourceVa):")
            AppendReportHexDump(sb, dict.SourcePeek, dict.SourceVa, "")
        End If

        sb.AppendLine()
        sb.AppendLine("Walker log:")
        For Each line In logLines
            sb.AppendLine("  " & line)
        Next

        If dict.Entries.Count > 0 Then
            sb.AppendLine()
            sb.AppendLine($"Entries ({dict.Entries.Count}):")
            For Each e In dict.Entries
                sb.AppendLine($"  ─ entry #{e.Index}  slotVa=0x{e.SlotVa:X16}  entryPtr=0x{e.EntryPtr:X16}  kind={e.Kind}")
                If Not String.IsNullOrEmpty(e.TypedSummary) Then
                    sb.AppendLine($"      summary: {e.TypedSummary}")
                End If
                For Each field In e.TypedDetails
                    sb.AppendLine($"      {field.Name,-22} {field.Value}")
                Next
                If e.TypedNotes IsNot Nothing Then
                    For Each n In e.TypedNotes
                        sb.AppendLine($"      note: {n}")
                    Next
                End If
                If e.SlotPeek IsNot Nothing Then
                    sb.AppendLine("      slot raw:")
                    AppendReportHexDump(sb, e.SlotPeek, e.SlotVa, "        ")
                End If
                If e.Peek IsNot Nothing Then
                    sb.AppendLine("      pointed-to raw:")
                    AppendReportHexDump(sb, e.Peek, e.EntryPtr, "        ")
                End If
                sb.AppendLine()
            Next
        End If
        sb.AppendLine()
    End Sub

    ' Same 16-byte-per-line hex+ASCII layout the UI uses, with an optional
    ' leading indent so nested sections read cleanly in the report.
    Private Shared Sub AppendReportHexDump(sb As StringBuilder, bytes As Byte(), baseVa As ULong, indent As String)
        If bytes Is Nothing OrElse bytes.Length = 0 Then Return
        Dim i As Integer = 0
        While i < bytes.Length
            Dim rowLen = Math.Min(16, bytes.Length - i)
            sb.Append(indent)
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

    ' Auto-typed walk: uses the selected row's Label to pick the right
    ' interpretation, stride, and decoder.  Unknown labels fall through to
    ' the generic "pointer, stride 8" walk so the user still gets something.
    Private Sub OpenTypedWalker()
        Dim g = CurrentGlobal()
        If g Is Nothing OrElse g.TargetVa = 0UL Then
            _lblStatus.Text = "Select a resolved row first."
            Return
        End If

        Dim interpretation As String = "pointer"
        Dim stride As Integer = 8
        Dim decoder As String = Nothing
        Dim container = RpcProcessWalker.ContainerKind.SimpleDict
        Dim rootVa As ULong = g.TargetVa

        Dim isWow64 = _lastAttachment IsNot Nothing AndAlso _lastAttachment.IsWow64

        Select Case g.Label
            Case "ProviderList"
                container = RpcProcessWalker.ContainerKind.SimpleDict
                interpretation = "embedded"
                ' x64: tagged record is {u64 Kind, u64 Payload} → stride 16.
                ' x86: {u32 Kind, u32 Payload} → stride 8.  The generic
                ' WalkSimpleDict auto-adjusts stride 8 → 4 on WOW64 (that's
                ' the PVOID width), but we want the RECORD stride here (8),
                ' not the pointer stride, so pass 8 explicitly and let it
                ' pass through as-is.  Since WalkSimpleDict only adjusts
                ' when stride = 8 for the natural PVOID-array case, and
                ' here 8 IS the record width on x86, we're fine.  On x64
                ' pass 16 — the record width there.
                stride = If(isWow64, 8, 16)
                decoder = RpcProcessWalker.DecoderKindProvider
            Case "AssociationDict"
                container = RpcProcessWalker.ContainerKind.SimpleDict
                interpretation = "pointer"
                stride = If(isWow64, 4, 8)   ' plain PVOID slot
                decoder = RpcProcessWalker.DecoderKindAssociation
            Case "ObjectTable"
                If g.DereferencedPtr = 0UL Then
                    _lblStatus.Text = "ObjectTable deref pointer is NULL — nothing to walk."
                    Return
                End If
                ' Container shape observed on x64:  LIST_ENTRY head (16) +
                ' 2 ULONGs (8) + bucket array starting at +0x18 — walk as
                ' HashDirectory.
                ' On WOW64 the observed struct is LIST_ENTRY head (8) + ULONG
                ' (4), then inline wide-string / config data rather than a
                ' bucket array.  Route as a plain LIST_ENTRY chain there —
                ' the head is typically self-referential (empty list), which
                ' the LIST_ENTRY walker reports honestly.  Keep the object
                ' decoder off for that path (there's no list to decode).
                If isWow64 Then
                    container = RpcProcessWalker.ContainerKind.ListEntry
                    decoder = Nothing
                    rootVa = g.DereferencedPtr
                Else
                    container = RpcProcessWalker.ContainerKind.HashDirectory
                    decoder = RpcProcessWalker.DecoderKindObject
                    rootVa = g.DereferencedPtr + &H18UL
                End If
            Case "ThreadListHead"
                ' The global IS the LIST_ENTRY head; walk directly.
                container = RpcProcessWalker.ContainerKind.ListEntry
                decoder = RpcProcessWalker.DecoderKindThread
                rootVa = g.TargetVa
            Case "AddressListLock"
                ' Leaf inspection — decode the RTL_CRITICAL_SECTION in place.
                container = RpcProcessWalker.ContainerKind.CriticalSection
                rootVa = g.TargetVa
            Case "AddressList"
                container = RpcProcessWalker.ContainerKind.SimpleDict
                interpretation = "pointer"
                stride = If(isWow64, 4, 8)   ' plain PVOID slot → RPC_ADDRESS*
                decoder = RpcProcessWalker.DecoderKindAddress
            Case "TransportTable"
                ' Fixed-size array of 16-byte transport-registration records
                ' {u32 ProtocolId, u32 Id2, PVOID Callback} — validated
                ' against real svchost PID 1356.  Not a SIMPLE_DICT.
                container = RpcProcessWalker.ContainerKind.FixedArray
                stride = 16
                decoder = RpcProcessWalker.DecoderKindTransport
                rootVa = g.TargetVa
            Case "FwRtIfDict"
                container = RpcProcessWalker.ContainerKind.SimpleDict
                interpretation = "embedded"
                stride = If(isWow64, 4, 8)
                decoder = RpcProcessWalker.DecoderKindFirewall
            Case "pFirewallTable"
                container = RpcProcessWalker.ContainerKind.SimpleDict
                interpretation = "pointer"
                stride = If(isWow64, 4, 8)
                decoder = RpcProcessWalker.DecoderKindFirewall
            Case "GlobalMgmtInterface"
                ' Embedded RPC_SERVER_INTERFACE struct — leaf inspection.
                container = RpcProcessWalker.ContainerKind.RpcServerInterface
                rootVa = g.TargetVa
            Case "AsyncCallsMade", "AsyncCallsReceived",
                 "AsyncPipeCallsMade", "AsyncPipeCallsReceived"
                ' Plain ULONG counters — leaf scalar read.
                container = RpcProcessWalker.ContainerKind.Scalar
                rootVa = g.TargetVa
            Case Else
                _lblStatus.Text = $"No typed decoder for {g.Label} — opening generic walker instead."
        End Select

        Dim f As New RpcDictViewerForm(_pid, g.Label, rootVa, interpretation, stride, decoder, container) With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Me.Left + 40, Me.Top + 40)
        }
        f.Show()
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' Attach elapsed-time ticker — status bar updates every 500ms while
    ' the initial attach runs, with escalating hints about the PDB
    ' download so the user knows a long wait is normal, not a hang.
    ' ─────────────────────────────────────────────────────────────────────
    Private Sub StartAttachTimer()
        _attachStartUtc = DateTime.UtcNow
        If _attachTimer Is Nothing Then
            _attachTimer = New Timer() With {.Interval = 500}
            AddHandler _attachTimer.Tick, AddressOf OnAttachTick
        End If
        _attachTimer.Start()
    End Sub

    Private Sub StopAttachTimer()
        If _attachTimer IsNot Nothing Then _attachTimer.Stop()
    End Sub

    Private Sub OnAttachTick(sender As Object, e As EventArgs)
        If Me.IsDisposed Then
            _attachTimer.Stop()
            Return
        End If
        Dim elapsed = (DateTime.UtcNow - _attachStartUtc).TotalSeconds
        Dim msg As String
        If elapsed < 3.0 Then
            msg = $"Working on PID {_pid}…  ({elapsed:0.0}s)"
        ElseIf elapsed < 10.0 Then
            msg = $"Working on PID {_pid}…  ({elapsed:0.0}s)  resolving rpcrt4 symbols"
        ElseIf elapsed < 45.0 Then
            msg = $"Working on PID {_pid}…  ({elapsed:0.0}s)  likely downloading rpcrt4.pdb from symsrv — 10–30s is normal on a cold cache"
        Else
            msg = $"Working on PID {_pid}…  ({elapsed:0.0}s)  taking unusually long — check the log pane for symsrv errors, or close and retry"
        End If
        _lblStatus.Text = msg
    End Sub

    Protected Overrides Sub Dispose(disposing As Boolean)
        If disposing AndAlso _attachTimer IsNot Nothing Then
            _attachTimer.Stop()
            _attachTimer.Dispose()
            _attachTimer = Nothing
        End If
        MyBase.Dispose(disposing)
    End Sub

End Class
