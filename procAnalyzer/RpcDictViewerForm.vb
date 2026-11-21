Option Strict Off
Option Infer On

Imports System.Text
Imports System.Threading.Tasks
Imports ScintillaNET

' Phase-2b: SIMPLE_DICT walker for one root pointer in one target process.
' Opened from RpcProcessViewerForm's "Walk selected …" toolbar buttons with:
'
'   pid           — target PID
'   label         — friendly name of the global (drives log headings)
'   rootVa        — global's target-space VA
'   interpretation — "pointer" or "embedded" (see WalkSimpleDict)
'   entryStride   — bytes per array slot; 8 for classic PVOID-array dicts,
'                   16 for tagged records (ProviderList), etc.
'   decoderKind   — Nothing for generic walk; otherwise a
'                   RpcProcessWalker.DecoderKind* constant that dispatches
'                   to a typed decoder (populates Kind / TypedSummary /
'                   TypedDetails on each entry).
'
' Layout:
'   toolbar → header (dict metadata) → entries grid → hex/typed pane →
'   walker-log pane → status
'
' Log and hex/typed panes are Scintilla via CodeEditor.CreateLogView() for
' virtualised rendering and consistent monospace styling.
Public Class RpcDictViewerForm
    Inherits Form

    Private ReadOnly _pid As Integer
    Private ReadOnly _label As String
    Private ReadOnly _rootVa As ULong
    Private ReadOnly _interpretation As String
    Private ReadOnly _entryStride As Integer
    Private ReadOnly _decoderKind As String
    Private ReadOnly _containerKind As RpcProcessWalker.ContainerKind

    Private ReadOnly _txtHeader As TextBox
    Private ReadOnly _entriesGrid As DataGridView
    Private ReadOnly _hexPane As Scintilla
    Private ReadOnly _logPane As Scintilla
    Private ReadOnly _btnRefresh As Button
    Private ReadOnly _lblStatus As Label

    Private _lastDict As RpcProcessWalker.SimpleDict

    ' Elapsed-time ticker so the status bar updates while the walker runs.
    ' First-attach walks against a cold PDB cache can take 10–30s because
    ' every unique callback / vtable VA fires a SymFromAddr lookup; without
    ' this feedback the form looks frozen.
    Private _elapsedTimer As Timer
    Private _walkStartUtc As DateTime

    Public Sub New(pid As Integer,
                   label As String,
                   rootVa As ULong,
                   interpretation As String,
                   Optional entryStride As Integer = 8,
                   Optional decoderKind As String = Nothing,
                   Optional containerKind As RpcProcessWalker.ContainerKind = RpcProcessWalker.ContainerKind.SimpleDict)
        _pid = pid
        _label = label
        _rootVa = rootVa
        _interpretation = interpretation
        _entryStride = entryStride
        _decoderKind = decoderKind
        _containerKind = containerKind

        Dim titleSuffix As String
        Select Case containerKind
            Case RpcProcessWalker.ContainerKind.ListEntry
                titleSuffix = $"LIST_ENTRY chain, decoder={If(decoderKind, "(none)")}"
            Case RpcProcessWalker.ContainerKind.HashDirectory
                titleSuffix = $"hash directory, decoder={If(decoderKind, "(none)")}"
            Case RpcProcessWalker.ContainerKind.CriticalSection
                titleSuffix = "RTL_CRITICAL_SECTION"
            Case RpcProcessWalker.ContainerKind.Scalar
                titleSuffix = "ULONG scalar"
            Case RpcProcessWalker.ContainerKind.RpcServerInterface
                titleSuffix = "RPC_SERVER_INTERFACE"
            Case RpcProcessWalker.ContainerKind.FixedArray
                titleSuffix = $"fixed array, stride={entryStride}, decoder={If(decoderKind, "(none)")}"
            Case Else
                titleSuffix = If(String.IsNullOrEmpty(decoderKind), interpretation, $"{interpretation}, decoder={decoderKind}, stride={entryStride}")
        End Select
        Me.Text = $"Container walker — PID {pid} · {label} · {titleSuffix}"
        Me.Size = New Size(1220, 800)
        Me.MinimumSize = New Size(820, 500)

        Dim tbl As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 1,
            .RowCount = 6,
            .Padding = New Padding(6)
        }
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))         ' toolbar
        tbl.RowStyles.Add(New RowStyle(SizeType.Absolute, 170.0!)) ' header (tall enough for sanity-failure banner)
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 40.0!))   ' entries grid
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 32.0!))   ' hex/typed pane
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 28.0!))   ' walker log pane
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
        _entriesGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colIdx", .HeaderText = "Idx", .Width = 50})
        _entriesGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSlot", .HeaderText = "Slot VA", .Width = 170})
        _entriesGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colPtr", .HeaderText = "Entry Ptr", .Width = 170})
        _entriesGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colKind", .HeaderText = "Kind", .Width = 140})
        _entriesGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSummary", .HeaderText = "Typed Summary / Notes", .Width = 420})
        _entriesGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colStatus", .HeaderText = "Status", .Width = 160})
        tbl.Controls.Add(_entriesGrid, 0, 2)

        ' ── Hex + typed pane for the selected entry ────────────────────
        _hexPane = CodeEditor.CreateLogView()
        tbl.Controls.Add(_hexPane, 0, 3)
        CodeEditor.SetText(_hexPane, "Select an entry to see its slot bytes, pointed-to payload, and decoded typed fields (if a decoder ran).")

        ' ── Walker log pane ────────────────────────────────────────────
        _logPane = CodeEditor.CreateLogView()
        tbl.Controls.Add(_logPane, 0, 4)

        ' ── Status ─────────────────────────────────────────────────────
        _lblStatus = New Label() With {
            .Dock = DockStyle.Fill,
            .AutoEllipsis = True,
            .Text = "Ready.",
            .TextAlign = ContentAlignment.MiddleLeft,
            .Margin = New Padding(0, 4, 0, 0)
        }
        tbl.Controls.Add(_lblStatus, 0, 5)

        ' ── Wiring ─────────────────────────────────────────────────────
        AddHandler _btnRefresh.Click, Sub(s, e) RunWalk()
        AddHandler _entriesGrid.SelectionChanged, Sub(s, e) RenderHexForSelectedEntry()
        AddHandler Me.Shown, Sub(s, e) RunWalk()
    End Sub

    Private Async Sub RunWalk()
        _btnRefresh.Enabled = False
        _entriesGrid.Rows.Clear()
        CodeEditor.SetText(_hexPane, "")
        CodeEditor.ClearLog(_logPane)
        _txtHeader.Text = $"Walking {_label} at 0x{_rootVa:X16} ({_interpretation}, stride={_entryStride}, decoder={If(_decoderKind, "(none)")})…"
        _lblStatus.Text = "Walking…"
        StartElapsedTimer()

        ' Live log action: marshal each walker-emitted line to the UI
        ' thread and append to the log pane as it happens.  Without this
        ' the log is silent until the walk returns — on cold-PDB walks
        ' that's 10+ seconds of apparent lockup.
        Dim log As Action(Of String) = Sub(msg)
                                           Try
                                               If Me.IsDisposed OrElse Not Me.IsHandleCreated Then Return
                                               Me.BeginInvoke(Sub()
                                                                  If Me.IsDisposed Then Return
                                                                  CodeEditor.AppendLog(_logPane, msg & Environment.NewLine)
                                                              End Sub)
                                           Catch
                                               ' Form torn down mid-walk — swallow; the Task.Run keeps going
                                               ' but there's nothing to render into.
                                           End Try
                                       End Sub

        Dim dict As RpcProcessWalker.SimpleDict = Nothing
        Try
            dict = Await Task.Run(Function() RpcProcessWalker.WalkContainer(
                _pid, _containerKind, _rootVa, _interpretation, _entryStride, _decoderKind, 256, log))
        Catch ex As Exception
            StopElapsedTimer()
            _txtHeader.Text = $"WalkSimpleDict threw: {ex.GetType().Name}: {ex.Message}"
            _lblStatus.Text = "Walk failed."
            _btnRefresh.Enabled = True
            Return
        End Try

        StopElapsedTimer()
        _lastDict = dict
        RenderHeader(dict)
        RenderEntries(dict)
        _btnRefresh.Enabled = True

        Dim elapsed = (DateTime.UtcNow - _walkStartUtc).TotalSeconds
        ' Prefer the container-kind-aware Verdict for the status line —
        ' the old SIMPLE_DICT-shaped "{Entries.Count} of {Used} slots"
        ' template produced nonsense for HashDirectory / LIST_ENTRY /
        ' FixedArray walks where those three numbers mean different things.
        If Not String.IsNullOrEmpty(dict.Verdict) Then
            _lblStatus.Text = $"{dict.Verdict}  ·  took {elapsed:0.0}s"
        ElseIf dict.ReadError IsNot Nothing Then
            _lblStatus.Text = $"Read failure: {dict.ReadError}  ·  took {elapsed:0.0}s"
        ElseIf Not dict.LooksSane Then
            _lblStatus.Text = $"Not a {dict.Kind}: {dict.SanityNote}  ·  took {elapsed:0.0}s"
        Else
            _lblStatus.Text = $"Walk complete.  Took {elapsed:0.0}s."
        End If

        If _entriesGrid.Rows.Count > 0 Then
            _entriesGrid.CurrentCell = _entriesGrid.Rows(0).Cells(0)
        End If
        ' Always render the hex pane — the no-selection branch inside this
        ' method falls back to showing the SourcePeek + sanity banner, so
        ' empty-grid walks (NULL deref, "not a SIMPLE_DICT" sanity fail)
        ' get the raw-hex view the top banner promises.
        RenderHexForSelectedEntry()
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' Elapsed-time ticker — updates the status bar every 500ms so the user
    ' can see the walker is still working, with escalating hints about
    ' symbol downloads once the wait crosses noticeable thresholds.
    ' ─────────────────────────────────────────────────────────────────────
    Private Sub StartElapsedTimer()
        _walkStartUtc = DateTime.UtcNow
        If _elapsedTimer Is Nothing Then
            _elapsedTimer = New Timer() With {.Interval = 500}
            AddHandler _elapsedTimer.Tick, AddressOf OnElapsedTick
        End If
        _elapsedTimer.Start()
    End Sub

    Private Sub StopElapsedTimer()
        If _elapsedTimer IsNot Nothing Then _elapsedTimer.Stop()
    End Sub

    Private Sub OnElapsedTick(sender As Object, e As EventArgs)
        If Me.IsDisposed Then
            _elapsedTimer.Stop()
            Return
        End If
        Dim elapsed = (DateTime.UtcNow - _walkStartUtc).TotalSeconds
        Dim msg As String
        If elapsed < 3.0 Then
            msg = $"Walking…  ({elapsed:0.0}s)"
        ElseIf elapsed < 10.0 Then
            msg = $"Walking…  ({elapsed:0.0}s)  symbol lookups may be slow on a cold PDB cache"
        ElseIf elapsed < 30.0 Then
            msg = $"Walking…  ({elapsed:0.0}s)  likely downloading rpcrt4.pdb from symsrv — first attach can take 10–30s"
        Else
            msg = $"Walking…  ({elapsed:0.0}s)  taking unusually long; check the log pane for the last line, or close this window to abort"
        End If
        _lblStatus.Text = msg
    End Sub

    Protected Overrides Sub Dispose(disposing As Boolean)
        If disposing AndAlso _elapsedTimer IsNot Nothing Then
            _elapsedTimer.Stop()
            _elapsedTimer.Dispose()
            _elapsedTimer = Nothing
        End If
        MyBase.Dispose(disposing)
    End Sub

    Private Sub RenderHeader(dict As RpcProcessWalker.SimpleDict)
        Dim sb As New StringBuilder()

        ' Distinguish "empty container" (LooksSane = True, Entries = 0 — e.g.
        ' a LIST_ENTRY whose Flink loops back to itself) from "not a container
        ' of this kind at all" (LooksSane = False).  The first is a valid
        ' answer; the second means we picked the wrong container kind and
        ' every field below the banner is meaningless.  Promote the second
        ' case to the very top so it can't be misread as valid metadata.
        If Not dict.LooksSane Then
            ' Flowing text (no box-draw chars / hard line breaks) so the
            ' TextBox's WordWrap can reflow to whatever width the header
            ' row currently has.  Keep the ** NOT A X ** headline on its
            ' own line so it stays visually prominent; the explanation
            ' wraps freely below it.
            sb.AppendLine($"⚠  ** NOT A {dict.Kind.ToString().ToUpperInvariant()} **   (sanity check FAILED)")
            sb.AppendLine("Kind label below is only the requested interpretation.  The fields it derives (Array/Size/Used, Flink, etc.) come from bytes that do NOT match this container's shape — treat them as raw memory.  See raw hex below to identify the actual container type.")
        End If

        sb.AppendLine($"Root VA:        0x{_rootVa:X16}   (container: {dict.Kind}{If(dict.LooksSane, "", " [ASSUMED — sanity FAILED]")}, decoder: {If(_decoderKind, "(none)")})")
        If Not String.IsNullOrEmpty(dict.Verdict) Then
            sb.AppendLine($"VERDICT:        {dict.Verdict}")
        End If
        sb.AppendLine($"Struct at:      0x{dict.SourceVa:X16}")
        Select Case dict.Kind
            Case RpcProcessWalker.ContainerKind.SimpleDict
                sb.AppendLine($"Array = 0x{dict.ArrayPtr:X16}   Size = {dict.Size:N0}   Used = {dict.Used:N0}   SizeIncrement = {dict.SizeIncrement}")
            Case RpcProcessWalker.ContainerKind.ListEntry
                sb.AppendLine($"First entry (Flink) = 0x{dict.ArrayPtr:X16}   Walked = {dict.Used:N0}")
            Case RpcProcessWalker.ContainerKind.HashDirectory
                sb.AppendLine($"Empty-bucket sentinel = 0x{dict.ArrayPtr:X16}   Buckets scanned = {dict.Size:N0}   Non-empty buckets = {dict.Used:N0}")
            Case RpcProcessWalker.ContainerKind.CriticalSection
                sb.AppendLine("(leaf: RTL_CRITICAL_SECTION — see entry below for decoded fields)")
            Case RpcProcessWalker.ContainerKind.Scalar
                sb.AppendLine("(leaf: ULONG scalar — see entry below for u32/u64 values)")
            Case RpcProcessWalker.ContainerKind.RpcServerInterface
                sb.AppendLine("(leaf: RPC_SERVER_INTERFACE — see entry below for decoded fields)")
            Case RpcProcessWalker.ContainerKind.FixedArray
                sb.AppendLine($"Fixed array @ 0x{dict.SourceVa:X16}   Records read = {dict.Used:N0}   Stride = {dict.SizeIncrement} bytes")
        End Select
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
        ' Defensive: when the Shown event races with form disposal (e.g.
        ' the operator closes the window before the walk's Task.Run
        ' completes), the DataGridView can end up with Columns.Count = 0.
        ' Rebuilding the schema here is cheaper than crashing on
        ' Rows.Add's "No row can be added…" exception.
        If _entriesGrid.IsDisposed Then Return
        If _entriesGrid.Columns.Count = 0 Then
            _entriesGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colIdx", .HeaderText = "Idx", .Width = 50})
            _entriesGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSlot", .HeaderText = "Slot VA", .Width = 170})
            _entriesGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colPtr", .HeaderText = "Entry Ptr", .Width = 170})
            _entriesGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colKind", .HeaderText = "Kind", .Width = 140})
            _entriesGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSummary", .HeaderText = "Typed Summary / Notes", .Width = 420})
            _entriesGrid.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colStatus", .HeaderText = "Status", .Width = 160})
            AppUtils.Log("RpcDictViewer", "RenderEntries: grid had 0 columns; rebuilt schema")
        End If
        _entriesGrid.Rows.Clear()
        If dict.Entries Is Nothing Then Return
        For Each e In dict.Entries
            Dim summary As String = e.TypedSummary
            If e.TypedNotes IsNot Nothing AndAlso e.TypedNotes.Count > 0 Then
                Dim noteText = String.Join(" | ", e.TypedNotes)
                summary = If(String.IsNullOrEmpty(summary), $"[{noteText}]", $"{summary}  [{noteText}]")
            End If
            Dim status = If(e.ReadError, If(e.EntryPtr = 0UL, "(null slot)", "ok"))
            Dim idx = _entriesGrid.Rows.Add(
                e.Index,
                $"0x{e.SlotVa:X16}",
                $"0x{e.EntryPtr:X16}",
                e.Kind,
                summary,
                status)
            _entriesGrid.Rows(idx).Tag = e
        Next
    End Sub

    Private Sub RenderHexForSelectedEntry()
        ' If there are no entries at all — usually because the SIMPLE_DICT
        ' sanity check refused the struct, or Used = 0 — fall back to
        ' showing the raw 128-byte peek at the dict struct VA.  Otherwise
        ' the pane is just empty white space and the operator has nothing
        ' to look at.
        If _entriesGrid.CurrentRow Is Nothing Then
            If _lastDict IsNot Nothing AndAlso _lastDict.SourcePeek IsNot Nothing Then
                Dim sb2 As New StringBuilder()
                sb2.AppendLine($"── struct @ 0x{_lastDict.SourceVa:X16} (raw, {_lastDict.SourcePeek.Length} bytes) ──")
                If Not _lastDict.LooksSane Then
                    sb2.AppendLine("(SIMPLE_DICT sanity check failed — showing raw bytes so you can identify the actual container type)")
                End If
                AppendHexDump(sb2, _lastDict.SourcePeek, _lastDict.SourceVa)
                CodeEditor.SetText(_hexPane, sb2.ToString())
            Else
                CodeEditor.SetText(_hexPane, "")
            End If
            Return
        End If

        Dim e = TryCast(_entriesGrid.CurrentRow.Tag, RpcProcessWalker.SimpleDictEntry)
        If e Is Nothing Then Return

        Dim sb As New StringBuilder()

        ' Typed decode section first — most useful when a decoder ran.
        If Not String.IsNullOrEmpty(e.Kind) Then
            sb.AppendLine($"── typed decode ({e.Kind}) ──")
            If Not String.IsNullOrEmpty(e.TypedSummary) Then
                sb.AppendLine($"summary: {e.TypedSummary}")
            End If
            For Each kv In e.TypedDetails
                sb.AppendLine($"  {kv.Name,-24} {kv.Value}")
            Next
            If e.TypedNotes IsNot Nothing AndAlso e.TypedNotes.Count > 0 Then
                sb.AppendLine("  notes:")
                For Each n In e.TypedNotes
                    sb.AppendLine($"    - {n}")
                Next
            End If
            sb.AppendLine()
        End If

        ' Raw slot bytes — always shown.
        sb.AppendLine($"── slot #{e.Index} @ 0x{e.SlotVa:X16} (raw, {If(e.SlotPeek Is Nothing, 0, e.SlotPeek.Length)} bytes) ──")
        If e.SlotPeek IsNot Nothing Then
            AppendHexDump(sb, e.SlotPeek, e.SlotVa)
        Else
            sb.AppendLine("(no data at slot VA)")
        End If
        sb.AppendLine()

        ' Pointed-to view — only when the first 8 bytes look like a real VA.
        sb.AppendLine($"── *(PVOID*)slot = 0x{e.EntryPtr:X16} (pointed-to) ──")
        If e.Peek IsNot Nothing Then
            AppendHexDump(sb, e.Peek, e.EntryPtr)
        ElseIf e.EntryPtr = 0UL Then
            sb.AppendLine("(null pointer in this slot)")
        ElseIf e.ReadError IsNot Nothing Then
            sb.AppendLine($"read error: {e.ReadError}")
        Else
            sb.AppendLine("(not a plausible user-space VA — probably a tag / small integer, not a pointer)")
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
