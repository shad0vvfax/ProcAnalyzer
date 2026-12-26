Option Strict On
Option Infer On
Imports System.Text
Imports System.Threading.Tasks

' Shared utility helpers used across all modules.
' No Windows API dependencies — safe to call from any context.
Public Module AppUtils

    Private _globalLogger As Action(Of String) = Nothing

    ' Set once (from Form1)
    Public Sub SetGlobalLogger(logger As Action(Of String))
        _globalLogger = logger
    End Sub

    ' ── Log line convention ───────────────────────────────────────────────────
    ' Every log line SHOULD start with a "[Source] " tag identifying the feature
    ' or module producing it (e.g. [YARA], [Compile], [PE], [ManualMap], [ETW]).
    ' Use the Log(source, msg) / DebugLog(source, msg, callback) overloads to
    ' get this formatting for free — do not hand-prefix "[Source] " in call
    ' sites, and do not include a trailing space after the source name.
    '
    ' The single-arg overloads (Log(msg) / DebugLog(msg, callback)) remain for
    ' backwards compatibility and for lines that are already fully formatted
    ' (typically re-emitting text that came from another source with its own
    ' tag, e.g. child-process stdout). Prefer the two-arg form for anything new.

    ' Safe global logging (UI-thread aware)
    Public Sub Log(msg As String)

        If _globalLogger Is Nothing Then Return

        Try
            Dim target = _globalLogger.Target
            If TypeOf target Is Control Then
                Dim ctrl = DirectCast(target, Control)

                If ctrl.InvokeRequired Then
                    ctrl.Invoke(Sub() _globalLogger(msg))
                Else
                    _globalLogger(msg)
                End If
            Else
                _globalLogger(msg)
            End If

        Catch ex As Exception
            Debug.WriteLine($"Log error: {ex.Message}")
        End Try
    End Sub

    ' Preferred overload — prefixes msg with "[source] " so every line in the
    ' UI log identifies which feature emitted it.
    Public Sub Log(source As String, msg As String)
        Log(FormatSourceLine(source, msg))
    End Sub

    ' Passes a log message to the caller-supplied callback, if any.
    ' All modules that accept an Optional debugAction As Action(Of String)
    ' delegate to this instead of each having their own identical stub.
    Public Sub DebugLog(msg As String, callback As Action(Of String))
        callback?.Invoke(msg)
    End Sub

    ' Preferred overload — prefixes msg with "[source] " (see Log(source, msg)).
    Public Sub DebugLog(source As String, msg As String, callback As Action(Of String))
        callback?.Invoke(FormatSourceLine(source, msg))
    End Sub

    ' Builds a canonical "[Source] message" line. Kept private so callers can't
    ' drift from the format; use the Log/DebugLog overloads above instead.
    Private Function FormatSourceLine(source As String, msg As String) As String
        If String.IsNullOrEmpty(source) Then Return If(msg, "")
        Return "[" & source & "] " & If(msg, "")
    End Function

    ' ── Ring-buffer policy ───────────────────────────────────────────────────
    ' Shared memory budgets for in-memory event rings. Each form that backs a
    ' VirtualMode DGV with a sliding window of events should size its cap from
    ' one of these budgets via CapFromBudget(budget, approxBytesPerRow).
    '
    ' Two categories:
    '   * LiveRingBudgetBytes    — live-scrollback views where the authoritative
    '     record lives elsewhere (file on disk, re-queryable source). The in-
    '     memory ring is a preview; deeper history is cheap to recover.
    '   * ForensicRingBudgetBytes — capture tools where the in-memory ring IS
    '     the record. Depth matters because the user scrubs back through it to
    '     find what happened.
    '
    ' Values default to 16 MB live / 64 MB forensic — picked to be invisible on
    ' a modern dev box (16+ GB RAM) while bounding worst-case growth hard
    ' enough that close-dispose on a VirtualMode DGV stays snappy.  Users can
    ' override via live_ring_budget_mb / forensic_ring_budget_mb in settings.json
    ' (clamped to [4, 1024] MB in AppSettings).  Changes take effect at next
    ' form open — the per-form Shared ReadOnly caps evaluate once at type init,
    ' so already-open forms keep their current cap for their lifetime.
    Public ReadOnly Property LiveRingBudgetBytes As Long
        Get
            Return AppSettings.LiveRingBudgetBytes
        End Get
    End Property

    Public ReadOnly Property ForensicRingBudgetBytes As Long
        Get
            Return AppSettings.ForensicRingBudgetBytes
        End Get
    End Property

    ' Returns the row cap that fits `budgetBytes` given an estimate of how
    ' many bytes each row occupies (row struct + its referenced string/byte
    ' payloads).  Defensive against degenerate inputs so callers don't need
    ' their own clamps.
    Public Function CapFromBudget(budgetBytes As Long, approxBytesPerRow As Integer) As Integer
        If approxBytesPerRow <= 0 Then Return 1
        If budgetBytes <= 0 Then Return 1
        Dim n As Long = budgetBytes \ CLng(approxBytesPerRow)
        If n < 1L Then Return 1
        If n > CLng(Integer.MaxValue) Then Return Integer.MaxValue
        Return CInt(n)
    End Function

    ' Shared status-line suffix for ring-backed VirtualMode grids.  Returns
    ' one of:
    '   ""                                     (ring below warning threshold)
    '   "  ⚠ ring 85% full"                    (ring at 80–99% — fills soon)
    '   "  ⚠ ring wrapped — 12,345 dropped"    (ring has lapped, oldest lost)
    '
    ' totalEverAppended is the ever-incrementing count of events the form
    ' has added to the ring; currentCount is the ring's current Count (which
    ' stops growing once it hits capacity); capacity is the ring's cap.
    ' The suffix starts with two spaces so callers can concatenate it
    ' verbatim after their own status text without worrying about spacing.
    '
    ' Use the empty-string case to detect "quiet": callers that want to
    ' avoid displaying a trailing suffix at all can skip the concat.
    Public Function FormatRingFill(totalEverAppended As Long,
                                    currentCount As Integer,
                                    capacity As Integer) As String
        If capacity <= 0 OrElse currentCount <= 0 Then Return ""
        If totalEverAppended > CLng(capacity) Then
            Dim dropped As Long = totalEverAppended - CLng(capacity)
            Return $"  ⚠ ring wrapped — {dropped:N0} dropped"
        End If
        Dim pct As Integer = CInt(CLng(currentCount) * 100L \ CLng(capacity))
        If pct >= 80 Then
            Return $"  ⚠ ring {pct}% full"
        End If
        Return ""
    End Function

    ' Converts a byte array to space-separated uppercase hex (e.g. "4D 5A 90").
    ' Used by InjectDLL (disassembly display) and HexFileProvider (plain hex column).
    Public Function BytesToHex(data As Byte()) As String
        If data Is Nothing OrElse data.Length = 0 Then Return String.Empty

        Dim sb As New StringBuilder(data.Length * 3)
        For i As Integer = 0 To data.Length - 1
            If i > 0 Then sb.Append(" "c)
            sb.Append(data(i).ToString("X2"))
        Next
        Return sb.ToString()
    End Function

    ' Converts a byte array to a printable ASCII string, replacing non-printable
    ' bytes with a configurable placeholder character (default ".").
    ' Pass placeholder:=" "c to get the space-padded variant used by PeInspector.
    ' An optional maxLen cap lets callers avoid scanning an entire large file buffer.
    Public Function BytesToAscii(data As Byte(),
                                 Optional maxLen As Integer = Integer.MaxValue,
                                 Optional placeholder As Char = "."c) As String
        If data Is Nothing OrElse data.Length = 0 Then Return String.Empty

        Dim take As Integer = Math.Min(data.Length, maxLen)
        Dim sb As New StringBuilder(take)
        For i As Integer = 0 To take - 1
            Dim b = data(i)
            sb.Append(If(b >= 32 AndAlso b <= 126, ChrW(b), placeholder))
        Next
        Return sb.ToString()
    End Function

    ' ── DGV → JSON ────────────────────────────────────────────────────────────
    ' Exports a DataGridView to a JSON file as an array of objects.
    ' One single pass over the rows — no pre-scan for column widths.
    ' Uses a 256 KB write buffer to minimise flush overhead on large grids.
    '
    ' Output shape:
    '   { "exported": "2026-06-13T...", "columns": ["RVA","Bytes",...],
    '     "rows": [ {"RVA":"0x1000","Bytes":"CC",...}, ... ] }
    Public Function ExportDgvToJsonFile(
        filePath As String,
        dgv As DataGridView,
        Optional windowTitle As String = ""
    ) As Boolean

        Try
            If dgv.Columns.Count = 0 Then Return False

            Dim visibleCols = dgv.Columns.
                              Cast(Of DataGridViewColumn)().
                              Where(Function(c) c.Visible).
                              OrderBy(Function(c) c.DisplayIndex).
                              ToList()

            If visibleCols.Count = 0 Then Return False

            ' 256 KB write buffer — drastically reduces flush calls on 185k-row grids
            Const BufSize As Integer = 256 * 1024
            Using writer As New IO.StreamWriter(filePath, False, Text.Encoding.UTF8, BufSize)

                writer.Write("{""exported"":""")
                writer.Write(DateTime.Now.ToString("o"))
                writer.Write(""",""source"":")
                writer.Write(JsonString(windowTitle))
                writer.Write(",""columns"":[")

                For i = 0 To visibleCols.Count - 1
                    If i > 0 Then writer.Write(",")
                    writer.Write(JsonString(visibleCols(i).HeaderText))
                Next

                writer.WriteLine("],""rows"":[")

                Dim firstRow As Boolean = True
                For Each row As DataGridViewRow In dgv.Rows
                    If row.IsNewRow Then Continue For
                    ' Match what the operator can actually see: filters
                    ' toggled from a context menu (SEH's "hide CoreCLR
                    ' JIT stubs", System Pipes' "show only PID N", etc.)
                    ' mark rows Visible=False; exporting them anyway
                    ' surprises the user because the file no longer
                    ' matches the on-screen state or the title-bar count.
                    If Not row.Visible Then Continue For

                    If Not firstRow Then writer.WriteLine(",")
                    firstRow = False

                    writer.Write("{")
                    For i = 0 To visibleCols.Count - 1
                        If i > 0 Then writer.Write(",")
                        Dim header = JsonString(visibleCols(i).HeaderText)
                        Dim raw = row.Cells(visibleCols(i).Index).FormattedValue
                        Dim value = If(raw Is Nothing OrElse raw Is DBNull.Value, "", raw.ToString())
                        writer.Write(header)
                        writer.Write(":")
                        writer.Write(JsonString(value))
                    Next
                    writer.Write("}")
                Next

                writer.WriteLine()
                writer.Write("]}")
            End Using

            Return True

        Catch ex As Exception
            Log($"ExportDgvToJsonFile failed writing '{filePath}': {ex.Message}")
            Debug.WriteLine(ex.ToString())
            Return False
        End Try

    End Function

    ' ── Call graph → JSON ─────────────────────────────────────────────────────
    ' Exports a ModuleCallGraph directly from its data model, bypassing the
    ' TreeView control entirely.  This is necessary because the TreeView uses
    ' lazy loading — unexpanded nodes only hold a "(loading...)" placeholder,
    ' so reading node.Nodes from the control gives incomplete data.
    '
    ' Output shape:
    '   { "exported": "...", "roots": [rva, ...],
    '     "nodes": { "0x1234": { "name":"sub_1234",
    '                            "internalCallees":["0x5678",...],
    '                            "externalCallees":["kernel32!CreateFile",...] }, ... } }
    '
    ' Stub nodes — those that were referenced from another node's
    ' internalCallees but never analyzed before BuildModuleCallGraph hit its
    ' maxNodes cap — carry a "truncated":true marker and empty callee arrays,
    ' so a downstream tool can tell "unknown callees, stopped here" apart
    ' from "known function with no callees".
    Public Function ExportCallGraphToJsonFile(
        filePath As String,
        graph As PeInspector.ModuleCallGraph,
        Optional windowTitle As String = ""
    ) As Boolean

        Try
            If graph Is Nothing OrElse graph.Nodes Is Nothing OrElse graph.Nodes.Count = 0 Then
                Return False
            End If

            ' BuildModuleCallGraph is BFS-capped by maxNodes. When the cap
            ' trips, items still in the pending queue never get their own
            ' graph.Nodes[rva] entry — but their RVAs are already sitting in
            ' some already-processed node's InternalCallees (that's how they
            ' were discovered). The TreeView papers over this at expand time
            ' by falling back to "sub_<rva>" text, but a JSON export that
            ' only wrote graph.Nodes would emit dangling internalCallees
            ' references with no corresponding nodes[...] entry. Collect
            ' every referenced-but-unprocessed RVA up front so we can emit a
            ' stub entry per one and the output stays self-contained.
            Dim stubRvas As New SortedSet(Of ULong)()
            For Each kvp In graph.Nodes
                For Each calleeRva In kvp.Value.InternalCallees
                    If Not graph.Nodes.ContainsKey(calleeRva) Then
                        stubRvas.Add(calleeRva)
                    End If
                Next
            Next

            Const BufSize As Integer = 256 * 1024
            Using writer As New IO.StreamWriter(filePath, False, Text.Encoding.UTF8, BufSize)

                writer.Write("{""exported"":""")
                writer.Write(DateTime.Now.ToString("o"))
                writer.Write(""",""source"":")
                writer.Write(JsonString(windowTitle))
                writer.WriteLine(",")

                ' ── roots array ───────────────────────────────────────────────
                writer.Write("""roots"":[")
                Dim firstRoot As Boolean = True
                For Each rva In graph.RootFunctions.OrderBy(Function(r) r)
                    If Not firstRoot Then writer.Write(",")
                    firstRoot = False
                    writer.Write(JsonString($"0x{rva:X}"))
                Next
                writer.WriteLine("],")

                ' ── nodes object ──────────────────────────────────────────────
                writer.WriteLine("""nodes"":{")

                Dim firstNode As Boolean = True
                For Each kvp In graph.Nodes.OrderBy(Function(k) k.Key)
                    Dim rva As ULong = kvp.Key
                    Dim node As PeInspector.CallGraphNodeEx = kvp.Value

                    If Not firstNode Then writer.WriteLine(",")
                    firstNode = False

                    writer.Write("  ")
                    writer.Write(JsonString($"0x{rva:X}"))
                    writer.WriteLine(":{")

                    writer.Write("    ""name"":")
                    writer.Write(JsonString(node.Name))
                    writer.WriteLine(",")

                    ' internal callees — already sorted by graph.Compact(), so
                    ' no LINQ pass needed.
                    writer.Write("    ""internalCallees"":[")
                    Dim firstInt As Boolean = True
                    For Each calleeRva In node.InternalCallees
                        If Not firstInt Then writer.Write(",")
                        firstInt = False
                        writer.Write(JsonString($"0x{calleeRva:X}"))
                    Next
                    writer.WriteLine("],")

                    ' external callees
                    writer.Write("    ""externalCallees"":[")
                    Dim firstExt As Boolean = True
                    For Each extName In node.ExternalCallees.OrderBy(Function(s) s)
                        If Not firstExt Then writer.Write(",")
                        firstExt = False
                        writer.Write(JsonString(extName))
                    Next
                    writer.Write("]")

                    writer.Write("  }")
                Next

                ' ── stub entries for referenced-but-unprocessed RVAs ──────────
                ' Emitted with "truncated":true so downstream consumers can
                ' tell "this entry exists because something pointed at it"
                ' apart from "this entry was analyzed and has empty callees".
                For Each stubRva In stubRvas
                    If Not firstNode Then writer.WriteLine(",")
                    firstNode = False

                    writer.Write("  ")
                    writer.Write(JsonString($"0x{stubRva:X}"))
                    writer.WriteLine(":{")

                    writer.Write("    ""name"":")
                    writer.Write(JsonString($"sub_{stubRva:X}"))
                    writer.WriteLine(",")

                    writer.Write("    ""truncated"":true,")
                    writer.WriteLine()
                    writer.WriteLine("    ""internalCallees"":[],")
                    writer.Write("    ""externalCallees"":[]")

                    writer.Write("  }")
                Next

                writer.WriteLine()
                writer.Write("}}")

            End Using

            Log($"ExportCallGraphToJsonFile wrote {graph.Nodes.Count:N0} analyzed node(s) + {stubRvas.Count:N0} truncation stub(s) to '{filePath}'.")
            If stubRvas.Count > 0 Then
                Log($"ExportCallGraphToJsonFile: {stubRvas.Count:N0} callee RVA(s) were referenced but never analyzed (maxNodes cap during BuildModuleCallGraph). These are now in the JSON as ""truncated"":true stubs so no dangling references remain.")
            End If

            Return True

        Catch ex As Exception
            Log($"ExportCallGraphToJsonFile failed writing '{filePath}': {ex.Message}")
            Debug.WriteLine(ex.ToString())
            Return False
        End Try

    End Function

    ' Minimal JSON string escaper — handles the characters that appear in
    ' disassembly operands, function names, and call graph labels.
    Public Function JsonString(s As String) As String
        If s Is Nothing Then Return "null"
        If s.Length = 0 Then Return """"""

        Dim sb As New StringBuilder(s.Length + 4)
        sb.Append(""""c)
        For Each c As Char In s
            Select Case c
                Case """"c : sb.Append("\""")
                Case "\"c : sb.Append("\\")
                Case ChrW(8) : sb.Append("\b")
                Case ChrW(9) : sb.Append("\t")
                Case ChrW(10) : sb.Append("\n")
                Case ChrW(12) : sb.Append("\f")
                Case ChrW(13) : sb.Append("\r")
                Case Else
                    If AscW(c) < 32 Then
                        sb.Append($"\u{AscW(c):X4}")
                    Else
                        sb.Append(c)
                    End If
            End Select
        Next
        sb.Append(""""c)
        Return sb.ToString()
    End Function

    ' Signature a caller supplies when its DGV is in VirtualMode AND its
    ' row count is large enough that going through DataGridViewCell.Value
    ' would stall the UI (every read fires CellValueNeeded).  Returning
    ' Nothing or an empty string makes that (row, column) slot skip the
    ' match test — useful for separator rows or cells the caller doesn't
    ' want searched (e.g. the RVA column in the disassembler, which is
    ' derived rather than user-content).
    Public Delegate Function GridCellTextGetter(rowIndex As Integer, columnIndex As Integer) As String

    ' Which pass of the search this call represents.  New search prompts
    ' for a term and does a full scan; Next/Previous jump through the
    ' previously-cached match list without rescanning.
    Public Enum GridSearchStep
        NewSearch
        [Next]
        Previous
    End Enum

    ' Persistent search state the caller holds across invocations.  Store
    ' it as a form field (one per DGV) so Find Next can navigate the match
    ' list without re-prompting or rescanning.  IsSearching guards against
    ' re-entrance while a background scan is still running — pressing the
    ' search button twice in a row shouldn't spawn two concurrent scans
    ' over 47M rows.
    Public Class GridSearchState
        Public Term As String = ""
        Public MatchedRows As List(Of Integer)
        Public LastMatchIndex As Integer = -1
        Public IsSearching As Boolean = False
    End Class

    ' Modern replacement for the old FindInDgv — fixes the problems the
    ' original had and adds Find Next / Previous:
    '
    '  * VIRTUAL-MODE SAFE: a 47M-row DisassemblerForm sweep stops firing
    '    CellValueNeeded ~235 million times.  The caller supplies a
    '    cellGetter that reads straight from its own data structure
    '    (_instrs in the disassembler case).  Non-virtual grids skip
    '    the getter and read DGV cells directly as before.
    '
    '  * ROW-COUNTED MATCHES: a row with hits in three columns reports as
    '    one match, not three — the inner cell loop short-circuits on the
    '    first hit per row.
    '
    '  * BATCHED SELECTION: SelectionChanged fires once, not per matched
    '    row.  Thousands of matches no longer cascade event handlers.
    '
    '  * ASYNC WHEN SAFE: when a getter is supplied, the scan runs on
    '    Task.Run so the UI stays responsive.  Progress is logged every
    '    chunk.  Without a getter the scan stays on the UI thread
    '    (DataGridView collections are thread-affine) and a one-line
    '    warning is logged if the row count makes that choice costly.
    '
    '  * STATEFUL FIND NEXT: after a successful search the matched row
    '    indices stay in the GridSearchState the caller passes in.  The
    '    Next/Previous steps just advance LastMatchIndex and scroll;
    '    no rescan, no prompt.  F3 / Shift+F3 wire straight into these.
    Public Async Function FindInGridAsync(
        dgv As DataGridView,
        state As GridSearchState,
        stepKind As GridSearchStep,
        Optional cellGetter As GridCellTextGetter = Nothing,
        Optional sourceName As String = "Search"
    ) As Task
        If dgv Is Nothing OrElse state Is Nothing Then Return

        ' Navigation steps reuse the cached match list.
        If stepKind <> GridSearchStep.NewSearch Then
            If state.MatchedRows Is Nothing OrElse state.MatchedRows.Count = 0 Then
                Log(sourceName, "No active search — press the Search button first.")
                Return
            End If
            NavigateMatch(dgv, state, stepKind, sourceName)
            Return
        End If

        If state.IsSearching Then
            Log(sourceName, "A search is already in progress — wait for it to finish or close the view.")
            Return
        End If

        Dim raw As String = InputBox(
            "Enter search term (case-insensitive):",
            "Search",
            If(state.Term, ""))
        If String.IsNullOrEmpty(raw) Then Return

        Dim term As String = raw.Trim()
        If String.IsNullOrEmpty(term) Then Return

        state.Term = term
        state.MatchedRows = Nothing
        state.LastMatchIndex = -1
        state.IsSearching = True

        Dim rowCount As Integer = dgv.RowCount
        Dim colCount As Integer = dgv.ColumnCount

        Try
            Dim matches As List(Of Integer)

            If cellGetter IsNot Nothing Then
                Log(sourceName,
                    $"Searching for '{term}' across {rowCount:N0} rows (background)...")
                Dim progress As IProgress(Of String) =
                    New Progress(Of String)(Sub(s) Log(sourceName, s))
                matches = Await Task.Run(
                    Function() ScanWithGetter(rowCount, colCount, cellGetter, term, progress))
            Else
                ' DGV cells are thread-affine, so stay on the UI thread.
                ' On a huge virtual grid that routes through CellValueNeeded
                ' per cell — flag it so the caller knows to supply a getter.
                If dgv.VirtualMode AndAlso rowCount > 100000 Then
                    Log(sourceName,
                        $"Warning: scanning {rowCount:N0} virtual rows without a cellGetter — every cell read fires CellValueNeeded. This will stall the UI; supply a getter when wiring the search button next time.")
                Else
                    Log(sourceName,
                        $"Searching for '{term}' across {rowCount:N0} rows...")
                End If
                matches = ScanViaDgv(dgv, rowCount, colCount, term)
            End If

            state.MatchedRows = matches

            If matches.Count = 0 Then
                dgv.ClearSelection()
                Log(sourceName, $"No matches found for '{term}'.")
                Return
            End If

            ApplySelectionAndScroll(dgv, matches, matches(0))
            state.LastMatchIndex = 0
            Log(sourceName,
                $"Found {matches.Count:N0} matching row(s) for '{term}'. Showing match 1 of {matches.Count:N0} — press F3 for next, Shift+F3 for previous.")

        Catch ex As Exception
            Log(sourceName, $"Search error: {ex.Message}")
        Finally
            state.IsSearching = False
        End Try
    End Function

    ' Background-safe scan — the getter must read from caller-owned data
    ' that is safe to touch concurrently.  Chunks progress every ~1M rows
    ' so a very long scan tells the user something is happening without
    ' spamming the log on fast ones.
    Private Function ScanWithGetter(
        rowCount As Integer,
        columnCount As Integer,
        getter As GridCellTextGetter,
        term As String,
        progress As IProgress(Of String)
    ) As List(Of Integer)
        Dim matches As New List(Of Integer)()
        Const ReportEvery As Integer = &H100000  ' every ~1,048,576 rows
        For r As Integer = 0 To rowCount - 1
            For c As Integer = 0 To columnCount - 1
                Dim s As String = getter(r, c)
                If Not String.IsNullOrEmpty(s) AndAlso
                   s.IndexOf(term, StringComparison.OrdinalIgnoreCase) >= 0 Then
                    matches.Add(r)
                    Exit For
                End If
            Next
            If progress IsNot Nothing AndAlso (r And (ReportEvery - 1)) = ReportEvery - 1 Then
                progress.Report($"...scanned {r + 1:N0} / {rowCount:N0} rows, {matches.Count:N0} match(es) so far.")
            End If
        Next
        Return matches
    End Function

    ' UI-thread scan via DataGridView.Rows — covers the small non-virtual
    ' grids (MainAppForm's process list, DisplayForm's non-virtual tabs).
    ' Short-circuits on first hit per row; TryCast(cell.Value, String)
    ' avoids a round-trip ToString() when the value already is a string
    ' (the common case for text-box columns).
    Private Function ScanViaDgv(
        dgv As DataGridView,
        rowCount As Integer,
        columnCount As Integer,
        term As String
    ) As List(Of Integer)
        Dim matches As New List(Of Integer)()
        For r As Integer = 0 To rowCount - 1
            Dim row = dgv.Rows(r)
            For c As Integer = 0 To columnCount - 1
                Dim val = row.Cells(c).Value
                If val Is Nothing Then Continue For
                Dim s = TryCast(val, String)
                If s Is Nothing Then s = val.ToString()
                If s IsNot Nothing AndAlso
                   s.IndexOf(term, StringComparison.OrdinalIgnoreCase) >= 0 Then
                    matches.Add(r)
                    Exit For
                End If
            Next
        Next
        Return matches
    End Function

    ' Applies the match set as a single batch — SelectionChanged fires
    ' once instead of per row.  SuspendLayout/ResumeLayout matters most
    ' on dense grids where the row-header redraw per selection would
    ' otherwise be O(matches).  Scrolls so firstRow lands in the middle
    ' of the viewport rather than hugging the top edge.
    Private Sub ApplySelectionAndScroll(dgv As DataGridView,
                                         matches As List(Of Integer),
                                         scrollTo As Integer)
        dgv.SuspendLayout()
        Try
            dgv.ClearSelection()
            For Each r In matches
                If r >= 0 AndAlso r < dgv.RowCount Then
                    dgv.Rows(r).Selected = True
                End If
            Next
            Dim half As Integer = Math.Max(1, dgv.DisplayedRowCount(False) \ 2)
            Dim firstDisp As Integer = Math.Max(0, scrollTo - half)
            If firstDisp < dgv.RowCount Then
                dgv.FirstDisplayedScrollingRowIndex = firstDisp
            End If
        Finally
            dgv.ResumeLayout()
        End Try
    End Sub

    ' Advances the match pointer and scrolls to the selected row.
    ' Wraps at the ends with a log line so the user knows they've
    ' cycled rather than silently stopping.
    Private Sub NavigateMatch(dgv As DataGridView,
                              state As GridSearchState,
                              stepKind As GridSearchStep,
                              sourceName As String)
        Dim count As Integer = state.MatchedRows.Count
        Dim idx As Integer = state.LastMatchIndex
        If stepKind = GridSearchStep.Next Then
            idx += 1
            If idx >= count Then
                idx = 0
                Log(sourceName, $"Wrapped to match 1 of {count:N0}.")
            End If
        Else
            idx -= 1
            If idx < 0 Then
                idx = count - 1
                Log(sourceName, $"Wrapped to match {count:N0} of {count:N0}.")
            End If
        End If
        state.LastMatchIndex = idx
        Dim targetRow As Integer = state.MatchedRows(idx)
        Dim half As Integer = Math.Max(1, dgv.DisplayedRowCount(False) \ 2)
        Dim firstDisp As Integer = Math.Max(0, targetRow - half)
        If firstDisp < dgv.RowCount Then
            dgv.FirstDisplayedScrollingRowIndex = firstDisp
        End If
        If targetRow >= 0 AndAlso targetRow < dgv.RowCount Then
            dgv.CurrentCell = dgv.Rows(targetRow).Cells(Math.Min(0, dgv.ColumnCount - 1))
        End If
        Log(sourceName, $"Match {idx + 1} of {count:N0} for '{state.Term}'.")
    End Sub

    ' Convenience overload for the common "run a new search" call so
    ' button handlers stay one-liners.
    Public Function FindInDgv(dgv As DataGridView) As String
        ' Fire-and-forget wrapper preserved for the two remaining non-
        ' DisassemblerForm callers whose DGVs are small enough that the
        ' legacy per-cell path is fine. Those callers log their own
        ' result off the returned string; we return "" to keep the
        ' interface backwards-compatible while the real logging now
        ' flows through FindInGridAsync's progress + summary lines.
        Dim state As New GridSearchState()
        FindInGridAsync(dgv, state, GridSearchStep.NewSearch, sourceName:="Search").FireAndForget()
        Return ""
    End Function

    Public Sub EnableDoubleBuffering(dgv As DataGridView)
        Try
            Dim dgvType = GetType(DataGridView)
            Dim pi = dgvType.GetProperty(
            "DoubleBuffered",
            Reflection.BindingFlags.NonPublic Or Reflection.BindingFlags.Instance
        )
            pi.SetValue(dgv, True, Nothing)
        Catch
            ' ignore (safe fallback)
        End Try
    End Sub

End Module

' Fixed-capacity ring buffer used as the backing store for VirtualMode
' DataGridViews that show live event streams (network trace, API trace).
' Once Count reaches Capacity, Add overwrites the oldest slot.  Item(idx)
' returns rows in oldest-first display order — index 0 = oldest visible
' event, Count-1 = newest.  No internal locking: producers and readers
' must be on the same thread (the UI thread in current callers).
'
' Declared at file scope (not inside AppUtils) because a VB Module can't
' contain a generic class.
Public Class RingBuffer(Of T)
    Private ReadOnly _buf As T()
    Private ReadOnly _cap As Integer
    Private _writeIndex As Long

    Public Sub New(capacity As Integer)
        If capacity < 1 Then Throw New ArgumentOutOfRangeException(NameOf(capacity))
        _cap = capacity
        _buf = New T(capacity - 1) {}
    End Sub

    Public ReadOnly Property Capacity As Integer
        Get
            Return _cap
        End Get
    End Property

    Public ReadOnly Property Count As Integer
        Get
            Return CInt(Math.Min(_writeIndex, CLng(_cap)))
        End Get
    End Property

    Public ReadOnly Property TotalWritten As Long
        Get
            Return _writeIndex
        End Get
    End Property

    Public Sub Add(item As T)
        _buf(CInt(_writeIndex Mod CLng(_cap))) = item
        _writeIndex += 1
    End Sub

    Public Function Item(rowIndex As Integer) As T
        Dim c As Integer = Count
        If rowIndex < 0 OrElse rowIndex >= c Then Return Nothing
        Dim startAbs As Long = _writeIndex - CLng(c)
        Return _buf(CInt((startAbs + CLng(rowIndex)) Mod CLng(_cap)))
    End Function

    ' Mutate the slot at rowIndex in place. Used by ApiTraceForm's adjacent-
    ' duplicate collapse to increment the count on the most-recent slot
    ' rather than adding a new row. Silently no-ops if rowIndex is out of
    ' range — callers should check Count first.
    Public Sub Update(rowIndex As Integer, item As T)
        Dim c As Integer = Count
        If rowIndex < 0 OrElse rowIndex >= c Then Return
        Dim startAbs As Long = _writeIndex - CLng(c)
        _buf(CInt((startAbs + CLng(rowIndex)) Mod CLng(_cap))) = item
    End Sub

    Public Sub Clear()
        _writeIndex = 0
        Array.Clear(_buf, 0, _buf.Length)
    End Sub
End Class

Module TaskExtensions
    <System.Runtime.CompilerServices.Extension>
    Public Sub FireAndForget(task As Task)
        task.ContinueWith(Sub(t)
                              AppUtils.Log("Async", $"Unhandled error: {t.Exception?.GetBaseException().Message}")
                          End Sub, TaskContinuationOptions.OnlyOnFaulted)
    End Sub
End Module