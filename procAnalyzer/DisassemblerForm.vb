Public Class DisassemblerForm
    Implements IHeapReportable

    Private _instrs As List(Of PeInspector.DisassembledInstruction) = New List(Of PeInspector.DisassembledInstruction)()
    Private _title As String = ""

    ' Fast lookup for RVA -> row index (populated by PeInspector.BuildRvaIndex
    ' and consumed by CellDoubleClick to navigate to jump/call targets).  Uses
    ' two parallel sorted arrays instead of a Dictionary(Of ULong, Integer) —
    ' on a 47M-row sweep the dictionary alone cost ~1.4 GB; the arrays do the
    ' same job in ~565 MB.
    Private _rvaToRowIndex As PeInspector.RvaIndex =
        New PeInspector.RvaIndex(Array.Empty(Of ULong)(), Array.Empty(Of Integer)())

    ' Raw PE file bytes carried by the whole-section sweep so the Bytes column
    ' can format its hex display on demand instead of pre-materializing it (a
    ' 47M-row sweep otherwise paid ~2.5 GB in deduplicated hex strings alone).
    ' Nothing on small sweeps — those still populate DisassembledInstruction.Bytes
    ' inline, so CellValueNeeded falls back to it without touching this buffer.
    Private _fileBytes As Byte()

    ' Persistent search state for the disassembly grid.  Held per form instance
    ' so F3 / Shift+F3 can walk the match list without re-prompting.
    Private _dgvSearchState As New AppUtils.GridSearchState()

    Private isClosing As Boolean = False

    Private _graph As PeInspector.ModuleCallGraph

    ' Per-function instruction count, keyed by function RVA.  Built lazily on
    ' first tree populate so the LoadData path doesn't pay for it until the
    ' user actually opens the Call Graph view.  Calculated as "distance in
    ' row indices from this function's entry row to the next function's
    ' entry row" — an approximation (padding and inter-function junk get
    ' counted toward the preceding function), but close enough for the
    ' per-node label to tell "40-line wrapper" apart from "400-line init".
    ' Reset to Nothing in LoadData / OnFormClosed so successive loads of
    ' different binaries don't show stale counts.
    Private _funcInstructionCounts As Dictionary(Of ULong, Integer) = Nothing

    ' Pre-created bold font — reused in RowPrePaint to avoid GDI leaks
    Private _boldFont As Font = Nothing

    ' Tracks which panel is active so ResizeEnd can restore correctly
    ' True = call graph TreeView, False = disassembly DGV
    Private _showingCallGraph As Boolean = False

    Protected Overrides Sub OnFormClosing(e As FormClosingEventArgs)
        isClosing = True
        MyBase.OnFormClosing(e)
    End Sub

    ' Register with the central heap reporter as soon as the form is
    ' shown, and unregister on close so the registry never pins a dead
    ' window.  WeakReference backing in HeapReporter is belt-and-braces
    ' for a missed unregister; the symmetric Register/Unregister pair
    ' still matters so DumpAll iterates only live, user-visible forms.
    Private Sub DisassemblerForm_HeapRegister(sender As Object, e As EventArgs) _
            Handles MyBase.Load
        HeapReporter.Register(Me)
    End Sub

    Private Sub DisassemblerForm_HeapUnregister(sender As Object, e As FormClosedEventArgs) _
            Handles MyBase.FormClosed
        HeapReporter.Unregister(Me)
    End Sub

    Protected Overrides Sub OnFormClosed(e As FormClosedEventArgs)
        ' Drop the virtual-grid row count BEFORE the base dispose cascade.
        ' A big-sweep disassembly can leave DgvDis.RowCount in the tens of
        ' millions; letting Dispose run against that count is what makes the
        ' close noticeably lag the main app (same pattern we hit on
        ' HexEditorForm). Zeroing the row count first means Dispose has
        ' essentially no virtual rows to tear through. Likewise clear the
        ' TreeView up front — a fully-expanded call graph can hold tens of
        ' thousands of materialised TreeNodes, each with its own handle.
        Try
            DgvDis.RowCount = 0
        Catch
        End Try
        Try
            TreeView1.Nodes.Clear()
        Catch
        End Try

        ' Dispose the cached bold font here rather than overriding Dispose,
        ' because Form5.Designer.vb already declares Dispose and a second
        ' override in this file causes a duplicate definition compile error.
        _boldFont?.Dispose()
        _boldFont = Nothing

        ' Closing this form does not, by itself, free the multi-gigabyte
        ' instruction list, jump map, RVA index, or call graph. Form.Dispose()
        ' only releases native handles and explicitly-registered components —
        ' it has no idea these plain managed fields exist, let alone that
        ' they're holding tens of millions of objects. And DisplayForm keeps
        ' a reference to this exact form instance (_disasmForm) so it can
        ' reuse the window next time, which keeps THIS form reachable, which
        ' keeps everything it references reachable too — nothing here gets
        ' collected until those references are explicitly dropped.
        '
        ' Reassigning rather than calling .Clear() matters just as much:
        ' List(Of T).Clear() and Dictionary(Of TKey, TValue).Clear() reset
        ' Count to 0 but keep the original backing array/buckets allocated,
        ' so for a 49-million-row list that frees nothing. A fresh, empty
        ' instance drops the only reference to the old backing storage so
        ' the GC can actually reclaim it.
        _instrs = New List(Of PeInspector.DisassembledInstruction)()
        _rvaToRowIndex = New PeInspector.RvaIndex(Array.Empty(Of ULong)(), Array.Empty(Of Integer)())
        _fileBytes = Nothing
        _graph = Nothing
        _funcInstructionCounts = Nothing

        MyBase.OnFormClosed(e)
    End Sub

    ' Public so the "Heap Breakdown" diagnostic on MainAppForm → More… →
    ' App Settings can invoke it on every open DisassemblerForm.  Walks the
    ' form's own fields and reports actual byte counts for each big container;
    ' the caller runs a full compacting Gen 2 collection and logs the global
    ' GC totals before dispatching, so this routine stays focused on
    ' form-local data. Reference-identity hash sets on purpose — a successful
    ' dedupe pass shows as "1 unique"; a silent dedupe miss shows millions.
    Public Sub LogHeapBreakdown() Implements IHeapReportable.LogHeapBreakdown
        Try
            AppUtils.Log("Heap", $"DisassemblerForm '{_title}' field sizes:")

            If _instrs IsNot Nothing Then
                ' struct size: 7 ref/numeric fields × 8 B = 56 B (natural alignment).
                ' Capacity, not Count — the backing array is allocated to Capacity.
                Dim structBytes As Long = CLng(_instrs.Capacity) * 56L
                AppUtils.Log("Heap", $"  _instrs: {_instrs.Count:N0} rows (capacity {_instrs.Capacity:N0}) -> backing array {FormatBytes(structBytes)}")

                ' String payloads. Use reference-equality so an aggressive dedupe
                ' pass shows up as a tiny unique-count; a dedupe miss shows up as
                ' millions of distinct refs even if the character content repeats.
                Dim operandsSet As New HashSet(Of String)(ReferenceEqualityComparer.Instance)
                Dim bytesSet As New HashSet(Of String)(ReferenceEqualityComparer.Instance)
                Dim mnemonicSet As New HashSet(Of String)(ReferenceEqualityComparer.Instance)
                Dim textSet As New HashSet(Of String)(ReferenceEqualityComparer.Instance)
                Dim nullBytesCount As Integer = 0

                For i As Integer = 0 To _instrs.Count - 1
                    Dim di = _instrs(i)
                    If di.Operands IsNot Nothing Then operandsSet.Add(di.Operands)
                    If di.Bytes IsNot Nothing Then
                        bytesSet.Add(di.Bytes)
                    Else
                        nullBytesCount += 1
                    End If
                    If di.Mnemonic IsNot Nothing Then mnemonicSet.Add(di.Mnemonic)
                    If di.Text IsNot Nothing Then textSet.Add(di.Text)
                Next

                AppUtils.Log("Heap", $"  _instrs rows with .Bytes = Nothing (deferred): {nullBytesCount:N0}")
                LogStringSetSummary("    .Operands", operandsSet)
                LogStringSetSummary("    .Bytes   ", bytesSet)
                LogStringSetSummary("    .Mnemonic", mnemonicSet)
                LogStringSetSummary("    .Text    ", textSet)
            End If

            If _rvaToRowIndex IsNot Nothing Then
                ' Two parallel arrays, 12 bytes/entry (ULong 8 + Int 4).
                Dim rvaBytes As Long = CLng(_rvaToRowIndex.Count) * 12L
                AppUtils.Log("Heap", $"  _rvaToRowIndex: {_rvaToRowIndex.Count:N0} entries -> arrays {FormatBytes(rvaBytes)}")
            End If

            If _fileBytes IsNot Nothing Then
                AppUtils.Log("Heap", $"  _fileBytes: {FormatBytes(_fileBytes.Length)}")
            End If

            If _graph IsNot Nothing AndAlso _graph.Nodes IsNot Nothing Then
                Dim internalEdges As Long = 0
                Dim externalEdges As Long = 0
                For Each node In _graph.Nodes.Values
                    internalEdges += node.InternalCallees.Length
                    externalEdges += node.ExternalCalleeIndices.Length
                Next
                Dim externalNameCount As Integer = If(_graph.ExternalNames IsNot Nothing, _graph.ExternalNames.Length, 0)
                AppUtils.Log("Heap", $"  _graph: {_graph.Nodes.Count:N0} nodes, {internalEdges:N0} internal + {externalEdges:N0} external edges, {externalNameCount:N0} distinct external name(s) in table")
            End If
        Catch ex As Exception
            AppUtils.Log("Heap", $"LogHeapBreakdown error: {ex.Message}")
        End Try
    End Sub

    Private Shared Sub LogStringSetSummary(label As String, strings As HashSet(Of String))
        If strings Is Nothing OrElse strings.Count = 0 Then
            AppUtils.Log("Heap", $"{label}: 0 unique")
            Return
        End If
        ' .NET string object: 24-byte object header + 2 bytes/char + 2-byte
        ' terminator slot = 26 + 2 * Length. Round up to 8-byte alignment.
        Dim totalPayload As Long = 0
        For Each s In strings
            Dim raw As Long = 26L + 2L * CLng(s.Length)
            totalPayload += ((raw + 7L) \ 8L) * 8L
        Next
        AppUtils.Log("Heap", $"{label}: {strings.Count:N0} unique, approx {FormatBytes(totalPayload)} total payload")
    End Sub

    Private Shared Function FormatBytes(n As Long) As String
        If n < 1024L Then Return $"{n:N0} B"
        If n < 1024L * 1024L Then Return $"{n / 1024.0:N1} KiB"
        If n < 1024L * 1024L * 1024L Then Return $"{n / (1024.0 * 1024.0):N1} MiB"
        Return $"{n / (1024.0 * 1024.0 * 1024.0):N2} GiB"
    End Function

    Private Async Sub ToolStripButtonSearch_Click(sender As Object, e As EventArgs) Handles ToolStripButtonSearch.Click
        If DgvDis.Visible = True Then
            ' Virtual-mode-aware search — supplies a getter that reads straight
            ' from _instrs instead of going through DataGridViewCell.Value,
            ' which would fire CellValueNeeded ~235 million times on a Discord-
            ' sized sweep (47M rows × 5 columns) and freeze the UI.
            Await AppUtils.FindInGridAsync(
                DgvDis, _dgvSearchState, AppUtils.GridSearchStep.NewSearch,
                cellGetter:=AddressOf GetDisassemblyCellText,
                sourceName:="Disassembler")
        ElseIf TreeView1.Visible = True Then
            SearchCallGraph()
        End If
    End Sub

    ' Virtual-grid getter used by FindInGridAsync.  Mirrors DgvDis_CellValueNeeded
    ' column by column, but bypasses the DGV completely — safe to call from a
    ' background Task.Run thread because _instrs is a plain List read with no
    ' mutation after LoadData.  Separator rows return empty for every column
    ' except Operands, which carries the separator text.
    Private Function GetDisassemblyCellText(rowIndex As Integer, columnIndex As Integer) As String
        If _instrs Is Nothing OrElse rowIndex < 0 OrElse rowIndex >= _instrs.Count Then Return ""
        Dim di = _instrs(rowIndex)
        If di.Offset = -1 Then
            If columnIndex = 3 Then Return If(di.Text, "")
            Return ""
        End If
        Select Case columnIndex
            Case 0
                Return $"0x{di.RVA:X16}"
            Case 1
                If di.Bytes IsNot Nothing Then Return di.Bytes
                If _fileBytes IsNot Nothing AndAlso di.Length > 0 Then
                    Return FormatBytesHex(_fileBytes, di.Offset, di.Length)
                End If
                Return ""
            Case 2
                Return If(di.Mnemonic, "")
            Case 3
                Return If(di.Operands, "")
            Case 4
                If PeInspector.IsJumpInstruction(di.Mnemonic) AndAlso di.TargetRva <> 0UL Then
                    Return $"0x{di.TargetRva:X}"
                End If
                Return ""
            Case Else
                Return ""
        End Select
    End Function

    ' F3 / Shift+F3 drive the stateful Find Next / Previous steps against the
    ' cached match list — no re-prompt, no rescan.  Only fires while the DGV
    ' is the visible panel; the Call Graph view has its own search path.
    Protected Overrides Function ProcessCmdKey(ByRef msg As Message, keyData As Keys) As Boolean
        If DgvDis.Visible Then
            If keyData = Keys.F3 Then
                AppUtils.FindInGridAsync(
                    DgvDis, _dgvSearchState, AppUtils.GridSearchStep.Next,
                    cellGetter:=AddressOf GetDisassemblyCellText,
                    sourceName:="Disassembler").FireAndForget()
                Return True
            ElseIf keyData = (Keys.Shift Or Keys.F3) Then
                AppUtils.FindInGridAsync(
                    DgvDis, _dgvSearchState, AppUtils.GridSearchStep.Previous,
                    cellGetter:=AddressOf GetDisassemblyCellText,
                    sourceName:="Disassembler").FireAndForget()
                Return True
            End If
        End If
        Return MyBase.ProcessCmdKey(msg, keyData)
    End Function

    Private Sub ToolStripButtonExport_Click(sender As Object, e As EventArgs) Handles ToolStripButtonExport.Click
        Dim filepicker As New SaveFileDialog() With {
            .Title = "Export to JSON File",
            .Filter = "JSON Files (*.json)|*.json|All Files (*.*)|*.*",
            .DefaultExt = "json",
            .FileName = "grid.json",
            .OverwritePrompt = True,
            .AddExtension = True
        }
        If filepicker.ShowDialog(Me) = DialogResult.OK Then
            If DgvDis.Visible = True Then
                Dim bRet = AppUtils.ExportDgvToJsonFile(filepicker.FileName, DgvDis, Me.Text)

                If bRet = True Then
                    AppUtils.Log("Disassembler", $"Exported disassembly grid to {filepicker.FileName}")
                Else
                    AppUtils.Log("Disassembler", $"Failed to export disassembly grid to {filepicker.FileName}")
                End If
            ElseIf TreeView1.Visible = True Then
                Dim result = AppUtils.ExportCallGraphToJsonFile(filepicker.FileName, _graph, Me.Text)

                If result Then
                    AppUtils.Log("CallGraph", $"Exported to {filepicker.FileName}")
                Else
                    AppUtils.Log("CallGraph", "Failed to export.")
                End If
            End If
        End If
    End Sub

    ' Builds the (RVA -> instruction count) cache if it isn't already built,
    ' so every TreeNode label gets the "(N instructions)" suffix in O(1)
    ' lookup.  Count is approximated as "row distance from this function's
    ' entry to the next function's entry in the sorted-by-row list of
    ' known function RVAs" — any padding or inter-function data decoded as
    ' instructions by Iced gets attributed to the preceding function, but
    ' the number is still a good "size at a glance" signal that lets the
    ' user tell a 40-instruction Qt wrapper from a 400-instruction init
    ' function without having to switch views and scroll.
    Private Sub EnsureFuncInstructionCounts()
        If _funcInstructionCounts IsNot Nothing Then Return
        _funcInstructionCounts = New Dictionary(Of ULong, Integer)()

        If _graph Is Nothing OrElse _graph.Nodes Is Nothing OrElse _instrs Is Nothing Then Return

        ' Pair each function RVA with its row index in the full .text sweep.
        ' Nodes whose RVA isn't in _rvaToRowIndex were truncation stubs or
        ' live past the sweep range, so they stay at count 0 — the label
        ' omits the suffix for those rather than printing "(0 instructions)"
        ' which would read as misleading.
        Dim rowed As New List(Of KeyValuePair(Of ULong, Integer))(_graph.Nodes.Count)
        For Each rva In _graph.Nodes.Keys
            Dim row As Integer
            If _rvaToRowIndex.TryGetValue(rva, row) Then
                rowed.Add(New KeyValuePair(Of ULong, Integer)(rva, row))
            End If
        Next

        rowed.Sort(Function(a, b) a.Value.CompareTo(b.Value))

        Dim total As Integer = _instrs.Count
        For i As Integer = 0 To rowed.Count - 1
            Dim nextRow As Integer = If(i + 1 < rowed.Count, rowed(i + 1).Value, total)
            Dim count As Integer = nextRow - rowed(i).Value
            If count < 1 Then count = 1
            _funcInstructionCounts(rowed(i).Key) = count
        Next
    End Sub

    ' Format "Name (N instructions)" when we have a count, bare Name otherwise.
    ' Called from every TreeNode-text site so the suffix shows uniformly on
    ' roots, lazy-expanded children, and search-materialized nodes.
    Private Function FormatCalleeLabel(rva As ULong, name As String) As String
        EnsureFuncInstructionCounts()
        Dim count As Integer
        If _funcInstructionCounts.TryGetValue(rva, count) AndAlso count > 0 Then
            Return $"{name}  ({count:N0} instruction{If(count = 1, "", "s")})"
        End If
        Return name
    End Function

    Private Sub ShowModuleCallGraph(graph As PeInspector.ModuleCallGraph)
        _graph = graph
        _funcInstructionCounts = Nothing

        TreeView1.BeginUpdate()
        TreeView1.Nodes.Clear()

        If _graph Is Nothing OrElse _graph.Nodes Is Nothing OrElse _graph.Nodes.Count = 0 Then
            TreeView1.EndUpdate()
            Exit Sub
        End If

        Dim roots = _graph.RootFunctions.OrderBy(Function(r) r)

        For Each rootRva In roots
            If Not _graph.Nodes.ContainsKey(rootRva) Then Continue For

            Dim rootNode As New TreeNode(FormatCalleeLabel(rootRva, _graph.Nodes(rootRva).Name)) With {
            .Tag = rootRva
        }

            ' Add a dummy child so the node can expand lazily.  Post-Compact
            ' InternalCallees is a ULong() (.Length) and ExternalCalleeIndices
            ' holds the external edge count — using the index array avoids
            ' walking the lazy string-materializing ExternalCallees iterator
            ' just to count entries.
            Dim cgRoot = _graph.Nodes(rootRva)
            If cgRoot.InternalCallees.Length > 0 OrElse cgRoot.ExternalCalleeIndices.Length > 0 Then
                rootNode.Nodes.Add(New TreeNode("(loading...)"))
            End If

            TreeView1.Nodes.Add(rootNode)
        Next

        TreeView1.EndUpdate()
    End Sub

    Private Sub TreeView1_BeforeExpand(sender As Object, e As TreeViewCancelEventArgs) Handles TreeView1.BeforeExpand

        If e.Node Is Nothing OrElse e.Node.Tag Is Nothing Then Return

        ' Only (re)populate if THIS node's only child is still the lazy-load
        ' placeholder. A single "have we ever loaded this RVA" set doesn't
        ' work here: the call graph is a graph, not a tree, so the same
        ' function can be reached via multiple call paths and legitimately
        ' appears as more than one TreeNode sharing the same RVA. Checking
        ' the node itself — the same approach FindExistingTreeNode already
        ' uses below — means every occurrence loads independently instead of
        ' the first one "claiming" the RVA and leaving every later occurrence
        ' stuck on "(loading...)" forever.
        Dim isLazyPlaceholder As Boolean =
            e.Node.Nodes.Count = 1 AndAlso e.Node.Nodes(0).Text = "(loading...)"
        If Not isLazyPlaceholder Then Return

        Dim funcRva As ULong
        If Not ULong.TryParse(e.Node.Tag.ToString(), funcRva) Then Return

        e.Node.Nodes.Clear()

        If _graph Is Nothing OrElse Not _graph.Nodes.ContainsKey(funcRva) Then Return

        Dim cgNode = _graph.Nodes(funcRva)

        ' Internal callees. The array is already sorted by Compact(), so no
        ' OrderBy pass is needed — iterating directly saves a per-expand
        ' allocation of the LINQ ordered enumerator on wide fan-out nodes.
        For Each calleeRva In cgNode.InternalCallees
            Dim childText As String =
            If(_graph.Nodes.ContainsKey(calleeRva),
               FormatCalleeLabel(calleeRva, _graph.Nodes(calleeRva).Name),
               FormatCalleeLabel(calleeRva, $"sub_{calleeRva:X}"))

            Dim childNode As New TreeNode(childText) With {
            .Tag = calleeRva
        }

            ' Only add the lazy-load placeholder when this child itself has
            ' children.  Length on the index array covers externals without
            ' spinning up the string-materializing iterator just for a count.
            If _graph.Nodes.ContainsKey(calleeRva) Then
                Dim childCg = _graph.Nodes(calleeRva)
                If childCg.InternalCallees.Length > 0 OrElse childCg.ExternalCalleeIndices.Length > 0 Then
                    childNode.Nodes.Add(New TreeNode("(loading...)"))
                End If
            End If

            e.Node.Nodes.Add(childNode)
        Next

        ' External/API callees. Indices are sorted by Compact() but the
        ' visible order should be alphabetical by resolved name — the
        ' underlying ExternalNames table isn't itself sorted (interning
        ' preserves first-seen order).  OrderBy stays; it operates on a
        ' typically-tiny per-node set so the cost is noise.
        For Each ext In cgNode.ExternalCallees.OrderBy(Function(s) s)
            e.Node.Nodes.Add(New TreeNode(ext))
        Next
    End Sub

    ' Lazily-built context menu for TreeView1 nodes.  Can't use a design-time
    ' ContextMenuStrip without touching the Designer file (which auto-regens);
    ' building it on first right-click keeps the Designer alone and costs
    ' effectively nothing per form instance.
    Private _cgContextMenu As ContextMenuStrip = Nothing
    Private _cgContextMenuNode As TreeNode = Nothing

    ' Right-click on a call-graph node opens a context menu with "Jump to in
    ' Disassembly".  We can't repurpose double-click here — TreeView already
    ' consumes it for expand/collapse — and we don't want to re-add the heavy
    ' inline-expansion feature the original implementation had.  All this
    ' handler does is look up the node's RVA in _rvaToRowIndex (the same
    ' index CellDoubleClick uses for jump navigation) and reseat the grid.
    ' External API nodes have no .Tag so the menu simply does not open on
    ' them — nothing in this file to jump to.
    Private Sub TreeView1_NodeMouseClick(sender As Object,
                                         e As TreeNodeMouseClickEventArgs) _
                                         Handles TreeView1.NodeMouseClick
        If e.Button <> MouseButtons.Right Then Return
        If e.Node Is Nothing OrElse e.Node.Tag Is Nothing Then Return

        ' TreeView does not auto-select on right-click the way DGV does, so
        ' do it ourselves — otherwise the user sees a menu that visibly
        ' refers to one node while a different node stays highlighted.
        TreeView1.SelectedNode = e.Node
        _cgContextMenuNode = e.Node

        If _cgContextMenu Is Nothing Then
            _cgContextMenu = New ContextMenuStrip()
            Dim jump As New ToolStripMenuItem("Jump to in Disassembly")
            AddHandler jump.Click, AddressOf CgContextMenu_JumpClick
            _cgContextMenu.Items.Add(jump)
        End If

        _cgContextMenu.Show(TreeView1, e.Location)
    End Sub

    Private Sub CgContextMenu_JumpClick(sender As Object, e As EventArgs)
        Dim node = _cgContextMenuNode
        If node Is Nothing OrElse node.Tag Is Nothing Then Return

        Dim funcRva As ULong
        If Not ULong.TryParse(node.Tag.ToString(), funcRva) Then Return

        Dim targetRow As Integer
        If Not _rvaToRowIndex.TryGetValue(funcRva, targetRow) Then
            ' The call graph walker and the linear .text sweep share RVAs by
            ' construction, so a miss here means the sweep got truncated —
            ' or the user has somehow landed on a node from a graph that
            ' isn't paired with the current disassembly.  Say so plainly
            ' instead of silently doing nothing.
            AppUtils.Log("Disassembler", $"Function 0x{funcRva:X} is in the call graph but not in the current disassembly listing.")
            Return
        End If

        ' Flip to the disassembly view and reuse CellDoubleClick's "centre
        ' the target row in the viewport" positioning so the user sees
        ' context on either side of the function entry, not just a bare
        ' selection at the top.
        _showingCallGraph = False
        DgvDis.Visible = True
        TreeView1.Visible = False

        Dim halfPage As Integer = Math.Max(1, DgvDis.DisplayedRowCount(False) \ 2)
        Dim firstRow As Integer = Math.Max(0, targetRow - halfPage)
        DgvDis.FirstDisplayedScrollingRowIndex = firstRow
        DgvDis.ClearSelection()
        DgvDis.Rows(targetRow).Selected = True
        DgvDis.CurrentCell = DgvDis.Rows(targetRow).Cells(0)
        DgvDis.Focus()
    End Sub

    Public Sub LoadData(instrs As List(Of PeInspector.DisassembledInstruction),
                        title As String,
                        graph As PeInspector.ModuleCallGraph,
                        Optional fileBytes As Byte() = Nothing)

        _instrs = If(instrs IsNot Nothing, instrs, New List(Of PeInspector.DisassembledInstruction)())
        _title = title
        _fileBytes = fileBytes
        ' Invalidate the per-function instruction count cache — the new
        ' _instrs/_graph pair invalidates every row index the previous one
        ' was keyed off.  Rebuilt lazily on first ShowModuleCallGraph.
        _funcInstructionCounts = Nothing

        ' List(Of T) doubles its backing array each time Add() overflows the
        ' current capacity, so a 47M-row sweep lands at a 67M-slot (next power
        ' of two above 33M) array — ~1 GB of empty struct slots at 56 B each
        ' for the Discord.exe-sized case. Nothing is going to Add() after this
        ' point (the list is read-only for the viewer's lifetime), so compact
        ' it down to Count now and let the oversized backing array go.
        ' Threshold matches List(Of T).TrimExcess's own 90% rule so we don't
        ' Array.Copy for a few percent of wasted slots on small sweeps.
        If _instrs.Count > 0 AndAlso _instrs.Count < CInt(_instrs.Capacity * 0.9) Then
            _instrs.TrimExcess()
        End If

        SetupDisassemblyColumns()
        AutoFitColumnWidths()

        ' Delegate RVA-index construction to PeInspector — pure data logic
        ' belongs there, not in the form.  CellDoubleClick is the only
        ' consumer; it uses the index together with the per-instruction
        ' TargetRva field for navigation.
        _rvaToRowIndex = PeInspector.BuildRvaIndex(_instrs)

        DgvDis.RowCount = _instrs.Count

        Me.Text = $"Disassembly — {title} ({_instrs.Count} instructions)"
        ShowModuleCallGraph(graph)

        AppUtils.Log("Disassembler", $"Displayed {_instrs.Count} instruction(s) for: {title}")
    End Sub

    Private Sub SearchCallGraph()

        Dim searchText As String = InputBox("Enter function name or API to search:",
                                        "Search Call Graph")

        If String.IsNullOrWhiteSpace(searchText) Then Return

        ' ── Phase 1: search the graph dictionary, not the tree ──────────────
        ' This is O(n) over graph.Nodes regardless of how large the graph is,
        ' and never touches the TreeView at all, so lazy nodes are never
        ' force-expanded just to satisfy a search query.
        If _graph Is Nothing OrElse _graph.Nodes Is Nothing OrElse _graph.Nodes.Count = 0 Then
            AppUtils.Log("CallGraph", "search: no graph data loaded.")
            Return
        End If

        ' Try internal functions first (by display name)
        Dim matchRva As ULong = 0UL
        Dim matchName As String = Nothing

        For Each kvp In _graph.Nodes
            If kvp.Value.Name.IndexOf(searchText, StringComparison.OrdinalIgnoreCase) >= 0 Then
                matchRva = kvp.Key
                matchName = kvp.Value.Name
                Exit For
            End If
        Next

        ' If no internal match, check external callee strings stored on each node
        If matchName Is Nothing Then
            For Each kvp In _graph.Nodes
                For Each ext In kvp.Value.ExternalCallees
                    If ext.IndexOf(searchText, StringComparison.OrdinalIgnoreCase) >= 0 Then
                        ' Best we can do is surface the calling function node
                        matchRva = kvp.Key
                        matchName = kvp.Value.Name
                        Exit For
                    End If
                Next
                If matchName IsNot Nothing Then Exit For
            Next
        End If

        If matchName Is Nothing Then
            AppUtils.Log("CallGraph", $"search: no match found for '{searchText}'.")
            Return
        End If

        ' ── Phase 2: locate or create the corresponding tree node ───────────
        ' The matched RVA may already be visible as a root, or it may only
        ' exist as a lazy child somewhere.  We look for it in the existing
        ' top-level nodes first (fast), then fall back to materialising the
        ' tree only as far as needed to reveal that one node.
        _showingCallGraph = True
        TreeView1.Visible = True
        DgvDis.Visible = False

        TreeView1.BeginUpdate()

        Dim targetNode As TreeNode = FindExistingTreeNode(TreeView1.Nodes, matchRva)

        If targetNode Is Nothing Then
            ' The node has not been materialised yet.  Add it as a top-level
            ' node so the user can see it directly, rather than expanding the
            ' entire tree to find where it lives.
            Dim cgNode = _graph.Nodes(matchRva)

            targetNode = New TreeNode(FormatCalleeLabel(matchRva, cgNode.Name)) With {.Tag = matchRva}

            If cgNode.InternalCallees.Length > 0 OrElse cgNode.ExternalCalleeIndices.Length > 0 Then
                targetNode.Nodes.Add(New TreeNode("(loading...)"))
            End If

            TreeView1.Nodes.Add(targetNode)
        End If

        TreeView1.SelectedNode = targetNode
        targetNode.EnsureVisible()
        TreeView1.Focus()

        TreeView1.EndUpdate()

    End Sub

    ' Walks only already-materialised tree nodes (no lazy expansion).
    ' Used by SearchCallGraph to locate a node that was previously revealed
    ' by user interaction without paying the cost of force-expanding the tree.
    Private Function FindExistingTreeNode(nodes As TreeNodeCollection,
                                          targetRva As ULong) As TreeNode

        For Each node As TreeNode In nodes
            Dim nodeRva As ULong
            If ULong.TryParse(node.Tag?.ToString(), nodeRva) AndAlso nodeRva = targetRva Then
                Return node
            End If

            ' Only descend into children that have already been loaded
            ' (i.e. skip nodes whose only child is the "(loading...)" placeholder)
            Dim isLazy As Boolean = node.Nodes.Count = 1 AndAlso
                                    node.Nodes(0).Text = "(loading...)"

            If Not isLazy AndAlso node.Nodes.Count > 0 Then
                Dim found = FindExistingTreeNode(node.Nodes, targetRva)
                If found IsNot Nothing Then Return found
            End If
        Next

        Return Nothing
    End Function

    Private Sub DgvDis_RowPrePaint(sender As Object, e As DataGridViewRowPrePaintEventArgs) Handles DgvDis.RowPrePaint

        If _instrs Is Nothing OrElse e.RowIndex < 0 OrElse e.RowIndex >= _instrs.Count Then
            Return
        End If

        Dim row = DgvDis.Rows(e.RowIndex)
        Dim di = _instrs(e.RowIndex)

        ' Reset defaults first
        row.DefaultCellStyle.BackColor = DgvDis.DefaultCellStyle.BackColor
        row.DefaultCellStyle.ForeColor = DgvDis.DefaultCellStyle.ForeColor
        row.DefaultCellStyle.Font = DgvDis.DefaultCellStyle.Font

        If di.Offset = -1 Then
            row.DefaultCellStyle.BackColor = Color.Black
            row.DefaultCellStyle.ForeColor = Color.Lime
            row.DefaultCellStyle.Font = _boldFont
            Return
        End If

        If PeInspector.IsJumpInstruction(di.Mnemonic) Then
            If di.Mnemonic.Equals("jmp", StringComparison.OrdinalIgnoreCase) Then
                row.DefaultCellStyle.ForeColor = Color.DarkBlue
            Else
                row.DefaultCellStyle.ForeColor = Color.Purple
            End If
            row.DefaultCellStyle.Font = _boldFont

        ElseIf di.Mnemonic.Equals("call", StringComparison.OrdinalIgnoreCase) Then
            row.DefaultCellStyle.ForeColor = Color.DarkGreen

        ElseIf di.Mnemonic.Equals("ret", StringComparison.OrdinalIgnoreCase) Then
            row.DefaultCellStyle.ForeColor = Color.Maroon
        End If
    End Sub

    Private Sub Form5_Load(sender As Object, e As EventArgs) Handles Me.Load
        AppUtils.EnableDoubleBuffering(DgvDis)
        ' Create bold font once; reused every paint cycle in RowPrePaint
        _boldFont = New Font(DgvDis.Font, FontStyle.Bold)

        ' LoadData (the caller in DisplayForm) sets RowCount before the
        ' form is ever shown, so DGV lays out with no idea of the final
        ' row count — both scrollbars end up missing until the user
        ' actually scrolls with the wheel.  Every other DGV in the app
        ' happens to be populated after its form is visible, which is
        ' why only this one hit the bug.
        '
        ' Setting RowCount to 0 and back is the reliable fix: subtler
        ' nudges (FirstDisplayedScrollingRowIndex, toggling ScrollBars)
        ' don't force the metrics recompute in this "populated before
        ' show" state, but an actual RowCount change does.
        AddHandler Me.Shown, Sub()
                                 If DgvDis.RowCount > 0 Then
                                     Dim n = DgvDis.RowCount
                                     DgvDis.RowCount = 0
                                     DgvDis.RowCount = n
                                 End If
                             End Sub

        ' Right-click on any instruction row lets the user try to resolve an
        ' immediate constant as an API-name hash.  Common pattern in loaders:
        '   mov ecx, 0x6A4ABC5B ; call rbx
        ' where 0x6A4ABC5B is a hash of the target API's name.
        Dim disMenu As New ContextMenuStrip()
        AddHandler disMenu.Opening, AddressOf DisMenu_Opening
        Dim itmHash As New ToolStripMenuItem("Resolve immediate as API hash…")
        AddHandler itmHash.Click, AddressOf ResolveImmediateAsApiHash_Click
        disMenu.Items.Add(itmHash)
        DgvDis.ContextMenuStrip = disMenu
    End Sub

    Private Sub DisMenu_Opening(sender As Object, e As System.ComponentModel.CancelEventArgs)
        ' Only offer the menu on real disassembly rows (not the placeholder
        ' separators used between functions), and only when we can see the
        ' cell the user right-clicked over.
        If _showingCallGraph Then
            e.Cancel = True
            Return
        End If
        Dim row = DgvDis.CurrentRow
        If row Is Nothing OrElse row.Index < 0 OrElse row.Index >= _instrs.Count Then
            e.Cancel = True : Return
        End If
        Dim di = _instrs(row.Index)
        If di.Offset = -1 Then
            e.Cancel = True
        End If
    End Sub

    ' Pull the largest hex/decimal immediate out of the current instruction's
    ' operand text and hand it off to the resolver.  If nothing looks like an
    ' immediate, the resolver still opens with an empty field so the user can
    ' type one manually.
    Private Sub ResolveImmediateAsApiHash_Click(sender As Object, e As EventArgs)
        Dim row = DgvDis.CurrentRow
        If row Is Nothing OrElse row.Index < 0 OrElse row.Index >= _instrs.Count Then Return
        Dim di = _instrs(row.Index)

        Dim seed As String = ExtractLikelyHashConstant(di.Operands)
        ProcessActions.ShowApiHashResolver(Me, "", seed, -1)
    End Sub

    ' Grabs the widest hex-looking token from an operand string, preferring
    ' explicit 0x… form.  Skips small immediates (< 4 hex digits) because API
    ' hashes are always 32-bit and matches on tiny values are just noise.
    Private Shared Function ExtractLikelyHashConstant(operands As String) As String
        If String.IsNullOrWhiteSpace(operands) Then Return ""

        ' 0xNN…  or NN…h  or bare hex chunks
        Dim m = System.Text.RegularExpressions.Regex.Match(
            operands, "0x[0-9A-Fa-f]{4,}", System.Text.RegularExpressions.RegexOptions.Compiled)
        If m.Success Then Return m.Value

        m = System.Text.RegularExpressions.Regex.Match(
            operands, "\b[0-9A-Fa-f]{4,}h\b", System.Text.RegularExpressions.RegexOptions.Compiled)
        If m.Success Then Return "0x" & m.Value.TrimEnd("h"c, "H"c)

        ' Fall back to any 8-digit hex chunk not inside a memory expression —
        ' NASM writes bare hex constants without a prefix in Iced's default
        ' formatter output, so this catches "mov ecx, DEADBEEF".
        m = System.Text.RegularExpressions.Regex.Match(
            operands, "\b[0-9A-Fa-f]{8}\b", System.Text.RegularExpressions.RegexOptions.Compiled)
        If m.Success Then Return "0x" & m.Value

        Return ""
    End Function

    Private Sub DgvDis_CellValueNeeded(sender As Object,
                                   e As DataGridViewCellValueEventArgs) _
                                   Handles DgvDis.CellValueNeeded

        If _instrs Is Nothing OrElse
       e.RowIndex < 0 OrElse
       e.RowIndex >= _instrs.Count Then
            Return
        End If

        Dim di = _instrs(e.RowIndex)

        ' Separator rows
        If di.Offset = -1 Then
            Select Case e.ColumnIndex
                Case 0 : e.Value = ""
                Case 1 : e.Value = ""
                Case 2 : e.Value = ""
                Case 3 : e.Value = di.Text
                Case 4 : e.Value = ""
            End Select
            Return
        End If

        Select Case e.ColumnIndex
            Case 0
                e.Value = $"0x{di.RVA:X16}"
            Case 1
                ' Big-sweep rows carry Bytes = Nothing; reconstruct the hex
                ' string on demand from the kept PE file buffer at Offset +
                ' Length. Only the visible rows ever reach here, so this
                ' trades a one-time ~2.5 GB cost for a per-paint ~N µs cost
                ' bounded by viewport size. Small-sweep rows still carry
                ' Bytes populated inline and skip the formatter entirely.
                If di.Bytes IsNot Nothing Then
                    e.Value = di.Bytes
                ElseIf _fileBytes IsNot Nothing AndAlso di.Length > 0 Then
                    e.Value = FormatBytesHex(_fileBytes, di.Offset, di.Length)
                Else
                    e.Value = ""
                End If
            Case 2
                e.Value = di.Mnemonic
            Case 3
                e.Value = di.Operands
            Case 4
                ' Use the pre-computed TargetRva field set by DisassembleBytes.
                ' This is always correct regardless of how the display label in
                ' Operands is formatted (sub_XXXX, entry_XXXX, named export,
                ' ord_N, raw hex, etc.).  Only emit a value for jump instructions;
                ' calls have a TargetRva too but the column is jump-only.
                If PeInspector.IsJumpInstruction(di.Mnemonic) AndAlso di.TargetRva <> 0UL Then
                    e.Value = $"0x{di.TargetRva:X}"
                Else
                    e.Value = ""
                End If
        End Select
    End Sub

    ' Local reproduction of PeInspector.BytesToHexSpaced's output format,
    ' kept here rather than exposed from the module so the hot path only pays
    ' the ~N-byte StringBuilder cost per visible row — no inter-assembly call,
    ' no array copy, no slice allocation. Guards defensively against offsets
    ' or lengths that would walk past the end of the buffer (shouldn't happen
    ' from a well-formed sweep, but a truncated file or a stale snapshot can).
    Private Shared ReadOnly s_hex As Char() = "0123456789ABCDEF".ToCharArray()

    Private Shared Function FormatBytesHex(buf As Byte(), offset As Long, length As Byte) As String
        If buf Is Nothing OrElse length = 0 Then Return ""
        If offset < 0 OrElse offset >= buf.Length Then Return ""
        Dim available As Long = buf.Length - offset
        Dim n As Integer = CInt(Math.Min(CLng(length), available))
        If n <= 0 Then Return ""
        Dim sb As New System.Text.StringBuilder(n * 3 - 1)
        Dim start As Integer = CInt(offset)
        For i As Integer = 0 To n - 1
            If i > 0 Then sb.Append(" "c)
            Dim b As Byte = buf(start + i)
            sb.Append(s_hex(b >> 4))
            sb.Append(s_hex(b And &HF))
        Next
        Return sb.ToString()
    End Function

    Private Sub ToolStripButtonDis_Click(sender As Object, e As EventArgs) Handles ToolStripButtonDis.Click
        _showingCallGraph = False
        DgvDis.Visible = True
        TreeView1.Visible = False
    End Sub

    ' Prompts for a PE file and disassembles its .text section into this
    ' form's grid.  Uses the shared ProcessActions pipeline so the packer
    ' detection, .NET note, and call-graph build match every other entry
    ' point in the app.  Loads into Me (not a fresh window) so repeated
    ' "Open File..." clicks swap content the same way the reused
    ' _disasmForm in DisplayForm does.
    Private Async Sub ToolStripButtonOpen_Click(sender As Object, e As EventArgs) Handles ToolStripButtonOpen.Click
        Dim path As String
        Using ofd As New OpenFileDialog()
            ofd.Title = "Open a PE file to disassemble"
            ofd.Filter = "Executables (*.exe;*.dll;*.sys)|*.exe;*.dll;*.sys|All Files (*.*)|*.*"
            If ofd.ShowDialog(Me) <> DialogResult.OK Then Return
            path = ofd.FileName
        End Using

        Dim res = Await ProcessActions.DisassembleDotTextAsync(path, Me)
        If res Is Nothing Then Return
        LoadData(res.Instrs, res.Title, res.Graph, res.FileBytes)
    End Sub

    Private Sub ToolStripButtonCG_Click(sender As Object, e As EventArgs) Handles ToolStripButtonCG.Click
        _showingCallGraph = True
        DgvDis.Visible = False
        TreeView1.Visible = True
    End Sub

    Private Sub SetupDisassemblyColumns()
        DgvDis.Columns.Clear()

        DgvDis.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "RVA",
            .HeaderText = "RVA",
            .Width = 200,
            .ReadOnly = True,
            .DefaultCellStyle = New DataGridViewCellStyle() With {
                .Alignment = DataGridViewContentAlignment.MiddleRight,
                .Padding = New Padding(4, 0, 4, 0)
            }
        })

        DgvDis.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "Bytes",
            .HeaderText = "Bytes",
            .Width = 225,
            .ReadOnly = True
        })

        DgvDis.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "Mnemonic",
            .HeaderText = "Mnemonic",
            .Width = 125,
            .ReadOnly = True
        })

        DgvDis.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "Operands",
            .HeaderText = "Operands",
            .Width = 250,
            .ReadOnly = True
        })

        DgvDis.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "TargetRVA",
            .HeaderText = "Target RVA",
            .Width = 140,
            .ReadOnly = True
        })
    End Sub

    ' Sizes each column to fit its actual content instead of using fixed
    ' guessed widths. Measures the real strings already loaded in _instrs
    ' rather than using DataGridViewAutoSizeColumnMode, which in virtual
    ' mode would force a CellValueNeeded call for every one of ~130k rows
    ' and stall the UI.
    Private Sub AutoFitColumnWidths()
        Using g As Graphics = DgvDis.CreateGraphics()
            Dim flags = TextFormatFlags.NoPadding

            ' RVA is fixed-format: "0x" + 16 hex digits + a little padding.
            Dim measureFont As Font = If(_boldFont, New Font(DgvDis.Font, FontStyle.Bold))
            Dim rvaTextW = TextRenderer.MeasureText(g, "0x0000000000000000", measureFont, Size.Empty, flags).Width
            DgvDis.Columns("RVA").Width = rvaTextW + 24

            Dim longestBytes As String = ""
            Dim maxBytesLen As Integer = 0
            Dim maxMnem = 0, maxOps = 0
            For Each di In _instrs
                If Not String.IsNullOrEmpty(di.Bytes) Then
                    If di.Bytes.Length > longestBytes.Length Then
                        longestBytes = di.Bytes
                    End If
                ElseIf di.Length > 0 Then
                    ' Big-sweep row: no materialized hex string, but we know
                    ' how many instruction bytes it represents, and the display
                    ' is "XX XX XX ..." — so the width is deterministically
                    ' (Length * 3 - 1) hex-char slots.  Measuring with "F"s is
                    ' close enough for a monospace cell.
                    Dim predicted As Integer = CInt(di.Length) * 3 - 1
                    If predicted > maxBytesLen Then maxBytesLen = predicted
                End If
                maxMnem = Math.Max(maxMnem, If(di.Mnemonic?.Length, 0))
                maxOps = Math.Max(maxOps, If(di.Operands?.Length, 0))
            Next
            ' If any row contributed a predicted length, use it as the fallback
            ' when no materialized string was longer.
            If maxBytesLen > longestBytes.Length Then
                longestBytes = New String("F"c, maxBytesLen)
            End If

            Const Pad As Integer = 16
            Const TargetRvaChars As Integer = 18 ' "0x" + up to 16 hex digits

            ' Measure the real longest Bytes string (not a same-length placeholder)
            ' because ~1/3 of its characters are spaces between hex pairs — a
            ' placeholder of all "F" characters is noticeably wider than that.
            DgvDis.Columns("Bytes").Width = TextRenderer.MeasureText(g, If(longestBytes.Length > 0, longestBytes, "F"), DgvDis.Font, Size.Empty, flags).Width + Pad
            DgvDis.Columns("Mnemonic").Width = TextRenderer.MeasureText(g, New String("F"c, Math.Max(maxMnem, 1)), DgvDis.Font, Size.Empty, flags).Width + Pad
            DgvDis.Columns("Operands").Width = Math.Min(250, TextRenderer.MeasureText(g, New String("F"c, Math.Max(maxOps, 1)), DgvDis.Font, Size.Empty, flags).Width + Pad)
            DgvDis.Columns("TargetRVA").Width = TextRenderer.MeasureText(g, New String("F"c, TargetRvaChars), DgvDis.Font, Size.Empty, flags).Width + Pad
        End Using
    End Sub

    ' Double-clicking any cell on a jump row navigates to the target instruction.
    ' Works even when the target is far off-screen because it uses _rvaToRowIndex
    ' directly rather than anything rendered in the gutter.
    Private Sub DgvDis_CellDoubleClick(sender As Object,
                                       e As DataGridViewCellEventArgs) _
                                       Handles DgvDis.CellDoubleClick

        If e.RowIndex < 0 OrElse e.RowIndex >= _instrs.Count Then Return

        Dim di = _instrs(e.RowIndex)
        If Not PeInspector.IsJumpInstruction(di.Mnemonic) Then Return

        ' Indirect jumps through the IAT (e.g. "jmp msvcrt!__dllonexit", encoded
        ' as FF 25 [rip+disp32]) never get a TargetRva — the real destination is
        ' an address inside another module's memory, resolved by the loader at
        ' runtime, not anything present in this file. The resolver upstream
        ' still managed to label it via the import table, so say that plainly
        ' instead of silently doing nothing.
        If di.TargetRva = 0UL Then
            If Not String.IsNullOrWhiteSpace(di.Operands) AndAlso di.Operands.Contains("!") Then
                AppUtils.Log("Disassembler", $"{di.Operands.Trim()} is an imported function — its code lives in another module, so there's nothing here to jump to.")
            End If
            Return
        End If

        Dim targetRow As Integer
        If Not _rvaToRowIndex.TryGetValue(di.TargetRva, targetRow) Then
            AppUtils.Log("Disassembler", $"Jump target 0x{di.TargetRva:X} not found in disassembly.")
            Return
        End If

        ' Scroll the target row to the middle of the viewport so there is
        ' context above and below it, then select it.
        Dim halfPage As Integer = Math.Max(1, DgvDis.DisplayedRowCount(False) \ 2)
        Dim firstRow As Integer = Math.Max(0, targetRow - halfPage)
        DgvDis.FirstDisplayedScrollingRowIndex = firstRow
        DgvDis.ClearSelection()
        DgvDis.Rows(targetRow).Selected = True
        DgvDis.CurrentCell = DgvDis.Rows(targetRow).Cells(0)

    End Sub

End Class
