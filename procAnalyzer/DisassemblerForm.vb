Public Class DisassemblerForm

    Private _instrs As List(Of PeInspector.DisassembledInstruction) = New List(Of PeInspector.DisassembledInstruction)()
    Private _title As String = ""

    ' Jump relationships for visible overlay drawing
    Public JumpMap As New List(Of (Integer, Integer))

    ' Fast lookup for RVA -> row index (populated by PeInspector.BuildRvaIndexAndJumpMap)
    Private _rvaToRowIndex As New Dictionary(Of ULong, Integer)

    Private isClosing As Boolean = False

    Private _graph As PeInspector.ModuleCallGraph

    ' Pre-created bold font — reused in RowPrePaint to avoid GDI leaks
    Private _boldFont As Font = Nothing

    ' Width of the jump-arrow gutter drawn on the left of the RVA column.
    ' Must match the lane cap computed in DgvDis_Paint so text never overlaps
    ' arrows. DgvDis_Paint derives the actual max lane count from this value
    ' at paint time (see MaxJumpLanes below) rather than assuming a fixed
    ' count, so the two can never drift out of sync again.
    Private Const JumpGutterWidth As Integer = 164

    ' Tracks which panel is active so ResizeEnd can restore correctly
    ' True = call graph TreeView, False = disassembly DGV
    Private _showingCallGraph As Boolean = False

    Protected Overrides Sub OnFormClosing(e As FormClosingEventArgs)
        isClosing = True
        MyBase.OnFormClosing(e)
    End Sub

    Protected Overrides Sub OnFormClosed(e As FormClosedEventArgs)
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
        JumpMap = New List(Of (Integer, Integer))()
        _rvaToRowIndex = New Dictionary(Of ULong, Integer)()
        _graph = Nothing

        MyBase.OnFormClosed(e)
    End Sub

    Private Sub ToolStripButtonSearch_Click(sender As Object, e As EventArgs) Handles ToolStripButtonSearch.Click
        If DgvDis.Visible = True Then
            Dim sRet As String = AppUtils.FindInDgv(DgvDis)
            If Not String.IsNullOrEmpty(sRet) Then AppUtils.Log(sRet)
        ElseIf TreeView1.Visible = True Then
            SearchCallGraph()
        End If
    End Sub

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
                    AppUtils.Log($"Exported disassembly grid to {filepicker.FileName}")
                Else
                    AppUtils.Log($"Failed to export disassembly grid to {filepicker.FileName}")
                End If
            ElseIf TreeView1.Visible = True Then
                Dim result = AppUtils.ExportCallGraphToJsonFile(filepicker.FileName, _graph, Me.Text)

                If result Then
                    AppUtils.Log($"Exported call graph to {filepicker.FileName}")
                Else
                    AppUtils.Log("Failed to export call graph.")
                End If
            End If
        End If
    End Sub

    Private Sub ShowModuleCallGraph(graph As PeInspector.ModuleCallGraph)
        _graph = graph

        TreeView1.BeginUpdate()
        TreeView1.Nodes.Clear()

        If _graph Is Nothing OrElse _graph.Nodes Is Nothing OrElse _graph.Nodes.Count = 0 Then
            TreeView1.EndUpdate()
            Exit Sub
        End If

        Dim roots = _graph.RootFunctions.OrderBy(Function(r) r)

        For Each rootRva In roots
            If Not _graph.Nodes.ContainsKey(rootRva) Then Continue For

            Dim rootNode As New TreeNode(_graph.Nodes(rootRva).Name) With {
            .Tag = rootRva
        }

            ' Add a dummy child so the node can expand lazily
            If _graph.Nodes(rootRva).InternalCallees.Count > 0 OrElse
           _graph.Nodes(rootRva).ExternalCallees.Count > 0 Then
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

        ' Internal callees
        For Each calleeRva In cgNode.InternalCallees.OrderBy(Function(r) r)
            Dim childText As String =
            If(_graph.Nodes.ContainsKey(calleeRva),
               _graph.Nodes(calleeRva).Name,
               $"sub_{calleeRva:X}")

            Dim childNode As New TreeNode(childText) With {
            .Tag = calleeRva
        }

            ' Only add dummy child if this child itself has children
            If _graph.Nodes.ContainsKey(calleeRva) Then
                Dim childCg = _graph.Nodes(calleeRva)
                If childCg.InternalCallees.Count > 0 OrElse childCg.ExternalCallees.Count > 0 Then
                    childNode.Nodes.Add(New TreeNode("(loading...)"))
                End If
            End If

            e.Node.Nodes.Add(childNode)
        Next

        ' External/API callees
        For Each ext In cgNode.ExternalCallees.OrderBy(Function(s) s)
            e.Node.Nodes.Add(New TreeNode(ext))
        Next
    End Sub

    Public Sub LoadData(instrs As List(Of PeInspector.DisassembledInstruction),
                        title As String,
                        graph As PeInspector.ModuleCallGraph)

        _instrs = If(instrs IsNot Nothing, instrs, New List(Of PeInspector.DisassembledInstruction)())
        _title = title

        SetupDisassemblyColumns()
        AutoFitColumnWidths()

        ' Delegate index/jump-map construction to PeInspector — pure data logic
        ' belongs there, not in the form.
        PeInspector.BuildRvaIndexAndJumpMap(_instrs, _rvaToRowIndex, JumpMap)

        DgvDis.RowCount = _instrs.Count

        Me.Text = $"Disassembly — {title} ({_instrs.Count} instructions)"
        ShowModuleCallGraph(graph)

        AppUtils.Log($"Displayed {_instrs.Count} instruction(s) for: {title}")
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
            AppUtils.Log("Call graph search: no graph data loaded.")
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
            AppUtils.Log($"Call graph search: no match found for '{searchText}'.")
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

            targetNode = New TreeNode(cgNode.Name) With {.Tag = matchRva}

            If cgNode.InternalCallees.Count > 0 OrElse cgNode.ExternalCallees.Count > 0 Then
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

        If di Is Nothing Then Return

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
        If di Is Nothing OrElse di.Offset = -1 Then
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
        If di Is Nothing Then Return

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
        If di Is Nothing Then Return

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
                e.Value = di.Bytes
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

    Private Function TryGetRowMidY(dgv As DataGridView, rowIndex As Integer,
                                ByRef midY As Integer) As Boolean
        Dim rect = dgv.GetRowDisplayRectangle(rowIndex, False)
        If rect.Height = 0 Then Return False
        midY = rect.Top + rect.Height \ 2
        Return True
    End Function

    ' JumpMap is kept sorted ascending by Math.Min(Item1, Item2) — see
    ' PeInspector.BuildRvaIndexAndJumpMap. That means every entry relevant to
    ' a given viewport sits in one contiguous run; this finds the start of
    ' that run in O(log n) instead of the O(n) full scan a fresh-every-paint
    ' linear search would need. For a file with millions of jump instructions,
    ' that's the difference between a repaint costing a handful of comparisons
    ' versus walking the entire jump table every time the grid redraws.
    Private Function FindFirstJumpIndexAtOrAfter(lowBound As Integer) As Integer
        Dim lo As Integer = 0
        Dim hi As Integer = JumpMap.Count
        While lo < hi
            Dim mid = lo + (hi - lo) \ 2
            Dim midKey = Math.Min(JumpMap(mid).Item1, JumpMap(mid).Item2)
            If midKey < lowBound Then
                lo = mid + 1
            Else
                hi = mid
            End If
        End While
        Return lo
    End Function

    Private Sub DgvDis_Paint(sender As Object, e As PaintEventArgs) Handles DgvDis.Paint

        If isClosing Then Return
        If JumpMap Is Nothing OrElse JumpMap.Count = 0 Then Return

        Dim dgv = DgvDis
        Dim visibleTop = dgv.FirstDisplayedScrollingRowIndex
        If visibleTop < 0 Then Return
        Dim visibleBottom = visibleTop + dgv.DisplayedRowCount(False)

        e.Graphics.SmoothingMode = Drawing2D.SmoothingMode.AntiAlias

        Dim viewTop As Integer = dgv.ColumnHeadersHeight
        Dim viewBottom As Integer = dgv.Height - 1
        e.Graphics.SetClip(New Rectangle(0, viewTop, dgv.Width, viewBottom - viewTop))

        ' ── 1. Filter: keep only jumps where BOTH endpoints are visible ────────────
        '    Off-screen jumps are navigable via double-click on the Target RVA
        '    column, so there is no need to draw clamped stubs into the gutter.
        Dim laneWidth As Integer = 12
        Dim arrowSize As Integer = 5
        Dim rightEdge As Integer = 4
        Dim edgeMargin As Integer = arrowSize + 2

        ' Each entry: srcIdx, dstIdx, y1, y2  (all fully on-screen)
        Dim resolved As New List(Of (srcIdx As Integer, dstIdx As Integer,
                                     y1 As Integer, y2 As Integer))

        ' Jump straight to the first entry whose lower endpoint could fall
        ' inside the viewport — everything before it is guaranteed (by sort
        ' order) to start above visibleTop and therefore can't qualify.
        Dim startIdx = FindFirstJumpIndexAtOrAfter(visibleTop)

        For idx As Integer = startIdx To JumpMap.Count - 1
            Dim p = JumpMap(idx)
            Dim lo = Math.Min(p.Item1, p.Item2)

            ' Sorted ascending by lo — once lo itself is past the bottom of
            ' the viewport, every remaining entry is too. Nothing further to
            ' check; stop scanning instead of walking the rest of the file.
            If lo > visibleBottom Then Exit For

            If p.Item1 < 0 OrElse p.Item2 < 0 Then Continue For
            If p.Item1 >= dgv.Rows.Count OrElse p.Item2 >= dgv.Rows.Count Then Continue For

            Dim hi = Math.Max(p.Item1, p.Item2)
            ' lo is already known to be >= visibleTop (that's what the binary
            ' search above guarantees); only the upper endpoint still needs
            ' checking against the bottom of the viewport.
            If hi > visibleBottom Then Continue For

            Dim y1 As Integer = 0, y2 As Integer = 0
            If Not TryGetRowMidY(dgv, p.Item1, y1) Then Continue For
            If Not TryGetRowMidY(dgv, p.Item2, y2) Then Continue For
            ' Skip rows whose midpoint lands right on the viewport edge
            If y1 <= viewTop + edgeMargin OrElse y1 >= viewBottom - edgeMargin Then Continue For
            If y2 <= viewTop + edgeMargin OrElse y2 >= viewBottom - edgeMargin Then Continue For

            resolved.Add((p.Item1, p.Item2, y1, y2))
        Next

        ' ── 2. Sort by pixel span: shorter spans → innermost lane ─────────────────
        resolved.Sort(Function(a, b)
                          Return Math.Abs(a.y1 - a.y2).CompareTo(Math.Abs(b.y1 - b.y2))
                      End Function)

        ' ── 3. Paint ──────────────────────────────────────────────────────────────
        ' Cap how many lanes we actually draw to what JumpGutterWidth can hold.
        ' Without this, a dense region with many simultaneously-visible jumps
        ' (e.g. a tight cluster of loops) would push lane columns past the
        ' reserved gutter and draw straight over the RVA column text.
        ' Shortest-span jumps were sorted to the front above, so when there
        ' isn't room for all of them, it's the longest (least locally useful,
        ' and still reachable via double-click) jumps that get dropped first.
        Dim laneMargin As Integer = arrowSize + 2
        Dim maxLanes As Integer = Math.Max(1, (JumpGutterWidth - rightEdge - laneMargin) \ laneWidth)
        Dim laneCount As Integer = Math.Min(resolved.Count, maxLanes)

        For i As Integer = 0 To laneCount - 1
            Dim r = resolved(i)
            Dim srcIndex = r.srcIdx
            Dim dstIndex = r.dstIdx
            Dim y1 = r.y1, y2 = r.y2

            Dim x As Integer = rightEdge + laneWidth + (i * laneWidth)

            Dim isBackward As Boolean = dstIndex < srcIndex

            Dim isUnconditional As Boolean = False
            If srcIndex < _instrs.Count Then
                Dim di = _instrs(srcIndex)
                isUnconditional = (di IsNot Nothing AndAlso
                               di.Mnemonic.Equals("jmp", StringComparison.OrdinalIgnoreCase))
            End If

            Dim lineColor As Color = If(isBackward, Color.FromArgb(255, 180, 60), Color.FromArgb(80, 200, 255))
            Dim penWidth As Single = If(isUnconditional, 2.0F, 1.5F)

            Using pen As New Pen(lineColor, penWidth)
                If Not isUnconditional Then
                    pen.DashStyle = Drawing2D.DashStyle.Dash
                End If

                ' Vertical stem between source and destination rows
                e.Graphics.DrawLine(pen, x, y1, x, y2)

                ' Horizontal tick at source row
                e.Graphics.DrawLine(pen, x, y1, rightEdge, y1)

                ' Horizontal tick at destination row + arrowhead
                e.Graphics.DrawLine(pen, x, y2, rightEdge, y2)
                e.Graphics.DrawLine(pen, rightEdge, y2, rightEdge + arrowSize, y2 - arrowSize)
                e.Graphics.DrawLine(pen, rightEdge, y2, rightEdge + arrowSize, y2 + arrowSize)
            End Using
        Next

    End Sub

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
        LoadData(res.Instrs, res.Title, res.Graph)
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
            .Width = 492,
            .ReadOnly = True,
            .DefaultCellStyle = New DataGridViewCellStyle() With {
                .Alignment = DataGridViewContentAlignment.MiddleRight,
                .Padding = New Padding(JumpGutterWidth, 0, 4, 0)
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

            ' RVA is fixed-format: "0x" + 16 hex digits, plus the jump
            ' gutter reserved on the left and a little right-side padding.
            Dim measureFont As Font = If(_boldFont, New Font(DgvDis.Font, FontStyle.Bold))
            Dim rvaTextW = TextRenderer.MeasureText(g, "0x0000000000000000", measureFont, Size.Empty, flags).Width
            DgvDis.Columns("RVA").Width = JumpGutterWidth + rvaTextW + 24

            Dim longestBytes As String = ""
            Dim maxMnem = 0, maxOps = 0
            For Each di In _instrs
                If di Is Nothing Then Continue For
                If Not String.IsNullOrEmpty(di.Bytes) AndAlso di.Bytes.Length > longestBytes.Length Then
                    longestBytes = di.Bytes
                End If
                maxMnem = Math.Max(maxMnem, If(di.Mnemonic?.Length, 0))
                maxOps = Math.Max(maxOps, If(di.Operands?.Length, 0))
            Next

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
        If di Is Nothing Then Return
        If Not PeInspector.IsJumpInstruction(di.Mnemonic) Then Return

        ' Indirect jumps through the IAT (e.g. "jmp msvcrt!__dllonexit", encoded
        ' as FF 25 [rip+disp32]) never get a TargetRva — the real destination is
        ' an address inside another module's memory, resolved by the loader at
        ' runtime, not anything present in this file. The resolver upstream
        ' still managed to label it via the import table, so say that plainly
        ' instead of silently doing nothing.
        If di.TargetRva = 0UL Then
            If Not String.IsNullOrWhiteSpace(di.Operands) AndAlso di.Operands.Contains("!") Then
                AppUtils.Log($"{di.Operands.Trim()} is an imported function — its code lives in another module, so there's nothing here to jump to.")
            End If
            Return
        End If

        Dim targetRow As Integer
        If Not _rvaToRowIndex.TryGetValue(di.TargetRva, targetRow) Then
            AppUtils.Log($"Jump target 0x{di.TargetRva:X} not found in disassembly.")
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
