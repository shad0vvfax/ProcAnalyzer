Imports System.Text

' Small viewer that shows a selected process's ancestor chain (parents up
' to the root of the tree we can still reach) and its recursive children.
' Not tied to a live snapshot — a Refresh button re-enumerates on demand.
' Uses NtQuerySystemInformation via HandleEnumerator.EnumerateProcessesNative
' so we get the same PID/parent-PID pairing the process grid uses.
Public Class ProcessTreeForm
    Inherits Form

    Private ReadOnly _pid As Integer
    Private _tree As TreeView
    Private _lblStatus As Label
    Private _btnRefresh As Button
    Private _btnKillTree As Button
    Private _selectedFont As Font

    Public Sub New(pid As Integer)
        _pid = pid
        InitializeUi()
        LoadTree()
    End Sub

    Private Sub InitializeUi()
        Me.Text = $"Process Tree — PID {_pid}"
        Me.Size = New Size(700, 550)
        Me.MinimumSize = New Size(400, 300)

        Dim tbl As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 1,
            .RowCount = 3,
            .Padding = New Padding(6)
        }
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        Me.Controls.Add(tbl)

        _lblStatus = New Label() With {
            .Dock = DockStyle.Fill,
            .AutoEllipsis = True,
            .Text = "Loading..."
        }
        tbl.Controls.Add(_lblStatus, 0, 0)

        _tree = New TreeView() With {
            .Dock = DockStyle.Fill,
            .HideSelection = False,
            .ShowNodeToolTips = True,
            .Font = New Font("Segoe UI", 9.0!),
            .DrawMode = TreeViewDrawMode.OwnerDrawText
        }
        _selectedFont = New Font(_tree.Font, FontStyle.Bold)
        AddHandler _tree.DrawNode, AddressOf Tree_DrawNode
        tbl.Controls.Add(_tree, 0, 1)

        Dim bottom As New FlowLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .FlowDirection = FlowDirection.RightToLeft,
            .AutoSize = True
        }
        tbl.Controls.Add(bottom, 0, 2)

        ' Explicit (0,0,0,0) margins on both — Control's default
        ' (3,3,3,3) makes any button that inherits it render 3 px
        ' lower than its siblings in a FlowLayoutPanel row.
        _btnRefresh = New Button() With {
            .Text = "Refresh",
            .AutoSize = True,
            .Margin = New Padding(0, 0, 0, 0)
        }
        AddHandler _btnRefresh.Click, Sub(s, e) LoadTree()
        bottom.Controls.Add(_btnRefresh)

        _btnKillTree = New Button() With {
            .Text = "Terminate Tree…",
            .AutoSize = True,
            .Margin = New Padding(0, 0, 6, 0)
        }
        AddHandler _btnKillTree.Click, Sub(s, e) TerminateTree()
        bottom.Controls.Add(_btnKillTree)
    End Sub

    Private Sub LoadTree()
        _tree.BeginUpdate()
        Try
            _tree.Nodes.Clear()

            ' Include full path so the tooltip can show it; skip owner /
            ' priority / command-line to avoid the extra OpenProcess calls
            ' those flags trigger — we only need the graph here.
            Dim procs = HandleEnumerator.EnumerateProcessesNative(
                includeFullPath:=True,
                includePriorityClass:=False,
                includeCommandLine:=False,
                includeOwner:=False)

            Dim byPid As New Dictionary(Of Integer, HandleEnumerator.NativeProcessInfo)()
            For Each p In procs
                If p IsNot Nothing Then byPid(p.ProcessId) = p
            Next

            Dim selected As HandleEnumerator.NativeProcessInfo = Nothing
            If Not byPid.TryGetValue(_pid, selected) Then
                _lblStatus.Text = $"PID {_pid} is no longer running."
                Return
            End If

            ' Build children buckets, but only accept a parent link when the
            ' parent's start time predates the child's — PIDs are recycled,
            ' and without this check a fresh process can end up "adopted" by
            ' whatever unrelated process now owns the parent PID slot.
            Dim childrenByParent As New Dictionary(Of Integer, List(Of HandleEnumerator.NativeProcessInfo))()
            For Each p In procs
                If p Is Nothing Then Continue For
                Dim parentPid = p.ParentProcessId
                If parentPid <= 0 Then Continue For
                Dim parentProc As HandleEnumerator.NativeProcessInfo = Nothing
                If Not byPid.TryGetValue(parentPid, parentProc) Then Continue For
                If Not IsRealParent(parentProc, p) Then Continue For

                Dim list As List(Of HandleEnumerator.NativeProcessInfo) = Nothing
                If Not childrenByParent.TryGetValue(parentPid, list) Then
                    list = New List(Of HandleEnumerator.NativeProcessInfo)()
                    childrenByParent(parentPid) = list
                End If
                list.Add(p)
            Next

            ' Walk parent → grandparent → ... to build the ancestor spine.
            Dim chain As New List(Of HandleEnumerator.NativeProcessInfo)()
            Dim seen As New HashSet(Of Integer)()
            Dim cursor As HandleEnumerator.NativeProcessInfo = selected
            Do
                If Not seen.Add(cursor.ProcessId) Then Exit Do
                chain.Insert(0, cursor)
                Dim parentPid = cursor.ParentProcessId
                If parentPid <= 0 Then Exit Do
                Dim parentProc As HandleEnumerator.NativeProcessInfo = Nothing
                If Not byPid.TryGetValue(parentPid, parentProc) Then Exit Do
                If Not IsRealParent(parentProc, cursor) Then Exit Do
                cursor = parentProc
            Loop

            Dim parentNode As TreeNode = Nothing
            Dim selectedNode As TreeNode = Nothing
            For Each anc In chain
                Dim node = MakeNode(anc)
                If parentNode Is Nothing Then
                    _tree.Nodes.Add(node)
                Else
                    parentNode.Nodes.Add(node)
                End If
                If anc.ProcessId = _pid Then selectedNode = node
                parentNode = node
            Next

            AddDescendants(selectedNode, _pid, childrenByParent, New HashSet(Of Integer)())

            _tree.ExpandAll()

            If selectedNode IsNot Nothing Then
                selectedNode.NodeFont = _selectedFont
                selectedNode.EnsureVisible()
                _tree.SelectedNode = selectedNode
            End If

            Dim descendants = CountDescendants(_pid, childrenByParent, New HashSet(Of Integer)())
            _lblStatus.Text = $"PID {_pid} ({selected.ImageName}) — {chain.Count - 1} ancestor(s), {descendants} descendant(s)."
        Finally
            _tree.EndUpdate()
        End Try
    End Sub

    Private Shared Function IsRealParent(parent As HandleEnumerator.NativeProcessInfo,
                                         child As HandleEnumerator.NativeProcessInfo) As Boolean
        If parent Is Nothing OrElse child Is Nothing Then Return False
        If parent.StartTime.HasValue AndAlso child.StartTime.HasValue Then
            Return parent.StartTime.Value <= child.StartTime.Value
        End If
        Return True
    End Function

    Private Sub AddDescendants(parentNode As TreeNode, parentPid As Integer,
                               childrenByParent As Dictionary(Of Integer, List(Of HandleEnumerator.NativeProcessInfo)),
                               visited As HashSet(Of Integer))
        If parentNode Is Nothing Then Return
        If Not visited.Add(parentPid) Then Return
        Dim kids As List(Of HandleEnumerator.NativeProcessInfo) = Nothing
        If Not childrenByParent.TryGetValue(parentPid, kids) Then Return
        For Each c In kids.OrderBy(Function(x) x.ProcessId)
            Dim n = MakeNode(c)
            parentNode.Nodes.Add(n)
            AddDescendants(n, c.ProcessId, childrenByParent, visited)
        Next
    End Sub

    Private Function CountDescendants(parentPid As Integer,
                                      childrenByParent As Dictionary(Of Integer, List(Of HandleEnumerator.NativeProcessInfo)),
                                      visited As HashSet(Of Integer)) As Integer
        If Not visited.Add(parentPid) Then Return 0
        Dim kids As List(Of HandleEnumerator.NativeProcessInfo) = Nothing
        If Not childrenByParent.TryGetValue(parentPid, kids) Then Return 0
        Dim total = kids.Count
        For Each c In kids
            total += CountDescendants(c.ProcessId, childrenByParent, visited)
        Next
        Return total
    End Function

    ' Kill the selected process and every descendant.  Re-enumerates at
    ' click time because the tree in the UI may be stale — children can
    ' have exited (or been forked) between the last Refresh and now.
    ' We walk leaves-first so a parent that supervises its children
    ' doesn't get a chance to respawn them from its exit handler.
    Private Sub TerminateTree()
        Dim procs = HandleEnumerator.EnumerateProcessesNative(
            includeFullPath:=False,
            includePriorityClass:=False,
            includeCommandLine:=False,
            includeOwner:=False)

        Dim byPid As New Dictionary(Of Integer, HandleEnumerator.NativeProcessInfo)()
        For Each p In procs
            If p IsNot Nothing Then byPid(p.ProcessId) = p
        Next

        Dim root As HandleEnumerator.NativeProcessInfo = Nothing
        If Not byPid.TryGetValue(_pid, root) Then
            MessageBox.Show(Me, $"PID {_pid} is no longer running.", "Terminate Tree",
                            MessageBoxButtons.OK, MessageBoxIcon.Information)
            LoadTree()
            Return
        End If

        Dim childrenByParent As New Dictionary(Of Integer, List(Of HandleEnumerator.NativeProcessInfo))()
        For Each p In procs
            If p Is Nothing Then Continue For
            Dim parentPid = p.ParentProcessId
            If parentPid <= 0 Then Continue For
            Dim parentProc As HandleEnumerator.NativeProcessInfo = Nothing
            If Not byPid.TryGetValue(parentPid, parentProc) Then Continue For
            If Not IsRealParent(parentProc, p) Then Continue For

            Dim list As List(Of HandleEnumerator.NativeProcessInfo) = Nothing
            If Not childrenByParent.TryGetValue(parentPid, list) Then
                list = New List(Of HandleEnumerator.NativeProcessInfo)()
                childrenByParent(parentPid) = list
            End If
            list.Add(p)
        Next

        ' Post-order walk: descendants first, root last.  Duplicate PIDs
        ' can't appear because visited gates each PID once.
        Dim ordered As New List(Of HandleEnumerator.NativeProcessInfo)()
        Dim visited As New HashSet(Of Integer)()
        CollectPostOrder(root, childrenByParent, visited, ordered)

        Dim myPid = Environment.ProcessId
        Dim skippingSelf = ordered.Any(Function(p) p.ProcessId = myPid)
        If skippingSelf Then
            ordered.RemoveAll(Function(p) p.ProcessId = myPid)
        End If

        If ordered.Count = 0 Then
            MessageBox.Show(Me, "Nothing to terminate.", "Terminate Tree",
                            MessageBoxButtons.OK, MessageBoxIcon.Information)
            Return
        End If

        Dim preview As New StringBuilder()
        preview.AppendLine($"About to terminate {ordered.Count} process(es):")
        preview.AppendLine()
        Dim previewLimit = 20
        For i = 0 To Math.Min(previewLimit, ordered.Count) - 1
            preview.AppendLine($"  [{ordered(i).ProcessId}] {ordered(i).ImageName}")
        Next
        If ordered.Count > previewLimit Then
            preview.AppendLine($"  … and {ordered.Count - previewLimit} more")
        End If
        If skippingSelf Then
            preview.AppendLine()
            preview.AppendLine($"(procAnalyzer itself — PID {myPid} — will be skipped.)")
        End If
        preview.AppendLine()
        preview.AppendLine("Continue?")

        Dim confirm = MessageBox.Show(Me, preview.ToString(), "Confirm Terminate Tree",
                                      MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                                      MessageBoxDefaultButton.Button2)
        If confirm <> DialogResult.Yes Then Return

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim killed = 0
            Dim failed = 0
            For Each p In ordered
                Try
                    Using proc = Process.GetProcessById(p.ProcessId)
                        proc.Kill()
                        killed += 1
                        AppUtils.Log("ProcessTree", $"Terminated PID {p.ProcessId} ({p.ImageName})")
                    End Using
                Catch ex As ArgumentException
                    ' Process already exited between enumeration and Kill —
                    ' that's the goal here anyway, not a failure.
                Catch ex As Exception
                    failed += 1
                    AppUtils.Log("ProcessTree", $"Failed to terminate PID {p.ProcessId} ({p.ImageName}): {ex.Message}")
                End Try
            Next
            AppUtils.Log("ProcessTree", $"Terminate Tree: {killed} killed, {failed} failed{If(skippingSelf, " (self skipped)", "")}.")
        Finally
            Me.Cursor = Cursors.Default
        End Try

        LoadTree()
    End Sub

    Private Sub CollectPostOrder(node As HandleEnumerator.NativeProcessInfo,
                                 childrenByParent As Dictionary(Of Integer, List(Of HandleEnumerator.NativeProcessInfo)),
                                 visited As HashSet(Of Integer),
                                 sink As List(Of HandleEnumerator.NativeProcessInfo))
        If node Is Nothing Then Return
        If Not visited.Add(node.ProcessId) Then Return
        Dim kids As List(Of HandleEnumerator.NativeProcessInfo) = Nothing
        If childrenByParent.TryGetValue(node.ProcessId, kids) Then
            For Each c In kids
                CollectPostOrder(c, childrenByParent, visited, sink)
            Next
        End If
        sink.Add(node)
    End Sub

    ' OwnerDrawText fixes the bold-selected-node clip bug: in default draw mode,
    ' TreeView sizes each node's text slot from its own Font, not NodeFont, so a
    ' bold node paints into a slot sized for the regular font and its last
    ' character or two get chopped off. Here we measure with the node's actual
    ' font and paint into that rectangle, so bold nodes stay fully readable.
    ' We only own the text; TreeView still paints glyphs and lines (that's what
    ' OwnerDrawText means, as opposed to OwnerDrawAll).
    Private Sub Tree_DrawNode(sender As Object, e As DrawTreeNodeEventArgs)
        Dim node = e.Node
        If node Is Nothing OrElse String.IsNullOrEmpty(node.Text) Then
            e.DrawDefault = True
            Return
        End If

        Dim font As Font = If(node.NodeFont, _tree.Font)
        Dim selected As Boolean = (e.State And TreeNodeStates.Selected) <> 0
        Dim focused As Boolean = (e.State And TreeNodeStates.Focused) <> 0
        Dim treeFocused As Boolean = _tree.Focused

        ' Measure at the real font so the fill rectangle covers the bold glyphs
        ' end-to-end. TextRenderer.MeasureText matches TextRenderer.DrawText's
        ' own metrics (both use GDI); mixing with Graphics.MeasureString /
        ' DrawString would reintroduce a width mismatch.
        Dim textSize As Size = TextRenderer.MeasureText(e.Graphics, node.Text, font,
                                                        New Size(Integer.MaxValue, Integer.MaxValue),
                                                        TextFormatFlags.NoPadding)
        Dim textBounds As New Rectangle(node.Bounds.Left, node.Bounds.Top,
                                        textSize.Width + 2, node.Bounds.Height)

        Dim foreColor As Color
        If selected Then
            Dim backColor = If(treeFocused, SystemColors.Highlight, SystemColors.ControlLight)
            foreColor = If(treeFocused, SystemColors.HighlightText, _tree.ForeColor)
            Using brush As New SolidBrush(backColor)
                e.Graphics.FillRectangle(brush, textBounds)
            End Using
        Else
            foreColor = If(node.ForeColor <> Color.Empty, node.ForeColor, _tree.ForeColor)
        End If

        TextRenderer.DrawText(e.Graphics, node.Text, font, textBounds, foreColor,
                              TextFormatFlags.NoPadding Or TextFormatFlags.VerticalCenter Or
                              TextFormatFlags.Left Or TextFormatFlags.NoPrefix)

        If focused AndAlso treeFocused Then
            ControlPaint.DrawFocusRectangle(e.Graphics, textBounds)
        End If
    End Sub

    Private Function MakeNode(p As HandleEnumerator.NativeProcessInfo) As TreeNode
        Dim node As New TreeNode($"[{p.ProcessId}] {p.ImageName}") With {.Tag = p.ProcessId}

        Dim tip As New StringBuilder()
        tip.AppendLine($"PID: {p.ProcessId}")
        tip.AppendLine($"Parent PID: {p.ParentProcessId}")
        If Not String.IsNullOrWhiteSpace(p.FullPath) AndAlso
           Not String.Equals(p.FullPath, p.ImageName, StringComparison.OrdinalIgnoreCase) Then
            tip.AppendLine($"Path: {p.FullPath}")
        End If
        If p.StartTime.HasValue Then
            tip.AppendLine($"Started: {p.StartTime.Value:yyyy-MM-dd HH:mm:ss}")
        End If
        node.ToolTipText = tip.ToString().TrimEnd()
        Return node
    End Function
End Class
