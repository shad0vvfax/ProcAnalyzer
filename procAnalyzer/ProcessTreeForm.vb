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
            .Font = New Font("Segoe UI", 9.0!)
        }
        _selectedFont = New Font(_tree.Font, FontStyle.Bold)
        tbl.Controls.Add(_tree, 0, 1)

        Dim bottom As New FlowLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .FlowDirection = FlowDirection.RightToLeft,
            .AutoSize = True
        }
        tbl.Controls.Add(bottom, 0, 2)

        _btnRefresh = New Button() With {
            .Text = "Refresh",
            .AutoSize = True
        }
        AddHandler _btnRefresh.Click, Sub(s, e) LoadTree()
        bottom.Controls.Add(_btnRefresh)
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
