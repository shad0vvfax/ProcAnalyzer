Option Strict Off
Option Infer On

Imports System.IO
Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Threading.Tasks
Imports System.Xml.Linq

' =============================================================================
' TaskSchedulerForm — an in-app browser for the Windows Task Scheduler, built
' because taskschd.msc has no documented deep-link to a specific task. Can be
' opened standalone (More… → System-Wide Views → Task Scheduler (in app))
' or jumped-to from AutorunsForm's context menu for a selected row.
'
' Data source: late-bound Schedule.Service COM (ITaskService / ITaskFolder /
' IRegisteredTask / ITaskDefinition). Late binding avoids a project-level COM
' reference and matches the Option Strict Off convention used elsewhere in
' this project. Enumeration is a background Task because large task trees
' (fresh Windows 11 installs ship ~400 tasks) are slow to walk on cold caches.
' =============================================================================
Public Class TaskSchedulerForm
    Inherits Form

    Private ReadOnly _tree As TreeView
    Private ReadOnly _tabs As TabControl
    Private ReadOnly _txtFilter As TextBox
    Private ReadOnly _lblStatus As Label
    Private ReadOnly _btnMsc As Button
    Private ReadOnly _btnRefresh As Button

    ' Per-tab controls:
    Private ReadOnly _generalText As TextBox
    Private ReadOnly _triggersDgv As DataGridView
    Private ReadOnly _actionsDgv As DataGridView
    Private ReadOnly _settingsText As TextBox
    Private ReadOnly _xmlText As TextBox

    ' Pending jump-to task path (set by the two-arg constructor used from
    ' AutorunsForm). Applied once the tree has finished loading because the
    ' node for it may not exist until then.
    Private _pendingTaskPath As String = Nothing

    ' Flat path → tree node index, for both jump-to and the Filter box.
    Private ReadOnly _nodesByPath As New Dictionary(Of String, TreeNode)(StringComparer.OrdinalIgnoreCase)

    ' Full tree captured at load time so the filter can rebuild without a
    ' re-scan of the live Schedule.Service.
    Private _allTaskRows As New List(Of TaskSummary)()

    ' Cached COM root; held open for the lifetime of the form so repeated
    ' selections don't re-Connect() every click.
    Private _svc As Object = Nothing

    Private Structure TaskSummary
        Public FolderPath As String        ' "\Microsoft\Windows\Foo"
        Public Name As String              ' "SomeTask"
        Public FullPath As String          ' "\Microsoft\Windows\Foo\SomeTask"
        Public Enabled As Boolean
        Public Hidden As Boolean
    End Structure

    Public Sub New()
        Me.New(initialTaskPath:=Nothing)
    End Sub

    ' initialTaskPath is the full Task Scheduler path like
    '   "\Microsoft\Windows\.NET Framework\.NET Framework NGEN v4.0.30319"
    ' (what AutorunsForm already stores as Source + Name). Pass Nothing to
    ' open with no selection.
    Public Sub New(initialTaskPath As String)
        Me.Text = "Task Scheduler (in app)"
        Me.Size = New Drawing.Size(1200, 760)
        Me.MinimumSize = New Drawing.Size(900, 500)
        Me.StartPosition = FormStartPosition.CenterParent
        Me.Font = New Font("Segoe UI", 9.0!)

        _pendingTaskPath = NormaliseTaskPath(initialTaskPath)

        Dim root As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill, .ColumnCount = 1, .RowCount = 3, .Padding = New Padding(6)
        }
        root.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        root.RowStyles.Add(New RowStyle(SizeType.AutoSize))     ' filter + status
        root.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))  ' split pane
        root.RowStyles.Add(New RowStyle(SizeType.AutoSize))     ' buttons
        Me.Controls.Add(root)

        ' Row 0 — filter + status
        Dim topPanel As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill, .ColumnCount = 2, .RowCount = 1, .AutoSize = True,
            .Margin = New Padding(0, 0, 0, 4)
        }
        topPanel.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        topPanel.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        _txtFilter = New TextBox() With {.Width = 320, .PlaceholderText = "Filter task name or folder…",
                                          .Margin = New Padding(0, 3, 12, 0)}
        AddHandler _txtFilter.TextChanged, AddressOf OnFilterChanged
        _lblStatus = New Label() With {.Dock = DockStyle.Fill, .AutoEllipsis = True,
                                        .Text = "Loading task tree…",
                                        .TextAlign = ContentAlignment.MiddleLeft,
                                        .Margin = New Padding(0, 6, 0, 0)}
        topPanel.Controls.Add(_txtFilter, 0, 0)
        topPanel.Controls.Add(_lblStatus, 1, 0)
        root.Controls.Add(topPanel, 0, 0)

        ' Row 1 — tree | tabs. SplitterDistance is set after Shown because
        ' setting it at construction has no effect — the SplitContainer isn't
        ' sized yet and the write silently clamps against the control's default
        ' tiny ClientSize, which is what left the detail pane squeezed to the
        ' right edge in the first version.
        Dim split As New SplitContainer() With {
            .Dock = DockStyle.Fill, .Orientation = Orientation.Vertical,
            .Panel1MinSize = 200, .Panel2MinSize = 300
        }
        AddHandler Me.Shown, Sub()
                                 Try
                                     split.SplitterDistance = CInt(split.Width * 0.55)
                                 Catch
                                 End Try
                             End Sub
        _tree = New TreeView() With {
            .Dock = DockStyle.Fill, .HideSelection = False, .ShowRootLines = True,
            .ShowPlusMinus = True, .ShowLines = True, .Font = New Font("Segoe UI", 9.0!)
        }
        AddHandler _tree.AfterSelect, AddressOf OnTreeSelect
        split.Panel1.Controls.Add(_tree)

        _tabs = New TabControl() With {.Dock = DockStyle.Fill}
        Dim tabGeneral As New TabPage("General")
        _generalText = New TextBox() With {
            .Dock = DockStyle.Fill, .Multiline = True, .ReadOnly = True,
            .ScrollBars = ScrollBars.Both, .WordWrap = False,
            .Font = New Font("Consolas", 9.0!)
        }
        tabGeneral.Controls.Add(_generalText)
        _tabs.TabPages.Add(tabGeneral)

        Dim tabTriggers As New TabPage("Triggers")
        _triggersDgv = BuildListDgv({"Type", "Enabled", "Details"},
                                     New Integer() {160, 70, 760})
        tabTriggers.Controls.Add(_triggersDgv)
        _tabs.TabPages.Add(tabTriggers)

        Dim tabActions As New TabPage("Actions")
        _actionsDgv = BuildListDgv({"Type", "Details"},
                                    New Integer() {120, 870})
        tabActions.Controls.Add(_actionsDgv)
        _tabs.TabPages.Add(tabActions)

        Dim tabSettings As New TabPage("Settings")
        _settingsText = New TextBox() With {
            .Dock = DockStyle.Fill, .Multiline = True, .ReadOnly = True,
            .ScrollBars = ScrollBars.Both, .WordWrap = False,
            .Font = New Font("Consolas", 9.0!)
        }
        tabSettings.Controls.Add(_settingsText)
        _tabs.TabPages.Add(tabSettings)

        Dim tabXml As New TabPage("XML")
        _xmlText = New TextBox() With {
            .Dock = DockStyle.Fill, .Multiline = True, .ReadOnly = True,
            .ScrollBars = ScrollBars.Both, .WordWrap = False,
            .Font = New Font("Consolas", 9.0!)
        }
        tabXml.Controls.Add(_xmlText)
        _tabs.TabPages.Add(tabXml)

        split.Panel2.Controls.Add(_tabs)
        root.Controls.Add(split, 0, 1)

        ' Row 2 — buttons
        Dim btnRow As New FlowLayoutPanel() With {
            .Dock = DockStyle.Fill, .FlowDirection = FlowDirection.RightToLeft, .AutoSize = True
        }
        Dim btnClose As New Button() With {.Text = "Close", .AutoSize = True}
        AddHandler btnClose.Click, Sub() Me.Close()
        _btnMsc = New Button() With {.Text = "Windows Task Scheduler", .AutoSize = True}
        AddHandler _btnMsc.Click, Sub() OpenNativeMsc()
        _btnRefresh = New Button() With {.Text = "Refresh", .AutoSize = True}
        AddHandler _btnRefresh.Click, Sub() LoadTreeAsync().FireAndForget()
        btnRow.Controls.Add(btnClose)
        btnRow.Controls.Add(_btnMsc)
        btnRow.Controls.Add(_btnRefresh)
        root.Controls.Add(btnRow, 0, 2)

        AddHandler Me.Shown, Sub() LoadTreeAsync().FireAndForget()
        AddHandler Me.FormClosed, Sub() ReleaseCom()
    End Sub

    Private Function BuildListDgv(headers As String(), widths As Integer()) As DataGridView
        Dim g As New DataGridView() With {
            .Dock = DockStyle.Fill, .ReadOnly = True,
            .AllowUserToAddRows = False, .AllowUserToDeleteRows = False,
            .AllowUserToResizeRows = False, .MultiSelect = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            .RowHeadersVisible = False,
            .AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None
        }
        For i = 0 To headers.Length - 1
            g.Columns.Add(New DataGridViewTextBoxColumn() With {
                .HeaderText = headers(i), .Width = widths(i)
            })
        Next
        AppUtils.EnableDoubleBuffering(g)
        Return g
    End Function

    Private Shared Function NormaliseTaskPath(p As String) As String
        If String.IsNullOrWhiteSpace(p) Then Return Nothing
        Dim s = p.Trim()
        If Not s.StartsWith("\") Then s = "\" & s
        ' Collapse any accidental "\\" sequences that AutorunsForm might
        ' produce by concatenating Source + Name (Source already ends in \).
        While s.Contains("\\")
            s = s.Replace("\\", "\")
        End While
        Return s
    End Function

    ' ── Tree loading ───────────────────────────────────────────────────────

    Private Async Function LoadTreeAsync() As Task
        _btnRefresh.Enabled = False
        _lblStatus.Text = "Loading task tree…"
        _tree.Nodes.Clear()
        _nodesByPath.Clear()
        _allTaskRows.Clear()
        ClearDetailPanes()

        Dim rows As List(Of TaskSummary) = Nothing
        Dim err As String = Nothing
        Try
            rows = Await Task.Run(Function() EnumerateAll())
        Catch ex As Exception
            err = ex.Message
        End Try

        If rows Is Nothing Then
            _lblStatus.Text = $"Failed to load tasks: {err}"
            _btnRefresh.Enabled = True
            Return
        End If

        _allTaskRows = rows
        BuildTreeFromRows(rows)
        _lblStatus.Text = $"{rows.Count} task(s) across {CountFolders(rows)} folder(s)."
        _btnRefresh.Enabled = True

        If Not String.IsNullOrEmpty(_pendingTaskPath) Then
            Dim target = _pendingTaskPath
            _pendingTaskPath = Nothing
            TryJumpToTask(target)
        End If
    End Function

    Private Function EnumerateAll() As List(Of TaskSummary)
        Dim out As New List(Of TaskSummary)()
        If _svc Is Nothing Then
            _svc = CreateObject("Schedule.Service")
            _svc.Connect()
        End If
        Dim rootFolder = _svc.GetFolder("\")
        Walk(rootFolder, out)
        Return out
    End Function

    ' Recursive COM walk — GetFolders(0) returns subfolders, GetTasks(1)
    ' returns tasks (1 = include hidden).
    Private Sub Walk(folder As Object, acc As List(Of TaskSummary))
        Try
            Dim tasks = folder.GetTasks(1)
            For Each t As Object In tasks
                Try
                    acc.Add(New TaskSummary With {
                        .FolderPath = CStr(folder.Path),
                        .Name = CStr(t.Name),
                        .FullPath = CStr(t.Path),
                        .Enabled = CBool(t.Enabled),
                        .Hidden = TryHidden(t)
                    })
                Catch
                End Try
            Next
        Catch
            ' A folder we can't enumerate (ACL) just contributes nothing.
        End Try
        Try
            For Each sub_ As Object In folder.GetFolders(0)
                Walk(sub_, acc)
            Next
        Catch
        End Try
    End Sub

    Private Shared Function TryHidden(task As Object) As Boolean
        Try
            Return CBool(task.Definition.Settings.Hidden)
        Catch
            Return False
        End Try
    End Function

    Private Shared Function CountFolders(rows As List(Of TaskSummary)) As Integer
        Return rows.Select(Function(r) r.FolderPath).
                    Distinct(StringComparer.OrdinalIgnoreCase).Count()
    End Function

    Private Sub BuildTreeFromRows(rows As List(Of TaskSummary))
        _tree.BeginUpdate()
        Try
            Dim rootNode As New TreeNode("\") With {.Tag = Nothing}
            _tree.Nodes.Add(rootNode)
            _nodesByPath("\") = rootNode

            For Each r In rows.OrderBy(Function(x) x.FolderPath,
                                        StringComparer.OrdinalIgnoreCase).
                              ThenBy(Function(x) x.Name,
                                      StringComparer.OrdinalIgnoreCase)
                Dim folderNode = EnsureFolderNode(r.FolderPath)
                Dim leafText = r.Name
                If Not r.Enabled Then leafText &= "  (disabled)"
                If r.Hidden Then leafText &= "  (hidden)"
                Dim leaf As New TreeNode(leafText) With {.Tag = r.FullPath}
                folderNode.Nodes.Add(leaf)
                _nodesByPath(r.FullPath) = leaf
            Next
            rootNode.Expand()
            ' Expand the first level only — the full tree can be hundreds of
            ' folders deep across \Microsoft\Windows\*.
            For Each child As TreeNode In rootNode.Nodes
                If child.Nodes.Count > 0 Then child.Collapse()
            Next
        Finally
            _tree.EndUpdate()
        End Try
    End Sub

    Private Function EnsureFolderNode(folderPath As String) As TreeNode
        If String.IsNullOrEmpty(folderPath) OrElse folderPath = "\" Then
            Return _nodesByPath("\")
        End If
        Dim existing As TreeNode = Nothing
        If _nodesByPath.TryGetValue(folderPath, existing) Then Return existing

        ' Split into segments and walk from root, creating any missing folders.
        Dim segments = folderPath.TrimStart("\"c).Split("\"c)
        Dim parent = _nodesByPath("\")
        Dim running As String = ""
        For Each seg In segments
            running &= "\" & seg
            Dim found As TreeNode = Nothing
            If _nodesByPath.TryGetValue(running, found) Then
                parent = found
            Else
                Dim n As New TreeNode(seg) With {.Tag = running & "\"}
                parent.Nodes.Add(n)
                _nodesByPath(running) = n
                parent = n
            End If
        Next
        Return parent
    End Function

    Private Sub TryJumpToTask(fullPath As String)
        Dim node As TreeNode = Nothing
        If Not _nodesByPath.TryGetValue(fullPath, node) Then
            _lblStatus.Text = $"(task '{fullPath}' not found in current tree)"
            Return
        End If
        node.EnsureVisible()
        _tree.SelectedNode = node
        _tree.Focus()
    End Sub

    ' ── Selection → detail panes ───────────────────────────────────────────

    Private Sub OnTreeSelect(sender As Object, e As TreeViewEventArgs)
        ClearDetailPanes()
        Dim node = e.Node
        If node Is Nothing Then Return
        Dim tag = TryCast(node.Tag, String)
        If String.IsNullOrEmpty(tag) OrElse tag.EndsWith("\") Then
            ' Folder selection — show a tiny summary instead of task details.
            _generalText.Text = BuildFolderSummary(If(tag, "\"))
            Return
        End If
        Try
            PopulateFromTask(tag)
        Catch ex As Exception
            _generalText.Text = $"Error reading task '{tag}':{vbCrLf}{ex.Message}"
        End Try
    End Sub

    Private Function BuildFolderSummary(folderPath As String) As String
        Dim folderCanonical = folderPath.TrimEnd("\"c)
        If folderCanonical = "" Then folderCanonical = "\"
        Dim here = _allTaskRows.Where(Function(r)
                                          Return String.Equals(r.FolderPath, folderCanonical,
                                                                StringComparison.OrdinalIgnoreCase)
                                      End Function).ToList()
        Dim subfolderCount = _allTaskRows.Select(Function(r) r.FolderPath).
                                           Where(Function(f) f.StartsWith(folderCanonical & "\",
                                                                           StringComparison.OrdinalIgnoreCase)).
                                           Distinct(StringComparer.OrdinalIgnoreCase).Count()
        Dim sb As New StringBuilder()
        sb.AppendLine($"Folder: {folderCanonical}")
        sb.AppendLine($"Tasks directly in this folder: {here.Count}")
        sb.AppendLine($"Subfolders beneath: {subfolderCount}")
        Return sb.ToString()
    End Function

    Private Sub PopulateFromTask(fullPath As String)
        Dim slash = fullPath.LastIndexOf("\"c)
        Dim folderPart = If(slash <= 0, "\", fullPath.Substring(0, slash))
        If folderPart = "" Then folderPart = "\"
        Dim namePart = fullPath.Substring(slash + 1)

        If _svc Is Nothing Then
            _svc = CreateObject("Schedule.Service")
            _svc.Connect()
        End If
        Dim folder = _svc.GetFolder(folderPart)
        Dim task = folder.GetTask(namePart)
        Dim def = task.Definition

        ' General
        Dim sb As New StringBuilder()
        sb.AppendLine($"Name:          {task.Name}")
        sb.AppendLine($"Path:          {task.Path}")
        sb.AppendLine($"Enabled:       {task.Enabled}")
        sb.AppendLine($"State:         {StateLabel(CInt(task.State))}")
        sb.AppendLine($"Last Run:      {FormatDate(task.LastRunTime)}")
        sb.AppendLine($"Next Run:      {FormatDate(task.NextRunTime)}")
        sb.AppendLine($"Last Result:   0x{CInt(task.LastTaskResult):X8}  ({task.LastTaskResult})")
        sb.AppendLine($"Missed Runs:   {task.NumberOfMissedRuns}")
        sb.AppendLine()
        Try
            Dim ri = def.RegistrationInfo
            sb.AppendLine($"Author:        {CStrOrEmpty(ri.Author)}")
            sb.AppendLine($"Description:   {CStrOrEmpty(ri.Description)}")
            sb.AppendLine($"URI:           {CStrOrEmpty(ri.URI)}")
            sb.AppendLine($"Source:        {CStrOrEmpty(ri.Source)}")
            sb.AppendLine($"Date:          {CStrOrEmpty(ri.Date)}")
            sb.AppendLine($"Version:       {CStrOrEmpty(ri.Version)}")
        Catch
        End Try
        sb.AppendLine()
        Try
            Dim pr = def.Principal
            sb.AppendLine($"Principal:     {CStrOrEmpty(pr.UserId)}")
            sb.AppendLine($"Run Level:    {RunLevelLabel(CInt(pr.RunLevel))}")
            sb.AppendLine($"Logon Type:   {LogonTypeLabel(CInt(pr.LogonType))}")
            Try : sb.AppendLine($"Group ID:     {CStrOrEmpty(pr.GroupId)}") : Catch : End Try
        Catch
        End Try
        _generalText.Text = sb.ToString()

        ' Triggers
        _triggersDgv.Rows.Clear()
        Try
            For Each tr As Object In def.Triggers
                Dim typeLabel = TriggerTypeLabel(CInt(tr.Type))
                Dim enabled As Boolean = True
                Try : enabled = CBool(tr.Enabled) : Catch : End Try
                _triggersDgv.Rows.Add(typeLabel, enabled.ToString(), DescribeTrigger(tr))
            Next
        Catch
        End Try

        ' Actions
        _actionsDgv.Rows.Clear()
        Try
            For Each ac As Object In def.Actions
                Dim typeLabel = ActionTypeLabel(CInt(ac.Type))
                _actionsDgv.Rows.Add(typeLabel, DescribeAction(ac))
            Next
        Catch
        End Try

        ' Settings
        Dim ssb As New StringBuilder()
        Try
            Dim st = def.Settings
            ssb.AppendLine($"Enabled:                       {st.Enabled}")
            ssb.AppendLine($"Hidden:                        {st.Hidden}")
            ssb.AppendLine($"DisallowStartIfOnBatteries:    {st.DisallowStartIfOnBatteries}")
            ssb.AppendLine($"StopIfGoingOnBatteries:        {st.StopIfGoingOnBatteries}")
            ssb.AppendLine($"AllowDemandStart:              {st.AllowDemandStart}")
            ssb.AppendLine($"StartWhenAvailable:            {st.StartWhenAvailable}")
            ssb.AppendLine($"RunOnlyIfIdle:                 {st.RunOnlyIfIdle}")
            ssb.AppendLine($"RunOnlyIfNetworkAvailable:     {st.RunOnlyIfNetworkAvailable}")
            ssb.AppendLine($"WakeToRun:                     {st.WakeToRun}")
            ssb.AppendLine($"AllowHardTerminate:            {st.AllowHardTerminate}")
            ssb.AppendLine($"ExecutionTimeLimit:            {CStrOrEmpty(st.ExecutionTimeLimit)}")
            ssb.AppendLine($"Priority:                      {st.Priority}")
            Try : ssb.AppendLine($"Compatibility:                 {CompatibilityLabel(CInt(st.Compatibility))}") : Catch : End Try
            Try : ssb.AppendLine($"MultipleInstances:             {MultipleInstancesLabel(CInt(st.MultipleInstances))}") : Catch : End Try
            Try : ssb.AppendLine($"RestartCount:                  {st.RestartCount}") : Catch : End Try
            Try : ssb.AppendLine($"RestartInterval:               {CStrOrEmpty(st.RestartInterval)}") : Catch : End Try
            Try : ssb.AppendLine($"DeleteExpiredTaskAfter:        {CStrOrEmpty(st.DeleteExpiredTaskAfter)}") : Catch : End Try
        Catch
        End Try
        _settingsText.Text = ssb.ToString()

        ' XML — pretty-print if possible, raw otherwise.
        Dim xml As String = ""
        Try
            xml = CStr(task.Xml)
        Catch
        End Try
        _xmlText.Text = PrettyXml(xml)
    End Sub

    Private Shared Function PrettyXml(xml As String) As String
        If String.IsNullOrEmpty(xml) Then Return ""
        Try
            Dim doc = XDocument.Parse(xml)
            Return doc.ToString()
        Catch
            Return xml
        End Try
    End Function

    ' ── Labels for enum values ─────────────────────────────────────────────

    Private Shared Function TriggerTypeLabel(code As Integer) As String
        Select Case code
            Case 0 : Return "Event (0)"
            Case 1 : Return "Time (1)"
            Case 2 : Return "Daily (2)"
            Case 3 : Return "Weekly (3)"
            Case 4 : Return "Monthly (4)"
            Case 5 : Return "MonthlyDOW (5)"
            Case 6 : Return "Idle (6)"
            Case 7 : Return "Registration (7)"
            Case 8 : Return "Boot (8)"
            Case 9 : Return "Logon (9)"
            Case 11 : Return "SessionStateChange (11)"
            Case 12 : Return "Custom (12)"
            Case Else : Return $"Unknown ({code})"
        End Select
    End Function

    Private Shared Function ActionTypeLabel(code As Integer) As String
        Select Case code
            Case 0 : Return "Exec (0)"
            Case 5 : Return "ComHandler (5)"
            Case 6 : Return "SendEmail (6)"
            Case 7 : Return "ShowMessage (7)"
            Case Else : Return $"Unknown ({code})"
        End Select
    End Function

    Private Shared Function StateLabel(code As Integer) As String
        Select Case code
            Case 0 : Return "Unknown"
            Case 1 : Return "Disabled"
            Case 2 : Return "Queued"
            Case 3 : Return "Ready"
            Case 4 : Return "Running"
            Case Else : Return $"({code})"
        End Select
    End Function

    Private Shared Function RunLevelLabel(code As Integer) As String
        Select Case code
            Case 0 : Return "LUA (0 — limited user)"
            Case 1 : Return "Highest (1 — elevated)"
            Case Else : Return $"({code})"
        End Select
    End Function

    Private Shared Function LogonTypeLabel(code As Integer) As String
        Select Case code
            Case 0 : Return "None"
            Case 1 : Return "Password"
            Case 2 : Return "S4U (no password stored)"
            Case 3 : Return "InteractiveToken"
            Case 4 : Return "Group"
            Case 5 : Return "ServiceAccount"
            Case 6 : Return "InteractiveTokenOrPassword"
            Case Else : Return $"({code})"
        End Select
    End Function

    Private Shared Function CompatibilityLabel(code As Integer) As String
        Select Case code
            Case 0 : Return "AT (0)"
            Case 1 : Return "V1 (1 — Windows XP)"
            Case 2 : Return "V2 (2 — Vista / 2008)"
            Case 3 : Return "V2_1 (3 — Win7 / 2008 R2)"
            Case 4 : Return "V2_2 (4 — Win8 / 2012)"
            Case 5 : Return "V2_3 (5 — Win10)"
            Case 6 : Return "V2_4 (6 — Win10+)"
            Case Else : Return $"({code})"
        End Select
    End Function

    Private Shared Function MultipleInstancesLabel(code As Integer) As String
        Select Case code
            Case 0 : Return "Parallel"
            Case 1 : Return "Queue"
            Case 2 : Return "IgnoreNew"
            Case 3 : Return "StopExisting"
            Case Else : Return $"({code})"
        End Select
    End Function

    ' ── Trigger / action detail formatters ─────────────────────────────────

    Private Shared Function DescribeTrigger(tr As Object) As String
        Dim sb As New StringBuilder()
        Try : AppendIfSet(sb, "Id", tr.Id) : Catch : End Try
        Try : AppendIfSet(sb, "StartBoundary", tr.StartBoundary) : Catch : End Try
        Try : AppendIfSet(sb, "EndBoundary", tr.EndBoundary) : Catch : End Try
        Try : AppendIfSet(sb, "ExecutionTimeLimit", tr.ExecutionTimeLimit) : Catch : End Try
        Dim type As Integer = -1
        Try : type = CInt(tr.Type) : Catch : End Try
        Select Case type
            Case 9    ' Logon
                Try : AppendIfSet(sb, "UserId", tr.UserId) : Catch : End Try
                Try : AppendIfSet(sb, "Delay", tr.Delay) : Catch : End Try
            Case 2, 3, 4, 5     ' Daily/Weekly/Monthly*
                Try : AppendIfSet(sb, "RandomDelay", tr.RandomDelay) : Catch : End Try
            Case 0    ' Event
                Try : AppendIfSet(sb, "Subscription", tr.Subscription) : Catch : End Try
                Try : AppendIfSet(sb, "Delay", tr.Delay) : Catch : End Try
            Case 8    ' Boot
                Try : AppendIfSet(sb, "Delay", tr.Delay) : Catch : End Try
            Case 11   ' SessionStateChange
                Try : AppendIfSet(sb, "StateChange", tr.StateChange) : Catch : End Try
                Try : AppendIfSet(sb, "UserId", tr.UserId) : Catch : End Try
        End Select
        Try
            Dim rep = tr.Repetition
            Try : AppendIfSet(sb, "Repetition.Interval", rep.Interval) : Catch : End Try
            Try : AppendIfSet(sb, "Repetition.Duration", rep.Duration) : Catch : End Try
        Catch
        End Try
        Return sb.ToString().TrimEnd(";"c, " "c)
    End Function

    Private Shared Function DescribeAction(ac As Object) As String
        Dim sb As New StringBuilder()
        Dim type As Integer = -1
        Try : type = CInt(ac.Type) : Catch : End Try
        Select Case type
            Case 0    ' Exec
                Try : AppendIfSet(sb, "Path", ac.Path) : Catch : End Try
                Try : AppendIfSet(sb, "Arguments", ac.Arguments) : Catch : End Try
                Try : AppendIfSet(sb, "WorkingDirectory", ac.WorkingDirectory) : Catch : End Try
            Case 5    ' ComHandler
                Try : AppendIfSet(sb, "ClassId", ac.ClassId) : Catch : End Try
                Try : AppendIfSet(sb, "Data", ac.Data) : Catch : End Try
            Case 6    ' SendEmail (deprecated)
                Try : AppendIfSet(sb, "From", ac.From) : Catch : End Try
                Try : AppendIfSet(sb, "To", ac.To) : Catch : End Try
                Try : AppendIfSet(sb, "Subject", ac.Subject) : Catch : End Try
            Case 7    ' ShowMessage (deprecated)
                Try : AppendIfSet(sb, "Title", ac.Title) : Catch : End Try
                Try : AppendIfSet(sb, "MessageBody", ac.MessageBody) : Catch : End Try
        End Select
        Return sb.ToString().TrimEnd(";"c, " "c)
    End Function

    Private Shared Sub AppendIfSet(sb As StringBuilder, name As String, value As Object)
        Dim s = CStrOrEmpty(value)
        If String.IsNullOrEmpty(s) Then Return
        If sb.Length > 0 Then sb.Append("; ")
        sb.Append(name) : sb.Append("=") : sb.Append(s)
    End Sub

    Private Shared Function CStrOrEmpty(value As Object) As String
        If value Is Nothing Then Return ""
        Try : Return value.ToString() : Catch : Return "" : End Try
    End Function

    Private Shared Function FormatDate(value As Object) As String
        Dim s = CStrOrEmpty(value)
        If String.IsNullOrEmpty(s) Then Return "(never)"
        Return s
    End Function

    ' ── Filter / COM housekeeping / native launch ──────────────────────────

    Private Sub OnFilterChanged(sender As Object, e As EventArgs)
        Dim needle = _txtFilter.Text.Trim()
        If String.IsNullOrEmpty(needle) Then
            ' Restore full tree (cheaper to rebuild than track hidden nodes).
            _tree.Nodes.Clear()
            _nodesByPath.Clear()
            BuildTreeFromRows(_allTaskRows)
            Return
        End If
        Dim matching = _allTaskRows.Where(Function(r)
                                              Return r.Name.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0 OrElse
                                                     r.FolderPath.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0
                                          End Function).ToList()
        _tree.Nodes.Clear()
        _nodesByPath.Clear()
        BuildTreeFromRows(matching)
        _lblStatus.Text = $"Filter: {matching.Count} task(s) match"
    End Sub

    Private Sub OpenNativeMsc()
        Try
            Process.Start(New ProcessStartInfo("taskschd.msc") With {.UseShellExecute = True})
        Catch ex As Exception
            MessageBox.Show(Me, $"Could not open Task Scheduler: {ex.Message}",
                            "Open in Task Scheduler", MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End Try
    End Sub

    Private Sub ClearDetailPanes()
        _generalText.Text = ""
        _settingsText.Text = ""
        _xmlText.Text = ""
        _triggersDgv.Rows.Clear()
        _actionsDgv.Rows.Clear()
    End Sub

    Private Sub ReleaseCom()
        Try
            If _svc IsNot Nothing AndAlso Marshal.IsComObject(_svc) Then
                Marshal.FinalReleaseComObject(_svc)
            End If
        Catch
        End Try
        _svc = Nothing
    End Sub

End Class
