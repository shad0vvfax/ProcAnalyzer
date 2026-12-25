Option Explicit On
Imports System.Threading.Tasks
Imports ScintillaNET

Public Class MainAppForm

    ' The Designer still owns TxtDbg as a TextBox (so re-opening the
    ' designer doesn't break — Scintilla isn't toolbox-registered).  At
    ' Load we hot-swap it for a Scintilla log view with matching bounds
    ' and route DebugLog writes to the swapped-in control.
    Private _dbgLog As Scintilla

    ' Sandbox launch controls are the Designer-bound bLaunch, cbSandbox,
    ' cbCaps, and bKoc controls next to TextBox1.  bKoc is a plain Button
    ' rather than a CheckBox, so we track its toggle state manually and
    ' reflect it via BackColor.
    Private _killOnClose As Boolean = False
    Private ReadOnly _kocOffColor As Color = SystemColors.Control
    Private ReadOnly _kocOnColor As Color = Color.LightYellow

    ' Preset capability sets exposed via the cbCaps dropdown.  Index ↔ flags.
    Private ReadOnly _capPresets As (Name As String, Caps As SandboxLauncher.AcCapabilities)() = {
        ("Caps: None", SandboxLauncher.AcCapabilities.None),
        ("Caps: Internet", SandboxLauncher.AcCapabilities.InternetClient),
        ("Caps: Internet+LAN", SandboxLauncher.AcCapabilities.InternetClient Or
                               SandboxLauncher.AcCapabilities.PrivateNetworkClientServer),
        ("Caps: User Libs", SandboxLauncher.AcCapabilities.DocumentsLibrary Or
                            SandboxLauncher.AcCapabilities.PicturesLibrary Or
                            SandboxLauncher.AcCapabilities.MusicLibrary Or
                            SandboxLauncher.AcCapabilities.VideosLibrary),
        ("Caps: Net+Libs", SandboxLauncher.AcCapabilities.InternetClient Or
                           SandboxLauncher.AcCapabilities.PrivateNetworkClientServer Or
                           SandboxLauncher.AcCapabilities.DocumentsLibrary Or
                           SandboxLauncher.AcCapabilities.PicturesLibrary Or
                           SandboxLauncher.AcCapabilities.MusicLibrary Or
                           SandboxLauncher.AcCapabilities.VideosLibrary Or
                           SandboxLauncher.AcCapabilities.RemovableStorage)
    }

    Sub RestartAsAdmin()
        Dim exeName = Process.GetCurrentProcess().MainModule?.FileName
        If String.IsNullOrEmpty(exeName) Then Return

        Dim startInfo As New ProcessStartInfo(exeName)

        startInfo.UseShellExecute = True
        startInfo.Verb = "runas"
        Try
            Process.Start(startInfo)
            Application.Exit()
        Catch ex As Exception
            MessageBox.Show(Me, "Administrator privileges are required.")
        End Try
    End Sub

    Private Function LaunchProc(sPath As String, Optional sArgs As String = "") As Integer
        Dim pInfo As New ProcessStartInfo(sPath)
        Try
            pInfo.Arguments = sArgs
            Using pStart As New Process
                pStart.StartInfo = pInfo
                pStart.Start()
                LaunchProc = pStart.Id
            End Using
        Catch ex As Exception
            LaunchProc = -1
            AppUtils.Log("MainApp", $"ERROR: {ex.GetType.FullName}: {ex.Message}")
        End Try
    End Function

    Private Async Function EnumProcs() As Task

        AppUtils.Log("EnumProcs", "=== START ===")

        ' Disable the button while the enumeration runs so the user can't
        ' trigger a second concurrent scan.
        ToolStripButtonEnumProcs.Enabled = False
        Me.Cursor = Cursors.WaitCursor

        ' Rebuild columns on the UI thread before going async.
        Dgv1.SuspendLayout()
        Dgv1.Columns.Clear()
        Dgv1.Rows.Clear()

        Dgv1.Columns.Add(New DataGridViewTextBoxColumn() With {
            .HeaderText = "PID", .Width = 70, .ReadOnly = True
        })
        Dgv1.Columns.Add(New DataGridViewTextBoxColumn() With {
            .HeaderText = "PPID", .Width = 70, .ReadOnly = True
        })
        Dgv1.Columns.Add(New DataGridViewTextBoxColumn() With {
            .HeaderText = "Name", .Width = 200, .ReadOnly = True
        })
        Dgv1.Columns.Add(New DataGridViewTextBoxColumn() With {
            .HeaderText = "Full Path", .Width = 250, .ReadOnly = True
        })
        Dgv1.Columns.Add(New DataGridViewTextBoxColumn() With {
            .HeaderText = "Memory (MB)", .Width = 70, .ReadOnly = True
        })
        Dgv1.Columns.Add(New DataGridViewTextBoxColumn() With {
            .HeaderText = "Handles", .Width = 70, .ReadOnly = True
        })
        Dgv1.Columns.Add(New DataGridViewTextBoxColumn() With {
            .HeaderText = "Threads", .Width = 70, .ReadOnly = True
        })
        Dgv1.Columns.Add(New DataGridViewTextBoxColumn() With {
            .HeaderText = "Base Pri", .Width = 70, .ReadOnly = True
        })
        Dgv1.Columns.Add(New DataGridViewTextBoxColumn() With {
            .HeaderText = "Priority Class", .Width = 100, .ReadOnly = True
        })
        Dgv1.Columns.Add(New DataGridViewTextBoxColumn() With {
            .HeaderText = "Bitness", .Width = 70, .ReadOnly = True
        })
        Dgv1.Columns.Add(New DataGridViewTextBoxColumn() With {
            .HeaderText = "CFG", .Width = 50, .ReadOnly = True
        })
        Dgv1.Columns.Add(New DataGridViewTextBoxColumn() With {
            .HeaderText = "Sandbox", .Width = 120, .ReadOnly = True
        })
        Dgv1.Columns.Add(New DataGridViewTextBoxColumn() With {
            .HeaderText = "Command Line", .Width = 250, .ReadOnly = True
        })
        Dgv1.Columns.Add(New DataGridViewTextBoxColumn() With {
            .HeaderText = "Owner", .Width = 225, .ReadOnly = True
        })

        Dgv1.ResumeLayout()

        Try
            ' ── Enumerate on background thread (OpenProcess × N can be slow) ──
            Dim procs = Await Task.Run(Function()
                                           Return HandleEnumerator.EnumerateProcessesNative(
                                               includeFullPath:=True,
                                               includePriorityClass:=True, includeCommandLine:=True, includeOwner:=True,
                                               debugAction:=AddressOf DebugLog)
                                       End Function)

            AppUtils.Log("EnumProcs", $"Retrieved {procs.Count} processes")

            ' Bitness/CFG/Sandbox each need a per-process OpenProcess + query
            ' — compute them off the UI thread alongside the rest of the
            ' (already background) enumeration work rather than during
            ' row-building.
            Dim attrsByPid = Await Task.Run(Function()
                                                Dim d As New Dictionary(Of Integer, (Bitness As String, Cfg As String, Sandbox As String))
                                                For Each p In procs
                                                    d(p.ProcessId) = (XExeAndXDll.GetProcessBitnessLabel(p.ProcessId),
                                                                       XExeAndXDll.GetProcessCfgStatus(p.ProcessId),
                                                                       ProcessSecurityInfo.GetSandboxLabel(p.ProcessId))
                                                Next
                                                Return d
                                            End Function)

            ' ── Build rows and push to the grid on the UI thread ──────────────
            Dim rowList As New List(Of DataGridViewRow)(procs.Count)

            For Each p In procs
                Dim attrs = attrsByPid(p.ProcessId)
                Dim row As New DataGridViewRow()
                row.CreateCells(Dgv1,
                                p.ProcessId,
                                p.ParentProcessId,
                                p.ImageName,
                                p.FullPath,
                                p.WorkingSetMB.ToString("F2"),
                                p.HandleCount,
                                p.ThreadCount,
                                p.BasePriority,
                                p.PriorityClassName,
                                attrs.Bitness,
                                attrs.Cfg,
                                attrs.Sandbox,
                                p.CommandLine,
                                p.Owner)
                rowList.Add(row)
            Next

            Dgv1.SuspendLayout()
            Try
                If rowList.Count > 0 Then Dgv1.Rows.AddRange(rowList.ToArray())
            Finally
                Dgv1.ResumeLayout()
            End Try

        Catch ex As Exception
            AppUtils.Log("EnumProcs", $"FATAL ERROR in process enumeration: {ex.GetType.FullName}: {ex.Message}")
            AppUtils.Log("EnumProcs", $"StackTrace: {ex.StackTrace}")
        Finally
            ToolStripButtonEnumProcs.Enabled = True
            Me.Cursor = Cursors.Default
        End Try

        AppUtils.Log("EnumProcs", "=== COMPLETE ===")

    End Function

    ' Polling toggle: when on, a UI-thread timer re-enumerates every
    ' POLL_INTERVAL_MS, flips rows whose PID is gone to red, appends rows
    ' for PIDs that have appeared since the last tick in green, and updates
    ' the form caption with active/dead counts.  Existing rows are never
    ' rebuilt, so selection, scroll position, and context menus are
    ' untouched.  Turning the toggle off stops the timer; existing red/
    ' green rows stay coloured until the next full Enum Procs rebuild.
    Private _pollTimer As System.Windows.Forms.Timer
    Private _polling As Boolean = False
    Private ReadOnly _pollOffColor As Color = SystemColors.Control
    Private ReadOnly _pollOnColor As Color = Color.LightGreen
    Private ReadOnly _deadRowColor As Color = Color.LightCoral
    Private ReadOnly _newRowColor As Color = Color.LightGreen
    Private Const POLL_INTERVAL_MS As Integer = 2000
    Private Const _baseTitle As String = "ProcAnalyzer"

    ' PID → when it was first seen dead / first seen new.  Populated when a
    ' row transitions state in PollTimer_Tick; consulted to decide when to
    ' trim a dead row or fade a green highlight.  Keyed by PID rather than
    ' the row reference so a PID-reuse into a new row starts a fresh timer.
    Private ReadOnly _deadSince As New Dictionary(Of Integer, DateTime)
    Private ReadOnly _newSince As New Dictionary(Of Integer, DateTime)

    Private Async Sub Button1_Click(sender As Object, e As EventArgs) Handles ToolStripButtonEnumProcs.Click
        If _polling Then
            StopPolling()
        Else
            Await EnumProcs()
            ' Fresh enumeration — drop any carried-over state from a prior
            ' polling session so re-dead PIDs get a fresh retention timer.
            _deadSince.Clear()
            _newSince.Clear()
            UpdateProcCountCaption()
            StartPolling()
        End If
    End Sub

    Private Sub StartPolling()
        If _pollTimer Is Nothing Then
            _pollTimer = New System.Windows.Forms.Timer() With {.Interval = POLL_INTERVAL_MS}
            AddHandler _pollTimer.Tick, AddressOf PollTimer_Tick
        End If
        _polling = True
        ToolStripButtonEnumProcs.BackColor = _pollOnColor
        _pollTimer.Start()
    End Sub

    Private Sub StopPolling()
        _pollTimer?.Stop()
        _polling = False
        ToolStripButtonEnumProcs.BackColor = _pollOffColor
    End Sub

    Private Async Sub PollTimer_Tick(sender As Object, e As EventArgs)
        ' Snapshot Dgv1's known PIDs on the UI thread before going async.
        Dim knownPids As New HashSet(Of Integer)
        For Each row As DataGridViewRow In Dgv1.Rows
            Dim pidObj = row.Cells(0).Value
            If pidObj Is Nothing Then Continue For
            Dim pid As Integer
            If Integer.TryParse(pidObj.ToString(), pid) Then knownPids.Add(pid)
        Next

        Dim livePids As HashSet(Of Integer) = Nothing
        Dim newProcs As List(Of HandleEnumerator.NativeProcessInfo) = Nothing
        Dim newAttrs As Dictionary(Of Integer, (Bitness As String, Cfg As String, Sandbox As String)) = Nothing
        Try
            Dim result = Await Task.Run(Function()
                                            Dim procs = HandleEnumerator.EnumerateProcessesNative(
                                                includeFullPath:=True,
                                                includePriorityClass:=True, includeCommandLine:=True, includeOwner:=True,
                                                debugAction:=Nothing)
                                            Dim live As New HashSet(Of Integer)(procs.Count)
                                            Dim added As New List(Of HandleEnumerator.NativeProcessInfo)
                                            For Each p In procs
                                                live.Add(p.ProcessId)
                                                If Not knownPids.Contains(p.ProcessId) Then added.Add(p)
                                            Next
                                            Dim d As New Dictionary(Of Integer, (Bitness As String, Cfg As String, Sandbox As String))
                                            For Each p In added
                                                d(p.ProcessId) = (XExeAndXDll.GetProcessBitnessLabel(p.ProcessId),
                                                                  XExeAndXDll.GetProcessCfgStatus(p.ProcessId),
                                                                  ProcessSecurityInfo.GetSandboxLabel(p.ProcessId))
                                            Next
                                            Return (live, added, d)
                                        End Function)
            livePids = result.live
            newProcs = result.added
            newAttrs = result.d
        Catch ex As Exception
            AppUtils.Log("PollProcs", $"ERROR: {ex.GetType.FullName}: {ex.Message}")
            Return
        End Try

        If Not _polling OrElse Dgv1.IsDisposed Then Return

        Dim now = DateTime.UtcNow
        Dim retentionSecs = AppSettings.DeadProcessRetentionSeconds
        Dim highlightSecs = AppSettings.NewProcessHighlightSeconds

        ' Flip newly-dead rows red and stamp the time of death.  A row that
        ' was already red from an earlier tick keeps its original stamp so
        ' retention counts from first death, not every revisit.
        For Each row As DataGridViewRow In Dgv1.Rows
            Dim pidObj = row.Cells(0).Value
            If pidObj Is Nothing Then Continue For
            Dim pid As Integer
            If Not Integer.TryParse(pidObj.ToString(), pid) Then Continue For
            If Not livePids.Contains(pid) Then
                If row.DefaultCellStyle.BackColor <> _deadRowColor Then
                    row.DefaultCellStyle.BackColor = _deadRowColor
                End If
                If Not _deadSince.ContainsKey(pid) Then _deadSince(pid) = now
            End If
        Next

        ' Append rows for PIDs that appeared since the last tick, tinted green.
        If newProcs.Count > 0 Then
            Dim rowList As New List(Of DataGridViewRow)(newProcs.Count)
            For Each p In newProcs
                Dim attrs = newAttrs(p.ProcessId)
                Dim row As New DataGridViewRow()
                row.CreateCells(Dgv1,
                                p.ProcessId,
                                p.ParentProcessId,
                                p.ImageName,
                                p.FullPath,
                                p.WorkingSetMB.ToString("F2"),
                                p.HandleCount,
                                p.ThreadCount,
                                p.BasePriority,
                                p.PriorityClassName,
                                attrs.Bitness,
                                attrs.Cfg,
                                attrs.Sandbox,
                                p.CommandLine,
                                p.Owner)
                row.DefaultCellStyle.BackColor = _newRowColor
                rowList.Add(row)
                _newSince(p.ProcessId) = now
                ' Reusing a PID that was previously dead: scrub the stale
                ' retention timer so it doesn't trim the new row.
                _deadSince.Remove(p.ProcessId)
            Next
            Dgv1.SuspendLayout()
            Try
                Dgv1.Rows.AddRange(rowList.ToArray())
            Finally
                Dgv1.ResumeLayout()
            End Try

            ' DataGridView drops new rows at the bottom regardless of the
            ' current sort; re-apply the active sort so appended rows land
            ' in their proper place.
            If Dgv1.SortedColumn IsNot Nothing AndAlso Dgv1.SortOrder <> SortOrder.None Then
                Dim dir = If(Dgv1.SortOrder = SortOrder.Descending,
                             System.ComponentModel.ListSortDirection.Descending,
                             System.ComponentModel.ListSortDirection.Ascending)
                Dgv1.Sort(Dgv1.SortedColumn, dir)
            End If

            ' Any cached F3 / Shift+F3 match indices now point at the wrong
            ' rows (appended and possibly re-sorted).  Drop them so the next
            ' navigation step forces a fresh search instead of jumping to a
            ' stale index.
            _dgv1SearchState.MatchedRows = Nothing
            _dgv1SearchState.LastMatchIndex = -1
        End If

        ' Fade green highlights that have outlived highlight_seconds.
        If highlightSecs > 0 AndAlso _newSince.Count > 0 Then
            Dim fadePids As New List(Of Integer)
            For Each kv In _newSince
                If (now - kv.Value).TotalSeconds >= highlightSecs Then fadePids.Add(kv.Key)
            Next
            If fadePids.Count > 0 Then
                Dim fadeSet As New HashSet(Of Integer)(fadePids)
                For Each row As DataGridViewRow In Dgv1.Rows
                    Dim pidObj = row.Cells(0).Value
                    If pidObj Is Nothing Then Continue For
                    Dim pid As Integer
                    If Not Integer.TryParse(pidObj.ToString(), pid) Then Continue For
                    If fadeSet.Contains(pid) AndAlso row.DefaultCellStyle.BackColor = _newRowColor Then
                        row.DefaultCellStyle.BackColor = Color.Empty
                    End If
                Next
                For Each pid In fadePids
                    _newSince.Remove(pid)
                Next
            End If
        End If

        ' Trim dead rows that have outlived retention_seconds.  Collect
        ' indices first and remove back-to-front — DataGridViewRowCollection
        ' doesn't tolerate mutation during a For Each walk.
        If retentionSecs > 0 AndAlso _deadSince.Count > 0 Then
            Dim trimPids As New HashSet(Of Integer)
            For Each kv In _deadSince
                If (now - kv.Value).TotalSeconds >= retentionSecs Then trimPids.Add(kv.Key)
            Next
            If trimPids.Count > 0 Then
                Dim trimIndices As New List(Of Integer)
                Dim trimmedPids As New List(Of Integer)
                For i = 0 To Dgv1.Rows.Count - 1
                    Dim pidObj = Dgv1.Rows(i).Cells(0).Value
                    If pidObj Is Nothing Then Continue For
                    Dim pid As Integer
                    If Not Integer.TryParse(pidObj.ToString(), pid) Then Continue For
                    If Not trimPids.Contains(pid) Then Continue For
                    ' Don't yank a row the user currently has selected — a
                    ' toolbar click would silently retarget to whichever row
                    ' WinForms moves CurrentRow to.  Keep the _deadSince
                    ' entry so the next tick trims it once deselected.
                    If Dgv1.Rows(i).Selected Then Continue For
                    trimIndices.Add(i)
                    trimmedPids.Add(pid)
                Next
                For i = trimIndices.Count - 1 To 0 Step -1
                    Dgv1.Rows.RemoveAt(trimIndices(i))
                Next
                For Each pid In trimmedPids
                    _deadSince.Remove(pid)
                Next
                If trimmedPids.Count > 0 Then
                    ' Cached search indices now point at shifted-or-gone rows.
                    _dgv1SearchState.MatchedRows = Nothing
                    _dgv1SearchState.LastMatchIndex = -1
                End If
            End If
        End If

        UpdateProcCountCaption(livePids)
    End Sub

    ' Walk Dgv1 once and write "<base> — N active / M dead" into the form
    ' caption.  When a live-PID set is handed in (from the current tick) it
    ' is used; otherwise every row counts as active.
    Private Sub UpdateProcCountCaption(Optional livePids As HashSet(Of Integer) = Nothing)
        Dim active = 0
        Dim dead = 0
        For Each row As DataGridViewRow In Dgv1.Rows
            Dim pidObj = row.Cells(0).Value
            If pidObj Is Nothing Then Continue For
            Dim pid As Integer
            If Not Integer.TryParse(pidObj.ToString(), pid) Then Continue For
            If livePids Is Nothing OrElse livePids.Contains(pid) Then
                active += 1
            Else
                dead += 1
            End If
        Next
        Me.Text = $"{_baseTitle} — {active} active / {dead} dead"
    End Sub

    Private Sub bKoc_Click(sender As Object, e As EventArgs) Handles bKoc.Click
        _killOnClose = Not _killOnClose
        bKoc.BackColor = If(_killOnClose, _kocOnColor, _kocOffColor)
    End Sub

    ' Persistent search state for the process list so F3 / Shift+F3 can walk
    ' matches without reopening the prompt.  Non-virtual grid — no cell
    ' getter needed; AppUtils reads cells directly.
    Private _dgv1SearchState As New AppUtils.GridSearchState()

    Private Async Sub Button4_Click(sender As Object, e As EventArgs) Handles ToolStripButtonFind.Click
        Await AppUtils.FindInGridAsync(
            Dgv1, _dgv1SearchState, AppUtils.GridSearchStep.NewSearch,
            sourceName:="Search")
    End Sub

    ' F3 / Shift+F3 jump through the cached matches from the last successful
    ' search.  Only wired for the process list — Dgv1 is the only searchable
    ' grid on this form.
    Protected Overrides Function ProcessCmdKey(ByRef msg As Message, keyData As Keys) As Boolean
        If keyData = Keys.F3 Then
            AppUtils.FindInGridAsync(
                Dgv1, _dgv1SearchState, AppUtils.GridSearchStep.Next,
                sourceName:="Search").FireAndForget()
            Return True
        ElseIf keyData = (Keys.Shift Or Keys.F3) Then
            AppUtils.FindInGridAsync(
                Dgv1, _dgv1SearchState, AppUtils.GridSearchStep.Previous,
                sourceName:="Search").FireAndForget()
            Return True
        End If
        Return MyBase.ProcessCmdKey(msg, keyData)
    End Function

    Public Sub DebugLog(msg As String)
        Try
            If InvokeRequired Then
                Invoke(Sub() DebugLog(msg))
                Return
            End If

            If _dbgLog IsNot Nothing Then
                CodeEditor.AppendLog(_dbgLog, msg & vbCrLf)
            End If

        Catch ex As Exception
            Debug.WriteLine($"DebugLog error: {ex.Message}")
        End Try
    End Sub

    ' Hide the designer-owned TextBox and drop a Scintilla into the same
    ' slot on the form.  Copies bounds/anchor so window resize keeps
    ' behaving as it did with the TextBox.
    Private Sub SwapDbgLogForScintilla()
        If _dbgLog IsNot Nothing OrElse TxtDbg Is Nothing Then Return

        _dbgLog = CodeEditor.CreateLogView()
        _dbgLog.Dock = DockStyle.None
        _dbgLog.Location = TxtDbg.Location
        _dbgLog.Size = TxtDbg.Size
        _dbgLog.Anchor = TxtDbg.Anchor
        _dbgLog.TabIndex = TxtDbg.TabIndex
        _dbgLog.Name = "DbgLog"

        Dim host = TxtDbg.Parent
        If host Is Nothing Then Return
        host.Controls.Add(_dbgLog)
        host.Controls.Remove(TxtDbg)
        TxtDbg.Dispose()
    End Sub

    Private Sub ToolStripButtonShowModules_Click(sender As Object, e As EventArgs) Handles ToolStripButtonShowModules.Click
        Dim pid = CheckDgv1PidSelection()

        If pid = -1 Then Return

        Dim f As New DisplayForm()
        ShowChildForm(f)
        f.ShowProcModules(pid).FireAndForget

    End Sub

    Private Function CheckDgv1PidSelection() As Integer
        If Dgv1.CurrentRow Is Nothing OrElse Dgv1.CurrentRow.Index < 0 Then
            AppUtils.Log("MainApp", "Please select a process from the list.")
            Return -1
        End If

        Dim pidObj = Dgv1.CurrentRow.Cells(0).Value

        If pidObj Is Nothing Then
            AppUtils.Log("MainApp", "Invalid process ID selected.")
            Return -1
        End If

        Return CInt(pidObj)
    End Function

    Private Sub ToolStripButtonShowHandles_Click(sender As Object, e As EventArgs) Handles ToolStripButtonShowHandles.Click
        Dim pid = CheckDgv1PidSelection()

        If pid = -1 Then Return

        Dim f As New DisplayForm()
        ShowChildForm(f)
        f.ShowProcHandles(pid).FireAndForget

    End Sub

    Private Sub ToolStripButtonHexView_Click(sender As Object, e As EventArgs) Handles ToolStripButtonHexView.Click
        Dim f As New HexEditorForm()

        ShowChildForm(f)
    End Sub

    ' Mirror of the Hex Editor menu item — opens the disassembler empty.
    ' Loading a file is the form's own responsibility (its "Open File"
    ' button handles that); the process grid's context menu is the entry
    ' point for "disassemble the selected process's exe" instead.
    Private Sub ToolStripButtonDis_Click(sender As Object, e As EventArgs) Handles ToolStripButtonDis.Click
        Dim f As New DisassemblerForm()
        ShowChildForm(f)
    End Sub

    Private Sub ToolStripMenuItemDecompiler_Click(sender As Object, e As EventArgs) Handles ToolStripMenuItemDecompiler.Click
        Dim f As New DecompilerForm()
        ShowChildForm(f)
    End Sub

    Private Sub ToolStripButtonMemRegions_Click(sender As Object, e As EventArgs) Handles ToolStripButtonMemRegions.Click
        Dim pid = CheckDgv1PidSelection()

        If pid = -1 Then Return

        Dim f As New DisplayForm()
        ShowChildForm(f)
        f.MemRegionsToDgv3(pid).FireAndForget

    End Sub

    Private Sub ToolStripButtonExportGrid_Click(sender As Object, e As EventArgs) Handles ToolStripButtonExportGrid.Click
        Dim filepicker As New SaveFileDialog() With {
            .Title = "Export Grid to Text File",
            .Filter = "Text Files (*.txt)|*.txt|All Files (*.*)|*.*",
            .DefaultExt = "txt",
            .FileName = "grid.txt",
            .OverwritePrompt = True,
            .AddExtension = True
        }
        If filepicker.ShowDialog(Me) = DialogResult.OK Then
            Me.Cursor = Cursors.WaitCursor
            Dim bRet = AppUtils.ExportDgvToJsonFile(filepicker.FileName, Dgv1, Me.Text)
            Me.Cursor = Cursors.Default
            If bRet = True Then
                AppUtils.Log("MainApp", $"Exported grid to {filepicker.FileName}")
            Else
                AppUtils.Log("MainApp", $"Failed to export grid to {filepicker.FileName}")
            End If
        End If
    End Sub

    Private Sub ToolStripButtonThreads_Click(sender As Object, e As EventArgs) Handles ToolStripButtonThreads.Click
        Dim pid = CheckDgv1PidSelection()

        If pid = -1 Then Return

        Dim f As New DisplayForm()
        ShowChildForm(f)
        f.ViewThreads(pid).FireAndForget

    End Sub

    Private Sub ToolStripButtonNetwork_Click(sender As Object, e As EventArgs) Handles ToolStripButtonNetwork.Click
        Dim pid = CheckDgv1PidSelection()

        If pid = -1 Then Return

        Dim f As New DisplayForm()
        ShowChildForm(f)
        f.ViewNetworkConnections(pid).FireAndForget

    End Sub

    Private Sub ToolStripMenuItemAsAdmin_Click(sender As Object, e As EventArgs) Handles ToolStripMenuItemAsAdmin.Click
        If Not XExeAndXDll.IsRunningAsAdmin() Then
            RestartAsAdmin()
        End If
    End Sub

    Private Sub Form1_Load(sender As Object, e As EventArgs) Handles Me.Load
        If XExeAndXDll.IsRunningAsAdmin() Then
            ToolStripMenuItemAsAdmin.Enabled = False
            HandleEnumerator.EnableSeDebugPrivilege()
        Else
            ToolStripMenuItemAsAdmin.Enabled = True
        End If

        AppUtils.EnableDoubleBuffering(Dgv1)
        SwapDbgLogForScintilla()
        AppUtils.SetGlobalLogger(AddressOf DebugLog)

        ' If the end user restored the bundled PHNT headers from an
        ' upstream snapshot, re-apply our tiny ntexapi.h patch so the
        ' CompileAndRun / snippet toolchain keeps building.
        PhntPatcher.EnsurePatched()

        ' Right-click menu on the process grid
        Dim dgv1Menu As New ContextMenuStrip()
        AddHandler dgv1Menu.Opening, AddressOf Dgv1ContextMenu_Opening
        Dgv1.ContextMenuStrip = dgv1Menu

        AppUtils.Log("MainApp", "Right-click the process grid or child-form grids for more features.")

        ' Populate the Designer-bound sandbox combos next to TextBox1.
        cbSandbox.DropDownStyle = ComboBoxStyle.DropDownList
        cbSandbox.Items.AddRange(New Object() {
            "Normal", "Low IL", "Untrusted IL", "Restricted", "AppContainer"
        })
        cbSandbox.SelectedIndex = 0

        cbCaps.DropDownStyle = ComboBoxStyle.DropDownList
        For Each preset In _capPresets
            cbCaps.Items.Add(preset.Name)
        Next
        cbCaps.SelectedIndex = 0

        ' Give bKoc a tooltip and paint it as "off" initially.
        Dim tip As New ToolTip()
        tip.SetToolTip(bKoc, "Kill on Close — bind child to a Job Object so it dies when ProcAnalyzer exits.")
        bKoc.FlatStyle = FlatStyle.Standard
        bKoc.UseVisualStyleBackColor = False
        bKoc.BackColor = _kocOffColor

        LogToolchainStatus()

    End Sub

    ' First-run marker: a zero-byte sentinel in %AppData%\ProcAnalyzer\.
    ' Co-located with settings.json so it is naturally per-user and survives
    ' app updates, but gets wiped when a user cleans their AppData.
    Private Shared ReadOnly FirstRunSentinelPath As String =
        System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                               "ProcAnalyzer", ".first_run_done")

    Private Sub Form1_Shown(sender As Object, e As EventArgs) Handles Me.Shown
        If System.IO.File.Exists(FirstRunSentinelPath) Then Return

        Try
            Using about As New AboutForm()
                about.StartPosition = FormStartPosition.CenterParent
                about.ShowDialog(Me)
            End Using
        Catch
            ' Never let the first-run About box take down the app.
        End Try

        Try
            System.IO.Directory.CreateDirectory(System.IO.Path.GetDirectoryName(FirstRunSentinelPath))
            System.IO.File.WriteAllText(FirstRunSentinelPath, "")
        Catch
            ' If we can't write the sentinel we'll just show it again next
            ' launch — annoying, but better than crashing.
        End Try
    End Sub

    ' System-Wide Views submenu.  Each menu item is Designer-bound
    ' (declared in MainAppForm.Designer.vb) and its click handler routes
    ' through ShowChildForm — the same launcher every other top-level
    ' window in this form uses to open offset from Form1 without stacking
    ' title bars.
    Private Sub ToolStripMenuItemLoadedDrivers_Click(sender As Object, e As EventArgs) _
            Handles ToolStripMenuItemLoadedDrivers.Click
        ShowChildForm(New LoadedDriversForm())
    End Sub

    Private Sub ToolStripMenuItemAutoruns_Click(sender As Object, e As EventArgs) _
            Handles ToolStripMenuItemAutoruns.Click
        ShowChildForm(New AutorunsForm())
    End Sub

    Private Sub ToolStripMenuItemDllHijack_Click(sender As Object, e As EventArgs) _
            Handles ToolStripMenuItemDllHijack.Click
        ShowChildForm(New DllHijackScannerForm())
    End Sub

    Private Sub ToolStripMenuItemBrowserHijack_Click(sender As Object, e As EventArgs) _
            Handles ToolStripMenuItemBrowserHijack.Click
        ShowChildForm(New BrowserHijackScanForm())
    End Sub

    Private Sub ToolStripMenuItemEtwProviders_Click(sender As Object, e As EventArgs) _
            Handles ToolStripMenuItemEtwProviders.Click
        ShowChildForm(New EtwProviderExplorerForm())
    End Sub

    Private Sub ToolStripMenuItemTaskScheduler_Click(sender As Object, e As EventArgs) _
            Handles ToolStripMenuItemTaskScheduler.Click
        ShowChildForm(New TaskSchedulerForm())
    End Sub

    ' Opens Includes\settings.json in the built-in Scintilla editor.
    ' When the file is missing (deleted or never shipped for whatever
    ' reason) the editor pre-loads the embedded default template so the
    ' first Save recreates the file.  The Restore Defaults button in
    ' the editor lets the operator roll back to the shipped template
    ' at any time.  Post-save, AppSettings.Reload() invalidates the
    ' load-once cache so accessors pick up the new values without an
    ' app restart.
    Private Sub ToolStripMenuItemOpenSettings_Click(sender As Object, e As EventArgs) _
            Handles ToolStripMenuItemOpenSettings.Click
        Dim path = AppSettings.PrimarySettingsFilePath
        If String.IsNullOrEmpty(path) Then
            AppUtils.Log("Settings", "Could not derive settings.json path (Includes dir unresolved).")
            MessageBox.Show(Me,
                "Could not derive the settings.json path — the Includes folder wasn't found next to the exe.",
                "Open Settings", MessageBoxButtons.OK, MessageBoxIcon.Warning)
            Return
        End If

        Dim template = AppSettings.LoadDefaultTemplate()
        Dim editor As New TextFileEditorForm(
            path,
            title:="Settings — " & path,
            onSaved:=Sub(savedPath)
                         AppSettings.Reload()
                         AppUtils.Log("Settings", $"Reloaded from {savedPath} — accessors will pick up new values on next call.")
                     End Sub,
            defaultTemplate:=template)
        ShowChildForm(editor)
    End Sub

    ' More… → App Settings → Save Log to File — writes the current contents
    ' of the Scintilla debug-log view to a user-chosen text file.  The log is
    ' displayed with LF line endings (Scintilla's EolMode default); we
    ' normalise to CRLF on write so the file opens cleanly in Notepad.
    Private Sub ToolStripMenuItemSaveLog_Click(sender As Object, e As EventArgs) _
            Handles ToolStripMenuItemSaveLog.Click
        If _dbgLog Is Nothing Then Return

        Dim contents As String = _dbgLog.Text
        If String.IsNullOrEmpty(contents) Then
            AppUtils.Log("MainApp", "Save Log: log view is empty — nothing to write.")
            Return
        End If

        Using sfd As New SaveFileDialog() With {
            .Title = "Save Log to File",
            .Filter = "Text Files (*.txt)|*.txt|Log Files (*.log)|*.log|All Files (*.*)|*.*",
            .DefaultExt = "log",
            .AddExtension = True,
            .FileName = $"procanalyzer_log_{DateTime.Now:yyyyMMdd_HHmmss}.log",
            .OverwritePrompt = True
        }
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return

            Try
                Dim normalised = contents.Replace(vbCrLf, vbLf).Replace(vbLf, vbCrLf)
                IO.File.WriteAllText(sfd.FileName, normalised, System.Text.Encoding.UTF8)
                AppUtils.Log("MainApp", $"Saved debug log to {sfd.FileName} ({normalised.Length} chars).")
            Catch ex As Exception
                AppUtils.Log("MainApp", $"ERROR saving log: {ex.GetType.FullName}: {ex.Message}")
                MessageBox.Show(Me,
                    $"Failed to write log file:{vbCrLf}{ex.Message}",
                    "Save Log", MessageBoxButtons.OK, MessageBoxIcon.Warning)
            End Try
        End Using
    End Sub

    ' In-app diagnostic — asks every live DisassemblerForm to log its own
    ' heap breakdown and prefaces the dump with the global GC totals. This
    ' is "look at our own managed heap, not a target process's native heap"
    ' — the per-process context menu's "Heap Blocks" item is the opposite
    ' direction (native Windows heap of a selected PID). Lives under
    ' More… → App Settings so it stays out of the way of per-process
    ' investigations.
    '
    ' We run a full compacting Gen 2 collection before reading GC counters
    ' so the numbers reflect truly reachable bytes, not segments the GC is
    ' keeping around for future allocations. The managed heap is normally
    ' several GB smaller than Process Memory's working-set figure for that
    ' same reason.
    Private Sub ToolStripMenuItemHeapBreakdown_Click(sender As Object, e As EventArgs) _
            Handles ToolStripMenuItemHeapBreakdown.Click
        Try
            AppUtils.Log("Heap", "Collecting Gen 2 (full compacting) ...")
            GC.Collect(2, GCCollectionMode.Aggressive, blocking:=True, compacting:=True)
            GC.WaitForPendingFinalizers()
            GC.Collect(2, GCCollectionMode.Aggressive, blocking:=True, compacting:=True)

            Dim totalBytes As Long = GC.GetTotalMemory(forceFullCollection:=True)
            Dim memInfo = GC.GetGCMemoryInfo()
            AppUtils.Log("Heap", "Managed heap after forced Gen 2:")
            AppUtils.Log("Heap", $"  GC.GetTotalMemory         = {FormatHeapBytes(totalBytes)}")
            AppUtils.Log("Heap", $"  Heap size (committed)     = {FormatHeapBytes(memInfo.HeapSizeBytes)}")
            AppUtils.Log("Heap", $"  Fragmented                = {FormatHeapBytes(memInfo.FragmentedBytes)}")
            AppUtils.Log("Heap", $"  Total committed (process) = {FormatHeapBytes(memInfo.TotalCommittedBytes)}")

            Dim disasmFound As Integer = 0
            For Each f As Form In Application.OpenForms
                Dim df = TryCast(f, DisassemblerForm)
                If df IsNot Nothing Then
                    df.LogHeapBreakdown()
                    disasmFound += 1
                End If
            Next

            If disasmFound = 0 Then
                AppUtils.Log("Heap", "No DisassemblerForm open — nothing form-specific to walk.")
            End If
            AppUtils.Log("Heap", "---- end breakdown ----")
        Catch ex As Exception
            AppUtils.Log("Heap", $"HeapBreakdown error: {ex.Message}")
        End Try
    End Sub

    ' Local to the heap-breakdown handler so we don't pull a formatter helper
    ' into the main form's public surface area. Keeps the output readable
    ' across the big dynamic range we care about (bytes to tens of GiB).
    Private Shared Function FormatHeapBytes(n As Long) As String
        If n < 1024L Then Return $"{n:N0} B"
        If n < 1024L * 1024L Then Return $"{n / 1024.0:N1} KiB"
        If n < 1024L * 1024L * 1024L Then Return $"{n / (1024.0 * 1024.0):N1} MiB"
        Return $"{n / (1024.0 * 1024.0 * 1024.0):N2} GiB"
    End Function


    ' Windows SDK is required for phnt-based struct decoding and for the
    ' snippet compiler's header/import-lib search path; Visual Studio Build
    ' Tools (or full VS) supplies cl.exe/link.exe/lib.exe/ml64.exe and the
    ' MSVC CRT that the Snippet tab shells out to. Neither ships with the
    ' other — the SDK is headers+libs, the Build Tools install is the
    ' compiler itself — so we check for both independently.
    ' Runs on a background thread because MsvcLocator.EnsureLoaded shells
    ' out to vswhere.exe (up to 10 s) and SymbolResolver.EnsureCaches walks
    ' the SDK on first call — enough to visibly stall the window on a cold
    ' cache. AppUtils.Log routes through DebugLog, which already marshals
    ' back to the UI thread via InvokeRequired/Invoke.
    Private Sub LogToolchainStatus()
        Task.Run(Sub() LogToolchainStatusCore())
    End Sub

    Private Sub LogToolchainStatusCore()
        ' Pass AppUtils.Log as the debugAction so EnsureCaches / EnsureLoaded
        ' surface their own probe output — SDK path found/not-found + UCRT,
        ' vswhere.exe result, MSVC toolset version — during this first
        ' cold-cache call.  Both modules already log both branches, so no
        ' further summary lines are added here except the one thing the
        ' internal messages don't say: that the Windows SDK is required for
        ' snippet compilation and phnt-based struct decoding.  The MSVC
        ' not-found path already prints an actionable "install Build Tools
        ' for Visual Studio with the Desktop C++ workload" line.
        Dim log As Action(Of String) = AddressOf AppUtils.Log

        Try
            Dim sdkDirs = SymbolResolver.GetSdkIncludeDirs(log)
            If sdkDirs.Count = 0 Then
                AppUtils.Log("MainApp", "Install the Windows 10/11 SDK for full feature access " &
                             "(snippet compilation and phnt-based struct decoding).")
            End If
        Catch ex As Exception
            AppUtils.Log("MainApp", $"Windows SDK: detection failed — {ex.Message}")
        End Try

        Try
            MsvcLocator.IsAvailable(log)
        Catch ex As Exception
            AppUtils.Log("MainApp", $"Visual Studio Build Tools: detection failed — {ex.Message}")
        End Try
    End Sub

    Private Sub Dgv1ContextMenu_Opening(sender As Object, e As System.ComponentModel.CancelEventArgs)
        Dim menu = CType(sender, ContextMenuStrip)
        menu.Items.Clear()

        If Dgv1.CurrentRow Is Nothing OrElse Dgv1.CurrentRow.Index < 0 Then
            e.Cancel = True
            Return
        End If

        Dim builder As New ProcMenuBuilder() With {
            .Owner = Me,
            .DebugLog = AddressOf DebugLog,
            .PidProvider = AddressOf GetDgv1Pid,
            .ProcNameProvider = Function() If(Dgv1.CurrentRow?.Cells(2)?.Value?.ToString(), "Unknown"),
            .ExecutablePathProvider = Function() If(Dgv1.CurrentRow?.Cells(3)?.Value?.ToString(), ""),
            .PrependItems = Sub(coll)
                                coll.Add("Monitor Selected (Live)", Nothing, AddressOf Dgv1Menu_MonitorSelected)
                                coll.Add("View Process Tree", Nothing, AddressOf Dgv1Menu_ViewProcessTree)
                                coll.Add(New ToolStripSeparator())
                            End Sub
        }
        builder.Build(menu.Items)
    End Sub

    Private Function GetDgv1Pid() As Integer
        If Dgv1.CurrentRow Is Nothing OrElse Dgv1.CurrentRow.Index < 0 Then Return -1
        Dim pidObj = Dgv1.CurrentRow.Cells(0).Value
        If pidObj Is Nothing Then Return -1
        Dim pid As Integer
        Return If(Integer.TryParse(pidObj.ToString(), pid), pid, -1)
    End Function

    Private Sub Dgv1Menu_MonitorSelected(sender As Object, e As EventArgs)
        Dim pids As New List(Of Integer)
        For Each row As DataGridViewRow In Dgv1.SelectedRows
            Dim pid As Integer
            If Integer.TryParse(Convert.ToString(row.Cells(0).Value), pid) AndAlso pid > 0 Then
                pids.Add(pid)
            End If
        Next
        If pids.Count = 0 Then Return
        Dim f = ProcessMonitorForm.ShowOrReuse(Me)
        f.AddPids(pids)
    End Sub

    Private Sub Dgv1Menu_ViewProcessTree(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        ProcessActions.ShowProcessTree(pid, Me)
    End Sub

    Private Sub ToolStripButtonPEInfo_Click(sender As Object, e As EventArgs) Handles ToolStripButtonPEInfo.Click
        Dim pid As Integer = -1

        If Dgv1.CurrentRow IsNot Nothing AndAlso Dgv1.CurrentRow.Index >= 0 Then
            Dim pidObj = Dgv1.CurrentRow.Cells(0).Value
            If pidObj IsNot Nothing Then pid = CInt(pidObj)
        End If

        Dim f As New DisplayForm()
        ShowChildForm(f)
        f.OpenOrViewPEInfo(pid)
    End Sub

    Private Sub ShowChildForm(f As Form)
        f.StartPosition = FormStartPosition.Manual
        ' Offset slightly from Form1's top-left so title bars don't stack exactly
        f.Location = New Point(Me.Left + 60, Me.Top - 100)
        f.Show()
    End Sub

    Private Sub ButtonSelectExec_Click(sender As Object, e As EventArgs) Handles ButtonSelectExec.Click
        Using ofd As New OpenFileDialog()
            ofd.Title = "Select Executable"
            ofd.Filter = "Executable Files (*.exe)|*.exe|All Files (*.*)|*.*"
            If ofd.ShowDialog(Me) <> DialogResult.OK Then Return
            TextBox1.Text = ofd.FileName
        End Using
    End Sub

    ' Guard against accidentally killing an in-progress debug session by
    ' closing the main window.  Closing MainAppForm (the StartupObject)
    ' tears the message loop down immediately and .NET aborts background
    ' threads — including the DebugSession loop, which never gets to run
    ' DebugActiveProcessStop or CloseHandle.  DebugSetProcessKillOnExit(False)
    ' keeps the target alive, but a mid-flight suspend/resume or unclean
    ' handle release can still leave the target in an odd state.  Warn
    ' first, then coordinate the shutdown so each DebuggerForm's own
    ' OnFormClosing → SendDetach has time to actually complete.
    Protected Overrides Sub OnFormClosing(e As FormClosingEventArgs)
        Dim activeDebuggers = Application.OpenForms.
                              OfType(Of DebuggerForm)().
                              Where(Function(f) Not f.IsDisposed).
                              ToList()

        If activeDebuggers.Count > 0 Then
            Dim countText = If(activeDebuggers.Count = 1,
                               "1 active debug session",
                               $"{activeDebuggers.Count} active debug sessions")
            Dim result = MessageBox.Show(Me,
                $"{countText} still attached." & vbCrLf & vbCrLf &
                "Close anyway?  Each session will detach cleanly before " &
                "the app exits.  Target processes stay alive.",
                "Close ProcAnalyzer?",
                MessageBoxButtons.OKCancel, MessageBoxIcon.Warning)
            If result <> DialogResult.OK Then
                e.Cancel = True
                Return
            End If

            ' User confirmed.  Close each DebuggerForm (fires its own
            ' OnFormClosing → SendDetach) and give the debug loops a
            ' bounded window to run DebugActiveProcessStop + cleanup.
            ' 750ms per session is well above the observed handful-of-ms
            ' Detach cost yet still short enough that a hung target
            ' doesn't stall the whole shutdown for the user.
            For Each dbg In activeDebuggers
                Try
                    dbg.RequestDetachAndClose(750)
                Catch
                    ' Best-effort — a fault here shouldn't block app exit.
                End Try
            Next
        End If

        MyBase.OnFormClosing(e)
    End Sub

    Private Sub ToolStripMenuItemClrSymbols_Click(sender As Object, e As EventArgs) Handles ToolStripMenuItemClrSymbols.Click
        Dim cachePath = SymbolResolver.SymbolCachePath
        Dim bytes = SymbolResolver.GetSymbolCacheSize()
        Dim sizeText As String
        If bytes >= 1024L * 1024L Then
            sizeText = $"{bytes / (1024.0 * 1024.0):F1} MB"
        ElseIf bytes >= 1024L Then
            sizeText = $"{bytes / 1024.0:F1} KB"
        Else
            sizeText = $"{bytes} B"
        End If

        Dim msg = $"Delete all cached PDBs?" & vbCrLf & vbCrLf &
                  $"Location: {cachePath}" & vbCrLf &
                  $"Size:     {sizeText}" & vbCrLf & vbCrLf &
                  "Any currently running debug session keeps its in-memory " &
                  "symbols, but the next attach will re-download from " &
                  "the Microsoft symbol server."
        If MessageBox.Show(Me, msg, "Clear symbols cache",
                            MessageBoxButtons.OKCancel, MessageBoxIcon.Warning) <> DialogResult.OK Then Return

        Dim result = SymbolResolver.ClearSymbolCache()
        Dim summary = $"Cleared {result.Deleted} file(s), {result.Failed} failed."
        If Not String.IsNullOrEmpty(result.Note) Then summary &= " " & result.Note
        AppUtils.Log("SymCache", summary)
        MessageBox.Show(Me, summary, "Clear symbols cache", MessageBoxButtons.OK, MessageBoxIcon.Information)
    End Sub

    Private Sub ToolStripMenuItemApiHash_Click(sender As Object, e As EventArgs) Handles ToolStripMenuItemApiHash.Click
        ProcessActions.ShowApiHashResolver(Me)
    End Sub

    Private Sub ToolStripMenuItemObjectNamespace_Click(sender As Object, e As EventArgs) Handles ToolStripMenuItemObjectNamespace.Click
        Dim frm As New ObjectNamespaceForm() With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Me.Left + 60, Me.Top - 100)
        }
        frm.Show()
    End Sub

    Private Sub ToolStripMenuItemRpcViewer_Click(sender As Object, e As EventArgs) Handles ToolStripMenuItemRpcViewer.Click
        Dim frm As New RpcViewerForm() With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Me.Left + 60, Me.Top - 100)
        }
        frm.Show()
    End Sub

    Private Sub ToolStripMenuItemPortScanner_Click(sender As Object, e As EventArgs) Handles ToolStripMenuItemPortScanner.Click
        Dim frm As New PortScannerForm() With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Me.Left + 60, Me.Top - 100)
        }
        frm.Show()
    End Sub

    Private Sub ToolStripMenuItemDirBuster_Click(sender As Object, e As EventArgs) Handles ToolStripMenuItemDirBuster.Click
        Dim frm As New DirBusterForm() With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Me.Left + 60, Me.Top - 100)
        }
        frm.Show()
    End Sub

    ' Batch scan and YARA reload live here (rather than in DisplayForm's More
    ' dropdown) because neither one has anything to do with the currently-
    ' selected process — batch scanning a folder is a global-file-triage
    ' action, and reloading YARA rules affects the whole process-wide rule
    ' cache. Grouping them alongside the other file/process-agnostic tools
    ' (Reverse API Hash, Diff Files, pktmon capture) is the right place.
    Private Sub ToolStripMenuItemBatchScan_Click(sender As Object, e As EventArgs) Handles ToolStripMenuItemBatchScan.Click
        Dim frm As New BatchScanForm() With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Me.Left + 60, Me.Top - 100)
        }
        frm.Show()
    End Sub

    ' Rolls any number of JSON exports (network traces, api traces, syscall
    ' grids, string dumps, etc.) into one browsable HTML file. The malware
    ' scanner has its own dedicated HTML export and shouldn't route through
    ' here, but we still parse unknown JSON shapes as a raw dump so nothing
    ' errors out if the user picks one anyway.
    Private Sub ToolStripMenuItemJsonToHtml_Click(sender As Object, e As EventArgs) Handles ToolStripMenuItemJsonToHtml.Click
        Dim files As String()
        Using ofd As New OpenFileDialog() With {
            .Title = "Select one or more JSON files to combine into an HTML report",
            .Filter = "JSON files (*.json)|*.json|All files (*.*)|*.*",
            .Multiselect = True
        }
            If ofd.ShowDialog(Me) <> DialogResult.OK Then Return
            files = ofd.FileNames
        End Using
        If files Is Nothing OrElse files.Length = 0 Then Return

        Dim outPath As String
        Using sfd As New SaveFileDialog() With {
            .Title = "Save combined HTML report",
            .Filter = "HTML files (*.html)|*.html|All files (*.*)|*.*",
            .DefaultExt = "html",
            .AddExtension = True,
            .FileName = $"procanalyzer_report_{DateTime.Now:yyyyMMdd_HHmmss}.html",
            .OverwritePrompt = True
        }
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return
            outPath = sfd.FileName
        End Using

        Me.Cursor = Cursors.WaitCursor
        Dim ok = JsonReportBuilder.BuildCombinedHtmlReport(files, outPath)
        Me.Cursor = Cursors.Default

        If Not ok Then
            MessageBox.Show(Me, "Failed to build the HTML report. See log for details.",
                            "HTML report", MessageBoxButtons.OK, MessageBoxIcon.Error)
            Return
        End If

        AppUtils.Log("Report", $"Combined HTML report written: {outPath}")
        Try
            Process.Start(New ProcessStartInfo(outPath) With {.UseShellExecute = True})
        Catch ex As Exception
            AppUtils.Log("Report", $"Could not open the report in the default browser: {ex.Message}")
        End Try
    End Sub

    Private Sub ToolStripMenuItemReloadYaraRules_Click(sender As Object, e As EventArgs) Handles ToolStripMenuItemReloadYaraRules.Click
        YaraEngine.ReloadDefaultRules()
        AppUtils.Log("YARA", "rule cache dropped — the next malware scan will re-compile from disk.")
    End Sub

    ' Manual re-run of the PHNT ntexapi.h patch check.  The same check runs
    ' automatically in Form1_Load; this menu item exists so an operator who
    ' just replaced the bundled Includes\phnt\ folder from upstream can
    ' re-apply the patch without restarting ProcAnalyzer.
    Private Sub ToolStripMenuItemPatchPhnt_Click(sender As Object, e As EventArgs) _
            Handles ToolStripMenuItemPatchPhnt.Click
        Dim outcome = PhntPatcher.EnsurePatched()
        Dim msg As String
        Dim icon As MessageBoxIcon
        Select Case outcome
            Case PhntPatcher.PatchOutcome.Patched
                msg = "ntexapi.h patched for SDK 10.0.28000.0+ (NTDDI_WIN11_BR branch added)." & vbCrLf &
                      "Original backed up to Includes\phnt\ntexapi.h.orig."
                icon = MessageBoxIcon.Information
            Case PhntPatcher.PatchOutcome.AlreadyPatched
                msg = "ntexapi.h is already patched — nothing to do."
                icon = MessageBoxIcon.Information
            Case PhntPatcher.PatchOutcome.FileMissing
                msg = "Includes\phnt\ntexapi.h was not found next to the running exe." & vbCrLf &
                      "Make sure the PHNT headers are bundled with the build output."
                icon = MessageBoxIcon.Warning
            Case PhntPatcher.PatchOutcome.AnchorNotFound
                msg = "Could not find the expected anchor in ntexapi.h." & vbCrLf &
                      "Upstream PHNT may have reshaped the KUSER_SHARED_DATA asserts." & vbCrLf &
                      "See the debug log for details."
                icon = MessageBoxIcon.Warning
            Case Else
                msg = "The patch check failed — see the debug log for details."
                icon = MessageBoxIcon.Error
        End Select
        MessageBox.Show(Me, msg, "Patch PHNT Headers", MessageBoxButtons.OK, icon)
    End Sub

    ' Restores files under Includes\snippets\ and Includes\reflective\ from
    ' the copies embedded in this build.  Several files across both subtrees
    ' are load-bearing for in-app features (see IncludesRestore.vb's file
    ' header for the full list), so this exists as a one-click recovery path
    ' when a user has deleted or clobbered one of those without realizing it
    ' powered ApiTracer / MsgCapture / the syscall-dispatch .lib / the
    ' reflective-loader build.  Two-mode dialog (missing-only vs reset-all)
    ' because both cases matter — an operator restoring one deleted file
    ' expects their edits to other files to survive.
    Private Sub ToolStripMenuItemRestoreIncludes_Click(sender As Object, e As EventArgs) _
            Handles ToolStripMenuItemRestoreIncludes.Click
        Dim root = IncludesRestore.GetIncludesRoot()
        If String.IsNullOrEmpty(root) Then
            MessageBox.Show(Me,
                "Could not resolve the Includes directory — the running exe's location is unavailable.",
                "Restore Includes", MessageBoxButtons.OK, MessageBoxIcon.Warning)
            Return
        End If

        Dim embedded = IncludesRestore.GetEmbeddedFileNames().ToList()
        Dim presentCount As Integer = IncludesRestore.CountPresentOnDisk(embedded)

        Using dlg As New RestoreIncludesDialog(embedded.Count, presentCount, root)
            dlg.ShowDialog(Me)
            Select Case dlg.Choice
                Case RestoreIncludesDialog.RestoreChoice.MissingOnly
                    RunIncludesRestore(overwrite:=False)
                Case RestoreIncludesDialog.RestoreChoice.ResetAll
                    RunIncludesRestore(overwrite:=True)
                Case Else
                    ' Cancel — no log line, user backed out.
            End Select
        End Using
    End Sub

    Private Sub RunIncludesRestore(overwrite As Boolean)
        Dim result = IncludesRestore.Restore(overwrite, Sub(msg) AppUtils.Log("Includes", msg))

        Dim modeLabel As String = If(overwrite, "reset all", "missing only")
        AppUtils.Log("Includes",
            $"Restore ({modeLabel}) complete: {result.Written.Count} written, " &
            $"{result.Skipped.Count} skipped, {result.Failed.Count} failed.")

        For Each fname In result.Written
            AppUtils.Log("Includes", $"    wrote {fname}")
        Next
        For Each entry In result.Failed
            AppUtils.Log("Includes", $"    FAILED {entry.FileName}: {entry.Reason}")
        Next

        Dim icon As MessageBoxIcon = If(result.Failed.Count = 0, MessageBoxIcon.Information, MessageBoxIcon.Warning)
        Dim summary As String =
            $"Wrote:   {result.Written.Count}" & Environment.NewLine &
            $"Skipped: {result.Skipped.Count}" & Environment.NewLine &
            $"Failed:  {result.Failed.Count}"
        If result.Failed.Count > 0 Then
            summary &= Environment.NewLine & Environment.NewLine & "See the debug log for per-file details."
        End If
        MessageBox.Show(Me, summary, "Restore Includes", MessageBoxButtons.OK, icon)
    End Sub

    ' Verbose per-file rule-load logging is off by default (~570 lines every
    ' reload on the public rule pack). Flip on to pinpoint which specific
    ' .yar file provokes a native libyara crash: the last add_fd line before
    ' the process dies is the offender.
    Private Sub ToolStripMenuItemYaraDebug_CheckedChanged(sender As Object, e As EventArgs) Handles ToolStripMenuItemYaraDebug.CheckedChanged
        YaraEngine.VerboseRuleLoading = ToolStripMenuItemYaraDebug.Checked
        AppUtils.Log("YARA", $"per-file loading log is now {If(ToolStripMenuItemYaraDebug.Checked, "ON", "off")}.")
    End Sub

    ' Full Packet Capture lives in More... rather than the per-process
    ' context menu because pktmon can't filter by PID — packets don't
    ' carry that mapping — so the tool captures whatever is on the wire,
    ' independent of any currently-selected process.
    Private Sub ToolStripMenuItemPktMonCapture_Click(sender As Object, e As EventArgs) Handles ToolStripMenuItemPktMonCapture.Click
        ProcessActions.ShowPktMonCapture(0, Me)
    End Sub

    ' Opens the two-file hex diff viewer.  We prompt for both files up
    ' front (WinMerge-style) and hand them to the form.  Cancelling either
    ' dialog abandons the whole action — starting a diff view with only
    ' one file loaded isn't useful and the user can still open one from
    ' the form's own "Open..." button if they change their mind.
    Private Sub ToolStripMenuItemDiffFiles_Click(sender As Object, e As EventArgs) Handles ToolStripMenuItemDiffFiles.Click
        Dim pathA As String = ""
        Dim pathB As String = ""

        Using ofd As New OpenFileDialog()
            ofd.Title = "Select first file (left)"
            ofd.Filter = "All Files (*.*)|*.*"
            If ofd.ShowDialog(Me) <> DialogResult.OK Then Return
            pathA = ofd.FileName
        End Using

        Using ofd As New OpenFileDialog()
            ofd.Title = "Select second file (right)"
            ofd.Filter = "All Files (*.*)|*.*"
            ofd.InitialDirectory = System.IO.Path.GetDirectoryName(pathA)
            If ofd.ShowDialog(Me) <> DialogResult.OK Then Return
            pathB = ofd.FileName
        End Using

        Dim f As New HexDiffViewerForm()
        ShowChildForm(f)
        f.LoadFiles(pathA, pathB)
    End Sub

    ' Queues files for Session Manager to delete at the next boot — the
    ' usual "I can't rm this because it's locked by a driver / service /
    ' AV / Windows Update" workflow.  Also surfaces whatever is currently
    ' in HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\
    ' PendingFileRenameOperations so entries queued elsewhere are
    ' visible (and removable) too.  Needs admin for both halves.
    Private Sub ToolStripMenuItemDeleteOnReboot_Click(sender As Object, e As EventArgs) Handles ToolStripMenuItemDeleteOnReboot.Click
        ShowChildForm(New DeleteOnRebootForm())
    End Sub

    ' Opens the reflective-loader patcher: picks a DLL, adds a new PE section
    ' containing a position-independent loader blob, adds "ReflectiveLoader"
    ' to its export table, and writes the result to a side-by-side output
    ' file.  The patched DLL then reflectively maps itself when any Inject*
    ' pathway hands control to its ReflectiveLoader entry — no LoadLibrary,
    ' no PEB.Ldr entry.  See ReflectiveLoaderPatcher.vb for the PE surgery
    ' and Includes\reflective\ReflectiveLoader.c for the loader source.
    Private Sub ToolStripMenuItemPatchReflective_Click(sender As Object, e As EventArgs) _
            Handles ToolStripMenuItemPatchReflective.Click
        ShowChildForm(New ReflectivePatcherForm())
    End Sub

    Private Sub ToolStripMenuItemAbout_Click(sender As Object, e As EventArgs) Handles ToolStripMenuItemAbout.Click
        Using dlg As New AboutForm()
            dlg.ShowDialog(Me)
        End Using
    End Sub

    Private Sub ToolStripButtonDebug_Click(sender As Object, e As EventArgs) Handles ToolStripButtonDebug.Click
        Dim inputText As String = TextBox1.Text.Trim()

        ' If no path was typed, open a file picker instead of erroring out —
        ' this is the "I want to debug something" workflow and typing paths
        ' into the box every time gets old fast.
        If inputText = "" Then
            Using ofd As New OpenFileDialog() With {
                .Title = "Launch & Debug — pick an executable",
                .Filter = "Executables (*.exe)|*.exe|All files (*.*)|*.*"
            }
                If ofd.ShowDialog(Me) <> DialogResult.OK Then Return
                inputText = ofd.FileName
            End Using
        End If

        Dim exePath As String = inputText
        Dim args As String = ""
        If inputText.Contains("|") Then
            Dim parts() As String = inputText.Split(New Char() {"|"c}, 2)
            exePath = Trim(parts(0))
            args = Trim(parts(1))
        End If

        If Not System.IO.File.Exists(exePath) Then
            AppUtils.Log("Launch", $"ERROR: Executable not found at '{exePath}'")
            Return
        End If

        Try
            Dim f As New DebuggerForm(exePath, args)
            f.Show()
        Catch ex As Exception
            AppUtils.Log("Launch", $"ERROR in ToolStripButtonLaunchDebug_Click: {ex.GetType.Name}: {ex.Message}")
        End Try
    End Sub

    Private Sub ToolStripButtonLaunch_Click(sender As Object, e As EventArgs) Handles ToolStripButtonLaunch.Click
        Dim inputText As String = TextBox1.Text.Trim()

        If inputText = "" Then
            AppUtils.Log("Launch", "Please enter an executable path!")
            Return
        End If

        Try
            Dim exePath As String = ""
            Dim args As String = ""

            ' Check if pipe delimiter is used for arguments
            ' Format: C:\path\to\exe.exe | /arg1 /arg2
            If inputText.Contains("|") Then
                Dim parts() As String = inputText.Split(New Char() {"|"c}, 2)
                exePath = Trim(parts(0))
                args = Trim(parts(1))
            Else
                exePath = inputText
            End If

            ' Validate that the executable exists
            If Not System.IO.File.Exists(exePath) Then
                AppUtils.Log("Launch", $"ERROR: Executable not found at '{exePath}'")
                Return
            End If

            Dim capsIdx = cbCaps.SelectedIndex
            If capsIdx < 0 OrElse capsIdx >= _capPresets.Length Then capsIdx = 0
            Dim levelIdx = cbSandbox.SelectedIndex
            If levelIdx < 0 Then levelIdx = 0
            Dim opts As New SandboxLauncher.LaunchOptions With {
                .Level = CType(levelIdx, SandboxLauncher.SandboxLevel),
                .KillOnClose = _killOnClose,
                .Capabilities = _capPresets(capsIdx).Caps
            }
            Dim launchResult = SandboxLauncher.Launch(exePath, args, opts)
            If Not launchResult.Success Then
                AppUtils.Log("Launch", $"Failed to launch [{opts.Level}]: {launchResult.Message}")
            Else
                Dim capTag = If(opts.Level = SandboxLauncher.SandboxLevel.AppContainer AndAlso
                                opts.Capabilities <> SandboxLauncher.AcCapabilities.None,
                                $"+{opts.Capabilities}", "")
                Dim tag = If(opts.Level = SandboxLauncher.SandboxLevel.None, "",
                              $" [{opts.Level}{capTag}{If(opts.KillOnClose, "+kill-on-close", "")}]")
                AppUtils.Log("Launch", $"Process launched successfully with PID {launchResult.Pid}{tag}")
            End If

        Catch ex As Exception
            AppUtils.Log("Launch", $"ERROR in Button2_Click: {ex.GetType.Name}: {ex.Message}")
        End Try
    End Sub

End Class