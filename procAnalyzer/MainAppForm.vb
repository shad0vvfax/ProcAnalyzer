Option Explicit On
Imports System.Threading.Tasks

Public Class MainAppForm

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
            AppUtils.Log($"ERROR: {ex.GetType.FullName}: {ex.Message}")
        End Try
    End Function

    Private Sub TermProc(iProcId As Integer)
        If Not VerifyProcExists(iProcId) Then
            AppUtils.Log($"Process {iProcId} no longer exists")
            Return
        End If

        Try
            Using pProc As Process = Process.GetProcessById(iProcId)
                pProc.Kill()
                Dgv1.Rows.Remove(Dgv1.CurrentRow)
                AppUtils.Log($"Process {iProcId} terminated successfully")
            End Using
        Catch ex As Exception
            AppUtils.Log($"ERROR terminating process {iProcId}: {ex.Message}")

        End Try
    End Sub

    Private Async Sub EnumProcs()

        AppUtils.Log("=== EnumProcs START ===")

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

            AppUtils.Log($"Retrieved {procs.Count} processes")

            ' Bitness/CFG each need a per-process OpenProcess + query — compute
            ' them off the UI thread alongside the rest of the (already
            ' background) enumeration work rather than during row-building.
            Dim attrsByPid = Await Task.Run(Function()
                                                Dim d As New Dictionary(Of Integer, (Bitness As String, Cfg As String))
                                                For Each p In procs
                                                    d(p.ProcessId) = (XExeAndXDll.GetProcessBitnessLabel(p.ProcessId),
                                                                       XExeAndXDll.GetProcessCfgStatus(p.ProcessId))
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
            AppUtils.Log($"FATAL ERROR in process enumeration: {ex.GetType.FullName}: {ex.Message}")
            AppUtils.Log($"StackTrace: {ex.StackTrace}")
        Finally
            ToolStripButtonEnumProcs.Enabled = True
            Me.Cursor = Cursors.Default
        End Try

        AppUtils.Log("=== EnumProcs COMPLETE ===")

    End Sub

    Private Sub Button1_Click(sender As Object, e As EventArgs) Handles ToolStripButtonEnumProcs.Click
        EnumProcs()
    End Sub

    Private Sub Button2_Click(sender As Object, e As EventArgs) Handles ToolStripButtonLaunch.Click
        Dim inputText As String = TextBox1.Text.Trim()

        If inputText = "" Then
            AppUtils.Log("Please enter an executable path!")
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
                AppUtils.Log($"ERROR: Executable not found at '{exePath}'")
                Return
            End If

            Dim result As Integer = LaunchProc(exePath, args)
            If result = -1 Then
                AppUtils.Log("Failed to launch process. See debug log for details.")
            Else
                AppUtils.Log($"Process launched successfully with PID {result}")
            End If

        Catch ex As Exception
            AppUtils.Log($"ERROR in Button2_Click: {ex.GetType.Name}: {ex.Message}")
        End Try
    End Sub

    Private Sub Button3_Click(sender As Object, e As EventArgs) Handles ToolStripButtonTerminate.Click
        Dim pid = CheckDgv1PidSelection()

        If pid = -1 Then Return

        Dim procName As String = Dgv1.CurrentRow.Cells(2).Value.ToString
        Dim rResult As DialogResult = MessageBox.Show(Me, $"Terminate process:{vbCrLf}{vbCrLf}PID: {pid}{vbCrLf}Name: {procName}",
                                                      "Confirm Process Termination", MessageBoxButtons.YesNo, MessageBoxIcon.Warning)
        Select Case rResult
            Case DialogResult.Yes
                TermProc(pid)
            Case Else
                Exit Sub
        End Select
    End Sub

    Private Sub Button4_Click(sender As Object, e As EventArgs) Handles ToolStripButtonFind.Click
        Dim sRet As String = AppUtils.FindInDgv(Dgv1)
        If Not String.IsNullOrEmpty(sRet) Then
            AppUtils.Log(sRet)
        End If
    End Sub

    Private Function VerifyProcExists(pid As Integer) As Boolean
        Try
            Using testProc As Process = Process.GetProcessById(pid)
                Return True
            End Using
        Catch
            AppUtils.Log($"Process {pid} no longer exists")
            Return False
        End Try
    End Function

    Public Sub DebugLog(msg As String)
        Try
            If InvokeRequired Then
                Invoke(Sub() DebugLog(msg))
                Return
            End If

            If TxtDbg IsNot Nothing Then
                TxtDbg.AppendText(msg & vbCrLf)
            End If

        Catch ex As Exception
            Debug.WriteLine($"DebugLog error: {ex.Message}")
        End Try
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
            AppUtils.Log("Please select a process from the list.")
            Return -1
        End If

        Dim pidObj = Dgv1.CurrentRow.Cells(0).Value

        If pidObj Is Nothing Then
            AppUtils.Log("Invalid process ID selected.")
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

        If Dgv1.CurrentRow Is Nothing Then
            ShowChildForm(f)
        Else
            Dim modulePath = Dgv1.CurrentRow.Cells(3).Value?.ToString()
            If String.IsNullOrWhiteSpace(modulePath) Then
                AppUtils.Log("No file path available for selected process.")
            Else
                ShowChildForm(f)
                f.LoadFile(modulePath)
            End If
        End If
    End Sub

    Private Sub ToolStripButtonMemRegions_Click(sender As Object, e As EventArgs) Handles ToolStripButtonMemRegions.Click
        Dim pid = CheckDgv1PidSelection()

        If pid = -1 Then Return

        Dim f As New DisplayForm()
        ShowChildForm(f)
        f.MemRegionsToDgv3(pid).FireAndForget

    End Sub

    Private Sub Form1_ResizeBegin(sender As Object, e As EventArgs) Handles Me.ResizeBegin
        Dgv1.Visible = False
    End Sub

    Private Sub Form1_ResizeEnd(sender As Object, e As EventArgs) Handles Me.ResizeEnd
        Dgv1.Visible = True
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
                AppUtils.Log($"Exported grid to {filepicker.FileName}")
            Else
                AppUtils.Log($"Failed to export grid to {filepicker.FileName}")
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

    Private Sub ToolStripButtonAsAdmin_Click(sender As Object, e As EventArgs) Handles ToolStripButtonAsAdmin.Click
        If Not XExeAndXDll.IsRunningAsAdmin() Then
            RestartAsAdmin()
        End If
    End Sub

    Private Sub Form1_Load(sender As Object, e As EventArgs) Handles Me.Load
        If XExeAndXDll.IsRunningAsAdmin() Then
            ToolStripButtonAsAdmin.Enabled = False
            HandleEnumerator.EnableSeDebugPrivilege()
        Else
            ToolStripButtonAsAdmin.Enabled = True
        End If

        AppUtils.EnableDoubleBuffering(Dgv1)
        AppUtils.SetGlobalLogger(AddressOf DebugLog)

        ' Right-click menu on the process grid
        Dim dgv1Menu As New ContextMenuStrip()
        AddHandler dgv1Menu.Opening, AddressOf Dgv1ContextMenu_Opening
        Dgv1.ContextMenuStrip = dgv1Menu

        AppUtils.Log("Right-click the process grid or child-form grids for more features.")

        LogToolchainStatus()

    End Sub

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
                AppUtils.Log("Install the Windows 10/11 SDK for full feature access " &
                             "(snippet compilation and phnt-based struct decoding).")
            End If
        Catch ex As Exception
            AppUtils.Log($"Windows SDK: detection failed — {ex.Message}")
        End Try

        Try
            MsvcLocator.IsAvailable(log)
        Catch ex As Exception
            AppUtils.Log($"Visual Studio Build Tools: detection failed — {ex.Message}")
        End Try
    End Sub

    Private Sub Dgv1ContextMenu_Opening(sender As Object, e As System.ComponentModel.CancelEventArgs)
        Dim menu = CType(sender, ContextMenuStrip)
        menu.Items.Clear()

        If Dgv1.CurrentRow Is Nothing OrElse Dgv1.CurrentRow.Index < 0 Then
            e.Cancel = True
            Return
        End If

        menu.Items.Add("Monitor Selected (Live)", Nothing, AddressOf Dgv1Menu_MonitorSelected)
        menu.Items.Add(New ToolStripSeparator())
        menu.Items.Add("View Token Info", Nothing, AddressOf Dgv1Menu_ViewToken)
        menu.Items.Add("View Windows", Nothing, AddressOf Dgv1Menu_ViewWindows)
        menu.Items.Add("View Heap Blocks", Nothing, AddressOf Dgv1Menu_ViewHeap)
        menu.Items.Add("View All Named Pipes (system)", Nothing, AddressOf Dgv1Menu_ViewSystemNamedPipes)
        menu.Items.Add("Vectored Exception Handlers", Nothing, AddressOf Dgv1Menu_VehViewer)
        menu.Items.Add("SEH Function Tables", Nothing, AddressOf Dgv1Menu_SehTables)
        menu.Items.Add("Scan for Hooks (IAT / Inline)", Nothing, AddressOf Dgv1Menu_ScanHooks)
        menu.Items.Add("View Syscalls (SSN Table)", Nothing, AddressOf Dgv1Menu_ViewSyscalls)
        menu.Items.Add("Module Integrity Check", Nothing, AddressOf Dgv1Menu_ViewModuleIntegrity)
        menu.Items.Add("View Process Mitigations", Nothing, AddressOf Dgv1Menu_ViewMitigations)
        menu.Items.Add("Scan For Malware Indicators", Nothing, AddressOf Dgv1Menu_ScanMalware)
        menu.Items.Add("Build Call Snippet", Nothing, AddressOf Dgv1Menu_RunSnippet)
        menu.Items.Add(New ToolStripSeparator())
        menu.Items.Add("Capture Debug Strings (OutputDebugString)", Nothing, AddressOf Dgv1Menu_DebugStrings)
        menu.Items.Add("Live Network Trace (ETW)", Nothing, AddressOf Dgv1Menu_LivePacketCapture)
        menu.Items.Add("Live API Tracer", Nothing, AddressOf Dgv1Menu_LiveApiTracer)
        menu.Items.Add("Attach Debugger", Nothing, AddressOf Dgv1Menu_AttachDebugger)
        menu.Items.Add(New ToolStripSeparator())
        Dim injectMenu As New ToolStripMenuItem("Inject...")
        ' Arch tags reflect the target-process bitness each path currently
        ' supports (assumes an x64 injector, which every practical build of
        ' this tool is):
        '   (x64 target)     — path requires the target to be 64-bit.
        '                       InjectDllEx uses ArchitecturesMatch, which
        '                       ties to the injector's bitness.  Manual-map
        '                       is unconditionally x64 (loader stub is x64
        '                       only per InjectDllManualMap's guard).
        '   (x86/x64 target) — path adapts to target bitness (WOW64 handled
        '                       either via a separate 32-bit shellcode
        '                       stub, differently-sized STARTUPINFO struct,
        '                       or a local CreateProcess with no remote
        '                       execution at all).
        injectMenu.DropDownItems.Add("Inject DLL (x86/x64 target)", Nothing, AddressOf Dgv1Menu_InjectDll)
        injectMenu.DropDownItems.Add("Inject DLL (Manual Map, x86/x64 target)", Nothing, AddressOf Dgv1Menu_InjectDllManualMap)
        injectMenu.DropDownItems.Add("Inject EXE (Spawn via target, x86/x64 target)", Nothing, AddressOf Dgv1Menu_InjectExe)
        injectMenu.DropDownItems.Add("Inject EXE (Parent spoof, x86/x64 target)", Nothing, AddressOf Dgv1Menu_InjectExeParentSpoof)
        injectMenu.DropDownItems.Add("Inject EXE (Thread hijack, x86/x64 target)", Nothing, AddressOf Dgv1Menu_InjectExeThreadHijack)
        injectMenu.DropDownItems.Add("Inject Shellcode (x86/x64 target)", Nothing, AddressOf Dgv1Menu_InjectShellcode)
        injectMenu.DropDownItems.Add("Process Hollowing (x86/x64 payload)", Nothing, AddressOf Dgv1Menu_HollowProcess)
        menu.Items.Add(injectMenu)
        menu.Items.Add(New ToolStripSeparator())
        menu.Items.Add("Stolen Handles", Nothing, AddressOf Dgv1Menu_StolenHandles)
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

    Private Sub Dgv1Menu_ViewToken(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        Dim f As New DisplayForm()
        ShowChildForm(f)
        f.ViewTokenInfo(pid).FireAndForget()
    End Sub

    Private Sub Dgv1Menu_ViewWindows(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        Dim f As New DisplayForm()
        ShowChildForm(f)
        f.ViewWindowList(pid).FireAndForget()
    End Sub

    Private Sub Dgv1Menu_ViewHeap(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        Dim f As New DisplayForm()
        ShowChildForm(f)
        f.ViewHeap(pid).FireAndForget()
    End Sub

    Private Sub Dgv1Menu_ViewSystemNamedPipes(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        Dim f As New DisplayForm()
        ShowChildForm(f)
        f.ViewSystemNamedPipes(pid).FireAndForget()
    End Sub

    Private Sub Dgv1Menu_LivePacketCapture(sender As Object, e As EventArgs)
        ProcessActions.ShowLivePacketCapture(GetDgv1Pid(), Me)
    End Sub

    Private Sub Dgv1Menu_PktMonCapture(sender As Object, e As EventArgs)
        ProcessActions.ShowPktMonCapture(GetDgv1Pid(), Me)
    End Sub

    Private Sub Dgv1Menu_LiveApiTracer(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        ProcessActions.ShowLiveApiTracer(pid, Me)
    End Sub

    Private Sub Dgv1Menu_VehViewer(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        Dim f As New DisplayForm()
        ShowChildForm(f)
        f.VectoredHandlersToDgv3(pid).FireAndForget()
    End Sub

    Private Sub Dgv1Menu_SehTables(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        Dim f As New DisplayForm()
        ShowChildForm(f)
        f.SehTablesToDgv3(pid).FireAndForget()
    End Sub

    Private Sub Dgv1Menu_ScanHooks(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        Dim f As New DisplayForm()
        ShowChildForm(f)
        f.ViewHookScan(pid).FireAndForget()
    End Sub

    Private Sub Dgv1Menu_ViewSyscalls(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        ProcessActions.ShowSyscallViewer(pid, Me)
    End Sub

    Private Sub Dgv1Menu_ViewModuleIntegrity(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        Dim f As New DisplayForm()
        ShowChildForm(f)
        f.ViewModuleIntegrity(pid).FireAndForget()
    End Sub

    Private Sub Dgv1Menu_ViewMitigations(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        Dim f As New DisplayForm()
        ShowChildForm(f)
        f.ViewMitigations(pid).FireAndForget()
    End Sub

    ' The Stolen Handles dialog snapshots this PID as the plant destination
    ' at open time (title bar shows it explicitly).  No DisplayForm is
    ' spawned — the dialog stands alone with the process grid still active
    ' behind it, so the analyst can keep picking new destinations.
    Private Sub Dgv1Menu_StolenHandles(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        ProcessActions.ShowStolenHandles(pid, Me)
    End Sub

    Private Sub Dgv1Menu_InjectShellcode(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        ProcessActions.InjectShellcode(pid, If(Dgv1.CurrentRow.Cells(2).Value?.ToString(), "Unknown"), Me)
    End Sub

    Private Sub Dgv1Menu_AttachDebugger(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        ProcessActions.AttachDebugger(pid, Me)
    End Sub

    Private Sub Dgv1Menu_DebugStrings(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        ProcessActions.ShowDebugStringCapture(pid)
    End Sub

    Private Sub Dgv1Menu_RunSnippet(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        ProcessActions.RunSnippet(pid, Me)
    End Sub

    Private Async Sub Dgv1Menu_ScanMalware(sender As Object, e As EventArgs)
        If Dgv1.CurrentRow Is Nothing Then Return
        Dim exePath = Dgv1.CurrentRow.Cells(3).Value?.ToString()
        If String.IsNullOrWhiteSpace(exePath) OrElse Not System.IO.File.Exists(exePath) Then
            AppUtils.Log("No executable path available for selected process.")
            Return
        End If
        Await ProcessActions.ScanMalwareAtPath(exePath, Me, AddressOf DebugLog)
    End Sub

    Private Sub Dgv1Menu_InjectDll(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        ProcessActions.InjectDll(pid, If(Dgv1.CurrentRow.Cells(2).Value?.ToString(), "Unknown"), Me, AddressOf DebugLog)
    End Sub

    Private Sub Dgv1Menu_InjectDllManualMap(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        ProcessActions.InjectDllManualMap(pid, If(Dgv1.CurrentRow.Cells(2).Value?.ToString(), "Unknown"), Me, AddressOf DebugLog)
    End Sub

    Private Sub Dgv1Menu_InjectExe(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        ProcessActions.InjectExe(pid, If(Dgv1.CurrentRow.Cells(2).Value?.ToString(), "Unknown"), Me, AddressOf DebugLog)
    End Sub

    Private Sub Dgv1Menu_InjectExeParentSpoof(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        ProcessActions.InjectExeParentSpoof(pid, If(Dgv1.CurrentRow.Cells(2).Value?.ToString(), "Unknown"), Me, AddressOf DebugLog)
    End Sub

    Private Sub Dgv1Menu_InjectExeThreadHijack(sender As Object, e As EventArgs)
        Dim pid = GetDgv1Pid()
        If pid = -1 Then Return
        ProcessActions.InjectExeThreadHijack(pid, If(Dgv1.CurrentRow.Cells(2).Value?.ToString(), "Unknown"), Me, AddressOf DebugLog)
    End Sub

    Private Sub Dgv1Menu_HollowProcess(sender As Object, e As EventArgs)
        ProcessActions.HollowProcess(Me, AddressOf DebugLog)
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
        AppUtils.Log(summary)
        MessageBox.Show(Me, summary, "Clear symbols cache", MessageBoxButtons.OK, MessageBoxIcon.Information)
    End Sub

    Private Sub ToolStripMenuItemApiHash_Click(sender As Object, e As EventArgs) Handles ToolStripMenuItemApiHash.Click
        ProcessActions.ShowApiHashResolver(Me)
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

        AppUtils.Log($"Combined HTML report written: {outPath}")
        Try
            Process.Start(New ProcessStartInfo(outPath) With {.UseShellExecute = True})
        Catch ex As Exception
            AppUtils.Log($"Could not open the report in the default browser: {ex.Message}")
        End Try
    End Sub

    Private Sub ToolStripMenuItemReloadYaraRules_Click(sender As Object, e As EventArgs) Handles ToolStripMenuItemReloadYaraRules.Click
        YaraEngine.ReloadDefaultRules()
        AppUtils.Log("YARA rule cache dropped — the next malware scan will re-compile from disk.")
    End Sub

    ' Verbose per-file rule-load logging is off by default (~570 lines every
    ' reload on the public rule pack). Flip on to pinpoint which specific
    ' .yar file provokes a native libyara crash: the last add_fd line before
    ' the process dies is the offender.
    Private Sub ToolStripMenuItemYaraDebug_CheckedChanged(sender As Object, e As EventArgs) Handles ToolStripMenuItemYaraDebug.CheckedChanged
        YaraEngine.VerboseRuleLoading = ToolStripMenuItemYaraDebug.Checked
        AppUtils.Log($"YARA per-file loading log is now {If(ToolStripMenuItemYaraDebug.Checked, "ON", "off")}.")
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

    Private Sub ToolStripMenuItemAbout_Click(sender As Object, e As EventArgs) Handles ToolStripMenuItemAbout.Click
        Dim aboutText = "ProcAnalyzer v1.0" & vbCrLf &
                              "A featured packed Process and PE utility." & vbCrLf &
                              "Built using Visual Studio 2026." & vbCrLf &
                              "Coded in VB.NET using .NET 10.0" & vbCrLf &
                              "By: Anthony Pallone. With some help from Claude.AI." & vbCrLf &
                              "NuGet Packages: Iced v1.21.0, WinForms.DataVisualization v1.10.2"
        MessageBox.Show(Me, aboutText, "About ProcAnalyzer", MessageBoxButtons.OK, MessageBoxIcon.Information)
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
            AppUtils.Log($"ERROR: Executable not found at '{exePath}'")
            Return
        End If

        Try
            Dim f As New DebuggerForm(exePath, args)
            f.Show()
        Catch ex As Exception
            AppUtils.Log($"ERROR in ToolStripButtonLaunchDebug_Click: {ex.GetType.Name}: {ex.Message}")
        End Try
    End Sub
End Class