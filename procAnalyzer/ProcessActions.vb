Option Strict On
Option Infer On

Imports System.Drawing
Imports System.IO
Imports System.Text
Imports System.Threading.Tasks
Imports System.Windows.Forms

' Shared UI-level process-action dialogs invoked from both MainAppForm and DisplayForm.
' Each method owns its own file dialogs, confirmation prompts, and result logging.
' Callers supply the target pid, process name, owner window, and debug-log delegate.
Friend Module ProcessActions

    Friend Sub InjectDll(pid As Integer, procName As String, owner As Form, debugAction As Action(Of String))
        Using ofd As New OpenFileDialog()
            ofd.Title = "Select DLL to Inject"
            ofd.Filter = "DLL Files (*.dll)|*.dll|All Files (*.*)|*.*"
            If ofd.ShowDialog(owner) <> DialogResult.OK Then Return

            Dim adminWarning = If(Not XExeAndXDll.IsRunningAsAdmin(),
                $"{vbCrLf}{vbCrLf}Warning: not running as administrator — injection into elevated processes will fail.", "")

            If MessageBox.Show(owner,
                    $"Inject {Path.GetFileName(ofd.FileName)} into PID {pid} ({procName})?{adminWarning}",
                    "Confirm DLL Injection", MessageBoxButtons.YesNo, MessageBoxIcon.Question) <> DialogResult.Yes Then Return

            owner.Cursor = Cursors.WaitCursor
            Try
                Dim result = XExeAndXDll.InjectDllEx(pid, ofd.FileName, debugAction:=debugAction)
                If result.Succeeded Then
                    AppUtils.Log($"DLL injection succeeded. Module handle: 0x{result.LoadedModuleHandle:X}")
                Else
                    AppUtils.Log($"DLL injection failed: {result.Message}")
                End If
            Finally
                owner.Cursor = Cursors.Default
            End Try
        End Using
    End Sub

    ' Same dialog flow as InjectDll but routes to the manual-mapping code
    ' path — no LoadLibrary in the target, no PEB.Ldr entry.  The confirmation
    ' message calls that out so the operator can tell the two paths apart.
    Friend Sub InjectDllManualMap(pid As Integer, procName As String, owner As Form, debugAction As Action(Of String))
        Using ofd As New OpenFileDialog()
            ofd.Title = "Select DLL to Manual-Map"
            ofd.Filter = "DLL Files (*.dll)|*.dll|All Files (*.*)|*.*"
            If ofd.ShowDialog(owner) <> DialogResult.OK Then Return

            Dim adminWarning = If(Not XExeAndXDll.IsRunningAsAdmin(),
                $"{vbCrLf}{vbCrLf}Warning: not running as administrator — mapping into elevated processes will fail.", "")

            If MessageBox.Show(owner,
                    $"Manual-map {Path.GetFileName(ofd.FileName)} into PID {pid} ({procName})?" &
                    $"{vbCrLf}{vbCrLf}Bypasses LoadLibrary — DLL will not appear in the target's module list." &
                    $"{vbCrLf}Ejection is not supported for this path.{adminWarning}",
                    "Confirm Manual-Map Injection", MessageBoxButtons.YesNo, MessageBoxIcon.Question) <> DialogResult.Yes Then Return

            owner.Cursor = Cursors.WaitCursor
            Try
                Dim result = XExeAndXDll.InjectDllManualMap(pid, ofd.FileName, debugAction:=debugAction)
                If result.Succeeded Then
                    AppUtils.Log($"Manual-map injection succeeded. Remote image base: 0x{result.LoadedModuleHandle:X} (not in module list)")
                Else
                    AppUtils.Log($"Manual-map injection failed: {result.Message}")
                End If
            Finally
                owner.Cursor = Cursors.Default
            End Try
        End Using
    End Sub

    Friend Sub InjectExe(pid As Integer, procName As String, owner As Form, debugAction As Action(Of String))
        Using ofd As New OpenFileDialog()
            ofd.Title = "Select EXE to Spawn via Target Process"
            ofd.Filter = "Executable Files (*.exe)|*.exe|All Files (*.*)|*.*"
            If ofd.ShowDialog(owner) <> DialogResult.OK Then Return

            Dim adminWarning = If(Not XExeAndXDll.IsRunningAsAdmin(),
                $"{vbCrLf}{vbCrLf}Warning: not running as administrator — spawning via elevated processes may fail.", "")

            If MessageBox.Show(owner,
                    $"Spawn {Path.GetFileName(ofd.FileName)} via PID {pid} ({procName})?{adminWarning}",
                    "Confirm EXE Spawn", MessageBoxButtons.YesNo, MessageBoxIcon.Question) <> DialogResult.Yes Then Return

            owner.Cursor = Cursors.WaitCursor
            Try
                Dim result = XExeAndXDll.InjectExeRemote(pid, ofd.FileName, debugAction:=debugAction)
                If result.Succeeded Then
                    AppUtils.Log($"EXE spawn succeeded. Spawned PID: {result.SpawnedProcessId}")
                Else
                    AppUtils.Log($"EXE spawn failed: {result.Message}")
                End If
            Finally
                owner.Cursor = Cursors.Default
            End Try
        End Using
    End Sub

    Friend Sub InjectExeParentSpoof(pid As Integer, procName As String, owner As Form, debugAction As Action(Of String))
        Using ofd As New OpenFileDialog()
            ofd.Title = "Select EXE to Spawn (Parent Spoof as target process)"
            ofd.Filter = "Executable Files (*.exe)|*.exe|All Files (*.*)|*.*"
            If ofd.ShowDialog(owner) <> DialogResult.OK Then Return

            Dim adminWarning = If(Not XExeAndXDll.IsRunningAsAdmin(),
                $"{vbCrLf}{vbCrLf}Warning: not running as administrator — spoofing elevated processes may fail.", "")

            If MessageBox.Show(owner,
                    $"Spawn {Path.GetFileName(ofd.FileName)} with PID {pid} ({procName}) as parent (parent spoof)?{adminWarning}",
                    "Confirm Parent-Spoof Spawn", MessageBoxButtons.YesNo, MessageBoxIcon.Question) <> DialogResult.Yes Then Return

            owner.Cursor = Cursors.WaitCursor
            Try
                Dim result = XExeAndXDll.InjectExeParentSpoof(pid, ofd.FileName, debugAction:=debugAction)
                If result.Succeeded Then
                    AppUtils.Log($"Parent-spoof spawn succeeded. Spawned PID: {result.SpawnedProcessId}")
                Else
                    AppUtils.Log($"Parent-spoof spawn failed: {result.Message}")
                End If
            Finally
                owner.Cursor = Cursors.Default
            End Try
        End Using
    End Sub

    Friend Sub InjectExeThreadHijack(pid As Integer, procName As String, owner As Form, debugAction As Action(Of String))
        Using ofd As New OpenFileDialog()
            ofd.Title = "Select EXE to Spawn via Thread Hijack"
            ofd.Filter = "Executable Files (*.exe)|*.exe|All Files (*.*)|*.*"
            If ofd.ShowDialog(owner) <> DialogResult.OK Then Return

            Dim adminWarning = If(Not XExeAndXDll.IsRunningAsAdmin(),
                $"{vbCrLf}{vbCrLf}Warning: not running as administrator — hijacking threads in elevated processes may fail.", "")

            If MessageBox.Show(owner,
                    $"Spawn {Path.GetFileName(ofd.FileName)} by hijacking a thread in PID {pid} ({procName})?{vbCrLf}The target thread will be briefly suspended.{adminWarning}",
                    "Confirm Thread-Hijack Spawn", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) <> DialogResult.Yes Then Return

            owner.Cursor = Cursors.WaitCursor
            Try
                Dim result = XExeAndXDll.HijackThreadInjectExe(pid, ofd.FileName, debugAction:=debugAction)
                If result.Succeeded Then
                    AppUtils.Log($"Thread-hijack spawn succeeded. Spawned PID: {result.SpawnedProcessId}")
                Else
                    AppUtils.Log($"Thread-hijack spawn failed: {result.Message}")
                End If
            Finally
                owner.Cursor = Cursors.Default
            End Try
        End Using
    End Sub

    Friend Sub InjectShellcode(pid As Integer, procName As String, owner As Form)
        Dim f As New ShellcodeInputForm(pid, procName)
        f.Show(owner)
    End Sub

    Friend Sub ShowDebugStringCapture(pid As Integer)
        Dim f As New DebugStringCaptureForm(pid)
        f.Show()
    End Sub

    Friend Sub HollowProcess(owner As Form, debugAction As Action(Of String))
        Dim targetPath As String
        Dim payloadPath As String

        Using ofd As New OpenFileDialog()
            ofd.Title = "Select Host EXE (process to hollow)"
            ofd.Filter = "Executable Files (*.exe)|*.exe|All Files (*.*)|*.*"
            ofd.InitialDirectory = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32")
            If ofd.ShowDialog(owner) <> DialogResult.OK Then Return
            targetPath = ofd.FileName
        End Using

        Using ofd As New OpenFileDialog()
            ofd.Title = "Select Payload PE (will replace host image)"
            ofd.Filter = "Executable Files (*.exe)|*.exe|All Files (*.*)|*.*"
            If ofd.ShowDialog(owner) <> DialogResult.OK Then Return
            payloadPath = ofd.FileName
        End Using

        If MessageBox.Show(owner,
                $"Hollow:{vbCrLf}  Host:    {Path.GetFileName(targetPath)}{vbCrLf}  Payload: {Path.GetFileName(payloadPath)}{vbCrLf}{vbCrLf}The host will be spawned suspended, its image replaced with the payload, then resumed.",
                "Confirm Process Hollowing", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) <> DialogResult.Yes Then Return

        owner.Cursor = Cursors.WaitCursor
        Try
            Dim result = XExeAndXDll.HollowProcess(targetPath, payloadPath, debugAction:=debugAction)
            If result.Succeeded Then
                AppUtils.Log($"Process hollowing succeeded: {result.Message}")
            Else
                AppUtils.Log($"Process hollowing failed: {result.Message}")
            End If
        Finally
            owner.Cursor = Cursors.Default
        End Try
    End Sub

    Friend Sub ShowLivePacketCapture(pid As Integer, owner As Form)
        If Not XExeAndXDll.IsRunningAsAdmin() Then
            AppUtils.Log("Live network trace requires Administrator (NT Kernel Logger).")
            Return
        End If
        Dim f As New EtwPacketCaptureForm(If(pid > 0, pid, 0)) With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(owner.Left + 60, owner.Top - 100)
        }
        f.Show()
    End Sub

    Friend Sub ShowPktMonCapture(pid As Integer, owner As Form)
        If Not XExeAndXDll.IsRunningAsAdmin() Then
            AppUtils.Log("Full packet capture requires Administrator (pktmon).")
            Return
        End If
        Dim f As New PktMonCaptureForm(If(pid > 0, pid, 0)) With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(owner.Left + 60, owner.Top - 100)
        }
        f.Show()
    End Sub

    Friend Sub ShowLiveApiTracer(pid As Integer, owner As Form)
        Dim f As New ApiTraceForm(pid) With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(owner.Left + 60, owner.Top - 100)
        }
        f.Show()
    End Sub

    Friend Sub ShowSyscallViewer(pid As Integer, owner As Form)
        Dim f As New SyscallViewerForm(pid) With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(owner.Left + 60, owner.Top - 100)
        }
        f.Show()
    End Sub

    Friend Sub ShowStolenHandles(pid As Integer, owner As Form)
        Dim f As New StolenHandlesForm(pid)
        f.Show(owner)
    End Sub

    ' MiniDump dialog: file-path picker + a small set of MINIDUMP_TYPE
    ' flag checkboxes.  Only the flags most operators actually toggle are
    ' surfaced (Full Memory / Handles / Thread Info / Unloaded Modules /
    ' Token Info) — the rest are best left at their MiniDumpNormal
    ' default; ProcessDumper exports the constants if callers ever want
    ' to build a custom mask elsewhere.
    Friend Sub ShowMiniDumpDialog(pid As Integer, procName As String, owner As Form)
        If pid <= 0 Then Return

        Dim safeName = String.Concat((If(procName, "process")).
                                     Where(Function(c) Not IO.Path.GetInvalidFileNameChars().Contains(c)))
        Dim defaultName = $"{safeName}_{pid}_{DateTime.Now:yyyyMMdd_HHmmss}.dmp"

        Dim outputPath As String
        Using sfd As New SaveFileDialog() With {
            .Title = $"Save MiniDump for PID {pid} ({procName})",
            .Filter = "MiniDump Files (*.dmp)|*.dmp|All Files (*.*)|*.*",
            .DefaultExt = "dmp",
            .FileName = defaultName,
            .OverwritePrompt = True,
            .AddExtension = True
        }
            If sfd.ShowDialog(owner) <> DialogResult.OK Then Return
            outputPath = sfd.FileName
        End Using

        Dim dpiScale As Single = owner.DeviceDpi / 96.0!
        Dim dlgW = CInt(Math.Round(420 * dpiScale))
        Dim dlgH = CInt(Math.Round(320 * dpiScale))

        Dim dlg As New Form() With {
            .Text = $"MiniDump Options — PID {pid}",
            .Size = New Size(dlgW, dlgH),
            .MinimumSize = New Size(dlgW, dlgH),
            .StartPosition = FormStartPosition.CenterParent,
            .FormBorderStyle = FormBorderStyle.FixedDialog,
            .MaximizeBox = False,
            .MinimizeBox = False
        }

        Dim tbl As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 1,
            .RowCount = 3,
            .Padding = New Padding(10)
        }
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        dlg.Controls.Add(tbl)

        Dim lbl As New Label() With {
            .Dock = DockStyle.Fill,
            .AutoSize = True,
            .Text = $"Output: {outputPath}" & vbCrLf &
                    "Pick which MINIDUMP_TYPE flags to include:"
        }
        tbl.Controls.Add(lbl, 0, 0)

        ' Full-memory dumps of large processes can be hundreds of MB —
        ' we default to a balanced "workable in WinDbg" set (memory,
        ' handles, thread info) rather than an everything-on preset.
        Dim cbFullMem As New CheckBox() With {.Text = "WithFullMemory (dump every readable page)", .Checked = True, .AutoSize = True}
        Dim cbHandles As New CheckBox() With {.Text = "WithHandleData (kernel handles)", .Checked = True, .AutoSize = True}
        Dim cbThreadInfo As New CheckBox() With {.Text = "WithThreadInfo (context, TEB, times)", .Checked = True, .AutoSize = True}
        Dim cbUnloaded As New CheckBox() With {.Text = "WithUnloadedModules", .Checked = False, .AutoSize = True}
        Dim cbToken As New CheckBox() With {.Text = "WithTokenInformation", .Checked = False, .AutoSize = True}
        Dim cbFullMemInfo As New CheckBox() With {.Text = "WithFullMemoryInfo (region protections)", .Checked = True, .AutoSize = True}
        Dim cbIgnoreInaccessible As New CheckBox() With {.Text = "IgnoreInaccessibleMemory (skip unreadable pages)", .Checked = True, .AutoSize = True}

        Dim flow As New FlowLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .FlowDirection = FlowDirection.TopDown,
            .AutoScroll = True,
            .WrapContents = False
        }
        flow.Controls.Add(cbFullMem)
        flow.Controls.Add(cbHandles)
        flow.Controls.Add(cbThreadInfo)
        flow.Controls.Add(cbFullMemInfo)
        flow.Controls.Add(cbUnloaded)
        flow.Controls.Add(cbToken)
        flow.Controls.Add(cbIgnoreInaccessible)
        tbl.Controls.Add(flow, 0, 1)

        ' TableLayoutPanel with a stretcher first cell keeps the buttons
        ' anchored to the right edge without the FlowLayoutPanel
        ' AutoSize quirk that shifted them off-baseline in the earlier
        ' build.  Uniform Margin on both buttons — an unset Margin
        ' defaults to Padding(3,3,3,3) and would drop one button ~3px.
        Dim btnRow As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 3,
            .RowCount = 1,
            .AutoSize = True,
            .Margin = New Padding(0, 6, 0, 0)
        }
        btnRow.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        btnRow.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        btnRow.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        btnRow.RowStyles.Add(New RowStyle(SizeType.AutoSize))

        Dim btnOk As New Button() With {.Text = "Dump", .AutoSize = True, .DialogResult = DialogResult.OK, .Margin = New Padding(0, 0, 6, 0)}
        Dim btnCancel As New Button() With {.Text = "Cancel", .AutoSize = True, .DialogResult = DialogResult.Cancel, .Margin = New Padding(0, 0, 0, 0)}
        btnRow.Controls.Add(New Label(), 0, 0)   ' spacer takes the 100%-percent column
        btnRow.Controls.Add(btnOk, 1, 0)
        btnRow.Controls.Add(btnCancel, 2, 0)
        tbl.Controls.Add(btnRow, 0, 2)

        dlg.AcceptButton = btnOk
        dlg.CancelButton = btnCancel

        If dlg.ShowDialog(owner) <> DialogResult.OK Then Return

        Dim dumpType As UInteger = ProcessDumper.MiniDumpNormal
        If cbFullMem.Checked Then dumpType = dumpType Or ProcessDumper.MiniDumpWithFullMemory
        If cbHandles.Checked Then dumpType = dumpType Or ProcessDumper.MiniDumpWithHandleData
        If cbThreadInfo.Checked Then dumpType = dumpType Or ProcessDumper.MiniDumpWithThreadInfo
        If cbFullMemInfo.Checked Then dumpType = dumpType Or ProcessDumper.MiniDumpWithFullMemoryInfo
        If cbUnloaded.Checked Then dumpType = dumpType Or ProcessDumper.MiniDumpWithUnloadedModules
        If cbToken.Checked Then dumpType = dumpType Or ProcessDumper.MiniDumpWithTokenInformation
        If cbIgnoreInaccessible.Checked Then dumpType = dumpType Or ProcessDumper.MiniDumpIgnoreInaccessibleMemory

        ' MiniDumpWriteDump against a busy process with WithFullMemory
        ' set can block for several seconds — run it off the UI thread.
        AppUtils.Log($"[MiniDump] Writing {outputPath} (type=0x{dumpType:X})…")
        owner.Cursor = Cursors.WaitCursor

        Task.Run(Function() ProcessDumper.WriteDump(pid, outputPath, dumpType)).
             ContinueWith(Sub(t)
                              owner.Cursor = Cursors.Default
                              Dim r = t.Result
                              If r.Succeeded Then
                                  AppUtils.Log($"[MiniDump] OK — {r.BytesWritten:N0} bytes → {r.FilePath}")
                              Else
                                  AppUtils.Log($"[MiniDump] FAILED — {r.Message}")
                                  MessageBox.Show(owner, r.Message, "MiniDump Failed",
                                                  MessageBoxButtons.OK, MessageBoxIcon.Error)
                              End If
                          End Sub, TaskScheduler.FromCurrentSynchronizationContext())
    End Sub

    Friend Sub SuspendProcess(pid As Integer, procName As String, owner As Form)
        If pid <= 0 Then Return
        Dim r = ProcessControl.Suspend(pid)
        If r.Succeeded Then
            AppUtils.Log($"PID {pid} ({procName}) suspended.")
        Else
            AppUtils.Log($"Failed to suspend PID {pid} ({procName}): {r.Message}")
        End If
    End Sub

    Friend Sub ResumeProcess(pid As Integer, procName As String, owner As Form)
        If pid <= 0 Then Return
        Dim r = ProcessControl.Resume(pid)
        If r.Succeeded Then
            AppUtils.Log($"PID {pid} ({procName}) resumed.")
        Else
            AppUtils.Log($"Failed to resume PID {pid} ({procName}): {r.Message}")
        End If
    End Sub

    Friend Sub SetProcessPriority(pid As Integer, procName As String,
                                  priorityClass As UInteger, priorityLabel As String,
                                  owner As Form)
        If pid <= 0 Then Return
        ' Realtime priority can starve system threads to the point of
        ' unresponsiveness — mirror Task Manager and require confirmation
        ' for that one class only.
        If priorityClass = ProcessControl.REALTIME_PRIORITY_CLASS Then
            Dim resp = MessageBox.Show(owner,
                $"Set PID {pid} ({procName}) to Realtime priority?" & vbCrLf & vbCrLf &
                "Realtime can starve system threads (input, disk, network) if the process CPU-loops.",
                "Confirm Realtime Priority", MessageBoxButtons.YesNo, MessageBoxIcon.Warning)
            If resp <> DialogResult.Yes Then Return
        End If

        Dim r = ProcessControl.SetPriority(pid, priorityClass)
        If r.Succeeded Then
            AppUtils.Log($"PID {pid} ({procName}) priority → {priorityLabel}.")
        Else
            AppUtils.Log($"Failed to set priority on PID {pid} ({procName}): {r.Message}")
        End If
    End Sub

    Friend Sub SetProcessIoPriority(pid As Integer, procName As String,
                                    ioPriority As Integer, ioPriorityLabel As String,
                                    owner As Form)
        If pid <= 0 Then Return
        Dim r = ProcessControl.SetIoPriority(pid, ioPriority)
        If r.Succeeded Then
            AppUtils.Log($"PID {pid} ({procName}) I/O priority → {ioPriorityLabel}.")
        Else
            AppUtils.Log($"Failed to set I/O priority on PID {pid} ({procName}): {r.Message}")
        End If
    End Sub

    ' Small modal that lets the operator pick which logical processors
    ' the target can run on.  Reads the current + system masks so we can
    ' preselect what's already set and disable CPUs the process can't
    ' see (per-group affinity limitations).  Refuses to accept a zero
    ' mask — kernel would fail SetProcessAffinityMask with ERROR_INVALID_PARAMETER
    ' anyway, but the message is clearer up front.
    Friend Sub ShowAffinityDialog(pid As Integer, procName As String, owner As Form)
        If pid <= 0 Then Return

        Dim procMask As ULong = 0UL
        Dim sysMask As ULong = 0UL
        Dim rq = ProcessControl.GetAffinity(pid, procMask, sysMask)
        If Not rq.Succeeded Then
            AppUtils.Log($"Failed to read affinity for PID {pid}: {rq.Message}")
            Return
        End If

        Dim dpiScale As Single = owner.DeviceDpi / 96.0!
        Dim dlgW As Integer = CInt(Math.Round(360 * dpiScale))
        Dim dlgH As Integer = CInt(Math.Round(460 * dpiScale))

        Dim dlg As New Form() With {
            .Text = $"Processor Affinity — PID {pid} ({procName})",
            .Size = New Size(dlgW, dlgH),
            .MinimumSize = New Size(dlgW, dlgH),
            .StartPosition = FormStartPosition.CenterParent,
            .FormBorderStyle = FormBorderStyle.Sizable,
            .MaximizeBox = False,
            .MinimizeBox = False
        }

        Dim tbl As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 1,
            .RowCount = 3,
            .Padding = New Padding(8)
        }
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        dlg.Controls.Add(tbl)

        Dim lbl As New Label() With {
            .Dock = DockStyle.Fill,
            .AutoSize = True,
            .Text = "Select the CPUs this process may run on.  Disabled CPUs are not part of the process's processor group."
        }
        tbl.Controls.Add(lbl, 0, 0)

        Dim clb As New CheckedListBox() With {
            .Dock = DockStyle.Fill,
            .CheckOnClick = True,
            .Font = New Font("Consolas", 9.0!),
            .IntegralHeight = False
        }
        For i As Integer = 0 To 63
            Dim bit = 1UL << i
            If (sysMask And bit) = 0UL Then Continue For
            Dim idx = clb.Items.Add($"CPU {i}", (procMask And bit) <> 0UL)
        Next
        tbl.Controls.Add(clb, 0, 1)

        Dim btnBar As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 4,
            .RowCount = 1,
            .AutoSize = True
        }
        btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        btnBar.RowStyles.Add(New RowStyle(SizeType.AutoSize))

        Dim btnAll As New Button() With {.Text = "All", .AutoSize = True, .Margin = New Padding(0, 0, 4, 0)}
        Dim btnNone As New Button() With {.Text = "None", .AutoSize = True, .Margin = New Padding(0, 0, 4, 0)}
        Dim btnOk As New Button() With {.Text = "OK", .AutoSize = True, .DialogResult = DialogResult.OK}
        Dim btnCancel As New Button() With {.Text = "Cancel", .AutoSize = True, .DialogResult = DialogResult.Cancel, .Margin = New Padding(4, 0, 0, 0)}

        AddHandler btnAll.Click, Sub()
                                     For i As Integer = 0 To clb.Items.Count - 1
                                         clb.SetItemChecked(i, True)
                                     Next
                                 End Sub
        AddHandler btnNone.Click, Sub()
                                      For i As Integer = 0 To clb.Items.Count - 1
                                          clb.SetItemChecked(i, False)
                                      Next
                                  End Sub

        btnBar.Controls.Add(btnAll, 0, 0)
        btnBar.Controls.Add(btnNone, 1, 0)

        Dim rightPanel As New FlowLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .FlowDirection = FlowDirection.RightToLeft,
            .AutoSize = True
        }
        rightPanel.Controls.Add(btnCancel)
        rightPanel.Controls.Add(btnOk)
        btnBar.Controls.Add(rightPanel, 2, 0)
        btnBar.SetColumnSpan(rightPanel, 2)

        tbl.Controls.Add(btnBar, 0, 2)

        dlg.AcceptButton = btnOk
        dlg.CancelButton = btnCancel

        If dlg.ShowDialog(owner) <> DialogResult.OK Then Return

        Dim newMask As ULong = 0UL
        Dim listIdx = 0
        For i As Integer = 0 To 63
            Dim bit = 1UL << i
            If (sysMask And bit) = 0UL Then Continue For
            If clb.GetItemChecked(listIdx) Then newMask = newMask Or bit
            listIdx += 1
        Next

        If newMask = 0UL Then
            MessageBox.Show(owner, "At least one CPU must remain enabled.", "Invalid Affinity",
                            MessageBoxButtons.OK, MessageBoxIcon.Warning)
            Return
        End If

        Dim rr = ProcessControl.SetAffinity(pid, newMask)
        If rr.Succeeded Then
            AppUtils.Log($"PID {pid} ({procName}) affinity → 0x{newMask:X}")
        Else
            AppUtils.Log($"Failed to set affinity on PID {pid} ({procName}): {rr.Message}")
        End If
    End Sub

    Friend Sub TerminateProcess(pid As Integer, procName As String, owner As Form)
        If pid <= 0 Then
            AppUtils.Log("No process selected.")
            Return
        End If

        Dim result = MessageBox.Show(owner,
            $"Terminate process:{vbCrLf}{vbCrLf}PID: {pid}{vbCrLf}Name: {If(String.IsNullOrWhiteSpace(procName), "<unknown>", procName)}",
            "Confirm Process Termination", MessageBoxButtons.YesNo, MessageBoxIcon.Warning)
        If result <> DialogResult.Yes Then Return

        Try
            Using p = Process.GetProcessById(pid)
                p.Kill()
                AppUtils.Log($"Process {pid} terminated successfully")
            End Using
        Catch ex As Exception
            AppUtils.Log($"ERROR terminating process {pid}: {ex.Message}")
        End Try
    End Sub

    Friend Sub ShowProcessTree(pid As Integer, owner As Form)
        If pid <= 0 Then
            AppUtils.Log("No process selected.")
            Return
        End If
        Dim f As New ProcessTreeForm(pid) With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(owner.Left + 60, owner.Top - 100)
        }
        f.Show()
    End Sub

    ' API hash resolver — three call shapes for the three entry points:
    '   • standalone (owner only)          → top-level Tools/MainAppForm launch
    '   • module-scoped (modulePath)       → right-click on Modules grid row
    '   • operand-scoped (hashText, pid)   → right-click on a disassembly cell
    '                                        or a hex selection
    ' The form is modeless so the user can keep the disassembly/hex window
    ' visible next to the resolver while iterating.
    Friend Sub ShowApiHashResolver(owner As Form,
                                    Optional modulePath As String = "",
                                    Optional hashText As String = "",
                                    Optional pid As Integer = -1)
        Dim f As New ApiHashResolverForm(modulePath, hashText, pid) With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(owner.Left + 60, owner.Top - 100)
        }
        f.Show()
    End Sub

    ' Bundles the outputs of a .text disassembly so callers can decide how
    ' to display them — plug straight into a fresh DisassemblerForm, or
    ' hand off to an existing one that swaps its content.  Split from the
    ' "and open a form" convenience so DisplayForm can reuse its cached
    ' _disasmForm instead of stacking a new window on every click.
    Friend Class DisassemblyResult
        Public Instrs As List(Of PeInspector.DisassembledInstruction)
        Public Title As String
        Public Graph As PeInspector.ModuleCallGraph
    End Class

    ' Heavy work half of the disassembly pipeline: parse PE (unless one is
    ' supplied), detect packing, disassemble .text (the only section worth
    ' decoding as machine code — every other PE section is structured data),
    ' build a module call graph.  Runs off-thread so the UI stays responsive
    ' on large modules (winlogon.exe is ~190k instructions).
    '
    ' Returns Nothing on failure — a message has already been logged in
    ' that case, so the caller only needs to bail.  Success path returns
    ' the three inputs a DisassemblerForm.LoadData call needs.
    '
    ' preparsedPe lets callers with their own PE cache skip re-parsing
    ' (DisplayForm passes its cached PeFileInfo here).  Pass Nothing to
    ' have this function parse from disk.
    Friend Async Function DisassembleDotTextAsync(modulePath As String, owner As Form,
                                                   Optional preparsedPe As PeInspector.PeFileInfo = Nothing) As Task(Of DisassemblyResult)
        If String.IsNullOrWhiteSpace(modulePath) Then
            AppUtils.Log("Disassemble: no file path provided.")
            Return Nothing
        End If
        If preparsedPe Is Nothing AndAlso Not IO.File.Exists(modulePath) Then
            AppUtils.Log($"Disassemble: file not found: {modulePath}")
            Return Nothing
        End If

        owner.Cursor = Cursors.WaitCursor

        Dim pe As PeInspector.PeFileInfo = preparsedPe
        Dim instrs As List(Of PeInspector.DisassembledInstruction) = Nothing
        Dim graph As PeInspector.ModuleCallGraph = Nothing
        Dim packer As PeInspector.PackerDetectionResult = Nothing

        Try
            Await Task.Run(Sub()
                               If pe Is Nothing Then
                                   pe = PeInspector.ParsePe(modulePath)
                               End If
                               If pe Is Nothing OrElse Not pe.IsValidPe Then
                                   Throw New Exception("Could not parse PE.")
                               End If

                               ' .NET assemblies: most of .text is IL / metadata, not native code.
                               ' Flag it so garbled disassembly outside the tiny native entry stub
                               ' reads as expected, not a decode bug.
                               If pe.IsDotNet Then
                                   AppUtils.Log($"Note: {IO.Path.GetFileName(modulePath)} is a .NET managed assembly — most of .text is IL/metadata, not native code. Garbled disassembly outside the small native entry stub is expected, not a decode bug.")
                               End If

                               ' Same entropy/heuristic engine as PE Info uses.  Surfacing packer
                               ' status right at the disassembly entry point means confusing output
                               ' on a packed binary gets flagged where the user sees it.
                               Try
                                   packer = PeInspector.DetectPacker(pe)
                                   If packer IsNot Nothing AndAlso packer.ProbablyPacked Then
                                       AppUtils.Log($"Warning: {IO.Path.GetFileName(modulePath)} looks packed/protected ({packer.PackerName}, confidence {packer.Confidence}%) — disassembly of .text may be unreliable.")
                                       For Each reason In packer.Reasons
                                           AppUtils.Log($"  - {reason}")
                                       Next
                                   End If
                               Catch
                                   packer = Nothing
                               End Try

                               instrs = PeInspector.DisassembleSection(pe, ".text", -1, AddressOf AppUtils.Log)

                               If instrs Is Nothing OrElse instrs.Count = 0 Then
                                   Throw New Exception("No instructions disassembled — section may be empty or packed.")
                               End If

                               graph = PeInspector.BuildModuleCallGraph(
                                                    pe,
                                                    AddressOf AppUtils.Log,
                                                    startRva:=Nothing,
                                                    maxPerFunctionInstructions:=1000,
                                                    maxNodes:=20000,
                                                    scanTextForSeeds:=False,
                                                    cachedInstrs:=instrs)
                           End Sub)
        Catch ex As Exception
            AppUtils.Log($"Disassemble: {ex.Message}")
            Return Nothing
        Finally
            owner.Cursor = Cursors.Default
        End Try

        Dim rootName As String = IO.Path.GetFileName(modulePath)
        Dim title As String = rootName & " — .text"
        If pe IsNot Nothing AndAlso pe.IsDotNet Then
            title &= " (.NET — mostly IL/metadata, not native code)"
        End If
        If packer IsNot Nothing AndAlso packer.ProbablyPacked Then
            title &= $" ⚠ possibly packed ({packer.PackerName})"
        End If

        Return New DisassemblyResult With {
            .Instrs = instrs,
            .Title = title,
            .Graph = graph
        }
    End Function

    ' Convenience wrapper for callers that don't have a disassembler window
    ' to reuse (e.g. MainAppForm) — opens a fresh DisassemblerForm with the
    ' results.  DisplayForm intentionally does NOT call this: it wants the
    ' result to land in its already-cached _disasmForm so consecutive
    ' "Disassemble ..." clicks swap content in one window instead of
    ' stacking new ones.
    Friend Async Function ShowModuleDisassembly(modulePath As String, owner As Form) As Task
        Dim res = Await DisassembleDotTextAsync(modulePath, owner)
        If res Is Nothing Then Return

        Dim f As New DisassemblerForm With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(owner.Left + 60, owner.Top - 100)
        }
        f.Show()
        f.LoadData(res.Instrs, res.Title, res.Graph)
    End Function

    Friend Sub AttachDebugger(pid As Integer, owner As Form)
        Dim f As New DebuggerForm(CUInt(pid)) With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(owner.Left + 60, owner.Top - 100)
        }
        f.Show()
    End Sub

    ' Opens SnippetCallForm as a generic snippet runner for the given process
    ' (no target API — the editor is preloaded with proc_env.cpp as a sample
    ' that visibly demonstrates "I am running inside your target" by dumping
    ' the target's own environment block).
    Friend Sub RunSnippet(pid As Integer, owner As Form)
        Dim samplePath As String = Path.Combine(Application.StartupPath, "Includes", "snippets", "proc_env.cpp")
        Dim sampleText As String = ""
        Dim sampleLabel As String = "proc_env.cpp"
        Try
            If File.Exists(samplePath) Then
                sampleText = File.ReadAllText(samplePath)
            Else
                AppUtils.Log($"Sample snippet not found: {samplePath} — editor will open empty.")
                sampleLabel = "empty"
            End If
        Catch ex As Exception
            AppUtils.Log($"Could not read sample snippet: {ex.Message} — editor will open empty.")
            sampleLabel = "empty"
        End Try

        Dim form = New SnippetCallForm With {
            .ProcessId = pid,
            .DllName = "",
            .FunctionName = "",
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(owner.Left + 60, owner.Top - 100)
        }
        form.Show()
        form.PreloadSnippet(sampleText, sampleLabel, ".cpp")
    End Sub

    ' processId is the live PID when the scan was invoked from a process
    ' context (e.g. right-click in the process view). Zero for file-only
    ' entry points — MalwareScanner.ScanPeFile treats 0 as "no process
    ' context" and skips the process-lineage / command-line pass.
    Friend Async Function ScanMalwareAtPath(path As String, owner As Form,
                                             debugAction As Action(Of String),
                                             Optional processId As Integer = 0) As Task
        owner.Cursor = Cursors.WaitCursor
        Dim result As MalwareScanner.ScanResult = Nothing
        Try
            AppUtils.Log($"Scanning '{IO.Path.GetFileName(path)}' for malware indicators...")
            Dim capturedPid = processId
            result = Await Task.Run(Function() MalwareScanner.ScanPeFile(path, debugAction,
                                                                          Nothing, 0, capturedPid))
        Catch ex As Exception
            AppUtils.Log($"Malware scan failed: {ex.Message}")
            Return
        Finally
            owner.Cursor = Cursors.Default
        End Try

        If result Is Nothing Then Return
        Try
            Dim scanForm = New MalwareScanReportForm(result) With {
                .StartPosition = FormStartPosition.Manual,
                .Location = New Point(owner.Left + 60, owner.Top - 100)
            }
            AddHandler scanForm.JumpToRequested, AddressOf DispatchScanJumpTo
            scanForm.Show()
        Catch ex As Exception
            AppUtils.Log($"Failed to open the scan report window: {ex.Message}")
        End Try
    End Function

    ' Dispatches scan-report row context actions. Two actions today:
    ' Open in PEInfo (reuses every tool DisplayForm's PEInfo view already
    ' exposes — strings, hex, disassemble, entropy chart, extract, etc.)
    ' and Open containing folder. Kept in ProcessActions rather than on
    ' DisplayForm so any window that opens a MalwareScanReportForm routes
    ' through the same handler (e.g. BatchScanForm's double-click).
    Private Sub DispatchScanJumpTo(sender As Object, e As MalwareScanReportForm.JumpToRequestedEventArgs)
        Try
            Select Case e.Action
                Case "OpenPeInfo"
                    If Not File.Exists(e.FilePath) Then
                        AppUtils.Log($"Open in PEInfo: file not found: {e.FilePath}")
                        Return
                    End If
                    Dim df As New DisplayForm() With {
                        .StartPosition = FormStartPosition.Manual,
                        .Location = New Point(50, 50)
                    }
                    df.Show()
                    ' ViewPeInfo is Async but exposed as a Task — fire and
                    ' forget so we don't block the scan-report UI thread
                    ' waiting for the PEInfo grid to finish populating.
                    df.ViewPeInfo(e.FilePath).FireAndForget()

                Case "OpenInFolder"
                    Try
                        Process.Start(New ProcessStartInfo() With {
                            .FileName = "explorer.exe",
                            .Arguments = $"/select,""{e.FilePath}""",
                            .UseShellExecute = True
                        })
                    Catch ex As Exception
                        AppUtils.Log($"Open-in-folder failed: {ex.Message}")
                    End Try
            End Select
        Catch ex As Exception
            AppUtils.Log($"JumpTo dispatch failed: {ex.Message}")
        End Try
    End Sub

End Module
