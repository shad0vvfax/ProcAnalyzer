Option Strict On
Option Infer On

Imports System.Drawing
Imports System.IO
Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Threading.Tasks
Imports System.Windows.Forms

' Shared UI-level process-action dialogs invoked from both MainAppForm and DisplayForm.
' Each method owns its own file dialogs, confirmation prompts, and result logging.
' Callers supply the target pid, process name, owner window, and debug-log delegate.
Friend Module ProcessActions

    ' ── Injection helpers (shared plumbing) ───────────────────────────────────
    '
    ' All DLL/EXE inject handlers below share the same shape: pick a file
    ' (optionally prompt for command-line args), show a Yes/No confirmation
    ' with an admin warning, then run the injection off the UI thread with a
    ' WaitCursor and log the outcome.  The helpers factor that repetition out
    ' so per-handler code is limited to the parts that actually differ.

    Private Function BuildAdminWarn(actionPhrase As String) As String
        If XExeAndXDll.IsRunningAsAdmin() Then Return ""
        Return $"{vbCrLf}{vbCrLf}Warning: not running as administrator — {actionPhrase} elevated processes will fail."
    End Function

    Private Function PickFile(owner As Form, title As String, filter As String,
                              Optional initialDir As String = Nothing) As String
        Using ofd As New OpenFileDialog()
            ofd.Title = title
            ofd.Filter = filter
            If Not String.IsNullOrEmpty(initialDir) Then ofd.InitialDirectory = initialDir
            If ofd.ShowDialog(owner) <> DialogResult.OK Then Return Nothing
            Return ofd.FileName
        End Using
    End Function

    ' Return envelope for the command-line prompt. The legacy
    ' Microsoft.VisualBasic.Interaction.InputBox returned "" for BOTH
    ' cancel and empty input, which meant cancelling the args prompt
    ' silently fell through to the confirmation dialog instead of
    ' aborting the whole inject. Separating Cancelled from Value makes
    ' both intents explicit at the call site.
    Private Structure CommandLinePromptResult
        Public Cancelled As Boolean
        Public Value As String      ' Nothing when the operator left it blank
    End Structure

    ' Custom input dialog for the inject command-line prompt.  Replaces
    ' Microsoft.VisualBasic.Interaction.InputBox for two reasons:
    '   1. InputBox returns "" for both Cancel AND empty input, so
    '      cancelling the prompt couldn't abort the whole inject.
    '   2. InputBox has no owner-form parameter; it attaches to the
    '      foreground window at the moment of invocation, which is
    '      wrong when a background window happens to grab focus.
    ' Empty / whitespace input maps to Nothing so downstream CreateProcessW
    ' gets a NULL lpCommandLine (documented — derives cmdline from
    ' lpApplicationName).
    Private Function PromptCommandLine(exeName As String, owner As Form) As CommandLinePromptResult
        Dim dpiScale As Single = If(owner IsNot Nothing, owner.DeviceDpi / 96.0!, 1.0!)
        Dim dlgW = CInt(Math.Round(460 * dpiScale))
        Dim dlgH = CInt(Math.Round(140 * dpiScale))

        Using dlg As New Form() With {
            .Text = "Command Line",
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
            tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
            tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
            dlg.Controls.Add(tbl)

            Dim lbl As New Label() With {
                .Dock = DockStyle.Fill,
                .AutoSize = True,
                .Text = $"Command-line arguments for {exeName} (leave blank for none):"
            }
            tbl.Controls.Add(lbl, 0, 0)

            Dim txt As New TextBox() With {
                .Dock = DockStyle.Fill,
                .Margin = New Padding(0, 4, 0, 4)
            }
            tbl.Controls.Add(txt, 0, 1)

            Dim btnRow As New TableLayoutPanel() With {
                .Dock = DockStyle.Fill,
                .ColumnCount = 3,
                .RowCount = 1,
                .AutoSize = True
            }
            btnRow.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
            btnRow.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
            btnRow.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
            btnRow.RowStyles.Add(New RowStyle(SizeType.AutoSize))

            Dim btnOk As New Button() With {.Text = "OK", .AutoSize = True, .DialogResult = DialogResult.OK, .Margin = New Padding(0, 0, 6, 0)}
            Dim btnCancel As New Button() With {.Text = "Cancel", .AutoSize = True, .DialogResult = DialogResult.Cancel, .Margin = New Padding(0, 0, 0, 0)}
            btnRow.Controls.Add(New Label(), 0, 0)   ' spacer
            btnRow.Controls.Add(btnOk, 1, 0)
            btnRow.Controls.Add(btnCancel, 2, 0)
            tbl.Controls.Add(btnRow, 0, 2)

            dlg.AcceptButton = btnOk
            dlg.CancelButton = btnCancel

            If dlg.ShowDialog(owner) <> DialogResult.OK Then
                Return New CommandLinePromptResult With {.Cancelled = True}
            End If
            Dim entered = txt.Text
            Return New CommandLinePromptResult With {
                .Cancelled = False,
                .Value = If(String.IsNullOrWhiteSpace(entered), Nothing, entered)
            }
        End Using
    End Function

    ' Runs `work` on the thread pool with a WaitCursor on `owner`, then logs
    ' either the success message or a "<failLabel> failed: <msg>" line.  The
    ' Task.Run wrapper keeps the UI thread responsive while long-running
    ' injections (thread hijack polls up to 15 s) do their work.
    '
    ' Both Cursor touches are IsDisposed-guarded — a form close during the
    ' multi-second inject would otherwise throw ObjectDisposedException
    ' through the UI SynchronizationContext when the Finally runs.
    Private Async Function RunInjectAsync(owner As Form,
                                          failLabel As String,
                                          work As Func(Of InjectionResult),
                                          successFmt As Func(Of InjectionResult, String)) As Task
        Dim ownerAlive As Func(Of Boolean) =
            Function() owner IsNot Nothing AndAlso Not owner.IsDisposed
        If ownerAlive() Then owner.Cursor = Cursors.WaitCursor
        Try
            Dim result = Await Task.Run(work)
            If result.Succeeded Then
                AppUtils.Log("ProcessAction", successFmt(result))
            Else
                AppUtils.Log("ProcessAction", $"{failLabel} failed: {result.Message}")
            End If
        Finally
            If ownerAlive() Then owner.Cursor = Cursors.Default
        End Try
    End Function

    ' Live-process pre-check for the PID-targeted inject paths. Fast-fails
    ' with a friendly message when the selected PID has already exited,
    ' rather than letting the operator walk through file-pick + confirm
    ' only to see a raw Win32 error from inside the inject. Returns False
    ' when it's safe to proceed, True when the caller should abort.
    ' A probe failure on a protected target falls through — the real
    ' error will surface from the inject path, which has the authoritative
    ' access-rights view anyway.
    Private Function IsTargetPidStale(pid As Integer, procName As String,
                                      owner As Form,
                                      actionLabel As String) As Boolean
        If pid <= 0 Then Return False
        Try
            Using p = Process.GetProcessById(pid)
                If p.HasExited Then
                    AppUtils.Log("ProcessAction",
                        $"{actionLabel}: PID {pid} ({procName}) has exited — aborting.")
                    MessageBox.Show(owner,
                        $"PID {pid} ({procName}) has already exited.",
                        actionLabel, MessageBoxButtons.OK, MessageBoxIcon.Information)
                    Return True
                End If
            End Using
        Catch ex As ArgumentException
            AppUtils.Log("ProcessAction",
                $"{actionLabel}: no process with PID {pid} — aborting.")
            MessageBox.Show(owner,
                $"No process with PID {pid} is currently running.  The process list may be stale; refresh and try again.",
                actionLabel, MessageBoxButtons.OK, MessageBoxIcon.Information)
            Return True
        Catch
            ' Probe failure on a protected target — don't block; let the
            ' inject's own OpenProcess produce the authoritative error.
        End Try
        Return False
    End Function

    ' Combines PickFile + optional command-line prompt + confirmation dialog +
    ' RunInjectAsync.  `inject` receives (path, cmdLine) — cmdLine is Nothing
    ' when promptForCommandLine is False or the user left the prompt empty.
    '
    ' pid/procName are used for an up-front live-process check — stale PIDs
    ' fail fast with a friendly message rather than walking the operator
    ' through pick + confirm only to see a raw Win32 error.
    Private Async Function PickAndInjectAsync(owner As Form,
                                              pid As Integer,
                                              procName As String,
                                              dialogTitle As String,
                                              filter As String,
                                              initialDir As String,
                                              promptForCommandLine As Boolean,
                                              confirmBody As Func(Of String, String, String),
                                              confirmTitle As String,
                                              confirmIcon As MessageBoxIcon,
                                              adminWarnPhrase As String,
                                              inject As Func(Of String, String, InjectionResult),
                                              successFmt As Func(Of InjectionResult, String),
                                              failLabel As String) As Task
        If IsTargetPidStale(pid, procName, owner, confirmTitle) Then Return

        ' NB: locals and lambda params must NOT be named `path` — VB is
        ' case-insensitive, so `path` shadows `System.IO.Path` and breaks
        ' `Path.GetFileName(...)` at compile time.
        Dim filePath = PickFile(owner, dialogTitle, filter, initialDir)
        If filePath Is Nothing Then Return

        Dim cmdLine As String = Nothing
        If promptForCommandLine Then
            Dim prompt = PromptCommandLine(Path.GetFileName(filePath), owner)
            ' Cancel on the args prompt now aborts the whole inject —
            ' previously an empty return conflated "cancelled" with
            ' "no args" and silently continued through to the confirm.
            If prompt.Cancelled Then Return
            cmdLine = prompt.Value
        End If

        ' Show the resolved command line inside the confirmation so the operator
        ' can catch typos before the injection actually fires.
        Dim cmdLineLine As String = If(String.IsNullOrEmpty(cmdLine), "",
                                       $"{vbCrLf}Command line: {cmdLine}")
        Dim adminWarn = BuildAdminWarn(adminWarnPhrase) & cmdLineLine
        If MessageBox.Show(owner, confirmBody(filePath, adminWarn), confirmTitle,
                           MessageBoxButtons.YesNo, confirmIcon) <> DialogResult.Yes Then Return

        Await RunInjectAsync(owner, failLabel,
                             Function() inject(filePath, cmdLine),
                             successFmt)
    End Function

    ' ── Per-handler wrappers ─────────────────────────────────────────────────

    Friend Function InjectDll(pid As Integer, procName As String, owner As Form,
                              debugAction As Action(Of String)) As Task
        Return PickAndInjectAsync(owner, pid, procName,
            dialogTitle:="Select DLL to Inject",
            filter:="DLL Files (*.dll)|*.dll|All Files (*.*)|*.*",
            initialDir:=Nothing,
            promptForCommandLine:=False,
            confirmBody:=Function(filePath, warn) $"Inject {Path.GetFileName(filePath)} into PID {pid} ({procName})?{warn}",
            confirmTitle:="Confirm DLL Injection",
            confirmIcon:=MessageBoxIcon.Question,
            adminWarnPhrase:="injection into",
            inject:=Function(filePath, cmd) XExeAndXDll.InjectDllEx(pid, filePath, debugAction:=debugAction),
            successFmt:=Function(r) $"DLL injection succeeded. Module handle: 0x{r.LoadedModuleHandle:X}",
            failLabel:="DLL injection")
    End Function

    ' Same shape as InjectDll but routes through QueueUserAPC — no
    ' CreateRemoteThread involved; DllMain runs on an existing thread's
    ' next alertable wait.
    Friend Function InjectDllViaApc(pid As Integer, procName As String, owner As Form,
                                    debugAction As Action(Of String)) As Task
        Return PickAndInjectAsync(owner, pid, procName,
            dialogTitle:="Select DLL to Inject via APC",
            filter:="DLL Files (*.dll)|*.dll|All Files (*.*)|*.*",
            initialDir:=Nothing,
            promptForCommandLine:=False,
            confirmBody:=Function(filePath, warn) _
                $"Queue LoadLibraryW APC for {Path.GetFileName(filePath)} in PID {pid} ({procName})?" &
                $"{vbCrLf}{vbCrLf}The DLL loads when an existing thread enters an alertable wait." &
                $"{vbCrLf}No new remote thread is created.{warn}",
            confirmTitle:="Confirm APC DLL Injection",
            confirmIcon:=MessageBoxIcon.Question,
            adminWarnPhrase:="APC-injecting into",
            inject:=Function(filePath, cmd) XExeAndXDll.InjectDllViaApc(pid, filePath, debugAction:=debugAction),
            successFmt:=Function(r) $"APC queued. {r.Message}",
            failLabel:="APC DLL injection")
    End Function

    ' Same shape as InjectDll but registers a WH_CBT hook against a GUI
    ' thread in the target.  Requires target to have a UI thread and the
    ' DLL bitness to match the ProcAnalyzer host.
    Friend Function InjectDllViaWindowsHook(pid As Integer, procName As String, owner As Form,
                                            debugAction As Action(Of String)) As Task
        Return PickAndInjectAsync(owner, pid, procName,
            dialogTitle:="Select DLL to Inject via SetWindowsHookEx",
            filter:="DLL Files (*.dll)|*.dll|All Files (*.*)|*.*",
            initialDir:=Nothing,
            promptForCommandLine:=False,
            confirmBody:=Function(filePath, warn) _
                $"Register {Path.GetFileName(filePath)} as WH_GETMESSAGE hook against a GUI thread in PID {pid} ({procName})?" &
                $"{vbCrLf}{vbCrLf}Target must have a UI thread.  DLL must export GetMsgProc, CBTProc, HookProc, or ordinal 1." &
                $"{vbCrLf}DLL bitness must match ProcAnalyzer's own bitness AND the target's.{warn}",
            confirmTitle:="Confirm Hook-Based DLL Injection",
            confirmIcon:=MessageBoxIcon.Question,
            adminWarnPhrase:="hook-injecting into",
            inject:=Function(filePath, cmd) XExeAndXDll.InjectDllViaWindowsHook(pid, filePath, debugAction:=debugAction),
            successFmt:=Function(r) r.Message,
            failLabel:="Hook DLL injection")
    End Function

    ' Reflective injection — runs the DLL's own ReflectiveLoader export
    ' inside the target so the mapping (section copy, imports, relocs, TLS,
    ' DllMain) happens from within the target's address space.  The DLL must
    ' already have been patched by More... → File Tools → Patch DLL
    ' (Reflective Loader); plain DLLs don't carry the loader and get rejected
    ' up front with a message pointing at the patcher.
    Friend Function InjectDllReflective(pid As Integer, procName As String, owner As Form,
                                        debugAction As Action(Of String)) As Task
        Return PickAndInjectAsync(owner, pid, procName,
            dialogTitle:="Select Reflective-Patched DLL to Inject",
            filter:="DLL Files (*.dll)|*.dll|All Files (*.*)|*.*",
            initialDir:=Nothing,
            promptForCommandLine:=False,
            confirmBody:=Function(filePath, warn) _
                $"Reflectively inject {Path.GetFileName(filePath)} into PID {pid} ({procName})?" &
                $"{vbCrLf}{vbCrLf}DLL must have been stamped with a ReflectiveLoader export via " &
                $"More... → File Tools → Patch DLL (Reflective Loader)." &
                $"{vbCrLf}The target process does the mapping itself — no LoadLibrary, no PEB.Ldr entry.{warn}",
            confirmTitle:="Confirm Reflective DLL Injection",
            confirmIcon:=MessageBoxIcon.Warning,
            adminWarnPhrase:="reflectively injecting into",
            inject:=Function(filePath, cmd) XExeAndXDll.InjectDllReflective(pid, filePath, debugAction:=debugAction),
            successFmt:=Function(r) $"Reflective injection succeeded. ReflectiveLoader returned 0x{r.LoadedModuleHandle:X} (new image base, low 32 bits).",
            failLabel:="Reflective injection")
    End Function

    ' Same as InjectDll but routes to the manual-mapping path — no LoadLibrary
    ' in the target, no PEB.Ldr entry.  Marked with a Warning icon since the
    ' operation is less reversible (no ejection support).
    Friend Function InjectDllManualMap(pid As Integer, procName As String, owner As Form,
                                       debugAction As Action(Of String)) As Task
        Return PickAndInjectAsync(owner, pid, procName,
            dialogTitle:="Select DLL to Manual-Map",
            filter:="DLL Files (*.dll)|*.dll|All Files (*.*)|*.*",
            initialDir:=Nothing,
            promptForCommandLine:=False,
            confirmBody:=Function(filePath, warn) _
                $"Manual-map {Path.GetFileName(filePath)} into PID {pid} ({procName})?" &
                $"{vbCrLf}{vbCrLf}Bypasses LoadLibrary — DLL will not appear in the target's module list." &
                $"{vbCrLf}Ejection is not supported for this path.{warn}",
            confirmTitle:="Confirm Manual-Map Injection",
            confirmIcon:=MessageBoxIcon.Warning,
            adminWarnPhrase:="mapping into",
            inject:=Function(filePath, cmd) XExeAndXDll.InjectDllManualMap(pid, filePath, debugAction:=debugAction),
            successFmt:=Function(r) $"Manual-map injection succeeded. Remote image base: 0x{r.LoadedModuleHandle:X} (not in module list)",
            failLabel:="Manual-map injection")
    End Function

    ' dwCreationFlags = 0 → inherit the parent console (no orphan black window
    ' for GUI EXEs).  A future enhancement could surface a "new console"
    ' checkbox alongside the cmdline prompt.
    Friend Function InjectExe(pid As Integer, procName As String, owner As Form,
                              debugAction As Action(Of String)) As Task
        Return PickAndInjectAsync(owner, pid, procName,
            dialogTitle:="Select EXE to Spawn via Target Process",
            filter:="Executable Files (*.exe)|*.exe|All Files (*.*)|*.*",
            initialDir:=Nothing,
            promptForCommandLine:=True,
            confirmBody:=Function(filePath, warn) _
                $"Spawn {Path.GetFileName(filePath)} via PID {pid} ({procName})?{warn}",
            confirmTitle:="Confirm EXE Spawn",
            confirmIcon:=MessageBoxIcon.Question,
            adminWarnPhrase:="spawning via",
            inject:=Function(filePath, cmd) XExeAndXDll.InjectExeRemote(pid, filePath, commandLine:=cmd, dwCreationFlags:=0UI, debugAction:=debugAction),
            successFmt:=Function(r) $"EXE spawn succeeded. Spawned PID: {r.SpawnedProcessId}",
            failLabel:="EXE spawn")
    End Function

    Friend Function InjectExeParentSpoof(pid As Integer, procName As String, owner As Form,
                                         debugAction As Action(Of String)) As Task
        Return PickAndInjectAsync(owner, pid, procName,
            dialogTitle:="Select EXE to Spawn (Parent Spoof as target process)",
            filter:="Executable Files (*.exe)|*.exe|All Files (*.*)|*.*",
            initialDir:=Nothing,
            promptForCommandLine:=True,
            confirmBody:=Function(filePath, warn) _
                $"Spawn {Path.GetFileName(filePath)} with PID {pid} ({procName}) as parent (parent spoof)?{warn}",
            confirmTitle:="Confirm Parent-Spoof Spawn",
            confirmIcon:=MessageBoxIcon.Question,
            adminWarnPhrase:="spoofing",
            inject:=Function(filePath, cmd) XExeAndXDll.InjectExeParentSpoof(pid, filePath, commandLine:=cmd, dwCreationFlags:=0UI, debugAction:=debugAction),
            successFmt:=Function(r) $"Parent-spoof spawn succeeded. Spawned PID: {r.SpawnedProcessId}",
            failLabel:="Parent-spoof spawn")
    End Function

    Friend Function InjectExeThreadHijack(pid As Integer, procName As String, owner As Form,
                                          debugAction As Action(Of String)) As Task
        Return PickAndInjectAsync(owner, pid, procName,
            dialogTitle:="Select EXE to Spawn via Thread Hijack",
            filter:="Executable Files (*.exe)|*.exe|All Files (*.*)|*.*",
            initialDir:=Nothing,
            promptForCommandLine:=True,
            confirmBody:=Function(filePath, warn) _
                $"Spawn {Path.GetFileName(filePath)} by hijacking a thread in PID {pid} ({procName})?" &
                $"{vbCrLf}The target thread will be briefly suspended.{warn}",
            confirmTitle:="Confirm Thread-Hijack Spawn",
            confirmIcon:=MessageBoxIcon.Warning,
            adminWarnPhrase:="hijacking threads in",
            inject:=Function(filePath, cmd) XExeAndXDll.HijackThreadInjectExe(pid, filePath, commandLine:=cmd, dwCreationFlags:=0UI, debugAction:=debugAction),
            successFmt:=Function(r) $"Thread-hijack spawn succeeded. Spawned PID: {r.SpawnedProcessId}",
            failLabel:="Thread-hijack spawn")
    End Function

    Friend Sub InjectShellcode(pid As Integer, procName As String, owner As Form,
                               debugAction As Action(Of String))
        Dim f As New ShellcodeInputForm(pid, procName, debugAction)
        f.Show(owner)
    End Sub

    Friend Sub ShowDebugStringCapture(pid As Integer)
        Dim f As New DebugStringCaptureForm(pid)
        f.Show()
    End Sub

    Friend Sub ShowDeltaTracker(pid As Integer, procName As String, owner As Form)
        If pid <= 0 Then
            AppUtils.Log("ProcessAction", "No process selected.")
            Return
        End If
        Dim f As New DeltaTrackerForm(pid, procName) With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(owner.Left + 60, owner.Top - 100)
        }
        f.Show()
    End Sub

    Friend Sub ShowConsoleBuffer(pid As Integer, procName As String, owner As Form)
        If pid <= 0 Then
            AppUtils.Log("ProcessAction", "No process selected.")
            Return
        End If
        Dim f As New ConsoleBufferForm(pid, procName) With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(owner.Left + 60, owner.Top - 100)
        }
        f.Show()
    End Sub

    Friend Async Function HollowProcess(owner As Form, debugAction As Action(Of String)) As Task
        Dim system32 = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32")

        Dim targetPath = PickFile(owner, "Select Host EXE (process to hollow)",
                                  "Executable Files (*.exe)|*.exe|All Files (*.*)|*.*",
                                  initialDir:=system32)
        If targetPath Is Nothing Then Return

        ' Seed the payload picker to the host's directory — operators typically
        ' keep a matched host+payload pair together, and defaulting to whatever
        ' Windows last showed adds a needless click.
        Dim payloadPath = PickFile(owner, "Select Payload PE (will replace host image)",
                                   "Executable Files (*.exe)|*.exe|All Files (*.*)|*.*",
                                   initialDir:=Path.GetDirectoryName(targetPath))
        If payloadPath Is Nothing Then Return

        If MessageBox.Show(owner,
                $"Hollow:{vbCrLf}  Host:    {Path.GetFileName(targetPath)}{vbCrLf}  Payload: {Path.GetFileName(payloadPath)}{vbCrLf}{vbCrLf}The host will be spawned suspended, its image replaced with the payload, then resumed.",
                "Confirm Process Hollowing", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) <> DialogResult.Yes Then Return

        Await RunInjectAsync(owner, "Process hollowing",
            Function() XExeAndXDll.HollowProcess(targetPath, payloadPath, debugAction:=debugAction),
            Function(r) $"Process hollowing succeeded: {r.Message}")
    End Function

    Friend Sub ShowLivePacketCapture(pid As Integer, owner As Form)
        If Not XExeAndXDll.IsRunningAsAdmin() Then
            AppUtils.Log("NetTrace", "Live network trace requires Administrator (NT Kernel Logger).")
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
            AppUtils.Log("PktMon", "Full packet capture requires Administrator (pktmon).")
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

    Friend Sub ShowMsgCapture(pid As Integer, owner As Form)
        ' Called from the Capture & Trace menu, so no specific HWND is
        ' selected — pass 0 as the hint TID.  MsgCaptureForm defaults to
        ' "All threads" mode anyway, so the hint is only used as a UI
        ' label; single-thread mode from this entry point would need a
        ' TID picker we don't have here.
        Dim f As New MsgCaptureForm(pid, 0UI) With {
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

        ' Fail fast if the PID is already gone before we walk the user
        ' through the SaveFileDialog + checkbox dance. Process.GetProcessById
        ' throws ArgumentException when nothing with that PID exists, and
        ' HasExited catches the race between selection and dump.
        Try
            Using p = Process.GetProcessById(pid)
                If p.HasExited Then
                    AppUtils.Log("MiniDump", $"PID {pid} ({procName}) has exited — refusing to open MiniDump dialog.")
                    MessageBox.Show(owner,
                        $"PID {pid} ({procName}) has already exited.",
                        "MiniDump", MessageBoxButtons.OK, MessageBoxIcon.Information)
                    Return
                End If
            End Using
        Catch ex As ArgumentException
            AppUtils.Log("MiniDump", $"No process with PID {pid} — refusing to open MiniDump dialog.")
            MessageBox.Show(owner,
                $"No process with PID {pid} is currently running.  The process list may be stale; refresh and try again.",
                "MiniDump", MessageBoxButtons.OK, MessageBoxIcon.Information)
            Return
        Catch
            ' Any other query failure (access denied on HasExited for a
            ' protected target, for example) — don't block the dialog;
            ' let the actual OpenProcess inside WriteDump produce the
            ' authoritative error. We just want to catch the "stale PID"
            ' case cheaply up front.
        End Try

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

        Dim dumpType As UInteger
        ' Wrapping dlg in Using releases the whole control tree on close —
        ' ShowDialog does not auto-dispose, and the previous code leaked a
        ' Form + TableLayoutPanels + 7 CheckBoxes + 2 Buttons per open.
        Using dlg As New Form() With {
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

            dumpType = ProcessDumper.MiniDumpNormal
            If cbFullMem.Checked Then dumpType = dumpType Or ProcessDumper.MiniDumpWithFullMemory
            If cbHandles.Checked Then dumpType = dumpType Or ProcessDumper.MiniDumpWithHandleData
            If cbThreadInfo.Checked Then dumpType = dumpType Or ProcessDumper.MiniDumpWithThreadInfo
            If cbFullMemInfo.Checked Then dumpType = dumpType Or ProcessDumper.MiniDumpWithFullMemoryInfo
            If cbUnloaded.Checked Then dumpType = dumpType Or ProcessDumper.MiniDumpWithUnloadedModules
            If cbToken.Checked Then dumpType = dumpType Or ProcessDumper.MiniDumpWithTokenInformation
            If cbIgnoreInaccessible.Checked Then dumpType = dumpType Or ProcessDumper.MiniDumpIgnoreInaccessibleMemory
        End Using

        ' MiniDumpWriteDump against a busy process with WithFullMemory
        ' set can block for several seconds — run it off the UI thread.
        AppUtils.Log("MiniDump", $"Writing {outputPath} (type=0x{dumpType:X})…")
        owner.Cursor = Cursors.WaitCursor

        Task.Run(Function() ProcessDumper.WriteDump(pid, outputPath, dumpType)).
             ContinueWith(Sub(t)
                              ' A multi-second full-memory dump may outlive the
                              ' owner form; guard every control touch so a
                              ' close-race doesn't surface as a scheduler
                              ' exception.
                              Dim ownerAlive = owner IsNot Nothing AndAlso Not owner.IsDisposed
                              If ownerAlive Then owner.Cursor = Cursors.Default
                              Dim r = t.Result
                              If r.Succeeded Then
                                  AppUtils.Log("MiniDump", $"OK — {r.BytesWritten:N0} bytes → {r.FilePath}")
                              Else
                                  AppUtils.Log("MiniDump", $"FAILED — {r.Message}")
                                  If ownerAlive Then
                                      MessageBox.Show(owner, r.Message, "MiniDump Failed",
                                                      MessageBoxButtons.OK, MessageBoxIcon.Error)
                                  End If
                              End If
                          End Sub, TaskScheduler.FromCurrentSynchronizationContext())
    End Sub

    Friend Sub SuspendProcess(pid As Integer, procName As String, owner As Form)
        If pid <= 0 Then Return

        ' Suspending a critical-flagged process (lsass, csrss, wininit, …)
        ' hangs the session on the next credential prompt / session action
        ' and in some paths escalates to CRITICAL_PROCESS_DIED. Query the
        ' flag cheaply and demand explicit confirmation.
        If IsCriticalProcessUnsafe(pid, procName, owner,
            "suspend",
            "Suspending a critical system process can hang the machine or trigger CRITICAL_PROCESS_DIED (BSOD). " &
            "The only recovery is a hard reset.") Then Return

        Dim r = ProcessControl.Suspend(pid)
        If r.Succeeded Then
            AppUtils.Log("ProcessCtl", $"PID {pid} ({procName}) suspended.")
        Else
            AppUtils.Log("ProcessCtl", $"Failed to suspend PID {pid} ({procName}): {r.Message}")
        End If
    End Sub

    ' Shared critical-process gate for Suspend / Terminate. Returns True
    ' when the caller should abort (either because the process is marked
    ' critical and the user cancelled, or because the probe itself failed
    ' and we're erring on the safe side after an explicit cancel). Returns
    ' False when it's safe to proceed. The probe is best-effort — a
    ' process we can't open isn't necessarily critical, so a failed probe
    ' falls through silently to the action.
    Private Function IsCriticalProcessUnsafe(pid As Integer, procName As String,
                                              owner As Form,
                                              actionVerb As String,
                                              consequenceText As String) As Boolean
        Try
            Dim info = ProcessSecurityInfo.Query(pid)
            If info IsNot Nothing AndAlso info.Succeeded AndAlso info.IsCritical Then
                Dim resp = MessageBox.Show(owner,
                    $"PID {pid} ({procName}) is marked as a CRITICAL system process." & vbCrLf & vbCrLf &
                    consequenceText & vbCrLf & vbCrLf &
                    $"Really {actionVerb} this process?",
                    $"Confirm {actionVerb} on CRITICAL process",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Stop, MessageBoxDefaultButton.Button2)
                If resp <> DialogResult.Yes Then
                    AppUtils.Log("ProcessCtl",
                        $"PID {pid} ({procName}) is critical — user cancelled {actionVerb}.")
                    Return True
                End If
            End If
        Catch ex As Exception
            ' Probe failure is best-effort; log and fall through so a
            ' broken probe doesn't block legitimate actions.
            AppUtils.Log("ProcessCtl",
                $"IsCritical probe failed for PID {pid} ({procName}): {ex.Message}")
        End Try
        Return False
    End Function

    Friend Sub ResumeProcess(pid As Integer, procName As String, owner As Form)
        If pid <= 0 Then Return
        Dim r = ProcessControl.Resume(pid)
        If r.Succeeded Then
            AppUtils.Log("ProcessCtl", $"PID {pid} ({procName}) resumed.")
        Else
            AppUtils.Log("ProcessCtl", $"Failed to resume PID {pid} ({procName}): {r.Message}")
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
            AppUtils.Log("ProcessCtl", $"PID {pid} ({procName}) priority → {priorityLabel}.")
        Else
            AppUtils.Log("ProcessCtl", $"Failed to set priority on PID {pid} ({procName}): {r.Message}")
        End If
    End Sub

    Friend Sub SetProcessIoPriority(pid As Integer, procName As String,
                                    ioPriority As Integer, ioPriorityLabel As String,
                                    owner As Form)
        If pid <= 0 Then Return
        Dim r = ProcessControl.SetIoPriority(pid, ioPriority)
        If r.Succeeded Then
            AppUtils.Log("ProcessCtl", $"PID {pid} ({procName}) I/O priority → {ioPriorityLabel}.")
        Else
            AppUtils.Log("ProcessCtl", $"Failed to set I/O priority on PID {pid} ({procName}): {r.Message}")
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
            AppUtils.Log("Affinity", $"Failed to read affinity for PID {pid}: {rq.Message}")
            Return
        End If

        Dim dpiScale As Single = owner.DeviceDpi / 96.0!
        Dim dlgW As Integer = CInt(Math.Round(360 * dpiScale))
        Dim dlgH As Integer = CInt(Math.Round(460 * dpiScale))

        ' Wrapping dlg in Using releases the whole control tree on close —
        ' ShowDialog does NOT auto-dispose, and the previous code leaked a
        ' Form + CheckedListBox + 64 toggled Items per open.  The Consolas
        ' Font is also tracked in its own Using (Font isn't a Component,
        ' so WinForms won't dispose it when the control it's set on dies).
        Using dlg As New Form() With {
            .Text = $"Processor Affinity — PID {pid} ({procName})",
            .Size = New Size(dlgW, dlgH),
            .MinimumSize = New Size(dlgW, dlgH),
            .StartPosition = FormStartPosition.CenterParent,
            .FormBorderStyle = FormBorderStyle.Sizable,
            .MaximizeBox = False,
            .MinimizeBox = False
        }
            Using cpuFont As New Font("Consolas", 9.0!)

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
                    .Font = cpuFont,
                    .IntegralHeight = False
                }
                For i As Integer = 0 To 63
                    Dim bit = 1UL << i
                    If (sysMask And bit) = 0UL Then Continue For
                    Dim idx = clb.Items.Add($"CPU {i}", (procMask And bit) <> 0UL)
                Next
                tbl.Controls.Add(clb, 0, 1)

                Dim btnAll As New Button() With {.Text = "All", .AutoSize = True, .Margin = New Padding(0, 0, 4, 0)}
                Dim btnNone As New Button() With {.Text = "None", .AutoSize = True, .Margin = New Padding(0, 0, 4, 0)}
                Dim btnOk As New Button() With {.Text = "OK", .AutoSize = True, .DialogResult = DialogResult.OK, .Margin = New Padding(4, 0, 4, 0)}
                Dim btnCancel As New Button() With {.Text = "Cancel", .AutoSize = True, .DialogResult = DialogResult.Cancel, .Margin = New Padding(0, 0, 0, 0)}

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

                Dim btnBar As New TableLayoutPanel() With {
                    .Dock = DockStyle.Fill,
                    .ColumnCount = 5,
                    .RowCount = 1,
                    .AutoSize = True,
                    .AutoSizeMode = AutoSizeMode.GrowAndShrink
                }
                btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))     ' All
                btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))     ' None
                btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))   ' spacer
                btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))     ' OK
                btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))     ' Cancel
                btnBar.RowStyles.Add(New RowStyle(SizeType.AutoSize))
                btnBar.Controls.Add(btnAll, 0, 0)
                btnBar.Controls.Add(btnNone, 1, 0)
                btnBar.Controls.Add(btnOk, 3, 0)
                btnBar.Controls.Add(btnCancel, 4, 0)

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
                    AppUtils.Log("Affinity", $"PID {pid} ({procName}) affinity → 0x{newMask:X}")
                Else
                    AppUtils.Log("Affinity", $"Failed to set affinity on PID {pid} ({procName}): {rr.Message}")
                End If
            End Using
        End Using
    End Sub

    Friend Sub TerminateProcess(pid As Integer, procName As String, owner As Form)
        If pid <= 0 Then
            AppUtils.Log("ProcessAction", "No process selected.")
            Return
        End If

        Dim result = MessageBox.Show(owner,
            $"Terminate process:{vbCrLf}{vbCrLf}PID: {pid}{vbCrLf}Name: {If(String.IsNullOrWhiteSpace(procName), "<unknown>", procName)}",
            "Confirm Process Termination", MessageBoxButtons.YesNo, MessageBoxIcon.Warning)
        If result <> DialogResult.Yes Then Return

        ' Second gate: killing a critical-flagged process (lsass, csrss,
        ' wininit, services, …) triggers CRITICAL_PROCESS_DIED (BugCheck
        ' 0xF4) and bluescreens the entire machine. Query the flag and
        ' demand a second explicit confirmation before issuing the kill.
        If IsCriticalProcessUnsafe(pid, procName, owner,
            "terminate",
            "Terminating a critical system process triggers CRITICAL_PROCESS_DIED (BSOD 0xF4) " &
            "— the entire machine will crash and reboot immediately.") Then Return

        ' Route through ProcessControl.Terminate — same handle-scoping and
        ' Result-envelope pattern every other action in this menu uses.
        ' Previously this one path called Process.Kill() directly, which
        ' needed PROCESS_TERMINATE anyway but reached it via the managed
        ' Process wrapper and skipped the shared error-reporting shape.
        Dim r = ProcessControl.Terminate(pid)
        If r.Succeeded Then
            AppUtils.Log("ProcessCtl", $"PID {pid} ({procName}) terminated.")
        Else
            AppUtils.Log("ProcessCtl", $"Failed to terminate PID {pid} ({procName}): {r.Message}")
        End If
    End Sub

    Friend Sub ShowProcessTree(pid As Integer, owner As Form)
        If pid <= 0 Then
            AppUtils.Log("ProcessAction", "No process selected.")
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
        ' Raw file bytes of the PE the disassembly came from. The big-sweep
        ' path leaves DisassembledInstruction.Bytes Nothing to save several
        ' GB of string allocations; the viewer reconstructs the hex display
        ' on demand from (FileBytes, di.Offset, di.Length).  Nothing when the
        ' sweep was small enough to keep .Bytes populated inline.
        Public FileBytes As Byte()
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
            AppUtils.Log("Disassemble", "no file path provided.")
            Return Nothing
        End If
        If preparsedPe Is Nothing AndAlso Not IO.File.Exists(modulePath) Then
            AppUtils.Log("Disassemble", $"file not found: {modulePath}")
            Return Nothing
        End If

        owner.Cursor = Cursors.WaitCursor

        Dim pe As PeInspector.PeFileInfo = preparsedPe
        Dim instrs As List(Of PeInspector.DisassembledInstruction) = Nothing
        Dim graph As PeInspector.ModuleCallGraph = Nothing
        Dim packer As PeInspector.PackerDetectionResult = Nothing
        Dim failReason As String = Nothing
        Dim pickedSectionName As String = ".text"

        Try
            Await Task.Run(Sub()
                               Try
                                   If pe Is Nothing Then
                                       pe = PeInspector.ParsePe(modulePath)
                                   End If
                                   If pe Is Nothing OrElse Not pe.IsValidPe Then
                                       failReason = "Could not parse PE."
                                       Return
                                   End If

                                   ' .NET assemblies: most of .text is IL / metadata, not native code.
                                   ' Flag it so garbled disassembly outside the tiny native entry stub
                                   ' reads as expected, not a decode bug.
                                   If pe.IsDotNet Then
                                       AppUtils.Log("Disassemble", $"Note: {IO.Path.GetFileName(modulePath)} is a .NET managed assembly — most of .text is IL/metadata, not native code. Garbled disassembly outside the small native entry stub is expected, not a decode bug.")
                                   End If

                                   ' Same entropy/heuristic engine as PE Info uses.  Surfacing packer
                                   ' status right at the disassembly entry point means confusing output
                                   ' on a packed binary gets flagged where the user sees it.
                                   Try
                                       packer = PeInspector.DetectPacker(pe)
                                       If packer IsNot Nothing AndAlso packer.ProbablyPacked Then
                                           AppUtils.Log("Disassemble", $"Warning: {IO.Path.GetFileName(modulePath)} looks packed/protected ({packer.PackerName}, confidence {packer.Confidence}%) — disassembly of .text may be unreliable.")
                                           For Each reason In packer.Reasons
                                               AppUtils.Log("Disassemble", $"  - {reason}")
                                           Next
                                       End If
                                   Catch
                                       packer = Nothing
                                   End Try

                                   Dim sectionName As String = PeInspector.PickCodeSectionName(pe)
                                   If sectionName Is Nothing Then
                                       failReason = "No executable section found in this PE."
                                       Return
                                   End If
                                   If Not sectionName.Equals(".text", StringComparison.OrdinalIgnoreCase) Then
                                       AppUtils.Log("Disassemble", $"Note: '.text' not present — disassembling '{sectionName}' (contains entry point / marked executable) instead.")
                                   End If

                                   instrs = PeInspector.DisassembleSection(pe, sectionName, -1, AddressOf AppUtils.Log)
                                   pickedSectionName = sectionName

                                   If instrs Is Nothing OrElse instrs.Count = 0 Then
                                       failReason = $"No instructions disassembled from '{sectionName}' — section may be empty or packed."
                                       Return
                                   End If

                                   ' maxNodes:=-1 (uncapped). Previously we capped at 20K to
                                   ' bound HashSet-per-node overhead on huge binaries, which
                                   ' left Discord/Docker-sized Chromium builds with ~500K
                                   ' functions showing only the first 20K worth of edges
                                   ' (and exported JSON full of dangling "truncated" stubs).
                                   ' Post the CallGraphNodeEx compact-array refactor, per-
                                   ' node cost is ~70 B instead of ~5 KB, so a full-coverage
                                   ' Chromium graph costs ~40 MB rather than ~2.5 GB — the
                                   ' cap no longer earns its keep.
                                   graph = PeInspector.BuildModuleCallGraph(
                                                        pe,
                                                        AddressOf AppUtils.Log,
                                                        startRva:=Nothing,
                                                        maxPerFunctionInstructions:=1000,
                                                        maxNodes:=-1,
                                                        scanTextForSeeds:=False,
                                                        cachedInstrs:=instrs)
                               Catch exInner As Exception
                                   failReason = exInner.Message
                               End Try
                           End Sub)
        Catch ex As Exception
            AppUtils.Log("Disassemble", $"{ex.Message}")
            Return Nothing
        Finally
            Try
                owner.Cursor = Cursors.Default
            Catch
            End Try
        End Try

        If failReason IsNot Nothing Then
            AppUtils.Log("Disassemble", $"{failReason}")
            Return Nothing
        End If

        Dim rootName As String = IO.Path.GetFileName(modulePath)
        Dim title As String = rootName & " — " & pickedSectionName
        If pe IsNot Nothing AndAlso pe.IsDotNet Then
            title &= " (.NET — mostly IL/metadata, not native code)"
        End If
        If packer IsNot Nothing AndAlso packer.ProbablyPacked Then
            title &= $" ⚠ possibly packed ({packer.PackerName})"
        End If

        Return New DisassemblyResult With {
            .Instrs = instrs,
            .Title = title,
            .Graph = graph,
            .FileBytes = If(pe IsNot Nothing, pe.FileBytes, Nothing)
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
        f.LoadData(res.Instrs, res.Title, res.Graph, res.FileBytes)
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
                AppUtils.Log("Snippet", $"Sample snippet not found: {samplePath} — editor will open empty.")
                sampleLabel = "empty"
            End If
        Catch ex As Exception
            AppUtils.Log("Snippet", $"Could not read sample snippet: {ex.Message} — editor will open empty.")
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
            AppUtils.Log("MalwareScanner", $"Scanning '{IO.Path.GetFileName(path)}' for malware indicators...")
            Dim capturedPid = processId
            result = Await Task.Run(Function() MalwareScanner.ScanPeFile(path, debugAction,
                                                                          Nothing, 0, capturedPid))
        Catch ex As Exception
            AppUtils.Log("MalwareScanner", $"scan failed: {ex.Message}")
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
            AppUtils.Log("MalwareScanner", $"Failed to open the scan report window: {ex.Message}")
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
                        AppUtils.Log("JumpTo", $"Open in PEInfo: file not found: {e.FilePath}")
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
                        AppUtils.Log("JumpTo", $"Open-in-folder failed: {ex.Message}")
                    End Try
            End Select
        Catch ex As Exception
            AppUtils.Log("JumpTo", $"dispatch failed: {ex.Message}")
        End Try
    End Sub

    ' Thread-level analogue of ShowAffinityDialog above.  Same
    ' CheckedListBox + All/None layout, but the initial mask comes from
    ' ThreadContextFeatures.GetAffinityMask instead of ProcessControl, and
    ' the OK path routes back through ThreadContextFeatures.SetAffinityMask.
    ' The system mask (which CPUs are actually available to the process
    ' this thread belongs to) is read once from the owning process's
    ' affinity call — a thread's affinity can only be a subset of that.
    Friend Sub ShowThreadAffinityDialog(pid As Integer, tid As UInteger, owner As Form)
        If tid = 0UI Then Return

        Dim procMask As ULong = 0UL
        Dim sysMask As ULong = 0UL
        Dim rq = ProcessControl.GetAffinity(pid, procMask, sysMask)
        If Not rq.Succeeded Then
            AppUtils.Log("Affinity", $"Failed to read process affinity for PID {pid}: {rq.Message}")
            Return
        End If

        Dim currentThreadMask As ULong = 0UL
        Dim readErr = ThreadContextFeatures.GetAffinityMask(tid, currentThreadMask)
        If Not String.IsNullOrEmpty(readErr) Then
            ' Non-fatal — fall back to the process mask so every allowed
            ' CPU starts checked and the user can whittle down from there.
            AppUtils.Log("Affinity", $"Could not read current TID {tid} mask ({readErr}); showing process mask instead.")
            currentThreadMask = procMask
        End If

        Dim dpiScale As Single = owner.DeviceDpi / 96.0!
        Dim dlgW As Integer = CInt(Math.Round(360 * dpiScale))
        Dim dlgH As Integer = CInt(Math.Round(460 * dpiScale))

        Dim dlg As New Form() With {
            .Text = $"Thread Affinity — TID {tid} (PID {pid})",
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
            .Text = "Select the CPUs this thread may run on.  Disabled CPUs are not part of the owning process's affinity mask."
        }
        tbl.Controls.Add(lbl, 0, 0)

        Dim clb As New CheckedListBox() With {
            .Dock = DockStyle.Fill,
            .CheckOnClick = True,
            .Font = New Font("Consolas", 9.0!),
            .IntegralHeight = False
        }
        Dim listIdxToBit As New List(Of Integer)
        For i As Integer = 0 To 63
            Dim bit = 1UL << i
            If (procMask And bit) = 0UL Then Continue For
            clb.Items.Add($"CPU {i}", (currentThreadMask And bit) <> 0UL)
            listIdxToBit.Add(i)
        Next
        tbl.Controls.Add(clb, 0, 1)

        Dim btnAll As New Button() With {.Text = "All", .AutoSize = True, .Margin = New Padding(0, 0, 4, 0)}
        Dim btnNone As New Button() With {.Text = "None", .AutoSize = True, .Margin = New Padding(0, 0, 4, 0)}
        Dim btnOk As New Button() With {.Text = "OK", .AutoSize = True, .DialogResult = DialogResult.OK, .Margin = New Padding(4, 0, 4, 0)}
        Dim btnCancel As New Button() With {.Text = "Cancel", .AutoSize = True, .DialogResult = DialogResult.Cancel, .Margin = New Padding(0, 0, 0, 0)}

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

        Dim btnBar As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 5,
            .RowCount = 1,
            .AutoSize = True,
            .AutoSizeMode = AutoSizeMode.GrowAndShrink
        }
        btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))     ' All
        btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))     ' None
        btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))   ' spacer
        btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))     ' OK
        btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))     ' Cancel
        btnBar.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        btnBar.Controls.Add(btnAll, 0, 0)
        btnBar.Controls.Add(btnNone, 1, 0)
        btnBar.Controls.Add(btnOk, 3, 0)
        btnBar.Controls.Add(btnCancel, 4, 0)

        tbl.Controls.Add(btnBar, 0, 2)

        dlg.AcceptButton = btnOk
        dlg.CancelButton = btnCancel

        If dlg.ShowDialog(owner) <> DialogResult.OK Then Return

        Dim newMask As ULong = 0UL
        For i As Integer = 0 To clb.Items.Count - 1
            If clb.GetItemChecked(i) Then newMask = newMask Or (1UL << listIdxToBit(i))
        Next

        If newMask = 0UL Then
            MessageBox.Show(owner, "At least one CPU must remain enabled.", "Invalid Affinity",
                            MessageBoxButtons.OK, MessageBoxIcon.Warning)
            Return
        End If

        Dim r = ThreadContextFeatures.SetAffinityMask(tid, New UIntPtr(newMask))
        If String.IsNullOrEmpty(r.Err) Then
            AppUtils.Log("Affinity", $"TID {tid} affinity → 0x{newMask:X}  (was 0x{r.Previous.ToUInt64():X})")
        Else
            AppUtils.Log("Affinity", $"Failed to set affinity on TID {tid}: {r.Err}")
            MessageBox.Show(owner, r.Err, "Set Thread Affinity Failed", MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End If
    End Sub

    ' Access-mask picker for handle duplication.  Two grouped
    ' CheckedListBoxes — standard rights (universal across every object
    ' type) up top, object-type-specific rights below — plus a live
    ' preview of the assembled hex mask.  Returns the picked mask, or
    ' Nothing if the user cancelled.
    '
    ' currentMask pre-checks the boxes for bits the source handle
    ' already has; the operator can only uncheck (Windows requires the
    ' duplicated mask be a subset of the source's granted access), which
    ' matches how "revoke rights on a duplicate" is used in practice.
    Friend Function ShowAccessMaskPickerDialog(owner As Form,
                                               handleHex As String,
                                               typeName As String,
                                               currentMask As UInteger) As UInteger?
        Dim std = HandleEnumerator.GetStandardAccessBits()
        Dim typ = HandleEnumerator.GetTypeSpecificAccessBits(typeName)
        Dim hasTypeBits = typ.Bits IsNot Nothing AndAlso typ.Bits.Length > 0

        Dim dpiScale As Single = owner.DeviceDpi / 96.0!
        Dim dlgW = CInt(Math.Round(560 * dpiScale))
        Dim dlgH = CInt(Math.Round(560 * dpiScale))

        Dim dlg As New Form() With {
            .Text = $"Duplicate Handle {handleHex} — Access Rights",
            .Size = New Size(dlgW, dlgH),
            .MinimumSize = New Size(CInt(Math.Round(420 * dpiScale)), CInt(Math.Round(400 * dpiScale))),
            .StartPosition = FormStartPosition.CenterParent,
            .FormBorderStyle = FormBorderStyle.Sizable,
            .MaximizeBox = False,
            .MinimizeBox = False
        }

        Dim tbl As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 2,
            .RowCount = 4,
            .Padding = New Padding(8)
        }
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 50.0!))
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 50.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))            ' header
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))     ' lists
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))            ' preview
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))            ' buttons
        dlg.Controls.Add(tbl)

        Dim header As New Label() With {
            .Dock = DockStyle.Fill,
            .AutoSize = True,
            .Text = $"Handle : {handleHex}    Type : {typeName}    Current : 0x{currentMask:X8}" & vbCrLf &
                    "Windows only allows duplicating a SUBSET of the source's rights.  Uncheck bits to revoke; " &
                    "checked bits absent from the source are reported at Apply time."
        }
        tbl.Controls.Add(header, 0, 0)
        tbl.SetColumnSpan(header, 2)

        Dim clbStandard As New CheckedListBox() With {
            .Dock = DockStyle.Fill,
            .CheckOnClick = True,
            .Font = New Font("Consolas", 9.0!),
            .IntegralHeight = False
        }
        For i As Integer = 0 To std.Bits.Length - 1
            Dim b = std.Bits(i) : Dim n = std.Names(i)
            clbStandard.Items.Add($"{n}   (0x{b:X8})", (currentMask And b) = b)
        Next
        Dim panelStd As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill, .ColumnCount = 1, .RowCount = 2, .Margin = New Padding(0, 4, 4, 0)
        }
        panelStd.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        panelStd.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        panelStd.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))
        panelStd.Controls.Add(New Label() With {.Text = "Standard / Generic Rights", .AutoSize = True, .Font = New Font(dlg.Font, FontStyle.Bold)}, 0, 0)
        panelStd.Controls.Add(clbStandard, 0, 1)
        tbl.Controls.Add(panelStd, 0, 1)

        Dim clbType As New CheckedListBox() With {
            .Dock = DockStyle.Fill,
            .CheckOnClick = True,
            .Font = New Font("Consolas", 9.0!),
            .IntegralHeight = False
        }
        For i As Integer = 0 To typ.Bits.Length - 1
            Dim b = typ.Bits(i) : Dim n = typ.Names(i)
            clbType.Items.Add($"{n}   (0x{b:X8})", (currentMask And b) = b)
        Next
        Dim panelType As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill, .ColumnCount = 1, .RowCount = 2, .Margin = New Padding(4, 4, 0, 0)
        }
        panelType.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        panelType.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        panelType.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))
        Dim typeHeader = If(hasTypeBits, $"'{typeName}'-Specific Rights", $"'{typeName}' — no documented bit table")
        panelType.Controls.Add(New Label() With {.Text = typeHeader, .AutoSize = True, .Font = New Font(dlg.Font, FontStyle.Bold)}, 0, 0)
        panelType.Controls.Add(clbType, 0, 1)
        tbl.Controls.Add(panelType, 0, 1)   ' placeholder; move to col 1 next line
        tbl.SetColumn(panelType, 1)

        Dim previewLbl As New Label() With {
            .Dock = DockStyle.Fill,
            .AutoSize = True,
            .Font = New Font("Consolas", 10.0!, FontStyle.Bold),
            .Text = $"Result mask : 0x{currentMask:X8}    Rights : {std.Bits.Length + typ.Bits.Length}",
            .Margin = New Padding(0, 8, 0, 8)
        }
        tbl.Controls.Add(previewLbl, 0, 2)
        tbl.SetColumnSpan(previewLbl, 2)

        Dim computeMask As Func(Of UInteger) =
            Function() As UInteger
                Dim m As UInteger = 0UI
                For i As Integer = 0 To clbStandard.Items.Count - 1
                    If clbStandard.GetItemChecked(i) Then m = m Or std.Bits(i)
                Next
                For i As Integer = 0 To clbType.Items.Count - 1
                    If clbType.GetItemChecked(i) Then m = m Or typ.Bits(i)
                Next
                Return m
            End Function

        Dim refreshPreview As Action =
            Sub()
                Dim m = computeMask()
                Dim bitsSet = 0
                Dim tmp = m
                While tmp <> 0UI
                    If (tmp And 1UI) <> 0UI Then bitsSet += 1
                    tmp = tmp >> 1
                End While
                previewLbl.Text = $"Result mask : 0x{m:X8}    Rights checked : {bitsSet}"
            End Sub

        AddHandler clbStandard.ItemCheck, Sub() dlg.BeginInvoke(refreshPreview)
        AddHandler clbType.ItemCheck, Sub() dlg.BeginInvoke(refreshPreview)

        Dim btnAll As New Button() With {.Text = "All", .AutoSize = True, .Margin = New Padding(0, 0, 4, 0)}
        Dim btnNone As New Button() With {.Text = "None", .AutoSize = True, .Margin = New Padding(0, 0, 4, 0)}
        Dim btnCurrent As New Button() With {.Text = "Source", .AutoSize = True, .Margin = New Padding(0, 0, 4, 0)}
        AddHandler btnAll.Click, Sub()
                                     For i As Integer = 0 To clbStandard.Items.Count - 1 : clbStandard.SetItemChecked(i, True) : Next
                                     For i As Integer = 0 To clbType.Items.Count - 1 : clbType.SetItemChecked(i, True) : Next
                                     refreshPreview()
                                 End Sub
        AddHandler btnNone.Click, Sub()
                                      For i As Integer = 0 To clbStandard.Items.Count - 1 : clbStandard.SetItemChecked(i, False) : Next
                                      For i As Integer = 0 To clbType.Items.Count - 1 : clbType.SetItemChecked(i, False) : Next
                                      refreshPreview()
                                  End Sub
        AddHandler btnCurrent.Click, Sub()
                                         For i As Integer = 0 To clbStandard.Items.Count - 1
                                             clbStandard.SetItemChecked(i, (currentMask And std.Bits(i)) = std.Bits(i))
                                         Next
                                         For i As Integer = 0 To clbType.Items.Count - 1
                                             clbType.SetItemChecked(i, (currentMask And typ.Bits(i)) = typ.Bits(i))
                                         Next
                                         refreshPreview()
                                     End Sub

        Dim btnOk As New Button() With {.Text = "Duplicate", .AutoSize = True, .DialogResult = DialogResult.OK, .Margin = New Padding(4, 0, 4, 0)}
        Dim btnCancel As New Button() With {.Text = "Cancel", .AutoSize = True, .DialogResult = DialogResult.Cancel, .Margin = New Padding(0, 0, 0, 0)}

        Dim btnBar As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 6,
            .RowCount = 1,
            .AutoSize = True,
            .AutoSizeMode = AutoSizeMode.GrowAndShrink
        }
        btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))     ' All
        btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))     ' None
        btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))     ' Source
        btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))   ' spacer
        btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))     ' Duplicate
        btnBar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))     ' Cancel
        btnBar.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        btnBar.Controls.Add(btnAll, 0, 0)
        btnBar.Controls.Add(btnNone, 1, 0)
        btnBar.Controls.Add(btnCurrent, 2, 0)
        btnBar.Controls.Add(btnOk, 4, 0)
        btnBar.Controls.Add(btnCancel, 5, 0)

        tbl.Controls.Add(btnBar, 0, 3)
        tbl.SetColumnSpan(btnBar, 2)

        dlg.AcceptButton = btnOk
        dlg.CancelButton = btnCancel

        If dlg.ShowDialog(owner) <> DialogResult.OK Then Return Nothing
        Return computeMask()
    End Function

    ' ── File properties (shell dialog) ────────────────────────────────────────
    '
    ' Pops the standard Windows Explorer "Properties" dialog for a file
    ' (General / Details / Digital Signatures / Security / Previous Versions,
    ' depending on which shell extensions are registered).  Equivalent to
    ' right-clicking the file in Explorer → Properties, so the user gets the
    ' same tabs they're already used to instead of a duplicate in-app view.
    '
    ' SHObjectProperties blocks until the dialog closes; it's modal to the
    ' owning window.  Available since XP.

    <DllImport("shell32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function SHObjectProperties(hwnd As IntPtr, shopObjectType As UInteger,
                                        pszObjectName As String, pszPropertyPage As String) As Boolean
    End Function

    Private Const SHOP_FILEPATH As UInteger = &H2UI

    Public Sub ShowFileProperties(path As String, owner As IWin32Window)
        If String.IsNullOrWhiteSpace(path) OrElse Not File.Exists(path) Then
            AppUtils.Log("FileInfo", "No file available for the selected item.")
            Return
        End If

        Dim hwnd As IntPtr = IntPtr.Zero
        If owner IsNot Nothing Then
            Try
                hwnd = owner.Handle
            Catch
                hwnd = IntPtr.Zero
            End Try
        End If

        Try
            If Not SHObjectProperties(hwnd, SHOP_FILEPATH, path, Nothing) Then
                AppUtils.Log("FileInfo", $"Properties dialog could not be shown for {path} (SHObjectProperties returned false).")
            End If
        Catch ex As Exception
            AppUtils.Log("FileInfo", $"Properties dialog failed for {path}: {ex.Message}")
        End Try
    End Sub

End Module
