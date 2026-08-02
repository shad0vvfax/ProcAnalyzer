Option Strict On
Option Infer On

Imports System.Drawing
Imports System.IO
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

    Friend Async Function ScanMalwareAtPath(path As String, owner As Form, debugAction As Action(Of String)) As Task
        owner.Cursor = Cursors.WaitCursor
        Dim result As MalwareScanner.ScanResult = Nothing
        Try
            AppUtils.Log($"Scanning '{IO.Path.GetFileName(path)}' for malware indicators...")
            result = Await Task.Run(Function() MalwareScanner.ScanPeFile(path, debugAction))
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
