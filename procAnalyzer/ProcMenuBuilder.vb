Option Strict Off
Option Infer On

Imports System.IO

' Builds the categorised per-process action menu used by both the process
' grid's right-click ContextMenuStrip on MainAppForm and the "More..."
' ToolStripDropDownButton on DisplayForm.  The two call sites differ only
' in how they source a PID / process name / DisplayForm host — the layout
' and per-item action logic are identical, so we keep them in one place.
'
' Configure via the properties (which providers to use for context) and
' then call Build(menu.Items) on the target ToolStripItemCollection.
Friend Class ProcMenuBuilder

    ' Owner form used for MessageBox parents, WaitCursor changes, and
    ' Location math when a new DisplayForm has to be spawned.
    Public Property Owner As Form

    ' Debug-log delegate passed through to the injection / snippet helpers
    ' that stream their own progress.  Defaults to AppUtils.Log if unset.
    Public Property DebugLog As Action(Of String)

    ' Returns the currently-selected PID or <= 0 when there is no target.
    Public Property PidProvider As Func(Of Integer)

    ' Returns the process image name for confirmation dialogs / logs.
    Public Property ProcNameProvider As Func(Of String)

    ' Returns a DisplayForm to host child views.  MainAppForm spawns a
    ' fresh one per invocation via a callback that also positions it;
    ' DisplayForm returns Me so it reuses itself.  When Nothing, Build
    ' allocates a new DisplayForm and shows it near Owner.
    Public Property DisplayFormProvider As Func(Of DisplayForm)

    ' Returns the on-disk PE path for the current target.  Used only by
    ' "Scan For Malware Indicators" (which needs a file, not a PID).
    ' Return "" to have the item be surfaced but log an actionable
    ' message when clicked without a valid path.
    Public Property ExecutablePathProvider As Func(Of String)

    ' Optional site-specific items to insert at the top of the root
    ' menu, before the "Process ▸" submenu.  MainAppForm uses this to
    ' inject "Monitor Selected (Live)" (which needs multi-row context
    ' the builder doesn't know about) and "View Process Tree".
    Public Property PrependItems As Action(Of ToolStripItemCollection)

    Public Sub Build(items As ToolStripItemCollection)
        If PrependItems IsNot Nothing Then PrependItems.Invoke(items)

        items.Add(BuildProcessMenu())
        items.Add(New ToolStripSeparator())
        items.Add(BuildStateMenu())
        items.Add(BuildRuntimeInternalsMenu())
        items.Add(BuildModulesMemoryMenu())
        items.Add(BuildThreatScansMenu())
        items.Add(BuildCaptureTraceMenu())
        items.Add(New ToolStripSeparator())
        items.Add(BuildInjectMenu())
        items.Add(New ToolStripSeparator())
        items.Add("Stolen Handles", Nothing, AddressOf OnStolenHandles)
    End Sub

    ' ── Submenu builders ─────────────────────────────────────────────

    Private Function BuildProcessMenu() As ToolStripMenuItem
        Dim m As New ToolStripMenuItem("Process")
        m.DropDownItems.Add("Suspend Process", Nothing, AddressOf OnSuspend)
        m.DropDownItems.Add("Resume Process", Nothing, AddressOf OnResume)
        m.DropDownItems.Add("Terminate Process", Nothing, AddressOf OnTerminate)
        m.DropDownItems.Add(New ToolStripSeparator())

        Dim priMenu As New ToolStripMenuItem("Set Priority")
        For Each entry In New(String, UInteger)() {
            ("Realtime", ProcessControl.REALTIME_PRIORITY_CLASS),
            ("High", ProcessControl.HIGH_PRIORITY_CLASS),
            ("Above Normal", ProcessControl.ABOVE_NORMAL_PRIORITY_CLASS),
            ("Normal", ProcessControl.NORMAL_PRIORITY_CLASS),
            ("Below Normal", ProcessControl.BELOW_NORMAL_PRIORITY_CLASS),
            ("Idle", ProcessControl.IDLE_PRIORITY_CLASS)
        }
            Dim label = entry.Item1
            Dim flag = entry.Item2
            Dim mi As New ToolStripMenuItem(label)
            AddHandler mi.Click, Sub(s, e) OnSetPriority(flag, label)
            priMenu.DropDownItems.Add(mi)
        Next
        m.DropDownItems.Add(priMenu)

        Dim ioMenu As New ToolStripMenuItem("Set I/O Priority")
        For Each entry In New(String, Integer)() {
            ("High", ProcessControl.IO_PRIORITY_HIGH),
            ("Normal", ProcessControl.IO_PRIORITY_NORMAL),
            ("Low", ProcessControl.IO_PRIORITY_LOW),
            ("Very Low", ProcessControl.IO_PRIORITY_VERY_LOW)
        }
            Dim label = entry.Item1
            Dim val = entry.Item2
            Dim mi As New ToolStripMenuItem(label)
            AddHandler mi.Click, Sub(s, e) OnSetIoPriority(val, label)
            ioMenu.DropDownItems.Add(mi)
        Next
        m.DropDownItems.Add(ioMenu)

        m.DropDownItems.Add("Set Processor Affinity…", Nothing, AddressOf OnSetAffinity)
        Return m
    End Function

    ' Passive "show me what this process holds" enumerations.  Nothing
    ' here mutates the target; nothing here hunts for anomalies (those
    ' live under Threat Scans).  Kept to ≤ 8 items so it stays legible.
    Private Function BuildStateMenu() As ToolStripMenuItem
        Dim m As New ToolStripMenuItem("State")
        m.DropDownItems.Add("Token Info", Nothing, AddressOf OnViewToken)
        m.DropDownItems.Add("Windows", Nothing, AddressOf OnViewWindows)
        m.DropDownItems.Add("Environment Block", Nothing, AddressOf OnViewEnvironment)
        m.DropDownItems.Add("Named Pipes (system)", Nothing, AddressOf OnViewSystemPipes)
        m.DropDownItems.Add("Job / Container / PPL", Nothing, AddressOf OnViewSecurity)
        m.DropDownItems.Add("Process Mitigations", Nothing, AddressOf OnViewMitigations)
        m.DropDownItems.Add("Managed Runtime (.NET)", Nothing, AddressOf OnManagedRuntime)
        m.DropDownItems.Add("Heap Blocks", Nothing, AddressOf OnViewHeap)
        Return m
    End Function

    ' Loader / runtime data structures — the "how the OS organized this
    ' process" view.  These are structural facts (not scans, not state),
    ' so they get their own bucket rather than being mixed into either.
    Private Function BuildRuntimeInternalsMenu() As ToolStripMenuItem
        Dim m As New ToolStripMenuItem("Runtime Internals")
        m.DropDownItems.Add("PEB LDR Walk (vs. Toolhelp)", Nothing, AddressOf OnPebLdrWalk)
        m.DropDownItems.Add("Vectored Exception Handlers", Nothing, AddressOf OnVeh)
        m.DropDownItems.Add("SEH Function Tables", Nothing, AddressOf OnSehTables)
        m.DropDownItems.Add("Syscalls (SSN Table)", Nothing, AddressOf OnViewSyscalls)
        Return m
    End Function

    Private Function BuildModulesMemoryMenu() As ToolStripMenuItem
        Dim m As New ToolStripMenuItem("Modules && Memory")
        m.DropDownItems.Add("Open in Hex Editor", Nothing, AddressOf OnOpenInHexEditor)
        m.DropDownItems.Add("Open in Disassembler", Nothing, AddressOf OnOpenInDisassembler)
        m.DropDownItems.Add("Open in .NET Decompiler", Nothing, AddressOf OnOpenInDecompiler)
        m.DropDownItems.Add("Open in Native Decompiler (Reko)", Nothing, AddressOf OnOpenInNativeDecompiler)
        m.DropDownItems.Add("Dump Process (MiniDump)", Nothing, AddressOf OnMiniDump)
        Return m
    End Function

    ' Anomaly / IOC hunting.  Rule of thumb: if the item's job is to
    ' answer "is anything wrong here?", it belongs here.  Items are
    ' grouped into "in-memory tampering scans" (top) and "file / trust
    ' scans" (bottom) with a separator between.
    Private Function BuildThreatScansMenu() As ToolStripMenuItem
        Dim m As New ToolStripMenuItem("Threat Scans")
        m.DropDownItems.Add("Scan for Hooks (IAT / Inline)", Nothing, AddressOf OnScanHooks)
        m.DropDownItems.Add("AMSI / ETW-TI Patch Scan", Nothing, AddressOf OnAmsiEtwPatch)
        m.DropDownItems.Add("Anti-Debug Technique Scan", Nothing, AddressOf OnAntiDebug)
        m.DropDownItems.Add("Suspicious Executable Memory", Nothing, AddressOf OnSuspiciousMemory)
        m.DropDownItems.Add(New ToolStripSeparator())
        m.DropDownItems.Add("Module Integrity Check", Nothing, AddressOf OnModuleIntegrity)
        m.DropDownItems.Add("Scan For Malware Indicators", Nothing, AddressOf OnScanMalware)
        m.DropDownItems.Add("Verify Signature (Authenticode)", Nothing, AddressOf OnVerifySignature)
        Return m
    End Function

    Private Function BuildCaptureTraceMenu() As ToolStripMenuItem
        Dim m As New ToolStripMenuItem("Capture && Trace")
        m.DropDownItems.Add("Debug Strings (OutputDebugString)", Nothing, AddressOf OnDebugStrings)
        m.DropDownItems.Add("Console Buffer Capture", Nothing, AddressOf OnConsoleBuffer)
        m.DropDownItems.Add("Delta Tracker (handles/threads/modules)", Nothing, AddressOf OnDeltaTracker)
        m.DropDownItems.Add("Live Network Trace (ETW)", Nothing, AddressOf OnLivePacketCapture)
        m.DropDownItems.Add("Live API Tracer", Nothing, AddressOf OnLiveApiTracer)
        m.DropDownItems.Add("Message Queue Capture (WH_CALLWNDPROC/GETMESSAGE)", Nothing, AddressOf OnMsgCapture)
        m.DropDownItems.Add("Attach Debugger", Nothing, AddressOf OnAttachDebugger)
        Return m
    End Function

    Private Function BuildInjectMenu() As ToolStripMenuItem
        ' Arch support summary (x64 injector, which is the only practical
        ' build of this tool):
        '   Inject DLL / Manual Map   — x64 host → x64 or WOW64 target
        '   Inject DLL (APC)          — x64 host → x64 or WOW64 target;
        '                                fires when target thread enters
        '                                alertable wait
        '   Inject DLL (WindowsHook)  — DLL bitness must match BOTH host
        '                                and target; target must have GUI
        '   Inject EXE (spawn)        — x64 host → x64 or WOW64 target
        '   Inject EXE (parent spoof) — arch-agnostic (no code executes in target)
        '   Inject EXE (thread hijack)— x64 host → x64 or WOW64 target
        '   Inject Shellcode          — either bitness; user picks in the editor,
        '                                editor also picks RWX / APC / Section
        '   Build Call Snippet        — compiles C++ per target bitness; runs via injected thread
        '   Process Hollowing         — payload and host bitness must match
        Dim m As New ToolStripMenuItem("Inject")
        m.DropDownItems.Add("Inject DLL", Nothing, AddressOf OnInjectDll)
        m.DropDownItems.Add("Inject DLL (Manual Map)", Nothing, AddressOf OnInjectDllManualMap)
        m.DropDownItems.Add("Inject DLL (APC)", Nothing, AddressOf OnInjectDllApc)
        m.DropDownItems.Add("Inject DLL (SetWindowsHookEx)", Nothing, AddressOf OnInjectDllWindowsHook)
        m.DropDownItems.Add(New ToolStripSeparator())
        m.DropDownItems.Add("Inject EXE (Spawn via target)", Nothing, AddressOf OnInjectExe)
        m.DropDownItems.Add("Inject EXE (Parent spoof)", Nothing, AddressOf OnInjectExeParentSpoof)
        m.DropDownItems.Add("Inject EXE (Thread hijack)", Nothing, AddressOf OnInjectExeThreadHijack)
        m.DropDownItems.Add(New ToolStripSeparator())
        m.DropDownItems.Add("Inject Shellcode", Nothing, AddressOf OnInjectShellcode)
        m.DropDownItems.Add("Process Hollowing", Nothing, AddressOf OnHollowProcess)
        m.DropDownItems.Add("Build Call Snippet", Nothing, AddressOf OnRunSnippet)
        Return m
    End Function

    ' ── Common helpers ───────────────────────────────────────────────

    Private Function ResolvePid() As Integer
        If PidProvider Is Nothing Then Return -1
        Dim pid = PidProvider.Invoke()
        If pid <= 0 Then
            AppUtils.Log("No process selected.")
            Return -1
        End If
        Return pid
    End Function

    Private Function ResolveProcName() As String
        If ProcNameProvider Is Nothing Then Return "Unknown"
        Dim s = ProcNameProvider.Invoke()
        Return If(String.IsNullOrWhiteSpace(s), "Unknown", s)
    End Function

    Private Function ResolveDebugLog() As Action(Of String)
        Return If(DebugLog, AddressOf AppUtils.Log)
    End Function

    ' Reuse the caller's DisplayForm when it supplied one (DisplayForm's
    ' own More... menu passes Me); otherwise spawn a fresh one positioned
    ' relative to Owner.  This matches the pre-refactor behaviour: the
    ' grid right-click opened a new form per action, DisplayForm's More
    ' menu re-used the same window.
    Private Function ObtainDisplayForm() As DisplayForm
        If DisplayFormProvider IsNot Nothing Then
            Dim f = DisplayFormProvider.Invoke()
            If f IsNot Nothing Then Return f
        End If

        Dim nf As New DisplayForm() With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Owner.Left + 60, Owner.Top - 100)
        }
        nf.Show()
        Return nf
    End Function

    ' ── Handlers ─────────────────────────────────────────────────────

    Private Sub OnSuspend(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.SuspendProcess(pid, ResolveProcName(), Owner)
    End Sub

    Private Sub OnResume(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.ResumeProcess(pid, ResolveProcName(), Owner)
    End Sub

    Private Sub OnTerminate(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.TerminateProcess(pid, ResolveProcName(), Owner)
    End Sub

    Private Sub OnSetPriority(priorityClass As UInteger, label As String)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.SetProcessPriority(pid, ResolveProcName(), priorityClass, label, Owner)
    End Sub

    Private Sub OnSetIoPriority(ioPriority As Integer, label As String)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.SetProcessIoPriority(pid, ResolveProcName(), ioPriority, label, Owner)
    End Sub

    Private Sub OnSetAffinity(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.ShowAffinityDialog(pid, ResolveProcName(), Owner)
    End Sub

    Private Sub OnViewToken(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ObtainDisplayForm().ViewTokenInfo(pid).FireAndForget()
    End Sub

    Private Sub OnViewWindows(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ObtainDisplayForm().ViewWindowList(pid).FireAndForget()
    End Sub

    Private Sub OnViewHeap(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ObtainDisplayForm().ViewHeap(pid).FireAndForget()
    End Sub

    Private Sub OnViewSystemPipes(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ObtainDisplayForm().ViewSystemNamedPipes(pid).FireAndForget()
    End Sub

    Private Sub OnViewEnvironment(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ObtainDisplayForm().ViewEnvironmentBlock(pid, ResolveProcName()).FireAndForget()
    End Sub

    Private Sub OnViewSecurity(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ObtainDisplayForm().ViewSecurityInfo(pid).FireAndForget()
    End Sub

    Private Sub OnViewMitigations(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ObtainDisplayForm().ViewMitigations(pid).FireAndForget()
    End Sub

    Private Sub OnVeh(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ObtainDisplayForm().VectoredHandlersToDgv3(pid).FireAndForget()
    End Sub

    Private Sub OnSehTables(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ObtainDisplayForm().SehTablesToDgv3(pid).FireAndForget()
    End Sub

    Private Sub OnViewSyscalls(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.ShowSyscallViewer(pid, Owner)
    End Sub

    Private Sub OnPebLdrWalk(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ObtainDisplayForm().ViewPebLdrWalk(pid).FireAndForget()
    End Sub

    Private Sub OnManagedRuntime(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ObtainDisplayForm().ViewManagedRuntime(pid).FireAndForget()
    End Sub

    Private Sub OnAmsiEtwPatch(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ObtainDisplayForm().ViewAmsiEtwPatchScan(pid).FireAndForget()
    End Sub

    Private Sub OnAntiDebug(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ObtainDisplayForm().ViewAntiDebugScan(pid).FireAndForget()
    End Sub

    Private Sub OnSuspiciousMemory(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ObtainDisplayForm().ViewSuspiciousMemoryScan(pid).FireAndForget()
    End Sub

    Private Sub OnModuleIntegrity(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ObtainDisplayForm().ViewModuleIntegrity(pid).FireAndForget()
    End Sub

    Private Sub OnOpenInHexEditor(sender As Object, e As EventArgs)
        Dim path As String = If(ExecutablePathProvider?.Invoke(), "")
        If String.IsNullOrWhiteSpace(path) OrElse Not File.Exists(path) Then
            AppUtils.Log("No executable path available for the selected process.")
            Return
        End If
        Dim f As New HexEditorForm() With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Owner.Left + 60, Owner.Top - 100)
        }
        f.Show()
        f.LoadFile(path)
    End Sub

    Private Async Sub OnOpenInDisassembler(sender As Object, e As EventArgs)
        Dim path As String = If(ExecutablePathProvider?.Invoke(), "")
        If String.IsNullOrWhiteSpace(path) OrElse Not File.Exists(path) Then
            AppUtils.Log("No executable path available for the selected process.")
            Return
        End If
        Await ProcessActions.ShowModuleDisassembly(path, Owner)
    End Sub

    ' Parallel to OnOpenInDisassembler but for managed images.  We probe
    ' with ReadDotNetMetadata first to give a clean "not a CLR image"
    ' message instead of the raw exception the decompiler would throw
    ' after loading the PE.
    Private Async Sub OnOpenInDecompiler(sender As Object, e As EventArgs)
        Dim path As String = If(ExecutablePathProvider?.Invoke(), "")
        If String.IsNullOrWhiteSpace(path) OrElse Not File.Exists(path) Then
            AppUtils.Log("No executable path available for the selected process.")
            Return
        End If

        Dim meta = Await Task.Run(Function() ModuleContextFeatures.ReadDotNetMetadata(path))
        If meta Is Nothing OrElse Not meta.IsManaged Then
            MessageBox.Show(Owner,
                $"{IO.Path.GetFileName(path)} is not a managed .NET assembly.",
                "Decompiler", MessageBoxButtons.OK, MessageBoxIcon.Information)
            Return
        End If

        Dim f As New DecompilerForm() With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Owner.Left + 60, Owner.Top - 100)
        }
        f.Show()
        f.LoadAssembly(path)
    End Sub

    ' Native-side counterpart of OnOpenInDecompiler.  The .NET version
    ' probes ReadDotNetMetadata and bails when the image isn't managed;
    ' here we invert the check — if the file IS managed we warn and
    ' point the user at the .NET decompiler, since Reko can technically
    ' load CLR PEs but the output is close to useless (native
    ' instructions synthesised from IL rather than the C# the user
    ' probably wants).
    Private Async Sub OnOpenInNativeDecompiler(sender As Object, e As EventArgs)
        Dim path As String = If(ExecutablePathProvider?.Invoke(), "")
        If String.IsNullOrWhiteSpace(path) OrElse Not File.Exists(path) Then
            AppUtils.Log("No executable path available for the selected process.")
            Return
        End If

        Dim meta = Await Task.Run(Function() ModuleContextFeatures.ReadDotNetMetadata(path))
        If meta IsNot Nothing AndAlso meta.IsManaged Then
            Dim ans = MessageBox.Show(Owner,
                $"{IO.Path.GetFileName(path)} is a managed .NET assembly." & Environment.NewLine &
                "The .NET decompiler will give much better output than Reko for this file." & Environment.NewLine &
                Environment.NewLine &
                "Open in the native decompiler anyway?",
                "Native Decompiler", MessageBoxButtons.YesNo, MessageBoxIcon.Question)
            If ans <> DialogResult.Yes Then Return
        End If

        Dim f As New NativeDecompilerForm() With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Owner.Left + 60, Owner.Top - 100)
        }
        f.Show()
        f.LoadBinary(path)
    End Sub

    Private Sub OnMiniDump(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.ShowMiniDumpDialog(pid, ResolveProcName(), Owner)
    End Sub

    Private Sub OnScanHooks(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ObtainDisplayForm().ViewHookScan(pid).FireAndForget()
    End Sub

    Private Sub OnVerifySignature(sender As Object, e As EventArgs)
        Dim path As String = ""
        If ExecutablePathProvider IsNot Nothing Then path = ExecutablePathProvider.Invoke()
        If String.IsNullOrWhiteSpace(path) OrElse Not File.Exists(path) Then
            AppUtils.Log("No executable path available for the selected process.")
            Return
        End If
        ' Forward the PID (when we have one) so the spawned DisplayForm's
        ' CurrentProcessId is set — otherwise every More… menu item after
        ' Verify Signature logs "No process selected" because the Authenticode
        ' view alone doesn't seed a PID from its file-path input.
        Dim pid As Integer = If(PidProvider IsNot Nothing, PidProvider.Invoke(), 0)
        If pid < 0 Then pid = 0
        ObtainDisplayForm().ViewAuthenticode(path, ResolveProcName(), pid).FireAndForget()
    End Sub

    Private Async Sub OnScanMalware(sender As Object, e As EventArgs)
        Dim path As String = ""
        If ExecutablePathProvider IsNot Nothing Then path = ExecutablePathProvider.Invoke()

        If String.IsNullOrWhiteSpace(path) OrElse Not File.Exists(path) Then
            AppUtils.Log("No executable path available for the selected process.")
            Return
        End If

        Await ProcessActions.ScanMalwareAtPath(path, Owner, ResolveDebugLog())
    End Sub

    Private Sub OnRunSnippet(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.RunSnippet(pid, Owner)
    End Sub

    Private Sub OnDebugStrings(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.ShowDebugStringCapture(pid)
    End Sub

    Private Sub OnDeltaTracker(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.ShowDeltaTracker(pid, ResolveProcName(), Owner)
    End Sub

    Private Sub OnConsoleBuffer(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.ShowConsoleBuffer(pid, ResolveProcName(), Owner)
    End Sub

    Private Sub OnLivePacketCapture(sender As Object, e As EventArgs)
        ' Live packet capture accepts PID 0 (system-wide) as a fallback,
        ' but the menu always targets a specific process.
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.ShowLivePacketCapture(pid, Owner)
    End Sub

    Private Sub OnLiveApiTracer(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.ShowLiveApiTracer(pid, Owner)
    End Sub

    Private Sub OnMsgCapture(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.ShowMsgCapture(pid, Owner)
    End Sub

    Private Sub OnAttachDebugger(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.AttachDebugger(pid, Owner)
    End Sub

    Private Sub OnInjectDll(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.InjectDll(pid, ResolveProcName(), Owner, ResolveDebugLog()).FireAndForget()
    End Sub

    Private Sub OnInjectDllManualMap(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.InjectDllManualMap(pid, ResolveProcName(), Owner, ResolveDebugLog()).FireAndForget()
    End Sub

    Private Sub OnInjectDllApc(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.InjectDllViaApc(pid, ResolveProcName(), Owner, ResolveDebugLog()).FireAndForget()
    End Sub

    Private Sub OnInjectDllWindowsHook(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.InjectDllViaWindowsHook(pid, ResolveProcName(), Owner, ResolveDebugLog()).FireAndForget()
    End Sub

    Private Sub OnInjectExe(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.InjectExe(pid, ResolveProcName(), Owner, ResolveDebugLog()).FireAndForget()
    End Sub

    Private Sub OnInjectExeParentSpoof(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.InjectExeParentSpoof(pid, ResolveProcName(), Owner, ResolveDebugLog()).FireAndForget()
    End Sub

    Private Sub OnInjectExeThreadHijack(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.InjectExeThreadHijack(pid, ResolveProcName(), Owner, ResolveDebugLog()).FireAndForget()
    End Sub

    Private Sub OnInjectShellcode(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.InjectShellcode(pid, ResolveProcName(), Owner, ResolveDebugLog())
    End Sub

    Private Sub OnHollowProcess(sender As Object, e As EventArgs)
        ' Hollowing spawns a new host from a picked EXE; PID is irrelevant.
        ProcessActions.HollowProcess(Owner, ResolveDebugLog()).FireAndForget()
    End Sub

    Private Sub OnStolenHandles(sender As Object, e As EventArgs)
        Dim pid = ResolvePid()
        If pid = -1 Then Return
        ProcessActions.ShowStolenHandles(pid, Owner)
    End Sub

End Class
