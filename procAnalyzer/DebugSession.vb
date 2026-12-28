Imports System.Collections.Concurrent
Imports System.Diagnostics
Imports System.Runtime.InteropServices
Imports System.Threading

' Real Win32 debugger loop (pass 1: attach + event log + stop on exception +
' register snapshot + Break/Continue/Step-Into/Detach; no breakpoints yet,
' those come in pass 2).
'
' Threading constraint: WaitForDebugEventEx MUST be called on the same OS
' thread that ran DebugActiveProcess.  That thread owns the debuggee for its
' lifetime.  We therefore spin up a dedicated worker thread (_loopThread) that
' does everything from attach to detach; the UI talks to it exclusively via
' the _cmds command queue, and the loop reports back via the StateChanged
' event which the form marshals to its own UI thread.
'
' On attach Windows delivers a synthetic burst — CREATE_PROCESS, then one
' CREATE_THREAD per pre-existing thread, then one LOAD_DLL per already-loaded
' module — and finally injects a remote thread calling DbgBreakPoint that
' raises EXCEPTION_BREAKPOINT.  That first breakpoint is our "attach complete,
' target is halted, ready to accept commands" signal.  It must be resumed
' with DBG_CONTINUE (not DBG_EXCEPTION_NOT_HANDLED); NOT_HANDLED there kills
' the target with an unhandled INT3.
Public Class DebugSession

    ' Guard-page filter modes.  Default preserves current behavior: every
    ' STATUS_GUARD_PAGE_VIOLATION surfaces as a normal Stopped event so any
    ' code using the debugger for something unrelated to unpacking is
    ' unaffected.  The Unpacker's OEP watcher flips this to ExecuteOnly
    ' while armed so the ~thousands of read/write hits from a packer's
    ' decompression loop auto-continue silently and only the tail-JMP into
    ' unpacked code (an execute-access) surfaces as a stop.
    Public Enum GuardPageFilterMode
        SurfaceAll = 0
        SurfaceExecuteOnly = 1
    End Enum

    ' Static registry: pid → live DebugSession.  Populated once the loop
    ' knows the target's PID (attach mode: constructor; launch mode: after
    ' CreateProcess), removed in the loop's Finally.  Lets a decoupled
    ' component (UnpackerForm) find the session driving a given PID
    ' without needing to be threaded a reference through every constructor.
    Private Shared ReadOnly _sessionsByPid As New Dictionary(Of UInteger, DebugSession)()

    Public Shared Function TryGetForPid(pid As UInteger) As DebugSession
        SyncLock _sessionsByPid
            Dim s As DebugSession = Nothing
            _sessionsByPid.TryGetValue(pid, s)
            Return s
        End SyncLock
    End Function

    Private Sub RegisterInGlobalRegistry()
        If Pid = 0UI Then Return
        SyncLock _sessionsByPid
            _sessionsByPid(Pid) = Me
        End SyncLock
    End Sub

    Private Sub DeregisterFromGlobalRegistry()
        If Pid = 0UI Then Return
        SyncLock _sessionsByPid
            Dim existing As DebugSession = Nothing
            If _sessionsByPid.TryGetValue(Pid, existing) AndAlso ReferenceEquals(existing, Me) Then
                _sessionsByPid.Remove(Pid)
            End If
        End SyncLock
    End Sub

    ' Filter mode as an Integer for Interlocked access — the debug-loop
    ' thread reads it on every guard-page hit; the UI thread writes it
    ' when Unpacker arms/disarms.
    Private _guardFilter As Integer = CInt(GuardPageFilterMode.SurfaceAll)
    Public Property GuardPageFilter As GuardPageFilterMode
        Get
            Return CType(Threading.Interlocked.CompareExchange(_guardFilter, 0, 0), GuardPageFilterMode)
        End Get
        Set(value As GuardPageFilterMode)
            Threading.Interlocked.Exchange(_guardFilter, CInt(value))
        End Set
    End Property

    ' Address range within which filtered (read/write) guard-page hits get
    ' their page's PAGE_GUARD attribute re-armed via VirtualProtectEx.
    ' Necessary because PAGE_GUARD is one-shot per fire — without re-arming,
    ' the packer's decompression pass would silently strip the guard from
    ' every page it touches, and the later OEP execute on any of those
    ' pages would sail through unnoticed.  Scoped to a range (typically
    ' the target module's [base, base+SizeOfImage)) so Windows-managed
    ' guard pages elsewhere in the process — stack expansion in particular
    ' — are NOT re-armed and continue to work normally.  Zero-Zero means
    ' "don't re-arm anything" (default), preserving the pre-Unpacker
    ' behavior for any code path that doesn't opt in.
    Private _reArmBase As Long = 0L
    Private _reArmEnd As Long = 0L
    ' First-filtered-hit sentinel so we can log ONE confirmation that the
    ' filter path is actually running, without flooding the log with the
    ' thousands of hits that follow.
    Private _firstFilteredHitLogged As Integer = 0
    ' Total filtered R/W guard-page hits since the last SetGuardPageReArmRange.
    ' Exposed as FilteredHitCount so the Unpacker's UI can display "N R/W
    ' hits silently absorbed" and give the analyst a "still working" cue.
    Private _filteredHitCount As Integer = 0
    Public ReadOnly Property FilteredHitCount As Integer
        Get
            Return Threading.Interlocked.CompareExchange(_filteredHitCount, 0, 0)
        End Get
    End Property

    ' Anti-anti-debug mode.  User-picked from a dropdown in DebuggerForm;
    ' the loop arms the corresponding subset of AAD subsystems on the first
    ' stop after enabling.  See AntiAntiDebug.vb for what each mode arms.
    '   Off       — no AAD at all.
    '   Basic     — PEB patch + NtQIP syscall-bypass filter (fast).
    '   FullBp    — Basic + NtSIT hide-from-debugger via INT3 BP
    '               (compatible, ~5-50ms per NtSIT call on every thread —
    '               noticeable slowdown for chatty targets).
    '   FullPatch — Basic + NtSIT hide-from-debugger via inline stub patch
    '               (fast — zero per-call overhead — more invasive, patches
    '               ntdll code and reverts on detach).
    Public Enum AntiAntiDebugMode
        [Off] = 0
        Basic = 1
        FullBp = 2
        FullPatch = 3
    End Enum
    Public Property AadMode As AntiAntiDebugMode = AntiAntiDebugMode.Off
    Private _aadArmed As Boolean = False
    ' Retained after arm so Finally can call Deinit() (reverts inline
    ' patches).  Nothing until the first stop after the user enables AAD.
    Private _aadInstance As AntiAntiDebug = Nothing
    ' Set by SendBreak / SendDetach when they lifted PEB.BeingDebugged from 0
    ' to 1 so the DbgUiRemoteBreakin thread would actually fire its INT3
    ' (that thread checks BeingDebugged and no-ops if zero, defeating both
    ' Break and Detach when AAD is active).  Cleared by the loop after the
    ' resulting stop is surfaced, right before resuming — target sees the
    ' re-zeroed byte on its very next instruction, AAD stays invisible.
    Private _aadBeingDebuggedLifted As Boolean = False

    Public Sub SetGuardPageReArmRange(baseAddr As IntPtr, endAddrExclusive As IntPtr)
        Threading.Interlocked.Exchange(_reArmBase, baseAddr.ToInt64())
        Threading.Interlocked.Exchange(_reArmEnd, endAddrExclusive.ToInt64())
        Threading.Interlocked.Exchange(_firstFilteredHitLogged, 0)
        Threading.Interlocked.Exchange(_filteredHitCount, 0)
    End Sub

    ' On-demand: re-apply PAGE_GUARD to every committed page in the currently
    ' declared range whose current protection lacks it.  Called by the
    ' Unpacker's "Re-arm range" button after the analyst decides the packer's
    ' decompression pass has quieted down — inline re-arming during the pass
    ' is not possible (would infinite-loop against instruction retry), so
    ' this is the manual catch-up.  Returns the number of pages re-armed.
    Public Function ReArmDeclaredRange() As Integer
        Dim base_ = Threading.Interlocked.Read(_reArmBase)
        Dim end_ = Threading.Interlocked.Read(_reArmEnd)
        If base_ = 0L OrElse end_ = 0L OrElse _hProcess = IntPtr.Zero Then Return 0
        Dim rearmed As Integer = 0
        Dim addr As Long = base_
        Dim mbi As New MEMORY_BASIC_INFORMATION_MIN()
        Dim mbiSize As New IntPtr(Marshal.SizeOf(GetType(MEMORY_BASIC_INFORMATION_MIN)))
        While addr < end_
            If VirtualQueryEx(_hProcess, New IntPtr(addr), mbi, mbiSize) <> mbiSize Then
                addr += &H1000L
                Continue While
            End If
            Dim regionEnd As Long = mbi.BaseAddress.ToInt64() + mbi.RegionSize.ToInt64()
            If mbi.State = MEM_COMMIT_C _
               AndAlso (mbi.Protect And PAGE_NOACCESS_C) = 0UI _
               AndAlso (mbi.Protect And PAGE_GUARD_C) = 0UI Then
                ' Walk this region page by page and re-arm each.
                Dim p As Long = Math.Max(addr, mbi.BaseAddress.ToInt64())
                While p < regionEnd AndAlso p < end_
                    Dim oldProt As UInteger = 0
                    If VirtualProtectEx(_hProcess, New IntPtr(p), New UIntPtr(&H1000UI),
                                          mbi.Protect Or PAGE_GUARD_C, oldProt) Then
                        rearmed += 1
                    End If
                    p += &H1000L
                End While
            End If
            addr = regionEnd
        End While
        Threading.Interlocked.Exchange(_firstFilteredHitLogged, 0)
        Threading.Interlocked.Exchange(_filteredHitCount, 0)
        Return rearmed
    End Function

    Public Sub ClearGuardPageReArmRange()
        Threading.Interlocked.Exchange(_reArmBase, 0L)
        Threading.Interlocked.Exchange(_reArmEnd, 0L)
    End Sub


    ' ── Event / debug-status constants ────────────────────────────────────────

    Private Const EXCEPTION_DEBUG_EVENT As UInteger = 1UI
    Private Const CREATE_THREAD_DEBUG_EVENT As UInteger = 2UI
    Private Const CREATE_PROCESS_DEBUG_EVENT As UInteger = 3UI
    Private Const EXIT_THREAD_DEBUG_EVENT As UInteger = 4UI
    Private Const EXIT_PROCESS_DEBUG_EVENT As UInteger = 5UI
    Private Const LOAD_DLL_DEBUG_EVENT As UInteger = 6UI
    Private Const UNLOAD_DLL_DEBUG_EVENT As UInteger = 7UI
    Private Const OUTPUT_DEBUG_STRING_EVENT As UInteger = 8UI
    Private Const RIP_EVENT As UInteger = 9UI

    Private Const DBG_CONTINUE As UInteger = &H10002UI
    Private Const DBG_EXCEPTION_NOT_HANDLED As UInteger = &H80010001UI

    Private Const PAGE_GUARD_C As UInteger = &H100UI
    Private Const PAGE_NOACCESS_C As UInteger = &H1UI
    Private Const MEM_COMMIT_C As UInteger = &H1000UI

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function VirtualProtectEx(hProcess As IntPtr,
                                              lpAddress As IntPtr,
                                              dwSize As UIntPtr,
                                              flNewProtect As UInteger,
                                              ByRef lpflOldProtect As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function VirtualQueryEx(hProcess As IntPtr,
                                            lpAddress As IntPtr,
                                            ByRef lpBuffer As MEMORY_BASIC_INFORMATION_MIN,
                                            dwLength As IntPtr) As IntPtr
    End Function

    <StructLayout(LayoutKind.Sequential)>
    Private Structure MEMORY_BASIC_INFORMATION_MIN
        Public BaseAddress As IntPtr
        Public AllocationBase As IntPtr
        Public AllocationProtect As UInteger
        Public RegionSize As IntPtr
        Public State As UInteger
        Public Protect As UInteger
        Public Type As UInteger
    End Structure

    Private Const EXCEPTION_BREAKPOINT As UInteger = &H80000003UI
    Private Const EXCEPTION_SINGLE_STEP As UInteger = &H80000004UI
    Private Const EXCEPTION_ACCESS_VIOLATION As UInteger = &HC0000005UI
    ' STATUS_GUARD_PAGE_VIOLATION.  Fires the first time a guard-armed page
    ' is accessed; the OS auto-clears the guard attribute before delivering,
    ' so the correct response on the debugger side is DBG_CONTINUE — passing
    ' NOT_HANDLED here would deliver an uncaught exception to the target
    ' and kill it.  Used by the Unpacker's section-jump OEP watcher, which
    ' arms PAGE_GUARD on every section except the packer's source section
    ' so the first execute outside the stub raises a stop we can classify.
    Private Const EXCEPTION_GUARD_PAGE As UInteger = &H80000001UI
    ' STATUS_WX86_BREAKPOINT.  On a WOW64 (32-bit) process, the 32-bit ntdll
    ' fires its own init breakpoint AFTER the 64-bit one, once the WOW64
    ' subsystem is up and 32-bit code is ready to run.  Passing NOT_HANDLED
    ' here would terminate the target — no SEH catches this.  Treat exactly
    ' like the initial 64-bit attach breakpoint: auto-consume with DBG_CONTINUE.
    Private Const STATUS_WX86_BREAKPOINT As UInteger = &H4000001FUI
    ' STATUS_WX86_SINGLE_STEP.  The 32-bit-side counterpart of SINGLE_STEP,
    ' fired when the trap flag single-steps a 32-bit instruction.  Same
    ' rationale as WX86_BREAKPOINT.
    Private Const STATUS_WX86_SINGLE_STEP As UInteger = &H4000001EUI

    ' Buffer size for the DEBUG_EVENT struct.  The 64-bit variant tops out at
    ' ~184 bytes (CREATE_PROCESS) — 512 is plenty of headroom for future OS
    ' expansions and keeps this off the fast-path re-alloc path.
    Private Const DEBUG_EVENT_BUF_SIZE As Integer = 512

    ' Header offsets inside the DEBUG_EVENT — same on x86 and x64.
    Private Const OFF_EVENT_CODE As Integer = 0
    Private Const OFF_EVENT_PID As Integer = 4
    Private Const OFF_EVENT_TID As Integer = 8
    ' The union starts at offset 12 on x86, offset 16 on x64 (8-byte align
    ' after the three DWORDs).  We're a 64-bit host, so 16.
    Private Const OFF_EVENT_UNION As Integer = 16

    ' ── P/Invoke ──────────────────────────────────────────────────────────────

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function DebugActiveProcess(dwProcessId As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function DebugActiveProcessStop(dwProcessId As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function DebugSetProcessKillOnExit(KillOnExit As Boolean) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function WaitForDebugEventEx(lpDebugEvent As IntPtr, dwMilliseconds As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function ContinueDebugEvent(dwProcessId As UInteger, dwThreadId As UInteger, dwContinueStatus As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function DebugBreakProcess(hProcess As IntPtr) As Boolean
    End Function


    ' Launch-and-debug support.  CreateProcessW with DEBUG_PROCESS |
    ' DEBUG_ONLY_THIS_PROCESS attaches the debugger before the target's first
    ' user-mode instruction runs, so we see LdrpInitializeProcess, every
    ' LOAD_DLL, TLS callbacks, and the entrypoint itself — everything the
    ' attach-to-running path misses.  DEBUG_ONLY_THIS_PROCESS means child
    ' processes the target spawns won't inherit the debugger; without it we'd
    ' end up debugging conhost/whatever and drowning in events.
    Private Const DEBUG_PROCESS As UInteger = &H1UI
    Private Const DEBUG_ONLY_THIS_PROCESS As UInteger = &H2UI
    Private Const CREATE_UNICODE_ENVIRONMENT As UInteger = &H400UI

    <StructLayout(LayoutKind.Sequential, CharSet:=CharSet.Unicode)>
    Private Structure STARTUPINFO_MIN
        Public cb As UInteger
        Public lpReserved As IntPtr
        Public lpDesktop As IntPtr
        Public lpTitle As IntPtr
        Public dwX As UInteger
        Public dwY As UInteger
        Public dwXSize As UInteger
        Public dwYSize As UInteger
        Public dwXCountChars As UInteger
        Public dwYCountChars As UInteger
        Public dwFillAttribute As UInteger
        Public dwFlags As UInteger
        Public wShowWindow As UShort
        Public cbReserved2 As UShort
        Public lpReserved2 As IntPtr
        Public hStdInput As IntPtr
        Public hStdOutput As IntPtr
        Public hStdError As IntPtr
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure PROCESS_INFORMATION_MIN
        Public hProcess As IntPtr
        Public hThread As IntPtr
        Public dwProcessId As UInteger
        Public dwThreadId As UInteger
    End Structure

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Unicode, EntryPoint:="CreateProcessW")>
    Private Shared Function CreateProcessForDebug(lpApplicationName As String,
                                                    lpCommandLine As System.Text.StringBuilder,
                                                    lpProcessAttributes As IntPtr,
                                                    lpThreadAttributes As IntPtr,
                                                    bInheritHandles As Boolean,
                                                    dwCreationFlags As UInteger,
                                                    lpEnvironment As IntPtr,
                                                    lpCurrentDirectory As String,
                                                    ByRef lpStartupInfo As STARTUPINFO_MIN,
                                                    ByRef lpProcessInformation As PROCESS_INFORMATION_MIN) As Boolean
    End Function

    ' Used to recover a loaded DLL / process image's full path from its file
    ' handle when lpImageName in the debug event points at a NULL slot — which
    ' is what happens for most modules in practice.  \\?\ prefix stripped by
    ' the caller before display.
    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Unicode, EntryPoint:="GetFinalPathNameByHandleW")>
    Private Shared Function GetFinalPathNameByHandle(hFile As IntPtr,
                                                      <MarshalAs(UnmanagedType.LPWStr)> lpszFilePath As System.Text.StringBuilder,
                                                      cchFilePath As UInteger,
                                                      dwFlags As UInteger) As UInteger
    End Function

    Private Const PROCESS_ALL_ACCESS As UInteger = &H1F0FFFUI

    ' ── Public types ──────────────────────────────────────────────────────────

    Public Enum SessionState
        Detached
        Attaching
        Running
        Stopped
        ExitedByTarget
        AttachFailed
    End Enum

    Public Enum Command
        [Continue]
        StepInto
        Break
        Detach
    End Enum

    ' Snapshot captured every time the loop halts on an exception so the UI
    ' can render registers, stack, and event info without re-reading remotely.
    Public Class StopSnapshot
        Public Property Tid As UInteger
        Public Property ExceptionCode As UInteger
        Public Property ExceptionAddress As IntPtr
        Public Property FirstChance As Boolean
        Public Property Registers As XExeAndXDll.ThreadRegisters
        ' First-chance breakpoint after attach.  Continue must use DBG_CONTINUE
        ' (not DBG_EXCEPTION_NOT_HANDLED) or the target dies with an unhandled
        ' INT3.  Set by the loop, consumed by CommandContinue.
        Public Property IsAttachBreakpoint As Boolean
    End Class

    ' Fired whenever the session transitions state OR halts on an exception.
    ' Handler receives (state, snapshotOrNothing, oneLineEventDescription).
    ' Snapshot is Nothing for non-Stopped transitions.  Fired from the debug
    ' thread — subscribers must marshal to their own UI thread.
    Public Event StateChanged(state As SessionState, snap As StopSnapshot, message As String)

    ' Fired for every debug event we receive, whether or not we stop.  Used
    ' by the form's event log.  Also fired from the debug thread.
    Public Event EventLogged(message As String)

    ' ── State ─────────────────────────────────────────────────────────────────

    ' PID becomes known post-attach for launch mode (CreateProcess fills it
    ' in) — kept as a settable field internally, exposed read-only publicly.
    Public Property Pid As UInteger
    Public ReadOnly Property State As SessionState = SessionState.Detached

    ' Distinguishes the two ways a session can start.  Launch mode owns the
    ' initial process handle from CreateProcess; attach mode has to OpenProcess.
    Public Enum SessionMode
        AttachToRunning
        Launch
    End Enum

    Public ReadOnly Property Mode As SessionMode
    Private ReadOnly _launchExe As String
    Private ReadOnly _launchArgs As String

    ' Process handle owned by the loop thread — valid while State is
    ' Attaching/Running/Stopped, IntPtr.Zero before Start() and after the
    ' loop exits.  Read-side consumers (UI stack dumps, memory queries at
    ' stop time) use this so they don't have to open a second handle.
    Public ReadOnly Property ProcessHandle As IntPtr
        Get
            Return _hProcess
        End Get
    End Property

    Private _hProcess As IntPtr = IntPtr.Zero
    ' Persistent DbgHelp session used for FormatAddr symbolisation, disasm
    ' call-target lookup, and stack walking.  Opened once _hProcess is set
    ' and closed in the loop's Finally.  Nothing until Start().
    Private _symHandle As IntPtr = IntPtr.Zero
    Private _loopThread As Thread = Nothing
    Private ReadOnly _cmds As New BlockingCollection(Of Command)(New ConcurrentQueue(Of Command)())
    Private _attachBreakpointSeen As Boolean = False
    Private _stopSnapshot As StopSnapshot = Nothing
    ' Base-address → short filename of each loaded module.  Populated from
    ' LOAD_DLL_DEBUG_EVENT (and the initial CREATE_PROCESS), pruned on
    ' UNLOAD_DLL, and used to turn raw exception/start addresses into
    ' "kernel32.dll+0x1234" strings in the event log.
    Private ReadOnly _modules As New SortedDictionary(Of Long, String)()
    ' Software-breakpoint manager.  Instantiated once the loop opens its
    ' process handle; before that the DebuggerForm's BP toolbar buttons
    ' should be disabled.
    Private _bpMgr As BreakpointManager = Nothing
    ' Hardware BP manager — DR0-DR3 based, per-thread.  Nothing until attach.
    Private _hwBpMgr As HardwareBreakpointManager = Nothing
    ' TIDs that hit one of OUR breakpoints on the current stop.  On the
    ' next Continue/StepInto the loop sets TF on each of these threads so
    ' the target single-steps through the original instruction we restored;
    ' the resulting EXCEPTION_SINGLE_STEP is silently consumed by the BP
    ' manager which re-writes the 0xCC.
    Private ReadOnly _pendingBpResume As New HashSet(Of UInteger)()
    ' TIDs that hit an EXECUTE hardware BP on the current stop.  On resume
    ' we set the RF (resume flag) so the CPU doesn't immediately re-trigger
    ' the same DR fault on the very instruction we're about to run.  Data
    ' BPs fire after the access retires (RIP already past the offender) so
    ' they don't need RF.
    Private ReadOnly _pendingHwBpResume As New HashSet(Of UInteger)()

    ' Exposed so DebuggerForm can Set/Clear breakpoints.  Nothing until the
    ' loop has attached and opened its process handle.
    Public ReadOnly Property Breakpoints As BreakpointManager
        Get
            Return _bpMgr
        End Get
    End Property

    Public ReadOnly Property HwBreakpoints As HardwareBreakpointManager
        Get
            Return _hwBpMgr
        End Get
    End Property

    Public Sub New(pid As UInteger)
        Me.Pid = pid
        Me._Mode = SessionMode.AttachToRunning
    End Sub

    ' Launch mode: PID is 0 until CreateProcess fills it in from
    ' PROCESS_INFORMATION during LoopBody.  Callers pass the fully qualified
    ' exe path plus any command-line arguments to append after argv[0].
    Public Sub New(exePath As String, args As String)
        Me.Pid = 0UI
        Me._Mode = SessionMode.Launch
        Me._launchExe = exePath
        Me._launchArgs = If(args, "")
    End Sub

    ' ── Public API (UI thread) ────────────────────────────────────────────────

    Public Sub Start()
        If _loopThread IsNot Nothing Then Return
        _State = SessionState.Attaching
        _loopThread = New Thread(AddressOf LoopBody) With {
            .IsBackground = True,
            .Name = $"DebugSession-{Pid}"
        }
        _loopThread.Start()
    End Sub

    Public Sub SendContinue()
        If Not _cmds.IsAddingCompleted Then _cmds.Add(Command.Continue)
    End Sub

    Public Sub SendStepInto()
        If Not _cmds.IsAddingCompleted Then _cmds.Add(Command.StepInto)
    End Sub

    Public Sub SendDetach()
        If Not _cmds.IsAddingCompleted Then _cmds.Add(Command.Detach)
        ' The loop only checks the command queue while it's handling an
        ' EXCEPTION_DEBUG_EVENT stop.  During a quiet Running period nothing
        ' would ever wake it — the user would have to hit Break themselves
        ' before Detach could take effect.  Inject the break-in here so
        ' Detach is a one-click action from any state.  Harmless if the
        ' loop is already stopped: the injected INT3 just becomes a normal
        ' EXCEPTION_BREAKPOINT that the queued Detach consumes.
        If _hProcess <> IntPtr.Zero Then
            LiftBeingDebuggedForBreakIn()
            DebugBreakProcess(_hProcess)
        End If
    End Sub

    ' Block until the debug loop reaches a terminal state (Detached,
    ' ExitedByTarget, AttachFailed) or the timeout elapses.  Returns True
    ' if the loop actually finished, False on timeout.  Used by MainAppForm
    ' to give queued Detach commands a bounded window to run
    ' DebugActiveProcessStop + close handles before app exit yanks the
    ' background thread out from under them.  Polls state cheaply — the
    ' loop transitions state atomically via property set, and the poll
    ' interval is small enough that a normal Detach completes in one or
    ' two iterations.
    Public Function WaitForDetach(timeoutMs As Integer) As Boolean
        Dim sw = Stopwatch.StartNew()
        Do
            Select Case _State
                Case SessionState.Detached, SessionState.ExitedByTarget, SessionState.AttachFailed
                    ' Also give the loop thread a moment to actually exit its
                    ' Finally block (which is where DebugActiveProcessStop and
                    ' CloseHandle run).  Otherwise we can return True while
                    ' those cleanup calls are mid-flight.
                    If _loopThread IsNot Nothing Then _loopThread.Join(200)
                    Return True
            End Select
            If sw.ElapsedMilliseconds >= timeoutMs Then Return False
            Thread.Sleep(20)
        Loop
    End Function

    ' Break-into-target is asynchronous — this call returns immediately after
    ' DebugBreakProcess injects a remote INT3 thread; the debug loop picks up
    ' the EXCEPTION_BREAKPOINT on its next Wait iteration.
    Public Sub SendBreak()
        If _hProcess = IntPtr.Zero Then Return
        LiftBeingDebuggedForBreakIn()
        DebugBreakProcess(_hProcess)
    End Sub

    ' Temporarily restore PEB.BeingDebugged=1 so the DbgUiRemoteBreakin
    ' thread (spawned by DebugBreakProcess) actually fires its DbgBreakPoint
    ' instead of silently returning.  No-op unless AAD has actually been
    ' armed — otherwise the byte is already 1 and the write is redundant.
    ' Loop re-zeroes after the resulting stop, before resuming target.
    Private Sub LiftBeingDebuggedForBreakIn()
        If Not _aadArmed Then Return
        Try
            AntiAntiDebug.SetBeingDebugged(Me, 1, AddressOf AadLog)
            _aadBeingDebuggedLifted = True
        Catch ex As Exception
            RaiseEvent EventLogged($"[AAD] lift BeingDebugged failed: {ex.Message}")
        End Try
    End Sub

    ' ── Debug loop (dedicated thread) ─────────────────────────────────────────

    Private Sub LoopBody()
        Select Case Mode
            Case SessionMode.AttachToRunning
                ' We open a handle before DebugActiveProcess so DebugBreakProcess
                ' has something to target during a Break-while-Running.
                ' DebugActiveProcess itself doesn't hand us one.
                _hProcess = OpenProcess(PROCESS_ALL_ACCESS, False, Pid)
                If _hProcess = IntPtr.Zero Then
                    _State = SessionState.AttachFailed
                    RaiseEvent StateChanged(_State, Nothing,
                        $"OpenProcess({Pid}) failed: {Marshal.GetLastWin32Error()} — try Run as Administrator.")
                    Return
                End If

                If Not DebugActiveProcess(Pid) Then
                    Dim err = Marshal.GetLastWin32Error()
                    _State = SessionState.AttachFailed
                    CloseHandle(_hProcess)
                    _hProcess = IntPtr.Zero
                    RaiseEvent StateChanged(_State, Nothing,
                        $"DebugActiveProcess({Pid}) failed: {err} — process may already be under a debugger, or access denied.")
                    Return
                End If
                RaiseEvent StateChanged(SessionState.Running, Nothing, $"Attached to PID {Pid}. Waiting for events…")

            Case SessionMode.Launch
                ' CreateProcess needs a WRITABLE command-line buffer (Windows
                ' modifies it in-place while parsing).  Argv[0] must be the
                ' fully-quoted exe path — otherwise a spaces-in-path target
                ' fails with ERROR_FILE_NOT_FOUND on any modern install
                ' whose path contains "Program Files" or similar.
                Dim cmdLine As New System.Text.StringBuilder(1024)
                cmdLine.Append(""""c) : cmdLine.Append(_launchExe) : cmdLine.Append(""""c)
                If Not String.IsNullOrEmpty(_launchArgs) Then
                    cmdLine.Append(" "c) : cmdLine.Append(_launchArgs)
                End If

                Dim si As New STARTUPINFO_MIN() With {.cb = CUInt(Marshal.SizeOf(GetType(STARTUPINFO_MIN)))}
                Dim pi As PROCESS_INFORMATION_MIN = Nothing
                Dim ok = CreateProcessForDebug(
                    Nothing, cmdLine, IntPtr.Zero, IntPtr.Zero,
                    False,
                    DEBUG_PROCESS Or DEBUG_ONLY_THIS_PROCESS,
                    IntPtr.Zero, Nothing,
                    si, pi)
                If Not ok Then
                    Dim err = Marshal.GetLastWin32Error()
                    _State = SessionState.AttachFailed
                    RaiseEvent StateChanged(_State, Nothing,
                        $"CreateProcess('{_launchExe}') failed: {err}")
                    Return
                End If
                ' CreateProcess returns hProcess/hThread that we own — hThread
                ' auto-closes on detach (Windows guarantees it for debuggees),
                ' but we keep hProcess for DebugBreakProcess.  The docs say
                ' the returned handles are NOT the same as the CREATE_PROCESS
                ' debug event's handles, so we close the extra hThread now.
                CloseHandle(pi.hThread)
                _hProcess = pi.hProcess
                Pid = pi.dwProcessId
                RaiseEvent StateChanged(SessionState.Running, Nothing, $"Launched '{IO.Path.GetFileName(_launchExe)}' as PID {Pid}. Waiting for events…")
        End Select

        ' Kill-on-exit defaults to TRUE — flipping it here means Detach won't
        ' murder the target (which is basically always what an analyst wants).
        DebugSetProcessKillOnExit(False)

        ' Pid is known here for both attach and launch modes; publish us in
        ' the global registry so decoupled components (Unpacker's OEP
        ' watcher) can find this session and tweak GuardPageFilter.
        RegisterInGlobalRegistry()

        ' The BP manager needs our process handle for its Read/Write/Protect
        ' calls, so instantiate here rather than at construction.
        _bpMgr = New BreakpointManager(_hProcess)
        ' HW BP manager needs PID (not handle) — its writes go through
        ' Get/SetThreadContext which opens per-thread handles on demand.
        _hwBpMgr = New HardwareBreakpointManager(CInt(Pid))

        ' Open the DbgHelp session now — modules get registered as their
        ' LOAD_DLL events arrive (initial CREATE_PROCESS included).  With
        ' SYMOPT_DEFERRED_LOADS the per-module load is cheap; PDBs are
        ' only fetched when a symbol is actually queried against them.
        _symHandle = SymbolResolver.OpenSymbolSession(_hProcess, AddressOf SymDiagLog)

        _State = SessionState.Running

        Dim buf As IntPtr = Marshal.AllocHGlobal(DEBUG_EVENT_BUF_SIZE)
        Try
            Do
                ' INFINITE — the loop wakes only when the target produces a
                ' debug event OR a remote break-in fires INT3.  A Detach
                ' command from the UI has to funnel through a break-in first
                ' (see SendDetach path below), which is why we always allow
                ' Break to inject even when nominally "Running".
                If Not WaitForDebugEventEx(buf, UInteger.MaxValue) Then
                    Dim err = Marshal.GetLastWin32Error()
                    RaiseEvent EventLogged($"WaitForDebugEventEx failed: {err}")
                    Exit Do
                End If

                Dim code = ReadU32(buf, OFF_EVENT_CODE)
                Dim evtPid = ReadU32(buf, OFF_EVENT_PID)
                Dim evtTid = ReadU32(buf, OFF_EVENT_TID)

                Dim continueStatus As UInteger = DBG_CONTINUE
                Dim exitLoop As Boolean = False

                Select Case code
                    Case CREATE_PROCESS_DEBUG_EVENT
                        ' CREATE_PROCESS_DEBUG_INFO layout at OFF_EVENT_UNION:
                        '   +0  HANDLE hFile        (must be closed by us)
                        '   +8  HANDLE hProcess    (closed automatically on detach)
                        '   +16 HANDLE hThread     (closed automatically on detach)
                        '   +24 LPVOID lpBaseOfImage
                        '   +32 DWORD  dwDebugInfoFileOffset
                        '   +36 DWORD  nDebugInfoSize
                        '   +40 LPVOID lpThreadLocalBase
                        '   +48 LPVOID lpStartAddress
                        '   +56 LPVOID lpImageName
                        '   +64 WORD   fUnicode
                        Dim hFile = Marshal.ReadIntPtr(buf, OFF_EVENT_UNION + 0)
                        Dim baseAddr = Marshal.ReadIntPtr(buf, OFF_EVENT_UNION + 24)
                        Dim startAddr = Marshal.ReadIntPtr(buf, OFF_EVENT_UNION + 48)
                        Dim namePtrPtr = Marshal.ReadIntPtr(buf, OFF_EVENT_UNION + 56)
                        Dim fUnicode = Marshal.ReadInt16(buf, OFF_EVENT_UNION + 64) <> 0
                        Dim name = ResolveImageName(hFile, namePtrPtr, fUnicode)
                        RegisterModule(baseAddr, name)
                        ' Initial thread — register with the HW BP manager so
                        ' it inherits any BPs set later.  Every subsequent
                        ' thread registers via CREATE_THREAD_DEBUG_EVENT.
                        If _hwBpMgr IsNot Nothing Then _hwBpMgr.RegisterThread(evtTid)
                        RaiseEvent EventLogged($"[CREATE_PROCESS] {ShortName(name)}  base=0x{baseAddr.ToInt64():X}  entry={FormatAddr(startAddr)}  tid={evtTid}")
                        If hFile <> IntPtr.Zero Then CloseHandle(hFile)

                    Case CREATE_THREAD_DEBUG_EVENT
                        Dim startAddr = Marshal.ReadIntPtr(buf, OFF_EVENT_UNION + 16)
                        ' Push current DR state onto the newly-created thread so
                        ' every armed hw BP catches it too.  The thread is
                        ' currently suspended by the debug loop (we're between
                        ' Wait and Continue), which is exactly the safe window
                        ' for a Set/GetThreadContext.
                        If _hwBpMgr IsNot Nothing Then _hwBpMgr.RegisterThread(evtTid)
                        RaiseEvent EventLogged($"[CREATE_THREAD] tid={evtTid}  start={FormatAddr(startAddr)}")

                    Case EXIT_THREAD_DEBUG_EVENT
                        Dim exitCode = ReadU32(buf, OFF_EVENT_UNION)
                        If _hwBpMgr IsNot Nothing Then _hwBpMgr.UnregisterThread(evtTid)
                        RaiseEvent EventLogged($"[EXIT_THREAD] tid={evtTid}  exitCode=0x{exitCode:X}")

                    Case LOAD_DLL_DEBUG_EVENT
                        ' LOAD_DLL_DEBUG_INFO layout at OFF_EVENT_UNION:
                        '   +0  HANDLE hFile        (must be closed by us)
                        '   +8  LPVOID lpBaseOfDll
                        '   +16 DWORD  dwDebugInfoFileOffset
                        '   +20 DWORD  nDebugInfoSize
                        '   +24 LPVOID lpImageName
                        '   +32 WORD   fUnicode
                        Dim hFile = Marshal.ReadIntPtr(buf, OFF_EVENT_UNION + 0)
                        Dim baseAddr = Marshal.ReadIntPtr(buf, OFF_EVENT_UNION + 8)
                        Dim namePtrPtr = Marshal.ReadIntPtr(buf, OFF_EVENT_UNION + 24)
                        Dim fUnicode = Marshal.ReadInt16(buf, OFF_EVENT_UNION + 32) <> 0
                        Dim name = ResolveImageName(hFile, namePtrPtr, fUnicode)
                        RegisterModule(baseAddr, name)
                        RaiseEvent EventLogged($"[LOAD_DLL] {ShortName(name)}  base=0x{baseAddr.ToInt64():X}")
                        If hFile <> IntPtr.Zero Then CloseHandle(hFile)

                    Case UNLOAD_DLL_DEBUG_EVENT
                        Dim baseAddr = Marshal.ReadIntPtr(buf, OFF_EVENT_UNION)
                        Dim name As String = Nothing
                        SyncLock _modules
                            _modules.TryGetValue(baseAddr.ToInt64(), name)
                            _modules.Remove(baseAddr.ToInt64())
                        End SyncLock
                        If _symHandle <> IntPtr.Zero Then
                            SymbolResolver.UnloadModule(_symHandle, CULng(baseAddr.ToInt64()))
                        End If
                        RaiseEvent EventLogged($"[UNLOAD_DLL] {If(String.IsNullOrEmpty(name), $"base=0x{baseAddr.ToInt64():X}", ShortName(name))}")

                    Case OUTPUT_DEBUG_STRING_EVENT
                        ' OUTPUT_DEBUG_STRING_INFO layout at OFF_EVENT_UNION:
                        '   IntPtr lpDebugStringData
                        '   WORD   fUnicode
                        '   WORD   nDebugStringLength
                        Dim strPtr = Marshal.ReadIntPtr(buf, OFF_EVENT_UNION)
                        Dim isUnicode = Marshal.ReadInt16(buf, OFF_EVENT_UNION + 8) <> 0
                        Dim strLen = ReadU16(buf, OFF_EVENT_UNION + 10)
                        Dim s As String = ReadRemoteDebugString(strPtr, strLen, isUnicode)
                        RaiseEvent EventLogged($"[ODS] {s}")

                    Case EXIT_PROCESS_DEBUG_EVENT
                        Dim exitCode = ReadU32(buf, OFF_EVENT_UNION)
                        RaiseEvent EventLogged($"[EXIT_PROCESS] pid={evtPid}  exitCode=0x{exitCode:X}")
                        _State = SessionState.ExitedByTarget
                        RaiseEvent StateChanged(_State, Nothing, "Target process exited.")
                        exitLoop = True

                    Case RIP_EVENT
                        Dim rErr = ReadU32(buf, OFF_EVENT_UNION)
                        Dim rType = ReadU32(buf, OFF_EVENT_UNION + 4)
                        RaiseEvent EventLogged($"[RIP] error=0x{rErr:X} type=0x{rType:X}")

                    Case EXCEPTION_DEBUG_EVENT
                        ' EXCEPTION_DEBUG_INFO:
                        '   EXCEPTION_RECORD ExceptionRecord   (152 bytes on x64)
                        '   DWORD            dwFirstChance
                        ' EXCEPTION_RECORD starts with:
                        '   DWORD ExceptionCode
                        '   DWORD ExceptionFlags
                        '   PTR   ExceptionRecord*
                        '   PTR   ExceptionAddress
                        '   DWORD NumberParameters
                        '   ...
                        Dim exCode = ReadU32(buf, OFF_EVENT_UNION + 0)
                        Dim exAddr = Marshal.ReadIntPtr(buf, OFF_EVENT_UNION + 16)
                        Dim firstChance As Boolean = Marshal.ReadInt32(buf, OFF_EVENT_UNION + 152) <> 0

                        ' ── HW BP hit (also SINGLE_STEP) ──────────────────────
                        ' DR-based BPs raise EXCEPTION_SINGLE_STEP with a Bx
                        ' bit set in DR6.  Check this BEFORE the software-BP
                        ' re-arm path, because a software BP's re-arm single-
                        ' step never touches DR6, and skipping this check would
                        ' misroute a real hw-BP hit into the silent re-arm path.
                        ' STATUS_WX86_SINGLE_STEP (0x4000001E) is the WoW64
                        ' counterpart — a 32-bit thread that trap-flag stepped
                        ' inside SysWOW64 code delivers this code, not the
                        ' native SINGLE_STEP; treat both identically or the
                        ' HW-BP hit-report gets misrouted to the "not ours"
                        ' path on wow64 targets.
                        Dim hwHit As HardwareBreakpointManager.HitInfo = Nothing
                        If (exCode = EXCEPTION_SINGLE_STEP OrElse exCode = STATUS_WX86_SINGLE_STEP) _
                           AndAlso _hwBpMgr IsNot Nothing Then
                            hwHit = _hwBpMgr.OnHit(evtTid)
                            If hwHit IsNot Nothing AndAlso hwHit.BpType = HardwareBreakpointManager.HwBpType.Execute Then
                                ' Execute BP: RIP is AT the offending instruction.
                                ' On resume we must set RF to prevent an
                                ' immediate re-fire on the same instruction.
                                _pendingHwBpResume.Add(evtTid)
                            End If
                            ' Data BPs need no RF — RIP is already past the
                            ' access that triggered them.

                            ' Silent-handler path: for BPs armed by tooling that
                            ' wants to inspect state at a hot address without
                            ' surfacing a UI stop (Unpacker's NtProtectVM hook
                            ' is the canonical caller).  Handler returns True
                            ' to suppress the stop; False (or Nothing) falls
                            ' through to normal handling.  RF still gets set
                            ' below so the instruction doesn't re-fire.
                            If hwHit IsNot Nothing AndAlso hwHit.SilentHandler IsNot Nothing Then
                                Dim handled As Boolean = False
                                Try
                                    handled = hwHit.SilentHandler.Invoke(hwHit, _hProcess, evtTid)
                                Catch ex As Exception
                                    RaiseEvent EventLogged($"[HWBP-HANDLER] handler for '{hwHit.Label}' threw: {ex.Message}")
                                End Try
                                If handled Then
                                    If _pendingHwBpResume.Contains(evtTid) Then
                                        XExeAndXDll.SetThreadResumeFlag(evtTid, CInt(Pid))
                                        _pendingHwBpResume.Remove(evtTid)
                                    End If
                                    continueStatus = DBG_CONTINUE
                                    Exit Select
                                End If
                            End If
                        End If

                        ' ── Step-over-BP tail: silent re-arm ─────────────────
                        ' If this thread was just single-stepped past a BP we
                        ' hit, EXCEPTION_SINGLE_STEP is the trap-flag firing.
                        ' The BP manager re-writes the 0xCC and we resume
                        ' without ever telling the UI, so the user doesn't
                        ' see a spurious "stopped" between a Continue and
                        ' the next real event.  Skip this suppression if it
                        ' was actually a hw BP hit (we still want to stop).
                        ' WoW64 32-bit code paths deliver STATUS_WX86_SINGLE_STEP
                        ' instead of native SINGLE_STEP — both are our
                        ' trap-flag firing, so accept either.
                        If hwHit Is Nothing _
                           AndAlso (exCode = EXCEPTION_SINGLE_STEP OrElse exCode = STATUS_WX86_SINGLE_STEP) _
                           AndAlso _bpMgr IsNot Nothing _
                           AndAlso _bpMgr.OnSingleStep(evtTid) Then
                            continueStatus = DBG_CONTINUE
                            Exit Select
                        End If

                        ' ── Filtered guard-page: silent auto-continue ────────
                        ' When GuardPageFilter is SurfaceExecuteOnly (set by
                        ' Unpacker while its OEP watcher is armed), suppress
                        ' read/write guard-page hits entirely — they're the
                        ' packer's decompression loop touching newly-guarded
                        ' pages, thousands per unpack, all uninteresting.
                        ' EXCEPTION_RECORD layout (offset 0x20 from union
                        ' start): ExceptionInformation[0] carries access
                        ' type — 0=read, 1=write, 8=execute.  Only an execute
                        ' hit is a plausible OEP jump, so we keep surfacing
                        ' those and drop the rest.
                        If exCode = EXCEPTION_GUARD_PAGE _
                           AndAlso GuardPageFilter = GuardPageFilterMode.SurfaceExecuteOnly Then
                            Dim accessType As IntPtr = Marshal.ReadIntPtr(buf, OFF_EVENT_UNION + &H20)
                            If accessType.ToInt64() <> 8L Then
                                ' Silent auto-continue.  We intentionally do
                                ' NOT re-arm the page inline: that would loop
                                ' forever (OS clears the guard on delivery,
                                ' we re-set it, target's retry immediately
                                ' faults on the same page, repeat at debug-
                                ' event rate).  Re-arming is exposed as a
                                ' separate `ReArmDeclaredRange` call the
                                ' Unpacker fires on user demand, once the
                                ' packer's decompression pass looks quiet.
                                Threading.Interlocked.Increment(_filteredHitCount)
                                If Threading.Interlocked.CompareExchange(_firstFilteredHitLogged, 1, 0) = 0 Then
                                    Dim accessedAddr As IntPtr = Marshal.ReadIntPtr(buf, OFF_EVENT_UNION + &H28)
                                    Dim typeStr = If(accessType.ToInt64() = 0L, "read", "write")
                                    RaiseEvent EventLogged($"[GUARD-FILTER] first silent {typeStr} @ 0x{accessedAddr.ToInt64():X} — further R/W hits will be quiet")
                                End If
                                continueStatus = DBG_CONTINUE
                                Exit Select
                            End If
                        End If

                        ' ── Step-over-BP head: is this one of our BPs? ───────
                        ' STATUS_WX86_BREAKPOINT (0x4000001F) is what a 32-bit
                        ' thread inside SysWOW64 code delivers when it trips
                        ' our 0xCC (native x64 threads deliver EXCEPTION_
                        ' BREAKPOINT).  Match both, or a WoW64 target's BP
                        ' hit falls through to the "not our BP" path — the
                        ' 0xCC never gets restored, Continue resumes into
                        ' the middle of the patched instruction, and the
                        ' next byte decodes as garbage → AV → target dies.
                        Dim ourBp As BreakpointManager.Breakpoint = Nothing
                        If (exCode = EXCEPTION_BREAKPOINT OrElse exCode = STATUS_WX86_BREAKPOINT) _
                           AndAlso _bpMgr IsNot Nothing Then
                            ourBp = _bpMgr.OnBreakpointHit(exAddr, evtTid)
                            If ourBp IsNot Nothing Then
                                ' Windows already advanced RIP past the 0xCC (INT3 is
                                ' a trap, not a fault), so RIP now points at the byte
                                ' AFTER the INT3.  Roll back so the register/disasm
                                ' view shows the real instruction we're stopped on,
                                ' and so the next execution (via TF single-step) runs
                                ' the restored original byte.
                                XExeAndXDll.AdjustThreadRip(evtTid, CInt(Pid), -1L)
                                ' One-shot BPs auto-clear inside OnBreakpointHit and
                                ' don't need the re-arm dance — the original byte is
                                ' back and stays back.  For persistent BPs the loop
                                ' needs to single-step through the restored insn
                                ' then re-write the 0xCC, which _pendingBpResume
                                ' funnels into the Continue/StepInto path.
                                If Not ourBp.OneShot Then _pendingBpResume.Add(evtTid)
                            End If
                        End If

                        ' ── SW-BP silent-handler path ────────────────────────
                        ' For BPs armed by tooling (AntiAntiDebug's NtQIP /
                        ' NtSetInformationThread hooks are the canonical callers)
                        ' that want to inspect state at a hot address without
                        ' surfacing a UI stop.  Handler returns True to suppress
                        ' the stop entirely; the re-arm cycle still runs — the
                        ' 0xCC is back after TF single-step so subsequent hits
                        ' behave normally.  Handler returning False falls through
                        ' to normal handling and the stop reaches the UI, which
                        ' is the useful failure mode for a broken handler.
                        If ourBp IsNot Nothing AndAlso ourBp.SilentHandler IsNot Nothing Then
                            Dim handled As Boolean = False
                            Try
                                handled = ourBp.SilentHandler.Invoke(ourBp, _hProcess, evtTid)
                            Catch ex As Exception
                                RaiseEvent EventLogged($"[BP-HANDLER] handler for '{ourBp.Label}' threw: {ex.Message}")
                            End Try
                            If handled Then
                                ' Persistent BPs need TF now so the target
                                ' single-steps through the restored instruction
                                ' and OnSingleStep re-writes the 0xCC.  One-shot
                                ' BPs don't (nothing to re-arm), and setting TF
                                ' would waste an extra SINGLE_STEP round-trip.
                                If _pendingBpResume.Contains(evtTid) Then
                                    SetTrapFlag(evtTid)
                                    _pendingBpResume.Remove(evtTid)
                                End If
                                continueStatus = DBG_CONTINUE
                                Exit Select
                            End If
                        End If

                        Dim snap As New StopSnapshot() With {
                            .Tid = evtTid,
                            .ExceptionCode = exCode,
                            .ExceptionAddress = exAddr,
                            .FirstChance = firstChance,
                            .Registers = XExeAndXDll.GetThreadRegisters(evtTid, CInt(Pid), Nothing),
                            .IsAttachBreakpoint = (exCode = EXCEPTION_BREAKPOINT AndAlso Not _attachBreakpointSeen AndAlso ourBp Is Nothing)
                        }
                        If snap.IsAttachBreakpoint Then _attachBreakpointSeen = True

                        ' AAD arm.  Fires on the FIRST stop we see after the
                        ' checkbox is checked — not just the initial attach BP,
                        ' because the user typically toggles AAD after Start()
                        ' has already consumed the attach BP and there'd be no
                        ' further opportunity.  ntdll is guaranteed to be loaded
                        ' by any stop (Windows fires every LOAD_DLL before the
                        ' initial breakpoint), so name resolution is fine.  The
                        ' only cost of arming after target code has already run
                        ' is that PEB.BeingDebugged etc. may have been observed
                        ' by the target once — acceptable given the alternative
                        ' is "you had 200ms to click a checkbox after attach".
                        If AadMode <> AntiAntiDebugMode.Off AndAlso Not _aadArmed Then
                            RaiseEvent EventLogged($"[AAD] arming (mode={AadMode})…")
                            Try
                                _aadInstance = AntiAntiDebug.Arm(Me, AadMode, AddressOf AadLog)
                            Catch ex As Exception
                                RaiseEvent EventLogged($"[AAD] Arm threw: {ex.Message}")
                            End Try
                            _aadArmed = True
                        End If

                        Dim label As String = DescribeException(exCode)
                        Dim bpTag As String = If(ourBp IsNot Nothing, $"  [BP {If(String.IsNullOrEmpty(ourBp.Label), "user", ourBp.Label)}]", "")
                        Dim hwTag As String = ""
                        If hwHit IsNot Nothing Then
                            Dim kindStr As String
                            Select Case hwHit.BpType
                                Case HardwareBreakpointManager.HwBpType.Execute : kindStr = "exec"
                                Case HardwareBreakpointManager.HwBpType.Write : kindStr = "write"
                                Case HardwareBreakpointManager.HwBpType.ReadWrite : kindStr = "r/w"
                                Case Else : kindStr = "?"
                            End Select
                            hwTag = $"  [HW BP#{hwHit.Slot} {kindStr} {If(String.IsNullOrEmpty(hwHit.Label), $"0x{hwHit.Address.ToInt64():X}", hwHit.Label)}]"
                        End If
                        RaiseEvent EventLogged($"[EXCEPTION] {label}{bpTag}{hwTag}  tid={evtTid}  addr={FormatAddr(exAddr)}  {If(firstChance, "first-chance", "second-chance")}")

                        _stopSnapshot = snap
                        _State = SessionState.Stopped
                        Dim stopMsg As String
                        If hwHit IsNot Nothing Then
                            stopMsg = "Stopped on hardware breakpoint."
                        ElseIf ourBp IsNot Nothing Then
                            stopMsg = "Stopped on breakpoint."
                        Else
                            stopMsg = "Stopped on exception."
                        End If
                        RaiseEvent StateChanged(_State, snap, stopMsg)

                        ' Block until UI sends a command.
                        Dim cmd = _cmds.Take()

                        ' Second AAD arm gate — fires when the user turned AAD
                        ' on DURING the current stop (state = Stopped, so the
                        ' dropdown handler skips SendBreak, and the first arm
                        ' gate above already ran with the old AadMode = Off).
                        ' Without this second check, the target resumes with
                        ' _aadArmed still False and if it never stops again
                        ' (fire-and-exit launcher stubs like firefox.exe do
                        ' exactly this), AAD would never engage at all.
                        ' _aadArmed latches so this is a no-op after the
                        ' first successful arm.
                        If AadMode <> AntiAntiDebugMode.Off AndAlso Not _aadArmed Then
                            RaiseEvent EventLogged($"[AAD] arming on resume (mode={AadMode})…")
                            Try
                                _aadInstance = AntiAntiDebug.Arm(Me, AadMode, AddressOf AadLog)
                            Catch ex As Exception
                                RaiseEvent EventLogged($"[AAD] Arm threw: {ex.Message}")
                            End Try
                            _aadArmed = True
                        End If

                        ' Re-zero PEB.BeingDebugged if we lifted it to make
                        ' the break-in fire.  Do it BEFORE ContinueDebugEvent
                        ' so the target sees the AAD-patched value on its
                        ' very next instruction — otherwise a fast anti-debug
                        ' check post-resume would see the transient 1.
                        If _aadBeingDebuggedLifted Then
                            Try
                                AntiAntiDebug.SetBeingDebugged(Me, 0, AddressOf AadLog)
                            Catch ex As Exception
                                RaiseEvent EventLogged($"[AAD] re-zero BeingDebugged failed: {ex.Message}")
                            End Try
                            _aadBeingDebuggedLifted = False
                        End If
                        ' Threads that hit our BPs need TF set on resume so
                        ' the target single-steps through the restored
                        ' instruction, then the BP manager re-arms the 0xCC.
                        ' A hit-BP exception is ALWAYS our doing, so we
                        ' consume it with DBG_CONTINUE regardless of the
                        ' user's chosen command.
                        Dim needsTrapFlag As Boolean = _pendingBpResume.Contains(evtTid)
                        ' Execute hw-BP hit: set RF (resume flag) so the CPU
                        ' skips the DR match on the next instruction — otherwise
                        ' it re-fires immediately on the same address, forever.
                        Dim needsResumeFlag As Boolean = _pendingHwBpResume.Contains(evtTid)

                        ' Which exceptions are OUR doing (must resume with
                        ' DBG_CONTINUE) vs the target's (pass through with
                        ' DBG_EXCEPTION_NOT_HANDLED so the target's SEH runs
                        ' and the exception surfaces normally):
                        '   - The attach/initial breakpoint: ours.
                        '   - A breakpoint the BP manager matched: ours.
                        '   - Any EXCEPTION_SINGLE_STEP: ours — TF was set
                        '     either by an earlier StepInto or by the BP-
                        '     resume dance.  Passing NOT_HANDLED here kills
                        '     the target because SEH treats STATUS_SINGLE_STEP
                        '     as unhandled.  (Anti-debug targets that set TF
                        '     themselves are the one case this misclassifies;
                        '     we accept that for now.)
                        Dim ourException As Boolean = snap.IsAttachBreakpoint OrElse
                                                       ourBp IsNot Nothing OrElse
                                                       hwHit IsNot Nothing OrElse
                                                       exCode = EXCEPTION_SINGLE_STEP OrElse
                                                       exCode = EXCEPTION_GUARD_PAGE OrElse
                                                       exCode = STATUS_WX86_BREAKPOINT OrElse
                                                       exCode = STATUS_WX86_SINGLE_STEP
                        Dim status As UInteger = If(ourException, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED)

                        Select Case cmd
                            Case Command.Continue
                                If needsTrapFlag Then SetTrapFlag(evtTid)
                                If needsResumeFlag Then XExeAndXDll.SetThreadResumeFlag(evtTid, CInt(Pid))
                                continueStatus = status
                                _State = SessionState.Running
                                RaiseEvent StateChanged(_State, Nothing, "Continued.")

                            Case Command.StepInto
                                ' Set trap flag on this thread's context.  Next
                                ' event will be EXCEPTION_SINGLE_STEP after the
                                ' next instruction retires.  If we're also
                                ' resuming a BP, the same TF handles both the
                                ' BP re-arm single-step AND the user's step-
                                ' into (they collapse into one step, and the
                                ' next stop will be after the BP'd instruction
                                ' runs — which is the user's expectation).
                                SetTrapFlag(evtTid)
                                If needsResumeFlag Then XExeAndXDll.SetThreadResumeFlag(evtTid, CInt(Pid))
                                continueStatus = status
                                _State = SessionState.Running
                                RaiseEvent StateChanged(_State, Nothing, "Step-into armed.")

                            Case Command.Detach
                                If needsTrapFlag Then SetTrapFlag(evtTid)
                                If needsResumeFlag Then XExeAndXDll.SetThreadResumeFlag(evtTid, CInt(Pid))
                                continueStatus = status
                                ContinueDebugEvent(evtPid, evtTid, continueStatus)
                                exitLoop = True

                            Case Command.Break
                                ' No-op — we're already stopped.  Just Continue.
                                If needsTrapFlag Then SetTrapFlag(evtTid)
                                If needsResumeFlag Then XExeAndXDll.SetThreadResumeFlag(evtTid, CInt(Pid))
                                continueStatus = status
                                _State = SessionState.Running
                                RaiseEvent StateChanged(_State, Nothing, "Already stopped — continuing.")
                        End Select
                        _pendingBpResume.Remove(evtTid)
                        _pendingHwBpResume.Remove(evtTid)
                End Select

                If exitLoop Then Exit Do
                ContinueDebugEvent(evtPid, evtTid, continueStatus)
            Loop
        Finally
            ' Clear every BP before releasing the debug handle.  A detached
            ' target with leftover 0xCC bytes hits EXCEPTION_BREAKPOINT with
            ' no debugger to consume it → unhandled INT3 → process dies.
            ' Same story for DR-armed threads: STATUS_SINGLE_STEP is fatal
            ' when nothing catches it.  Both writes go through _hProcess and
            ' per-thread handles that are still valid here (we haven't
            ' closed them yet).  If the loop exited via EXIT_PROCESS the
            ' target's memory is already gone — WriteProcessMemory /
            ' SetThreadContext return failure, which we swallow rather than
            ' surface, since there's nothing to clean up in that case.
            Try
                If _bpMgr IsNot Nothing Then
                    For Each bp In _bpMgr.Breakpoints.ToList()
                        _bpMgr.Clear(bp.Address)
                    Next
                End If
                If _hwBpMgr IsNot Nothing Then _hwBpMgr.ClearAll()
            Catch
            End Try
            ' Revert AAD's inline stub patches (FullPatch mode) — leaving the
            ' target's ntdll with a permanent hide-from-debugger neutraliser
            ' would silently distort later analysis on the same process, and
            ' leak the trampoline allocation.  BP-mode subsystems are cleaned
            ' up by the BP loop above; PEB patches are per-target-lifetime
            ' and don't need explicit reversion (target is either exiting or
            ' being detached with them still in place, which is correct).
            Try
                If _aadInstance IsNot Nothing Then _aadInstance.Deinit()
            Catch
            End Try
            _aadInstance = Nothing
            Marshal.FreeHGlobal(buf)
            DeregisterFromGlobalRegistry()
        End Try

        ' Detach path: DebugActiveProcessStop tells Windows "we're leaving,
        ' don't kill the process on our thread exit."  KillOnExit=FALSE
        ' earlier is the belt; this is the suspenders.
        If _State <> SessionState.ExitedByTarget Then
            DebugActiveProcessStop(Pid)
            _State = SessionState.Detached
            RaiseEvent StateChanged(_State, Nothing, "Detached.")
        End If

        If _symHandle <> IntPtr.Zero Then
            SymbolResolver.CloseSymbolSession(_symHandle)
            _symHandle = IntPtr.Zero
        End If

        If _hProcess <> IntPtr.Zero Then
            CloseHandle(_hProcess)
            _hProcess = IntPtr.Zero
        End If

        _cmds.CompleteAdding()
    End Sub

    ' ── Helpers ───────────────────────────────────────────────────────────────

    Private Function ReadRemoteDebugString(strPtr As IntPtr, lenIncludingNul As UShort, isUnicode As Boolean) As String
        If strPtr = IntPtr.Zero OrElse lenIncludingNul = 0 OrElse _hProcess = IntPtr.Zero Then Return ""
        Try
            Dim byteCount As Integer = If(isUnicode, lenIncludingNul * 2, CInt(lenIncludingNul))
            If byteCount > 8192 Then byteCount = 8192   ' cap sanity
            Dim bytes = XExeAndXDll.ReadRemoteBytes(_hProcess, strPtr, byteCount, Nothing)
            If bytes Is Nothing OrElse bytes.Length = 0 Then Return "(unreadable)"
            Dim s As String = If(isUnicode,
                System.Text.Encoding.Unicode.GetString(bytes),
                System.Text.Encoding.Default.GetString(bytes))
            ' Cut at the first embedded NUL, not just trailing ones.
            ' wil (Windows Implementation Library, used across shell/
            ' OLEAUT32/shlwapi) emits its LogHr/ReturnHr traces as a
            ' single OutputDebugStringW whose buffer is
            '   "<human-readable message>\r\n\0<raw wil::FailureInfo blob>"
            ' with nDebugStringLength covering the whole thing.  The
            ' trailing binary is meant for a debugger-side capture tool;
            ' TrimEnd(ChrW(0)) leaves it in place because the NUL is in
            ' the middle, so it decodes as garbage wide chars (mostly
            ' 0x7FFxxxxx-shaped pointers off the stack).  Standard C-
            ' string semantics — stop at the first NUL — drops the blob
            ' cleanly and doesn't affect plain OutputDebugString callers.
            Dim nulIdx As Integer = s.IndexOf(ChrW(0))
            If nulIdx >= 0 Then s = s.Substring(0, nulIdx)
            Return s.Trim()
        Catch ex As Exception
            Return $"(read error: {ex.Message})"
        End Try
    End Function

    ' Sets EFlags/RFlags bit 8 (TF, trap flag) on the specified thread so the
    ' next instruction produces EXCEPTION_SINGLE_STEP.  Reuses XExeAndXDll's
    ' get/set-context wrappers rather than re-doing the CONTEXT marshal here.
    Private Sub SetTrapFlag(tid As UInteger)
        XExeAndXDll.SetThreadTrapFlag(tid, CInt(Pid))
    End Sub

    ' Marshal.ReadInt32 returns a signed Int32; casting straight to UInteger
    ' throws OverflowException whenever the top bit is set (all NTSTATUS
    ' error codes like 0x80000003, 0xC0000005, plus half the exit codes).
    ' Widen through Long via bitwise mask first, then narrow to UInteger.
    Private Shared Function ReadU32(p As IntPtr, offset As Integer) As UInteger
        Return CUInt(Marshal.ReadInt32(p, offset) And &HFFFFFFFFL)
    End Function

    Private Shared Function ReadU16(p As IntPtr, offset As Integer) As UShort
        Return CUShort(Marshal.ReadInt16(p, offset) And &HFFFF)
    End Function

    ' Turns the (hFile, lpImageName**, fUnicode) triple from LOAD_DLL /
    ' CREATE_PROCESS into a full path.  lpImageName is a pointer *to a
    ' pointer* in target memory — the inner pointer is often NULL, so the
    ' documented fallback is GetFinalPathNameByHandle(hFile).
    Private Function ResolveImageName(hFile As IntPtr, lpImageNamePtr As IntPtr, fUnicode As Boolean) As String
        ' Primary path: GetFinalPathNameByHandle on the debug event's hFile.
        ' Windows always returns a full absolute path here (with optional
        ' \\?\ prefix we strip).  Previously we tried the target's own
        ' lpImageName pointer first as a "fast path" — but the Windows
        ' loader stores just the base filename ("ntdll.dll") in the PEB
        ' for the initial modules, not a full path, so caching that as
        ' the module's location broke every downstream consumer that
        ' tries to open the file (PeInspector.ParsePe, SymbolResolver).
        If hFile <> IntPtr.Zero Then
            Dim sb As New System.Text.StringBuilder(1024)
            Dim n As UInteger = GetFinalPathNameByHandle(hFile, sb, 1024UI, 0UI)
            If n > 0 Then
                Dim raw = sb.ToString()
                If raw.StartsWith("\\?\", StringComparison.Ordinal) Then raw = raw.Substring(4)
                Return raw
            End If
        End If

        ' Fallback: the target's lpImageName pointer.  This may still be
        ' just a bare filename, but it's better than an empty string when
        ' the hFile path fails outright.
        If lpImageNamePtr <> IntPtr.Zero AndAlso _hProcess <> IntPtr.Zero Then
            Try
                Dim innerBytes = XExeAndXDll.ReadRemoteBytes(_hProcess, lpImageNamePtr, 8, Nothing)
                If innerBytes IsNot Nothing AndAlso innerBytes.Length = 8 Then
                    Dim inner As IntPtr = New IntPtr(BitConverter.ToInt64(innerBytes, 0))
                    If inner <> IntPtr.Zero Then
                        Dim nameBytes = XExeAndXDll.ReadRemoteBytes(_hProcess, inner, 520, Nothing)
                        If nameBytes IsNot Nothing Then
                            Dim s As String = If(fUnicode,
                                System.Text.Encoding.Unicode.GetString(nameBytes),
                                System.Text.Encoding.Default.GetString(nameBytes))
                            s = s.Split(ChrW(0))(0)
                            If Not String.IsNullOrWhiteSpace(s) Then Return s
                        End If
                    End If
                End If
            Catch
            End Try
        End If

        Return ""
    End Function

    ' System DLLs that show up on virtually every process's stack.  Pre-fetching
    ' their PDBs on load turns the "first stop after attach" pause into
    ' bandwidth already spent while the target is still running.  Kept short
    ' on purpose — anything not on this list stays lazy so we don't burn the
    ' user's bandwidth on modules they'll never symbolise.
    Private Shared ReadOnly _prewarmPriority As String() = {
        "ntdll.dll", "kernel32.dll", "kernelbase.dll", "KernelBase.dll",
        "ucrtbase.dll", "user32.dll", "msvcrt.dll", "combase.dll", "rpcrt4.dll"
    }

    Private Sub RegisterModule(baseAddr As IntPtr, fullPath As String)
        If baseAddr = IntPtr.Zero Then Return
        SyncLock _modules
            _modules(baseAddr.ToInt64()) = If(fullPath, "")
        End SyncLock
        ' DbgHelp registration goes to a background Task, NOT the debug loop
        ' thread.  Reason: LoadModule and PrewarmModule share DbgHelp's
        ' single-threaded lock (_dbgHelpLock), and PrewarmModule holds it
        ' for the entire synchronous PDB fetch — which can be seconds-to-
        ' tens-of-seconds on a cold cache.  Doing LoadModule inline here
        ' would freeze the debug loop for that whole window: every
        ' subsequent LOAD_DLL / CREATE_THREAD / CREATE_PROCESS event stalls,
        ' the target's DLL loader eats OS-level timeouts, and nothing
        ' progresses in the UI.  Deferring to Task.Run means the loop is
        ' back to processing events immediately; symbol queries against
        ' the module get their answers as soon as the registration Task
        ' completes.  Priority modules skip the LoadModule step entirely
        ' since PrewarmModule already does SymLoadModuleExW as part of its
        ' fetch-with-real-loads dance.
        If _symHandle <> IntPtr.Zero AndAlso Not String.IsNullOrEmpty(fullPath) Then
            Dim capturedBase As ULong = CULng(baseAddr.ToInt64())
            Dim capturedHandle As IntPtr = _symHandle
            Dim capturedPath As String = fullPath
            Dim capturedLog As Action(Of String) = AddressOf SymDiagLog

            Dim shortName = IO.Path.GetFileName(fullPath)
            Dim isPriority As Boolean = Array.IndexOf(_prewarmPriority, shortName) >= 0 _
                OrElse _prewarmPriority.Any(Function(p) String.Equals(p, shortName, StringComparison.OrdinalIgnoreCase))

            If isPriority Then
                Task.Run(Sub() SymbolResolver.PrewarmModule(capturedHandle, capturedBase, capturedPath, capturedLog))
            Else
                Task.Run(Sub() SymbolResolver.LoadModule(capturedHandle, capturedPath, capturedBase,
                                                          debugAction:=capturedLog))
            End If
        End If
    End Sub

    ' Returns the short filename portion of a full image path — "kernel32.dll"
    ' from "C:\Windows\System32\kernel32.dll".  Falls back to the raw string
    ' when there's no separator, which is what happens if we couldn't
    ' resolve the name at all (returns "" → we display "?").
    Private Shared Function ShortName(fullPath As String) As String
        If String.IsNullOrEmpty(fullPath) Then Return "?"
        Try
            Dim n = IO.Path.GetFileName(fullPath)
            Return If(String.IsNullOrEmpty(n), fullPath, n)
        Catch
            Return fullPath
        End Try
    End Function

    ' Public alias for the internal address formatter so external consumers
    ' (DebuggerForm's thread list) can present addresses in the same
    ' "module.dll+0x1234" style as the event log.
    Public Function FormatAddress(addr As IntPtr) As String
        Return FormatAddr(addr)
    End Function

    Public Class LoadedModuleInfo
        Public Property BaseAddress As IntPtr
        Public Property FullPath As String = ""
        Public ReadOnly Property ShortName As String
            Get
                If String.IsNullOrEmpty(FullPath) Then Return ""
                Return IO.Path.GetFileName(FullPath)
            End Get
        End Property
    End Class

    ' Snapshot of every currently-loaded module, sorted by base address.
    ' Populated from LOAD_DLL_DEBUG_EVENT / UNLOAD_DLL_DEBUG_EVENT — the same
    ' _modules dictionary the address-resolvers walk.  Copies out under the
    ' lock so callers can iterate without racing the debug loop.
    Public Function GetLoadedModules() As List(Of LoadedModuleInfo)
        Dim result As New List(Of LoadedModuleInfo)()
        SyncLock _modules
            For Each kvp In _modules
                result.Add(New LoadedModuleInfo With {
                    .BaseAddress = New IntPtr(kvp.Key),
                    .FullPath = If(kvp.Value, "")
                })
            Next
        End SyncLock
        Return result
    End Function

    ' Returns the start VA of the function containing addr, or 0 if no
    ' symbol resolves.  Uses SymFromAddr under the shared _symHandle so
    ' callers (DebuggerForm's disasm anchor logic) can decode from the
    ' function prologue instead of starting mid-body.  The 1 MB
    ' displacement cap filters out section-scope "catch-all" pseudo-symbols
    ' that would anchor decode absurdly far above the real function.
    Public Function TryResolveContainingFunctionStart(addr As IntPtr) As ULong
        If _symHandle = IntPtr.Zero Then Return 0UL
        Dim v As ULong = CULng(addr.ToInt64())
        If v = 0UL Then Return 0UL
        Dim name As String = Nothing
        Dim disp As ULong = 0UL
        Dim modBase As ULong = 0UL
        ' Bounded dbghelp lock wait — this feeds the disasm anchor on the
        ' stop-handler path; if prewarm is holding the lock the caller
        ' already handles 0 (decode starts at the raw address instead of
        ' the function start).  150 ms matches the FormatAddr budget.
        If Not SymbolResolver.SymbolizeAddress(_symHandle, v, name, disp, modBase,
                                               lockTimeoutMs:=150) Then Return 0UL
        If String.IsNullOrEmpty(name) Then Return 0UL
        If disp > &H100000UL Then Return 0UL
        Return v - disp
    End Function

    ' Finds which loaded module contains addr and returns its base + on-disk
    ' path so callers (DebuggerForm's disassembly resolver) can load the
    ' matching PE and get exports/imports for symbolic display.  Uses the
    ' same "largest base ≤ addr, within 256 MB" heuristic as FormatAddr.
    Public Function TryResolveModuleForAddress(addr As IntPtr,
                                                 ByRef base As IntPtr,
                                                 ByRef fullPath As String) As Boolean
        Dim v = addr.ToInt64()
        SyncLock _modules
            Dim bestBase As Long = 0
            Dim bestPath As String = Nothing
            For Each kvp In _modules
                If kvp.Key <= v AndAlso (v - kvp.Key) < &H10000000L Then
                    If kvp.Key > bestBase Then
                        bestBase = kvp.Key
                        bestPath = kvp.Value
                    End If
                End If
            Next
            If bestPath IsNot Nothing Then
                base = New IntPtr(bestBase)
                fullPath = bestPath
                Return True
            End If
        End SyncLock
        Return False
    End Function

    ' Path-suffix module lookup — case-insensitive endsWith match against the
    ' full on-disk paths cached in _modules.  Needed by AntiAntiDebug to
    ' distinguish "the SysWOW64 ntdll.dll" from "the native ntdll.dll" in
    ' a WoW64 target's module map (both entries have the same short name
    ' 'ntdll.dll', so the by-short-name resolver picks nondeterministically).
    ' Caller typically passes "\syswow64\ntdll.dll" or "\system32\ntdll.dll".
    Public Function TryResolveModuleByPathSuffix(pathSuffix As String,
                                                   ByRef baseAddr As IntPtr,
                                                   ByRef fullPath As String) As Boolean
        If String.IsNullOrEmpty(pathSuffix) Then Return False
        Dim needle = pathSuffix.ToLowerInvariant()
        SyncLock _modules
            For Each kvp In _modules
                Dim p = If(kvp.Value, "").ToLowerInvariant()
                If p.EndsWith(needle) Then
                    baseAddr = New IntPtr(kvp.Key)
                    fullPath = kvp.Value
                    Return True
                End If
            Next
        End SyncLock
        Return False
    End Function

    ' Turns a user-typed breakpoint target string into an absolute address.
    ' Three accepted formats:
    '   0x7FFB3A9C1C0A         raw absolute address (0x optional)
    '   ntdll!NtCreateFile     module short-name + "!" + exported symbol
    '   kernel32+0x1234        module short-name + "+" + hex offset
    ' On success sets addr + a friendly label describing what was matched,
    ' and returns "".  On failure returns an error string suitable for the
    ' UI to show verbatim.
    Public Function ResolveBreakpointTarget(input As String,
                                              ByRef addr As IntPtr,
                                              ByRef label As String) As String
        addr = IntPtr.Zero
        label = ""
        If String.IsNullOrWhiteSpace(input) Then Return "empty input"
        Dim s = input.Trim()

        ' module!export
        Dim bangIdx = s.IndexOf("!"c)
        If bangIdx > 0 Then
            Dim modName = s.Substring(0, bangIdx).Trim()
            Dim symName = s.Substring(bangIdx + 1).Trim()
            If String.IsNullOrEmpty(symName) Then Return "empty symbol after '!'"
            Dim baseAddr As IntPtr = IntPtr.Zero
            Dim fullPath As String = Nothing
            If Not TryResolveModuleByName(modName, baseAddr, fullPath) Then
                Return $"module '{modName}' not loaded in target"
            End If
            Dim rva As ULong = 0UL
            If Not SymbolResolver.LookupSymbolRva(fullPath, symName, rva, Nothing) Then
                Return $"symbol '{symName}' not found in {modName}"
            End If
            addr = New IntPtr(baseAddr.ToInt64() + CLng(rva))
            label = $"{modName}!{symName}"
            Return ""
        End If

        ' module+0xoffset
        Dim plusIdx = s.IndexOf("+"c)
        If plusIdx > 0 Then
            Dim modName = s.Substring(0, plusIdx).Trim()
            Dim offsetStr = s.Substring(plusIdx + 1).Trim()
            If offsetStr.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then offsetStr = offsetStr.Substring(2)
            Dim offset As ULong = 0UL
            If Not ULong.TryParse(offsetStr, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, offset) Then
                Return $"offset '{s.Substring(plusIdx + 1)}' is not valid hex"
            End If
            Dim baseAddr As IntPtr = IntPtr.Zero
            Dim fullPath As String = Nothing
            If Not TryResolveModuleByName(modName, baseAddr, fullPath) Then
                Return $"module '{modName}' not loaded in target"
            End If
            addr = New IntPtr(baseAddr.ToInt64() + CLng(offset))
            label = $"{modName}+0x{offset:X}"
            Return ""
        End If

        ' Raw absolute address, hex.
        Dim raw = s
        If raw.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then raw = raw.Substring(2)
        Dim abs As ULong = 0UL
        If Not ULong.TryParse(raw, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, abs) Then
            Return $"'{s}' is not a hex address, module!symbol, or module+offset"
        End If
        addr = New IntPtr(CLng(abs))
        label = FormatAddress(addr)
        Return ""
    End Function

    ' Looks up a module by short filename ("ntdll", "kernel32.dll" — case
    ' insensitive, optional .dll suffix).  Returns the base address and
    ' the full path we cached at LOAD_DLL time.
    Private Function TryResolveModuleByName(shortName As String,
                                             ByRef baseAddr As IntPtr,
                                             ByRef fullPath As String) As Boolean
        Dim needle = shortName.Trim().ToLowerInvariant()
        Dim withDll = If(needle.EndsWith(".dll"), needle, needle & ".dll")
        SyncLock _modules
            For Each kvp In _modules
                Dim shortOf = IO.Path.GetFileName(If(kvp.Value, "")).ToLowerInvariant()
                If shortOf = needle OrElse shortOf = withDll Then
                    baseAddr = New IntPtr(kvp.Key)
                    fullPath = kvp.Value
                    Return True
                End If
            Next
        End SyncLock
        Return False
    End Function

    ' Looks the address up in the loaded-module map and formats as
    ' "module.dll+0x1234".  A hit requires the address to sit within 256 MB
    ' of the module base — that's a rough cap that covers every real-world
    ' image without misattributing wildly unrelated heap addresses to the
    ' last-loaded module.
    Private Function FormatAddr(addr As IntPtr) As String
        Dim v = addr.ToInt64()

        ' Prefer DbgHelp: "ntdll!NtWaitForSingleObject+0x14" when a PDB is
        ' available for the module RIP landed in.  Falls through to the
        ' plain "module.dll+0xOFFSET" form when the symbol can't be resolved
        ' (no PDB, symbol stripped from public PDB, address is not in any
        ' known module).
        If _symHandle <> IntPtr.Zero AndAlso v <> 0 Then
            Dim symName As String = Nothing
            Dim disp As ULong = 0UL
            Dim modBase As ULong = 0UL
            ' 150 ms is deep into warm-cache steady-state (SymFromAddr on
            ' an already-loaded module returns in ~0.1-2 ms) with enough
            ' headroom for an opportunistic cold-module SymLoadModuleEx
            ' on local disk (~100-500 ms for a small-to-medium PDB).  If
            ' we can't get the dbghelp lock inside that window the prewarm
            ' thread is parsing a fat PDB (combase etc.) and the fallback
            ' below (module+offset from _modules) is good enough to not
            ' freeze the stop-handler for 20+ seconds.
            If SymbolResolver.SymbolizeAddress(_symHandle, CULng(v), symName, disp, modBase,
                                               lockTimeoutMs:=150) _
               AndAlso Not String.IsNullOrEmpty(symName) Then
                Dim modShort = SymbolResolver.GetModuleShortName(_symHandle, modBase,
                                                                  lockTimeoutMs:=150)
                Dim modPart = If(String.IsNullOrEmpty(modShort), "", modShort & "!")
                If disp = 0UL Then
                    Return $"{modPart}{symName}"
                Else
                    Return $"{modPart}{symName}+0x{disp:X}"
                End If
            End If
        End If

        SyncLock _modules
            Dim bestBase As Long = 0
            Dim bestName As String = Nothing
            For Each kvp In _modules
                If kvp.Key <= v AndAlso (v - kvp.Key) < &H10000000L Then
                    If kvp.Key > bestBase Then
                        bestBase = kvp.Key
                        bestName = kvp.Value
                    End If
                End If
            Next
            If bestName IsNot Nothing Then
                Return $"{ShortName(bestName)}+0x{(v - bestBase):X}"
            End If
        End SyncLock
        Return $"0x{v:X}"
    End Function

    ' Route SymbolResolver diagnostics (path config, prewarm results, PDB
    ' load failures) into the debugger's event log so the user can see
    ' immediately whether symbol loading is actually working.
    Private Sub SymDiagLog(msg As String)
        RaiseEvent EventLogged("[SYM] " & msg)
    End Sub

    ' AntiAntiDebug's own log sink.  AAD's Log() already prepends "[AAD] ",
    ' so we just forward the message verbatim — separate from SymDiagLog so
    ' AAD lines aren't misprefixed as symbol-resolver diagnostics.
    Private Sub AadLog(msg As String)
        RaiseEvent EventLogged(msg)
    End Sub

    ' Public: symbolise an arbitrary address into a display label using this
    ' session's DbgHelp handle.  Used by DebuggerForm's disassembly to rewrite
    ' bare hex call/jmp targets ("call 0x7FFB..." → "call ntdll!Rtl…").
    ' Returns "" when no symbol match is found so the caller can leave the
    ' original operand text alone.
    Public Function TrySymbolize(addr As IntPtr,
                                   Optional lockTimeoutMs As Integer = Threading.Timeout.Infinite) As String
        If _symHandle = IntPtr.Zero OrElse addr = IntPtr.Zero Then Return ""
        Dim v As ULong = CULng(addr.ToInt64())
        Dim symName As String = Nothing
        Dim disp As ULong = 0UL
        Dim modBase As ULong = 0UL
        If Not SymbolResolver.SymbolizeAddress(_symHandle, v, symName, disp, modBase,
                                               lockTimeoutMs:=lockTimeoutMs) Then Return ""
        If String.IsNullOrEmpty(symName) Then Return ""
        Dim modShort = SymbolResolver.GetModuleShortName(_symHandle, modBase,
                                                          lockTimeoutMs:=lockTimeoutMs)
        Dim modPart = If(String.IsNullOrEmpty(modShort), "", modShort & "!")
        Return If(disp = 0UL, $"{modPart}{symName}", $"{modPart}{symName}+0x{disp:X}")
    End Function

    ' Public: walk the given thread's call stack.  Handles both native x64
    ' and WoW64 (32-bit) targets — the arch is detected once per call from
    ' the target's PEB via IsRemoteProcess32Bit so callers don't have to
    ' track bitness themselves.  Safe to call while the debug session is
    ' stopped — threads are already suspended by the loop, the walker's
    ' additional Suspend/Resume is a defensive no-op in that state.
    Public Function WalkThreadStack(threadId As UInteger,
                                     Optional maxFrames As Integer = 64,
                                     Optional lockTimeoutMs As Integer = Threading.Timeout.Infinite) As List(Of SymbolResolver.StackFrameInfo)
        If _symHandle = IntPtr.Zero OrElse _hProcess = IntPtr.Zero Then Return New List(Of SymbolResolver.StackFrameInfo)()
        Dim is32 As Boolean = False
        Try
            is32 = XExeAndXDll.IsRemoteProcess32Bit(CInt(Pid))
        Catch
        End Try
        Dim frames = SymbolResolver.WalkThreadStack(_symHandle, _hProcess, threadId, maxFrames,
                                                     AddressOf SymDiagLog, is32,
                                                     resolveSymbols:=True,
                                                     lockTimeoutMs:=lockTimeoutMs)

        ' Fallback: DbgHelp occasionally loses track of specific modules
        ' (observed with tightly-packed system stubs like davclnt.dll in the
        ' 0x7FFF13Dxxxxx cluster — SymLoadModuleEx succeeds, verification
        ' immediately after also succeeds, but a later SymGetModuleBase64
        ' returns 0).  We already know every registered module in _modules;
        ' backfill ModuleShortName / ModuleBase from there for any frame
        ' that DbgHelp couldn't attribute to a module.
        For Each f In frames
            If Not String.IsNullOrEmpty(f.ModuleShortName) Then Continue For
            ' Byte-level reinterpret rather than CLng() so a frame PC with the
            ' high bit set (corrupted stack, kernel-side stub) doesn't throw
            ' OverflowException — such addresses simply won't match any
            ' module in _modules (all user-mode bases are positive Long) and
            ' will render as raw hex in the UI.
            Dim v As Long = BitConverter.ToInt64(BitConverter.GetBytes(f.AddrPc), 0)
            SyncLock _modules
                Dim bestBase As Long = 0
                Dim bestName As String = Nothing
                For Each kvp In _modules
                    If kvp.Key <= v AndAlso (v - kvp.Key) < &H10000000L Then
                        If kvp.Key > bestBase Then
                            bestBase = kvp.Key
                            bestName = kvp.Value
                        End If
                    End If
                Next
                If bestName IsNot Nothing Then
                    f.ModuleBase = CULng(bestBase)
                    f.ModuleShortName = ShortName(bestName)
                End If
            End SyncLock
        Next

        Return frames
    End Function

    Private Shared Function DescribeException(code As UInteger) As String
        Select Case code
            Case EXCEPTION_BREAKPOINT : Return "EXCEPTION_BREAKPOINT"
            Case EXCEPTION_SINGLE_STEP : Return "EXCEPTION_SINGLE_STEP"
            Case EXCEPTION_ACCESS_VIOLATION : Return "EXCEPTION_ACCESS_VIOLATION"
            Case &HC000001DUI : Return "EXCEPTION_ILLEGAL_INSTRUCTION"
            Case &HC0000094UI : Return "EXCEPTION_INT_DIVIDE_BY_ZERO"
            Case &HC00000FDUI : Return "EXCEPTION_STACK_OVERFLOW"
            Case &HC0000135UI : Return "STATUS_DLL_NOT_FOUND"
            Case &HE06D7363UI : Return "C++ EH exception (msvcrt)"
            Case &H406D1388UI : Return "SetThreadName (Visual Studio marker)"
            Case Else : Return $"0x{code:X8}"
        End Select
    End Function

End Class
