Imports System.Runtime.InteropServices

' Attach-time neutraliser for the common user-mode anti-debug checks.
' Three subsystems, each independent — a failure in one still applies the
' others.  All hooks go through the software BreakpointManager (SilentHandler
' pattern) so the 4 DR slots stay entirely available for the user and for
' the Unpacker's data-write watches.
'
'   1) PEB patch
'      One-shot write to zero BeingDebugged, NtGlobalFlag, and the
'      process-heap Flags / ForceFlags.  Defeats IsDebuggerPresent + inline
'      fs:[30h]+2 / gs:[60h]+2 checks + the "heap flags look like a debug
'      launch" sniff.  Runs at the first attach breakpoint, before the
'      target executes a single instruction of its own code.
'
'   2) NtSetInformationThread(ThreadHideFromDebugger) rewrite
'      Highest-priority hook — a target that goes hidden stops sending
'      debug events entirely, and every other AAD subsystem becomes moot.
'      We arm an INT3 at ntdll!NtSetInformationThread; the silent handler
'      inspects RDX (the ThreadInformationClass arg) and, if it's 0x11
'      (ThreadHideFromDebugger), rewrites RDX to 0x00 (ThreadBasicInformation).
'      The syscall then no-ops from the target's perspective and events keep
'      flowing.
'
'   3) NtQueryInformationProcess(ProcessDebugPort/Handle/Flags) filter
'      INT3 at ntdll!NtQueryInformationProcess.  Silent entry-handler checks
'      RDX (ProcessInformationClass); if it's one of the debug-probe classes,
'      it grabs the caller's return address from [rsp] and plants a one-shot
'      INT3 there.  When the syscall returns to the caller, the one-shot fires
'      and the exit-handler rewrites the output buffer to look like a
'      not-debugged answer (0 for port/handle, 1 for flags).  Defeats
'      CheckRemoteDebuggerPresent and every hand-rolled NtQIP debugger sniff.
'
' Scope: x64 targets only for the syscall filters — the WoW64 stdcall
' equivalents pass args on the stack, and the ntdll entrypoint is a
' different address inside SysWOW64\ntdll.dll.  PEB patching handles both
' bitnesses (WoW64 targets have BOTH a 64-bit and a 32-bit PEB and we
' patch both).  A wow64 syscall filter is a straight extension for later.
'
' Threading: all silent handlers run on the debug-loop thread while every
' other thread in the target is OS-suspended.  Read/WriteProcessMemory
' against the target is race-free from a handler.  DO NOT call
' session.SendContinue / SendDetach from a handler — those enqueue on the
' loop's command queue and would deadlock the loop against itself.
Public Class AntiAntiDebug

    ' ── PEB offsets ───────────────────────────────────────────────────────

    ' winternl.h layout, x64 PEB (all offsets verified on Win10/11 x64 kernels):
    Private Const PEB64_BEING_DEBUGGED As Integer = &H2
    Private Const PEB64_NT_GLOBAL_FLAG As Integer = &HBC
    Private Const PEB64_PROCESS_HEAP As Integer = &H30
    ' winternl.h layout, x86 PEB (used from the 32-bit PEB of a WoW64 target):
    Private Const PEB32_BEING_DEBUGGED As Integer = &H2
    Private Const PEB32_NT_GLOBAL_FLAG As Integer = &H68
    Private Const PEB32_PROCESS_HEAP As Integer = &H18
    ' _HEAP header — Flags / ForceFlags offsets.  A native (non-debug) launch
    ' leaves Flags = 2 (HEAP_GROWABLE) and ForceFlags = 0; writing exactly
    ' those matches the not-debugged fingerprint most closely.  Writing 0 to
    ' Flags trips a different sanity check on some Win11 builds because
    ' HEAP_GROWABLE genuinely is on for the process heap.
    Private Const HEAP_FLAGS_OFF_X64 As Integer = &H70
    Private Const HEAP_FORCE_FLAGS_OFF_X64 As Integer = &H74
    Private Const HEAP_FLAGS_OFF_X86 As Integer = &H40
    Private Const HEAP_FORCE_FLAGS_OFF_X86 As Integer = &H44

    ' ── NtQueryInformationProcess classes we care about ───────────────────
    ' Values from phnt / ntpsapi.h.
    Private Const ProcessDebugPort As Integer = 7          ' output: HANDLE (0 = not debugged)
    Private Const ProcessDebugObjectHandle As Integer = &H1E ' output: HANDLE (0 = not debugged)
    Private Const ProcessDebugFlags As Integer = &H1F      ' output: ULONG (1 = NOT debugged; yes, inverted)

    ' NtSetInformationThread class we want to silently no-op.
    Private Const ThreadHideFromDebugger As Integer = &H11
    Private Const ThreadBasicInformation As Integer = &H0

    ' ── P/Invoke ──────────────────────────────────────────────────────────

    <DllImport("ntdll.dll")>
    Private Shared Function NtQueryInformationProcess(hProcess As IntPtr, cls As Integer,
                                                       ByRef pbi As PROCESS_BASIC_INFO,
                                                       len As UInteger,
                                                       ByRef retLen As UInteger) As Integer
    End Function

    <DllImport("ntdll.dll", EntryPoint:="NtQueryInformationProcess")>
    Private Shared Function NtQueryInformationProcess_Peb32(hProcess As IntPtr, cls As Integer,
                                                             ByRef peb32 As IntPtr,
                                                             len As UInteger,
                                                             ByRef retLen As UInteger) As Integer
    End Function

    <StructLayout(LayoutKind.Sequential)>
    Private Structure PROCESS_BASIC_INFO
        Public ExitStatus As IntPtr
        Public PebBaseAddress As IntPtr
        Public AffinityMask As IntPtr
        Public BasePriority As IntPtr
        Public UniqueProcessId As IntPtr
        Public InheritedFromUniqueProcessId As IntPtr
    End Structure

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function WriteProcessMemory(hProcess As IntPtr, addr As IntPtr,
                                                buf() As Byte, size As UInteger,
                                                ByRef written As UInteger) As Boolean
    End Function

    ' ── Per-session state ─────────────────────────────────────────────────

    Private ReadOnly _session As DebugSession
    Private ReadOnly _log As Action(Of String)
    Private ReadOnly _is32 As Boolean

    ' NtQIP correlation: an entry in _pending means "this thread just entered
    ' NtQIP with a class we care about, and its return-address one-shot BP is
    ' armed."  Cleared when the one-shot fires and we've rewritten the buffer.
    ' Keyed by TID since a single thread only has one NtQIP call in flight
    ' (syscalls don't nest).
    Private Class PendingQip
        Public Cls As Integer
        Public OutBuf As IntPtr
        Public OutLen As Integer
    End Class
    Private ReadOnly _pending As New Dictionary(Of UInteger, PendingQip)()

    ' ── Public entry point ────────────────────────────────────────────────

    ' Static kickoff so DebugSession doesn't have to hold the instance —
    ' we self-attach via a field on the session's tag-alongs (per-session
    ' state stays in the AntiAntiDebug instance) but nothing outside this
    ' file needs to see it.  Idempotent-friendly: DebugSession already
    ' gates this behind _aadArmed so a second call would only happen on a
    ' fresh session.
    Public Shared Sub Arm(session As DebugSession, log As Action(Of String))
        Dim aad As New AntiAntiDebug(session, log)
        aad.PatchPeb()
        aad.ArmNtSitFilter()
        aad.ArmNtQipFilter()
    End Sub

    ' Public write of just PEB.BeingDebugged on both 64-bit and (for a WoW64
    ' target) 32-bit PEBs.  Called by DebugSession around DebugBreakProcess:
    ' the break-in thread (DbgUiRemoteBreakin) short-circuits when
    ' BeingDebugged is 0 — literally "if (Peb->BeingDebugged) DbgBreakPoint()"
    ' — so with our AAD patch in place, Break and Detach silently no-op
    ' (thread spawns, sees 0, exits without firing INT3).  Bracketing the
    ' break-in with (1 → break → 0) keeps AAD hidden from target code while
    ' letting our own break-in mechanism work.
    '
    ' Idempotent, cheap (a couple of NtQIP calls + a couple of 1-byte writes),
    ' and safe to call from any thread — WriteProcessMemory doesn't require
    ' the target to be suspended.
    Public Shared Sub SetBeingDebugged(session As DebugSession, value As Byte,
                                        log As Action(Of String))
        Dim hProc = session.ProcessHandle
        If hProc = IntPtr.Zero Then Return

        Dim pbi As New PROCESS_BASIC_INFO()
        Dim retLen As UInteger = 0
        If NtQueryInformationProcess(hProc, 0, pbi, CUInt(Marshal.SizeOf(pbi)), retLen) <> 0 Then Return
        If pbi.PebBaseAddress = IntPtr.Zero Then Return

        Dim one() As Byte = {value}
        Dim wrote As UInteger = 0
        WriteProcessMemory(hProc, pbi.PebBaseAddress + PEB64_BEING_DEBUGGED, one, 1UI, wrote)

        If XExeAndXDll.IsRemoteProcess32Bit(CInt(session.Pid)) Then
            Dim peb32 As IntPtr = IntPtr.Zero
            If NtQueryInformationProcess_Peb32(hProc, 26, peb32, CUInt(IntPtr.Size), retLen) = 0 _
               AndAlso peb32 <> IntPtr.Zero Then
                WriteProcessMemory(hProc, peb32 + PEB32_BEING_DEBUGGED, one, 1UI, wrote)
            End If
        End If

        log?.Invoke($"[AAD] PEB.BeingDebugged {(If(value = 0, "re-zeroed", "temporarily set to 1 for break-in"))}")
    End Sub

    Private Sub New(session As DebugSession, log As Action(Of String))
        _session = session
        _log = log
        _is32 = XExeAndXDll.IsRemoteProcess32Bit(CInt(session.Pid))
    End Sub

    ' ── (1) PEB patch ─────────────────────────────────────────────────────

    Private Sub PatchPeb()
        Dim hProc = _session.ProcessHandle
        If hProc = IntPtr.Zero Then Return

        Dim pbi As New PROCESS_BASIC_INFO()
        Dim retLen As UInteger = 0
        Dim st = NtQueryInformationProcess(hProc, 0, pbi,
            CUInt(Marshal.SizeOf(pbi)), retLen)
        If st <> 0 Then
            Log($"NtQIP(PBI) failed 0x{st:X8} — cannot locate PEB")
            Return
        End If
        Dim peb64 = pbi.PebBaseAddress
        If peb64 = IntPtr.Zero Then
            Log("NtQIP(PBI) returned zero PEB — cannot patch")
            Return
        End If

        ' For a WoW64 target, 64-bit code (ntdll fastcall stubs) reads PEB64
        ' while 32-bit code reads PEB32 — patch both.  For a native x64
        ' target only PEB64 exists.
        Zero(hProc, peb64 + PEB64_BEING_DEBUGGED, 1, "PEB64.BeingDebugged")
        Zero(hProc, peb64 + PEB64_NT_GLOBAL_FLAG, 4, "PEB64.NtGlobalFlag")
        ClearHeapFlags(hProc, peb64, is32Peb:=False)

        If _is32 Then
            Dim peb32 As IntPtr = IntPtr.Zero
            ' NtQIP class 26 = ProcessWow64Information — returns the 32-bit
            ' PEB pointer for a WoW64 process.
            Dim st2 = NtQueryInformationProcess_Peb32(hProc, 26, peb32,
                CUInt(IntPtr.Size), retLen)
            If st2 = 0 AndAlso peb32 <> IntPtr.Zero Then
                Zero(hProc, peb32 + PEB32_BEING_DEBUGGED, 1, "PEB32.BeingDebugged")
                Zero(hProc, peb32 + PEB32_NT_GLOBAL_FLAG, 4, "PEB32.NtGlobalFlag")
                ClearHeapFlags(hProc, peb32, is32Peb:=True)
            Else
                Log($"NtQIP(Peb32) failed 0x{st2:X8} — skipping 32-bit PEB patch")
            End If
        End If
    End Sub

    Private Sub ClearHeapFlags(hProc As IntPtr, peb As IntPtr, is32Peb As Boolean)
        Dim heapOff = If(is32Peb, PEB32_PROCESS_HEAP, PEB64_PROCESS_HEAP)
        Dim ptrSize = If(is32Peb, 4, 8)
        Dim heapPtrBytes = XExeAndXDll.ReadRemoteBytes(hProc, peb + heapOff, ptrSize)
        If heapPtrBytes Is Nothing Then
            Log($"read ProcessHeap ptr @ 0x{(peb + heapOff).ToInt64():X} failed")
            Return
        End If
        Dim heap As Long = If(is32Peb,
            CLng(BitConverter.ToUInt32(heapPtrBytes, 0)),
            BitConverter.ToInt64(heapPtrBytes, 0))
        If heap = 0 Then Return

        Dim flagsOff = If(is32Peb, HEAP_FLAGS_OFF_X86, HEAP_FLAGS_OFF_X64)
        Dim forceOff = If(is32Peb, HEAP_FORCE_FLAGS_OFF_X86, HEAP_FORCE_FLAGS_OFF_X64)
        Write(hProc, New IntPtr(heap + flagsOff),
              BitConverter.GetBytes(2UI),
              $"ProcessHeap.Flags ({(If(is32Peb, "32", "64"))}-bit)")
        Write(hProc, New IntPtr(heap + forceOff),
              BitConverter.GetBytes(0UI),
              $"ProcessHeap.ForceFlags ({(If(is32Peb, "32", "64"))}-bit)")
    End Sub

    Private Sub Zero(hProc As IntPtr, addr As IntPtr, len As Integer, name As String)
        Dim zeros(len - 1) As Byte
        Write(hProc, addr, zeros, name)
    End Sub

    Private Sub Write(hProc As IntPtr, addr As IntPtr, bytes() As Byte, name As String)
        Dim wrote As UInteger = 0
        If WriteProcessMemory(hProc, addr, bytes, CUInt(bytes.Length), wrote) _
           AndAlso wrote = CUInt(bytes.Length) Then
            Log($"patched {name} @ 0x{addr.ToInt64():X}")
        Else
            Log($"write {name} @ 0x{addr.ToInt64():X} failed (err {Marshal.GetLastWin32Error()})")
        End If
    End Sub

    ' ── (2) NtSetInformationThread(ThreadHideFromDebugger) rewrite ────────

    Private Sub ArmNtSitFilter()
        If _is32 Then
            Log("NtSetInformationThread filter skipped: WoW64 target (not yet supported)")
            Return
        End If
        Dim addr As IntPtr = IntPtr.Zero
        Dim label As String = ""
        Dim err = _session.ResolveBreakpointTarget("ntdll!NtSetInformationThread", addr, label)
        If err <> "" Then
            Log("resolve ntdll!NtSetInformationThread failed: " & err)
            Return
        End If

        Dim r = _session.Breakpoints.Set(addr, "AAD/NtSIT-enter",
            oneShot:=False,
            silentHandler:=AddressOf OnNtSitEnter)
        If r <> "" Then
            Log("arm NtSIT BP failed: " & r)
        Else
            Log($"armed NtSIT filter @ 0x{addr.ToInt64():X}")
        End If
    End Sub

    ' Silent handler at NtSetInformationThread entry.  x64 fastcall:
    '   RCX = hThread, RDX = ThreadInformationClass, R8 = buf, R9 = len.
    ' If RDX == ThreadHideFromDebugger, rewrite RDX to ThreadBasicInformation
    ' via SetThreadContext so the syscall returns success without hiding.
    ' Anything else: pass through untouched.
    Private Function OnNtSitEnter(bp As BreakpointManager.Breakpoint,
                                   hProc As IntPtr, tid As UInteger) As Boolean
        Dim regs = XExeAndXDll.GetThreadRegisters(tid, CInt(_session.Pid))
        Dim cls As Integer = CInt(regs.Rdx And &HFFFFFFFFL)
        If cls <> ThreadHideFromDebugger Then Return True   ' silent passthrough

        Dim err = XExeAndXDll.SetThreadRdx(tid, CInt(_session.Pid), ThreadBasicInformation)
        If err <> "" Then
            Log($"NtSIT rewrite failed on tid {tid}: {err}")
            ' Fall back to silent — better to let the hide succeed than crash the target.
            Return True
        End If
        Log($"NtSIT ThreadHideFromDebugger neutralised on tid {tid}")
        Return True
    End Function

    ' ── (3) NtQueryInformationProcess filter ──────────────────────────────

    Private Sub ArmNtQipFilter()
        If _is32 Then
            Log("NtQueryInformationProcess filter skipped: WoW64 target (not yet supported)")
            Return
        End If
        Dim addr As IntPtr = IntPtr.Zero
        Dim label As String = ""
        Dim err = _session.ResolveBreakpointTarget("ntdll!NtQueryInformationProcess", addr, label)
        If err <> "" Then
            Log("resolve ntdll!NtQueryInformationProcess failed: " & err)
            Return
        End If

        Dim r = _session.Breakpoints.Set(addr, "AAD/NtQIP-enter",
            oneShot:=False,
            silentHandler:=AddressOf OnNtQipEnter)
        If r <> "" Then
            Log("arm NtQIP BP failed: " & r)
        Else
            Log($"armed NtQIP filter @ 0x{addr.ToInt64():X}")
        End If
    End Sub

    ' Silent handler at NtQueryInformationProcess entry.  x64 fastcall:
    '   RCX = hProcess, RDX = ProcessInformationClass,
    '   R8  = ProcessInformation, R9 = ProcessInformationLength.
    '   [RSP]         = return address (into the caller)
    ' If the class isn't one we care about, pass through.  Otherwise stash
    ' (class, buf, len) keyed by TID and arm a ONE-SHOT INT3 at the caller's
    ' return address.  When that fires we rewrite the output buffer.
    Private Function OnNtQipEnter(bp As BreakpointManager.Breakpoint,
                                   hProc As IntPtr, tid As UInteger) As Boolean
        Dim regs = XExeAndXDll.GetThreadRegisters(tid, CInt(_session.Pid))
        Dim cls As Integer = CInt(regs.Rdx And &HFFFFFFFFL)
        If cls <> ProcessDebugPort _
           AndAlso cls <> ProcessDebugObjectHandle _
           AndAlso cls <> ProcessDebugFlags Then
            Return True
        End If

        Dim outBuf As New IntPtr(CLng(regs.R8))
        Dim outLen As Integer = CInt(regs.R9 And &HFFFFFFFFL)

        ' Read return address off the top of the stack.  x64 CALL pushes an
        ' 8-byte return address and NtQIP is a leaf-ish stub that hasn't
        ' allocated its own frame yet (first instruction is `mov r10, rcx`),
        ' so [rsp] IS the caller's return address at this exact BP hit.
        Dim retBytes = XExeAndXDll.ReadRemoteBytes(hProc, New IntPtr(CLng(regs.Rsp)), 8)
        If retBytes Is Nothing Then
            Log($"NtQIP read return-addr @ 0x{regs.Rsp:X} failed on tid {tid}")
            Return True
        End If
        Dim retAddr As New IntPtr(BitConverter.ToInt64(retBytes, 0))

        SyncLock _pending
            _pending(tid) = New PendingQip() With {
                .Cls = cls,
                .OutBuf = outBuf,
                .OutLen = outLen
            }
        End SyncLock

        ' Arm the one-shot return BP.  Two threads racing NtQIP with the
        ' same caller (rare — different callsites are the norm) would both
        ' try to Set() at the same address; Set() is idempotent and both
        ' hits get correlated by TID via _pending, so nothing crashes,
        ' but the second thread's buffer rewrite may be missed if the BP
        ' has already OneShot-cleared before the second thread reaches
        ' the return.  Acceptable for v1 — the vast majority of NtQIP
        ' callers are unique callsites.
        Dim r = _session.Breakpoints.Set(retAddr, "AAD/NtQIP-ret",
            oneShot:=True,
            silentHandler:=AddressOf OnNtQipReturn)
        If r <> "" Then
            Log($"NtQIP ret-BP set @ 0x{retAddr.ToInt64():X} failed: {r}")
            SyncLock _pending
                _pending.Remove(tid)
            End SyncLock
        End If
        Return True
    End Function

    ' Silent handler at the NtQIP caller's return address.  Fires exactly
    ' once per NtQIP call to a class we care about.  RAX = NTSTATUS.  When
    ' the call succeeded, blank the output buffer so the caller sees
    ' "not debugged"; for ProcessDebugFlags the not-debugged value is 1,
    ' not 0 (yes, inverted — see MSDN).
    Private Function OnNtQipReturn(bp As BreakpointManager.Breakpoint,
                                    hProc As IntPtr, tid As UInteger) As Boolean
        Dim pending As PendingQip = Nothing
        SyncLock _pending
            If Not _pending.TryGetValue(tid, pending) Then Return True
            _pending.Remove(tid)
        End SyncLock

        Dim regs = XExeAndXDll.GetThreadRegisters(tid, CInt(_session.Pid))
        Dim ntstatus As Integer = CInt(regs.Rax And &HFFFFFFFFL)
        If ntstatus <> 0 Then Return True   ' call failed; leave error path alone

        Select Case pending.Cls
            Case ProcessDebugPort, ProcessDebugObjectHandle
                ' Both write a single pointer-sized value.  Zero it — no debug
                ' port and no debug object is exactly the not-debugged answer.
                Dim zeros(IntPtr.Size - 1) As Byte
                Dim n As UInteger = 0
                WriteProcessMemory(hProc, pending.OutBuf, zeros, CUInt(IntPtr.Size), n)
                Log($"NtQIP class 0x{pending.Cls:X} on tid {tid}: buffer zeroed")

            Case ProcessDebugFlags
                Dim ones = BitConverter.GetBytes(1UI)
                Dim n As UInteger = 0
                WriteProcessMemory(hProc, pending.OutBuf, ones, 4UI, n)
                Log($"NtQIP class 0x{pending.Cls:X} on tid {tid}: buffer set to 1 (not-debugged)")
        End Select
        Return True
    End Function

    ' ── log helper ────────────────────────────────────────────────────────

    Private Sub Log(msg As String)
        _log?.Invoke("[AAD] " & msg)
    End Sub

End Class
