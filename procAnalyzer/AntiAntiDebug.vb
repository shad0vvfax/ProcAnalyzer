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
'      INT3 at ntdll!NtQueryInformationProcess.  When the target enters with
'      one of the debug-probe classes, the entry handler:
'        (a) writes the not-debugged answer straight into the target's output
'            buffer (0 for port/handle, 1 for flags),
'        (b) patches the thread's context so RIP jumps to the caller's return
'            address, RSP pops the syscall frame, and RAX carries STATUS_SUCCESS,
'        (c) returns True so the SW-BP silent handler dance re-arms the INT3
'            without ever telling the UI a stop happened.
'      Net effect: the syscall NEVER runs.  The caller returns from what looks
'      like a successful NtQIP call with our pre-filled buffer as the answer.
'      No return-address BPs, no per-thread pending state, no race on shared
'      callers — impossible by construction since nothing about the fix
'      involves a second BP that could be raced.  Defeats
'      CheckRemoteDebuggerPresent and every hand-rolled NtQIP debugger sniff.
'
' Scope: native x64 AND WoW64 targets.  On WoW64 the syscall filters hook
' the SysWOW64\ntdll.dll copies of NtSetInformationThread /
' NtQueryInformationProcess (resolved by path suffix, not short name, since
' a WoW64 process has TWO ntdll.dll modules); args are read from the target
' stack per stdcall instead of RCX/RDX/R8/R9 per fastcall.  PEB patching
' handles both bitnesses in one arm — WoW64 targets have both PEB64 and
' PEB32 and we patch both.
'
' Not covered — heaven's gate transitions.  A WoW64 app that manually
' switches to 64-bit mode and calls the 64-bit NtQIP directly bypasses the
' wow64 filter.  Rare in normal userland code, occasionally seen in
' packers; adding it would need a per-thread bitness detector (segcs check)
' and is out of scope here.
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

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function VirtualAllocEx(hProcess As IntPtr, lpAddress As IntPtr,
                                            dwSize As UIntPtr, flAllocationType As UInteger,
                                            flProtect As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function VirtualFreeEx(hProcess As IntPtr, lpAddress As IntPtr,
                                            dwSize As UIntPtr,
                                            dwFreeType As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function VirtualProtectEx(hProcess As IntPtr, lpAddress As IntPtr,
                                              dwSize As UIntPtr, flNewProtect As UInteger,
                                              ByRef lpflOldProtect As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function FlushInstructionCache(hProcess As IntPtr, lpBaseAddress As IntPtr,
                                                    dwSize As UIntPtr) As Boolean
    End Function

    Private Const MEM_COMMIT As UInteger = &H1000UI
    Private Const MEM_RESERVE As UInteger = &H2000UI
    Private Const MEM_RELEASE As UInteger = &H8000UI
    Private Const PAGE_EXECUTE_READWRITE As UInteger = &H40UI
    Private Const PAGE_EXECUTE_READ As UInteger = &H20UI

    ' ── Per-session state ─────────────────────────────────────────────────

    Private ReadOnly _session As DebugSession
    Private ReadOnly _log As Action(Of String)
    Private ReadOnly _is32 As Boolean

    ' ── Public entry point ────────────────────────────────────────────────

    ' Mode-aware arm.  Returns the instance so DebugSession can hold it
    ' across the target's lifetime and call Deinit() on cleanup — matters
    ' for FullPatch mode, which needs to revert its inline stub overwrites.
    ' Mode → subsystem mapping:
    '   Basic     → PEB + NtQIP
    '   FullBp    → Basic + NtSIT via INT3 breakpoint
    '   FullPatch → Basic + NtSIT via inline stub patch
    ' Off never reaches this — the caller gates on it before invoking.
    Public Shared Function Arm(session As DebugSession,
                                mode As DebugSession.AntiAntiDebugMode,
                                log As Action(Of String)) As AntiAntiDebug
        Dim aad As New AntiAntiDebug(session, log)
        aad.PatchPeb()
        aad.ArmNtQipFilter()
        Select Case mode
            Case DebugSession.AntiAntiDebugMode.FullBp
                aad.ArmNtSitFilter()
            Case DebugSession.AntiAntiDebugMode.FullPatch
                aad.InlinePatchNtSit()
        End Select
        Return aad
    End Function

    ' Reverts any state that survives the target beyond BP cleanup.  Currently
    ' only inline patches — PEB writes are per-target-lifetime and BPs are
    ' cleared by DebugSession's own BP-manager pass before this fires.  Safe
    ' to call multiple times (idempotent).
    Public Sub Deinit()
        RevertInlinePatches()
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

    ' ── WoW64 ntdll resolver ──────────────────────────────────────────────

    ' A WoW64 process has TWO ntdll.dll modules loaded — the 64-bit one at a
    ' high address (SysArm32 / native ntdll, used by ntdll fastcall stubs and
    ' by any code that transitioned via heaven's gate) and the 32-bit one in
    ' SysWOW64\ntdll.dll that the actual application code calls into.  The
    ' by-short-name resolver picks one at random since both share "ntdll.dll",
    ' so for WoW64 filters we resolve by path suffix and look the export up
    ' explicitly via SymbolResolver.  Returns "" on success (addr set to the
    ' absolute VA of the export), or an error string suitable to log.
    Private Function ResolveWow64NtdllExport(exportName As String,
                                              ByRef addr As IntPtr) As String
        addr = IntPtr.Zero
        Dim base As IntPtr = IntPtr.Zero
        Dim fullPath As String = Nothing
        If Not _session.TryResolveModuleByPathSuffix("\syswow64\ntdll.dll", base, fullPath) Then
            Return "SysWOW64\ntdll.dll not found in module map"
        End If
        Dim rva As ULong = 0UL
        If Not SymbolResolver.LookupSymbolRva(fullPath, exportName, rva, Nothing) Then
            Return $"export '{exportName}' not found in {fullPath}"
        End If
        addr = New IntPtr(base.ToInt64() + CLng(rva))
        Return ""
    End Function

    ' ── (2) NtSetInformationThread(ThreadHideFromDebugger) rewrite ────────

    Private Sub ArmNtSitFilter()
        If _is32 Then
            ArmNtSitFilterWow64()
        Else
            ArmNtSitFilterX64()
        End If
    End Sub

    Private Sub ArmNtSitFilterX64()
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
            Log($"armed NtSIT (x64) filter @ 0x{addr.ToInt64():X}")
        End If
    End Sub

    Private Sub ArmNtSitFilterWow64()
        Dim addr As IntPtr = IntPtr.Zero
        Dim err = ResolveWow64NtdllExport("NtSetInformationThread", addr)
        If err <> "" Then
            Log("resolve wow64 NtSetInformationThread failed: " & err)
            Return
        End If

        Dim r = _session.Breakpoints.Set(addr, "AAD/NtSIT-enter-w64",
            oneShot:=False,
            silentHandler:=AddressOf OnNtSitEnterWow64)
        If r <> "" Then
            Log("arm wow64 NtSIT BP failed: " & r)
        Else
            Log($"armed NtSIT (wow64) filter @ 0x{addr.ToInt64():X}")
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

    ' WoW64 NtSetInformationThread silent handler.  x86 stdcall — args live
    ' on the target's stack:
    '   [esp+0]  = return address
    '   [esp+4]  = hThread
    '   [esp+8]  = ThreadInformationClass  ← the one we care about
    '   [esp+C]  = ThreadInformation buf
    '   [esp+10] = ThreadInformationLength
    ' If [esp+8] == ThreadHideFromDebugger, patch it to ThreadBasicInformation
    ' via a plain WriteProcessMemory — cleaner than the x64 SetThreadRdx path
    ' since the arg lives in target memory, not in a register we'd have to
    ' Get/SetThreadContext through.  ESP for a WoW64 thread lives in the low
    ' 32 bits of regs.Rsp (GetThreadRegisters maps it there).
    Private Function OnNtSitEnterWow64(bp As BreakpointManager.Breakpoint,
                                        hProc As IntPtr, tid As UInteger) As Boolean
        Dim regs = XExeAndXDll.GetThreadRegisters(tid, CInt(_session.Pid))
        Dim clsAddr As New IntPtr(CLng(regs.Rsp + 8UL))
        Dim clsBytes = XExeAndXDll.ReadRemoteBytes(hProc, clsAddr, 4)
        If clsBytes Is Nothing Then Return True
        Dim cls As Integer = BitConverter.ToInt32(clsBytes, 0)
        If cls <> ThreadHideFromDebugger Then Return True

        Dim zeros As Byte() = BitConverter.GetBytes(CUInt(ThreadBasicInformation))
        Dim n As UInteger = 0
        If Not WriteProcessMemory(hProc, clsAddr, zeros, 4UI, n) Then
            Log($"wow64 NtSIT rewrite failed on tid {tid} (err {Marshal.GetLastWin32Error()})")
            Return True
        End If
        Log($"wow64 NtSIT ThreadHideFromDebugger neutralised on tid {tid}")
        Return True
    End Function

    ' ── (3) NtQueryInformationProcess filter ──────────────────────────────

    Private Sub ArmNtQipFilter()
        If _is32 Then
            ArmNtQipFilterWow64()
        Else
            ArmNtQipFilterX64()
        End If
    End Sub

    Private Sub ArmNtQipFilterX64()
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
            Log($"armed NtQIP (x64) filter @ 0x{addr.ToInt64():X}")
        End If
    End Sub

    Private Sub ArmNtQipFilterWow64()
        Dim addr As IntPtr = IntPtr.Zero
        Dim err = ResolveWow64NtdllExport("NtQueryInformationProcess", addr)
        If err <> "" Then
            Log("resolve wow64 NtQueryInformationProcess failed: " & err)
            Return
        End If

        Dim r = _session.Breakpoints.Set(addr, "AAD/NtQIP-enter-w64",
            oneShot:=False,
            silentHandler:=AddressOf OnNtQipEnterWow64)
        If r <> "" Then
            Log("arm wow64 NtQIP BP failed: " & r)
        Else
            Log($"armed NtQIP (wow64) filter @ 0x{addr.ToInt64():X}")
        End If
    End Sub

    ' Silent handler at NtQueryInformationProcess entry — x64 syscall bypass.
    ' x64 fastcall on entry:
    '   RCX = hProcess, RDX = ProcessInformationClass,
    '   R8  = ProcessInformation, R9 = ProcessInformationLength.
    '   [RSP]         = return address (into the caller)
    '
    ' For a class we don't care about: silent pass-through, syscall runs
    ' normally.  For a debug-probe class: pre-fill the output buffer with the
    ' "not debugged" answer, then rewrite the thread context so RIP jumps
    ' straight to the caller's return address, RSP pops the syscall frame,
    ' and RAX carries STATUS_SUCCESS.  The kernel side of NtQIP is never
    ' entered — from the target's view the call returned instantly with the
    ' answer we wanted.  No return-address BP; nothing to race.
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

        ' NtQIP is a leaf-ish stub — first instruction is `mov r10, rcx`,
        ' no own frame, so [rsp] IS the caller's return address at this hit.
        Dim retBytes = XExeAndXDll.ReadRemoteBytes(hProc, New IntPtr(CLng(regs.Rsp)), 8)
        If retBytes Is Nothing Then
            Log($"NtQIP read return-addr @ 0x{regs.Rsp:X} failed on tid {tid}")
            Return True
        End If
        Dim retAddr As ULong = BitConverter.ToUInt64(retBytes, 0)

        FillNotDebuggedBuffer(hProc, cls, outBuf, is32Target:=False)

        ' RSP += 8 pops the return address that would normally be consumed
        ' by the `ret` at the end of NtQIP; RAX = 0 = STATUS_SUCCESS.
        Dim ctxErr = XExeAndXDll.SetThreadRipRspRax(tid, CInt(_session.Pid),
                                                     retAddr, regs.Rsp + 8UL, 0UL)
        If ctxErr <> "" Then
            Log($"NtQIP bypass SetThreadRipRspRax failed on tid {tid}: {ctxErr}")
            Return True   ' fall back to letting the syscall run
        End If
        Log($"NtQIP class 0x{cls:X} on tid {tid}: bypassed (buffer pre-filled)")
        Return True
    End Function

    ' WoW64 NtQueryInformationProcess entry handler — same syscall-bypass
    ' pattern as x64, but with x86 stdcall geometry.  Args on the target's
    ' stack:
    '   [esp+0]  = return address  (into the caller)
    '   [esp+4]  = hProcess
    '   [esp+8]  = ProcessInformationClass  ← the class we care about
    '   [esp+C]  = ProcessInformation buffer
    '   [esp+10] = ProcessInformationLength
    ' If the class is one of the debug-probe values, pre-fill the output
    ' buffer with the not-debugged answer and skip the syscall by rewriting
    ' EIP/ESP/EAX.  Stdcall NtQIP has 5 args (20 bytes) plus the return
    ' address (4 bytes) — so a full "ret 14h" pops 24 bytes, which is what
    ' we do here by adding 24 to ESP.
    Private Function OnNtQipEnterWow64(bp As BreakpointManager.Breakpoint,
                                        hProc As IntPtr, tid As UInteger) As Boolean
        Dim regs = XExeAndXDll.GetThreadRegisters(tid, CInt(_session.Pid))
        ' Slurp the first 5 dwords (retaddr + 4 args) in one read to avoid
        ' four round-trips into the target for a hot path.
        Dim frame = XExeAndXDll.ReadRemoteBytes(hProc, New IntPtr(CLng(regs.Rsp)), 20)
        If frame Is Nothing OrElse frame.Length < 20 Then Return True

        Dim retAddr As UInteger = BitConverter.ToUInt32(frame, 0)
        Dim cls As Integer = BitConverter.ToInt32(frame, 8)
        Dim outBuf As New IntPtr(CLng(BitConverter.ToUInt32(frame, 12)))

        If cls <> ProcessDebugPort _
           AndAlso cls <> ProcessDebugObjectHandle _
           AndAlso cls <> ProcessDebugFlags Then
            Return True
        End If

        FillNotDebuggedBuffer(hProc, cls, outBuf, is32Target:=True)

        ' ESP += 24 = ret_addr(4) + 5 args * 4.  Matches the stdcall
        ' NtQIP stub's own `ret 14h` cleanup.  EAX = 0 = STATUS_SUCCESS.
        Dim newEsp As ULong = regs.Rsp + 24UL
        Dim ctxErr = XExeAndXDll.SetThreadRipRspRax(tid, CInt(_session.Pid),
                                                     CULng(retAddr), newEsp, 0UL)
        If ctxErr <> "" Then
            Log($"wow64 NtQIP bypass SetThreadRipRspRax failed on tid {tid}: {ctxErr}")
            Return True
        End If
        Log($"wow64 NtQIP class 0x{cls:X} on tid {tid}: bypassed (buffer pre-filled)")
        Return True
    End Function

    ' Pre-fills the target's output buffer with the not-debugged answer for
    ' the given ProcessInformationClass, before we bypass the syscall.  For
    ' Port / Object-Handle the payload is a pointer-sized 0 (native 8B on x64,
    ' 4B on WoW64); for Flags it's a 4-byte 1 (yes, inverted — see MSDN).
    Private Sub FillNotDebuggedBuffer(hProc As IntPtr, cls As Integer,
                                        outBuf As IntPtr, is32Target As Boolean)
        If outBuf = IntPtr.Zero Then Return
        Dim n As UInteger = 0
        Select Case cls
            Case ProcessDebugPort, ProcessDebugObjectHandle
                Dim sz As Integer = If(is32Target, 4, 8)
                Dim zeros(sz - 1) As Byte
                WriteProcessMemory(hProc, outBuf, zeros, CUInt(sz), n)
            Case ProcessDebugFlags
                Dim ones = BitConverter.GetBytes(1UI)
                WriteProcessMemory(hProc, outBuf, ones, 4UI, n)
        End Select
    End Sub

    ' ── (4) NtSetInformationThread inline stub patch ──────────────────────
    '
    ' Alternative to the INT3-based NtSIT filter with zero per-call overhead.
    ' We overwrite NtSIT's entry with a JMP to a small trampoline we allocated
    ' in the target.  The trampoline reads the class-arg directly and either
    '   (a) returns STATUS_SUCCESS immediately if the class is 0x11
    '       (ThreadHideFromDebugger) — the target's call silently no-ops, or
    '   (b) runs the original bytes we overwrote and JMPs back into NtSIT
    '       past the patched region — the real syscall runs normally.
    '
    ' No BP, no debug event, no round-trip.  On detach we restore the original
    ' NtSIT bytes and free the trampoline; the target continues with a
    ' pristine ntdll.  Falls back to the INT3 filter if any step fails so the
    ' analyst always gets *some* hide-from-debugger coverage.

    Private Class InlinePatch
        Public PatchAddr As IntPtr        ' where we overwrote (NtSIT entry)
        Public OriginalBytes() As Byte    ' bytes we saved from PatchAddr
        Public TrampolineAddr As IntPtr   ' allocated block to free on revert
    End Class
    Private ReadOnly _inlinePatches As New List(Of InlinePatch)()

    Private Sub InlinePatchNtSit()
        If _is32 Then
            InlinePatchNtSitWow64()
        Else
            InlinePatchNtSitX64()
        End If
    End Sub

    ' x64 NtSIT stub prologue on modern Win10/11 is uniformly:
    '   4C 8B D1               mov r10, rcx
    '   B8 <syscall#>          mov eax, imm32
    '   F6 04 25 08 03 FE 7F 01 test byte [SharedUserData+0x308], 1
    '   ...
    ' We overwrite the first 8 bytes (the two mov instructions — full-
    ' instruction boundary) with E9 rel32 + 3 NOPs, and the trampoline
    ' re-executes those 8 bytes before jumping back to NtSIT+8.  The
    ' trampoline MUST land within 2GB of NtSIT so E9 rel32 reaches; we hint
    ' the allocator at ntdll_base + 16MB, which is nearly always free and
    ' well within reach.
    Private Sub InlinePatchNtSitX64()
        Dim hProc = _session.ProcessHandle
        Dim entryAddr As IntPtr = IntPtr.Zero
        Dim label As String = ""
        Dim err = _session.ResolveBreakpointTarget("ntdll!NtSetInformationThread", entryAddr, label)
        If err <> "" Then
            Log("inline-patch NtSIT: resolve failed: " & err & " — falling back to BP filter")
            ArmNtSitFilterX64()
            Return
        End If

        Dim original = XExeAndXDll.ReadRemoteBytes(hProc, entryAddr, 8)
        If original Is Nothing OrElse original.Length < 8 Then
            Log("inline-patch NtSIT: prologue read failed — falling back to BP filter")
            ArmNtSitFilterX64()
            Return
        End If

        Dim ntdllBase As IntPtr = IntPtr.Zero
        Dim ntdllPath As String = Nothing
        _session.TryResolveModuleByPathSuffix("\system32\ntdll.dll", ntdllBase, ntdllPath)

        Dim tramp As IntPtr = AllocateNear(hProc, ntdllBase, 64UI)
        If tramp = IntPtr.Zero Then
            Log("inline-patch NtSIT: trampoline alloc failed — falling back to BP filter")
            ArmNtSitFilterX64()
            Return
        End If

        ' Verify trampoline is within 2GB of NtSIT entry so E9 rel32 works.
        Dim reach As Long = tramp.ToInt64() - (entryAddr.ToInt64() + 5L)
        If reach < -&H7FFFFFFFL OrElse reach > &H7FFFFFFFL Then
            Log($"inline-patch NtSIT: trampoline 0x{tramp.ToInt64():X} out of 2GB reach — falling back to BP filter")
            VirtualFreeEx(hProc, tramp, UIntPtr.Zero, MEM_RELEASE)
            ArmNtSitFilterX64()
            Return
        End If

        ' Build trampoline body:
        '   83 FA 11                cmp    edx, 0x11         (class arg)
        '   75 03                   jne    fallback
        '   31 C0                   xor    eax, eax          (STATUS_SUCCESS)
        '   C3                      ret
        ' fallback:
        '   <8 bytes original>
        '   FF 25 00 00 00 00       jmp    qword [rip+0]
        '   <8 bytes absolute target = NtSIT + 8>
        Dim body As New List(Of Byte)()
        body.AddRange({&H83, &HFA, &H11})
        body.AddRange({&H75, &H3})
        body.AddRange({&H31, &HC0})
        body.Add(&HC3)
        body.AddRange(original)
        body.AddRange({&HFF, &H25, &H0, &H0, &H0, &H0})
        body.AddRange(BitConverter.GetBytes(entryAddr.ToInt64() + 8L))

        Dim n As UInteger = 0
        If Not WriteProcessMemory(hProc, tramp, body.ToArray(), CUInt(body.Count), n) Then
            Log($"inline-patch NtSIT: trampoline write failed (err {Marshal.GetLastWin32Error()}) — falling back to BP filter")
            VirtualFreeEx(hProc, tramp, UIntPtr.Zero, MEM_RELEASE)
            ArmNtSitFilterX64()
            Return
        End If

        ' Build the entry patch: E9 rel32 + 3 NOPs = 8 bytes (matches the
        ' two mov instructions we're replacing).
        Dim patch(7) As Byte
        patch(0) = &HE9
        Array.Copy(BitConverter.GetBytes(CInt(reach)), 0, patch, 1, 4)
        patch(5) = &H90 : patch(6) = &H90 : patch(7) = &H90

        If Not WriteCodeBytes(hProc, entryAddr, patch) Then
            Log($"inline-patch NtSIT: entry overwrite failed (err {Marshal.GetLastWin32Error()}) — falling back to BP filter")
            VirtualFreeEx(hProc, tramp, UIntPtr.Zero, MEM_RELEASE)
            ArmNtSitFilterX64()
            Return
        End If

        _inlinePatches.Add(New InlinePatch() With {
            .PatchAddr = entryAddr,
            .OriginalBytes = original,
            .TrampolineAddr = tramp
        })
        Log($"inline-patched NtSIT (x64) @ 0x{entryAddr.ToInt64():X} → trampoline 0x{tramp.ToInt64():X}")
    End Sub

    ' WoW64 NtSIT stub always starts with `B8 XX XX XX XX` (mov eax, imm32)
    ' — exactly 5 bytes, exactly the size of an E9 rel32 near jump.  No
    ' padding needed.  x86 has a flat 4GB address space so any allocation
    ' is trivially within reach — we don't need an alloc-near dance.
    Private Sub InlinePatchNtSitWow64()
        Dim hProc = _session.ProcessHandle
        Dim entryAddr As IntPtr = IntPtr.Zero
        Dim err = ResolveWow64NtdllExport("NtSetInformationThread", entryAddr)
        If err <> "" Then
            Log("inline-patch NtSIT (wow64): resolve failed: " & err & " — falling back to BP filter")
            ArmNtSitFilterWow64()
            Return
        End If

        Dim original = XExeAndXDll.ReadRemoteBytes(hProc, entryAddr, 5)
        If original Is Nothing OrElse original.Length < 5 Then
            Log("inline-patch NtSIT (wow64): prologue read failed — falling back to BP filter")
            ArmNtSitFilterWow64()
            Return
        End If

        ' Any RWX allocation inside the WoW64 4GB space is reachable via
        ' a rel32 near jump.  Hint at NULL and let the allocator pick.
        Dim tramp As IntPtr = VirtualAllocEx(hProc, IntPtr.Zero, New UIntPtr(64UI),
            MEM_COMMIT Or MEM_RESERVE, PAGE_EXECUTE_READWRITE)
        If tramp = IntPtr.Zero Then
            Log("inline-patch NtSIT (wow64): trampoline alloc failed — falling back to BP filter")
            ArmNtSitFilterWow64()
            Return
        End If

        ' Build trampoline body (x86 stdcall):
        '   83 7C 24 08 11        cmp    dword [esp+8], 0x11
        '   75 03                 jne    fallback
        '   31 C0                 xor    eax, eax                (STATUS_SUCCESS)
        '   C2 10 00              ret    10h  (pop 4 args, then RET)
        ' fallback:
        '   <5 bytes original>                                   (mov eax, imm32)
        '   E9 rel32              jmp    NtSIT+5
        Dim jmpBack As Long = entryAddr.ToInt64() + 5L
        Dim jmpBackRel As Long = jmpBack - (tramp.ToInt64() + 15L + 5L + 5L)  ' target - (tramp + prefixLen + originalLen + jmpInsLen)
        Dim body As New List(Of Byte)()
        body.AddRange({&H83, &H7C, &H24, &H8, &H11})
        body.AddRange({&H75, &H3})
        body.AddRange({&H31, &HC0})
        body.AddRange({&HC2, &H10, &H0})
        body.AddRange(original)
        body.Add(&HE9)
        body.AddRange(BitConverter.GetBytes(CInt(jmpBackRel)))

        Dim n As UInteger = 0
        If Not WriteProcessMemory(hProc, tramp, body.ToArray(), CUInt(body.Count), n) Then
            Log($"inline-patch NtSIT (wow64): trampoline write failed (err {Marshal.GetLastWin32Error()}) — falling back to BP filter")
            VirtualFreeEx(hProc, tramp, UIntPtr.Zero, MEM_RELEASE)
            ArmNtSitFilterWow64()
            Return
        End If

        Dim patch(4) As Byte
        patch(0) = &HE9
        Dim entryRel As Integer = CInt(tramp.ToInt64() - (entryAddr.ToInt64() + 5L))
        Array.Copy(BitConverter.GetBytes(entryRel), 0, patch, 1, 4)

        If Not WriteCodeBytes(hProc, entryAddr, patch) Then
            Log($"inline-patch NtSIT (wow64): entry overwrite failed (err {Marshal.GetLastWin32Error()}) — falling back to BP filter")
            VirtualFreeEx(hProc, tramp, UIntPtr.Zero, MEM_RELEASE)
            ArmNtSitFilterWow64()
            Return
        End If

        _inlinePatches.Add(New InlinePatch() With {
            .PatchAddr = entryAddr,
            .OriginalBytes = original,
            .TrampolineAddr = tramp
        })
        Log($"inline-patched NtSIT (wow64) @ 0x{entryAddr.ToInt64():X} → trampoline 0x{tramp.ToInt64():X}")
    End Sub

    Private Sub RevertInlinePatches()
        Dim hProc = _session.ProcessHandle
        If hProc = IntPtr.Zero Then _inlinePatches.Clear() : Return
        For Each p In _inlinePatches
            Try
                WriteCodeBytes(hProc, p.PatchAddr, p.OriginalBytes)
                If p.TrampolineAddr <> IntPtr.Zero Then
                    VirtualFreeEx(hProc, p.TrampolineAddr, UIntPtr.Zero, MEM_RELEASE)
                End If
                Log($"reverted inline patch @ 0x{p.PatchAddr.ToInt64():X}")
            Catch ex As Exception
                Log($"revert inline patch @ 0x{p.PatchAddr.ToInt64():X} failed: {ex.Message}")
            End Try
        Next
        _inlinePatches.Clear()
    End Sub

    ' VirtualProtect(RWX) → WriteProcessMemory → FlushInstructionCache →
    ' VirtualProtect(restore).  Ntdll code sections are PAGE_EXECUTE_READ;
    ' WriteProcessMemory through a debug handle usually patches through
    ' anyway, but explicitly flipping is portable and doesn't rely on that
    ' kernel leniency.  Same pattern BreakpointManager uses.
    Private Shared Function WriteCodeBytes(hProc As IntPtr, addr As IntPtr, bytes As Byte()) As Boolean
        Dim size = New UIntPtr(CUInt(bytes.Length))
        Dim oldProt As UInteger = 0
        If Not VirtualProtectEx(hProc, addr, size, PAGE_EXECUTE_READWRITE, oldProt) Then Return False
        Try
            Dim wrote As UInteger = 0
            If Not WriteProcessMemory(hProc, addr, bytes, CUInt(bytes.Length), wrote) Then Return False
            FlushInstructionCache(hProc, addr, size)
            Return True
        Finally
            Dim ignored As UInteger = 0
            VirtualProtectEx(hProc, addr, size, oldProt, ignored)
        End Try
    End Function

    ' Allocate a scratch RWX block near `nearHint` so a rel32 jump can reach.
    ' Walks upward in 64KB (allocation-granularity) steps starting 16MB past
    ' the hint; falls through to any allocation if the near attempts all
    ' fail (caller then decides whether the reach is acceptable).
    Private Shared Function AllocateNear(hProc As IntPtr, nearHint As IntPtr, size As UInteger) As IntPtr
        If nearHint <> IntPtr.Zero Then
            Dim baseHint As Long = (nearHint.ToInt64() + &H1000000L) And Not &HFFFFL
            For step_ = 0 To 63   ' probe up to 4MB above the initial hint
                Dim tryAddr As New IntPtr(baseHint + CLng(step_) * &H10000L)
                Dim r As IntPtr = VirtualAllocEx(hProc, tryAddr, New UIntPtr(size),
                    MEM_COMMIT Or MEM_RESERVE, PAGE_EXECUTE_READWRITE)
                If r <> IntPtr.Zero Then Return r
            Next
        End If
        Return VirtualAllocEx(hProc, IntPtr.Zero, New UIntPtr(size),
            MEM_COMMIT Or MEM_RESERVE, PAGE_EXECUTE_READWRITE)
    End Function

    ' ── log helper ────────────────────────────────────────────────────────

    Private Sub Log(msg As String)
        _log?.Invoke("[AAD] " & msg)
    End Sub

End Class
