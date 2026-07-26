' x86/x64 hardware breakpoints via the DR0-DR3 debug registers.  Sibling to
' BreakpointManager (software INT3 patching), owned by DebugSession.
'
' Model:
'   The CPU has four per-thread breakpoint slots (DR0..DR3), each holding an
'   address.  DR7 is the shared config word: L0..L3 enable the slots, and each
'   slot gets a 4-bit (RW, LEN) field.  When the CPU is about to execute /
'   read / write an address that matches an enabled slot's condition, it
'   raises #DB (EXCEPTION_SINGLE_STEP on Windows) with the matching Bx bit
'   set in DR6.
'
'   DR registers are PER THREAD.  Setting a BP means writing it to every
'   thread the target currently has AND to every thread it creates later.
'   DebugSession threads (via its _tids set + CREATE_THREAD_DEBUG_EVENT
'   handler) call ApplyToThread(tid) to keep them in sync.
'
'   Only 4 slots.  Set() rejects the 5th BP with a clear error rather than
'   silently dropping one.
'
' Hit protocol (in DebugSession):
'   1. EXCEPTION_SINGLE_STEP arrives; DR6's low four bits identify which slot
'      (0..3) hit.  We read+clear DR6 via XExeAndXDll.ReadAndClearDr6 to keep
'      the sticky Bx bits from confusing the next hit.
'   2. For EXECUTE breakpoints, the RIP already points AT the instruction
'      that fired (unlike INT3, which is a trap-past).  Setting RF (EFlags
'      bit 16) via SetThreadResumeFlag on the resume prevents the CPU from
'      re-triggering the same DR before that instruction retires.  Failing
'      to set RF is the classic hw-BP infinite loop.
'   3. Read/write watchpoints (DATA BPs) fire AFTER the memory access
'      retires, so RIP points past the offender.  No RF needed — the next
'      access is a different instruction.
Imports System.Runtime.InteropServices

Public Class HardwareBreakpointManager

    ' DR7 field encodings.
    ' RW bits per slot (2 bits):  00=execute, 01=write, 11=read/write.
    '   10 = "I/O port" — legal only when CR4.DE is set; do not use.
    ' LEN bits per slot (2 bits): 00=1B, 01=2B, 10=8B, 11=4B (yes, 8 and 4
    '   are swapped from the "obvious" order; that's the actual encoding).
    ' Execute BPs must have LEN=00 and the address must be the exact insn
    '   start.  Data BPs must have their address aligned to LEN.
    Public Enum HwBpType
        Execute = 0
        Write = 1
        ReadWrite = 3
    End Enum

    Public Enum HwBpLen
        Byte1 = 0
        Byte2 = 1
        Byte8 = 2
        Byte4 = 3
    End Enum

    Public Class HwBreakpoint
        Public Property Slot As Integer            ' 0..3
        Public Property Address As IntPtr
        Public Property BpType As HwBpType
        Public Property BpLen As HwBpLen
        Public Property Enabled As Boolean = True
        Public Property Label As String = ""
        ' Optional silent handler.  When the BP fires and this is set,
        ' DebugSession invokes it with (HitInfo, hProcess, tid).  Return
        ' True to auto-continue without surfacing the hit as a UI stop;
        ' False (or Nothing) surfaces the hit normally.  Used by the
        ' Unpacker's VirtualProtect-hook OEP catcher: the NtProtectVM
        ' entry BP fires hundreds of times during target startup, each
        ' silently inspected and passed through, and only the eventual
        ' OEP execute BP (which does NOT set this handler) surfaces.
        Public Property SilentHandler As Func(Of HitInfo, IntPtr, UInteger, Boolean)
    End Class

    Private ReadOnly _slots(3) As HwBreakpoint    ' Nothing = free
    Private ReadOnly _lock As New Object()

    ' TID set kept in lockstep with DebugSession's thread tracking so a hw-BP
    ' Set() can broadcast to every currently live thread.  DebugSession
    ' pushes TIDs in via RegisterThread / UnregisterThread; we don't
    ' enumerate here because Toolhelp misses freshly-created threads whose
    ' CREATE_THREAD_DEBUG_EVENT hasn't been processed yet.
    Private ReadOnly _tids As New HashSet(Of UInteger)()
    Private ReadOnly _pid As Integer

    ' Length in bytes of the last hit's slot.  Filled in by OnHit so the
    ' debug loop can decide whether an RF is needed on resume.
    Public Class HitInfo
        Public Property Slot As Integer
        Public Property Address As IntPtr
        Public Property BpType As HwBpType
        Public Property Label As String
        ' Populated by OnHit so DebugSession can invoke the silent
        ' handler (if any) without a second lookup.  Nothing = surface
        ' normally (the vast majority of BPs).
        Public Property SilentHandler As Func(Of HitInfo, IntPtr, UInteger, Boolean)
    End Class

    Public Sub New(processId As Integer)
        _pid = processId
    End Sub

    Public ReadOnly Property Breakpoints As IEnumerable(Of HwBreakpoint)
        Get
            SyncLock _lock
                Return _slots.Where(Function(b) b IsNot Nothing).ToList()
            End SyncLock
        End Get
    End Property

    Public Function IsHwBreakpointAt(addr As IntPtr) As Boolean
        SyncLock _lock
            Return _slots.Any(Function(b) b IsNot Nothing AndAlso b.Address = addr)
        End SyncLock
    End Function

    Public Sub RegisterThread(tid As UInteger)
        SyncLock _lock
            If Not _tids.Add(tid) Then Return
            ' Only push DR state to the new thread if we actually have any
            ' BPs armed.  A modern XAML app (Notepad, Terminal, anything
            ' WinUI) spawns 100+ threadpool workers at startup — each
            ' Get/SetThreadContext round-trip costs ~2-3ms, so blindly
            ' applying an empty DR state to every one adds ~300ms of pure
            ' overhead for zero benefit.  Threads created AFTER the first
            ' Set() will still get the state — they're in _tids by the time
            ' Set()'s broadcast runs.
            If HasAnyEnabledSlot_Locked() Then ApplyToThread_Locked(tid)
        End SyncLock
    End Sub

    Private Function HasAnyEnabledSlot_Locked() As Boolean
        For i As Integer = 0 To 3
            If _slots(i) IsNot Nothing AndAlso _slots(i).Enabled Then Return True
        Next
        Return False
    End Function

    Public Sub UnregisterThread(tid As UInteger)
        SyncLock _lock
            _tids.Remove(tid)
        End SyncLock
    End Sub

    ' Sets a hardware BP.  Returns "" on success, or an error string.
    ' oneShot isn't offered — DR-based BPs are typically kept armed; the
    ' step-over path stays on the software BP manager, which is unlimited.
    Public Function [Set](addr As IntPtr, bpType As HwBpType, bpLen As HwBpLen,
                          Optional label As String = "",
                          Optional silentHandler As Func(Of HitInfo, IntPtr, UInteger, Boolean) = Nothing) As String
        SyncLock _lock
            ' Idempotent if the exact address is already armed — update the
            ' condition/length/label/handler in place.
            For i As Integer = 0 To 3
                If _slots(i) IsNot Nothing AndAlso _slots(i).Address = addr Then
                    _slots(i).BpType = bpType
                    _slots(i).BpLen = bpLen
                    _slots(i).Enabled = True
                    If Not String.IsNullOrEmpty(label) Then _slots(i).Label = label
                    _slots(i).SilentHandler = silentHandler
                    Return BroadcastAllThreads_Locked()
                End If
            Next

            Dim free As Integer = -1
            For i As Integer = 0 To 3
                If _slots(i) Is Nothing Then free = i : Exit For
            Next
            If free < 0 Then Return "All 4 hardware breakpoint slots are in use — clear one first."

            ' Alignment check for data BPs.  Execute BPs must be LEN=1.
            If bpType = HwBpType.Execute AndAlso bpLen <> HwBpLen.Byte1 Then
                Return "Execute hardware breakpoints require length 1."
            End If
            Dim widthBytes As Integer = LenToBytes(bpLen)
            If bpType <> HwBpType.Execute AndAlso widthBytes > 1 Then
                Dim mask As Long = CLng(widthBytes - 1)
                If (addr.ToInt64() And mask) <> 0L Then
                    Return $"Data breakpoint address 0x{addr.ToInt64():X} must be aligned to {widthBytes} bytes."
                End If
            End If

            _slots(free) = New HwBreakpoint() With {
                .Slot = free,
                .Address = addr,
                .BpType = bpType,
                .BpLen = bpLen,
                .Enabled = True,
                .Label = If(label, ""),
                .SilentHandler = silentHandler
            }
            Return BroadcastAllThreads_Locked()
        End SyncLock
    End Function

    Public Function Clear(addr As IntPtr) As String
        SyncLock _lock
            For i As Integer = 0 To 3
                If _slots(i) IsNot Nothing AndAlso _slots(i).Address = addr Then
                    _slots(i) = Nothing
                    Return BroadcastAllThreads_Locked()
                End If
            Next
            Return "no such hardware breakpoint"
        End SyncLock
    End Function

    Public Function ClearAll() As String
        SyncLock _lock
            For i As Integer = 0 To 3 : _slots(i) = Nothing : Next
            Return BroadcastAllThreads_Locked()
        End SyncLock
    End Function

    ' Called by DebugSession on EXCEPTION_SINGLE_STEP.  Reads DR6 on the
    ' faulting thread; if any of B0-B3 is set, returns the matching
    ' HitInfo (and DR6 has been cleared already so the next hit is clean).
    ' Returns Nothing when the single-step wasn't a hw-BP — the caller
    ' should then treat it as a normal trap-flag step (BP re-arm / step-into).
    Public Function OnHit(tid As UInteger) As HitInfo
        Dim dr6 As ULong = 0UL
        Dim err = XExeAndXDll.ReadAndClearDr6(tid, _pid, dr6)
        If err <> "" Then Return Nothing
        If (dr6 And &HFUL) = 0UL Then Return Nothing   ' none of B0-B3 set

        SyncLock _lock
            For i As Integer = 0 To 3
                If (dr6 And (1UL << i)) = 0UL Then Continue For
                Dim bp = _slots(i)
                If bp Is Nothing OrElse Not bp.Enabled Then Continue For
                Return New HitInfo() With {
                    .Slot = i,
                    .Address = bp.Address,
                    .BpType = bp.BpType,
                    .Label = bp.Label,
                    .SilentHandler = bp.SilentHandler
                }
            Next
        End SyncLock
        Return Nothing
    End Function

    ' Applies the current slot state to every registered thread.  Returns
    ' "" if all succeeded, otherwise the first error (later ones logged
    ' by caller via best-effort continuation).
    Private Function BroadcastAllThreads_Locked() As String
        Dim firstErr As String = ""
        For Each tid In _tids.ToArray()
            Dim e = ApplyToThread_Locked(tid)
            If e <> "" AndAlso firstErr = "" Then firstErr = e
        Next
        Return firstErr
    End Function

    Private Function ApplyToThread_Locked(tid As UInteger) As String
        Dim dr0 As ULong = 0UL, dr1 As ULong = 0UL, dr2 As ULong = 0UL, dr3 As ULong = 0UL
        Dim dr7 As ULong = 0UL

        ' Bit 10 of DR7 is reserved-must-be-1 (Intel SDM).  GE (bit 9) and
        ' LE (bit 8) are "exact breakpoint match" on i386-era CPUs and
        ' ignored on modern parts — set GE for good measure.
        dr7 = &H200UL Or (1UL << 10)

        For i As Integer = 0 To 3
            Dim bp = _slots(i)
            If bp Is Nothing OrElse Not bp.Enabled Then Continue For

            Select Case i
                Case 0 : dr0 = CULng(bp.Address.ToInt64())
                Case 1 : dr1 = CULng(bp.Address.ToInt64())
                Case 2 : dr2 = CULng(bp.Address.ToInt64())
                Case 3 : dr3 = CULng(bp.Address.ToInt64())
            End Select

            ' L0..L3: bits 0, 2, 4, 6.  Local enable is what per-thread hw
            ' BPs need; G0..G3 (global) would apply across task switches and
            ' aren't relevant to a debugger driving specific threads.
            dr7 = dr7 Or (1UL << (i * 2))

            ' RW field: DR7 bits 16, 20, 24, 28 (each 2 bits, +2 for high bit).
            Dim rwShift As Integer = 16 + (i * 4)
            dr7 = dr7 Or (CULng(bp.BpType) << rwShift)

            ' LEN field: DR7 bits 18, 22, 26, 30 (each 2 bits).
            Dim lenShift As Integer = 18 + (i * 4)
            dr7 = dr7 Or (CULng(bp.BpLen) << lenShift)
        Next

        Return XExeAndXDll.SetThreadDebugRegisters(tid, _pid, dr0, dr1, dr2, dr3, dr7)
    End Function

    Private Shared Function LenToBytes(l As HwBpLen) As Integer
        Select Case l
            Case HwBpLen.Byte1 : Return 1
            Case HwBpLen.Byte2 : Return 2
            Case HwBpLen.Byte4 : Return 4
            Case HwBpLen.Byte8 : Return 8
            Case Else : Return 1
        End Select
    End Function

End Class
