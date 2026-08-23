Imports System.Runtime.InteropServices

' Software breakpoints on top of DebugSession.  Set = patch target memory
' with a 1-byte INT3 (0xCC), remembering the original byte so we can restore
' it on clear or step-over.  Clear = write the original byte back.
'
' The step-over-BP protocol (the tricky part) is orchestrated by DebugSession:
'   1.  Target hits our 0xCC → EXCEPTION_BREAKPOINT with ExceptionAddress = the
'       address we set.  RIP already points past the INT3 (INT3 is a trap,
'       Windows advances RIP through it), so we roll RIP back by one.
'   2.  We restore the original byte at that address, register the thread as
'       "needs re-arm" in _reArm, set the trap flag on that thread, and
'       ContinueDebugEvent(DBG_CONTINUE).
'   3.  Target executes the original instruction, then EXCEPTION_SINGLE_STEP
'       fires from the trap flag.  DebugSession sees the thread in _reArm,
'       re-writes the 0xCC, clears the flag, ContinueDebugEvent(DBG_CONTINUE).
'   4.  The single-step is swallowed — we don't surface it to the UI, since
'       the user asked for a breakpoint, not a step.
'
' All memory writes go through a VirtualProtectEx(PAGE_EXECUTE_READWRITE) →
' WriteProcessMemory → VirtualProtectEx(restore) sandwich because code
' sections are usually PAGE_EXECUTE_READ, and while WriteProcessMemory can
' sometimes patch through anyway (kernel is lenient with debug handles),
' explicitly flipping the page is portable and doesn't rely on that quirk.
Public Class BreakpointManager

    Private Const PAGE_EXECUTE_READWRITE As UInteger = &H40UI

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function VirtualProtectEx(hProcess As IntPtr,
                                              lpAddress As IntPtr,
                                              dwSize As UIntPtr,
                                              flNewProtect As UInteger,
                                              ByRef lpflOldProtect As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function ReadProcessMemory(hProcess As IntPtr,
                                               lpBaseAddress As IntPtr,
                                               lpBuffer As Byte(),
                                               nSize As UIntPtr,
                                               ByRef lpNumberOfBytesRead As UIntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function WriteProcessMemory(hProcess As IntPtr,
                                                lpBaseAddress As IntPtr,
                                                lpBuffer As Byte(),
                                                nSize As UIntPtr,
                                                ByRef lpNumberOfBytesWritten As UIntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function FlushInstructionCache(hProcess As IntPtr,
                                                    lpBaseAddress As IntPtr,
                                                    dwSize As UIntPtr) As Boolean
    End Function

    Public Class Breakpoint
        Public Property Address As IntPtr
        Public Property OriginalByte As Byte
        Public Property Enabled As Boolean = True
        ' User-facing name — "ntdll!NtCreateFile" from the "Set BP At…" dialog,
        ' "user click" from the disasm right-click path, "step-over" for temp
        ' BPs the step-over path plants.  Displayed in the BP list pane.
        Public Property Label As String = ""
        ' Temp BPs (one-shot) auto-clear on first hit.  Used by step-over so
        ' the CALL's return address doesn't linger as a permanent BP.
        Public Property OneShot As Boolean = False
        ' Silent inspection hook.  DebugSession invokes it with
        ' (Breakpoint, hProcess, tid) immediately after OnBreakpointHit
        ' rolled RIP back and restored the original byte.  Return True to
        ' suppress the UI stop entirely — the loop will still run the same
        ' TF single-step + re-arm dance as a normal Continue, but never
        ' raises StateChanged(Stopped).  Return False (or Nothing) to fall
        ' through to normal handling and surface the stop.
        '
        ' Semantics deliberately mirror HardwareBreakpointManager.HwBreakpoint.
        ' SilentHandler so AAD / Unpacker hooks can move between the SW and
        ' HW BP paths without rewriting the handler.
        Public Property SilentHandler As Func(Of Breakpoint, IntPtr, UInteger, Boolean)
    End Class

    Private ReadOnly _hProcess As IntPtr
    Private ReadOnly _bps As New Dictionary(Of Long, Breakpoint)
    ' TID → address that just hit a BP and needs to be re-armed after the
    ' pending single-step.  Multiple threads may have hits pending at once
    ' if they raced across the same instruction.
    Private ReadOnly _reArm As New Dictionary(Of UInteger, Long)

    Public Sub New(hProcess As IntPtr)
        _hProcess = hProcess
    End Sub

    Public ReadOnly Property Breakpoints As IEnumerable(Of Breakpoint)
        Get
            SyncLock _bps
                Return _bps.Values.ToList()
            End SyncLock
        End Get
    End Property

    Public Function IsBreakpointAt(addr As IntPtr) As Boolean
        SyncLock _bps
            Return _bps.ContainsKey(addr.ToInt64())
        End SyncLock
    End Function

    ' Sets a BP.  On success returns "" and the address is guaranteed to be
    ' patched with 0xCC.  On any read/write/protect failure returns an error
    ' string; no state change is committed.
    Public Function [Set](addr As IntPtr,
                          Optional label As String = "",
                          Optional oneShot As Boolean = False,
                          Optional silentHandler As Func(Of Breakpoint, IntPtr, UInteger, Boolean) = Nothing) As String
        SyncLock _bps
            If _bps.ContainsKey(addr.ToInt64()) Then
                ' Already set — just update the label and re-enable.  Don't
                ' re-read the original byte (would clobber it with 0xCC if
                ' the BP is currently armed).
                Dim existing = _bps(addr.ToInt64())
                existing.Enabled = True
                If Not String.IsNullOrEmpty(label) Then existing.Label = label
                If oneShot Then existing.OneShot = True
                ' Only replace SilentHandler when the caller provided one —
                ' Nothing means "leave the existing hook alone", not "clear it".
                If silentHandler IsNot Nothing Then existing.SilentHandler = silentHandler
                Dim writeErr = WriteBytesUnprotected(addr, {&HCCUS})
                Return writeErr
            End If

            Dim readBuf(0) As Byte
            Dim bytesRead As UIntPtr = UIntPtr.Zero
            If Not ReadProcessMemory(_hProcess, addr, readBuf, CType(1, UIntPtr), bytesRead) Then
                Return $"ReadProcessMemory @ 0x{addr.ToInt64():X} failed (err {Marshal.GetLastWin32Error()})"
            End If

            Dim writeErr2 = WriteBytesUnprotected(addr, {&HCCUS})
            If writeErr2 <> "" Then Return writeErr2

            _bps(addr.ToInt64()) = New Breakpoint() With {
                .Address = addr,
                .OriginalByte = readBuf(0),
                .Enabled = True,
                .Label = If(label, ""),
                .OneShot = oneShot,
                .SilentHandler = silentHandler
            }
            Return ""
        End SyncLock
    End Function

    ' Removes a BP and restores the original byte at that address.
    Public Function Clear(addr As IntPtr) As String
        SyncLock _bps
            Dim bp As Breakpoint = Nothing
            If Not _bps.TryGetValue(addr.ToInt64(), bp) Then Return "no such breakpoint"
            Dim err = WriteBytesUnprotected(addr, {bp.OriginalByte})
            _bps.Remove(addr.ToInt64())
            Return err
        End SyncLock
    End Function

    ' Called by DebugSession when it sees EXCEPTION_BREAKPOINT.  Returns the
    ' matching Breakpoint if it's one of ours (already restored the original
    ' byte and marked the thread for re-arm).  Returns Nothing if the address
    ' isn't in our map — caller should treat as a target-native breakpoint.
    Public Function OnBreakpointHit(addr As IntPtr, tid As UInteger) As Breakpoint
        SyncLock _bps
            Dim bp As Breakpoint = Nothing
            If Not _bps.TryGetValue(addr.ToInt64(), bp) Then Return Nothing
            If Not bp.Enabled Then Return Nothing

            ' Restore the original byte so the target can execute the real
            ' instruction on the next resume.  Failure here means we can't
            ' meaningfully continue at this BP — surface as "not ours" so
            ' the debug loop passes the exception through unchanged.
            Dim err = WriteBytesUnprotected(addr, {bp.OriginalByte})
            If err <> "" Then Return Nothing

            If bp.OneShot Then
                _bps.Remove(addr.ToInt64())
                ' No re-arm for one-shots — original byte stays put.
            Else
                _reArm(tid) = addr.ToInt64()
            End If
            Return bp
        End SyncLock
    End Function

    ' Called on EXCEPTION_SINGLE_STEP.  Returns True if this thread was in
    ' the middle of a BP re-arm (in which case the caller should silently
    ' DBG_CONTINUE without surfacing the single-step as a real stop).
    Public Function OnSingleStep(tid As UInteger) As Boolean
        SyncLock _bps
            Dim addrLong As Long
            If Not _reArm.TryGetValue(tid, addrLong) Then Return False
            _reArm.Remove(tid)
            ' Re-write the 0xCC so subsequent executions of this instruction
            ' hit the breakpoint again.
            Dim bp As Breakpoint = Nothing
            If _bps.TryGetValue(addrLong, bp) AndAlso bp.Enabled Then
                WriteBytesUnprotected(New IntPtr(addrLong), {&HCCUS})
            End If
            Return True
        End SyncLock
    End Function

    ' VirtualProtect(RWX) → WriteProcessMemory → FlushInstructionCache →
    ' VirtualProtect(restore).  Errors return a message string so the caller
    ' can decide whether to propagate; empty string on success.
    Private Function WriteBytesUnprotected(addr As IntPtr, bytes As Byte()) As String
        Dim size = CType(CUInt(bytes.Length), UIntPtr)
        Dim oldProt As UInteger = 0
        If Not VirtualProtectEx(_hProcess, addr, size, PAGE_EXECUTE_READWRITE, oldProt) Then
            Return $"VirtualProtectEx(RWX) @ 0x{addr.ToInt64():X} failed (err {Marshal.GetLastWin32Error()})"
        End If
        Try
            Dim bytesWritten As UIntPtr = UIntPtr.Zero
            If Not WriteProcessMemory(_hProcess, addr, bytes, size, bytesWritten) Then
                Return $"WriteProcessMemory @ 0x{addr.ToInt64():X} failed (err {Marshal.GetLastWin32Error()})"
            End If
            ' Code page — flush so subsequent execution sees the patched byte
            ' instead of a cached-through-the-decoder version.
            FlushInstructionCache(_hProcess, addr, size)
            Return ""
        Finally
            Dim ignored As UInteger = 0
            VirtualProtectEx(_hProcess, addr, size, oldProt, ignored)
        End Try
    End Function

End Class
