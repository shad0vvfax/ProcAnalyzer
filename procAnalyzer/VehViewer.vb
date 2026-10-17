Option Strict On
Option Infer On

Imports System.ComponentModel
Imports System.Diagnostics
Imports System.IO
Imports System.Runtime.InteropServices
Imports Iced.Intel

' Vectored Exception Handler (VEH) enumeration for a target process.
'
' Windows keeps registered VEH handlers in a per-process linked list at
' ntdll!LdrpVectorHandlerList.  The handler pointer stored in each node is
' XOR-obfuscated with the target's ProcessCookie so a naive memory dump
' doesn't leak function addresses.  This module:
'
'   1. Finds LdrpVectorHandlerList's RVA in ntdll's PDB (via
'      SymbolResolver.LookupSymbolRva).
'   2. Adds it to our own ntdll base — safe because on x64 Windows 10/11,
'      ntdll is a KnownDLL loaded at the same VA in every native process
'      for the current boot.  (WoW64 targets are out of scope for v1 —
'      their VEH list lives in the 32-bit ntdll at a different address.)
'   3. Reads the list-head structure from the target's memory.
'   4. Retrieves the target's ProcessCookie via
'      NtQueryInformationProcess(ProcessCookie=36) — that's the same
'      cookie RtlEncodePointer XORs handler pointers with.
'   5. Walks the doubly-linked list, decoding each handler by
'      re-XOR-ing with the cookie.  Returns a list of raw addresses;
'      resolving those to module!symbol is the form's job (using
'      the same SymbolResolver plumbing).
'
' Limits:
'   * x64 native targets only.  32-bit / WoW64 not supported in v1.
'   * Requires DbgHelp to fetch ntdll's PDB (first run downloads from
'     msdl.microsoft.com).  Fails cleanly if unavailable.
'   * LdrpVectorHandlerList is an internal symbol.  If a future Windows
'     PDB strips it, the lookup fails cleanly — no silent bad reads.
Public Module VehViewer

    Private Const PROCESS_QUERY_INFORMATION As UInteger = &H400UI
    ' LIMITED is enough for ProcessBasicInformation + the VM reads we do;
    ' the stricter QUERY_INFORMATION flag used to make PPL / low-integrity
    ' targets refuse the OpenProcess for no gain. Keep QUERY_INFORMATION
    ' as a fallback for environments where LIMITED is somehow unavailable.
    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI
    Private Const PROCESS_VM_READ As UInteger = &H10UI

    ' ProcessBasicInformation is the info class that returns PebBaseAddress
    ' for a cross-process query.  ProcessCookie (36) also exists but the
    ' kernel rejects it with STATUS_ACCESS_DENIED unless the handle refers
    ' to the CURRENT process — so cross-process cookie retrieval has to go
    ' through the PEB instead.
    Private Const ProcessBasicInformationClass As Integer = 0
    Private Const ProcessCookieInfoClass As Integer = 36

    ' Layout of LdrpVectorHandlerList on Win10/11 x64 (public research):
    '     +0   RTL_SRWLOCK         Lock                       (8 bytes)
    '     +8   LIST_ENTRY          VectoredExceptionList      (16 bytes)
    '     +24  LIST_ENTRY          VectoredContinueList       (16 bytes)
    ' Each VECTORED_HANDLER_ENTRY node in either list:
    '     +0   LIST_ENTRY          Entry                      (16 bytes)
    '     +16  ULONG               RefCount                    (4 bytes)
    '     +20  ULONG               Padding                     (4 bytes)
    '     +24  PVOID               EncodedHandler              (8 bytes)   ← XOR cookie
    ' The Entry field is the field used by the list head as its Flink/Blink
    ' — we translate Flink back into a node pointer by subtracting the
    ' offset of Entry (which is 0), so no adjustment needed here.
    ' Entry-struct field offsets are DISCOVERED at first use — see
    ' DiscoverLayouts.  Hardcoding them was fragile: the Windows 11 24H2
    ' VECTORED_HANDLER_ENTRY layout doesn't match what public sources say,
    ' so we probe our own registered handler at runtime and match by
    ' expected XOR-encoded value.  Same story for PEB.ProcessCookie's
    ' offset: we get our own cookie via ProcessCookie info class (which
    ' DOES work for NtCurrentProcess) then scan our own PEB for it.
    Private _pebCookieOffset As Integer = -1
    Private _entryHandlerOffset As Integer = -1
    Private _entryRefCountOffset As Integer = -1
    ' Modern Windows uses RtlEncodeSystemPointer for the vectored-handler
    ' pointer: Encoded = ROR(Ptr XOR Cookie, Cookie & 0x3F).  Rotation
    ' amount is discovered together with the offset — see DiscoverLayouts.
    Private _encodeRotation As Integer = 0
    ' If the encoding cookie is stored in KUSER_SHARED_DATA (system-wide,
    ' fixed VA 0x7FFE0000+0x330), this holds the offset within that page;
    ' otherwise -1 and we fall back to PEB.  KUSER_SHARED_DATA is mapped
    ' identically in every process so the value the discovery finds in
    ' OUR process is the same value the target sees.
    Private _kuserCookieOffset As Integer = -1
    ' Absolute VA in ntdll's writable data where the cookie lives, when
    ' neither KUSER_SHARED_DATA nor PEB holds it.  Same VA in target
    ' since ntdll is a KnownDLL.
    Private _ntdllCookieVa As ULong = 0UL
    Private Const KUSER_SHARED_DATA_VA As ULong = &H7FFE0000UL
    Private Const KUSER_SHARED_DATA_COOKIE_OFFSET As Integer = &H330

    Private Function Rol64(v As ULong, k As Integer) As ULong
        Dim shift = k And 63
        If shift = 0 Then Return v
        Return (v << shift) Or (v >> (64 - shift))
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Shared helpers for other viewers that need to decode a pointer that
    ' Windows protected with RtlEncodeSystemPointer — SehViewer in particular
    ' needs this for the RF_CALLBACK Callback slot (RtlInstallFunctionTable-
    ' Callback encodes it with the same scheme as a vectored handler).
    '
    ' The decode is Ptr = ROL64(Encoded, Cookie & 0x3F) XOR Cookie, where
    ' the rotation is derived from the TARGET's cookie (not ours) — see the
    ' WalkList comment above for why.
    ' ─────────────────────────────────────────────────────────────────────
    Public Function DecodeSystemPointer(encoded As ULong, cookie As UInteger) As ULong
        If encoded = 0UL Then Return 0UL
        Dim rot As Integer = CInt(cookie And &H3FUI)
        Return Rol64(encoded, rot) Xor CULng(cookie)
    End Function

    ' Reads the target process's RtlEncodeSystemPointer cookie using whichever
    ' source VehViewer's self-discovery located (KUSER_SHARED_DATA, PEB, or
    ' an ntdll data page).  Lazily runs discovery if needed.  Returns False
    ' with a specific error if discovery or the read fails; callers already
    ' holding a PROCESS_VM_READ handle can skip opening their own.
    Public Function TryReadTargetProcessCookie(hProc As IntPtr,
                                                ByRef cookie As UInteger,
                                                ByRef errorMessage As String,
                                                Optional debugAction As Action(Of String) = Nothing) As Boolean
        cookie = 0UI
        errorMessage = Nothing
        If hProc = IntPtr.Zero Then
            errorMessage = "TryReadTargetProcessCookie: null process handle."
            Return False
        End If
        If Not DiscoverLayouts(debugAction) Then
            errorMessage = "VehViewer self-discovery of cookie location failed — cannot decode RtlEncodeSystemPointer-protected fields."
            Return False
        End If
        Return TryReadTargetProcessCookieCore(hProc, cookie, errorMessage)
    End Function

    ' Assumes DiscoverLayouts has already succeeded — walks the discovered
    ' source and reads 4 bytes.  Factored out so EnumerateVectoredHandlers
    ' and the public TryReadTargetProcessCookie share one implementation.
    Private Function TryReadTargetProcessCookieCore(hProc As IntPtr,
                                                     ByRef cookie As UInteger,
                                                     ByRef errorMessage As String) As Boolean
        cookie = 0UI
        If _kuserCookieOffset >= 0 Then
            Dim kuserBytes(3) As Byte
            If Not ReadBytes(hProc,
                             New IntPtr(CLng(KUSER_SHARED_DATA_VA + CULng(_kuserCookieOffset))),
                             kuserBytes) Then
                errorMessage = "Failed to read KUSER_SHARED_DATA.Cookie in target."
                Return False
            End If
            cookie = BitConverter.ToUInt32(kuserBytes, 0)
            Return True
        ElseIf _ntdllCookieVa <> 0UL Then
            Dim buf(3) As Byte
            If Not ReadBytes(hProc, New IntPtr(CLng(_ntdllCookieVa)), buf) Then
                errorMessage = $"Failed to read cookie at ntdll VA 0x{_ntdllCookieVa:X} in target."
                Return False
            End If
            cookie = BitConverter.ToUInt32(buf, 0)
            Return True
        Else
            Dim pbiSize As Integer = Marshal.SizeOf(GetType(PROCESS_BASIC_INFORMATION))
            Dim pbiBuf = Marshal.AllocHGlobal(pbiSize)
            Dim pebBase As IntPtr
            Try
                Dim ret As UInteger = 0
                Dim status = NtQueryInformationProcess(hProc, ProcessBasicInformationClass,
                                                        pbiBuf, CUInt(pbiSize), ret)
                If status <> 0 Then
                    errorMessage = $"NtQueryInformationProcess(ProcessBasicInformation) failed: NTSTATUS 0x{status:X8}"
                    Return False
                End If
                pebBase = Marshal.PtrToStructure(Of PROCESS_BASIC_INFORMATION)(pbiBuf).PebBaseAddress
            Finally
                Marshal.FreeHGlobal(pbiBuf)
            End Try
            If pebBase = IntPtr.Zero Then
                errorMessage = "PEB base address was NULL — target may be a system / minimal process."
                Return False
            End If
            Dim cookieBytes(3) As Byte
            If Not ReadBytes(hProc, IntPtr.Add(pebBase, _pebCookieOffset), cookieBytes) Then
                errorMessage = $"Failed to read PEB.ProcessCookie at 0x{pebBase.ToInt64() + _pebCookieOffset:X}."
                Return False
            End If
            cookie = BitConverter.ToUInt32(cookieBytes, 0)
            Return True
        End If
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' P/Invoke
    ' ─────────────────────────────────────────────────────────────────────
    <DllImport("kernel32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function GetModuleHandleW(lpModuleName As String) As IntPtr
    End Function

    ' Two distinct vectored-exception-handler stubs.  Two different thunks
    ' let us derive the XOR cookie WITHOUT knowing it up front — see
    ' DiscoverLayouts.  Neither ever runs; we unregister before returning.
    Private Delegate Function VectoredHandlerDelegate(ExceptionInfo As IntPtr) As Integer
    Private ReadOnly _stubHandler1 As VectoredHandlerDelegate = Function(ei) 0    ' EXCEPTION_CONTINUE_SEARCH
    Private ReadOnly _stubHandler2 As VectoredHandlerDelegate = Function(ei) 0
    ' Kept as alias for the VEH-list-head probe (ProbeListEntry).
    Private ReadOnly _stubHandler As VectoredHandlerDelegate = _stubHandler1

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function AddVectoredExceptionHandler(First As UInteger, Handler As IntPtr) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function RemoveVectoredExceptionHandler(Handler As IntPtr) As UInteger
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function AddVectoredContinueHandler(First As UInteger, Handler As IntPtr) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function RemoveVectoredContinueHandler(Handler As IntPtr) As UInteger
    End Function

    <StructLayout(LayoutKind.Sequential)>
    Private Structure MEMORY_BASIC_INFORMATION
        Public BaseAddress As IntPtr
        Public AllocationBase As IntPtr
        Public AllocationProtect As UInteger
        Public RegionSize As IntPtr
        Public State As UInteger
        Public Protect As UInteger
        Public Type As UInteger
    End Structure

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function VirtualQuery(lpAddress As IntPtr, ByRef lpBuffer As MEMORY_BASIC_INFORMATION,
                                  dwLength As IntPtr) As IntPtr
    End Function

    Private Const MEM_COMMIT As UInteger = &H1000UI

    ' SIZE_T params use IntPtr so the native 8-byte write to the out-param
    ' lands in a correctly-sized managed slot.  A `ByRef Integer` here would
    ' make kernel32!ReadProcessMemory scribble 4 bytes past the slot into
    ' adjacent stack, surfacing intermittently as ExecutionEngineException.
    <DllImport("kernel32.dll", EntryPoint:="ReadProcessMemory", SetLastError:=True)>
    Private Function ReadProcessMemorySized(hProcess As IntPtr, lpBaseAddress As IntPtr,
                                            lpBuffer As Byte(), nSize As IntPtr,
                                            ByRef lpNumberOfBytesRead As IntPtr) As Boolean
    End Function

    <DllImport("ntdll.dll")>
    Private Function NtQueryInformationProcess(ProcessHandle As IntPtr,
                                                ProcessInformationClass As Integer,
                                                ProcessInformation As IntPtr,
                                                ProcessInformationLength As UInteger,
                                                ByRef ReturnLength As UInteger) As Integer
    End Function

    ' PROCESS_BASIC_INFORMATION on x64:
    '   +0   ExitStatus       NTSTATUS   (4)  + pad (4)
    '   +8   PebBaseAddress   PVOID      (8)
    '   +16  AffinityMask     ULONG_PTR  (8)
    '   +24  BasePriority     KPRIORITY  (4)  + pad (4)
    '   +32  UniqueProcessId  ULONG_PTR  (8)
    '   +40  ParentPid        ULONG_PTR  (8)
    ' Total 48 bytes.
    <StructLayout(LayoutKind.Sequential)>
    Private Structure PROCESS_BASIC_INFORMATION
        Public ExitStatus As Integer
        Public Reserved0 As Integer
        Public PebBaseAddress As IntPtr
        Public AffinityMask As IntPtr
        Public BasePriority As Integer
        Public Reserved1 As Integer
        Public UniqueProcessId As IntPtr
        Public InheritedFromUniqueProcessId As IntPtr
    End Structure

    ' ─────────────────────────────────────────────────────────────────────
    ' Public result types
    ' ─────────────────────────────────────────────────────────────────────
    Public Class VehEntry
        Public Property Kind As String = String.Empty       ' "Exception" or "Continue"
        Public Property Index As Integer
        Public Property NodeAddress As ULong                ' target VA of the VECTORED_HANDLER_ENTRY
        Public Property EncodedHandler As ULong
        Public Property DecodedHandler As ULong
        Public Property RefCount As UInteger
    End Class

    Public Class VehResult
        Public Property Handlers As New List(Of VehEntry)
        Public Property ProcessCookie As UInteger           ' 32-bit; XOR value
        Public Property VehListEntryVa As ULong             ' address of VEH LIST_ENTRY inside head struct
        Public Property VchListEntryVa As ULong             ' address of VCH LIST_ENTRY inside head struct
        Public Property ErrorMessage As String = String.Empty
    End Class

    ' ─────────────────────────────────────────────────────────────────────
    ' Public entry point
    ' ─────────────────────────────────────────────────────────────────────
    Public Function EnumerateVeh(pid As Integer,
                                 Optional debugAction As Action(Of String) = Nothing,
                                 Optional ct As Threading.CancellationToken = Nothing) As VehResult
        Dim result As New VehResult()

        If IntPtr.Size <> 8 Then
            result.ErrorMessage = "VEH viewer requires a 64-bit host process."
            Return result
        End If

        ' Up-front liveness check — the process list in the main window does
        ' not auto-refresh, so a user can easily click a PID that has since
        ' exited.  Later OpenProcess calls would return "err 87" (parameter
        ' invalid) which reads as a code bug; name the actual condition.
        ' Process.GetProcessById throws ArgumentException when no process
        ' with that PID is running — exactly what we want to surface.
        If pid <= 0 Then
            result.ErrorMessage = "No process is loaded — select a process first."
            Return result
        End If
        Try
            Using p = Process.GetProcessById(pid)
                If p.HasExited Then
                    result.ErrorMessage = $"PID {pid} has exited (exit code {p.ExitCode}) — refresh the process list and pick a running target."
                    Return result
                End If
            End Using
        Catch ex As ArgumentException
            result.ErrorMessage = $"No process with PID {pid} is running — the process list is stale, refresh it and pick a running target."
            Return result
        Catch ex As InvalidOperationException
            ' Thrown by HasExited when the process is already gone between
            ' GetProcessById and HasExited — same user action.
            result.ErrorMessage = $"PID {pid} is no longer running — refresh the process list and pick a running target."
            Return result
        End Try

        ' 0. Discover struct field offsets on first call.  Both the entry
        '    layout and PEB.ProcessCookie offset have shifted enough between
        '    Win10 and Win11 24H2 that hardcoding either is unreliable.
        If Not DiscoverLayouts(debugAction) Then
            result.ErrorMessage = "Could not auto-discover VECTORED_HANDLER_ENTRY layout or PEB.ProcessCookie offset — see log for raw bytes."
            Return result
        End If

        ' 1. Find VEH + VCH LIST_ENTRY addresses via SELF-REGISTRATION.
        '    We call RtlAddVectoredExceptionHandler in our own process,
        '    which returns a pointer to the new node.  Since we insert at
        '    the front (First=1), our new entry's Blink points directly at
        '    the head's VEH LIST_ENTRY — no struct layout guessing, no
        '    disassembly, no PDBs.  Symmetric probe for the VCH list.
        '    ntdll is a KnownDLL so the address is identical in the target.
        Dim vehHead As ULong = 0UL, vchHead As ULong = 0UL
        If Not ProbeListEntry(True, vehHead, debugAction) Then
            result.ErrorMessage = "Could not probe VEH list head via self-registration.  AddVectoredExceptionHandler returned NULL — extremely unusual."
            Return result
        End If
        ProbeListEntry(False, vchHead, debugAction)   ' VCH probe is best-effort
        result.VehListEntryVa = vehHead
        result.VchListEntryVa = vchHead
        AppUtils.DebugLog("VEH", $"VEH list entry at 0x{vehHead:X}, VCH list entry at 0x{vchHead:X}", debugAction)

        ' 3. Open target with just what we need for read + cookie query.
        ' Try LIMITED first — works on more targets (PPL, low-integrity)
        ' and is sufficient for ProcessBasicInformation + VM reads. Fall
        ' back to the stricter flag if an environment ever rejects it.
        Dim hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION Or PROCESS_VM_READ, False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            hProc = OpenProcess(PROCESS_QUERY_INFORMATION Or PROCESS_VM_READ, False, CUInt(pid))
        End If
        If hProc = IntPtr.Zero Then
            Dim err = Marshal.GetLastWin32Error()
            result.ErrorMessage = $"OpenProcess({pid}) failed: {New Win32Exception(err).Message} (err {err})"
            Return result
        End If

        Try
            ' 4. Get target's cookie.  Shared with any other viewer that needs
            '    to decode RtlEncodeSystemPointer-protected fields (e.g. the
            '    SEH viewer's RF_CALLBACK Callback slot).
            Dim cookieErr As String = Nothing
            Dim cookie As UInteger = 0UI
            If Not TryReadTargetProcessCookieCore(hProc, cookie, cookieErr) Then
                result.ErrorMessage = cookieErr
                Return result
            End If
            result.ProcessCookie = cookie

            ' 5. Walk each list.  The LIST_ENTRY address itself IS the head
            '    of the circular list; read Flink from it to get the first
            '    real node (or Flink loops back to itself for an empty list).
            Dim vehBuf(15) As Byte
            If Not ct.IsCancellationRequested AndAlso ReadBytes(hProc, New IntPtr(CLng(vehHead)), vehBuf) Then
                Dim flink = BitConverter.ToUInt64(vehBuf, 0)
                WalkList(hProc, flink, vehHead, "Exception", result.ProcessCookie, result.Handlers, debugAction, ct)
            End If
            If vchHead <> 0UL AndAlso Not ct.IsCancellationRequested Then
                Dim vchBuf(15) As Byte
                If ReadBytes(hProc, New IntPtr(CLng(vchHead)), vchBuf) Then
                    Dim flink = BitConverter.ToUInt64(vchBuf, 0)
                    WalkList(hProc, flink, vchHead, "Continue", result.ProcessCookie, result.Handlers, debugAction, ct)
                End If
            End If
        Finally
            CloseHandle(hProc)
        End Try

        Dim vehCount = result.Handlers.Where(Function(h) h.Kind = "Exception").Count()
        Dim vchCount = result.Handlers.Where(Function(h) h.Kind = "Continue").Count()
        Dim cancelNote As String = If(ct.IsCancellationRequested, " [cancelled]", "")
        AppUtils.DebugLog("VEH",
            $"complete [PID {pid}]{cancelNote}: {result.Handlers.Count} handler(s) ({vehCount} VEH, {vchCount} VCH)",
            debugAction)
        Return result
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Internals
    ' ─────────────────────────────────────────────────────────────────────
    Private Sub WalkList(hProc As IntPtr, firstFlink As ULong, headEntryVa As ULong,
                         kind As String, cookie As UInteger,
                         out As List(Of VehEntry),
                         debugAction As Action(Of String),
                         ct As Threading.CancellationToken)
        Const MaxNodes As Integer = 256
        ' Buffer sized to cover the largest offset we might read plus 8.
        Dim bufSize As Integer = Math.Max(_entryHandlerOffset, _entryRefCountOffset) + 8
        Dim node As ULong = firstFlink
        Dim idx As Integer = 0
        While node <> 0UL AndAlso node <> headEntryVa AndAlso idx < MaxNodes AndAlso Not ct.IsCancellationRequested
            Dim entryBuf(bufSize - 1) As Byte
            If Not ReadBytes(hProc, New IntPtr(CLng(node)), entryBuf) Then
                AppUtils.DebugLog("VEH", $"read of node 0x{node:X} failed; aborting {kind} walk.", debugAction)
                Return
            End If

            Dim flink As ULong = BitConverter.ToUInt64(entryBuf, 0)
            Dim refCount As UInteger = 0UI
            If _entryRefCountOffset >= 0 Then refCount = BitConverter.ToUInt32(entryBuf, _entryRefCountOffset)
            Dim encoded As ULong = BitConverter.ToUInt64(entryBuf, _entryHandlerOffset)
            ' RtlEncodeSystemPointer decode — shared with SehViewer, which uses
            ' the same scheme on RF_CALLBACK's encoded Callback slot.  The
            ' rotation is baked into the TARGET's cookie (not ours); see the
            ' comment on DecodeSystemPointer for the full rationale.
            Dim decoded As ULong = DecodeSystemPointer(encoded, cookie)

            out.Add(New VehEntry With {
                .Kind = kind,
                .Index = idx,
                .NodeAddress = node,
                .EncodedHandler = encoded,
                .DecodedHandler = decoded,
                .RefCount = refCount
            })

            node = flink
            idx += 1
        End While

        If idx = MaxNodes Then
            AppUtils.DebugLog("VEH", $"{kind} walk truncated at {MaxNodes} nodes — list may be corrupt.", debugAction)
        End If
    End Sub

    Private Function ReadBytes(hProc As IntPtr, addr As IntPtr, buf As Byte()) As Boolean
        ' Use the correctly-sized alias so the SIZE_T* out parameter lands in a
        ' real 8-byte slot (see ReadProcessMemorySized above).  Every VehViewer
        ' RPM funnel runs through here, so one change buys back the whole module.
        Dim readN As IntPtr = IntPtr.Zero
        Dim ok As Boolean = ReadProcessMemorySized(hProc, addr, buf, New IntPtr(buf.Length), readN)
        Return ok AndAlso readN.ToInt64() = CLng(buf.Length)
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Auto-discover per-Windows-version struct layouts:
    '   1. PEB.ProcessCookie offset — get our own cookie via
    '      NtQIP(NtCurrentProcess, ProcessCookie) (this info class works
    '      cross-process just for the current one), then scan our own
    '      PEB for that 32-bit value.
    '   2. VECTORED_HANDLER_ENTRY handler + refcount offsets — register a
    '      stub in our own process with a KNOWN handler address, dump our
    '      new entry's bytes, and find the offset whose value XOR our own
    '      cookie == that known address.
    ' Ran once at first use, cached; identical for every process on this
    ' Windows build so we don't have to redo it per target.
    ' ─────────────────────────────────────────────────────────────────────
    Private ReadOnly _discoverLock As New Object()

    Private Function DiscoverLayouts(debugAction As Action(Of String)) As Boolean
        SyncLock _discoverLock
            If _entryHandlerOffset >= 0 Then Return True

            ' Two-handler probe: register two stubs with different thunk
            ' addresses; the offset where entry1[off] XOR entry2[off] equals
            ' thunk1 XOR thunk2 is the encoded-handler slot.  The XOR
            ' cancels out the cookie, so we don't need to know it yet.
            Dim thunk1 = Marshal.GetFunctionPointerForDelegate(_stubHandler1)
            Dim thunk2 = Marshal.GetFunctionPointerForDelegate(_stubHandler2)
            AppUtils.DebugLog("VEH", $"discover:thunk1=0x{thunk1.ToInt64():X} thunk2=0x{thunk2.ToInt64():X} XOR=0x{CULng(thunk1.ToInt64()) Xor CULng(thunk2.ToInt64()):X}", debugAction)
            If thunk1 = thunk2 Then
                AppUtils.DebugLog("VEH", "discover:identical thunk pointers from both delegates — cannot two-handler probe.", debugAction)
                Return False
            End If

            Dim h1 = AddVectoredExceptionHandler(1UI, thunk1)
            If h1 = IntPtr.Zero Then Return False
            Dim h2 = AddVectoredExceptionHandler(1UI, thunk2)
            If h2 = IntPtr.Zero Then
                RemoveVectoredExceptionHandler(h1)
                Return False
            End If

            Dim ourCookie As UInteger = 0
            Try
                Dim buf1(63) As Byte, buf2(63) As Byte
                Marshal.Copy(h1, buf1, 0, 64)
                Marshal.Copy(h2, buf2, 0, 64)

                ' Modern Windows encodes the handler with RtlEncodeSystemPointer:
                '     Encoded = ROR(Ptr XOR Cookie, Cookie & 0x3F)
                ' Decode is symmetric: Ptr = ROL(Encoded, k) XOR Cookie.
                ' We don't know Cookie or k up front, but at the correct
                ' offset the entries satisfy three simultaneous constraints:
                '   (a) The derived Cookie is 32-bit (top half zero).
                '   (b) The rotation amount k equals Cookie & 0x3F
                '       (self-consistency baked into RtlEncodeSystemPointer).
                '   (c) The same Cookie decodes entry2 to thunk2.
                ' Scanning offset x rotation with those three filters
                ' pinpoints the right slot uniquely.
                Dim t1 As ULong = CULng(thunk1.ToInt64())
                Dim t2 As ULong = CULng(thunk2.ToInt64())
                For off As Integer = 16 To 56 Step 8
                    Dim e1 = BitConverter.ToUInt64(buf1, off)
                    Dim e2 = BitConverter.ToUInt64(buf2, off)
                    For k As Integer = 0 To 63
                        Dim rolE1 = Rol64(e1, k)
                        Dim candidate As ULong = rolE1 Xor t1
                        If (candidate And &HFFFFFFFF00000000UL) <> 0UL Then Continue For
                        If (candidate And &H3FUL) <> CULng(k) Then Continue For
                        If (Rol64(e2, k) Xor candidate) <> t2 Then Continue For
                        _entryHandlerOffset = off
                        _encodeRotation = k
                        ourCookie = CUInt(candidate)
                        Exit For
                    Next
                    If _entryHandlerOffset >= 0 Then Exit For
                Next

                If _entryHandlerOffset < 0 Then
                    AppUtils.DebugLog("VEH", "discover:two-handler XOR probe failed. Dump:", debugAction)
                    For off As Integer = 0 To 56 Step 8
                        AppUtils.DebugLog("VEH", $"  entry1+0x{off:X2}: 0x{BitConverter.ToUInt64(buf1, off):X16}   entry2+0x{off:X2}: 0x{BitConverter.ToUInt64(buf2, off):X16}", debugAction)
                    Next
                    Return False
                End If
                AppUtils.DebugLog("VEH", $"discover:entry handler offset = 0x{_entryHandlerOffset:X}, rotation = {_encodeRotation}, cookie = 0x{ourCookie:X}", debugAction)

                ' RefCount heuristic: first ULONG in [16, handler-4] that's a small positive int.
                For off As Integer = 16 To _entryHandlerOffset - 4 Step 4
                    Dim v = BitConverter.ToUInt32(buf1, off)
                    If v >= 1UI AndAlso v <= 65535UI Then
                        _entryRefCountOffset = off
                        Exit For
                    End If
                Next
                AppUtils.DebugLog("VEH", $"discover:entry refcount offset = 0x{_entryRefCountOffset:X} (-1 = not found)", debugAction)
            Finally
                RemoveVectoredExceptionHandler(h2)
                RemoveVectoredExceptionHandler(h1)
            End Try

            ' Where does the cookie live?  Try locations in order:
            '   1. KUSER_SHARED_DATA — full 4 KB scan.  System-wide, so the
            '      VA is identical in every process; if found here, we
            '      just read from that same VA in the target.
            '   2. Our own PEB — full 8 KB scan.  Per-process, so we find
            '      the offset here and use the same offset in target's PEB.
            '   3. ntdll's data pages — the RtlpProcessCookie internal
            '      global lives here on some Windows builds; ntdll is a
            '      KnownDLL so its VA matches in the target.
            ' NOTE: readN is IntPtr (SIZE_T), not Int32 — see the comment on
            ' ReadProcessMemorySized.  A 4-byte managed slot gets 8 bytes
            ' written to it by the native kernel, which was corrupting the
            ' adjacent stack and surfacing as ExecutionEngineException.
            Dim readN As IntPtr = IntPtr.Zero

            ' Step A: KUSER_SHARED_DATA full scan.
            Dim kuserBuf(4095) As Byte
            If ReadProcessMemorySized(_selfHandle, New IntPtr(CLng(KUSER_SHARED_DATA_VA)),
                                      kuserBuf, New IntPtr(kuserBuf.Length), readN) AndAlso
               readN.ToInt64() = CLng(kuserBuf.Length) Then
                For i As Integer = 0 To kuserBuf.Length - 4 Step 4
                    If BitConverter.ToUInt32(kuserBuf, i) = ourCookie Then
                        _kuserCookieOffset = i
                        AppUtils.DebugLog("VEH", $"discover:cookie source = KUSER_SHARED_DATA[+0x{i:X}]", debugAction)
                        Return True
                    End If
                Next
            End If

            ' Step B: our own PEB, 8 KB window.
            Dim pbiSize = Marshal.SizeOf(GetType(PROCESS_BASIC_INFORMATION))
            Dim pbiBuf = Marshal.AllocHGlobal(pbiSize)
            Dim myPeb As IntPtr
            Try
                Dim ret As UInteger = 0
                Dim s = NtQueryInformationProcess(_selfHandle, ProcessBasicInformationClass, pbiBuf, CUInt(pbiSize), ret)
                If s <> 0 Then Return False
                myPeb = Marshal.PtrToStructure(Of PROCESS_BASIC_INFORMATION)(pbiBuf).PebBaseAddress
            Finally
                Marshal.FreeHGlobal(pbiBuf)
            End Try
            Dim pebBuf(8191) As Byte
            If ReadProcessMemorySized(_selfHandle, myPeb, pebBuf, New IntPtr(pebBuf.Length), readN) AndAlso
               readN.ToInt64() >= 4 Then
                Dim readNInt As Integer = CInt(Math.Min(CLng(pebBuf.Length), readN.ToInt64()))
                For i As Integer = 0 To readNInt - 4 Step 4
                    If BitConverter.ToUInt32(pebBuf, i) = ourCookie Then
                        _pebCookieOffset = i
                        AppUtils.DebugLog("VEH", $"discover:cookie source = PEB[+0x{i:X}]", debugAction)
                        Return True
                    End If
                Next
            End If

            ' Step C: ntdll's writable data pages.
            Dim ntdllBase = GetModuleHandleW("ntdll.dll")
            If ntdllBase <> IntPtr.Zero Then
                Dim addr As ULong = CULng(ntdllBase.ToInt64())
                Dim ntdllEnd As ULong = addr + &H400000UL     ' generous cap; ntdll is well under 4 MB
                Dim scanBuf(4095) As Byte
                Dim mbi As MEMORY_BASIC_INFORMATION = Nothing
                Dim mbiSize = New IntPtr(Marshal.SizeOf(GetType(MEMORY_BASIC_INFORMATION)))
                While addr < ntdllEnd
                    If VirtualQuery(New IntPtr(CLng(addr)), mbi, mbiSize) = IntPtr.Zero Then Exit While
                    If mbi.AllocationBase <> ntdllBase Then Exit While
                    Dim isWritable = (mbi.Protect And &H4UI) <> 0UI Or (mbi.Protect And &H8UI) <> 0UI Or
                                     (mbi.Protect And &H40UI) <> 0UI Or (mbi.Protect And &H80UI) <> 0UI
                    ' PAGE_READWRITE=0x04, PAGE_WRITECOPY=0x08, PAGE_EXECUTE_READWRITE=0x40, PAGE_EXECUTE_WRITECOPY=0x80
                    If mbi.State = MEM_COMMIT AndAlso isWritable Then
                        Dim regionSize As Long = mbi.RegionSize.ToInt64()
                        Dim regionEnd As ULong = CULng(mbi.BaseAddress.ToInt64()) + CULng(regionSize)
                        Dim cur As ULong = CULng(mbi.BaseAddress.ToInt64())
                        While cur < regionEnd
                            Dim readSize As Integer = CInt(Math.Min(CLng(scanBuf.Length), CLng(regionEnd - cur)))
                            If Not ReadProcessMemorySized(_selfHandle, New IntPtr(CLng(cur)),
                                                          scanBuf, New IntPtr(readSize), readN) OrElse
                               readN.ToInt64() < 4 Then Exit While
                            Dim readNInt As Integer = CInt(Math.Min(CLng(readSize), readN.ToInt64()))
                            For i As Integer = 0 To readNInt - 4 Step 4
                                If BitConverter.ToUInt32(scanBuf, i) = ourCookie Then
                                    Dim absVa As ULong = cur + CULng(i)
                                    ' Store as a KUSER-style absolute offset — we'll treat this as an ntdll-relative address in the target.
                                    _pebCookieOffset = -1
                                    _kuserCookieOffset = -1
                                    _ntdllCookieVa = absVa
                                    AppUtils.DebugLog("VEH", $"discover:cookie source = ntdll data page @ 0x{absVa:X}", debugAction)
                                    Return True
                                End If
                            Next
                            cur += CULng(readNInt)
                        End While
                    End If
                    addr = CULng(mbi.BaseAddress.ToInt64()) + CULng(mbi.RegionSize.ToInt64())
                End While
            End If

            AppUtils.DebugLog("VEH", "discover:could not locate cookie in KUSER_SHARED_DATA, PEB (8 KB), or ntdll writable pages.", debugAction)
            Return False
        End SyncLock
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Locate the head of the VEH or VCH list without any struct-layout
    ' knowledge: register a stub handler in OUR process, then read its
    ' Blink field.  Since RtlAddVectoredExceptionHandler(First=1, ...)
    ' inserts the new node at the front, our node's Blink points directly
    ' at the address of the corresponding LIST_ENTRY inside the head
    ' structure.  Symmetric for RtlAddVectoredContinueHandler.
    '
    ' ntdll is a KnownDLL — the head-struct address is identical in our
    ' process and the target for the current boot, so the address we read
    ' out of our own memory is exactly the one we want to read from the
    ' target's memory.  We never actually let the stub run (it's removed
    ' before returning), so its side effect is a few microseconds of
    ' being on our own list.
    ' ─────────────────────────────────────────────────────────────────────
    Private _pinnedHandler As IntPtr = IntPtr.Zero
    Private _pinnedContinue As IntPtr = IntPtr.Zero

    ' Pseudo-handle for the current process (GetCurrentProcess).  ReadProcessMemory
    ' with this handle returns FALSE on a bad address instead of AV'ing (the
    ' behaviour Marshal.ReadInt64 would give), so it's the safe read primitive
    ' for our own address space.
    Private ReadOnly _selfHandle As IntPtr = New IntPtr(-1)

    Private Function ReadOwnUlong(addr As ULong) As ULong
        If addr = 0UL Then Return 0UL
        Dim buf(7) As Byte
        Dim read As IntPtr = IntPtr.Zero
        If ReadProcessMemorySized(_selfHandle, New IntPtr(CLng(addr)), buf,
                                   New IntPtr(8), read) AndAlso read.ToInt64() = 8 Then
            Return BitConverter.ToUInt64(buf, 0)
        End If
        Return 0UL
    End Function

    Private Function ProbeListEntry(veh As Boolean, ByRef listEntryVa As ULong,
                                     debugAction As Action(Of String)) As Boolean
        listEntryVa = 0UL
        ' Pin the delegate's native thunk for the AddVectored*Handler call.
        Dim thunk As IntPtr = Marshal.GetFunctionPointerForDelegate(_stubHandler)
        If veh Then _pinnedHandler = thunk Else _pinnedContinue = thunk

        Dim handle As IntPtr
        If veh Then
            handle = AddVectoredExceptionHandler(1UI, thunk)
        Else
            handle = AddVectoredContinueHandler(1UI, thunk)
        End If

        If handle = IntPtr.Zero Then
            AppUtils.DebugLog("VEH", $"probe:AddVectored{If(veh, "Exception", "Continue")}Handler returned NULL (err {Marshal.GetLastWin32Error()}).", debugAction)
            Return False
        End If

        Try
            ' handle IS the VECTORED_HANDLER_ENTRY address (documented as
            ' a "handle," internally a pointer).  Read our node's Blink at
            ' offset 8 of its LIST_ENTRY — that's the head's LIST_ENTRY VA.
            Dim entryVa As ULong = CULng(handle.ToInt64())
            listEntryVa = ReadOwnUlong(entryVa + 8UL)
            If listEntryVa = 0UL Then Return False

            ' Sanity-check: the head LIST_ENTRY should live inside ntdll's
            ' image, not somewhere in the heap.
            Dim ntdll = GetModuleHandleW("ntdll.dll")
            Dim mbi As MEMORY_BASIC_INFORMATION = Nothing
            Dim mbiSize = New IntPtr(Marshal.SizeOf(GetType(MEMORY_BASIC_INFORMATION)))
            If VirtualQuery(New IntPtr(CLng(listEntryVa)), mbi, mbiSize) = IntPtr.Zero Then Return False
            If mbi.AllocationBase <> ntdll Then
                AppUtils.DebugLog("VEH", $"probe:Blink target 0x{listEntryVa:X} is not inside ntdll — aborting.", debugAction)
                listEntryVa = 0UL
                Return False
            End If
            Return True
        Finally
            If veh Then
                RemoveVectoredExceptionHandler(handle)
            Else
                RemoveVectoredContinueHandler(handle)
            End If
        End Try
    End Function


End Module
