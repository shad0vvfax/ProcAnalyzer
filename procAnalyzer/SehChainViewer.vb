Imports System.IO
Imports System.Runtime.InteropServices

' Per-thread SEH chain viewer.
'
' "SEH chain" here means "the sequence of exception handlers that would run
' if this thread threw right now" — deliberately not the same thing as the
' process-wide dynamic function table registry that SehViewer walks.  Two
' completely different shapes depending on the target's bitness:
'
'   x86 / WOW64: a real singly-linked list of EXCEPTION_REGISTRATION_RECORD
'                structs on the thread's stack, rooted at FS:[0] in the
'                32-bit TIB.  We suspend the thread, ask for its Wow64
'                context, chase the SegFs selector base to the 32-bit TEB,
'                and walk the {Prev, Handler} list until we hit sentinel
'                0xFFFFFFFF.  Textbook 386-era layout.
'
'   x64:         no per-thread linked list exists.  The chain is virtually
'                assembled at unwind time by walking the stack and, for
'                each frame, consulting that function's UNWIND_INFO (in the
'                image's .pdata section) to see if UNW_FLAG_EHANDLER or
'                UNW_FLAG_UHANDLER is set.  We reuse SymbolResolver's
'                StackWalk64 to get frames, then per frame do our own
'                UNWIND_INFO decode by reading target-process memory.
'
' The result set is uniform across both shapes: a list of SehChainEntry
' rows the UI renders identically.  Rendering only needs to distinguish
' the two by looking at the .Kind column ("x86 frame" vs "x64 frame").
Public Module SehChainViewer

    ' ── Public result shape ───────────────────────────────────────────────────

    Public Class SehChainEntry
        Public Property Index As Integer
        Public Property Kind As String = ""                 ' "x86" | "x64"
        Public Property FrameAddress As ULong                ' x86: EXCEPTION_REGISTRATION_RECORD VA; x64: RIP
        Public Property HandlerAddress As ULong              ' 0 if no handler on this frame (x64 only — every x86 entry has one)
        Public Property HasSehHandler As Boolean             ' true if this frame contributes to the chain
        Public Property HandlerKind As String = ""           ' "EHANDLER" | "UHANDLER" | "EHANDLER+UHANDLER" | "" (none)
        Public Property FunctionBeginAddress As ULong        ' x64: the frame's owning function BeginAddress (VA); 0 on x86
        Public Property Note As String = ""                  ' free-text: "sentinel", "chained", parse errors, etc.
    End Class

    Public Class SehChainResult
        Public Property Entries As New List(Of SehChainEntry)
        Public Property Bitness As String = ""              ' "x86" | "x64" | "?"
        Public Property ThreadId As UInteger
        Public Property TibExceptionListHead As ULong        ' x86 only: FS:[0] value
        Public Property ErrorMessage As String = ""
    End Class

    ' ── Public entry point ────────────────────────────────────────────────────

    Public Function WalkSehChain(pid As Integer,
                                  threadId As UInteger,
                                  Optional maxFrames As Integer = 64,
                                  Optional debugAction As Action(Of String) = Nothing) As SehChainResult
        Dim result As New SehChainResult With {.ThreadId = threadId}

        ' XExeAndXDll.GetProcessBitnessLabel returns "32-bit" / "64-bit" /
        ' "N/A" (open failed).  Normalize to the "x86" / "x64" labels we
        ' surface on the SehChainResult so the rendering side stays clean.
        Dim rawBitness As String = XExeAndXDll.GetProcessBitnessLabel(pid)
        result.Bitness = If(rawBitness = "32-bit", "x86",
                            If(rawBitness = "64-bit", "x64", rawBitness))

        Try
            If result.Bitness = "x86" Then
                WalkX86Chain(pid, threadId, maxFrames, result, debugAction)
            ElseIf result.Bitness = "x64" Then
                WalkX64Chain(pid, threadId, maxFrames, result, debugAction)
            Else
                result.ErrorMessage = $"Unknown or unsupported target bitness: {rawBitness}"
            End If
        Catch ex As Exception
            result.ErrorMessage = $"{ex.GetType().Name}: {ex.Message}"
            AppUtils.DebugLog("SEH", $"WalkSehChain({pid},{threadId}): {ex}", debugAction)
        End Try

        Return result
    End Function

    ' ── x86 (WOW64) path ──────────────────────────────────────────────────────

    Private Sub WalkX86Chain(pid As Integer, threadId As UInteger,
                              maxFrames As Integer,
                              result As SehChainResult,
                              debugAction As Action(Of String))
        Dim hProc As IntPtr = OpenProcess(PROCESS_QUERY_INFORMATION Or PROCESS_VM_READ,
                                          False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            result.ErrorMessage = $"OpenProcess failed (err {Marshal.GetLastWin32Error()})"
            Return
        End If

        Dim hThread As IntPtr = OpenThread(THREAD_ALL_ACCESS, False, threadId)
        If hThread = IntPtr.Zero Then
            CloseHandle(hProc)
            result.ErrorMessage = $"OpenThread failed (err {Marshal.GetLastWin32Error()})"
            Return
        End If

        Try
            ' SuspendThread returns (DWORD)-1 on failure — usually a PPL /
            ' hardened target that we opened but cannot suspend.  Log and
            ' press on: reading the CONTEXT / TIB of a running thread may
            ' still yield a sane FS:[0] and a walkable list, but the operator
            ' needs to know the snapshot isn't frozen.
            Dim prevSuspend As UInteger = SuspendThread(hThread)
            If prevSuspend = &HFFFFFFFFUI Then
                AppUtils.DebugLog("SEH", $"WalkX86Chain: SuspendThread({threadId}) failed (err {Marshal.GetLastWin32Error()}); walking a running thread — chain may be unstable", debugAction)
            End If
            Try
                ' Wow64GetThreadContext returns the 32-bit register state — SegFs
                ' is the 32-bit FS selector.  Wow64GetThreadSelectorEntry
                ' converts that selector to a base VA; base + 0 is the 32-bit TIB
                ' whose first UInt32 is the ExceptionList head.
                Dim ctx As New WOW64_CONTEXT() With {
                    .ContextFlags = WOW64_CONTEXT_CONTROL Or WOW64_CONTEXT_SEGMENTS,
                    .FloatSave = New WOW64_FLOATING_SAVE_AREA() With {.RegisterArea = New Byte(79) {}},
                    .ExtendedRegisters = New Byte(511) {}
                }
                If Not Wow64GetThreadContext(hThread, ctx) Then
                    result.ErrorMessage = $"Wow64GetThreadContext failed (err {Marshal.GetLastWin32Error()})"
                    Return
                End If

                Dim ldt As WOW64_LDT_ENTRY = Nothing
                If Not Wow64GetThreadSelectorEntry(hThread, ctx.SegFs, ldt) Then
                    result.ErrorMessage = $"Wow64GetThreadSelectorEntry(FS=0x{ctx.SegFs:X}) failed (err {Marshal.GetLastWin32Error()})"
                    Return
                End If

                Dim fsBase As UInteger = (CUInt(ldt.BaseHi) << 24) Or
                                        (CUInt(ldt.BaseMid) << 16) Or
                                        CUInt(ldt.BaseLow)

                ' First DWORD of the 32-bit TIB is the ExceptionList pointer.
                Dim headBuf(3) As Byte
                Dim readN As IntPtr = IntPtr.Zero
                If Not ReadProcessMemory(hProc, New IntPtr(CLng(fsBase)),
                                          headBuf, New IntPtr(headBuf.Length), readN) OrElse
                   readN.ToInt64() <> 4 Then
                    result.ErrorMessage = $"ReadProcessMemory failed at 32-bit TIB base 0x{fsBase:X}"
                    Return
                End If
                Dim head As UInteger = BitConverter.ToUInt32(headBuf, 0)
                result.TibExceptionListHead = head

                ' Walk the singly-linked list.  Sentinel is 0xFFFFFFFF (~0).
                ' Each EXCEPTION_REGISTRATION_RECORD is exactly two DWORDs:
                '   { Prev, Handler }.
                Dim cur As UInteger = head
                Dim idx As Integer = 0
                ' Track every record VA we've visited so a non-obvious cycle
                ' (A → B → A, or a longer loop built by a crash-recovery shim
                ' during teardown) terminates the walk instead of running up
                ' to maxFrames and pretending it saw that many real handlers.
                ' The direct self-loop check (prev == cur) further down handles
                ' the simplest case cheaply; this set covers everything else.
                Dim visited As New HashSet(Of UInteger)()
                Do While cur <> &HFFFFFFFFUI AndAlso cur <> 0UI AndAlso idx < maxFrames
                    If Not visited.Add(cur) Then
                        Dim cycleEntry As New SehChainEntry With {
                            .Index = idx,
                            .Kind = "x86",
                            .FrameAddress = cur,
                            .Note = "cycle detected — record already visited"
                        }
                        result.Entries.Add(cycleEntry)
                        Exit Do
                    End If
                    Dim rec(7) As Byte
                    If Not ReadProcessMemory(hProc, New IntPtr(CLng(cur)),
                                              rec, New IntPtr(rec.Length), readN) OrElse
                       readN.ToInt64() <> CLng(rec.Length) Then
                        Dim badEntry As New SehChainEntry With {
                            .Index = idx,
                            .Kind = "x86",
                            .FrameAddress = cur,
                            .Note = $"read failed (err {Marshal.GetLastWin32Error()})"
                        }
                        result.Entries.Add(badEntry)
                        Exit Do
                    End If
                    Dim prev As UInteger = BitConverter.ToUInt32(rec, 0)
                    Dim handler As UInteger = BitConverter.ToUInt32(rec, 4)

                    Dim entry As New SehChainEntry With {
                        .Index = idx,
                        .Kind = "x86",
                        .FrameAddress = cur,
                        .HandlerAddress = handler,
                        .HasSehHandler = True,
                        .HandlerKind = "SEH"
                    }
                    result.Entries.Add(entry)

                    ' Detect a self-loop or a not-obviously-terminated list
                    ' (some crash-recovery libraries build cyclic chains
                    ' during teardown) so we don't spin.
                    If prev = cur Then
                        entry.Note = "self-referential"
                        Exit Do
                    End If

                    cur = prev
                    idx += 1
                Loop
            Finally
                ResumeThread(hThread)
            End Try
        Finally
            CloseHandle(hThread)
            CloseHandle(hProc)
        End Try
    End Sub

    ' ── x64 path ──────────────────────────────────────────────────────────────

    Private Sub WalkX64Chain(pid As Integer, threadId As UInteger,
                              maxFrames As Integer,
                              result As SehChainResult,
                              debugAction As Action(Of String))
        ' Only VM_READ + QUERY_INFORMATION are actually used below (the sym
        ' session, ReadProcessMemory for UNWIND_INFO decode, and the per-thread
        ' Suspend/Resume that WalkThreadStack does with its own hThread).  We
        ' used to request PROCESS_SUSPEND_RESUME too — that made OpenProcess
        ' fail unnecessarily on PPL / hardened targets that would otherwise
        ' grant the two rights we actually need.
        Dim hProc As IntPtr = OpenProcess(
            PROCESS_QUERY_INFORMATION Or PROCESS_VM_READ,
            False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            result.ErrorMessage = $"OpenProcess failed (err {Marshal.GetLastWin32Error()})"
            Return
        End If

        Dim hSym As IntPtr = IntPtr.Zero
        Try
            ' Enumerate once and reuse for both the sym-session registration
            ' and our per-frame on-disk PE lookup.  The Toolhelp32 + full
            ' address-space VirtualQueryEx sweep inside Enumerate isn't free
            ' on large targets and was previously running twice.
            Dim mods = ProcessModuleSnapshot.Enumerate(pid, IntPtr.Zero, True, debugAction)

            ' One-shot flavor: registers every currently-loaded module with
            ' the sym session up front so StackWalk64 can find .pdata and
            ' SymGetModuleBase64 can attribute frames.  See the helper's
            ' comment for why this differs from the plain OpenSymbolSession
            ' that DebugSession uses.
            '
            ' cacheOnly:=True — the SEH walk needs unwind info (.pdata, which
            ' lives in the PE image, not the PDB) and module-base attribution;
            ' it never asks for symbol names, so a symsrv upstream URL would
            ' only burn time on synchronous PDB-existence probes during the
            ' 342-module registration pass without producing any signal we
            ' consume.  Measured: 166 s → sub-second on a Notepad target
            ' with this flag on.
            hSym = SymbolResolver.OpenSymbolSessionAndRegisterAll(
                hProc, pid, debugAction, mods, cacheOnly:=True)
            If hSym = IntPtr.Zero Then
                result.ErrorMessage = "Could not open symbol session for stack walk."
                Return
            End If

            ' resolveSymbols:=False — the SEH-chain view doesn't render symbol
            ' names or source lines, only frame PC and module attribution
            ' (both of which come from SymGetModuleBase64, not SymFromAddr).
            ' Skipping the per-frame SymFromAddr / SymGetLineFromAddr avoids
            ' triggering deferred PDB fetches from symsrv, which was the
            ' "stuck on walking..." case on system processes like winlogon.exe
            ' whenever the symbol cache was cold.
            Dim frames = SymbolResolver.WalkThreadStack(hSym, hProc, threadId, maxFrames, debugAction,
                                                        is32:=False, resolveSymbols:=False)
            If frames Is Nothing OrElse frames.Count = 0 Then
                result.ErrorMessage = "Stack walk returned no frames."
                Return
            End If
            Dim modByBase As New Dictionary(Of ULong, ProcessModuleSnapshot.ModuleRecord)()
            For Each m In mods
                Dim baseUL As ULong = CULng(m.BaseAddress.ToInt64())
                If baseUL <> 0UL AndAlso Not modByBase.ContainsKey(baseUL) Then modByBase(baseUL) = m
            Next

            ' Cache parsed PEs by module base — the same DLL owns many
            ' frames in a typical stack and re-parsing per frame would burn
            ' seconds on large processes.
            Dim peCache As New Dictionary(Of ULong, PeInspector.PeFileInfo)()

            Dim idx As Integer = 0
            For Each fr In frames
                Dim entry As New SehChainEntry With {
                    .Index = idx,
                    .Kind = "x64",
                    .FrameAddress = fr.AddrPc
                }
                idx += 1

                Dim modBase As ULong = fr.ModuleBase
                If modBase = 0UL Then
                    entry.Note = "no owning module"
                    result.Entries.Add(entry)
                    Continue For
                End If

                ' Find the module path — StackWalk's frame has short name but
                ' not path.  Look up by base against our snapshot.
                Dim modInfo As ProcessModuleSnapshot.ModuleRecord = Nothing
                If Not modByBase.TryGetValue(modBase, modInfo) OrElse
                   String.IsNullOrEmpty(modInfo.FullPath) OrElse
                   Not File.Exists(modInfo.FullPath) Then
                    entry.Note = If(String.IsNullOrEmpty(fr.ModuleShortName),
                                    "module path not found",
                                    $"module path not found for {fr.ModuleShortName}")
                    result.Entries.Add(entry)
                    Continue For
                End If

                Dim pe As PeInspector.PeFileInfo = Nothing
                If Not peCache.TryGetValue(modBase, pe) Then
                    Try
                        pe = PeInspector.ParsePe(modInfo.FullPath)
                    Catch ex As Exception
                        AppUtils.DebugLog("SEH", $"WalkX64Chain: ParsePe({modInfo.FullPath}) threw: {ex.Message}", debugAction)
                    End Try
                    peCache(modBase) = pe
                End If

                If pe Is Nothing OrElse pe.RuntimeFunctions Is Nothing OrElse pe.RuntimeFunctions.Count = 0 Then
                    entry.Note = "no .pdata for this module"
                    result.Entries.Add(entry)
                    Continue For
                End If

                Dim rva As ULong = fr.AddrPc - modBase
                Dim rf As PeInspector.RuntimeFunction = FindRuntimeFunction(pe.RuntimeFunctions, CUInt(rva))
                If rf Is Nothing Then
                    entry.Note = "PC not in any .pdata entry (leaf function?)"
                    result.Entries.Add(entry)
                    Continue For
                End If

                entry.FunctionBeginAddress = modBase + CULng(rf.BeginAddress)

                ' Decode UNWIND_INFO by reading it from the target process's
                ' memory at (modBase + UnwindInfoAddress).  Doing it there
                ' (rather than from disk) picks up any runtime patching —
                ' anti-debug tools sometimes patch the flag byte to disable
                ' handlers, and reading disk would miss that.
                Dim unwindVa As ULong = modBase + CULng(rf.UnwindInfoAddress)
                DecodeUnwindInfo(hProc, unwindVa, modBase, entry, debugAction)

                result.Entries.Add(entry)
            Next
        Finally
            If hSym <> IntPtr.Zero Then SymbolResolver.CloseSymbolSession(hSym)
            CloseHandle(hProc)
        End Try
    End Sub

    Private Function FindRuntimeFunction(list As List(Of PeInspector.RuntimeFunction),
                                          rva As UInteger) As PeInspector.RuntimeFunction
        ' Binary search: .pdata is sorted by BeginAddress on x64.
        Dim lo As Integer = 0
        Dim hi As Integer = list.Count - 1
        Do While lo <= hi
            Dim mid As Integer = (lo + hi) \ 2
            Dim rf = list(mid)
            If rva < rf.BeginAddress Then
                hi = mid - 1
            ElseIf rva >= rf.EndAddress Then
                lo = mid + 1
            Else
                Return rf
            End If
        Loop
        Return Nothing
    End Function

    Private Const UNW_FLAG_EHANDLER As Byte = &H1
    Private Const UNW_FLAG_UHANDLER As Byte = &H2
    Private Const UNW_FLAG_CHAININFO As Byte = &H4

    ' Real chains rarely go more than one or two deep; Windows itself caps
    ' unwind chain depth well under this in practice.  The cap is here
    ' purely as a defense against pathological loops in patched images.
    Private Const MaxUnwindChainDepth As Integer = 8

    ' Decodes just enough UNWIND_INFO to know if the frame contributes an
    ' SEH handler.  Follows UNW_FLAG_CHAININFO records — the real handler
    ' for large or heavily-inlined functions frequently lives in the
    ' chained record, not the primary one, so ignoring chains would
    ' undercount handlers on typical C++ code.  Depth is capped and each
    ' resolved chain hop is recorded in the Note so the operator can see
    ' how the handler was reached.
    Private Sub DecodeUnwindInfo(hProc As IntPtr, unwindVa As ULong, modBase As ULong,
                                  entry As SehChainEntry, debugAction As Action(Of String))
        DecodeUnwindInfoRecursive(hProc, unwindVa, modBase, entry, 0, debugAction)
    End Sub

    Private Sub DecodeUnwindInfoRecursive(hProc As IntPtr, unwindVa As ULong, modBase As ULong,
                                           entry As SehChainEntry, depth As Integer,
                                           debugAction As Action(Of String))
        If depth > MaxUnwindChainDepth Then
            entry.Note = $"chain depth > {MaxUnwindChainDepth} (aborted)"
            Return
        End If

        Dim header(3) As Byte
        Dim n As IntPtr = IntPtr.Zero
        If Not ReadProcessMemory(hProc, New IntPtr(CLng(unwindVa)), header, New IntPtr(header.Length), n) OrElse
           n.ToInt64() <> 4 Then
            entry.Note = $"UNWIND_INFO read failed at 0x{unwindVa:X}" & ChainSuffix(depth)
            Return
        End If

        Dim verFlags As Byte = header(0)
        Dim version As Byte = CByte(verFlags And &H7)
        Dim flags As Byte = CByte((verFlags >> 3) And &H1F)
        Dim countOfCodes As Byte = header(2)

        If version <> 1 AndAlso version <> 2 Then
            entry.Note = $"unsupported UNWIND_INFO version {version}" & ChainSuffix(depth)
            Return
        End If

        ' Codes are 2 bytes each; the array is DWORD-padded (2 bytes of
        ' padding when CountOfCodes is odd).  What sits right after the
        ' padded codes depends on the flags:
        '   - CHAININFO   → a 12-byte RUNTIME_FUNCTION pointing at the
        '                    next-level unwind data.  Follow it.
        '   - EHANDLER/UHANDLER → 4-byte handler RVA.
        '   - Neither      → the function contributes only to unwinding.
        Dim codesBytesPadded As Integer = ((CountOfCodes + 1) \ 2) * 4
        Dim tailOff As Integer = 4 + codesBytesPadded

        Dim hasE As Boolean = (flags And UNW_FLAG_EHANDLER) <> 0
        Dim hasU As Boolean = (flags And UNW_FLAG_UHANDLER) <> 0
        Dim isChain As Boolean = (flags And UNW_FLAG_CHAININFO) <> 0

        If isChain Then
            ' Read RUNTIME_FUNCTION { BeginAddress, EndAddress, UnwindData }
            ' — 12 bytes of RVAs.  BeginAddress/EndAddress describe the
            ' chained function's code range and can be surfaced later if
            ' anyone wants to see the "true" function begin; for the SEH
            ' chain viewer only UnwindData is load-bearing.
            Dim chainBuf(11) As Byte
            If Not ReadProcessMemory(hProc, New IntPtr(CLng(unwindVa) + tailOff),
                                      chainBuf, New IntPtr(chainBuf.Length), n) OrElse
               n.ToInt64() <> CLng(chainBuf.Length) Then
                entry.Note = "chained RUNTIME_FUNCTION read failed" & ChainSuffix(depth)
                Return
            End If
            Dim chainedUnwindRva As UInteger = BitConverter.ToUInt32(chainBuf, 8)
            If chainedUnwindRva = 0UI Then
                entry.Note = "chained UnwindData RVA = 0" & ChainSuffix(depth)
                Return
            End If
            DecodeUnwindInfoRecursive(hProc, modBase + CULng(chainedUnwindRva),
                                       modBase, entry, depth + 1, debugAction)
            Return
        End If

        If Not hasE AndAlso Not hasU Then
            entry.HasSehHandler = False
            If depth > 0 Then entry.Note = $"no handler after {depth} chained hop(s)"
            Return
        End If

        Dim handlerBuf(3) As Byte
        If Not ReadProcessMemory(hProc, New IntPtr(CLng(unwindVa) + tailOff),
                                  handlerBuf, New IntPtr(handlerBuf.Length), n) OrElse
           n.ToInt64() <> 4 Then
            entry.Note = "handler RVA read failed" & ChainSuffix(depth)
            Return
        End If
        Dim handlerRva As UInteger = BitConverter.ToUInt32(handlerBuf, 0)
        If handlerRva = 0UI Then
            entry.Note = "handler RVA = 0 (flag set but no target)" & ChainSuffix(depth)
            Return
        End If

        entry.HandlerAddress = modBase + CULng(handlerRva)
        entry.HasSehHandler = True
        entry.HandlerKind = If(hasE AndAlso hasU, "EHANDLER+UHANDLER",
                               If(hasE, "EHANDLER", "UHANDLER"))
        If depth > 0 Then entry.Note = $"via {depth} chained UNWIND_INFO"
    End Sub

    Private Function ChainSuffix(depth As Integer) As String
        Return If(depth > 0, $" (after {depth} chained hop(s))", "")
    End Function

    ' ── P/Invoke surface (kept private so the module is self-contained) ───────

    Private Const PROCESS_QUERY_INFORMATION As UInteger = &H400UI
    Private Const PROCESS_VM_READ As UInteger = &H10UI
    Private Const PROCESS_SUSPEND_RESUME As UInteger = &H800UI
    Private Const THREAD_ALL_ACCESS As UInteger = &H1F03FFUI
    Private Const WOW64_CONTEXT_CONTROL As UInteger = &H10001UI       ' i386-flavoured
    Private Const WOW64_CONTEXT_SEGMENTS As UInteger = &H10004UI

    <StructLayout(LayoutKind.Sequential)>
    Private Structure WOW64_LDT_ENTRY
        Public LimitLow As UShort
        Public BaseLow As UShort
        Public BaseMid As Byte
        Public Flags1 As Byte
        Public Flags2 As Byte
        Public BaseHi As Byte
    End Structure

    ' Sized to match the 32-bit CONTEXT (i386) structure.  We only touch
    ' ContextFlags on input and SegFs on output, but the struct has to be
    ' full-sized or Wow64GetThreadContext writes past our buffer.
    <StructLayout(LayoutKind.Sequential, Pack:=1)>
    Private Structure WOW64_FLOATING_SAVE_AREA
        Public ControlWord As UInteger
        Public StatusWord As UInteger
        Public TagWord As UInteger
        Public ErrorOffset As UInteger
        Public ErrorSelector As UInteger
        Public DataOffset As UInteger
        Public DataSelector As UInteger
        <MarshalAs(UnmanagedType.ByValArray, SizeConst:=80)>
        Public RegisterArea As Byte()
        Public Cr0NpxState As UInteger
    End Structure

    <StructLayout(LayoutKind.Sequential, Pack:=1)>
    Private Structure WOW64_CONTEXT
        Public ContextFlags As UInteger
        Public Dr0 As UInteger
        Public Dr1 As UInteger
        Public Dr2 As UInteger
        Public Dr3 As UInteger
        Public Dr6 As UInteger
        Public Dr7 As UInteger
        Public FloatSave As WOW64_FLOATING_SAVE_AREA
        Public SegGs As UInteger
        Public SegFs As UInteger
        Public SegEs As UInteger
        Public SegDs As UInteger
        Public Edi As UInteger
        Public Esi As UInteger
        Public Ebx As UInteger
        Public Edx As UInteger
        Public Ecx As UInteger
        Public Eax As UInteger
        Public Ebp As UInteger
        Public Eip As UInteger
        Public SegCs As UInteger
        Public EFlags As UInteger
        Public Esp As UInteger
        Public SegSs As UInteger
        <MarshalAs(UnmanagedType.ByValArray, SizeConst:=512)>
        Public ExtendedRegisters As Byte()
    End Structure

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function OpenProcess(dwDesiredAccess As UInteger,
                                  bInheritHandle As Boolean,
                                  dwProcessId As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function OpenThread(dwDesiredAccess As UInteger,
                                 bInheritHandle As Boolean,
                                 dwThreadId As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function SuspendThread(hThread As IntPtr) As UInteger
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function ResumeThread(hThread As IntPtr) As UInteger
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function CloseHandle(hObject As IntPtr) As Boolean
    End Function

    ' SIZE_T params use IntPtr so the native 8-byte write to the out-param
    ' lands in a correctly-sized managed slot — see the identical fix in
    ' XExeAndXDll / VehViewer for the full story.
    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function ReadProcessMemory(hProcess As IntPtr,
                                        lpBaseAddress As IntPtr,
                                        lpBuffer As Byte(),
                                        nSize As IntPtr,
                                        ByRef lpNumberOfBytesRead As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function Wow64GetThreadContext(hThread As IntPtr,
                                            ByRef lpContext As WOW64_CONTEXT) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function Wow64GetThreadSelectorEntry(hThread As IntPtr,
                                                  dwSelector As UInteger,
                                                  ByRef lpSelectorEntry As WOW64_LDT_ENTRY) As Boolean
    End Function

End Module
