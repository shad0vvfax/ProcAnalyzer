Option Strict On
Option Infer On

Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Text.RegularExpressions

' Recovers as much of a manually-mapped DLL export's signature as we can
' without a PDB — for the "Reverse Params (Manual Mapped)" context menu on
' the Function view.  Two tiers, tried in order:
'
'   Tier 1 — Demangle.  MSVC-mangled names (leading "?") encode the entire
'     signature: return type, calling convention, and each parameter type.
'     UnDecorateSymbolName round-trips them into a printable form we then
'     parse into a ResolvedFunction.  Full types, high confidence, ~zero
'     cost.  Covers most C++ code shipped with default MSVC settings —
'     COM, ATL/WRL, DirectX, and virtually every non-`extern "C"` custom
'     DLL.
'
'   Tier 2 — Prologue analysis.  For extern "C" (unmangled) names, static-
'     decodes the target's first ~60 instructions in the target process's
'     memory via Iced, watching which of RCX/RDX/R8/R9 (int/pointer args)
'     and XMM0-3 (float args) are read before written, plus reads from
'     [rsp+28h..] for stack args >= arg 5.  Also tallies pointer-shaped
'     dereferences (`[rcx+N]` etc.) to distinguish "probably a pointer"
'     from "probably an integer" at each argument slot.  Yields an arg
'     COUNT with high confidence and coarse per-arg TYPE hints (void* /
'     LONG_PTR / double) — enough to prefill the RunTargetPtr template
'     with the right number of placeholders so the compiler stops
'     rejecting the call.
Public Module ExportReverser

    ' What produced the ResolvedFunction, for the UI to badge the result.
    Public Enum ReverseMethod
        None
        Demangle
        Prologue
    End Enum

    Public Class ReverseResult
        Public Property [Function] As SymbolResolver.ResolvedFunction
        Public Property Method As ReverseMethod = ReverseMethod.None
        Public Property Notes As String = ""
    End Class

    ' ─────────────────────────────────────────────────────────────────────
    ' Tier 1: demangle a MSVC-mangled export name into a ResolvedFunction.
    ' Returns Nothing for non-mangled inputs (bare C names) so the caller
    ' can fall back to Tier 2 without a second string test.
    ' ─────────────────────────────────────────────────────────────────────
    Public Function TryReverseByDemangling(rawName As String,
                                            rva As UInteger,
                                            paramParser As Func(Of String, List(Of SymbolResolver.ResolvedParameter)),
                                            debugAction As Action(Of String)) As ReverseResult
        If String.IsNullOrEmpty(rawName) OrElse Not rawName.StartsWith("?") Then Return Nothing

        Dim demangled = SymbolResolver.DemangleMsvc(rawName)
        ' DemangleMsvc returns the input unchanged on failure — if that's what
        ' we got back, UnDecorateSymbolName rejected it and there is nothing
        ' more we can extract from the mangled bytes alone.
        If demangled Is Nothing OrElse demangled = rawName Then
            AppUtils.DebugLog("ExportReverser", $"DemangleMsvc could not decode '{rawName}'.", debugAction)
            Return Nothing
        End If

        Dim rf As New SymbolResolver.ResolvedFunction With {.RVA = rva}
        SplitReturnAndName(demangled, rf)
        rf.Parameters = paramParser(demangled)

        AppUtils.DebugLog("ExportReverser",
            $"demangled '{rawName}' → {rf.ReturnType} {rf.Name}({rf.Parameters.Count} params)",
            debugAction)

        Return New ReverseResult With {
            .Function = rf,
            .Method = ReverseMethod.Demangle,
            .Notes = "Types recovered from the MSVC-mangled export name."
        }
    End Function

    ' Splits the head of a demangled signature (everything before the
    ' outermost "(") into return type + fully-qualified name, tolerating
    ' access specifiers, calling conventions, and cv-qualifiers.
    Private Sub SplitReturnAndName(demangled As String, rf As SymbolResolver.ResolvedFunction)
        Dim parenOpen As Integer = FindTopLevelParen(demangled)
        Dim head As String = If(parenOpen >= 0, demangled.Substring(0, parenOpen).Trim(), demangled.Trim())

        ' Access specifiers ("public:", "private:", "protected:"), storage
        ' ("static", "virtual"), calling conventions ("__cdecl" etc.) and
        ' "class"/"struct"/"union"/"enum" tags carry no signal for the
        ' Result-struct / call-site generation the template does later.
        Dim tokens = head.Split({" "c, ChrW(9)}, StringSplitOptions.RemoveEmptyEntries)
        Dim filtered = tokens.Where(Function(t)
                                        If t.EndsWith(":") Then Return False               ' public: / private:
                                        If t.StartsWith("__") Then Return False            ' __cdecl / __stdcall / __fastcall / __thiscall
                                        Select Case t
                                            Case "static", "virtual", "class", "struct",
                                                 "union", "enum", "const", "volatile"
                                                Return False
                                        End Select
                                        Return True
                                    End Function).ToArray()

        If filtered.Length = 0 Then
            rf.Name = head
            rf.ReturnType = "?"
            Return
        End If

        rf.Name = filtered(filtered.Length - 1)
        rf.ReturnType = If(filtered.Length >= 2,
                           String.Join(" ", filtered.Take(filtered.Length - 1)),
                           "?")
    End Sub

    ' Finds the first "(" at the top level (depth 0) — a demangled signature
    ' can have nested parens from function-pointer return types like
    ' "void (__cdecl*)(int)".
    Private Function FindTopLevelParen(s As String) As Integer
        Dim depth As Integer = 0
        For i As Integer = 0 To s.Length - 1
            Select Case s(i)
                Case "<"c, "["c : depth += 1
                Case ">"c, "]"c : depth -= 1
                Case "("c
                    If depth = 0 Then Return i
            End Select
        Next
        Return -1
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Tier 2: prologue static analysis.  Both entry points (target-memory /
    ' on-disk file) build an RvaByteReader closure that answers "give me N
    ' bytes at RVA X" and hand it to the shared walker.  The walker can
    ' then follow direct near calls into other functions in the same
    ' module without caring where the bytes physically come from — the
    ' recursion handles thin trampoline / pass-through wrappers whose
    ' prologue never explicitly touches every arg register (the caller
    ' forwards them unchanged to an inner function that actually uses
    ' them).  See AnalyzePrologueX64 for the propagation logic.
    ' ─────────────────────────────────────────────────────────────────────
    Private Const PrologueBytes As Integer = 256
    Private Const MaxRecurseDepth As Integer = 2

    ' "Give me N bytes at module-relative RVA X" — abstracts over disk vs
    ' target-memory so the walker's recursion into direct near calls
    ' doesn't care where the bytes physically live.  Returns Nothing when
    ' the RVA doesn't map (past EOF for disk, unreadable page for memory)
    ' or when the read fails outright.
    Private Delegate Function RvaByteReader(rva As UInteger, length As Integer) As Byte()

    Public Function TryReverseByPrologue(processId As Integer,
                                          remoteBase As ULong,
                                          rva As UInteger,
                                          functionName As String,
                                          debugAction As Action(Of String)) As ReverseResult
        ' Read enough of the target's own PE headers to bound the module
        ' for in-range checks on call targets.  Fresh RPM here (not via
        ' the reader closure) so it can't recurse.
        Dim hdr As Byte() = ReadRemote(processId, remoteBase, 4096, debugAction)
        If hdr Is Nothing OrElse hdr.Length < &H80 Then
            AppUtils.DebugLog("ExportReverser",
                $"could not read headers at 0x{remoteBase:X}", debugAction)
            Return Nothing
        End If
        Dim sizeOfImage As UInteger = ExtractSizeOfImage(hdr)
        If sizeOfImage = 0UI Then
            AppUtils.DebugLog("ExportReverser",
                $"could not extract SizeOfImage at 0x{remoteBase:X}", debugAction)
            Return Nothing
        End If

        Dim reader As RvaByteReader =
            Function(r As UInteger, len As Integer) As Byte()
                Return ReadRemote(processId, remoteBase + CULng(r), len, debugAction)
            End Function

        Return BuildResultFromReader(rva, functionName, "target memory", sizeOfImage, reader, debugAction)
    End Function

    ' File-backed twin.  For regular (loader-mapped) DLLs where the on-disk
    ' file is available, disk bytes are preferable to remote-memory bytes:
    ' no possibility of EDR / hotpatch inline hooks having rewritten the
    ' prologue between load and now.  Same walker, same limits, same
    ' output shape, and — importantly — the same recursion behaviour on
    ' direct near calls into helpers within the same DLL.
    Public Function TryReverseByPrologueFromFile(dllPath As String,
                                                  rva As UInteger,
                                                  functionName As String,
                                                  debugAction As Action(Of String)) As ReverseResult
        If String.IsNullOrEmpty(dllPath) OrElse Not System.IO.File.Exists(dllPath) Then
            AppUtils.DebugLog("ExportReverser", $"DLL not found on disk: '{dllPath}'", debugAction)
            Return Nothing
        End If

        Dim pe = PeInspector.ParsePe(dllPath)
        If pe Is Nothing OrElse Not pe.IsValidPe Then
            AppUtils.DebugLog("ExportReverser", $"PE parse failed for '{dllPath}': {pe?.ParseError}", debugAction)
            Return Nothing
        End If

        Dim sizeOfImage As UInteger = pe.OptionalHeader.SizeOfImage

        ' Capture pe so the closure can be reused for follow-the-call reads.
        Dim peSnap = pe
        Dim reader As RvaByteReader =
            Function(r As UInteger, len As Integer) As Byte()
                Dim off As Integer = peSnap.RvaToOffset(r)
                If off < 0 Then Return Nothing
                Dim actual As Integer = Math.Min(len, peSnap.FileBytes.Length - off)
                If actual <= 0 Then Return Nothing
                Dim buf(actual - 1) As Byte
                Array.Copy(peSnap.FileBytes, off, buf, 0, actual)
                Return buf
            End Function

        Return BuildResultFromReader(rva, functionName, "disk", sizeOfImage, reader, debugAction)
    End Function

    ' Pulls IMAGE_NT_HEADERS.OptionalHeader.SizeOfImage from a byte slice
    ' that starts at the DOS header.  Used for the target-memory path so
    ' AnalyzePrologueX64 knows the module's high boundary for the "call
    ' target still in this module?" check.
    Private Function ExtractSizeOfImage(hdr As Byte()) As UInteger
        Try
            If hdr Is Nothing OrElse hdr.Length < &H80 Then Return 0UI
            If hdr(0) <> &H4D OrElse hdr(1) <> &H5A Then Return 0UI      ' MZ
            Dim e_lfanew As Integer = BitConverter.ToInt32(hdr, &H3C)
            If e_lfanew <= 0 OrElse e_lfanew + &H58 > hdr.Length Then Return 0UI
            If hdr(e_lfanew) <> &H50 OrElse hdr(e_lfanew + 1) <> &H45 Then Return 0UI   ' PE
            ' Optional header's SizeOfImage lives at offset 0x50 (both PE32 and PE32+).
            Return BitConverter.ToUInt32(hdr, e_lfanew + &H50)
        Catch
            Return 0UI
        End Try
    End Function

    ' Shared post-read step: seed a visited set, run the recursive walker
    ' with depth 0, wrap the summary in a ReverseResult.  Split out so both
    ' prologue entry points (remote memory / on-disk file) end up with
    ' identical ResolvedFunction shapes and identical debug-log framing.
    Private Function BuildResultFromReader(rva As UInteger,
                                            functionName As String,
                                            source As String,
                                            sizeOfImage As UInteger,
                                            reader As RvaByteReader,
                                            debugAction As Action(Of String)) As ReverseResult
        Dim visited As New HashSet(Of UInteger)()
        visited.Add(rva)

        Dim signals = AnalyzePrologueX64(rva, reader, sizeOfImage, visited, 0, debugAction)
        If signals Is Nothing Then
            AppUtils.DebugLog("ExportReverser",
                $"could not read prologue at RVA 0x{rva:X} (from {source})", debugAction)
            Return Nothing
        End If

        Dim summary = SummarizeSignals(signals)

        Dim rf As New SymbolResolver.ResolvedFunction With {
            .Name = functionName,
            .RVA = rva,
            .ReturnType = summary.ReturnHint,
            .CallingConvention = "__cdecl"      ' cosmetic; x64 collapses everything to MS ABI
        }

        For i As Integer = 0 To summary.ArgCount - 1
            rf.Parameters.Add(New SymbolResolver.ResolvedParameter With {
                .Ordinal = i,
                .Name = $"param{i}",
                .TypeName = summary.ArgTypes(i)
            })
        Next

        AppUtils.DebugLog("ExportReverser",
            $"prologue analysis for '{functionName}' at RVA 0x{rva:X} " &
            $"(from {source}) → {summary.ArgCount} args, hint '{summary.ReturnHint}'", debugAction)

        Dim notes As String
        If signals.IsSyscallStub Then
            ' Syscall stubs land here inevitably (1 arg detected, or 0), and
            ' the number is meaningless — the real arg count went to the
            ' kernel unread by the user-mode code.  Every Nt*/Zw*/Rtl*/Ldr*
            ' has a proper signature in phnt, so route the user there.
            AppUtils.DebugLog("ExportReverser",
                $"'{functionName}' is a SYSCALL stub — user-mode prologue " &
                "cannot reveal the real arg count; use Resolve This Function (phnt covers all Nt*/Zw*/Rtl*/Ldr*).",
                debugAction)
            notes = "SYSCALL stub — user-mode prologue can't reveal the real arg count. " &
                    "Use Resolve This Function (phnt has every Nt*/Zw*/Rtl*/Ldr*)."
        Else
            notes = "Argument COUNT is high-confidence; TYPES are heuristic guesses (void*/LONG_PTR/double). Edit them if you know better."
        End If

        Return New ReverseResult With {
            .Function = rf,
            .Method = ReverseMethod.Prologue,
            .Notes = notes
        }
    End Function

    ' Raw arg-register / stack-arg signals from one function's prologue —
    ' the shape returned by AnalyzePrologueX64 before final formatting.
    ' Kept as a class (not structure) so recursion can mutate and return
    ' by reference without VB's structure-value-copy semantics.
    Private Class ArgSignals
        Public ReadBeforeWrite As Boolean() = New Boolean(3) {}    ' RCX/RDX/R8/R9
        Public Written As Boolean() = New Boolean(3) {}
        Public XmmReadBeforeWrite As Boolean() = New Boolean(3) {} ' XMM0..3
        Public XmmWritten As Boolean() = New Boolean(3) {}
        Public PointerLike As Boolean() = New Boolean(3) {}
        ' True for arg regs whose usage was contributed by a recursive
        ' pass into an inner function — i.e. the current function's own
        ' prologue never read the register, but a callee that received
        ' it did.  In real Windows code, pass-through args are more
        ' often pointer/handle than raw integer, so SummarizeSignals
        ' leans toward void* over LONG_PTR when this bit is set.
        Public RecursionOnly As Boolean() = New Boolean(3) {}
        Public MaxStackArgIdx As Integer = -1
        Public ReturnUsesRax As Boolean
        Public ReturnUsesXmm0 As Boolean
        ' True when the walker saw `syscall` or `int 2Eh` in the prologue.
        ' Nt*/Zw*/Rtl*/Ldr* stubs pass their args straight to the kernel
        ' without any user-mode register touch beyond `mov r10, rcx`, so
        ' the arg count coming out of the walker is structurally 1 no
        ' matter how many args the real syscall takes.  BuildResultFrom
        ' Reader surfaces a hint pointing the user at Resolve for these.
        Public IsSyscallStub As Boolean
    End Class

    Private Structure PrologueSummary
        Public ArgCount As Integer
        Public ArgTypes As String()
        Public ReturnHint As String
    End Structure

    Private Function SummarizeSignals(sig As ArgSignals) As PrologueSummary
        Dim highestReg As Integer = -1
        For k As Integer = 0 To 3
            If sig.ReadBeforeWrite(k) OrElse sig.XmmReadBeforeWrite(k) Then highestReg = k
        Next

        ' Two independent lower bounds on the arg count.  MaxStackArgIdx == -1
        ' means "no stack arg reads observed" — treat that as contributing 0,
        ' NOT the sentinel + 5 = 4 phantom slots the naive formula produced.
        Dim stackArgLowerBound As Integer = If(sig.MaxStackArgIdx >= 0, sig.MaxStackArgIdx + 5, 0)
        Dim total As Integer = Math.Max(highestReg + 1, stackArgLowerBound)
        If total < 0 Then total = 0

        Dim types(Math.Max(total, 1) - 1) As String
        For i As Integer = 0 To total - 1
            If i < 4 Then
                If sig.XmmReadBeforeWrite(i) Then
                    types(i) = "double"
                ElseIf sig.PointerLike(i) Then
                    types(i) = "void*"
                ElseIf sig.RecursionOnly(i) Then
                    ' Pass-through arg confirmed only via recursion.  In Windows
                    ' APIs these skew heavily to pointer/handle (contexts,
                    ' out-params, string ptrs), so bias toward void* instead
                    ' of the conservative LONG_PTR — user still edits if wrong.
                    types(i) = "void*"
                Else
                    types(i) = "LONG_PTR"
                End If
            Else
                types(i) = "LONG_PTR"
            End If
        Next

        Dim retHint As String =
            If(sig.ReturnUsesXmm0 AndAlso Not sig.ReturnUsesRax, "double",
            If(sig.ReturnUsesRax, "LONG_PTR", "LONG"))

        Return New PrologueSummary With {
            .ArgCount = total,
            .ArgTypes = If(total > 0, types, Array.Empty(Of String)()),
            .ReturnHint = retHint
        }
    End Function

    ' Static walker.  Iced's InstructionInfoFactory would give us clean
    ' Read/Write flags per operand, but its GetInfo() returns `ref readonly`
    ' which VB.NET can't consume.  Instead we classify each mnemonic into
    ' "op0-is-write" / "op0-is-readwrite" / "all-read", then walk the
    ' operands with instr.OpKind(i) / instr.OpRegister(i) / MemoryBase.
    '
    ' Recursion (depth ≤ MaxRecurseDepth) handles thin trampoline / pass-
    ' through wrappers.  If the walker hits a direct near `call` at a point
    ' where NO arg register has been clobbered yet (i.e. the caller's
    ' RCX/RDX/R8/R9 pass through unchanged), we jump the byte-reader to the
    ' target RVA and re-run the walker.  Whatever arg registers the callee
    ' reads-before-writes are, by construction, the ORIGINAL caller's args.
    ' We OR those signals back into the caller's state, but only for arg
    ' registers the caller hadn't already written itself.  Recursion is
    ' skipped whenever any arg register has been written, so patterns like
    ' `lea rcx, [rip+...]; call __CheckForDebuggerJustMyCode` (ShowMessageW-
    ' style debug guard) don't leak the guard function's arg reads into the
    ' caller's count.
    Private Function AnalyzePrologueX64(startRva As UInteger,
                                         readerFn As RvaByteReader,
                                         sizeOfImage As UInteger,
                                         visited As HashSet(Of UInteger),
                                         depth As Integer,
                                         debugAction As Action(Of String)) As ArgSignals

        Dim code As Byte() = readerFn(startRva, PrologueBytes)
        If code Is Nothing OrElse code.Length < 16 Then Return Nothing

        Dim sig As New ArgSignals()

        Dim reader As New Iced.Intel.ByteArrayCodeReader(code)
        Dim decoder As Iced.Intel.Decoder = Iced.Intel.Decoder.Create(64, reader)
        decoder.IP = startRva   ' so instr.NearBranch64 comes back as target RVA

        Dim argRegs = New Iced.Intel.Register() {
            Iced.Intel.Register.RCX,
            Iced.Intel.Register.RDX,
            Iced.Intel.Register.R8,
            Iced.Intel.Register.R9
        }
        Dim xmmRegs = New Iced.Intel.Register() {
            Iced.Intel.Register.XMM0,
            Iced.Intel.Register.XMM1,
            Iced.Intel.Register.XMM2,
            Iced.Intel.Register.XMM3
        }

        ' Reuse ArgSignals' arrays directly so recursion's merge step sees
        ' the same underlying bool flags the walker mutates in place.
        Dim readBeforeWrite = sig.ReadBeforeWrite
        Dim written = sig.Written
        Dim xmmReadBeforeWrite = sig.XmmReadBeforeWrite
        Dim xmmWritten = sig.XmmWritten
        Dim pointerLike = sig.PointerLike

        ' Cumulative RSP adjustment relative to function entry.  Positive
        ' means RSP has been decreased (stack grew).  Tracked so a read
        ' from [rsp + disp] can be interpreted in the frame's original
        ' terms: effectiveDisp = disp - rspAdjust.  Without this, a
        ' reload from a shadow-space spill after `sub rsp, 20h` shows up
        ' at [rsp+30h] and the naive analyzer thinks that's "stack arg 1"
        ' (idx (0x30-0x28)/8) which then triggers the phantom 4-slot floor
        ' below.  If any instruction modifies RSP in a way we can't decode
        ' (variable amount, `lea rsp, ...`, an exchange), we give up on
        ' stack tracking for the rest of the walk.
        Dim rspAdjust As Long = 0
        Dim rspUnknown As Boolean = False

        Dim instr As Iced.Intel.Instruction
        Const MaxInstrs As Integer = 60
        For i As Integer = 0 To MaxInstrs - 1
            If Not reader.CanReadByte Then Exit For
            decoder.Decode(instr)
            If instr.IsInvalid OrElse instr.Length = 0 Then Exit For

            ' Syscall stubs (Nt*/Zw*/Rtl*/Ldr* in ntdll) never touch their
            ' arg registers past `mov r10, rcx` — the SYSCALL / INT 2Eh
            ' instruction hands control to the kernel with the caller's
            ' RDX/R8/R9/stack args intact.  Flag it so the caller can
            ' surface a "use Resolve for these" hint; we don't try to
            ' fabricate an arg count from thin air.  Detect both encodings:
            ' `syscall` (0F 05) on modern OS, `int 2Eh` on the pre-SYSCALL
            ' or hypervisor fallback path.
            If instr.Mnemonic = Iced.Intel.Mnemonic.Syscall Then
                sig.IsSyscallStub = True
            ElseIf instr.Mnemonic = Iced.Intel.Mnemonic.Int AndAlso
                   instr.OpCount = 1 AndAlso
                   instr.GetOpKind(0) = Iced.Intel.OpKind.Immediate8 AndAlso
                   instr.Immediate8 = &H2E Then
                sig.IsSyscallStub = True
            End If

            ' Handle flow changes.  Before bailing on a `call`, try to
            ' follow it: if the target is a direct near call inside this
            ' module AND no arg register has been touched yet, the callee's
            ' arg-reg usage IS what the CURRENT function was handed by ITS
            ' caller.  Recurse (bounded) and merge the callee's signals in
            ' for arg registers we haven't already written.
            Select Case instr.Mnemonic
                Case Iced.Intel.Mnemonic.Ret, Iced.Intel.Mnemonic.Retf,
                     Iced.Intel.Mnemonic.Jmp
                    Exit For

                Case Iced.Intel.Mnemonic.Call
                    Dim anyArgWritten As Boolean = False
                    For k As Integer = 0 To 3
                        If written(k) Then anyArgWritten = True : Exit For
                    Next

                    If Not anyArgWritten AndAlso depth < MaxRecurseDepth Then
                        Dim targetRva As UInteger = 0UI
                        If TryGetInModuleCallTarget(instr, sizeOfImage, targetRva) AndAlso
                           visited.Add(targetRva) Then
                            AppUtils.DebugLog("ExportReverser",
                                $"recursing (depth {depth + 1}) into RVA 0x{targetRva:X} " &
                                $"from callsite at 0x{instr.IP:X}", debugAction)

                            ' Snapshot caller's own signals BEFORE the merge so we
                            ' can mark newly-True slots as "recursion-only".  Those
                            ' slots didn't get their read from the current function's
                            ' own prologue — they got it from the callee — and thus
                            ' represent a pass-through arg (usually a pointer/handle
                            ' in Windows-shaped code).
                            Dim priorRead = New Boolean() { readBeforeWrite(0), readBeforeWrite(1),
                                                             readBeforeWrite(2), readBeforeWrite(3) }
                            Dim priorPointerLike = New Boolean() { pointerLike(0), pointerLike(1),
                                                                    pointerLike(2), pointerLike(3) }

                            Dim inner = AnalyzePrologueX64(targetRva, readerFn, sizeOfImage,
                                                            visited, depth + 1, debugAction)
                            If inner IsNot Nothing Then
                                For k As Integer = 0 To 3
                                    ' Only propagate arg-reg reads for registers we
                                    ' haven't touched — those are the pass-through
                                    ' args.  Registers we already wrote (e.g. the
                                    ' callee's own arg setup) aren't inherited.
                                    If inner.ReadBeforeWrite(k) AndAlso Not written(k) Then
                                        readBeforeWrite(k) = True
                                    End If
                                    If inner.XmmReadBeforeWrite(k) AndAlso Not xmmWritten(k) Then
                                        xmmReadBeforeWrite(k) = True
                                    End If
                                    If inner.PointerLike(k) AndAlso Not written(k) Then
                                        pointerLike(k) = True
                                    End If

                                    ' Provenance: a slot that flipped True on this
                                    ' merge — or that the inner itself marked as
                                    ' recursion-only — is pass-through evidence, so
                                    ' remember it for the type-hint step.  Existing
                                    ' recursion-only bits are also preserved.
                                    If (readBeforeWrite(k) AndAlso Not priorRead(k)) OrElse
                                       inner.RecursionOnly(k) Then
                                        sig.RecursionOnly(k) = True
                                    End If
                                Next
                                ' If the inner function itself passed a stack arg
                                ' N through, that argument was sitting on our
                                ' stack too — the caller had to put it there.
                                If inner.MaxStackArgIdx > sig.MaxStackArgIdx Then
                                    sig.MaxStackArgIdx = inner.MaxStackArgIdx
                                End If
                            End If
                        End If
                    End If

                    Exit For
            End Select

            ' ── RSP tracking ─────────────────────────────────────────
            ' Handle before the operand walk so subsequent memory-ref
            ' analysis in this same instruction can use the pre-op value.
            ' (An instruction that reads [rsp+X] AND modifies RSP is rare
            ' outside push/pop, and for push/pop the memory reference is
            ' the pushed/popped value at the OLD rsp.)
            Select Case instr.Mnemonic
                Case Iced.Intel.Mnemonic.Push
                    rspAdjust += 8
                Case Iced.Intel.Mnemonic.Pop
                    rspAdjust -= 8
                Case Iced.Intel.Mnemonic.Sub
                    If instr.OpCount >= 2 AndAlso
                       instr.GetOpKind(0) = Iced.Intel.OpKind.Register AndAlso
                       instr.GetOpRegister(0) = Iced.Intel.Register.RSP Then
                        Dim imm As Long = 0
                        If TryReadSignedImmediate(instr, 1, imm) Then
                            rspAdjust += imm
                        Else
                            rspUnknown = True   ' sub rsp, reg or something unexpected
                        End If
                    End If
                Case Iced.Intel.Mnemonic.Add
                    If instr.OpCount >= 2 AndAlso
                       instr.GetOpKind(0) = Iced.Intel.OpKind.Register AndAlso
                       instr.GetOpRegister(0) = Iced.Intel.Register.RSP Then
                        Dim imm As Long = 0
                        If TryReadSignedImmediate(instr, 1, imm) Then
                            rspAdjust -= imm
                        Else
                            rspUnknown = True
                        End If
                    End If
            End Select

            ' ── xor reg, reg zeroing idiom ──────────────────────────
            ' `xor rax, rax` etc. is hardware-recognized as a zero-write:
            ' the register's prior value contributes nothing.  Skip the
            ' normal ReadWrite classification so it doesn't falsely mark
            ' RCX/RDX/R8/R9 as "read before written" when the prologue
            ' zeros them to pass NULL to the next call.
            If instr.Mnemonic = Iced.Intel.Mnemonic.Xor AndAlso
               instr.OpCount = 2 AndAlso
               instr.GetOpKind(0) = Iced.Intel.OpKind.Register AndAlso
               instr.GetOpKind(1) = Iced.Intel.OpKind.Register AndAlso
               Iced.Intel.RegisterExtensions.GetFullRegister(instr.GetOpRegister(0)) =
                   Iced.Intel.RegisterExtensions.GetFullRegister(instr.GetOpRegister(1)) Then
                Dim zeroedFull = Iced.Intel.RegisterExtensions.GetFullRegister(instr.GetOpRegister(0))
                For k As Integer = 0 To 3
                    If zeroedFull = argRegs(k) Then written(k) = True : Exit For
                    If zeroedFull = xmmRegs(k) Then xmmWritten(k) = True : Exit For
                Next
                Continue For
            End If

            Dim op0Kind As OperandRole = ClassifyOp0(instr.Mnemonic)

            ' Walk each operand once.  For register operands, decide read/write
            ' by (opIdx == 0) × classifier; for memory operands, base and
            ' index registers are ALWAYS read, and the memory reference itself
            ' is read or written depending on the mnemonic class.
            For opIdx As Integer = 0 To instr.OpCount - 1
                Dim isWrite As Boolean = (opIdx = 0) AndAlso
                                          (op0Kind = OperandRole.Write OrElse op0Kind = OperandRole.ReadWrite)
                Dim isRead As Boolean = (opIdx <> 0) OrElse
                                         (op0Kind = OperandRole.Read OrElse op0Kind = OperandRole.ReadWrite)

                Select Case instr.GetOpKind(opIdx)
                    Case Iced.Intel.OpKind.Register
                        Dim reg = instr.GetOpRegister(opIdx)
                        Dim full = Iced.Intel.RegisterExtensions.GetFullRegister(reg)

                        For k As Integer = 0 To 3
                            If full = argRegs(k) Then
                                If isRead AndAlso Not written(k) Then readBeforeWrite(k) = True
                                If isWrite Then written(k) = True
                                Exit For
                            ElseIf full = xmmRegs(k) Then
                                If isRead AndAlso Not xmmWritten(k) Then xmmReadBeforeWrite(k) = True
                                If isWrite Then xmmWritten(k) = True
                                Exit For
                            End If
                        Next

                        If isWrite Then
                            If full = Iced.Intel.Register.RAX Then sig.ReturnUsesRax = True
                            If full = Iced.Intel.Register.XMM0 Then sig.ReturnUsesXmm0 = True
                        End If

                    Case Iced.Intel.OpKind.Memory
                        Dim baseReg = Iced.Intel.RegisterExtensions.GetFullRegister(instr.MemoryBase)
                        Dim indexReg = instr.MemoryIndex
                        Dim disp As Long = AsSignedLong(instr.MemoryDisplacement64)

                        ' Stack argument slot: [RSP + 28h + 8*N] in the frame's
                        ' ORIGINAL terms, adjusted for the prologue's SUB/PUSH.
                        ' Below-shadow (0..0x20) offsets are either the callee's
                        ' own spill slots for its args (a reload of arg 0..3) or
                        ' locals — not new stack args.  Above 0x28 = stack args.
                        If baseReg = Iced.Intel.Register.RSP AndAlso
                           indexReg = Iced.Intel.Register.None AndAlso
                           isRead AndAlso Not rspUnknown Then
                            Dim effectiveDisp As Long = disp - rspAdjust
                            If effectiveDisp >= &H28L Then
                                Dim stackIdx As Integer = CInt((effectiveDisp - &H28L) \ 8L)
                                If stackIdx > sig.MaxStackArgIdx Then sig.MaxStackArgIdx = stackIdx
                            ElseIf effectiveDisp >= 8L AndAlso effectiveDisp < &H28L Then
                                ' Reload from own shadow space at [rsp+8/10h/18h/20h]
                                ' before the sub — corresponds to arg reg
                                ' (effectiveDisp - 8) / 8.  MSVC Debug always spills
                                ' its declared args here; a later reload from the
                                ' same slot means the function actually uses that
                                ' arg past the prologue.  Mark it as a real read.
                                Dim argIdx As Integer = CInt((effectiveDisp - 8L) \ 8L)
                                If argIdx >= 0 AndAlso argIdx <= 3 AndAlso Not written(argIdx) Then
                                    readBeforeWrite(argIdx) = True
                                End If
                            End If
                        End If

                        ' Pointer-shaped use of an arg register: [rcx+N] etc. is
                        ' either a struct-member deref or a stored pointer walk.
                        ' Base and index registers are always read regardless of
                        ' whether the memory reference itself is a write target.
                        For k As Integer = 0 To 3
                            If (baseReg = argRegs(k) OrElse
                                Iced.Intel.RegisterExtensions.GetFullRegister(indexReg) = argRegs(k)) AndAlso
                               Not written(k) Then
                                pointerLike(k) = True
                                ' A base/index read is still a READ of that arg register.
                                readBeforeWrite(k) = True
                                Exit For
                            End If
                        Next
                End Select
            Next
        Next

        Return sig
    End Function

    ' Extracts the RVA of a direct near `call` (relative encoding) if the
    ' target lands inside the current module's [0, SizeOfImage).  Returns
    ' False for indirect calls (`call rax`, `call [mem]`) and for cross-
    ' module targets — neither is followable without dataflow beyond what
    ' the prologue walker holds.
    Private Function TryGetInModuleCallTarget(instr As Iced.Intel.Instruction,
                                                sizeOfImage As UInteger,
                                                ByRef targetRva As UInteger) As Boolean
        Dim kind = instr.GetOpKind(0)
        Select Case kind
            Case Iced.Intel.OpKind.NearBranch16,
                 Iced.Intel.OpKind.NearBranch32,
                 Iced.Intel.OpKind.NearBranch64
                Dim target As ULong = instr.NearBranch64  ' decoder.IP was set to startRva
                If target >= CULng(sizeOfImage) Then Return False
                targetRva = CUInt(target)
                Return True
        End Select
        Return False
    End Function

    ' Bit-cast an unsigned 64-bit value to signed Int64 without VB's range
    ' check.  Iced's MemoryDisplacement64 is a sign-extended displacement
    ' returned as UInt64, so a negative 32-bit displacement (e.g. [rsp-8]
    ' encoded as 0xFFFFFFF8) sign-extends to 0xFFFFFFFFFFFFFFF8 — bigger
    ' than Long.MaxValue.  CLng() on that throws OverflowException; a
    ' BitConverter round-trip is a plain reinterpretation and yields -8
    ' as expected.
    Private Function AsSignedLong(u As ULong) As Long
        Return BitConverter.ToInt64(BitConverter.GetBytes(u), 0)
    End Function

    ' Reads the signed immediate value of an instruction operand across every
    ' immediate OpKind Iced uses.  Needed because `sub rsp, 40h` compiles to
    ' `imm8` sign-extended-to-64 (OpKind.Immediate8to64), not `Immediate32` —
    ' matching only Immediate32 silently loses RSP tracking on virtually every
    ' hand-written NT stub prologue.  Returns False for anything that isn't a
    ' pure immediate (register, memory, RIP-relative branch target, etc.), so
    ' the caller can bail on unhandled operand shapes.
    Private Function TryReadSignedImmediate(instr As Iced.Intel.Instruction,
                                             opIdx As Integer,
                                             ByRef value As Long) As Boolean
        Select Case instr.GetOpKind(opIdx)
            Case Iced.Intel.OpKind.Immediate8
                Dim b As Byte = instr.Immediate8
                value = If(b >= 128, CLng(b) - 256L, CLng(b))
                Return True
            Case Iced.Intel.OpKind.Immediate8to16, Iced.Intel.OpKind.Immediate8to32,
                 Iced.Intel.OpKind.Immediate8to64
                ' Iced sign-extends these internally; Immediate8to64 already
                ' delivers a signed Long that matches the encoded intent.
                value = instr.Immediate8to64
                Return True
            Case Iced.Intel.OpKind.Immediate16
                Dim s As UShort = instr.Immediate16
                value = If(s >= 32768US, CLng(s) - 65536L, CLng(s))
                Return True
            Case Iced.Intel.OpKind.Immediate32
                value = CLng(BitConverter.ToInt32(BitConverter.GetBytes(instr.Immediate32), 0))
                Return True
            Case Iced.Intel.OpKind.Immediate32to64
                value = instr.Immediate32to64
                Return True
            Case Iced.Intel.OpKind.Immediate64
                value = AsSignedLong(instr.Immediate64)
                Return True
            Case Else
                value = 0
                Return False
        End Select
    End Function

    ' Op0 access classification per mnemonic.  Only the mnemonics an MSVC-x64
    ' prologue actually emits are enumerated; the "Unknown → Read" default
    ' is safe (may miss a write we should have tracked, but never invents
    ' args) and lets uncategorized instructions in the middle of a prologue
    ' pass through harmlessly.
    Private Enum OperandRole
        Read       ' every operand contributes only reads (test/cmp/push)
        Write      ' op0 is written, later ops are read (mov/lea/movzx family)
        ReadWrite  ' op0 is read AND written (arithmetic/bitwise)
    End Enum

    Private Function ClassifyOp0(m As Iced.Intel.Mnemonic) As OperandRole
        Select Case m
            Case Iced.Intel.Mnemonic.Mov,
                 Iced.Intel.Mnemonic.Movzx,
                 Iced.Intel.Mnemonic.Movsx,
                 Iced.Intel.Mnemonic.Movsxd,
                 Iced.Intel.Mnemonic.Lea,
                 Iced.Intel.Mnemonic.Movss,
                 Iced.Intel.Mnemonic.Movsd,
                 Iced.Intel.Mnemonic.Movaps,
                 Iced.Intel.Mnemonic.Movups,
                 Iced.Intel.Mnemonic.Movapd,
                 Iced.Intel.Mnemonic.Movupd,
                 Iced.Intel.Mnemonic.Movdqa,
                 Iced.Intel.Mnemonic.Movdqu,
                 Iced.Intel.Mnemonic.Xorps,
                 Iced.Intel.Mnemonic.Xorpd
                Return OperandRole.Write

            Case Iced.Intel.Mnemonic.Xor,
                 Iced.Intel.Mnemonic.Add,
                 Iced.Intel.Mnemonic.Sub,
                 Iced.Intel.Mnemonic.And,
                 Iced.Intel.Mnemonic.Or,
                 Iced.Intel.Mnemonic.Shl,
                 Iced.Intel.Mnemonic.Shr,
                 Iced.Intel.Mnemonic.Sar,
                 Iced.Intel.Mnemonic.Inc,
                 Iced.Intel.Mnemonic.Dec,
                 Iced.Intel.Mnemonic.Neg,
                 Iced.Intel.Mnemonic.Not
                Return OperandRole.ReadWrite

            Case Else
                Return OperandRole.Read
        End Select
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Remote-memory read helper.  Kept private to this module; if a second
    ' consumer needs it later, promote to HandleEnumerator alongside the
    ' existing ReadProcessMemory_HE.
    ' ─────────────────────────────────────────────────────────────────────
    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI
    Private Const PROCESS_VM_READ As UInteger = &H10UI

    ' SIZE_T params use IntPtr so the native 8-byte write to the out-param
    ' lands in a correctly-sized managed slot — a `ByRef Integer` here would
    ' make the native kernel scribble 4 bytes past the slot, intermittently
    ' corrupting the adjacent stack and surfacing as ExecutionEngineException.
    <DllImport("kernel32.dll", SetLastError:=True, EntryPoint:="ReadProcessMemory")>
    Private Function ReadProcessMemory(hProcess As IntPtr,
                                        lpBaseAddress As IntPtr,
                                        lpBuffer As Byte(),
                                        nSize As IntPtr,
                                        ByRef lpNumberOfBytesRead As IntPtr) As Boolean
    End Function

    Private Function ReadRemote(pid As Integer,
                                 remoteAddr As ULong,
                                 length As Integer,
                                 debugAction As Action(Of String)) As Byte()
        Dim h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION Or PROCESS_VM_READ, False, CUInt(pid))
        If h = IntPtr.Zero Then
            AppUtils.DebugLog("ExportReverser",
                $"ReadRemote: OpenProcess failed for PID {pid} " &
                $"(err {Marshal.GetLastWin32Error()})", debugAction)
            Return Nothing
        End If

        Try
            Dim buf(length - 1) As Byte
            Dim read As IntPtr = IntPtr.Zero
            If ReadProcessMemory(h, New IntPtr(CLng(remoteAddr)), buf,
                                 New IntPtr(length), read) AndAlso read.ToInt64() > 0 Then
                Dim readInt As Integer = CInt(Math.Min(CLng(length), read.ToInt64()))
                If readInt < length Then ReDim Preserve buf(readInt - 1)
                Return buf
            End If
            AppUtils.DebugLog("ExportReverser",
                $"ReadRemote: ReadProcessMemory failed at 0x{remoteAddr:X} " &
                $"(err {Marshal.GetLastWin32Error()})", debugAction)
            Return Nothing
        Finally
            CloseHandle(h)
        End Try
    End Function

End Module
