Option Strict Off
Option Infer On

Imports System.Runtime.InteropServices

' Single source of truth for the "is this executable memory
' suspicious?" question.  Everyone that used to have its own
' signature table (SleepObfuscationScanner, ReflectiveLoaderScanner,
' MemRegMenu_ScanAllExecForShellcode) now delegates here so:
'
'   • Signature additions land in one place — no chance of drift
'     between the process-wide scanner and the per-row menu.
'   • Region enumeration + module-coverage check + head-read is
'     written once, tested once.
'   • Callers layer their own axes on top (thread starts, import
'     combos, popup vs grid rendering) but reuse the same
'     content classifier.
'
' Nothing here allocates in the target or triggers execution — this
' module is strictly a read-only inspector.
Public Module SuspiciousMemoryEngine

    ' ── Public model ────────────────────────────────────────────────────

    Public Enum SignalCategory
        PeHeader = 1          ' "MZ" + PE\0\0 found — full image sitting in unbacked memory
        LoaderPrologue = 2    ' Named reflective / injection loader (sRDI, Fewer, CS, MSF, …)
        Shellcode = 3         ' Generic shellcode-shape bytes (GetPC trick, cld+align, syscall stub, …)
        Rwx = 4               ' Region protection is PAGE_EXECUTE_READWRITE — writable+executable is a smell on its own
    End Enum

    Public Class Signal
        Public Property Category As SignalCategory
        Public Property Label As String = ""     ' Human-readable, e.g. "sRDI x64 bootstrap"
        Public Property Offset As Integer        ' Byte offset within the classified buffer (0 for prologues)
    End Class

    Public Class RegionInfo
        Public Property BaseAddress As ULong
        Public Property Size As ULong
        Public Property Protect As UInteger
        Public Property IsPrivate As Boolean
        Public Property IsCommit As Boolean
        Public Property IsExecutable As Boolean
        Public Property IsBackedByModule As Boolean
        Public Property OwningModuleName As String = ""
        ' First HeadReadBytes (or region size if smaller).  Nothing when
        ' RPM failed — callers should treat as "couldn't read."
        Public Property HeadBytes As Byte()
    End Class

    ' ── Memory protection constants ─────────────────────────────────────

    Public Const MEM_COMMIT As UInteger = &H1000UI
    Public Const MEM_PRIVATE As UInteger = &H20000UI
    Public Const MEM_IMAGE As UInteger = &H1000000UI

    Public Const PAGE_EXECUTE As UInteger = &H10UI
    Public Const PAGE_EXECUTE_READ As UInteger = &H20UI
    Public Const PAGE_EXECUTE_READWRITE As UInteger = &H40UI
    Public Const PAGE_EXECUTE_WRITECOPY As UInteger = &H80UI

    Public ReadOnly ExecMask As UInteger =
        PAGE_EXECUTE Or PAGE_EXECUTE_READ Or PAGE_EXECUTE_READWRITE Or PAGE_EXECUTE_WRITECOPY

    ' Head bytes we read per region for classification.  64 KB is enough
    ' to catch every real-world reflective loader's stub + embedded PE
    ' header, and stays under a single RPM's cost.
    Public Const DefaultHeadReadBytes As Integer = 64 * 1024

    ' ── P/Invokes (private) ─────────────────────────────────────────────

    Private Const PROCESS_VM_READ As UInteger = &H10UI
    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function OpenProcess(access As UInteger, inherit As Boolean, pid As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll")>
    Private Function CloseHandle(h As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function ReadProcessMemory(hProc As IntPtr, baseAddr As IntPtr, buffer As Byte(), size As IntPtr, ByRef bytesRead As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function VirtualQueryEx(hProcess As IntPtr, lpAddress As IntPtr, ByRef lpBuffer As XExeAndXDll.MEMORY_BASIC_INFORMATION, dwLength As IntPtr) As IntPtr
    End Function

    ' ── Public entry points ─────────────────────────────────────────────

    ' Walk the target's address space and yield every committed
    ' executable region, annotated with module coverage and its head
    ' bytes.  Caller decides how to filter (backed vs unbacked, etc.).
    '
    ' If hProc is IntPtr.Zero we open one ourselves; otherwise we reuse
    ' the caller's (skipping an OpenProcess round-trip).  Ownership is
    ' the caller's when they pass their own handle.
    Public Function EnumerateExecRegions(pid As Integer,
                                          Optional hProcOpt As IntPtr = Nothing,
                                          Optional headReadBytes As Integer = DefaultHeadReadBytes) As List(Of RegionInfo)
        Dim results As New List(Of RegionInfo)()
        If pid <= 0 Then Return results

        Dim hProc = hProcOpt
        Dim ownHandle = False
        If hProc = IntPtr.Zero Then
            hProc = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
            If hProc = IntPtr.Zero Then Return results
            ownHandle = True
        End If

        Try
            Dim modules = ProcessModuleSnapshot.Enumerate(pid, hProc)
            Dim modRanges = BuildModuleRanges(modules)

            Dim addr As Long = 0
            Dim mbi As New XExeAndXDll.MEMORY_BASIC_INFORMATION()
            Dim mbiSize = Marshal.SizeOf(Of XExeAndXDll.MEMORY_BASIC_INFORMATION)()
            Dim upperLimit As Long = &H7FFFFFFEFFFFL     ' user-mode top on x64
            Dim iter = 0

            Do While addr < upperLimit AndAlso iter < 200000
                iter += 1
                Dim q = VirtualQueryEx(hProc, New IntPtr(addr), mbi, New IntPtr(mbiSize))
                If q.ToInt64() = 0 Then Exit Do
                Dim regBase = mbi.BaseAddress.ToInt64()
                Dim regSize = mbi.RegionSize.ToInt64()
                If regSize <= 0 Then Exit Do

                Dim isExec = (mbi.Protect And ExecMask) <> 0UI
                Dim isCommit = mbi.State = MEM_COMMIT
                Dim isPrivate = mbi.Type = MEM_PRIVATE

                If isExec AndAlso isCommit Then
                    Dim rBase = CULng(regBase)
                    Dim owning = FindModuleFor(modRanges, rBase)
                    Dim info As New RegionInfo With {
                        .BaseAddress = rBase,
                        .Size = CULng(regSize),
                        .Protect = mbi.Protect,
                        .IsPrivate = isPrivate,
                        .IsCommit = isCommit,
                        .IsExecutable = isExec,
                        .IsBackedByModule = owning.HasValue,
                        .OwningModuleName = If(owning.HasValue, owning.Value.Name, "")
                    }
                    ' Head read.  Small regions get read fully; larger
                    ' ones get truncated to headReadBytes so the whole
                    ' walk stays cheap even on multi-GB address spaces.
                    Dim readLen = CInt(Math.Min(CULng(headReadBytes), info.Size))
                    Dim buf(readLen - 1) As Byte
                    Dim got As IntPtr = IntPtr.Zero
                    If ReadProcessMemory(hProc, mbi.BaseAddress, buf, New IntPtr(readLen), got) AndAlso got.ToInt32() > 0 Then
                        Dim actual = got.ToInt32()
                        If actual < readLen Then ReDim Preserve buf(actual - 1)
                        info.HeadBytes = buf
                    End If
                    results.Add(info)
                End If

                Dim nxt As Long = regBase + regSize
                If nxt <= addr Then Exit Do
                addr = nxt
            Loop

            Return results
        Finally
            If ownHandle Then CloseHandle(hProc)
        End Try
    End Function

    ' Run every classifier against a byte buffer and return all signals
    ' that fire.  Callers merge these into their finding rows.  Order:
    ' PE-header first (highest signal), then loader prologue (named),
    ' then generic shellcode.  RWX is NOT emitted here — it's about the
    ' region's protection, not its contents; add it at the call site
    ' when RegionInfo.Protect = PAGE_EXECUTE_READWRITE.
    Public Function Classify(bytes As Byte()) As List(Of Signal)
        Dim signals As New List(Of Signal)()
        If bytes Is Nothing OrElse bytes.Length < 8 Then Return signals

        Dim peOff = FindPeHeader(bytes)
        If peOff >= 0 Then
            signals.Add(New Signal With {
                .Category = SignalCategory.PeHeader,
                .Label = If(peOff = 0, "PE header at region start", $"embedded PE header at +0x{peOff:X}"),
                .Offset = peOff
            })
        End If

        Dim loader = ClassifyLoaderPrologue(bytes)
        If loader IsNot Nothing Then
            signals.Add(New Signal With {
                .Category = SignalCategory.LoaderPrologue,
                .Label = loader,
                .Offset = 0
            })
        End If

        Dim sc = ClassifyShellcode(bytes)
        If sc IsNot Nothing Then
            signals.Add(New Signal With {
                .Category = SignalCategory.Shellcode,
                .Label = sc,
                .Offset = 0
            })
        End If

        Return signals
    End Function

    ' Look for "MZ" + valid e_lfanew → "PE\0\0" within the buffer.
    ' Checks region start first (fast path), then every 4-KB boundary
    ' (sRDI page-aligns embedded PEs), then a linear byte-scan of the
    ' first 8 KB for looser layouts.
    Public Function FindPeHeader(buf As Byte()) As Integer
        If buf Is Nothing OrElse buf.Length < 64 Then Return -1

        If IsPeAt(buf, 0) Then Return 0

        Dim length = buf.Length
        For off = &H1000 To length - 64 Step &H1000
            If IsPeAt(buf, off) Then Return off
        Next

        Dim scanCap = Math.Min(length - 64, 8192)
        For off = 1 To scanCap
            If buf(off) = &H4D AndAlso buf(off + 1) = &H5A Then
                If IsPeAt(buf, off) Then Return off
            End If
        Next
        Return -1
    End Function

    Private Function IsPeAt(buf As Byte(), off As Integer) As Boolean
        Dim length = buf.Length
        If off + 64 > length Then Return False
        If buf(off) <> &H4D OrElse buf(off + 1) <> &H5A Then Return False
        Dim e_lfanew = BitConverter.ToInt32(buf, off + &H3C)
        If e_lfanew <= 0 OrElse e_lfanew > &H400 Then Return False
        Dim peSigOff = off + e_lfanew
        If peSigOff + 4 > length Then Return False
        Return buf(peSigOff) = &H50 AndAlso buf(peSigOff + 1) = &H45 AndAlso
               buf(peSigOff + 2) = 0 AndAlso buf(peSigOff + 3) = 0
    End Function

    ' Named reflective-loader / injection-bootstrap prologues.  These
    ' are all "high-confidence" — the byte sequences are specific
    ' enough that a false positive would be exceptional.  Tightest
    ' match wins; a hit here short-circuits the generic shellcode
    ' table below.  Order: most-specific first, generic GetPC last.
    Private Function ClassifyLoaderPrologue(b As Byte()) As String
        If b Is Nothing OrElse b.Length < 6 Then Return Nothing

        ' sRDI x64: E8 00 00 00 00 5B 48 81 EB ii ii ii ii
        If b.Length >= 13 AndAlso
           b(0) = &HE8 AndAlso b(1) = 0 AndAlso b(2) = 0 AndAlso b(3) = 0 AndAlso b(4) = 0 AndAlso
           b(5) = &H5B AndAlso b(6) = &H48 AndAlso b(7) = &H81 AndAlso b(8) = &HEB Then
            Return "sRDI x64 bootstrap (call+pop rbx / sub rbx,imm32)"
        End If

        ' CS EnterKernel-style / BokuLoader UDRL: E8 00 00 00 00 5B 48 83 EB 05
        ' Sibling of sRDI but with an 8-bit displacement (sub rbx,imm8)
        ' instead of imm32.  Common in Cobalt Strike UDRLs.
        If b.Length >= 10 AndAlso
           b(0) = &HE8 AndAlso b(1) = 0 AndAlso b(2) = 0 AndAlso b(3) = 0 AndAlso b(4) = 0 AndAlso
           b(5) = &H5B AndAlso b(6) = &H48 AndAlso b(7) = &H83 AndAlso b(8) = &HEB Then
            Return "CS/BokuLoader UDRL bootstrap (call+pop rbx / sub rbx,imm8)"
        End If

        ' Cobalt-Strike-shape stager: FC 48 83 E4 F0 E8
        If b(0) = &HFC AndAlso b.Length >= 6 AndAlso
           b(1) = &H48 AndAlso b(2) = &H83 AndAlso b(3) = &HE4 AndAlso b(4) = &HF0 AndAlso b(5) = &HE8 Then
            Return "Cobalt-Strike-shape stager (cld ; and rsp,-16 ; call)"
        End If

        ' Metasploit x86 stager: FC E8 xx xx 00 00 60
        If b(0) = &HFC AndAlso b.Length >= 7 AndAlso b(1) = &HE8 AndAlso b(6) = &H60 Then
            Return "Metasploit x86 stager (cld ; call ; pushad)"
        End If

        ' Fewer-style ReflectiveLoader: 53 E8 00 00 00 00 5B
        If b.Length >= 10 AndAlso
           b(0) = &H53 AndAlso b(1) = &HE8 AndAlso b(2) = 0 AndAlso b(3) = 0 AndAlso b(4) = 0 AndAlso
           b(5) = 0 AndAlso b(6) = &H5B Then
            Return "Fewer-style ReflectiveLoader (push rbx ; call+pop rbx)"
        End If

        ' Donut v1 PIC wrapper: E8 ?? ?? 00 00 5A EB 04 E9
        ' call+pop rdx ; jmp +4 ; jmp rel32.  Displacement bytes vary
        ' per build; the 5A EB 04 E9 tail is the tell.
        If b.Length >= 9 AndAlso
           b(0) = &HE8 AndAlso b(3) = 0 AndAlso b(4) = 0 AndAlso
           b(5) = &H5A AndAlso b(6) = &HEB AndAlso b(7) = &H4 AndAlso b(8) = &HE9 Then
            Return "Donut v1 PIC wrapper (call+pop rdx ; jmp+4 ; jmp rel32)"
        End If

        ' Hell's Gate / Halo's Gate / SysWhispers WoW64-aware syscall
        ' dispatcher:
        '   4C 8B D1 B8 ss ss 00 00     mov r10, rcx ; mov eax, ssn
        '   F6 04 25 08 03 FE 7F 01     test byte [KUSER_SHARED_DATA+0x308], 1
        '   75 03                        jnz +3
        '   0F 05                        syscall
        '   C3                           ret
        ' Bytes 4-5 are the SSN low word (variable).  A superset of the
        ' generic "syscall wrapper" in ClassifyShellcode below and worth
        ' its own named label.
        If b.Length >= 21 AndAlso
           b(0) = &H4C AndAlso b(1) = &H8B AndAlso b(2) = &HD1 AndAlso b(3) = &HB8 AndAlso
           b(6) = 0 AndAlso b(7) = 0 AndAlso
           b(8) = &HF6 AndAlso b(9) = &H4 AndAlso b(10) = &H25 AndAlso
           b(11) = &H8 AndAlso b(12) = &H3 AndAlso b(13) = &HFE AndAlso b(14) = &H7F AndAlso
           b(15) = &H1 AndAlso b(16) = &H75 AndAlso b(17) = &H3 AndAlso
           b(18) = &HF AndAlso b(19) = &H5 AndAlso b(20) = &HC3 Then
            Return "Hell's-Gate-shape direct-syscall dispatcher (WoW64-aware)"
        End If

        ' MSF/CS block_api PEB walker — x86: 60 89 E5 31 D2 64 8B 52 30
        ' pushad ; mov ebp,esp ; xor edx,edx ; mov edx, fs:[edx+0x30]
        ' Stephen Fewer's API-hashing prologue, present in essentially
        ' every MSF/CS x86 payload past the initial FC-prefix stub.
        ' Fires on migrated or second-stage shellcode that entered
        ' without the cld/call preamble.
        If b.Length >= 9 AndAlso
           b(0) = &H60 AndAlso b(1) = &H89 AndAlso b(2) = &HE5 AndAlso
           b(3) = &H31 AndAlso b(4) = &HD2 AndAlso
           b(5) = &H64 AndAlso b(6) = &H8B AndAlso b(7) = &H52 AndAlso b(8) = &H30 Then
            Return "MSF/CS block_api PEB walker (x86)"
        End If

        ' Reflective-loader PEB→Ldr walk — x64:
        '   48 8B 52 60   mov rdx, [rdx+0x60]   (Peb->Ldr)
        '   48 8B 52 18   mov rdx, [rdx+0x18]   (Ldr->InLoadOrderModuleList)
        '   48 8B 52 20   mov rdx, [rdx+0x20]   (Flink)
        ' Idiomatic three-hop dereference that resolves LoadLibrary /
        ' GetProcAddress by hash — sRDI, Fewer, MSF, CS, Havoc, Donut
        ' all emit these exact 12 bytes.  Very specific in unbacked
        ' exec memory.
        If b.Length >= 12 AndAlso
           b(0) = &H48 AndAlso b(1) = &H8B AndAlso b(2) = &H52 AndAlso b(3) = &H60 AndAlso
           b(4) = &H48 AndAlso b(5) = &H8B AndAlso b(6) = &H52 AndAlso b(7) = &H18 AndAlso
           b(8) = &H48 AndAlso b(9) = &H8B AndAlso b(10) = &H52 AndAlso b(11) = &H20 Then
            Return "reflective-loader PEB→Ldr walk (x64)"
        End If

        ' Reflective-loader PEB→Ldr walk — x86:
        '   8B 52 0C   mov edx, [edx+0x0C]  (Peb->Ldr)
        '   8B 52 14   mov edx, [edx+0x14]  (InMemoryOrderModuleList)
        ' Same idea, 32-bit register form.
        If b.Length >= 6 AndAlso
           b(0) = &H8B AndAlso b(1) = &H52 AndAlso b(2) = &HC AndAlso
           b(3) = &H8B AndAlso b(4) = &H52 AndAlso b(5) = &H14 Then
            Return "reflective-loader PEB→Ldr walk (x86)"
        End If

        ' Generic GetPC: E8 00 00 00 00 5X
        If b.Length >= 6 AndAlso
           b(0) = &HE8 AndAlso b(1) = 0 AndAlso b(2) = 0 AndAlso b(3) = 0 AndAlso b(4) = 0 AndAlso
           (b(5) And &HF8) = &H58 Then
            Return "generic GetPC (call $+5 ; pop reg)"
        End If

        Return Nothing
    End Function

    ' Weaker "shellcode-shape" patterns.  These are heuristic — they
    ' can appear in legit code — but they're diagnostically useful
    ' when they fire inside an unbacked private region.  Callers
    ' should present them at Medium severity, not High.
    Private Function ClassifyShellcode(b As Byte()) As String
        If b Is Nothing OrElse b.Length < 4 Then Return Nothing

        ' cld ; and rsp,-16   (MSFVenom prefix, without the trailing call)
        If b(0) = &HFC AndAlso b.Length >= 5 AndAlso
           b(1) = &H48 AndAlso b(2) = &H83 AndAlso b(3) = &HE4 AndAlso b(4) = &HF0 Then
            Return "MSFVenom-shape (cld ; and rsp,-16)"
        End If

        ' Syscall stub: 4C 8B D1 B8 ii ii ii ii   (mov r10, rcx ; mov eax, imm32)
        If b.Length >= 8 AndAlso
           b(0) = &H4C AndAlso b(1) = &H8B AndAlso b(2) = &HD1 AndAlso b(3) = &HB8 Then
            Return "syscall wrapper (mov r10,rcx ; mov eax,imm32)"
        End If

        ' Direct-syscall stub: 0F 05 C3
        If b.Length >= 3 AndAlso b(0) = &HF AndAlso b(1) = &H5 AndAlso b(2) = &HC3 Then
            Return "direct-syscall stub (syscall ; ret)"
        End If

        ' Short-jmp bootstrap: EB xx (with non-trivial displacement).
        ' The displacement is b(1); EB 00 is effectively a nop and gets
        ' skipped here so the heuristic isn't triggered by benign padding.
        If b(0) = &HEB AndAlso b.Length >= 2 AndAlso b(1) <> 0 Then
            Return "short-jmp bootstrap"
        End If

        Return Nothing
    End Function

    ' ── Formatting helpers callers can share ────────────────────────────

    Public Function ProtName(p As UInteger) As String
        Select Case p And &HFFUI
            Case PAGE_EXECUTE : Return "PAGE_EXECUTE"
            Case PAGE_EXECUTE_READ : Return "PAGE_EXECUTE_READ"
            Case PAGE_EXECUTE_READWRITE : Return "PAGE_EXECUTE_READWRITE"
            Case PAGE_EXECUTE_WRITECOPY : Return "PAGE_EXECUTE_WRITECOPY"
            Case Else : Return $"0x{p:X}"
        End Select
    End Function

    Public Function SizeLabel(n As ULong) As String
        If n >= 1024UL * 1024UL Then Return $"{n / (1024.0 * 1024.0):F1} MB"
        If n >= 1024UL Then Return $"{n / 1024.0:F1} KB"
        Return $"{n} B"
    End Function

    Public Function HeadHex(b As Byte(), count As Integer) As String
        If b Is Nothing Then Return ""
        Dim n = Math.Min(count, b.Length)
        Dim sb As New Text.StringBuilder(n * 3)
        For i = 0 To n - 1
            sb.Append(b(i).ToString("X2"))
            If i < n - 1 Then sb.Append(" "c)
        Next
        Return sb.ToString()
    End Function

    ' ── Module range table (shared) ─────────────────────────────────────

    Public Structure ModuleRange
        Public Base As ULong
        Public [End] As ULong
        Public Name As String
    End Structure

    Public Function BuildModuleRanges(modules As IEnumerable(Of ProcessModuleSnapshot.ModuleRecord)) As List(Of ModuleRange)
        Dim list As New List(Of ModuleRange)
        If modules Is Nothing Then Return list
        For Each m In modules
            Dim base = CULng(m.BaseAddress.ToInt64())
            If base = 0UL Then Continue For
            list.Add(New ModuleRange With {
                .Base = base,
                .End = base + m.Size,
                .Name = If(m.Name, "")
            })
        Next
        list.Sort(Function(a, b) a.Base.CompareTo(b.Base))
        Return list
    End Function

    Public Function FindModuleFor(mods As List(Of ModuleRange), addr As ULong) As ModuleRange?
        For Each m In mods
            If addr >= m.Base AndAlso addr < m.End Then Return m
        Next
        Return Nothing
    End Function

End Module
