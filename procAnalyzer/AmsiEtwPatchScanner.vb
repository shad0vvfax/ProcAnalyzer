Option Strict Off
Option Infer On

Imports System.IO
Imports System.Runtime.InteropServices

' Compares the first 16 bytes of a curated set of AMSI / ETW-TI /
' NtTrace exports against the on-disk image of the same DLL and
' classifies any drift into the well-known bypass shapes:
'
'   ret                                → C3
'   xor eax,eax + ret                  → 33 C0 C3   or   48 31 C0 C3
'   mov eax, imm32 + ret               → B8 ii ii ii ii C3
'   jmp near / short (trampoline)      → E9 xx xx xx xx  |  EB xx
'   anything else                      → generic "Modified"
'
' Base relocations ARE applied to the disk window before diffing.
' 32-bit amsi.dll's AmsiScanBuffer, for instance, starts with a
' `mov eax, [global]` whose imm32 slot gets an IMAGE_REL_BASED_HIGHLOW
' fixup — without reloc replay every WoW64 target would false-positive
' the moment ASLR moved amsi.dll off its 0x10000000 preferred base.
' The reloc walker also covers DIR64 fixups for x64 modules, which
' were rare in the watched-function prologues but not impossible.
'
' The scanner *doesn't* require amsi.dll to be loaded — if the process
' hasn't touched AMSI (e.g. a native EXE that never loaded clr/pwsh),
' the AMSI rows come back with status "(not loaded)".  ETW exports live
' in ntdll and are always present.
Public Module AmsiEtwPatchScanner

    Private Const PROCESS_VM_READ As UInteger = &H10UI
    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI
    Private Const CheckBytes As Integer = 16

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function OpenProcess(access As UInteger, inherit As Boolean, pid As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll")>
    Private Function CloseHandle(h As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function ReadProcessMemory(hProc As IntPtr, baseAddr As IntPtr, buffer As Byte(), size As IntPtr, ByRef bytesRead As IntPtr) As Boolean
    End Function

    Public Class PatchFinding
        Public Property ModuleName As String = ""
        Public Property FunctionName As String = ""
        Public Property VA As ULong
        Public Property Status As String = ""         ' "Clean" | "Modified" | "(not loaded)" | error
        Public Property PatchType As String = ""      ' Classification bucket
        Public Property LiveBytes As String = ""
        Public Property DiskBytes As String = ""
        Public Property IsPatched As Boolean

        ' Resolved jump target for trampoline-shaped patches
        ' (jmp rel32 / jmp short / push imm32 ; ret / mov rax,imm64 ; jmp rax).
        ' Zero when the patch isn't a trampoline or we couldn't decode it.
        ' TargetModule stays empty when the VA doesn't land inside a loaded
        ' module (unmapped shellcode page, newly-allocated RWX region).
        Public Property TargetVa As ULong
        Public Property TargetModule As String = ""
    End Class

    Public Class Result
        Public Property Findings As New List(Of PatchFinding)
        Public Property ErrorMessage As String = ""
    End Class

    ' (moduleName, exportName).  Order shapes the row order in the grid.
    Private ReadOnly Targets As (Module_ As String, Func As String)() = {
        ("amsi.dll", "AmsiScanBuffer"),
        ("amsi.dll", "AmsiScanString"),
        ("amsi.dll", "AmsiOpenSession"),
        ("amsi.dll", "AmsiInitialize"),
        ("ntdll.dll", "EtwEventWrite"),
        ("ntdll.dll", "EtwEventWriteFull"),
        ("ntdll.dll", "EtwEventWriteEx"),
        ("ntdll.dll", "NtTraceEvent"),
        ("ntdll.dll", "NtTraceControl"),
        ("ntdll.dll", "EtwNotificationRegister")
    }

    Public Function Scan(pid As Integer,
                         Optional debugAction As Action(Of String) = Nothing,
                         Optional ct As Threading.CancellationToken = Nothing) As Result
        Dim r As New Result()
        If pid <= 0 Then
            r.ErrorMessage = "Invalid PID."
            Return r
        End If

        Dim hProc = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            r.ErrorMessage = $"OpenProcess Win32 error {Marshal.GetLastWin32Error()}"
            Return r
        End If

        Dim moduleErrors As Integer = 0

        Try
            Dim loaded = ProcessModuleSnapshot.Enumerate(pid, hProc)

            ' Pre-build a sorted (base, end, name) table so trampoline-target
            ' lookup — "this JMP lands inside clr.dll" — is a cheap linear
            ' scan rather than re-enumerating modules per hooked row.
            Dim moduleRanges As New List(Of (Base As Long, [End] As Long, Name As String))()
            For Each mi In loaded
                Dim b As Long = mi.BaseAddress.ToInt64()
                moduleRanges.Add((b, b + CLng(mi.Size), mi.Name))
            Next
            moduleRanges.Sort(Function(a, b) a.Base.CompareTo(b.Base))

            ' A WoW64 target has BOTH bitnesses of certain KnownDLLs
            ' loaded — the 32-bit ntdll (SysWOW64) that its own code
            ' calls plus the 64-bit ntdll (System32) that the WoW64
            ' subsystem thunks into.  Toolhelp32 reports both, but its
            ' szExePath for the 32-bit copy often reflects the WoW64
            ' process's own file-system-redirected view — "System32"
            ' when the real file lives in SysWOW64.  Our 64-bit host
            ' has no such redirection, so reading that path lands us
            ' on the 64-bit PE.  Detect WoW64 and scan every instance
            ' of a matching module name, fixing the path when a low VA
            ' (< 4 GB) says the module is 32-bit.
            Dim targetIsWow As Boolean = False
            IsWow64Process(hProc, targetIsWow)

            ' Group by module so we only re-parse each PE once (per
            ' bitness instance we actually visit).
            Dim byModule = Targets.GroupBy(Function(t) t.Module_, StringComparer.OrdinalIgnoreCase)
            For Each grp In byModule
                Dim matches = loaded.Where(Function(m) String.Equals(m.Name, grp.Key, StringComparison.OrdinalIgnoreCase)).ToList()

                If matches.Count = 0 Then
                    For Each t In grp
                        r.Findings.Add(New PatchFinding With {
                            .ModuleName = t.Module_,
                            .FunctionName = t.Func,
                            .Status = "(not loaded)",
                            .PatchType = "-"
                        })
                    Next
                    Continue For
                End If

                ' Whether to disambiguate the ModuleName in the row
                ' with an (x86)/(x64) suffix.  Only when there really
                ' are two instances loaded — a native x64 target has
                ' one ntdll and the plain "ntdll.dll" label is clearer.
                Dim tagBitness As Boolean = targetIsWow AndAlso matches.Count > 1

                For Each modInfo In matches
                    If ct.IsCancellationRequested Then Exit For

                    ' Per-module Try so an unparseable 32-bit SysWOW64 copy
                    ' of ntdll doesn't abort the whole scan — the other
                    ' module instances (and the amsi.dll group) still get
                    ' processed.
                    Try
                        Dim is32Bit As Boolean = modInfo.BaseAddress.ToInt64() < &H100000000L
                        Dim diskPath As String = FixWow64RedirectedPath(modInfo.FullPath, is32Bit)

                        Dim pe As PeInspector.PeFileInfo = Nothing
                        Try
                            If File.Exists(diskPath) Then
                                pe = PeInspector.ParsePe(diskPath)
                            End If
                        Catch
                            pe = Nothing
                        End Try

                        Dim labelSuffix = If(tagBitness, If(is32Bit, " (x86)", " (x64)"), "")

                        If pe Is Nothing OrElse Not pe.IsValidPe OrElse pe.ExportDirectory Is Nothing Then
                            For Each t In grp
                                r.Findings.Add(New PatchFinding With {
                                    .ModuleName = t.Module_ & labelSuffix,
                                    .FunctionName = t.Func,
                                    .Status = "(cannot parse on-disk PE)",
                                    .PatchType = "-"
                                })
                            Next
                            Continue For
                        End If

                        For Each t In grp
                            Dim finding = CheckOne(hProc, modInfo, pe, t.Func, moduleRanges)
                            finding.ModuleName = t.Module_ & labelSuffix
                            r.Findings.Add(finding)
                        Next
                    Catch exMod As Exception
                        moduleErrors += 1
                        AppUtils.DebugLog("AmsiEtwPatch",
                            $"skipped module instance '{modInfo.Name}' @ 0x{modInfo.BaseAddress.ToInt64():X}: " &
                            $"{exMod.GetType().Name} — {exMod.Message}",
                            debugAction)
                    End Try
                Next
            Next

            Dim patched = r.Findings.Where(Function(f) f.IsPatched).Count()
            Dim clean_ = r.Findings.Where(Function(f) f.Status = "Clean" OrElse f.Status.StartsWith("Clean")).Count()
            Dim cancelNote As String = If(ct.IsCancellationRequested, " [cancelled]", "")
            Dim modErrNote As String = If(moduleErrors > 0, $", {moduleErrors} module(s) skipped on error", "")
            AppUtils.DebugLog("AmsiEtwPatch",
                $"complete [PID {pid}]{cancelNote}: {r.Findings.Count} row(s), " &
                $"{patched} patched, {clean_} clean{modErrNote}", debugAction)
            Return r
        Finally
            CloseHandle(hProc)
        End Try
    End Function

    ' On WoW64, Toolhelp32 sometimes hands back the 32-bit KnownDLL's
    ' path as `C:\Windows\System32\ntdll.dll` (the target process's own
    ' file-system-redirected view).  A 64-bit reader following that
    ' path lands on the 64-bit PE.  When we know the module is 32-bit
    ' (low VA), rewrite the path to point at the actual SysWOW64 file.
    ' Symmetric fix for a 64-bit module whose path was reported as
    ' Sysnative on some tools — not observed in practice, but cheap.
    Private Function FixWow64RedirectedPath(path As String, is32Bit As Boolean) As String
        If String.IsNullOrEmpty(path) Then Return path
        Dim winDir As String = Environment.GetFolderPath(Environment.SpecialFolder.Windows)
        Dim system32 As String = IO.Path.Combine(winDir, "System32") & IO.Path.DirectorySeparatorChar
        Dim sysWow64 As String = IO.Path.Combine(winDir, "SysWOW64") & IO.Path.DirectorySeparatorChar

        If is32Bit AndAlso path.StartsWith(system32, StringComparison.OrdinalIgnoreCase) Then
            Dim candidate = sysWow64 & path.Substring(system32.Length)
            If File.Exists(candidate) Then Return candidate
        End If
        Return path
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function IsWow64Process(hProc As IntPtr, ByRef wow64Process As Boolean) As Boolean
    End Function

    Private Function CheckOne(hProc As IntPtr, modInfo As ProcessModuleSnapshot.ModuleRecord,
                               pe As PeInspector.PeFileInfo, funcName As String,
                               moduleRanges As List(Of (Base As Long, [End] As Long, Name As String))) As PatchFinding
        Dim f As New PatchFinding With {
            .ModuleName = modInfo.Name,
            .FunctionName = funcName
        }

        Dim exp = pe.ExportDirectory.Functions.FirstOrDefault(
            Function(x) Not x.IsForwarder AndAlso
                        Not String.IsNullOrEmpty(x.Name) AndAlso
                        String.Equals(x.Name, funcName, StringComparison.Ordinal))
        If exp Is Nothing Then
            f.Status = "(export missing)"
            f.PatchType = "-"
            Return f
        End If

        Dim va As ULong = CULng(modInfo.BaseAddress.ToInt64()) + exp.FunctionRva
        f.VA = va

        Dim diskOff = pe.RvaToOffset(exp.FunctionRva)
        If diskOff < 0 OrElse diskOff + CheckBytes > pe.FileBytes.Length Then
            f.Status = "(disk RVA out of range)"
            f.PatchType = "-"
            Return f
        End If
        Dim diskBytes(CheckBytes - 1) As Byte
        Buffer.BlockCopy(pe.FileBytes, diskOff, diskBytes, 0, CheckBytes)

        ' Replay ASLR base-relocation fixups on the disk copy so the
        ' comparison actually reflects what the loader put in memory.
        ' Only HIGHLOW (32-bit) and DIR64 (64-bit) matter here — every
        ' other reloc type in the .reloc directory (ABSOLUTE padding,
        ' HIGH/LOW/HIGHADJ for 16-bit hosts, ARM variants) doesn't
        ' rewrite bytes at load time in x86/x64 user-mode code.
        '
        ' PE32+ ImageBase is UINT64 and in exotic images can have the
        ' top bit set; CLng() would throw under VB's default overflow
        ' checks. Reinterpret through BitConverter so the arithmetic
        ' wraps correctly regardless of sign.
        Dim imageBaseSigned As Long =
            BitConverter.ToInt64(BitConverter.GetBytes(pe.OptionalHeader.ImageBase), 0)
        Dim baseDelta As Long = modInfo.BaseAddress.ToInt64() - imageBaseSigned
        If baseDelta <> 0L AndAlso pe.BaseRelocations IsNot Nothing Then
            ApplyRelocsToWindow(diskBytes, exp.FunctionRva, pe.BaseRelocations, baseDelta)
        End If

        Dim liveBytes(CheckBytes - 1) As Byte
        Dim got As IntPtr = IntPtr.Zero
        ' Same bit-reinterpret trick for the live-read address: for a VA
        ' with the top bit set, CLng(va) would throw. In practice user-mode
        ' addresses on Windows never set this bit, but a malformed PE could
        ' produce an arithmetically-large VA from base+exportRva, and we'd
        ' rather fail the ReadProcessMemory call than take the scan down.
        Dim vaSigned As Long =
            BitConverter.ToInt64(BitConverter.GetBytes(va), 0)
        If Not ReadProcessMemory(hProc, New IntPtr(vaSigned), liveBytes, New IntPtr(CheckBytes), got) OrElse got.ToInt32() < CheckBytes Then
            f.Status = $"(RPM failed, err {Marshal.GetLastWin32Error()})"
            f.PatchType = "-"
            Return f
        End If

        f.LiveBytes = ToHex(liveBytes)
        f.DiskBytes = ToHex(diskBytes)

        Dim differs As Boolean = False
        For i = 0 To CheckBytes - 1
            If liveBytes(i) <> diskBytes(i) Then
                differs = True
                Exit For
            End If
        Next
        If Not differs Then
            f.Status = "Clean"
            f.PatchType = "-"
            Return f
        End If

        ' Loader fixup of the WoW64 syscall stub — every 32-bit ntdll
        ' Nt* stub is shipped with a placeholder Wow64Transition target
        ' baked into the second immediate; the WoW64 loader replaces
        ' those 4 bytes at process init with the runtime dispatcher VA.
        ' Bytes outside that slot must match disk exactly for this to
        ' count as loader-only.
        If IsWow64SyscallStubLoaderFixup(liveBytes, diskBytes) Then
            f.Status = "Clean (loader-patched)"
            f.PatchType = "WoW64 syscall dispatcher fixup"
            Return f
        End If

        f.IsPatched = True
        f.Status = "Modified"
        f.PatchType = Classify(liveBytes)

        ' For trampoline-shaped patches, decode the jump target and look
        ' up which module (if any) hosts it — the primary question the
        ' analyst wants answered is "who patched this?", and the module
        ' name is the quickest way to spot that it's a legitimate EDR
        ' (clr.dll / amsi.dll — self-hooks) vs. an injected trampoline
        ' landing in an unmapped RWX page or an unfamiliar module.
        Dim tgt As ULong = ResolveTrampolineTarget(liveBytes, va)
        If tgt <> 0UL Then
            f.TargetVa = tgt
            f.TargetModule = LookupModuleForAddress(moduleRanges,
                BitConverter.ToInt64(BitConverter.GetBytes(tgt), 0))
            If String.IsNullOrEmpty(f.TargetModule) Then f.TargetModule = "<unmapped>"
        End If

        Return f
    End Function

    ' Returns the absolute address a trampoline-shaped patch jumps to, or
    ' 0 when the live bytes aren't a jump we can decode. Mirrors the
    ' shapes handled by Classify above.
    Private Function ResolveTrampolineTarget(bytes As Byte(), funcVa As ULong) As ULong
        If bytes Is Nothing OrElse bytes.Length = 0 Then Return 0UL
        ' jmp rel32  (E9 xx xx xx xx)
        If bytes(0) = &HE9 AndAlso bytes.Length >= 5 Then
            Dim rel As Integer = BitConverter.ToInt32(bytes, 1)
            Return CULng(CLng(funcVa) + 5L + CLng(rel))
        End If
        ' jmp short  (EB xx)
        If bytes(0) = &HEB AndAlso bytes.Length >= 2 Then
            Dim rel As Integer = CInt(CSByte(bytes(1)))
            Return CULng(CLng(funcVa) + 2L + CLng(rel))
        End If
        ' push imm32 ; ret   (68 ii ii ii ii C3)
        If bytes.Length >= 6 AndAlso bytes(0) = &H68 AndAlso bytes(5) = &HC3 Then
            Return CULng(BitConverter.ToUInt32(bytes, 1))
        End If
        ' mov rax, imm64 ; jmp rax  (48 B8 ii×8 FF E0)
        If bytes.Length >= 12 AndAlso bytes(0) = &H48 AndAlso bytes(1) = &HB8 AndAlso
           bytes(10) = &HFF AndAlso bytes(11) = &HE0 Then
            Return BitConverter.ToUInt64(bytes, 2)
        End If
        Return 0UL
    End Function

    Private Function LookupModuleForAddress(
            ranges As List(Of (Base As Long, [End] As Long, Name As String)),
            va As Long) As String
        For Each r In ranges
            If va >= r.Base AndAlso va < r.End Then Return r.Name
        Next
        Return ""
    End Function

    ' Detect the specific "32-bit ntdll syscall stub" shape and confirm
    ' the ONLY drift from disk is the 4 Wow64Transition-address bytes.
    ' Template:
    '   B8 <ssn:4>  BA <wow64trans:4>  FF D2  C2 <imm16:2>  90
    ' Rejecting on any mismatch outside bytes 6..9 keeps this from
    ' silently swallowing a genuine hook that happens to sit on top of
    ' a syscall stub.
    Private Function IsWow64SyscallStubLoaderFixup(live As Byte(), disk As Byte()) As Boolean
        If live Is Nothing OrElse disk Is Nothing OrElse disk.Length < 16 Then Return False
        If disk(0) <> &HB8 Then Return False              ' mov eax, imm32
        If disk(5) <> &HBA Then Return False              ' mov edx, imm32
        If disk(10) <> &HFF OrElse disk(11) <> &HD2 Then Return False   ' call edx
        If disk(12) <> &HC2 Then Return False             ' ret imm16
        ' Every byte other than the 4-byte dispatcher immediate must match disk.
        For i = 0 To disk.Length - 1
            If i >= 6 AndAlso i <= 9 Then Continue For
            If live(i) <> disk(i) Then Return False
        Next
        Return True
    End Function

    Private Function Classify(b As Byte()) As String
        If b Is Nothing OrElse b.Length = 0 Then Return "Modified"
        ' ret
        If b(0) = &HC3 Then Return "ret (return without effect)"
        ' xor eax,eax ; ret     (33 C0 C3)
        If b.Length >= 3 AndAlso b(0) = &H33 AndAlso b(1) = &HC0 AndAlso b(2) = &HC3 Then _
            Return "xor eax,eax ; ret (returns 0)"
        ' xor rax,rax ; ret     (48 31 C0 C3)
        If b.Length >= 4 AndAlso b(0) = &H48 AndAlso b(1) = &H31 AndAlso b(2) = &HC0 AndAlso b(3) = &HC3 Then _
            Return "xor rax,rax ; ret (returns 0)"
        ' mov eax, imm32 ; ret  (B8 ii ii ii ii C3)
        If b.Length >= 6 AndAlso b(0) = &HB8 AndAlso b(5) = &HC3 Then
            Dim imm = BitConverter.ToUInt32(b, 1)
            Return $"mov eax, 0x{imm:X} ; ret"
        End If
        ' jmp rel32
        If b(0) = &HE9 Then Return "jmp rel32 (trampoline hook)"
        ' short jmp
        If b(0) = &HEB Then Return "jmp short (trampoline hook)"
        ' push imm / ret (return-target shellcode redirect)
        If b.Length >= 6 AndAlso b(0) = &H68 AndAlso b(5) = &HC3 Then _
            Return "push imm32 ; ret (redirected)"
        ' mov rax, imm64 ; jmp rax   (48 B8 ... FF E0)
        If b.Length >= 12 AndAlso b(0) = &H48 AndAlso b(1) = &HB8 AndAlso b(10) = &HFF AndAlso b(11) = &HE0 Then _
            Return "mov rax,imm64 ; jmp rax"
        Return "Modified (unknown pattern)"
    End Function

    ' Rewrites the disk-side byte window in place, applying every base
    ' relocation whose fixup site sits inside [rva, rva+windowLen).  A
    ' HIGHLOW fixup rewrites 4 bytes; a DIR64 rewrites 8.  A fixup
    ' whose start is inside the window but whose bytes extend past
    ' `windowLen` is skipped — patching only the visible portion of a
    ' straddled immediate would produce garbage.  For the 16-byte
    ' watch window that only bites on a HIGHLOW starting at offset ≥
    ' 13, which the export prologues we care about never do.
    Private Sub ApplyRelocsToWindow(diskBytes As Byte(), rva As UInteger,
                                     blocks As IEnumerable(Of PeInspector.BaseRelocationBlock),
                                     baseDelta As Long)
        Dim windowLen As Integer = diskBytes.Length
        Dim windowEnd As UInteger = rva + CUInt(windowLen)

        For Each blk In blocks
            ' Blocks are 4 KiB pages; skip blocks that can't possibly touch our window.
            If blk.PageRva + 4096UI <= rva Then Continue For
            If blk.PageRva >= windowEnd Then Continue For

            For Each ent As UShort In blk.Entries
                Dim kind As Integer = (CInt(ent) >> 12) And &HF
                If kind <> 3 AndAlso kind <> 10 Then Continue For   ' 3 = HIGHLOW, 10 = DIR64

                Dim fixupRva As UInteger = blk.PageRva + (CUInt(ent) And &HFFFUI)
                If fixupRva < rva OrElse fixupRva >= windowEnd Then Continue For

                Dim off As Integer = CInt(fixupRva - rva)
                If kind = 3 Then
                    If off + 4 > windowLen Then Continue For
                    Dim orig As UInteger = BitConverter.ToUInt32(diskBytes, off)
                    Dim patched As UInteger = CUInt((CLng(orig) + baseDelta) And &HFFFFFFFFL)
                    Dim pb() As Byte = BitConverter.GetBytes(patched)
                    Buffer.BlockCopy(pb, 0, diskBytes, off, 4)
                Else
                    If off + 8 > windowLen Then Continue For
                    Dim orig64 As Long = BitConverter.ToInt64(diskBytes, off)
                    Dim patched64 As Long = orig64 + baseDelta
                    Dim pb() As Byte = BitConverter.GetBytes(patched64)
                    Buffer.BlockCopy(pb, 0, diskBytes, off, 8)
                End If
            Next
        Next
    End Sub

    Private Function ToHex(b As Byte()) As String
        Dim sb As New Text.StringBuilder(b.Length * 3)
        For i = 0 To b.Length - 1
            sb.Append(b(i).ToString("X2"))
            If i < b.Length - 1 Then sb.Append(" "c)
        Next
        Return sb.ToString()
    End Function

End Module
