' Runtime unpacker.  Reads a mapped PE image out of a running process and
' rewrites its headers so the on-disk layout mirrors the in-memory layout
' (Scylla / OllyDump style, "memory-aligned").  Output is a PE that opens
' cleanly in a disassembler with unpacked code visible.
'
' What this module DOES:
'   • Enumerates loaded modules in the target (Toolhelp32).
'   • Reads a module's PE headers + every section's virtual bytes.
'   • Rebuilds the file: each section's PointerToRawData := VirtualAddress
'     and SizeOfRawData := VirtualSize.  FileAlignment is bumped to match
'     SectionAlignment so raw offsets stay legal.
'   • Optionally patches AddressOfEntryPoint to a caller-supplied OEP RVA.
'
' IAT reconstruction (RebuildImports below):
'   • Scans the dumped file for pointer-aligned runs of "either a pointer
'     into a loaded module OR zero" — those runs are IAT candidates.
'   • Each contiguous run is assumed to belong to a single DLL (matches how
'     linkers lay out IATs: per-DLL blocks separated by sentinel nulls).
'     Runs with mixed DLLs get a warning and are dropped.
'   • For each DLL group, resolves each pointer to (export name, ordinal)
'     via that module's on-disk PE export table (PeInspector.ParsePe).
'   • Appends a new ".idata2" section holding IMAGE_IMPORT_DESCRIPTOR[] +
'     per-DLL IMAGE_THUNK_DATA[] (OriginalFirstThunk) + IMAGE_IMPORT_BY_NAME
'     records + DLL name strings.  FirstThunk points at the ORIGINAL in-image
'     IAT VA so existing code that reads `[rip+iat_offset]` still hits the
'     slots the loader writes fresh function pointers into.
'   • Points DataDirectory[IMPORT] at the new descriptors.
'
' What this module does NOT do (yet):
'   • Automatic OEP finding — the caller passes an OEP RVA (0 = keep the
'     header's existing AddressOfEntryPoint).
'   • Relocation adjustment — the dump is captured at the module's actual
'     in-memory base, so its RVAs are correct as-is.  If the target was
'     ASLR-rebased the dump will still open, but its ImageBase field will
'     be the runtime base, not the original preferred base.  Tools cope.
'
' Threading: all P/Invokes here are synchronous per-call and take the
' caller's hProcess as-is.  The caller is responsible for making sure the
' target is stopped (via DebugSession) or otherwise quiescent — dumping a
' live packer mid-decrypt would capture inconsistent bytes.

Option Strict On
Option Infer On

Imports System.IO
Imports System.Runtime.InteropServices
Imports System.Text

Public Module Unpacker

    ' ── P/Invoke ──────────────────────────────────────────────────────────────

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function ReadProcessMemory(hProcess As IntPtr,
                                        lpBaseAddress As IntPtr,
                                        lpBuffer As Byte(),
                                        nSize As IntPtr,
                                        ByRef lpNumberOfBytesRead As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function VirtualQueryEx(hProcess As IntPtr,
                                     lpAddress As IntPtr,
                                     ByRef lpBuffer As MEMORY_BASIC_INFORMATION,
                                     dwLength As IntPtr) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function CreateToolhelp32Snapshot(dwFlags As UInteger, th32ProcessID As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Auto)>
    Private Function Module32First(hSnapshot As IntPtr, ByRef lpme As MODULEENTRY32) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Auto)>
    Private Function Module32Next(hSnapshot As IntPtr, ByRef lpme As MODULEENTRY32) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function CloseHandle(hObject As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function VirtualProtectEx(hProcess As IntPtr,
                                       lpAddress As IntPtr,
                                       dwSize As UIntPtr,
                                       flNewProtect As UInteger,
                                       ByRef lpflOldProtect As UInteger) As Boolean
    End Function

    Private Const PAGE_GUARD As UInteger = &H100UI
    Private Const PAGE_NOACCESS As UInteger = &H1UI
    Private Const MEM_COMMIT As UInteger = &H1000UI

    Private ReadOnly INVALID_HANDLE_VALUE As New IntPtr(-1)
    Private Const TH32CS_SNAPMODULE As UInteger = &H8UI
    Private Const TH32CS_SNAPMODULE32 As UInteger = &H10UI

    <StructLayout(LayoutKind.Sequential, CharSet:=CharSet.Auto)>
    Private Structure MODULEENTRY32
        Public dwSize As UInteger
        Public th32ModuleID As UInteger
        Public th32ProcessID As UInteger
        Public GlblcntUsage As UInteger
        Public ProccntUsage As UInteger
        Public modBaseAddr As IntPtr
        Public modBaseSize As UInteger
        Public hModule As IntPtr
        <MarshalAs(UnmanagedType.ByValTStr, SizeConst:=256)>
        Public szModule As String
        <MarshalAs(UnmanagedType.ByValTStr, SizeConst:=260)>
        Public szExePath As String
    End Structure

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

    ' ── Public types ──────────────────────────────────────────────────────────

    Public Class LoadedModule
        Public Property BaseAddress As IntPtr
        Public Property Size As UInteger
        Public Property ShortName As String = ""     ' "kernel32.dll"
        Public Property FullPath As String = ""      ' "C:\Windows\System32\kernel32.dll"

        Public Overrides Function ToString() As String
            Return $"{ShortName}  base=0x{BaseAddress.ToInt64():X}  size=0x{Size:X}"
        End Function
    End Class

    ' What the caller hands us.  hProcess must have at minimum PROCESS_VM_READ
    ' and PROCESS_QUERY_INFORMATION.  moduleBase is the load address of the
    ' module to dump (main EXE base for whole-program unpack; individual DLL
    ' bases for module-level dumps).
    Public Class UnpackTarget
        Public Property ProcessHandle As IntPtr
        Public Property Pid As UInteger
        Public Property ModuleBase As IntPtr
        Public Property ModuleShortName As String = ""     ' cosmetic, for logs
    End Class

    Public Class DumpOptions
        Public Property OutputPath As String = ""
        ' 0 means "keep whatever AddressOfEntryPoint is already in the mapped
        ' image".  For an unpacker this is normally the OEP that the caller
        ' found via manual stepping or the auto-OEP watcher, expressed as an
        ' RVA relative to ModuleBase.
        Public Property OepRva As UInteger = 0UI
        ' When True the IMPORT + IAT data directories in the dumped header
        ' are zeroed.  Packers usually leave garbage there after decrypting;
        ' zeroing means a downstream IAT-rebuild pass has a clean slate,
        ' and even without one the dump is less likely to crash a tool that
        ' tries to walk the (bogus) import table.
        Public Property ZeroImportDirectories As Boolean = True
    End Class

    Public Class DumpResult
        Public Property Success As Boolean
        Public Property OutputPath As String = ""
        Public Property BytesWritten As Long
        Public Property ErrorMessage As String = ""
        Public Property Warnings As New List(Of String)()
        Public Property Log As New List(Of String)()

        ' Populated from the mapped-header parse — useful for the UI to
        ' echo back "dumped 6 sections, 0x84000 bytes, entry 0x1240".
        Public Property SectionCount As Integer
        Public Property SizeOfImage As UInteger
        Public Property EntryPointRva As UInteger
    End Class

    ' ── Module enumeration ────────────────────────────────────────────────────

    ' Toolhelp32 snapshot of every module currently mapped into the target.
    ' Includes the main EXE (first entry) and every DLL, native + WOW64.
    ' Deduped by base address — Toolhelp32 with SNAPMODULE|SNAPMODULE32 on
    ' a WOW64 process returns the same module twice (once per bitness view),
    ' which would otherwise show as duplicate rows in the picker.
    Public Function EnumerateLoadedModules(pid As UInteger) As List(Of LoadedModule)
        Dim result As New List(Of LoadedModule)()
        Dim seenBases As New HashSet(Of Long)()
        Dim snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE Or TH32CS_SNAPMODULE32, pid)
        If snap = INVALID_HANDLE_VALUE Then Return result
        Try
            Dim me32 As New MODULEENTRY32()
            me32.dwSize = CUInt(Marshal.SizeOf(GetType(MODULEENTRY32)))
            If Module32First(snap, me32) Then
                Do
                    Dim baseKey = me32.modBaseAddr.ToInt64()
                    If seenBases.Add(baseKey) Then
                        result.Add(New LoadedModule() With {
                            .BaseAddress = me32.modBaseAddr,
                            .Size = me32.modBaseSize,
                            .ShortName = If(me32.szModule, ""),
                            .FullPath = If(me32.szExePath, "")
                        })
                    End If
                    me32.dwSize = CUInt(Marshal.SizeOf(GetType(MODULEENTRY32)))
                Loop While Module32Next(snap, me32)
            End If
        Finally
            CloseHandle(snap)
        End Try
        Return result
    End Function

    ' ── Public entry: dump a module's memory image to a PE file ───────────────

    Public Function DumpModule(target As UnpackTarget, options As DumpOptions) As DumpResult
        Dim r As New DumpResult()
        r.OutputPath = options.OutputPath

        If target Is Nothing OrElse target.ProcessHandle = IntPtr.Zero Then
            r.ErrorMessage = "invalid target (null or zero process handle)"
            Return r
        End If
        If target.ModuleBase = IntPtr.Zero Then
            r.ErrorMessage = "invalid target (zero module base)"
            Return r
        End If
        If String.IsNullOrWhiteSpace(options.OutputPath) Then
            r.ErrorMessage = "output path required"
            Return r
        End If

        r.Log.Add($"Dumping module {target.ModuleShortName} @ 0x{target.ModuleBase.ToInt64():X} from PID {target.Pid}")

        ' Step 1 — pull enough of the PE header to see e_lfanew, NT signature,
        ' file header, optional header, section table.  4 KB is comfortably
        ' more than any legitimate SizeOfHeaders; if the packer trashed the
        ' headers we're beyond salvage anyway.
        Const HEADER_PROBE As Integer = 4096
        Dim headerBuf = ReadRemoteBestEffort(target.ProcessHandle, target.ModuleBase, HEADER_PROBE)
        If headerBuf.Length < 64 Then
            r.ErrorMessage = $"could not read PE header at 0x{target.ModuleBase.ToInt64():X} (only got {headerBuf.Length} bytes)"
            Return r
        End If

        ' Step 2 — parse the mapped header enough to know the section table.
        Dim parsed As MappedHeader = Nothing
        Dim parseErr = ParseMappedHeader(headerBuf, parsed)
        If parseErr <> "" Then
            r.ErrorMessage = "header parse: " & parseErr
            Return r
        End If

        r.Log.Add($"PE machine=0x{parsed.Machine:X4}  sections={parsed.Sections.Count}  " &
                  $"sizeOfImage=0x{parsed.SizeOfImage:X}  sectionAlign=0x{parsed.SectionAlignment:X}  " &
                  $"fileAlign=0x{parsed.FileAlignment:X}")
        r.SectionCount = parsed.Sections.Count
        r.SizeOfImage = parsed.SizeOfImage

        ' Step 3 — read every section's virtual bytes from the target.
        ' Best-effort per section: if a section straddles an uncommitted
        ' page the read of that page returns zeros, but the rest of the
        ' section still comes through.  We record any short-reads as
        ' warnings so the user knows.
        Dim sectionBytes As New Dictionary(Of Integer, Byte())()
        For i = 0 To parsed.Sections.Count - 1
            Dim sec = parsed.Sections(i)
            If sec.VirtualSize = 0UI Then
                sectionBytes(i) = Array.Empty(Of Byte)()
                Continue For
            End If
            Dim va = New IntPtr(target.ModuleBase.ToInt64() + CLng(sec.VirtualAddress))
            Dim bytes = ReadRemoteBestEffort(target.ProcessHandle, va, CInt(sec.VirtualSize))
            sectionBytes(i) = bytes
            If bytes.Length < CInt(sec.VirtualSize) Then
                r.Warnings.Add($"section {sec.Name}: only read {bytes.Length}/{sec.VirtualSize} bytes " &
                                $"(likely partially uncommitted or paged out)")
            End If
        Next

        ' Step 4 — build the output buffer.  Memory-aligned means:
        '   • FileAlignment is bumped to SectionAlignment (usually 0x1000)
        '     so raw offsets are legal at page granularity.
        '   • Each section's PointerToRawData := VirtualAddress.
        '   • Each section's SizeOfRawData := VirtualSize (padded up to
        '     the new FileAlignment).
        '   • Total file size = max(section end offset) rounded up.
        Dim newFileAlign As UInteger = parsed.SectionAlignment
        If newFileAlign = 0UI Then newFileAlign = &H1000UI

        Dim totalSize As UInteger = parsed.SizeOfHeaders
        For i = 0 To parsed.Sections.Count - 1
            Dim sec = parsed.Sections(i)
            If sec.VirtualSize = 0UI Then Continue For
            Dim end_ = AlignUp(sec.VirtualAddress + sec.VirtualSize, newFileAlign)
            If end_ > totalSize Then totalSize = end_
        Next
        ' Pad header region up to first section too.
        Dim firstSectionVa As UInteger = UInteger.MaxValue
        For Each s In parsed.Sections
            If s.VirtualAddress > 0UI AndAlso s.VirtualAddress < firstSectionVa Then
                firstSectionVa = s.VirtualAddress
            End If
        Next
        If firstSectionVa <> UInteger.MaxValue AndAlso totalSize < firstSectionVa Then
            totalSize = firstSectionVa
        End If

        If totalSize = 0UI OrElse totalSize > CUInt(Integer.MaxValue) Then
            r.ErrorMessage = $"dumped file size out of range (0x{totalSize:X})"
            Return r
        End If

        Dim output(CInt(totalSize) - 1) As Byte

        ' Copy the mapped headers into the output.  We only own the first
        ' HEADER_PROBE bytes we read; if SizeOfHeaders somehow exceeds
        ' that we clamp.  Anything past our probe zero-fills, which is
        ' the same as what SizeOfHeaders padding would look like on disk.
        Dim headerCopyLen = CInt(Math.Min(CUInt(headerBuf.Length),
                                          Math.Min(parsed.SizeOfHeaders, totalSize)))
        Buffer.BlockCopy(headerBuf, 0, output, 0, headerCopyLen)

        ' Copy each section into the output at its VirtualAddress.
        For i = 0 To parsed.Sections.Count - 1
            Dim sec = parsed.Sections(i)
            Dim data = sectionBytes(i)
            If data.Length = 0 Then Continue For
            Dim dstOff = CInt(sec.VirtualAddress)
            Dim copyLen = Math.Min(data.Length, output.Length - dstOff)
            If copyLen > 0 Then Buffer.BlockCopy(data, 0, output, dstOff, copyLen)
        Next

        ' Step 5 — patch the header inside the output buffer:
        '   • FileAlignment := new alignment
        '   • Section table entries' PointerToRawData/SizeOfRawData rewritten
        '   • AddressOfEntryPoint set if caller supplied an OEP
        '   • Import/IAT directories zeroed if requested
        PatchOutputHeader(output, parsed, newFileAlign, options, r)

        ' Step 6 — write to disk.
        Try
            File.WriteAllBytes(options.OutputPath, output)
        Catch ex As Exception
            r.ErrorMessage = "write failed: " & ex.Message
            Return r
        End Try

        r.BytesWritten = output.LongLength
        r.EntryPointRva = If(options.OepRva <> 0UI, options.OepRva, parsed.AddressOfEntryPoint)
        r.Success = True
        r.Log.Add($"Wrote {r.BytesWritten:N0} bytes to {options.OutputPath}  entryRVA=0x{r.EntryPointRva:X}")
        Return r
    End Function

    ' ── Internals ─────────────────────────────────────────────────────────────

    ' Best-effort remote read that walks the request page-by-page.  A single
    ' ReadProcessMemory over an unmapped region returns False with zero bytes
    ' transferred, giving up the whole request; splitting by page means one
    ' bad page only zeros itself while the rest of the buffer stays valid.
    ' Returns a buffer of exactly the requested length.  Gaps are zero-filled.
    Private Function ReadRemoteBestEffort(hProcess As IntPtr, addr As IntPtr, size As Integer) As Byte()
        If size <= 0 Then Return Array.Empty(Of Byte)()
        Dim out(size - 1) As Byte
        Const PAGE As Integer = &H1000
        Dim off As Integer = 0
        Dim base_ As Long = addr.ToInt64()
        While off < size
            Dim pageStart = base_ + off
            Dim pageOff = CInt(pageStart And (PAGE - 1))
            Dim chunk = Math.Min(PAGE - pageOff, size - off)
            Dim buf(chunk - 1) As Byte
            Dim readBytes As IntPtr = IntPtr.Zero
            If ReadProcessMemory(hProcess, New IntPtr(pageStart), buf, New IntPtr(chunk), readBytes) Then
                Dim got = readBytes.ToInt32()
                If got > 0 Then Buffer.BlockCopy(buf, 0, out, off, got)
            End If
            off += chunk
        End While
        Return out
    End Function

    ' Round v up to the next multiple of align.  align must be a power of two.
    Private Function AlignUp(v As UInteger, align As UInteger) As UInteger
        If align = 0UI Then Return v
        Return (v + (align - 1UI)) And Not (align - 1UI)
    End Function

    ' ── Header parsing (minimum we need to drive the dump) ────────────────────

    Private Class MappedSection
        Public Name As String = ""
        Public VirtualSize As UInteger
        Public VirtualAddress As UInteger
        Public SizeOfRawData As UInteger
        Public PointerToRawData As UInteger
        Public Characteristics As UInteger
        ' Absolute file offset (within our header buffer) where this section's
        ' 40-byte header record lives.  Used by PatchOutputHeader to rewrite
        ' the raw offset/size fields without re-scanning the header.
        Public HeaderOffset As Integer
    End Class

    Private Class MappedHeader
        Public Is64 As Boolean
        Public NtHeaderOffset As Integer          ' offset of the "PE\0\0" signature
        Public Machine As UShort
        Public NumberOfSections As UShort
        Public SizeOfOptionalHeader As UShort
        Public OptionalHeaderOffset As Integer    ' start of IMAGE_OPTIONAL_HEADER
        Public AddressOfEntryPoint As UInteger
        Public SectionAlignment As UInteger
        Public FileAlignment As UInteger
        Public SizeOfImage As UInteger
        Public SizeOfHeaders As UInteger
        Public DataDirectoryOffset As Integer     ' offset of directory[0] in the buffer
        Public NumberOfRvaAndSizes As UInteger
        Public SectionTableOffset As Integer      ' offset of section headers array
        Public Sections As New List(Of MappedSection)()
    End Class

    Private Function ParseMappedHeader(buf As Byte(), ByRef out As MappedHeader) As String
        out = Nothing
        If buf.Length < 64 Then Return "buffer < 64 bytes"
        If buf(0) <> Asc("M"c) OrElse buf(1) <> Asc("Z"c) Then Return "no MZ signature"
        Dim e_lfanew = BitConverter.ToInt32(buf, &H3C)
        If e_lfanew < 0 OrElse e_lfanew + 24 > buf.Length Then Return $"bad e_lfanew ({e_lfanew:X})"

        If buf(e_lfanew) <> Asc("P"c) OrElse buf(e_lfanew + 1) <> Asc("E"c) _
           OrElse buf(e_lfanew + 2) <> 0 OrElse buf(e_lfanew + 3) <> 0 Then
            Return "no PE signature at e_lfanew"
        End If

        Dim h As New MappedHeader()
        h.NtHeaderOffset = e_lfanew
        Dim fileHdrOff = e_lfanew + 4
        h.Machine = BitConverter.ToUInt16(buf, fileHdrOff + 0)
        h.NumberOfSections = BitConverter.ToUInt16(buf, fileHdrOff + 2)
        h.SizeOfOptionalHeader = BitConverter.ToUInt16(buf, fileHdrOff + 16)
        h.OptionalHeaderOffset = fileHdrOff + 20

        If h.OptionalHeaderOffset + 2 > buf.Length Then Return "optional header truncated"
        Dim magic = BitConverter.ToUInt16(buf, h.OptionalHeaderOffset)
        h.Is64 = (magic = &H20BUS)

        ' IMAGE_OPTIONAL_HEADER offsets we care about (relative to opt hdr start):
        '   PE32   PE32+
        '   0x10   0x10   AddressOfEntryPoint (UInt32)
        '   0x20   0x20   SectionAlignment    (UInt32)
        '   0x24   0x24   FileAlignment       (UInt32)
        '   0x38   0x38   SizeOfImage         (UInt32)
        '   0x3C   0x3C   SizeOfHeaders       (UInt32)
        '   0x5C   0x6C   NumberOfRvaAndSizes (UInt32)
        '   0x60   0x70   DataDirectory[0]    (start of array)
        h.AddressOfEntryPoint = BitConverter.ToUInt32(buf, h.OptionalHeaderOffset + &H10)
        h.SectionAlignment = BitConverter.ToUInt32(buf, h.OptionalHeaderOffset + &H20)
        h.FileAlignment = BitConverter.ToUInt32(buf, h.OptionalHeaderOffset + &H24)
        h.SizeOfImage = BitConverter.ToUInt32(buf, h.OptionalHeaderOffset + &H38)
        h.SizeOfHeaders = BitConverter.ToUInt32(buf, h.OptionalHeaderOffset + &H3C)

        Dim numDirsOff = h.OptionalHeaderOffset + If(h.Is64, &H6C, &H5C)
        Dim dirBaseOff = h.OptionalHeaderOffset + If(h.Is64, &H70, &H60)
        If numDirsOff + 4 > buf.Length Then Return "optional header truncated (rva count)"
        h.NumberOfRvaAndSizes = BitConverter.ToUInt32(buf, numDirsOff)
        h.DataDirectoryOffset = dirBaseOff

        h.SectionTableOffset = h.OptionalHeaderOffset + h.SizeOfOptionalHeader
        If h.SectionTableOffset + h.NumberOfSections * 40 > buf.Length Then
            Return "section table truncated"
        End If

        For i = 0 To CInt(h.NumberOfSections) - 1
            Dim off = h.SectionTableOffset + i * 40
            Dim s As New MappedSection()
            s.HeaderOffset = off
            s.Name = Encoding.ASCII.GetString(buf, off, 8).TrimEnd(ChrW(0))
            s.VirtualSize = BitConverter.ToUInt32(buf, off + 8)
            s.VirtualAddress = BitConverter.ToUInt32(buf, off + 12)
            s.SizeOfRawData = BitConverter.ToUInt32(buf, off + 16)
            s.PointerToRawData = BitConverter.ToUInt32(buf, off + 20)
            s.Characteristics = BitConverter.ToUInt32(buf, off + 36)
            h.Sections.Add(s)
        Next
        out = h
        Return ""
    End Function

    ' Rewrites the header fields inside the output buffer.  The buffer already
    ' contains the mapped bytes verbatim; we only touch the specific fields
    ' that a memory-aligned dump has to correct.  Every write is bounds-checked
    ' against output.Length so a malformed input can't run off the end.
    Private Sub PatchOutputHeader(output As Byte(),
                                    parsed As MappedHeader,
                                    newFileAlign As UInteger,
                                    options As DumpOptions,
                                    r As DumpResult)

        ' FileAlignment := new alignment
        Dim faOff = parsed.OptionalHeaderOffset + &H24
        If faOff + 4 <= output.Length Then
            WriteU32(output, faOff, newFileAlign)
        End If

        ' AddressOfEntryPoint (if caller provided an OEP)
        If options.OepRva <> 0UI Then
            Dim epOff = parsed.OptionalHeaderOffset + &H10
            If epOff + 4 <= output.Length Then
                WriteU32(output, epOff, options.OepRva)
                r.Log.Add($"Patched AddressOfEntryPoint := 0x{options.OepRva:X}")
            End If
        End If

        ' Rewrite each section's raw offset and raw size to match virtual.
        For Each sec In parsed.Sections
            Dim newRaw As UInteger = sec.VirtualAddress
            Dim newRawSize As UInteger = AlignUp(sec.VirtualSize, newFileAlign)
            Dim sizeOff = sec.HeaderOffset + 16
            Dim ptrOff = sec.HeaderOffset + 20
            If sizeOff + 4 <= output.Length Then WriteU32(output, sizeOff, newRawSize)
            If ptrOff + 4 <= output.Length Then WriteU32(output, ptrOff, newRaw)
        Next

        ' Zero the IMPORT (index 1) and IAT (index 12) data directories.
        ' Packers routinely leave the mapped IAT populated with resolved
        ' function pointers rather than the on-disk hint/name table layout;
        ' shipping that as-is confuses tools worse than an absent directory.
        ' The IAT-rebuild pass (separate task) will repopulate these.
        If options.ZeroImportDirectories Then
            ZeroDirectory(output, parsed, index:=1, r:=r, label:="IMPORT")
            ZeroDirectory(output, parsed, index:=12, r:=r, label:="IAT")
            ' Bound imports (11) are also always garbage in a runtime dump.
            ZeroDirectory(output, parsed, index:=11, r:=r, label:="BOUND_IMPORT")
        End If
    End Sub

    Private Sub ZeroDirectory(output As Byte(),
                                parsed As MappedHeader,
                                index As Integer,
                                r As DumpResult,
                                label As String)
        If CUInt(index) >= parsed.NumberOfRvaAndSizes Then Return
        Dim off = parsed.DataDirectoryOffset + index * 8
        If off + 8 > output.Length Then Return
        Dim hadRva = BitConverter.ToUInt32(output, off)
        Dim hadSize = BitConverter.ToUInt32(output, off + 4)
        If hadRva <> 0UI OrElse hadSize <> 0UI Then
            WriteU32(output, off, 0UI)
            WriteU32(output, off + 4, 0UI)
            r.Log.Add($"Cleared DataDirectory[{index}] {label} (was RVA=0x{hadRva:X}, size=0x{hadSize:X})")
        End If
    End Sub

    Private Sub WriteU32(buf As Byte(), offset As Integer, value As UInteger)
        buf(offset) = CByte(value And &HFFUI)
        buf(offset + 1) = CByte((value >> 8) And &HFFUI)
        buf(offset + 2) = CByte((value >> 16) And &HFFUI)
        buf(offset + 3) = CByte((value >> 24) And &HFFUI)
    End Sub

    Private Sub WriteU16(buf As Byte(), offset As Integer, value As UShort)
        buf(offset) = CByte(value And &HFFUS)
        buf(offset + 1) = CByte((CInt(value) >> 8) And &HFF)
    End Sub

    Private Sub WriteU64(buf As Byte(), offset As Integer, value As ULong)
        For i = 0 To 7
            buf(offset + i) = CByte((value >> (i * 8)) And &HFFUL)
        Next
    End Sub

    ' ── IAT scan + rebuild ────────────────────────────────────────────────────

    Public Class RebuildImportsOptions
        ' If set, only scan pointer slots inside this RVA range for IAT
        ' candidates.  Zero-Zero means "scan the whole image".  A caller who
        ' knows the original IAT lived in a specific section (say, from the
        ' packed file's DataDirectory[IAT] before it was zeroed) can narrow
        ' this to cut false positives.
        Public Property ScanStartRva As UInteger = 0UI
        Public Property ScanEndRva As UInteger = 0UI

        ' Runs shorter than this many valid pointers are ignored.  Two-slot
        ' runs happen by coincidence far more often than three-slot runs, and
        ' real IATs almost always have at least a handful.
        Public Property MinRunLength As Integer = 3

        ' Path to write the rebuilt PE.  If empty, we overwrite dumpFilePath.
        Public Property OutputPath As String = ""
    End Class

    Public Class RebuiltImport
        Public Property Address As ULong        ' absolute pointer value found in the IAT
        Public Property DllShortName As String = ""
        Public Property FunctionName As String = ""    ' empty = imported by ordinal
        Public Property Ordinal As UShort              ' only valid when Name is empty
        Public Property IsByOrdinal As Boolean
        Public Property SlotRva As UInteger     ' RVA of the IAT slot in the dumped image
    End Class

    Public Class RebuildImportsResult
        Public Property Success As Boolean
        Public Property OutputPath As String = ""
        Public Property ErrorMessage As String = ""
        Public Property Warnings As New List(Of String)()
        Public Property Log As New List(Of String)()

        Public Property DllsResolved As Integer
        Public Property FunctionsResolved As Integer
        Public Property FunctionsUnresolved As Integer
        Public Property Entries As New List(Of RebuiltImport)()
    End Class

    ' Absolute-address → (dllShort, exportName-or-empty, ordinal) index built
    ' from every loaded module's on-disk PE exports.  Forwarders are followed
    ' one hop then dropped if they still don't resolve — matches how a real
    ' loader would ultimately land.
    Private Class ExportIndex
        Public ReadOnly Table As New Dictionary(Of ULong, ExportHit)()
        ' Count of modules the index was built from — cosmetic, for the log.
        Public ModuleCount As Integer
    End Class

    Private Class ExportHit
        Public DllShort As String = ""
        Public FunctionName As String = ""
        Public Ordinal As UShort
        Public IsByOrdinal As Boolean
    End Class

    Private Function BuildExportIndex(modules As List(Of LoadedModule),
                                       log As List(Of String)) As ExportIndex
        Dim idx As New ExportIndex()
        idx.ModuleCount = modules.Count
        For Each m In modules
            If String.IsNullOrWhiteSpace(m.FullPath) OrElse Not File.Exists(m.FullPath) Then
                Continue For
            End If
            Dim pe As PeInspector.PeFileInfo = Nothing
            Try
                pe = PeInspector.ParsePe(m.FullPath)
            Catch ex As Exception
                log.Add($"exports: skip {m.ShortName} — parse failed: {ex.Message}")
                Continue For
            End Try
            If pe Is Nothing OrElse Not pe.IsValidPe OrElse pe.ExportDirectory Is Nothing Then Continue For
            Dim base_ = CULng(m.BaseAddress.ToInt64())
            For Each fn In pe.ExportDirectory.Functions
                ' Forwarders don't have a real function-pointer slot at
                ' base+FunctionRva — the value there points into the string
                ' table.  Skip: the forwarding target already appears as an
                ' export in whichever DLL it forwards to, and that entry
                ' carries the real address we'll match against.
                If fn.IsForwarder Then Continue For
                Dim absAddr As ULong = base_ + CULng(fn.FunctionRva)
                If idx.Table.ContainsKey(absAddr) Then Continue For
                idx.Table(absAddr) = New ExportHit() With {
                    .DllShort = m.ShortName,
                    .FunctionName = If(fn.Name, ""),
                    .Ordinal = fn.Ordinal,
                    .IsByOrdinal = String.IsNullOrEmpty(fn.Name)
                }
            Next
        Next
        log.Add($"exports: indexed {idx.Table.Count} function addresses across {idx.ModuleCount} modules")
        Return idx
    End Function

    ' Reads a pointer-sized value from buf at offset.  Returns 0 if out of
    ' range so callers can treat truncated tail as "no more pointers".
    Private Function ReadPointer(buf As Byte(), offset As Integer, is64 As Boolean) As ULong
        If is64 Then
            If offset + 8 > buf.Length Then Return 0UL
            Return BitConverter.ToUInt64(buf, offset)
        Else
            If offset + 4 > buf.Length Then Return 0UL
            Return CULng(BitConverter.ToUInt32(buf, offset))
        End If
    End Function

    ' The scan.  Walk every pointer-aligned slot in the requested RVA range.
    ' A "run" is a stretch of consecutive slots where each is either 0 or a
    ' pointer into any loaded module.  When we hit a slot that's neither, or
    ' cross a section boundary, we close the run.  A run qualifies as an IAT
    ' if it holds ≥ MinRunLength non-zero valid pointers all resolving to the
    ' SAME module — mixed-DLL runs are dropped with a warning (the standard
    ' rebuild layout can't represent an interleaved IAT correctly).
    Private Function ScanForIatRuns(image As Byte(),
                                     parsed As MappedHeader,
                                     idx As ExportIndex,
                                     opts As RebuildImportsOptions,
                                     warnings As List(Of String),
                                     log As List(Of String)) As List(Of List(Of RebuiltImport))

        Dim ptrSize As Integer = If(parsed.Is64, 8, 4)
        Dim result As New List(Of List(Of RebuiltImport))()

        For Each sec In parsed.Sections
            If sec.VirtualSize = 0UI Then Continue For
            Dim secStart = sec.VirtualAddress
            Dim secEnd = sec.VirtualAddress + sec.VirtualSize

            ' Clamp to the caller's RVA window if one was specified.
            Dim scanStart = secStart
            Dim scanEnd = secEnd
            If opts.ScanStartRva <> 0UI OrElse opts.ScanEndRva <> 0UI Then
                If scanStart < opts.ScanStartRva Then scanStart = opts.ScanStartRva
                If opts.ScanEndRva <> 0UI AndAlso scanEnd > opts.ScanEndRva Then scanEnd = opts.ScanEndRva
            End If
            If scanEnd <= scanStart Then Continue For

            ' Align to pointer boundary.
            scanStart = AlignUp(scanStart, CUInt(ptrSize))

            ' Group model: an IAT is a single contiguous span, but WITHIN it
            ' each DLL's thunks are their own sub-group separated by a NULL
            ' terminator (MSVC layout).  We treat DLL change as a group
            ' boundary, not as an error.  Non-null non-resolving pointers,
            ' or two consecutive NULLs, end the enclosing span entirely.
            Dim groupHits As New List(Of RebuiltImport)()
            Dim groupDll As String = Nothing

            Dim rva As UInteger = scanStart
            While CULng(rva) + CULng(ptrSize) <= CULng(scanEnd)
                Dim fileOff = CInt(rva)  ' memory-aligned dump: raw off = RVA
                Dim val = ReadPointer(image, fileOff, parsed.Is64)

                If val = 0UL Then
                    ' NULL slot.  Close the current per-DLL group (its thunks
                    ' are terminated), but don't necessarily end the whole
                    ' span — the next slot may start another DLL's group.
                    ' Two NULLs in a row is the real end.
                    FlushGroup(groupHits, opts.MinRunLength, result)
                    groupHits = New List(Of RebuiltImport)()
                    groupDll = Nothing
                    Dim peek = ReadPointer(image, fileOff + ptrSize, parsed.Is64)
                    If peek = 0UL Then
                        ' Second null; the enclosing IAT block is done.
                        ' Advance past the second null too so we don't
                        ' re-process it as another group-terminator.
                        rva += CUInt(ptrSize)
                    End If
                Else
                    Dim hit As ExportHit = Nothing
                    If idx.Table.TryGetValue(val, hit) Then
                        ' If this hit belongs to a different DLL, that's the
                        ' boundary between one DLL's thunks and the next.
                        ' Close the current group and start a fresh one for
                        ' the new DLL rather than treating the whole IAT as
                        ' "mixed" and dropping the lot.
                        If groupDll IsNot Nothing _
                           AndAlso Not String.Equals(groupDll, hit.DllShort, StringComparison.OrdinalIgnoreCase) Then
                            FlushGroup(groupHits, opts.MinRunLength, result)
                            groupHits = New List(Of RebuiltImport)()
                        End If
                        groupDll = hit.DllShort
                        groupHits.Add(New RebuiltImport() With {
                            .Address = val,
                            .DllShortName = hit.DllShort,
                            .FunctionName = hit.FunctionName,
                            .Ordinal = hit.Ordinal,
                            .IsByOrdinal = hit.IsByOrdinal,
                            .SlotRva = rva
                        })
                    Else
                        ' Non-null non-resolving pointer.  This is not an
                        ' import slot — treat as the end of the current IAT
                        ' span; whatever comes after is unrelated data.
                        FlushGroup(groupHits, opts.MinRunLength, result)
                        groupHits = New List(Of RebuiltImport)()
                        groupDll = Nothing
                    End If
                End If

                rva += CUInt(ptrSize)
            End While
            FlushGroup(groupHits, opts.MinRunLength, result)
        Next

        Dim totalFns = 0
        For Each g In result : totalFns += g.Count : Next
        log.Add($"scan: found {result.Count} IAT run(s), {totalFns} function(s) total")
        Return result
    End Function

    ' Commit a per-DLL group to the result set if it's long enough to be
    ' plausibly a real import group rather than a coincidental cluster of
    ' pointers.  Kept single-purpose (no mixed-DLL check) since the caller
    ' guarantees homogeneity — DLL changes get their own separate groups.
    Private Sub FlushGroup(hits As List(Of RebuiltImport),
                            minRun As Integer,
                            out As List(Of List(Of RebuiltImport)))
        If hits.Count < minRun Then Return
        out.Add(hits)
    End Sub

    ' Rebuild entry point.  Takes the memory-aligned dump produced by
    ' DumpModule (or any equivalent file), the module list at dump time, and
    ' options; writes a new PE with a fresh .idata2 section appended and
    ' DataDirectory[IMPORT] pointed at it.
    Public Function RebuildImports(dumpFilePath As String,
                                    modules As List(Of LoadedModule),
                                    opts As RebuildImportsOptions) As RebuildImportsResult
        Dim r As New RebuildImportsResult()
        r.OutputPath = If(String.IsNullOrWhiteSpace(opts.OutputPath), dumpFilePath, opts.OutputPath)

        If Not File.Exists(dumpFilePath) Then
            r.ErrorMessage = $"dump not found: {dumpFilePath}"
            Return r
        End If

        Dim image As Byte()
        Try
            image = File.ReadAllBytes(dumpFilePath)
        Catch ex As Exception
            r.ErrorMessage = "read dump: " & ex.Message
            Return r
        End Try

        Dim parsed As MappedHeader = Nothing
        Dim parseErr = ParseMappedHeader(image, parsed)
        If parseErr <> "" Then
            r.ErrorMessage = "dump header parse: " & parseErr
            Return r
        End If
        r.Log.Add($"dump: {parsed.Sections.Count} sections, {(If(parsed.Is64, "PE32+", "PE32"))}, sizeOfImage=0x{parsed.SizeOfImage:X}")

        Dim idx = BuildExportIndex(modules, r.Log)
        If idx.Table.Count = 0 Then
            r.ErrorMessage = "no exports could be indexed from the supplied modules — cannot resolve imports"
            Return r
        End If

        Dim runs = ScanForIatRuns(image, parsed, idx, opts, r.Warnings, r.Log)
        If runs.Count = 0 Then
            r.ErrorMessage = "no IAT candidate runs found — dump may already have a valid import table, or the packer's IAT layout doesn't match this scanner's assumptions"
            Return r
        End If

        ' Flatten for the result's grand list.
        For Each g In runs
            r.Entries.AddRange(g)
        Next
        r.FunctionsResolved = r.Entries.Count

        ' Build the descriptor blob for the appended section.
        Dim blob = BuildImportBlob(runs, parsed.Is64, r)

        ' Append the blob as a new section.  Pick a section RVA + raw offset
        ' aligned to SectionAlignment / FileAlignment respectively; because
        ' the dump is memory-aligned we use the same alignment for both.
        Dim align_ As UInteger = parsed.SectionAlignment
        If align_ = 0UI Then align_ = &H1000UI
        Dim newSectionRva As UInteger = AlignUp(parsed.SizeOfImage, align_)
        Dim newSectionRaw As UInteger = newSectionRva     ' memory-aligned
        Dim newSectionSize As UInteger = AlignUp(CUInt(blob.Bytes.Length), align_)

        ' Check there's room in the section table for one more entry: the
        ' section table starts at parsed.SectionTableOffset and each entry
        ' is 40 bytes.  We also need SizeOfHeaders to still cover the added
        ' entry.  If not, we bail rather than overwrite following data.
        Dim newSectionHdrOff = parsed.SectionTableOffset + parsed.Sections.Count * 40
        If newSectionHdrOff + 40 > CInt(parsed.SizeOfHeaders) Then
            r.ErrorMessage = "no room for another section header in the dump's SizeOfHeaders region"
            Return r
        End If

        ' Grow the file to accommodate the new section's raw bytes.
        Dim newFileSize64 As Long = CLng(newSectionRaw) + CLng(newSectionSize)
        If newFileSize64 <= 0L OrElse newFileSize64 > CLng(Integer.MaxValue) Then
            r.ErrorMessage = $"rebuilt file would exceed 2 GB (raw=0x{newSectionRaw:X}, size=0x{newSectionSize:X})"
            Return r
        End If
        Dim newFileSize As Integer = CInt(newFileSize64)
        ReDim Preserve image(newFileSize - 1)

        ' Copy the blob into the new section's raw slot FIRST, THEN relocate.
        ' Doing the relocate first would read zeros from the freshly grown
        ' (zero-filled) region and then have the subsequent copy overwrite
        ' the relocated values with the pre-relocation blob bytes — leaving
        ' every DllName/OFT RVA pointing at whatever tiny integer offset the
        ' blob happened to record locally, which resolves back into the PE
        ' header area as garbage.
        Buffer.BlockCopy(blob.Bytes, 0, image, CInt(newSectionRaw), blob.Bytes.Length)
        RelocateBlobRvas(blob, image, CInt(newSectionRaw), newSectionRva)

        ' Emit the new section header.  Name ".idata2" (7 chars, fits in 8).
        Dim nameBytes = New Byte(7) {}
        Dim asName = Encoding.ASCII.GetBytes(".idata2")
        Array.Copy(asName, nameBytes, asName.Length)
        Array.Copy(nameBytes, 0, image, newSectionHdrOff, 8)
        WriteU32(image, newSectionHdrOff + 8, CUInt(blob.Bytes.Length))      ' VirtualSize
        WriteU32(image, newSectionHdrOff + 12, newSectionRva)                ' VirtualAddress
        WriteU32(image, newSectionHdrOff + 16, newSectionSize)               ' SizeOfRawData
        WriteU32(image, newSectionHdrOff + 20, newSectionRaw)                ' PointerToRawData
        WriteU32(image, newSectionHdrOff + 24, 0UI)                          ' PointerToRelocations
        WriteU32(image, newSectionHdrOff + 28, 0UI)                          ' PointerToLinenumbers
        WriteU16(image, newSectionHdrOff + 32, 0US)                          ' NumberOfRelocations
        WriteU16(image, newSectionHdrOff + 34, 0US)                          ' NumberOfLinenumbers
        ' Characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | MEM_READ | MEM_WRITE
        '  (writable because the loader patches IAT slots at load-time; we
        '   keep IAT itself in .text still, but if the packer's IAT lives in
        '   a read-only section already, that's on the packer.)
        WriteU32(image, newSectionHdrOff + 36, &H40000040UI Or &H80000000UI)

        ' Bump NumberOfSections in the file header.
        Dim fileHdrOff = parsed.NtHeaderOffset + 4
        WriteU16(image, fileHdrOff + 2, CUShort(parsed.Sections.Count + 1))

        ' Bump SizeOfImage.
        WriteU32(image, parsed.OptionalHeaderOffset + &H38, newSectionRva + newSectionSize)

        ' Point DataDirectory[IMPORT] at the descriptor array.
        Dim importDirOff = parsed.DataDirectoryOffset + 1 * 8
        WriteU32(image, importDirOff, newSectionRva + CUInt(blob.DescriptorArrayOffset))
        WriteU32(image, importDirOff + 4, CUInt((runs.Count + 1) * 20))   ' incl. null terminator record

        Try
            File.WriteAllBytes(r.OutputPath, image)
        Catch ex As Exception
            r.ErrorMessage = "write rebuilt PE: " & ex.Message
            Return r
        End Try
        r.Success = True
        r.DllsResolved = runs.Count
        r.Log.Add($"Wrote rebuilt PE ({image.Length:N0} bytes) → {r.OutputPath}")
        r.Log.Add($"Rebuilt {runs.Count} DLL(s), {r.FunctionsResolved} function(s)")
        Return r
    End Function

    ' The layout we generate inside the appended section:
    '
    '   [ IMAGE_IMPORT_DESCRIPTOR × (nDlls+1) ]     <- descriptor array, null-terminated
    '   for each DLL:
    '     [ IMAGE_THUNK_DATA  × (nFns+1) ]           <- OriginalFirstThunk targets
    '     [ dll name ASCIIZ ]
    '     for each fn:
    '       [ IMAGE_IMPORT_BY_NAME { Hint(2) + name(ASCIIZ) } ]
    '
    ' We build the blob into a MemoryStream first with placeholder RVA fields,
    ' recording every offset that will need patching with `newSectionRva` once
    ' the section RVA is known.  RelocateBlobRvas walks those offsets and
    ' rewrites them in-place.
    Private Class ImportBlob
        Public Bytes As Byte()
        Public DescriptorArrayOffset As Integer
        ' Offsets inside Bytes whose U32 value needs `newSectionRva` added
        ' to convert them from "offset within blob" to "RVA in image".
        ' FirstThunk slots are ABSENT from this list on purpose — they hold
        ' the original in-image IAT VA the packer already resolved into,
        ' which is already a valid RVA and must not be shifted.
        Public RvaFixups As New List(Of Integer)()
    End Class

    Private Function BuildImportBlob(runs As List(Of List(Of RebuiltImport)),
                                       is64 As Boolean,
                                       r As RebuildImportsResult) As ImportBlob
        Dim blob As New ImportBlob()

        Dim nDlls = runs.Count
        blob.DescriptorArrayOffset = 0

        ' Rough capacity estimate to avoid MemoryStream's grow-and-copy cycles:
        '   descriptor table + per-DLL (thunks + name + per-fn hint/name).
        Dim ptrSizeEst As Integer = If(is64, 8, 4)
        Dim totalFnsEst As Integer = 0
        For Each g In runs : totalFnsEst += g.Count : Next
        Dim capEst As Integer = (nDlls + 1) * 20 _
                              + nDlls * (32 + ptrSizeEst) _
                              + totalFnsEst * (ptrSizeEst + 32)
        Dim ms As New MemoryStream(capEst)

        ' Reserve descriptor array up front (nDlls+1 records × 20 bytes).
        Dim descTableLen = (nDlls + 1) * 20
        ms.Write(New Byte(descTableLen - 1) {}, 0, descTableLen)

        Dim ptrSize As Integer = ptrSizeEst

        For d = 0 To nDlls - 1
            Dim group = runs(d)
            Dim dllName = group(0).DllShortName

            ' Emit OriginalFirstThunk array — one thunk per function + null.
            Dim oftOffset As Integer = CInt(ms.Position)
            Dim thunksLen = (group.Count + 1) * ptrSize
            ms.Write(New Byte(thunksLen - 1) {}, 0, thunksLen)

            ' Emit DLL name as ASCIIZ (aligned to byte, no padding needed).
            Dim dllNameOffset As Integer = CInt(ms.Position)
            Dim dllNameBytes = Encoding.ASCII.GetBytes(dllName)
            ms.Write(dllNameBytes, 0, dllNameBytes.Length)
            ms.WriteByte(0)

            ' Emit each IMAGE_IMPORT_BY_NAME record, patching the OFT slot
            ' to point at it as we go.  Ordinal imports get the high-bit
            ' encoded thunk directly and skip the name record entirely.
            Dim buf As Byte() = Nothing
            For i = 0 To group.Count - 1
                Dim fn = group(i)
                Dim thunkSlot = oftOffset + i * ptrSize
                If fn.IsByOrdinal Then
                    Dim thunkVal As ULong
                    If is64 Then
                        thunkVal = &H8000000000000000UL Or CULng(fn.Ordinal)
                        buf = ms.GetBuffer()
                        WriteU64(buf, thunkSlot, thunkVal)
                    Else
                        thunkVal = &H80000000UL Or CULng(fn.Ordinal)
                        buf = ms.GetBuffer()
                        WriteU32(buf, thunkSlot, CUInt(thunkVal))
                    End If
                Else
                    Dim ibnOffset As Integer = CInt(ms.Position)
                    ' Hint (2 bytes) + name + null
                    ms.WriteByte(0)
                    ms.WriteByte(0)
                    Dim nameBytes = Encoding.ASCII.GetBytes(fn.FunctionName)
                    ms.Write(nameBytes, 0, nameBytes.Length)
                    ms.WriteByte(0)

                    ' Patch the OFT slot to reference ibnOffset (RVA once
                    ' the blob is placed).  Record for relocation.
                    buf = ms.GetBuffer()
                    If is64 Then
                        WriteU64(buf, thunkSlot, CULng(ibnOffset))
                    Else
                        WriteU32(buf, thunkSlot, CUInt(ibnOffset))
                    End If
                    ' Record the low-4-byte U32 for +newSectionRva fixup.
                    ' Applies to both 32- and 64-bit — on 64-bit the high 4
                    ' bytes of the thunk are already zero and stay zero.
                    blob.RvaFixups.Add(thunkSlot)
                End If
            Next

            ' Fill in the IMAGE_IMPORT_DESCRIPTOR for this DLL.
            ' Layout (20 bytes):
            '   0x00 UINT32 OriginalFirstThunk (RVA to IMAGE_THUNK_DATA[])
            '   0x04 UINT32 TimeDateStamp
            '   0x08 UINT32 ForwarderChain
            '   0x0C UINT32 Name  (RVA to DLL name string)
            '   0x10 UINT32 FirstThunk  (RVA to IAT — HERE we point at the
            '        original in-image IAT VA so unpacked code's [rip+iat]
            '        references still hit the loader-patched slots)
            Dim descOff = blob.DescriptorArrayOffset + d * 20
            Dim tmpBuf = ms.GetBuffer()
            WriteU32(tmpBuf, descOff + 0, CUInt(oftOffset))       ' relocated by fixup
            WriteU32(tmpBuf, descOff + 4, 0UI)
            WriteU32(tmpBuf, descOff + 8, 0UI)
            WriteU32(tmpBuf, descOff + 12, CUInt(dllNameOffset))  ' relocated by fixup
            WriteU32(tmpBuf, descOff + 16, group(0).SlotRva)      ' ABSOLUTE — the packed IAT VA

            blob.RvaFixups.Add(descOff + 0)
            blob.RvaFixups.Add(descOff + 12)
            ' descOff + 16 (FirstThunk) intentionally NOT added — see
            ' ImportBlob.RvaFixups comment; it already holds an in-image RVA.
        Next

        blob.Bytes = New Byte(CInt(ms.Length) - 1) {}
        Buffer.BlockCopy(ms.GetBuffer(), 0, blob.Bytes, 0, blob.Bytes.Length)
        ms.Dispose()
        Return blob
    End Function

    ' ── Section-jump auto-OEP watcher ────────────────────────────────────────

    ' Which section of the target module a hit falls in.  Used by the caller
    ' to distinguish "guard page fired inside the packer's own section" (which
    ' happens routinely as the stub reads its own data — ignore) from "guard
    ' page fired in a section we'd expect OEP to live in" (real candidate).
    Public Class SectionHit
        Public Property IsInsideModule As Boolean
        Public Property IsPackerSourceSection As Boolean
        Public Property SectionName As String = ""
        Public Property SectionRva As UInteger
        Public Property OffsetInSection As UInteger
    End Class

    ' Records what was armed so DisarmSectionJumpWatcher can walk the same
    ' page list and clear PAGE_GUARD from every page that's still committed.
    Public Class SectionJumpArm
        Public Property ModuleBase As IntPtr
        Public Property PackerSectionRva As UInteger
        Public Property PackerSectionSize As UInteger
        ' Sections that were armed — kept so the disarm path re-visits the
        ' exact same range even if the target modified section metadata.
        Public Property ArmedRanges As New List(Of Tuple(Of UInteger, UInteger))()  ' (rva, size)
        Public Property PagesArmed As Integer
        Public Property Warnings As New List(Of String)()
    End Class

    ' What to arm.  All-except-packer is the carpet-bomb mode; SpecificSection
    ' guards exactly one section (the caller's pick, typically the section
    ' they expect OEP to land in) which is quieter and works better with
    ' packers that write into their destination section before jumping to it.
    Public Enum ArmScope
        AllExceptPackerSource
        SpecificSection
    End Enum

    ' Arm PAGE_GUARD on committed pages of the target module per `scope`.
    '   AllExceptPackerSource: every section EXCEPT [packerRva,+packerSize).
    '   SpecificSection: only [packerRva,+packerSize) (the field is repurposed
    '     as "the section to arm" — badly named for that mode, but keeps the
    '     signature stable).
    ' A guard-armed page raises STATUS_GUARD_PAGE_VIOLATION on first access;
    ' the OS auto-clears the guard bit before delivery, so each page fires at
    ' most once.  Requires a debugger to be attached to the target — without
    ' one, the exception falls through to target SEH and the process dies.
    ' Returns a SectionJumpArm describing what was armed.
    Public Function ArmSectionJumpWatcher(hProcess As IntPtr,
                                            moduleBase As IntPtr,
                                            packerSectionRva As UInteger,
                                            packerSectionSize As UInteger,
                                            Optional scope_ As ArmScope = ArmScope.AllExceptPackerSource) As SectionJumpArm
        Dim arm As New SectionJumpArm() With {
            .ModuleBase = moduleBase,
            .PackerSectionRva = packerSectionRva,
            .PackerSectionSize = packerSectionSize
        }
        If hProcess = IntPtr.Zero OrElse moduleBase = IntPtr.Zero Then
            arm.Warnings.Add("invalid handle or module base")
            Return arm
        End If

        ' We need the section table to know what to arm.  Read headers.
        Dim headerBuf = ReadRemoteBestEffort(hProcess, moduleBase, 4096)
        Dim parsed As MappedHeader = Nothing
        Dim parseErr = ParseMappedHeader(headerBuf, parsed)
        If parseErr <> "" Then
            arm.Warnings.Add("header parse: " & parseErr)
            Return arm
        End If

        Dim packerEnd As UInteger = packerSectionRva + packerSectionSize

        For Each sec In parsed.Sections
            If sec.VirtualSize = 0UI Then Continue For
            Dim secEnd = sec.VirtualAddress + sec.VirtualSize
            Dim overlapsPacker As Boolean =
                Not (secEnd <= packerSectionRva OrElse sec.VirtualAddress >= packerEnd)

            Dim shouldArm As Boolean
            If scope_ = ArmScope.SpecificSection Then
                shouldArm = overlapsPacker
            Else
                shouldArm = Not overlapsPacker
            End If
            If Not shouldArm Then Continue For

            arm.ArmedRanges.Add(Tuple.Create(sec.VirtualAddress, sec.VirtualSize))
            ArmRangeGuardPages(hProcess, moduleBase, sec.VirtualAddress, sec.VirtualSize, arm)
        Next

        Return arm
    End Function

    ' Walk a section region-by-region using VirtualQueryEx's RegionSize hint
    ' to skip over uncommitted / no-access spans in one query, then within
    ' each committed guardable region VirtualProtectEx one page at a time so
    ' each page fires independently on first access (PAGE_GUARD is per-page,
    ' but batching the whole region would still work — the per-page loop
    ' is kept to make the "pages armed" count truthful).
    Private Sub ArmRangeGuardPages(hProcess As IntPtr,
                                     moduleBase As IntPtr,
                                     startRva As UInteger,
                                     size As UInteger,
                                     arm As SectionJumpArm)
        Const PAGE_SIZE As UInteger = &H1000UI
        Dim pageStart As UInteger = AlignDown(startRva, PAGE_SIZE)
        Dim rangeEnd As UInteger = startRva + size
        Dim mbiSize As New IntPtr(Marshal.SizeOf(GetType(MEMORY_BASIC_INFORMATION)))
        While pageStart < rangeEnd
            Dim addr = New IntPtr(moduleBase.ToInt64() + CLng(pageStart))
            Dim mbi As New MEMORY_BASIC_INFORMATION()
            If VirtualQueryEx(hProcess, addr, mbi, mbiSize) <> mbiSize Then
                pageStart += PAGE_SIZE
                Continue While
            End If
            Dim regionBytes As ULong = CULng(mbi.RegionSize.ToInt64())
            If regionBytes = 0UL Then
                pageStart += PAGE_SIZE
                Continue While
            End If
            Dim regionEnd As ULong = CULng(pageStart) + regionBytes
            If regionEnd > CULng(rangeEnd) Then regionEnd = CULng(rangeEnd)

            Dim guardable As Boolean =
                mbi.State = MEM_COMMIT AndAlso mbi.Protect <> 0UI AndAlso mbi.Protect <> PAGE_NOACCESS
            If guardable Then
                Dim p As UInteger = pageStart
                While CULng(p) < regionEnd
                    Dim pa = New IntPtr(moduleBase.ToInt64() + CLng(p))
                    Dim oldProt As UInteger = 0
                    Dim newProt = mbi.Protect Or PAGE_GUARD
                    If VirtualProtectEx(hProcess, pa, New UIntPtr(PAGE_SIZE), newProt, oldProt) Then
                        arm.PagesArmed += 1
                    End If
                    p += PAGE_SIZE
                End While
            End If
            pageStart = CUInt(regionEnd)
        End While
    End Sub

    ' Walk the same ranges ArmSectionJumpWatcher armed and clear PAGE_GUARD
    ' from any page that still carries it.  Idempotent: pages whose guard bit
    ' already fired (and got auto-cleared) are simply queried and left alone.
    Public Sub DisarmSectionJumpWatcher(hProcess As IntPtr, arm As SectionJumpArm)
        If arm Is Nothing OrElse hProcess = IntPtr.Zero Then Return
        Const PAGE_SIZE As UInteger = &H1000UI
        Dim mbiSize As New IntPtr(Marshal.SizeOf(GetType(MEMORY_BASIC_INFORMATION)))
        For Each range In arm.ArmedRanges
            Dim pageStart = AlignDown(range.Item1, PAGE_SIZE)
            Dim rangeEnd = range.Item1 + range.Item2
            While pageStart < rangeEnd
                Dim addr = New IntPtr(arm.ModuleBase.ToInt64() + CLng(pageStart))
                Dim mbi As New MEMORY_BASIC_INFORMATION()
                If VirtualQueryEx(hProcess, addr, mbi, mbiSize) <> mbiSize Then
                    pageStart += PAGE_SIZE
                    Continue While
                End If
                Dim regionBytes As ULong = CULng(mbi.RegionSize.ToInt64())
                If regionBytes = 0UL Then
                    pageStart += PAGE_SIZE
                    Continue While
                End If
                Dim regionEnd As ULong = CULng(pageStart) + regionBytes
                If regionEnd > CULng(rangeEnd) Then regionEnd = CULng(rangeEnd)

                If mbi.State = MEM_COMMIT AndAlso (mbi.Protect And PAGE_GUARD) <> 0UI Then
                    Dim p As UInteger = pageStart
                    While CULng(p) < regionEnd
                        Dim pa = New IntPtr(arm.ModuleBase.ToInt64() + CLng(p))
                        Dim oldProt As UInteger = 0
                        Dim newProt = mbi.Protect And (Not PAGE_GUARD)
                        VirtualProtectEx(hProcess, pa, New UIntPtr(PAGE_SIZE), newProt, oldProt)
                        p += PAGE_SIZE
                    End While
                End If
                pageStart = CUInt(regionEnd)
            End While
        Next
    End Sub

    ' Classify a guard-page hit reported by the debugger.  The debugger
    ' surfaces (exceptionCode, exceptionAddress) — we look up which section
    ' of the target module the address is in, and whether that section is
    ' the packer's source section (which we DIDN'T arm — so a hit there
    ' means the exception came from something else the packer did).
    Public Function ClassifyGuardHit(hProcess As IntPtr,
                                       moduleBase As IntPtr,
                                       hitAddress As IntPtr,
                                       packerSectionRva As UInteger,
                                       packerSectionSize As UInteger) As SectionHit
        Dim r As New SectionHit()
        Dim hitAbs = hitAddress.ToInt64()
        Dim baseAbs = moduleBase.ToInt64()
        If hitAbs < baseAbs Then Return r
        Dim rva As Long = hitAbs - baseAbs
        If rva > UInteger.MaxValue Then Return r

        Dim headerBuf = ReadRemoteBestEffort(hProcess, moduleBase, 4096)
        Dim parsed As MappedHeader = Nothing
        If ParseMappedHeader(headerBuf, parsed) <> "" Then Return r
        If rva >= parsed.SizeOfImage Then Return r
        r.IsInsideModule = True

        Dim rvaU = CUInt(rva)
        For Each sec In parsed.Sections
            If sec.VirtualSize = 0UI Then Continue For
            If rvaU >= sec.VirtualAddress AndAlso rvaU < sec.VirtualAddress + sec.VirtualSize Then
                r.SectionName = sec.Name
                r.SectionRva = sec.VirtualAddress
                r.OffsetInSection = rvaU - sec.VirtualAddress
                Dim packerEnd = packerSectionRva + packerSectionSize
                r.IsPackerSourceSection =
                    Not (sec.VirtualAddress + sec.VirtualSize <= packerSectionRva OrElse
                         sec.VirtualAddress >= packerEnd)
                Return r
            End If
        Next
        Return r
    End Function

    Private Function AlignDown(v As UInteger, align As UInteger) As UInteger
        If align = 0UI Then Return v
        Return v And Not (align - 1UI)
    End Function

    ' Adds `newSectionRva` to every U32 fixup site inside the blob AFTER it's
    ' been copied into the final image buffer at `blobBaseInImage` bytes.
    ' Fixup slots hold offsets within the blob; adding the section RVA turns
    ' them into image-relative RVAs.  FirstThunk slots are absent from the
    ' fixup list by design (they already hold the packed IAT's in-image RVA).
    Private Sub RelocateBlobRvas(blob As ImportBlob,
                                   image As Byte(),
                                   blobBaseInImage As Integer,
                                   newSectionRva As UInteger)
        For Each localOff In blob.RvaFixups
            Dim imgOff = blobBaseInImage + localOff
            Dim cur = BitConverter.ToUInt32(image, imgOff)
            WriteU32(image, imgOff, cur + newSectionRva)
        Next
    End Sub

    ' ── OEP-catching via hardware breakpoints ────────────────────────────────
    '
    ' Two features share the same HW BP substrate:
    '
    ' 1. SetOepHwBp(session, absAddr) — plain execute BP on a caller-specified
    '    address.  The BP fires normally (no silent handler); the debugger
    '    stops and the user sees exactly one clear "we hit this" event.
    '    Used when the analyst already suspects an OEP location.
    '
    ' 2. ArmAutoOepCatch(session, moduleBase, moduleSize, is32Bit) — a two-
    '    stage catcher that hooks ntdll!NtProtectVirtualMemory with a silent
    '    handler.  On each call, the handler reads the args (BaseAddress,
    '    NewAccessProtection); if the target flipped a page inside our module
    '    to a code-friendly protection (PAGE_EXECUTE / PAGE_EXECUTE_READ),
    '    that's the packer signalling "I'm about to jump to unpacked code."
    '    We then arm a second HW execute BP on that page's base; when it
    '    fires (surfaces normally, no silent handler), the debugger stops
    '    at OEP and the log says so.
    '
    ' Uses at most 2 HW BP slots at a time (NtProtectVM + one OEP candidate).
    ' Both features degrade gracefully when the session isn't attached: the
    ' HardwareBreakpointManager.Set call returns an error string the caller
    ' can display.

    ' Windows memory-protection constants — code-friendly means "the target
    ' is about to execute this region", which is the OEP-imminent signal.
    Private Const PAGE_EXECUTE_C As UInteger = &H10UI
    Private Const PAGE_EXECUTE_READ_C As UInteger = &H20UI
    Private Const PAGE_EXECUTE_READWRITE_C As UInteger = &H40UI

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function ReadProcessMemoryU(hProcess As IntPtr,
                                          lpBaseAddress As IntPtr,
                                          lpBuffer As Byte(),
                                          nSize As IntPtr,
                                          ByRef lpNumberOfBytesRead As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function OpenThreadU(dwDesiredAccess As UInteger, bInheritHandle As Boolean, dwThreadId As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function SuspendThreadU(hThread As IntPtr) As UInteger
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function ResumeThreadU(hThread As IntPtr) As UInteger
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function GetThreadContextU(hThread As IntPtr, lpContext As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function Wow64GetThreadContextU(hThread As IntPtr, lpContext As IntPtr) As Boolean
    End Function

    Private Const THREAD_GET_CONTEXT_C As UInteger = &H8UI
    Private Const THREAD_SUSPEND_RESUME_C As UInteger = &H2UI
    Private Const CONTEXT_CTL_X64_C As UInteger = &H100001UI       ' AMD64 | CONTROL
    Private Const CONTEXT_INT_X64_C As UInteger = &H100002UI       ' AMD64 | INTEGER
    Private Const CONTEXT_FULL_X64_C As UInteger = CONTEXT_CTL_X64_C Or CONTEXT_INT_X64_C
    Private Const WOW64_CONTEXT_CTL_C As UInteger = &H10001UI      ' I386 | CONTROL
    Private Const WOW64_CONTEXT_INT_C As UInteger = &H10002UI      ' I386 | INTEGER
    Private Const WOW64_CONTEXT_FULL_C As UInteger = WOW64_CONTEXT_CTL_C Or WOW64_CONTEXT_INT_C

    ' Offsets we actually read.  Layouts are the standard published CONTEXT
    ' and WOW64_CONTEXT structures; sizes come from the Windows SDK.
    Private Const X64_CONTEXT_SIZE As Integer = 1232
    Private Const X64_CTX_FLAGS_OFF As Integer = &H30
    Private Const X64_CTX_RCX_OFF As Integer = &H80
    Private Const X64_CTX_RDX_OFF As Integer = &H88
    Private Const X64_CTX_R8_OFF As Integer = &HB8
    Private Const X64_CTX_R9_OFF As Integer = &HC0
    Private Const X64_CTX_RSP_OFF As Integer = &H98
    Private Const X64_CTX_RIP_OFF As Integer = &HF8

    Private Const WOW64_CONTEXT_SIZE As Integer = 716
    Private Const WOW64_CTX_FLAGS_OFF As Integer = &H0
    Private Const WOW64_CTX_ESP_OFF As Integer = &HC4
    Private Const WOW64_CTX_EIP_OFF As Integer = &HB8

    ' Reads a small snapshot of the stopped thread's registers we need for
    ' argument decoding at NtProtectVirtualMemory entry.  Returns (rsp/esp,
    ' rcx, rdx, r8, r9) — the x64 fastcall arg registers, plus stack ptr
    ' for stdcall args on WOW64.  For 32-bit targets, only Rsp is meaningful
    ' (holds ESP zero-extended); the rN fields are zero.
    Private Class MiniRegs
        Public Rsp As ULong
        Public Rcx As ULong
        Public Rdx As ULong
        Public R8 As ULong
        Public R9 As ULong
        Public Rip As ULong
    End Class

    Private Function ReadMiniRegs(tid As UInteger, is32Bit As Boolean) As MiniRegs
        Dim r As MiniRegs = Nothing
        Dim hThread = OpenThreadU(THREAD_GET_CONTEXT_C Or THREAD_SUSPEND_RESUME_C, False, tid)
        If hThread = IntPtr.Zero Then Return Nothing
        Try
            SuspendThreadU(hThread)
            Try
                Dim ctxSize As Integer = If(is32Bit, WOW64_CONTEXT_SIZE, X64_CONTEXT_SIZE)
                Dim rawBuf = Marshal.AllocHGlobal(ctxSize + 16)
                Dim aligned = New IntPtr((rawBuf.ToInt64() + 15L) And (Not 15L))
                Try
                    Dim zero(ctxSize - 1) As Byte
                    Marshal.Copy(zero, 0, aligned, ctxSize)
                    If is32Bit Then
                        Marshal.WriteInt32(aligned, WOW64_CTX_FLAGS_OFF, CInt(WOW64_CONTEXT_FULL_C))
                        If Not Wow64GetThreadContextU(hThread, aligned) Then Return Nothing
                        r = New MiniRegs() With {
                            .Rsp = CULng(Marshal.ReadInt32(aligned, WOW64_CTX_ESP_OFF)) And &HFFFFFFFFUL,
                            .Rip = CULng(Marshal.ReadInt32(aligned, WOW64_CTX_EIP_OFF)) And &HFFFFFFFFUL
                        }
                    Else
                        Marshal.WriteInt32(aligned, X64_CTX_FLAGS_OFF, CInt(CONTEXT_FULL_X64_C))
                        If Not GetThreadContextU(hThread, aligned) Then Return Nothing
                        r = New MiniRegs() With {
                            .Rsp = CULng(Marshal.ReadInt64(aligned, X64_CTX_RSP_OFF)),
                            .Rip = CULng(Marshal.ReadInt64(aligned, X64_CTX_RIP_OFF)),
                            .Rcx = CULng(Marshal.ReadInt64(aligned, X64_CTX_RCX_OFF)),
                            .Rdx = CULng(Marshal.ReadInt64(aligned, X64_CTX_RDX_OFF)),
                            .R8 = CULng(Marshal.ReadInt64(aligned, X64_CTX_R8_OFF)),
                            .R9 = CULng(Marshal.ReadInt64(aligned, X64_CTX_R9_OFF))
                        }
                    End If
                Finally
                    Marshal.FreeHGlobal(rawBuf)
                End Try
            Finally
                ResumeThreadU(hThread)
            End Try
        Finally
            CloseHandle(hThread)
        End Try
        Return r
    End Function

    Private Function ReadRemoteU32(hProc As IntPtr, addr As ULong) As UInteger
        Dim buf(3) As Byte
        Dim got As IntPtr = IntPtr.Zero
        If Not ReadProcessMemoryU(hProc, New IntPtr(CLng(addr)), buf, New IntPtr(4), got) Then Return 0UI
        If got.ToInt32() < 4 Then Return 0UI
        Return BitConverter.ToUInt32(buf, 0)
    End Function

    Private Function ReadRemoteU64(hProc As IntPtr, addr As ULong) As ULong
        Dim buf(7) As Byte
        Dim got As IntPtr = IntPtr.Zero
        If Not ReadProcessMemoryU(hProc, New IntPtr(CLng(addr)), buf, New IntPtr(8), got) Then Return 0UL
        If got.ToInt32() < 8 Then Return 0UL
        Return BitConverter.ToUInt64(buf, 0)
    End Function

    ' Public: what the caller passes to hand off logging back into their UI
    ' thread.  DebugSession's silent-handler path runs on the debug-loop
    ' thread — invoking Log() straight from there would try to append text
    ' to a WinForms control from the wrong thread.  Callers wrap their
    ' Log() in BeginInvoke and pass that wrapper in.
    Public Delegate Sub AsyncLogger(msg As String)

    Public Class AutoOepArm
        Public Property NtProtectAddr As IntPtr
        Public Property ModuleBase As IntPtr
        Public Property ModuleSize As UInteger
        Public Property Is32Bit As Boolean
        Public Property CurrentCandidate As IntPtr
    End Class

    ' Fired from a debug-loop thread when either OEP-detection mechanism
    ' converges on an actual execute inside the target module.  `absAddr`
    ' is the caught RIP; `rva` is the module-relative offset.  Handler must
    ' marshal to its own UI thread before touching WinForms controls.
    Public Delegate Sub OepCaughtCallback(absAddr As IntPtr, rva As UInteger)

    ' Resolve target's ntdll (correct bitness) and grab NtProtectVirtualMemory
    ' from its export table.  Returns IntPtr.Zero on failure with reason in
    ' `err`; caller surfaces the reason in the UI.
    Public Function ResolveNtProtectVirtualMemory(modules As List(Of LoadedModule),
                                                    is32Bit As Boolean,
                                                    ByRef err As String) As IntPtr
        err = ""
        Dim candidates = modules.Where(
            Function(m) String.Equals(m.ShortName, "ntdll.dll", StringComparison.OrdinalIgnoreCase)).ToList()
        If candidates.Count = 0 Then
            err = "ntdll.dll not found in loaded module list."
            Return IntPtr.Zero
        End If
        ' For WOW64 (32-bit target) the 32-bit ntdll lives below 0x80000000;
        ' the 64-bit ntdll is way up above.  Pick the one matching the target.
        Dim pick As LoadedModule = Nothing
        For Each m In candidates
            Dim low As Boolean = m.BaseAddress.ToInt64() < &H80000000L
            If is32Bit AndAlso low Then pick = m : Exit For
            If Not is32Bit AndAlso Not low Then pick = m : Exit For
        Next
        If pick Is Nothing Then pick = candidates(0)     ' single-bitness process
        If String.IsNullOrEmpty(pick.FullPath) OrElse Not File.Exists(pick.FullPath) Then
            err = $"ntdll.dll picked (base 0x{pick.BaseAddress.ToInt64():X}) has no accessible on-disk file."
            Return IntPtr.Zero
        End If
        Dim pe As PeInspector.PeFileInfo = Nothing
        Try
            pe = PeInspector.ParsePe(pick.FullPath)
        Catch ex As Exception
            err = "ntdll PE parse failed: " & ex.Message
            Return IntPtr.Zero
        End Try
        If pe Is Nothing OrElse pe.ExportDirectory Is Nothing Then
            err = "ntdll has no export directory."
            Return IntPtr.Zero
        End If
        Dim fn = pe.ExportDirectory.Functions.FirstOrDefault(
            Function(f) String.Equals(f.Name, "NtProtectVirtualMemory", StringComparison.Ordinal))
        If fn Is Nothing Then
            err = "ntdll does not export NtProtectVirtualMemory (unexpected)."
            Return IntPtr.Zero
        End If
        Return New IntPtr(pick.BaseAddress.ToInt64() + CLng(fn.FunctionRva))
    End Function

    ' Build the silent handler for the NtProtectVM entry BP.  Closure
    ' captures the arm state so it can rewrite CurrentCandidate as new
    ' code-friendly protection calls come in, plus the AsyncLogger so it
    ' can report from the debug-loop thread back into the caller's UI.
    ' `onOepCaught` (optional) is invoked when the follow-up execute BP
    ' actually fires — the caller uses it to auto-fill an OEP field or
    ' kick off a dump.  When Nothing, the candidate BP still surfaces
    ' normally in the debugger, just without a UI callback.
    Public Function MakeNtProtectHandler(hwMgr As HardwareBreakpointManager,
                                          arm As AutoOepArm,
                                          logger As AsyncLogger,
                                          Optional onOepCaught As OepCaughtCallback = Nothing) _
                                          As Func(Of HardwareBreakpointManager.HitInfo, IntPtr, UInteger, Boolean)
        Return Function(hi As HardwareBreakpointManager.HitInfo, hProc As IntPtr, tid As UInteger) As Boolean
                   Try
                       Dim regs = ReadMiniRegs(tid, arm.Is32Bit)
                       If regs Is Nothing Then Return True    ' can't read regs; silent pass-through
                       Dim pBase As ULong, pSize As ULong, newProt As UInteger

                       If arm.Is32Bit Then
                           ' 32-bit stdcall: args pushed on stack.  ESP points
                           ' at the return address; args at [ESP+4..].
                           '   +4  = ProcessHandle
                           '   +8  = &BaseAddress (pointer-to-pointer)
                           '   +C  = &NumberOfBytes (pointer)
                           '   +10 = NewAccessProtection
                           pBase = ReadRemoteU32(hProc, regs.Rsp + 8UL)
                           pSize = ReadRemoteU32(hProc, regs.Rsp + &HCUL)
                           newProt = ReadRemoteU32(hProc, regs.Rsp + &H10UL)
                       Else
                           ' x64 fastcall: RCX=Handle, RDX=&Base, R8=&Size, R9=NewProt.
                           pBase = regs.Rdx
                           pSize = regs.R8
                           newProt = CUInt(regs.R9 And &HFFFFFFFFUL)
                       End If

                       If pBase = 0UL Then Return True
                       Dim baseAddr As ULong
                       If arm.Is32Bit Then
                           baseAddr = CULng(ReadRemoteU32(hProc, pBase))
                       Else
                           baseAddr = ReadRemoteU64(hProc, pBase)
                       End If
                       Dim sizeVal As UInteger = 0UI
                       If pSize <> 0UL Then
                           sizeVal = If(arm.Is32Bit, ReadRemoteU32(hProc, pSize), CUInt(ReadRemoteU64(hProc, pSize) And &HFFFFFFFFUL))
                       End If

                       ' Is this a code-friendly protection change inside our
                       ' target module?  PAGE_EXECUTE_READWRITE is EXCLUDED —
                       ' that's what packers set DURING decompression, and
                       ' spamming candidates on every decompression-page
                       ' protect would waste HW BP slots and mislead the user.
                       ' We want the RWX→RX transition, which signals "done
                       ' unpacking, about to run."
                       Dim codeFriendly As Boolean =
                           newProt = PAGE_EXECUTE_C OrElse newProt = PAGE_EXECUTE_READ_C
                       Dim modBase = CULng(arm.ModuleBase.ToInt64())
                       Dim inModule As Boolean =
                           baseAddr >= modBase AndAlso baseAddr < modBase + CULng(arm.ModuleSize)
                       If Not (codeFriendly AndAlso inModule) Then Return True

                       ' Arm a follow-up HW execute BP at baseAddr.  If we
                       ' already had a candidate, replace it — the packer
                       ' may issue several protects before its final jump,
                       ' and only the LAST code-friendly one matters.
                       If arm.CurrentCandidate <> IntPtr.Zero AndAlso arm.CurrentCandidate <> New IntPtr(CLng(baseAddr)) Then
                           hwMgr.Clear(arm.CurrentCandidate)
                       End If
                       Dim newBp = New IntPtr(CLng(baseAddr))
                       ' The follow-up execute BP surfaces normally in the
                       ' debugger (return False), but on the way through we
                       ' invoke onOepCaught so the UI can auto-fill the OEP
                       ' field and (optionally) kick off a dump.  We take
                       ' the RIP from the HitInfo.Address so the reported
                       ' RVA is exactly the byte the target was about to
                       ' execute.
                       Dim candidateHandler As Func(Of HardwareBreakpointManager.HitInfo, IntPtr, UInteger, Boolean) = Nothing
                       If onOepCaught IsNot Nothing Then
                           Dim capturedArm = arm
                           Dim capturedCb = onOepCaught
                           candidateHandler = Function(hi2 As HardwareBreakpointManager.HitInfo, hp2 As IntPtr, tid2 As UInteger) As Boolean
                                                  Try
                                                      Dim absHit As IntPtr = hi2.Address
                                                      Dim modBase2 = capturedArm.ModuleBase.ToInt64()
                                                      Dim absVal = absHit.ToInt64()
                                                      If absVal >= modBase2 AndAlso absVal < modBase2 + CLng(capturedArm.ModuleSize) Then
                                                          capturedCb.Invoke(absHit, CUInt(absVal - modBase2))
                                                      End If
                                                  Catch
                                                  End Try
                                                  Return False    ' surface the stop in the debugger too
                                              End Function
                       End If
                       Dim setErr = hwMgr.Set(newBp, HardwareBreakpointManager.HwBpType.Execute,
                                                 HardwareBreakpointManager.HwBpLen.Byte1,
                                                 "unpacker:oep-candidate", candidateHandler)
                       If setErr = "" Then
                           arm.CurrentCandidate = newBp
                           logger.Invoke($"[AUTO-OEP] code-friendly VirtualProtect on 0x{baseAddr:X} (size 0x{sizeVal:X}, prot 0x{newProt:X}); execute BP armed. Next execute here surfaces as OEP.")
                       Else
                           logger.Invoke($"[AUTO-OEP] wanted to arm BP @ 0x{baseAddr:X} but Set failed: {setErr}")
                       End If
                   Catch ex As Exception
                       logger.Invoke($"[AUTO-OEP] handler exception: {ex.Message}")
                   End Try
                   Return True    ' always silent — the OEP BP is what surfaces
               End Function
    End Function

End Module
