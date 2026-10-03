Option Strict Off
Option Infer On

Imports System.IO
Imports System.Runtime.InteropServices
Imports System.Text

' One place, correctly done, for "give me the loaded modules of another
' process."  Everywhere the analyzer used to call Toolhelp32 directly
' would silently return an empty list on packaged / AppContainer /
' protected targets — even from an elevated + SeDebug caller —
' because CreateToolhelp32Snapshot is fussy about those.
'
' Enumerate() tries Toolhelp first (fast, name/path is right there),
' falls back to psapi EnumProcessModulesEx (works on the targets
' Toolhelp refuses), and — when `includeManualMapped:=True` — sweeps the
' target's address space with VirtualQueryEx to find reflectively-loaded
' DLLs that never appear in PEB.Ldr and therefore are invisible to both
' Toolhelp and psapi.  Every scanner in the analyzer that iterates a
' target's modules now goes through here.
Public Module ProcessModuleSnapshot

    Public Class ModuleRecord
        Public Property BaseAddress As IntPtr
        Public Property Size As UInteger
        Public Property Name As String = ""
        Public Property FullPath As String = ""

        ' True when this record came from the manual-map sweep rather than
        ' the loader (Toolhelp / psapi).  Manual-mapped images have no
        ' on-disk `FullPath` — the name is recovered from the in-memory
        ' export directory's Name field, or "<manual-mapped>" as a fallback.
        Public Property IsManualMapped As Boolean = False
    End Class

    Private Const PROCESS_VM_READ As UInteger = &H10UI
    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI
    Private Const TH32CS_SNAPMODULE As UInteger = &H8UI
    Private Const TH32CS_SNAPMODULE32 As UInteger = &H10UI
    Private Const INVALID_HANDLE_VALUE As Long = -1
    Private Const LIST_MODULES_ALL As UInteger = &H3UI

    <StructLayout(LayoutKind.Sequential)>
    Private Structure MODULEENTRY32W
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
    Private Structure MODULEINFO
        Public lpBaseOfDll As IntPtr
        Public SizeOfImage As UInteger
        Public EntryPoint As IntPtr
    End Structure

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function OpenProcess(access As UInteger, inherit As Boolean, pid As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll")>
    Private Function CloseHandle(h As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function CreateToolhelp32Snapshot(dwFlags As UInteger, th32ProcessID As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", EntryPoint:="Module32FirstW", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function Module32FirstW(hSnapshot As IntPtr, ByRef lpme As MODULEENTRY32W) As Boolean
    End Function

    <DllImport("kernel32.dll", EntryPoint:="Module32NextW", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function Module32NextW(hSnapshot As IntPtr, ByRef lpme As MODULEENTRY32W) As Boolean
    End Function

    <DllImport("psapi.dll", SetLastError:=True)>
    Private Function EnumProcessModulesEx(hProc As IntPtr, lphModule As IntPtr(), cb As UInteger, ByRef lpcbNeeded As UInteger, filterFlag As UInteger) As Boolean
    End Function

    <DllImport("psapi.dll", CharSet:=CharSet.Unicode, SetLastError:=True, EntryPoint:="GetModuleFileNameExW")>
    Private Function GetModuleFileNameExW(hProc As IntPtr, hModule As IntPtr, lpFilename As StringBuilder, nSize As UInteger) As UInteger
    End Function

    <DllImport("psapi.dll", SetLastError:=True)>
    Private Function GetModuleInformation(hProc As IntPtr, hModule As IntPtr, ByRef lpmodinfo As MODULEINFO, cb As UInteger) As Boolean
    End Function

    ' Bindings used by the manual-map sweep.
    ' SIZE_T params/returns use IntPtr so the native 8-byte writes to the
    ' out-param (and the 8-byte return) match managed slot sizes exactly —
    ' see XExeAndXDll / VehViewer for the identical fix.
    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function VirtualQueryEx(hProcess As IntPtr,
                                    lpAddress As IntPtr,
                                    ByRef lpBuffer As XExeAndXDll.MEMORY_BASIC_INFORMATION,
                                    dwLength As IntPtr) As IntPtr
    End Function

    <DllImport("kernel32.dll", EntryPoint:="ReadProcessMemory", SetLastError:=True)>
    Private Function ReadProcessMemory_MM(hProcess As IntPtr,
                                          lpBaseAddress As IntPtr,
                                          lpBuffer As Byte(),
                                          nSize As IntPtr,
                                          ByRef lpNumberOfBytesRead As IntPtr) As Boolean
    End Function

    ' Int32-friendly wrapper around the SIZE_T-correct P/Invoke above — same
    ' pattern as HandleEnumerator.RpmHE.  All callers in this file read a few
    ' KB at most, so capping nSize at Int32.MaxValue is safe.
    Private Function RpmMM(hProcess As IntPtr, lpBaseAddress As IntPtr,
                           lpBuffer As Byte(), nSize As Integer,
                           ByRef bytesRead As Integer) As Boolean
        Dim nativeRead As IntPtr = IntPtr.Zero
        Dim ok As Boolean = ReadProcessMemory_MM(hProcess, lpBaseAddress, lpBuffer,
                                                  New IntPtr(nSize), nativeRead)
        bytesRead = CInt(Math.Min(CLng(nSize), nativeRead.ToInt64()))
        Return ok
    End Function

    Private Const MEM_COMMIT_MM As UInteger = &H1000UI
    Private Const MEM_PRIVATE_MM As UInteger = &H20000UI
    Private Const IMAGE_FILE_DLL As UShort = &H2000US
    Private Const IMAGE_FILE_MACHINE_I386_MM As UShort = &H14CUS
    Private Const IMAGE_FILE_MACHINE_AMD64_MM As UShort = &H8664US
    Private Const IMAGE_NT_OPTIONAL_HDR32_MAGIC_MM As UShort = &H10BUS
    Private Const IMAGE_NT_OPTIONAL_HDR64_MAGIC_MM As UShort = &H20BUS

    ' Two-shape entry point: callers that already hold a process handle
    ' should pass it in (skips a redundant OpenProcess); everyone else
    ' passes IntPtr.Zero and we open + close one for the psapi path.
    ' Toolhelp never uses the handle, so it always runs regardless.
    '
    ' `includeManualMapped` (default True) also sweeps the target's
    ' address space for reflectively-loaded DLLs that never showed up in
    ' PEB.Ldr — merged into the same list, deduped by base address.
    ' Callers that only need the loader list (e.g. cold PDB registration)
    ' can pass False to skip the sweep.
    Public Function Enumerate(pid As Integer,
                              Optional hProc As IntPtr = Nothing,
                              Optional includeManualMapped As Boolean = True,
                              Optional debugAction As Action(Of String) = Nothing) As List(Of ModuleRecord)
        Dim result As New List(Of ModuleRecord)()
        If pid <= 0 Then Return result

        Dim toolhelpOk = TryToolhelp(pid, result) AndAlso result.Count > 0

        Dim ownHandle As Boolean = False
        If Not toolhelpOk OrElse includeManualMapped Then
            If hProc = IntPtr.Zero Then
                hProc = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
                If hProc = IntPtr.Zero Then Return result
                ownHandle = True
            End If
        End If

        Try
            If Not toolhelpOk Then TryPsapi(hProc, result)

            If includeManualMapped AndAlso hProc <> IntPtr.Zero Then
                Dim seenBases As New HashSet(Of Long)()
                For Each m In result
                    seenBases.Add(m.BaseAddress.ToInt64())
                Next
                Dim mm = EnumerateManualMappedImagesInternal(hProc, pid, debugAction)
                Dim added As Integer = 0
                For Each mmRec In mm
                    If seenBases.Add(mmRec.BaseAddress.ToInt64()) Then
                        result.Add(mmRec)
                        added += 1
                    End If
                Next
                If added > 0 Then
                    AppUtils.DebugLog("Modules",
                        $"PID {pid} additionally has {added} manual-mapped image(s).",
                        debugAction)
                End If
            End If
        Finally
            If ownHandle Then CloseHandle(hProc)
        End Try
        Return result
    End Function

    Private Function TryToolhelp(pid As Integer, sink As List(Of ModuleRecord)) As Boolean
        Dim snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE Or TH32CS_SNAPMODULE32, CUInt(pid))
        If snap = New IntPtr(INVALID_HANDLE_VALUE) Then Return False
        Try
            Dim modEnt As New MODULEENTRY32W()
            modEnt.dwSize = CUInt(Marshal.SizeOf(Of MODULEENTRY32W)())
            If Not Module32FirstW(snap, modEnt) Then Return False
            Do
                sink.Add(New ModuleRecord With {
                    .BaseAddress = modEnt.modBaseAddr,
                    .Size = modEnt.modBaseSize,
                    .Name = modEnt.szModule,
                    .FullPath = modEnt.szExePath
                })
            Loop While Module32NextW(snap, modEnt)
            Return True
        Finally
            CloseHandle(snap)
        End Try
    End Function

    Private Sub TryPsapi(hProc As IntPtr, sink As List(Of ModuleRecord))
        Dim needed As UInteger = 0UI
        Dim probe(0) As IntPtr
        ' First call may report success or fail; either way `needed` is
        ' populated with the required buffer size in bytes.
        EnumProcessModulesEx(hProc, probe, CUInt(IntPtr.Size), needed, LIST_MODULES_ALL)
        If needed = 0UI Then Return
        Dim count As Integer = CInt(needed) \ IntPtr.Size
        Dim mods(count - 1) As IntPtr
        If Not EnumProcessModulesEx(hProc, mods, needed, needed, LIST_MODULES_ALL) Then Return

        For i = 0 To count - 1
            Dim hMod = mods(i)
            If hMod = IntPtr.Zero Then Continue For
            Dim mi As New MODULEINFO()
            If Not GetModuleInformation(hProc, hMod, mi, CUInt(Marshal.SizeOf(Of MODULEINFO)())) Then Continue For
            Dim sb As New StringBuilder(1024)
            Dim n = GetModuleFileNameExW(hProc, hMod, sb, CUInt(sb.Capacity))
            Dim fullPath = If(n > 0UI, sb.ToString(), "")
            Dim baseName = If(String.IsNullOrEmpty(fullPath), "", Path.GetFileName(fullPath))
            sink.Add(New ModuleRecord With {
                .BaseAddress = mi.lpBaseOfDll,
                .Size = mi.SizeOfImage,
                .Name = baseName,
                .FullPath = fullPath
            })
        Next
    End Sub

    ' ═══════════════════════════════════════════════════════════════════
    ' Manual-map (reflective) DLL detection
    ' ═══════════════════════════════════════════════════════════════════
    ' Toolhelp32 / EnumProcessModules only see PEB.Ldr; a manual-mapped
    ' image (XExeAndXDll.InjectDllManualMap) never gets a Ldr entry, so
    ' none of the loader-based enumerators surface it.  The image is still
    ' visible in raw address space: the mapping is a single VirtualAllocEx
    ' block of MEM_PRIVATE pages that starts with a valid PE header.
    '
    ' Detection heuristic (very high signal, near-zero false positive):
    '   • VirtualQueryEx walks the address space.
    '   • Only regions where BaseAddress == AllocationBase are considered —
    '     that's the first region of each reservation, so we never report
    '     the same image twice even if VirtualProtectEx subdivided it.
    '   • Region must be MEM_COMMIT + MEM_PRIVATE (loader-mapped images are
    '     MEM_IMAGE and already show up above).
    '   • First page must begin with "MZ", contain a valid e_lfanew pointing
    '     at "PE\0\0", declare Machine=AMD64 or I386, Magic=PE32+ or PE32,
    '     and IMAGE_FILE_DLL set — five independent checks so a coincidence
    '     is astronomical.
    '
    ' On a hit, the export directory's Name RVA is read to recover the
    ' DLL's self-reported filename (there is no on-disk anchor for a
    ' manual-mapped image, so `FullPath` stays empty).
    Private Function EnumerateManualMappedImagesInternal(hProc As IntPtr,
                                                         pid As Integer,
                                                         debugAction As Action(Of String)) As List(Of ModuleRecord)
        Dim results As New List(Of ModuleRecord)()
        If hProc = IntPtr.Zero Then Return results

        Try
            Dim mbi As New XExeAndXDll.MEMORY_BASIC_INFORMATION()
            Dim mbiSize As IntPtr = New IntPtr(Marshal.SizeOf(mbi))
            Dim hdr(&HFFF) As Byte             ' one page: DOS + PE + a few directories
            Dim addr As Long = 0
            Dim bytesRead As Integer = 0

            Do While VirtualQueryEx(hProc, New IntPtr(addr), mbi, mbiSize).ToInt64() = mbiSize.ToInt64()
                Dim regionSize As Long = mbi.RegionSize.ToInt64()
                Dim baseAddr As Long = mbi.BaseAddress.ToInt64()
                Dim nextAddr As Long = baseAddr + regionSize
                If nextAddr <= addr Then Exit Do

                If mbi.State = MEM_COMMIT_MM AndAlso
                   mbi.Type = MEM_PRIVATE_MM AndAlso
                   mbi.AllocationBase = mbi.BaseAddress AndAlso
                   regionSize >= &H1000L AndAlso
                   RpmMM(hProc, mbi.BaseAddress, hdr, hdr.Length, bytesRead) AndAlso
                   bytesRead >= &H40 Then

                    If hdr(0) = &H4D AndAlso hdr(1) = &H5A Then
                        Dim e_lfanew As Integer = BitConverter.ToInt32(hdr, &H3C)
                        If e_lfanew > 0 AndAlso e_lfanew + &H58 <= bytesRead AndAlso
                           hdr(e_lfanew) = &H50 AndAlso hdr(e_lfanew + 1) = &H45 AndAlso
                           hdr(e_lfanew + 2) = 0 AndAlso hdr(e_lfanew + 3) = 0 Then

                            Dim machine As UShort = BitConverter.ToUInt16(hdr, e_lfanew + 4)
                            Dim characteristics As UShort = BitConverter.ToUInt16(hdr, e_lfanew + &H16)
                            Dim optMagic As UShort = BitConverter.ToUInt16(hdr, e_lfanew + &H18)
                            Dim sizeOfImage As UInteger = BitConverter.ToUInt32(hdr, e_lfanew + &H50)

                            Dim is64 As Boolean = machine = IMAGE_FILE_MACHINE_AMD64_MM AndAlso
                                                    optMagic = IMAGE_NT_OPTIONAL_HDR64_MAGIC_MM
                            Dim is32 As Boolean = machine = IMAGE_FILE_MACHINE_I386_MM AndAlso
                                                    optMagic = IMAGE_NT_OPTIONAL_HDR32_MAGIC_MM

                            If (is64 OrElse is32) AndAlso
                               (characteristics And IMAGE_FILE_DLL) <> 0US AndAlso
                               sizeOfImage > 0UI AndAlso sizeOfImage <= &H20000000UI Then

                                Dim expDirOff As Integer = If(is64, &H88, &H78)
                                Dim modName As String = "<manual-mapped>"
                                If e_lfanew + expDirOff + 4 <= bytesRead Then
                                    Dim expDirRva As UInteger = BitConverter.ToUInt32(hdr, e_lfanew + expDirOff)
                                    If expDirRva <> 0UI AndAlso CULng(expDirRva) + 16UL <= CULng(sizeOfImage) Then
                                        Dim recovered = TryReadExportNameFromRemote(hProc, baseAddr, expDirRva, sizeOfImage)
                                        If Not String.IsNullOrEmpty(recovered) Then modName = recovered
                                    End If
                                End If

                                Dim capSize = If(sizeOfImage > CUInt(Int32.MaxValue),
                                                 CUInt(Int32.MaxValue), sizeOfImage)
                                results.Add(New ModuleRecord With {
                                    .BaseAddress = New IntPtr(baseAddr),
                                    .Size = capSize,
                                    .Name = modName,
                                    .FullPath = "",
                                    .IsManualMapped = True
                                })

                                AppUtils.DebugLog("Modules",
                                    $"Manual-mapped DLL '{modName}' at 0x{baseAddr:X} " &
                                    $"(SizeOfImage=0x{sizeOfImage:X})", debugAction)
                            End If
                        End If
                    End If
                End If

                addr = nextAddr
            Loop
        Catch ex As Exception
            AppUtils.DebugLog("Modules",
                $"WARNING: manual-map sweep failed for PID {pid}: {ex.GetType().Name}: {ex.Message}",
                debugAction)
        End Try

        Return results
    End Function

    Private Function TryReadExportNameFromRemote(hProc As IntPtr,
                                                 remoteBase As Long,
                                                 expDirRva As UInteger,
                                                 sizeOfImage As UInteger) As String
        Try
            Dim expDir(15) As Byte
            Dim n As Integer = 0
            If Not RpmMM(hProc,
                         New IntPtr(remoteBase + CLng(expDirRva)),
                         expDir, expDir.Length, n) OrElse n < 16 Then
                Return Nothing
            End If
            Dim nameRva As UInteger = BitConverter.ToUInt32(expDir, 12)
            If nameRva = 0UI OrElse CULng(nameRva) >= CULng(sizeOfImage) Then Return Nothing

            Dim nameBuf(255) As Byte
            If Not RpmMM(hProc,
                         New IntPtr(remoteBase + CLng(nameRva)),
                         nameBuf, nameBuf.Length, n) OrElse n < 1 Then
                Return Nothing
            End If

            Dim strLen As Integer = Array.IndexOf(nameBuf, CByte(0), 0, n)
            If strLen <= 0 Then Return Nothing
            For i As Integer = 0 To strLen - 1
                Dim b As Byte = nameBuf(i)
                If b < &H20 OrElse b > &H7E Then Return Nothing
            Next
            Return System.Text.Encoding.ASCII.GetString(nameBuf, 0, strLen)
        Catch
            Return Nothing
        End Try
    End Function

    ' ═══════════════════════════════════════════════════════════════════
    ' Shared "is this an OS / Microsoft runtime file" classifier used by
    ' every scanner that grades findings — anti-debug, sleep-obf, etc.
    ' Kept broad on purpose so signed Microsoft code that lives outside
    ' System32 (CLR, .NET runtime, Defender, packaged apps) doesn't get
    ' scored as if it were user-brought-in.
    ' ═══════════════════════════════════════════════════════════════════
    Public Function IsSystemPath(path As String) As Boolean
        If String.IsNullOrEmpty(path) Then Return False
        Dim lower = path.ToLowerInvariant()

        Dim winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).ToLowerInvariant()
        If Not String.IsNullOrEmpty(winDir) Then
            If lower.StartsWith(winDir & "\system32\", StringComparison.Ordinal) Then Return True
            If lower.StartsWith(winDir & "\syswow64\", StringComparison.Ordinal) Then Return True
            If lower.StartsWith(winDir & "\winsxs\", StringComparison.Ordinal) Then Return True
            If lower.StartsWith(winDir & "\microsoft.net\", StringComparison.Ordinal) Then Return True
            If lower.StartsWith(winDir & "\assembly\", StringComparison.Ordinal) Then Return True
        End If

        Dim pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).ToLowerInvariant()
        Dim pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86).ToLowerInvariant()
        For Each root In {pf, pf86}
            If String.IsNullOrEmpty(root) Then Continue For
            If lower.StartsWith(root & "\dotnet\", StringComparison.Ordinal) Then Return True
            If lower.StartsWith(root & "\common files\microsoft shared\", StringComparison.Ordinal) Then Return True
            If lower.StartsWith(root & "\windows defender\", StringComparison.Ordinal) Then Return True
            If lower.StartsWith(root & "\windowsapps\microsoft.", StringComparison.Ordinal) Then Return True
        Next

        Dim programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData).ToLowerInvariant()
        If Not String.IsNullOrEmpty(programData) Then
            If lower.StartsWith(programData & "\microsoft\windows defender\", StringComparison.Ordinal) Then Return True
        End If

        Return False
    End Function

    ' A module list already returned by Enumerate — does the target host
    ' any .NET runtime?  Any of these tells us JIT is likely responsible
    ' for anonymous RX regions, so we can suppress that noise.
    Public Function IsManagedProcess(modules As IEnumerable(Of ModuleRecord)) As Boolean
        If modules Is Nothing Then Return False
        For Each m In modules
            Dim n = If(m.Name, "").ToLowerInvariant()
            Select Case n
                Case "clr.dll", "coreclr.dll", "mscorwks.dll", "mscoreei.dll", "mscoree.dll"
                    Return True
            End Select
        Next
        Return False
    End Function

    ' Same shape as IsManagedProcess but for the OTHER families of JIT
    ' runtimes we see in the wild.  Any of these emits huge amounts of
    ' anonymous RX/RWX memory the same way the CLR does — every
    ' "unbacked private RWX" row on such a target is JIT noise unless
    ' positively classified otherwise.
    '
    ' Detection markers (grouped by family):
    '   * V8 / Chromium / Electron / Node.js — node.exe, libnode.dll,
    '     v8*.dll, libv8*.dll, libcef.dll, electron.dll, chrome*.dll,
    '     or any `.node` native addon (Discord voice etc. bundle those
    '     inside a plain Electron host).
    '   * Mono — mono*.dll, monosgen-*.dll (Unity, Xamarin, Godot
    '     Mono, Wine .NET shims).
    '   * Java HotSpot / OpenJDK — jvm.dll, libjvm.dll, jli.dll.
    '   * CPython — python*.dll (2.7 through 3.x).
    '   * Lua / LuaJIT — lua5*.dll, lua-*.dll, luajit*.dll.
    '   * SpiderMonkey (Firefox, Thunderbird) — mozglue.dll, xul.dll,
    '     mozjs*.dll.
    Public Function IsJitRuntimeProcess(modules As IEnumerable(Of ModuleRecord)) As Boolean
        If modules Is Nothing Then Return False
        For Each m In modules
            Dim n = If(m.Name, "").ToLowerInvariant()

            ' Exact-match well-known runtime images.
            Select Case n
                Case "node.exe", "libnode.dll",
                     "v8.dll", "v8_libbase.dll", "v8_libplatform.dll", "libv8.dll",
                     "libcef.dll", "electron.dll", "chrome_elf.dll", "chrome.dll",
                     "jvm.dll", "libjvm.dll", "jli.dll",
                     "mozglue.dll", "xul.dll"
                    Return True
            End Select

            ' Node.js native addon — pulls V8's JIT in whether or not
            ' node.exe / libnode.dll is the main image.
            If n.EndsWith(".node", StringComparison.Ordinal) Then Return True

            ' Prefix-matched runtimes (versioned filenames).  Kept as
            ' cheap StartsWith checks after the .dll-suffix guard so a
            ' bare "monitor.dll" style name can't false-match "mono*".
            If n.EndsWith(".dll", StringComparison.Ordinal) Then
                If n.StartsWith("mono", StringComparison.Ordinal) Then Return True         ' mono-2.0-*.dll, monosgen-*.dll, mono.dll
                If n.StartsWith("python", StringComparison.Ordinal) Then Return True       ' python27.dll, python310.dll, python3.dll
                If n.StartsWith("luajit", StringComparison.Ordinal) Then Return True       ' luajit.dll, luajit-5.1.dll
                If n.StartsWith("lua5", StringComparison.Ordinal) Then Return True         ' lua51.dll, lua5.1.dll, lua54.dll
                If n.StartsWith("lua-", StringComparison.Ordinal) Then Return True         ' lua-5.4.dll
                If n.StartsWith("mozjs", StringComparison.Ordinal) Then Return True        ' mozjs-*.dll (standalone SpiderMonkey)
            End If
        Next
        Return False
    End Function

End Module
