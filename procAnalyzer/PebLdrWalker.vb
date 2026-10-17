Option Strict Off
Option Infer On

Imports System.Runtime.InteropServices
Imports System.Text

' Walks PEB → Ldr → InLoadOrder/InMemoryOrder/InInitializationOrder module
' lists in the target and cross-checks against CreateToolhelp32Snapshot,
' which is the loader-owned view of the same data.  Modules present in
' one source but missing from another are flagged — the classic tell for
' rootkit / manual-mapper unlink tricks:
'
'   • Manual-mapped DLLs never enter any of the three PEB lists (they're
'     just RX private memory with a valid PE header).  They also don't
'     show in Toolhelp.  Those get picked up by the memory-region /
'     module-integrity scanners, not here.
'
'   • Classic "unlink from PEB.Ldr" rootkits remove the module from one
'     or more of the three lists, hoping tools only check the one they
'     don't cover.  Any list-inconsistency row here is worth attention.
'
'   • Toolhelp32 walks the loader's private state and can occasionally
'     see modules the PEB lists don't (transient LoadLibrary/FreeLibrary
'     racing the walk).  These normally reconcile on re-scan.
'
' Only x64 hosts and x64 targets are supported.  A WOW64 target's real
' Ldr sits behind PEB32, and we don't have a WOW64-safe reader in this
' build; the walker reports IsWow64 so the caller can surface a message.
Public Module PebLdrWalker

    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI
    Private Const PROCESS_VM_READ As UInteger = &H10UI
    Private Const ProcessBasicInformation As Integer = 0

    ' x64 layouts (stable since Vista; the fields we touch never move).
    Private Const PEB_ImageBaseAddress_x64 As Integer = &H10
    Private Const PEB_Ldr_x64 As Integer = &H18
    Private Const PEB_LDR_InLoadOrderModuleList_x64 As Integer = &H10
    Private Const PEB_LDR_InMemoryOrderModuleList_x64 As Integer = &H20
    Private Const PEB_LDR_InInitializationOrderModuleList_x64 As Integer = &H30

    ' LDR_DATA_TABLE_ENTRY offsets on x64
    Private Const LDR_InLoadOrderLinks As Integer = &H0
    Private Const LDR_InMemoryOrderLinks As Integer = &H10
    Private Const LDR_InInitOrderLinks As Integer = &H20
    Private Const LDR_DllBase As Integer = &H30
    Private Const LDR_EntryPoint As Integer = &H38
    Private Const LDR_SizeOfImage As Integer = &H40
    Private Const LDR_FullDllName As Integer = &H48
    Private Const LDR_BaseDllName As Integer = &H58

    ' 32-bit (WoW64) layouts.  All pointer fields halve to 4 bytes, so
    ' every offset past the first pointer differs from the x64 struct.
    Private Const PEB_ImageBaseAddress_x86 As Integer = &H8
    Private Const PEB_Ldr_x86 As Integer = &HC
    Private Const PEB_LDR_InLoadOrderModuleList_x86 As Integer = &HC
    Private Const PEB_LDR_InMemoryOrderModuleList_x86 As Integer = &H14
    Private Const PEB_LDR_InInitializationOrderModuleList_x86 As Integer = &H1C

    ' LDR_DATA_TABLE_ENTRY32 offsets
    Private Const LDR_InLoadOrderLinks_x86 As Integer = &H0        ' LIST_ENTRY32 = 8 bytes
    Private Const LDR_InMemoryOrderLinks_x86 As Integer = &H8
    Private Const LDR_InInitOrderLinks_x86 As Integer = &H10
    Private Const LDR_DllBase_x86 As Integer = &H18
    Private Const LDR_EntryPoint_x86 As Integer = &H1C
    Private Const LDR_SizeOfImage_x86 As Integer = &H20
    Private Const LDR_FullDllName_x86 As Integer = &H24            ' UNICODE_STRING32 = 8 bytes
    Private Const LDR_BaseDllName_x86 As Integer = &H2C

    ' PROCESSINFOCLASS.ProcessWow64Information — returns the 32-bit
    ' PEB VA as a native pointer.
    Private Const ProcessWow64Information As Integer = 26

    ' Safety cap — real processes rarely exceed 300 loaded modules; if
    ' the walk goes past this we're chasing a corrupted or hostile list.
    Private Const MaxListWalk As Integer = 4096

    <StructLayout(LayoutKind.Sequential)>
    Private Structure PROCESS_BASIC_INFO
        Public ExitStatus As IntPtr
        Public PebBaseAddress As IntPtr
        Public AffinityMask As IntPtr
        Public BasePriority As IntPtr
        Public UniqueProcessId As IntPtr
        Public InheritedFromUniqueProcessId As IntPtr
    End Structure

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
    Private Function IsWow64Process(hProc As IntPtr, ByRef wow64Process As Boolean) As Boolean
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

    ' psapi EnumProcessModulesEx works for packaged / AppContainer targets
    ' where Toolhelp32 refuses; we fall back to it when Toolhelp comes
    ' back empty.  GetModuleFileNameExW resolves each module's path.
    Private Const LIST_MODULES_ALL As UInteger = &H3UI

    <DllImport("psapi.dll", SetLastError:=True)>
    Private Function EnumProcessModulesEx(hProc As IntPtr, lphModule As IntPtr(), cb As UInteger, ByRef lpcbNeeded As UInteger, filterFlag As UInteger) As Boolean
    End Function

    <DllImport("psapi.dll", CharSet:=CharSet.Unicode, SetLastError:=True, EntryPoint:="GetModuleFileNameExW")>
    Private Function GetModuleFileNameExW(hProc As IntPtr, hModule As IntPtr, lpFilename As System.Text.StringBuilder, nSize As UInteger) As UInteger
    End Function

    <StructLayout(LayoutKind.Sequential)>
    Private Structure MODULEINFO
        Public lpBaseOfDll As IntPtr
        Public SizeOfImage As UInteger
        Public EntryPoint As IntPtr
    End Structure

    <DllImport("psapi.dll", SetLastError:=True)>
    Private Function GetModuleInformation(hProc As IntPtr, hModule As IntPtr, ByRef lpmodinfo As MODULEINFO, cb As UInteger) As Boolean
    End Function

    <DllImport("ntdll.dll")>
    Private Function NtQueryInformationProcess(hProc As IntPtr, infoClass As Integer, ByRef info As PROCESS_BASIC_INFO, infoLen As Integer, ByRef returnLen As Integer) As Integer
    End Function

    ' Ptr-shaped overload for ProcessWow64Information (returns the 32-bit PEB VA).
    <DllImport("ntdll.dll", EntryPoint:="NtQueryInformationProcess")>
    Private Function NtQueryInformationProcess_Ptr(hProc As IntPtr, infoClass As Integer, ByRef info As IntPtr, infoLen As Integer, ByRef returnLen As Integer) As Integer
    End Function

    Private Const INVALID_HANDLE_VALUE As Long = -1
    Private Const TH32CS_SNAPMODULE As UInteger = &H8UI
    Private Const TH32CS_SNAPMODULE32 As UInteger = &H10UI

    Public Class LdrEntry
        Public Property BaseAddress As ULong
        Public Property Size As UInteger
        Public Property EntryPoint As ULong
        Public Property BaseName As String = ""
        Public Property FullName As String = ""
        Public Property InLoadOrder As Boolean
        Public Property InMemoryOrder As Boolean
        Public Property InInitOrder As Boolean
        Public Property InToolhelp As Boolean
        ' Set on the module whose base equals PEB.ImageBaseAddress.
        ' The main EXE is legitimately absent from InInitializationOrder
        ' (that list only contains modules whose DllMain ran for
        ' DLL_PROCESS_ATTACH — the EXE has an entry point, not a DllMain).
        ' Callers exempt it from the "missing from InInit" check.
        Public Property IsMainExecutable As Boolean
    End Class

    Public Class Result
        Public Property Entries As New List(Of LdrEntry)
        Public Property ErrorMessage As String = ""
        Public Property IsWow64 As Boolean
        ' Per-source availability.  A source that failed (typically
        ' Toolhelp on a SYSTEM / PPL target when we're not elevated) is
        ' excluded from the Suspicious check so we don't flag every row
        ' as "missing from Toolhelp" when in reality we just couldn't
        ' query it.
        Public Property LoadOrderAvailable As Boolean = True
        Public Property MemoryOrderAvailable As Boolean = True
        Public Property InitOrderAvailable As Boolean = True
        Public Property ToolhelpAvailable As Boolean = True

        ' Suspicious = missing from at least one *available* source AND
        ' present in at least one other.  If only one source succeeded
        ' at all, we can't reason about missingness — nothing is flagged.
        '
        ' Exemption: the main EXE is expected to be absent from
        ' InInitializationOrder, so we skip that list when scoring it.
        Public Function IsSuspicious(e As LdrEntry) As Boolean
            Dim present As New List(Of Boolean)
            If LoadOrderAvailable Then present.Add(e.InLoadOrder)
            If MemoryOrderAvailable Then present.Add(e.InMemoryOrder)
            If InitOrderAvailable AndAlso Not e.IsMainExecutable Then present.Add(e.InInitOrder)
            If ToolhelpAvailable Then present.Add(e.InToolhelp)
            If present.Count < 2 Then Return False
            Return present.Any(Function(b) b) AndAlso present.Any(Function(b) Not b)
        End Function
    End Class

    Public Function Walk(pid As Integer,
                         Optional debugAction As Action(Of String) = Nothing,
                         Optional ct As Threading.CancellationToken = Nothing) As Result
        Dim r As New Result
        If pid <= 0 Then
            r.ErrorMessage = "Invalid PID."
            Return r
        End If

        Dim h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION Or PROCESS_VM_READ, False, CUInt(pid))
        If h = IntPtr.Zero Then
            r.ErrorMessage = $"OpenProcess Win32 error {Marshal.GetLastWin32Error()}"
            Return r
        End If

        Try
            Dim isWow As Boolean = False
            IsWow64Process(h, isWow)
            r.IsWow64 = isWow

            ' On a WoW64 target we have TWO loader states, both real:
            '   * PEB32 lists the 32-bit modules the target actually runs.
            '   * PEB (64-bit) lists the WoW64 subsystem thunks — wow64.dll,
            '     wow64cpu.dll, wow64win.dll, wow64base.dll, wow64con.dll,
            '     and the 64-bit ntdll — none of which are ever in PEB32.
            ' Toolhelp32 sees both bitnesses at once (SNAPMODULE +
            ' SNAPMODULE32), so if we only walked PEB32 the 64-bit
            ' WoW64 modules would look like "list-inconsistency" rows.
            ' Walk both and merge; a module present in either loader
            ' state's LoadOrder counts as InLoadOrder ✓, same for the
            ' other two lists.
            Dim byBase As New Dictionary(Of ULong, LdrEntry)()

            Dim loadOk As Boolean = False, memOk As Boolean = False, initOk As Boolean = False

            ' Native (64-bit) LDR walk always runs.
            Dim pebLdr64 = ResolvePebLdrHead(h, isWow:=False, err:=r)
            If pebLdr64 <> IntPtr.Zero Then
                loadOk = WalkOneLdrList(h, pebLdr64, isWow:=False, byBase:=byBase,
                    listOffsetInPebLdr:=PEB_LDR_InLoadOrderModuleList_x64,
                    linkOffsetInEntry:=LDR_InLoadOrderLinks,
                    mark:=Sub(ent) ent.InLoadOrder = True, err:=r) OrElse loadOk
                memOk = WalkOneLdrList(h, pebLdr64, isWow:=False, byBase:=byBase,
                    listOffsetInPebLdr:=PEB_LDR_InMemoryOrderModuleList_x64,
                    linkOffsetInEntry:=LDR_InMemoryOrderLinks,
                    mark:=Sub(ent) ent.InMemoryOrder = True, err:=r) OrElse memOk
                initOk = WalkOneLdrList(h, pebLdr64, isWow:=False, byBase:=byBase,
                    listOffsetInPebLdr:=PEB_LDR_InInitializationOrderModuleList_x64,
                    linkOffsetInEntry:=LDR_InInitOrderLinks,
                    mark:=Sub(ent) ent.InInitOrder = True, err:=r) OrElse initOk
            End If

            ' 32-bit LDR walk runs additionally on WoW64 targets.  The
            ' `err` result is shared across walks — clear it before the
            ' second pass so a benign "PEB32 not present on native
            ' targets" doesn't stomp an earlier real error, and don't
            ' short-circuit availability on the second failure either.
            If isWow Then
                Dim pebLdr32 = ResolvePebLdrHead(h, isWow:=True, err:=r)
                If pebLdr32 <> IntPtr.Zero Then
                    loadOk = WalkOneLdrList(h, pebLdr32, isWow:=True, byBase:=byBase,
                        listOffsetInPebLdr:=PEB_LDR_InLoadOrderModuleList_x86,
                        linkOffsetInEntry:=LDR_InLoadOrderLinks_x86,
                        mark:=Sub(ent) ent.InLoadOrder = True, err:=r) OrElse loadOk
                    memOk = WalkOneLdrList(h, pebLdr32, isWow:=True, byBase:=byBase,
                        listOffsetInPebLdr:=PEB_LDR_InMemoryOrderModuleList_x86,
                        linkOffsetInEntry:=LDR_InMemoryOrderLinks_x86,
                        mark:=Sub(ent) ent.InMemoryOrder = True, err:=r) OrElse memOk
                    initOk = WalkOneLdrList(h, pebLdr32, isWow:=True, byBase:=byBase,
                        listOffsetInPebLdr:=PEB_LDR_InInitializationOrderModuleList_x86,
                        linkOffsetInEntry:=LDR_InInitOrderLinks_x86,
                        mark:=Sub(ent) ent.InInitOrder = True, err:=r) OrElse initOk
                End If
            End If

            r.LoadOrderAvailable = loadOk
            r.MemoryOrderAvailable = memOk
            r.InitOrderAvailable = initOk

            r.ToolhelpAvailable = MergeExternalModules(h, pid, byBase)

            ' Tag the main executable so the suspicious-check can exempt
            ' its expected InInitOrder absence.  PEB.ImageBaseAddress is
            ' authoritative and doesn't depend on the InLoadOrder walk
            ' having reached the first entry.  On WoW64 the 32-bit PEB's
            ' ImageBaseAddress is what points at the 32-bit main EXE.
            Dim imageBase = ResolveImageBase(h, isWow)
            If imageBase <> 0UL Then
                Dim mainEnt As LdrEntry = Nothing
                If byBase.TryGetValue(imageBase, mainEnt) Then mainEnt.IsMainExecutable = True
            End If

            r.Entries = byBase.Values.OrderBy(Function(e) e.BaseAddress).ToList()

            Dim suspicious = r.Entries.Where(Function(e) r.IsSuspicious(e)).Count()
            Dim unavailable As New List(Of String)
            If Not r.LoadOrderAvailable Then unavailable.Add("InLoadOrder")
            If Not r.MemoryOrderAvailable Then unavailable.Add("InMemoryOrder")
            If Not r.InitOrderAvailable Then unavailable.Add("InInitOrder")
            If Not r.ToolhelpAvailable Then unavailable.Add("External")
            Dim unavailNote As String =
                If(unavailable.Count = 0, "", $", unavailable: {String.Join(",", unavailable)}")
            Dim cancelNote As String = If(ct.IsCancellationRequested, " [cancelled]", "")
            AppUtils.DebugLog("PebLdrWalk",
                $"complete [PID {pid}]{cancelNote}: {r.Entries.Count} module(s), " &
                $"{suspicious} list-inconsistency{unavailNote}",
                debugAction)
            Return r
        Catch ex As Exception
            r.ErrorMessage = $"Exception: {ex.Message}"
            Return r
        Finally
            CloseHandle(h)
        End Try
    End Function

    ' Resolves the PEB_LDR_DATA VA in the target.  On x64 this reads
    ' PEB.Ldr from the 64-bit PEB (Ldr offset 0x18, 8-byte pointer).
    ' On WoW64 targets, PEB32 is queried via ProcessWow64Information
    ' and Ldr sits at offset 0xC as a 4-byte pointer.
    Private Function ResolvePebLdrHead(h As IntPtr, isWow As Boolean, err As Result) As IntPtr
        If isWow Then
            Dim peb32 As IntPtr = IntPtr.Zero
            Dim retLen As Integer = 0
            Dim st = NtQueryInformationProcess_Ptr(h, ProcessWow64Information,
                                                    peb32, IntPtr.Size, retLen)
            If st < 0 OrElse peb32 = IntPtr.Zero Then
                If String.IsNullOrEmpty(err.ErrorMessage) Then
                    err.ErrorMessage = If(st < 0,
                        $"NtQueryInformationProcess(ProcessWow64Information) NTSTATUS 0x{st:X8}",
                        "PEB32 base is zero (protected process?)")
                End If
                Return IntPtr.Zero
            End If
            Return ReadPtr32(h, IntPtr.Add(peb32, PEB_Ldr_x86))
        Else
            Dim pbi As New PROCESS_BASIC_INFO()
            Dim retLen As Integer = 0
            Dim status = NtQueryInformationProcess(h, ProcessBasicInformation, pbi,
                                                   Marshal.SizeOf(Of PROCESS_BASIC_INFO)(), retLen)
            If status < 0 OrElse pbi.PebBaseAddress = IntPtr.Zero Then
                If String.IsNullOrEmpty(err.ErrorMessage) Then
                    err.ErrorMessage = $"NtQueryInformationProcess status 0x{status:X8}"
                End If
                Return IntPtr.Zero
            End If
            Return ReadPtr(h, IntPtr.Add(pbi.PebBaseAddress, PEB_Ldr_x64))
        End If
    End Function

    ' Walks a single LDR list (the caller picks which of the three by
    ' passing the right offset into PEB_LDR_DATA and the corresponding
    ' LIST_ENTRY offset inside LDR_DATA_TABLE_ENTRY).  Each entry gets
    ' upserted into byBase; the caller's `mark` delegate flips the
    ' per-list bit on the merged record.
    ' Returns True when the walk actually reached the LDR list.  A False
    ' return means the source is unavailable for this target and callers
    ' should NOT treat "no entries came from this walker" as evidence
    ' that any given module was unlinked.
    Private Function WalkOneLdrList(h As IntPtr, pebLdr As IntPtr, isWow As Boolean,
                                byBase As Dictionary(Of ULong, LdrEntry),
                                listOffsetInPebLdr As Integer,
                                linkOffsetInEntry As Integer,
                                mark As Action(Of LdrEntry),
                                err As Result) As Boolean
        If pebLdr = IntPtr.Zero Then Return False

        ' Bitness-specific LDR_DATA_TABLE_ENTRY offsets and pointer
        ' widths.  The two size fields (SizeOfImage, list Flink) sit
        ' at the same width in both layouts (ULONG and PVOID
        ' respectively), so the only per-bit knob we need beyond the
        ' offsets is the pointer read.
        Dim dllBaseOff As Integer = If(isWow, LDR_DllBase_x86, LDR_DllBase)
        Dim entryPointOff As Integer = If(isWow, LDR_EntryPoint_x86, LDR_EntryPoint)
        Dim sizeOff As Integer = If(isWow, LDR_SizeOfImage_x86, LDR_SizeOfImage)
        Dim fullNameOff As Integer = If(isWow, LDR_FullDllName_x86, LDR_FullDllName)
        Dim baseNameOff As Integer = If(isWow, LDR_BaseDllName_x86, LDR_BaseDllName)

        ' The head LIST_ENTRY sits inside PEB_LDR_DATA.  Flink initially
        ' points to the first module entry; the entry list is a circular
        ' doubly-linked list, so we stop when we come back to head.
        Dim listHead As IntPtr = IntPtr.Add(pebLdr, listOffsetInPebLdr)
        Dim first = ReadPtrN(h, listHead, isWow)
        ' A legitimately empty LDR list has Flink pointing back at the
        ' head itself; a zero Flink only happens when the RPM read fails
        ' (ReadPtrN can't distinguish a read error from a literal-zero
        ' pointer). Treat the zero case as "unavailable" so the suspicious-
        ' check doesn't flag every Toolhelp-visible module as "unlinked
        ' from the PEB lists" on PPL / partially-readable targets where
        ' only the LDR struct itself is reachable.
        If first = IntPtr.Zero Then
            If String.IsNullOrEmpty(err.ErrorMessage) Then
                err.ErrorMessage = $"LDR list head Flink unreadable (err {Marshal.GetLastWin32Error()})"
            End If
            Return False
        End If
        Dim cursor = first
        Dim safety = 0

        Do While cursor <> IntPtr.Zero AndAlso cursor <> listHead
            safety += 1
            If safety > MaxListWalk Then
                If String.IsNullOrEmpty(err.ErrorMessage) Then
                    err.ErrorMessage = "LDR list walk exceeded safety cap — list may be corrupted."
                End If
                Exit Do
            End If

            ' cursor points at the LIST_ENTRY field embedded inside the
            ' LDR_DATA_TABLE_ENTRY struct; back up to the struct base.
            Dim ldrEntryAddr As IntPtr = IntPtr.Subtract(cursor, linkOffsetInEntry)
            Dim dllBase = ReadPtrN(h, IntPtr.Add(ldrEntryAddr, dllBaseOff), isWow)
            Dim entryPoint = ReadPtrN(h, IntPtr.Add(ldrEntryAddr, entryPointOff), isWow)
            Dim size = ReadUInt32(h, IntPtr.Add(ldrEntryAddr, sizeOff))
            Dim fullName = ReadUnicodeString(h, IntPtr.Add(ldrEntryAddr, fullNameOff), isWow)
            Dim baseName = ReadUnicodeString(h, IntPtr.Add(ldrEntryAddr, baseNameOff), isWow)

            Dim baseAddr = CULng(dllBase.ToInt64())
            If baseAddr <> 0UL Then
                Dim ent As LdrEntry = Nothing
                If Not byBase.TryGetValue(baseAddr, ent) Then
                    ent = New LdrEntry With {
                        .BaseAddress = baseAddr,
                        .Size = size,
                        .EntryPoint = CULng(entryPoint.ToInt64()),
                        .BaseName = baseName,
                        .FullName = fullName
                    }
                    byBase(baseAddr) = ent
                Else
                    ' Later walkers may fill in fields the first walker
                    ' saw as blank (unusual, but harmless).
                    If ent.Size = 0 Then ent.Size = size
                    If ent.EntryPoint = 0 Then ent.EntryPoint = CULng(entryPoint.ToInt64())
                    If String.IsNullOrEmpty(ent.BaseName) Then ent.BaseName = baseName
                    If String.IsNullOrEmpty(ent.FullName) Then ent.FullName = fullName
                End If
                mark(ent)
            End If

            cursor = ReadPtrN(h, cursor, isWow)   ' Flink of the current LIST_ENTRY
        Loop
        Return True
    End Function

    ' External module enumeration — Toolhelp32 first, then psapi
    ' (EnumProcessModulesEx) as a fallback.  Toolhelp fails on some
    ' packaged / AppContainer / protected targets even from an elevated
    ' + SeDebug caller; psapi typically still works there because it
    ' walks the loader tables through the already-opened process handle
    ' rather than doing its own snapshot ioctl.
    Private Function MergeExternalModules(hProc As IntPtr, pid As Integer, byBase As Dictionary(Of ULong, LdrEntry)) As Boolean
        If TryMergeToolhelp(pid, byBase) Then Return True
        Return TryMergePsapi(hProc, byBase)
    End Function

    Private Function TryMergeToolhelp(pid As Integer, byBase As Dictionary(Of ULong, LdrEntry)) As Boolean
        Dim snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE Or TH32CS_SNAPMODULE32, CUInt(pid))
        If snap = New IntPtr(INVALID_HANDLE_VALUE) Then Return False
        Try
            Dim modEnt As New MODULEENTRY32W()
            modEnt.dwSize = CUInt(Marshal.SizeOf(Of MODULEENTRY32W)())
            If Not Module32FirstW(snap, modEnt) Then Return False
            Dim any = False
            Do
                Dim baseAddr = CULng(modEnt.modBaseAddr.ToInt64())
                If baseAddr = 0UL Then Continue Do
                MergeOne(byBase, baseAddr, modEnt.modBaseSize, modEnt.szModule, modEnt.szExePath)
                any = True
            Loop While Module32NextW(snap, modEnt)
            Return any
        Finally
            CloseHandle(snap)
        End Try
    End Function

    Private Function TryMergePsapi(hProc As IntPtr, byBase As Dictionary(Of ULong, LdrEntry)) As Boolean
        Dim needed As UInteger = 0UI
        ' First call gets the required buffer size.  We pass a 1-slot
        ' throwaway array because passing Nothing/IntPtr.Zero would
        ' need a second P/Invoke overload; the wasted 8 bytes are fine.
        Dim probe(0) As IntPtr
        If Not EnumProcessModulesEx(hProc, probe, CUInt(IntPtr.Size), needed, LIST_MODULES_ALL) Then
            ' First call frequently "fails" with ERROR_PARTIAL_COPY but
            ' still fills in `needed` correctly — trust the reported
            ' size if it's non-zero.
            If needed = 0UI Then Return False
        End If
        If needed = 0UI Then Return False

        Dim count As Integer = CInt(needed) \ IntPtr.Size
        Dim mods(count - 1) As IntPtr
        If Not EnumProcessModulesEx(hProc, mods, needed, needed, LIST_MODULES_ALL) Then Return False

        Dim any = False
        For i = 0 To count - 1
            Dim hMod = mods(i)
            If hMod = IntPtr.Zero Then Continue For
            Dim mi As New MODULEINFO()
            If Not GetModuleInformation(hProc, hMod, mi, CUInt(Marshal.SizeOf(Of MODULEINFO)())) Then Continue For
            Dim baseAddr = CULng(mi.lpBaseOfDll.ToInt64())
            If baseAddr = 0UL Then Continue For
            Dim sb As New Text.StringBuilder(1024)
            Dim n = GetModuleFileNameExW(hProc, hMod, sb, CUInt(sb.Capacity))
            Dim fullPath = If(n > 0UI, sb.ToString(), "")
            Dim baseName = If(String.IsNullOrEmpty(fullPath), "", IO.Path.GetFileName(fullPath))
            MergeOne(byBase, baseAddr, mi.SizeOfImage, baseName, fullPath)
            any = True
        Next
        Return any
    End Function

    Private Sub MergeOne(byBase As Dictionary(Of ULong, LdrEntry), baseAddr As ULong, size As UInteger, baseName As String, fullPath As String)
        Dim ent As LdrEntry = Nothing
        If Not byBase.TryGetValue(baseAddr, ent) Then
            ent = New LdrEntry With {
                .BaseAddress = baseAddr,
                .Size = size,
                .BaseName = baseName,
                .FullName = fullPath
            }
            byBase(baseAddr) = ent
        Else
            If String.IsNullOrEmpty(ent.BaseName) Then ent.BaseName = baseName
            If String.IsNullOrEmpty(ent.FullName) Then ent.FullName = fullPath
            If ent.Size = 0 Then ent.Size = size
        End If
        ent.InToolhelp = True
    End Sub

    Private Function ResolveImageBase(hProc As IntPtr, isWow As Boolean) As ULong
        If isWow Then
            Dim peb32 As IntPtr = IntPtr.Zero
            Dim retLen As Integer = 0
            Dim st = NtQueryInformationProcess_Ptr(hProc, ProcessWow64Information,
                                                    peb32, IntPtr.Size, retLen)
            If st < 0 OrElse peb32 = IntPtr.Zero Then Return 0UL
            Dim p = ReadPtr32(hProc, IntPtr.Add(peb32, PEB_ImageBaseAddress_x86))
            Return CULng(p.ToInt64())
        Else
            Dim pbi As New PROCESS_BASIC_INFO()
            Dim retLen As Integer = 0
            Dim status = NtQueryInformationProcess(hProc, ProcessBasicInformation, pbi,
                                                   Marshal.SizeOf(Of PROCESS_BASIC_INFO)(), retLen)
            If status < 0 OrElse pbi.PebBaseAddress = IntPtr.Zero Then Return 0UL
            Dim p = ReadPtr(hProc, IntPtr.Add(pbi.PebBaseAddress, PEB_ImageBaseAddress_x64))
            Return CULng(p.ToInt64())
        End If
    End Function

    ' Native 8-byte pointer read (x64 PEB / LDR).
    Private Function ReadPtr(h As IntPtr, addr As IntPtr) As IntPtr
        Dim buf(7) As Byte
        Dim got As IntPtr = IntPtr.Zero
        If Not ReadProcessMemory(h, addr, buf, New IntPtr(8), got) OrElse got.ToInt32() < 8 Then
            Return IntPtr.Zero
        End If
        Return New IntPtr(BitConverter.ToInt64(buf, 0))
    End Function

    ' 32-bit pointer read (WoW64 PEB32 / LDR32).  Zero-extended into a
    ' native IntPtr so downstream ReadProcessMemory calls treat it as a
    ' normal VA.
    Private Function ReadPtr32(h As IntPtr, addr As IntPtr) As IntPtr
        Dim buf(3) As Byte
        Dim got As IntPtr = IntPtr.Zero
        If Not ReadProcessMemory(h, addr, buf, New IntPtr(4), got) OrElse got.ToInt32() < 4 Then
            Return IntPtr.Zero
        End If
        Return New IntPtr(CLng(BitConverter.ToUInt32(buf, 0)))
    End Function

    ' Bitness-selecting pointer read used by the shared LDR walker.
    Private Function ReadPtrN(h As IntPtr, addr As IntPtr, isWow As Boolean) As IntPtr
        Return If(isWow, ReadPtr32(h, addr), ReadPtr(h, addr))
    End Function

    Private Function ReadUInt32(h As IntPtr, addr As IntPtr) As UInteger
        Dim buf(3) As Byte
        Dim got As IntPtr = IntPtr.Zero
        If Not ReadProcessMemory(h, addr, buf, New IntPtr(4), got) OrElse got.ToInt32() < 4 Then Return 0UI
        Return BitConverter.ToUInt32(buf, 0)
    End Function

    ' Reads a UNICODE_STRING at `addr`.
    '   x64: Length:2, MaximumLength:2, pad:4, Buffer:8   (16 bytes total)
    '   x86: Length:2, MaximumLength:2, Buffer:4          ( 8 bytes total)
    ' Then dereferences Buffer for Length bytes and decodes as UTF-16.
    Private Function ReadUnicodeString(h As IntPtr, addr As IntPtr, isWow As Boolean) As String
        Dim hdrLen As Integer = If(isWow, 8, 16)
        Dim hdr(hdrLen - 1) As Byte
        Dim got As IntPtr = IntPtr.Zero
        If Not ReadProcessMemory(h, addr, hdr, New IntPtr(hdrLen), got) OrElse got.ToInt32() < hdrLen Then Return ""
        Dim length As UShort = BitConverter.ToUInt16(hdr, 0)
        Dim buffer As IntPtr =
            If(isWow,
               New IntPtr(CLng(BitConverter.ToUInt32(hdr, 4))),
               New IntPtr(BitConverter.ToInt64(hdr, 8)))
        If length = 0 OrElse buffer = IntPtr.Zero Then Return ""
        If length > 32768US Then length = 32768US    ' sanity cap
        Dim strBuf(length - 1) As Byte
        If Not ReadProcessMemory(h, buffer, strBuf, New IntPtr(length), got) OrElse got.ToInt32() < length Then Return ""
        Return Encoding.Unicode.GetString(strBuf, 0, length)
    End Function

End Module
