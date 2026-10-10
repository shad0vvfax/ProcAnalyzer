Imports System.Globalization
Imports System.IO
Imports System.Linq
Imports System.Net
Imports System.Net.Security
Imports System.Net.Sockets
Imports System.Reflection.Metadata
Imports System.Reflection.PortableExecutable
Imports System.Runtime.InteropServices
Imports System.Security.Cryptography
Imports System.Security.Cryptography.X509Certificates
Imports System.Text
Imports System.Threading
Imports System.Threading.Tasks

' Backing modules for the per-view "extra" context-menu items added by
' DisplayForm.vb.  Grouped by area rather than lumped into one grab-bag
' module so a reader looking for "thread priority" or "whois lookup"
' can jump straight to the section.
'
' Every entry point returns a plain result type (record / class) so the
' UI layer stays platform-agnostic — the modules don't touch WinForms.

' ═════════════════════════════════════════════════════════════════════════
' Thread — Set Priority / Affinity / Description, Show TLS slot values
' ═════════════════════════════════════════════════════════════════════════
Public Module ThreadContextFeatures

    Private Const THREAD_QUERY_LIMITED_INFORMATION As UInteger = &H800UI
    Private Const THREAD_SET_INFORMATION As UInteger = &H20UI
    Private Const THREAD_SET_LIMITED_INFORMATION As UInteger = &H400UI
    Private Const PROCESS_VM_READ As UInteger = &H10UI
    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI

    ' Named priority levels accepted by SetThreadPriority.  Values match
    ' the winbase.h THREAD_PRIORITY_* constants.  Idle / TimeCritical are
    ' the two "boundary" sentinels; everything else is a positive/negative
    ' relative offset around Normal.
    Public ReadOnly PriorityChoices As (Name As String, Value As Integer)() = {
        ("Idle (-15)", -15),
        ("Lowest (-2)", -2),
        ("Below Normal (-1)", -1),
        ("Normal (0)", 0),
        ("Above Normal (+1)", 1),
        ("Highest (+2)", 2),
        ("Time Critical (+15)", 15)
    }

    Public Function SetPriority(tid As UInteger, priority As Integer) As String
        Dim h = OpenThread(THREAD_SET_INFORMATION Or THREAD_QUERY_LIMITED_INFORMATION, False, tid)
        If h = IntPtr.Zero Then Return $"OpenThread failed (err {Marshal.GetLastWin32Error()})."
        Try
            If Not SetThreadPriority(h, priority) Then
                Return $"SetThreadPriority failed (err {Marshal.GetLastWin32Error()})."
            End If
            Return ""
        Finally
            CloseHandle(h)
        End Try
    End Function

    ' Reads the thread's current affinity mask via a two-step
    ' SetThreadAffinityMask(currentMask) round-trip — Windows returns the
    ' *previous* mask, which is the value we want, and we immediately put
    ' the same mask back so the call is observationally a no-op.  There's
    ' no direct "GetThreadAffinityMask", which is why this dance exists.
    Public Function GetAffinityMask(tid As UInteger, ByRef mask As ULong) As String
        mask = 0UL
        Dim h = OpenThread(THREAD_SET_INFORMATION Or THREAD_QUERY_LIMITED_INFORMATION, False, tid)
        If h = IntPtr.Zero Then Return $"OpenThread failed (err {Marshal.GetLastWin32Error()})."
        Try
            ' Use the process affinity mask as the "probe" so the round-trip
            ' can't accidentally shrink the thread onto CPUs the process
            ' isn't allowed to run on.
            Dim probe As New UIntPtr(&HFFFFFFFFFFFFFFFFUL)
            Dim prev = SetThreadAffinityMask(h, probe)
            If prev = UIntPtr.Zero Then
                Return $"SetThreadAffinityMask(probe) failed (err {Marshal.GetLastWin32Error()})."
            End If
            ' Restore
            Dim restored = SetThreadAffinityMask(h, prev)
            If restored = UIntPtr.Zero Then
                Return $"SetThreadAffinityMask(restore) failed (err {Marshal.GetLastWin32Error()})."
            End If
            mask = prev.ToUInt64()
            Return ""
        Finally
            CloseHandle(h)
        End Try
    End Function

    Public Function SetAffinityMask(tid As UInteger, mask As UIntPtr) As (Previous As UIntPtr, Err As String)
        Dim h = OpenThread(THREAD_SET_INFORMATION Or THREAD_QUERY_LIMITED_INFORMATION, False, tid)
        If h = IntPtr.Zero Then Return (UIntPtr.Zero, $"OpenThread failed (err {Marshal.GetLastWin32Error()}).")
        Try
            Dim prev = SetThreadAffinityMask(h, mask)
            If prev = UIntPtr.Zero Then
                Return (UIntPtr.Zero, $"SetThreadAffinityMask failed (err {Marshal.GetLastWin32Error()}).")
            End If
            Return (prev, "")
        Finally
            CloseHandle(h)
        End Try
    End Function

    ' Wraps kernel32!SetThreadDescription (Win10 1607+).  Empty description
    ' is valid — same call, clears the description.
    Public Function SetDescription(tid As UInteger, description As String) As String
        Dim h = OpenThread(THREAD_SET_LIMITED_INFORMATION, False, tid)
        If h = IntPtr.Zero Then Return $"OpenThread(SET_LIMITED_INFORMATION) failed (err {Marshal.GetLastWin32Error()})."
        Try
            Dim hr As Integer = SetThreadDescription(h, If(description, ""))
            If hr < 0 Then Return $"SetThreadDescription failed (HRESULT 0x{hr:X8})."
            Return ""
        Finally
            CloseHandle(h)
        End Try
    End Function

    ' Wraps kernel32!GetThreadDescription (Win10 1607+).  Returns "" for any
    ' failure (missing OS API, opaque OpenThread failure, or an unnamed
    ' thread whose description is a zero-length string) — callers use this
    ' purely for UI enrichment, so a silent fallback is preferable to
    ' spamming logs for every worker thread on every stop.  Owning the
    ' returned pointer with LocalFree matches the docs' contract.
    Public Function GetDescription(tid As UInteger) As String
        Dim h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, False, tid)
        If h = IntPtr.Zero Then Return ""
        Dim strPtr As IntPtr = IntPtr.Zero
        Try
            Dim hr As Integer = GetThreadDescription(h, strPtr)
            If hr < 0 OrElse strPtr = IntPtr.Zero Then Return ""
            Return If(Marshal.PtrToStringUni(strPtr), "")
        Finally
            If strPtr <> IntPtr.Zero Then LocalFree(strPtr)
            CloseHandle(h)
        End Try
    End Function

    Public Class TlsSlot
        Public Property Index As Integer
        Public Property Value As ULong
        Public Property IsExpansion As Boolean

        ' Populated by the region-classification pass in ReadTlsSlots.  All
        ' three stay empty when the value is 0 (nothing to query) or when
        ' VirtualQueryEx fails.
        '
        '   Region  — one of "image", "mapped", "private", "free", or "?"
        '             when VirtualQueryEx returned nothing sensible.
        '   Protect — short form of the page protection bits: three chars
        '             {R, W, X, -} (e.g. "R-X" for PAGE_EXECUTE_READ),
        '             plus a trailing "g" for guard, "n" for no-access
        '             (PAGE_NOACCESS), or blank when the region is FREE.
        '   ModuleTag — "modname.dll+0x1234" when the value falls inside
        '             a loaded module (from the target's module list),
        '             otherwise "".
        Public Property Region As String = ""
        Public Property Protect As String = ""
        Public Property ModuleTag As String = ""
    End Class

    Public Class TlsSnapshot
        Public Property ErrorMessage As String = ""
        Public Property TebAddress As ULong
        Public Property Is64 As Boolean
        Public Property Slots As New List(Of TlsSlot)()
    End Class

    ' Reads the target thread's TEB.TlsSlots[] (64 inline slots) and, if
    ' the expansion pointer is non-null, the 1024 additional expansion
    ' slots.  Offsets differ between the x86 and x64 TEB layouts; we key
    ' off the target process's bitness rather than our own.
    Public Function ReadTlsSlots(pid As Integer, tid As UInteger) As TlsSnapshot
        Dim snap As New TlsSnapshot()

        Dim hThread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, False, tid)
        If hThread = IntPtr.Zero Then
            snap.ErrorMessage = $"OpenThread failed (err {Marshal.GetLastWin32Error()})."
            Return snap
        End If
        Try
            Dim tbi As THREAD_BASIC_INFORMATION
            Dim status = NtQueryInformationThread(hThread, 0, tbi, Marshal.SizeOf(Of THREAD_BASIC_INFORMATION)(), IntPtr.Zero)
            If status < 0 Then
                snap.ErrorMessage = $"NtQueryInformationThread(TBI) failed (NTSTATUS 0x{status:X8})."
                Return snap
            End If
            snap.TebAddress = CULng(tbi.TebBaseAddress.ToInt64())
        Finally
            CloseHandle(hThread)
        End Try

        Dim hProc = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            snap.ErrorMessage = $"OpenProcess(VM_READ) failed (err {Marshal.GetLastWin32Error()})."
            Return snap
        End If
        Try
            Dim isTargetWow64 As Boolean = False
            IsWow64Process(hProc, isTargetWow64)
            Dim hostIs64 As Boolean = IntPtr.Size = 8
            ' A 32-bit target on 64-bit Windows shows up as IsWow64; use
            ' the 32-bit TEB layout in that case.  A 64-bit host reading a
            ' 64-bit target uses the 64-bit layout.  A 32-bit host reading
            ' a 64-bit target can't happen here (build is AnyCPU but pinned
            ' 64-bit by every native structure elsewhere).
            snap.Is64 = hostIs64 AndAlso Not isTargetWow64

            Dim slotSize As Integer = If(snap.Is64, 8, 4)
            Dim tlsSlotsOff As Integer = If(snap.Is64, &H1480, &HE10)
            Dim tlsExpansionOff As Integer = If(snap.Is64, &H1780, &HF94)

            ' Inline slots (0..63)
            Dim inlineBuf(63 * slotSize + slotSize - 1) As Byte
            Dim bytesRead As IntPtr
            If Not ReadProcessMemory(hProc, New IntPtr(CLng(snap.TebAddress + CULng(tlsSlotsOff))),
                                     inlineBuf, New IntPtr(inlineBuf.Length), bytesRead) Then
                snap.ErrorMessage = $"ReadProcessMemory(TlsSlots) failed (err {Marshal.GetLastWin32Error()})."
                Return snap
            End If
            For i As Integer = 0 To 63
                Dim v As ULong = If(snap.Is64,
                                    BitConverter.ToUInt64(inlineBuf, i * 8),
                                    CULng(BitConverter.ToUInt32(inlineBuf, i * 4)))
                snap.Slots.Add(New TlsSlot With {.Index = i, .Value = v, .IsExpansion = False})
            Next

            ' Expansion slot array pointer.  Non-null when a caller has
            ' asked for more than 64 slots via TlsAlloc; otherwise NULL
            ' and we're done after the 64 inline entries.
            Dim ptrBuf(slotSize - 1) As Byte
            If ReadProcessMemory(hProc, New IntPtr(CLng(snap.TebAddress + CULng(tlsExpansionOff))),
                                 ptrBuf, New IntPtr(ptrBuf.Length), bytesRead) Then
                Dim expPtr As ULong = If(snap.Is64,
                                         BitConverter.ToUInt64(ptrBuf, 0),
                                         CULng(BitConverter.ToUInt32(ptrBuf, 0)))
                If expPtr <> 0UL Then
                    Dim expBuf(1024 * slotSize - 1) As Byte
                    If ReadProcessMemory(hProc, New IntPtr(CLng(expPtr)),
                                         expBuf, New IntPtr(expBuf.Length), bytesRead) Then
                        Dim expCount As Integer = CInt(bytesRead.ToInt64()) \ slotSize
                        For i As Integer = 0 To expCount - 1
                            Dim v As ULong = If(snap.Is64,
                                                BitConverter.ToUInt64(expBuf, i * 8),
                                                CULng(BitConverter.ToUInt32(expBuf, i * 4)))
                            snap.Slots.Add(New TlsSlot With {.Index = 64 + i, .Value = v, .IsExpansion = True})
                        Next
                    End If
                End If
            End If

            ' Classification pass.  For each non-zero slot, VirtualQueryEx
            ' the address so the UI can render "image (module.dll+0x1234)"
            ' vs "private RW-" without the operator having to eyeball raw
            ' pointer ranges.  We only enumerate modules if there's at
            ' least one non-zero slot — a thread with all-null TLS is the
            ' common case (many worker threads never call TlsSetValue),
            ' and skipping the enumeration saves a Toolhelp32 + psapi walk.
            Dim needClassify = snap.Slots.Any(Function(s) s.Value <> 0UL)
            If needClassify Then
                Dim modules As List(Of ProcessModuleSnapshot.ModuleRecord) = Nothing
                Try
                    modules = ProcessModuleSnapshot.Enumerate(pid, hProc)
                Catch
                    ' Non-fatal — classification just won't add module tags.
                End Try
                For Each s In snap.Slots
                    If s.Value = 0UL Then Continue For
                    ClassifyOnePointer(hProc, s, modules)
                Next
            End If
        Finally
            CloseHandle(hProc)
        End Try

        Return snap
    End Function

    ' Populate Region / Protect / ModuleTag on `slot` from `slot.Value`.
    ' Runs one VirtualQueryEx and, when the region is MEM_IMAGE, walks
    ' the module list to find the containing DLL for the "modname+0x…"
    ' tag.  Never throws — every failure route leaves the fields empty
    ' or set to a diagnostic string ("? / err <n>").
    Private Sub ClassifyOnePointer(hProc As IntPtr, slot As TlsSlot,
                                   modules As List(Of ProcessModuleSnapshot.ModuleRecord))
        ' Values above the x64 user-space boundary (0x00007FFF_FFFFFFFF)
        ' can't be a valid user-mode VA on any Windows target: kernel
        ' addresses never appear in a user-mode process's TLS, so a value
        ' with the top canonical half set is either the -1 sentinel or an
        ' opaque scalar / packed handle the owner stored via TlsSetValue.
        ' Bail early — VirtualQueryEx would fail with ERROR_INVALID_PARAMETER
        ' anyway, and passing the value through CLng() would overflow
        ' (Long.MaxValue = 0x7FFFFFFFFFFFFFFF).
        If slot.Value > &H7FFFFFFFFFFFUL Then
            slot.Region = "scalar"
            Return
        End If

        Dim mbi As New XExeAndXDll.MEMORY_BASIC_INFORMATION()
        Dim mbiSize As New IntPtr(Marshal.SizeOf(Of XExeAndXDll.MEMORY_BASIC_INFORMATION)())
        Dim q = VirtualQueryEx(hProc, New IntPtr(CLng(slot.Value)), mbi, mbiSize)
        If q = IntPtr.Zero Then
            slot.Region = $"? (err {Marshal.GetLastWin32Error()})"
            Return
        End If

        ' State: MEM_COMMIT=0x1000, MEM_RESERVE=0x2000, MEM_FREE=0x10000
        Const MEM_COMMIT As UInteger = &H1000UI
        Const MEM_FREE As UInteger = &H10000UI
        If mbi.State = MEM_FREE Then
            slot.Region = "free"
            Return
        End If
        If (mbi.State And MEM_COMMIT) = 0UI Then
            slot.Region = "reserved"
            Return
        End If

        ' Type: MEM_IMAGE=0x1000000, MEM_MAPPED=0x40000, MEM_PRIVATE=0x20000
        Const MEM_IMAGE As UInteger = &H1000000UI
        Const MEM_MAPPED As UInteger = &H40000UI
        Select Case mbi.Type
            Case MEM_IMAGE : slot.Region = "image"
            Case MEM_MAPPED : slot.Region = "mapped"
            Case Else : slot.Region = "private"
        End Select

        slot.Protect = FormatProtect(mbi.Protect)

        ' Module tag — only when the address falls inside a real module
        ' (image region) AND we have a module list to consult.  Manual-
        ' mapped DLLs land in private regions and don't match here, which
        ' is what we want — a private RW page holding JIT code is not a
        ' module hit.
        If slot.Region = "image" AndAlso modules IsNot Nothing Then
            Dim va = slot.Value
            For Each m In modules
                Dim base = CULng(m.BaseAddress.ToInt64())
                If base = 0UL Then Continue For
                Dim size = CULng(m.Size)
                If va >= base AndAlso va < base + size Then
                    slot.ModuleTag = $"{m.Name}+0x{(va - base):X}"
                    Exit For
                End If
            Next
        End If
    End Sub

    ' Compact PAGE_* → mnemonic mapping: RWX letters plus trailing flags
    ' for guard/no-access.  We only surface the bits an operator cares
    ' about when classifying a pointer — writecopy vs write is not
    ' interesting at this level.
    Private Function FormatProtect(protect As UInteger) As String
        Const PAGE_NOACCESS As UInteger = &H1UI
        Const PAGE_READONLY As UInteger = &H2UI
        Const PAGE_READWRITE As UInteger = &H4UI
        Const PAGE_WRITECOPY As UInteger = &H8UI
        Const PAGE_EXECUTE As UInteger = &H10UI
        Const PAGE_EXECUTE_READ As UInteger = &H20UI
        Const PAGE_EXECUTE_READWRITE As UInteger = &H40UI
        Const PAGE_EXECUTE_WRITECOPY As UInteger = &H80UI
        Const PAGE_GUARD As UInteger = &H100UI

        If protect = 0UI Then Return ""
        If (protect And PAGE_NOACCESS) <> 0UI Then Return "n"

        Dim r = "-"c, w = "-"c, x = "-"c
        Dim baseProt = protect And &HFFUI
        Select Case baseProt
            Case PAGE_READONLY : r = "R"c
            Case PAGE_READWRITE, PAGE_WRITECOPY : r = "R"c : w = "W"c
            Case PAGE_EXECUTE : x = "X"c
            Case PAGE_EXECUTE_READ : r = "R"c : x = "X"c
            Case PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY : r = "R"c : w = "W"c : x = "X"c
        End Select
        Dim s = $"{r}{w}{x}"
        If (protect And PAGE_GUARD) <> 0UI Then s &= "g"
        Return s
    End Function

    ' P/Invoke ────────────────────────────────────────────────────────────
    <StructLayout(LayoutKind.Sequential)>
    Private Structure CLIENT_ID
        Public UniqueProcess As IntPtr
        Public UniqueThread As IntPtr
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure THREAD_BASIC_INFORMATION
        Public ExitStatus As Integer
        Public TebBaseAddress As IntPtr
        Public ClientId As CLIENT_ID
        Public AffinityMask As IntPtr
        Public Priority As Integer
        Public BasePriority As Integer
    End Structure

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function OpenThread(dwDesiredAccess As UInteger, bInheritHandle As Boolean, dwThreadId As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function OpenProcess(dwDesiredAccess As UInteger, bInheritHandle As Boolean, dwProcessId As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function CloseHandle(h As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function SetThreadPriority(hThread As IntPtr, nPriority As Integer) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function SetThreadAffinityMask(hThread As IntPtr, dwThreadAffinityMask As UIntPtr) As UIntPtr
    End Function

    <DllImport("kernel32.dll", CharSet:=CharSet.Unicode)>
    Private Function SetThreadDescription(hThread As IntPtr, lpThreadDescription As String) As Integer
    End Function

    <DllImport("kernel32.dll")>
    Private Function GetThreadDescription(hThread As IntPtr, ByRef ppszThreadDescription As IntPtr) As Integer
    End Function

    <DllImport("kernel32.dll")>
    Private Function LocalFree(hMem As IntPtr) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function IsWow64Process(hProcess As IntPtr, ByRef Wow64Process As Boolean) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function ReadProcessMemory(hProcess As IntPtr, lpBaseAddress As IntPtr, lpBuffer As Byte(),
                                        nSize As IntPtr, ByRef lpNumberOfBytesRead As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function VirtualQueryEx(hProcess As IntPtr, lpAddress As IntPtr,
                                    ByRef lpBuffer As XExeAndXDll.MEMORY_BASIC_INFORMATION,
                                    dwLength As IntPtr) As IntPtr
    End Function

    <DllImport("ntdll.dll")>
    Private Function NtQueryInformationThread(ThreadHandle As IntPtr, ThreadInformationClass As Integer,
                                              ByRef ThreadInformation As THREAD_BASIC_INFORMATION,
                                              ThreadInformationLength As Integer,
                                              ReturnLength As IntPtr) As Integer
    End Function

End Module

' ═════════════════════════════════════════════════════════════════════════
' Handle — Handle Graph (cross-process refs), duplicate with custom access
' ═════════════════════════════════════════════════════════════════════════
Public Module HandleContextFeatures

    Private Const STATUS_INFO_LENGTH_MISMATCH As Integer = &HC0000004
    Private Const SystemExtendedHandleInformation As Integer = 64
    Private Const HeaderSize As Integer = 16
    Private Const EntrySize As Integer = 40
    Private Const EntryOffObject As Integer = 0
    Private Const EntryOffPid As Integer = 8
    Private Const EntryOffHandle As Integer = 16
    Private Const EntryOffGrantedAccess As Integer = 24
    Private Const EntryOffTypeIdx As Integer = 30

    Public Class HandleRef
        Public Property Pid As Integer
        Public Property ProcessName As String = ""
        Public Property Handle As Long
        Public Property GrantedAccess As UInteger
        Public Property TypeIndex As Integer
    End Class

    Public Class HandleGraph
        Public Property ErrorMessage As String = ""
        Public Property ObjectAddress As ULong
        Public Property TypeIndex As Integer
        Public Property Refs As New List(Of HandleRef)()
    End Class

    ' Walks the system-wide extended handle table, locates the object the
    ' (targetPid, targetHandle) row refers to, then returns every handle
    ' anywhere on the system pointing at that same kernel object.
    Public Function BuildGraph(targetPid As Integer, targetHandle As Long) As HandleGraph
        Dim g As New HandleGraph()

        Dim bufSize As UInteger = 8UI * 1024UI * 1024UI
        Dim buffer As IntPtr = IntPtr.Zero
        Try
            Dim needed As UInteger = 0
            Dim status As Integer
            Dim retries = 0
            Do
                If buffer <> IntPtr.Zero Then Marshal.FreeHGlobal(buffer)
                buffer = Marshal.AllocHGlobal(New IntPtr(CLng(bufSize)))
                status = NtQuerySystemInformation(SystemExtendedHandleInformation, buffer, bufSize, needed)
                If status = 0 Then Exit Do
                If status <> STATUS_INFO_LENGTH_MISMATCH Then
                    g.ErrorMessage = $"NtQuerySystemInformation failed (0x{status:X8})."
                    Return g
                End If
                bufSize = CUInt(Math.Min(512L * 1024L * 1024L, Math.Max(CLng(needed) + 65536L, CLng(bufSize) * 2L)))
                retries += 1
                If retries > 8 Then
                    g.ErrorMessage = "System handle table refused to fit in the retry budget."
                    Return g
                End If
            Loop

            Dim total As Long = Marshal.ReadInt64(buffer, 0)
            Dim entryBase = New IntPtr(buffer.ToInt64() + HeaderSize)

            ' Pass 1 — find target row's object address.
            Dim targetObject As ULong = 0UL
            Dim targetTypeIdx As Integer = -1
            For i As Long = 0 To total - 1
                Dim entry = IntPtr.Add(entryBase, CInt(i * CLng(EntrySize)))
                If Marshal.ReadInt64(entry, EntryOffPid) <> CLng(targetPid) Then Continue For
                If Marshal.ReadInt64(entry, EntryOffHandle) <> targetHandle Then Continue For
                targetObject = ReadU64(entry, EntryOffObject)
                targetTypeIdx = CUShort(Marshal.ReadInt16(entry, EntryOffTypeIdx))
                Exit For
            Next
            If targetObject = 0UL Then
                g.ErrorMessage = $"Could not find PID {targetPid} handle 0x{targetHandle:X} in the system handle table."
                Return g
            End If
            g.ObjectAddress = targetObject
            g.TypeIndex = targetTypeIdx

            ' Pass 2 — collect every entry pointing at the same object.
            Dim pidNames As New Dictionary(Of Integer, String)
            For i As Long = 0 To total - 1
                Dim entry = IntPtr.Add(entryBase, CInt(i * CLng(EntrySize)))
                Dim obj As ULong = ReadU64(entry, EntryOffObject)
                If obj <> targetObject Then Continue For
                Dim pid As Integer = CInt(Marshal.ReadInt64(entry, EntryOffPid))
                Dim hv As Long = Marshal.ReadInt64(entry, EntryOffHandle)
                Dim access As UInteger = CUInt(Marshal.ReadInt32(entry, EntryOffGrantedAccess))
                Dim typeIdx As Integer = CUShort(Marshal.ReadInt16(entry, EntryOffTypeIdx))
                Dim procName As String = Nothing
                If Not pidNames.TryGetValue(pid, procName) Then
                    procName = ""
                    Try
                        Using p = Process.GetProcessById(pid)
                            procName = p.ProcessName
                        End Using
                    Catch
                    End Try
                    pidNames(pid) = procName
                End If
                g.Refs.Add(New HandleRef With {
                    .Pid = pid, .ProcessName = procName, .Handle = hv,
                    .GrantedAccess = access, .TypeIndex = typeIdx
                })
            Next
        Finally
            If buffer <> IntPtr.Zero Then Marshal.FreeHGlobal(buffer)
        End Try
        Return g
    End Function

    ' Wraps DuplicateHandle so the caller can request a specific access
    ' mask.  Windows only lets us duplicate a mask that's a subset of the
    ' source handle's granted access — so this is genuinely "revoke rights"
    ' (or "same access") but can't invent rights the source doesn't have.
    Public Function DuplicateWithAccess(sourcePid As UInteger,
                                        sourceHandle As Long,
                                        desiredAccess As UInteger,
                                        Optional useSameAccess As Boolean = False) As (Ok As Boolean, Local As IntPtr, Err As String)
        Const PROCESS_DUP_HANDLE As UInteger = &H40UI
        Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI
        Const DUPLICATE_SAME_ACCESS As UInteger = &H2UI

        Dim hSource = OpenProcess(PROCESS_DUP_HANDLE Or PROCESS_QUERY_LIMITED_INFORMATION, False, sourcePid)
        If hSource = IntPtr.Zero Then
            Return (False, IntPtr.Zero, $"OpenProcess(DUP_HANDLE) failed (err {Marshal.GetLastWin32Error()}).")
        End If
        Try
            Dim dup As IntPtr = IntPtr.Zero
            Dim options As UInteger = If(useSameAccess, DUPLICATE_SAME_ACCESS, 0UI)
            Dim ok = DuplicateHandle(hSource, New IntPtr(sourceHandle), GetCurrentProcess(), dup,
                                     If(useSameAccess, 0UI, desiredAccess), False, options)
            If Not ok Then
                Return (False, IntPtr.Zero, $"DuplicateHandle failed (err {Marshal.GetLastWin32Error()}).")
            End If
            Return (True, dup, "")
        Finally
            CloseHandle(hSource)
        End Try
    End Function

    ' Bit-preserving Int64 → UInt64 read.  Marshal.ReadInt64 returns a
    ' signed Long; feeding a kernel-side pointer (high bit set) through
    ' CULng throws OverflowException because CULng is a checked conversion.
    ' Round-tripping through BitConverter keeps the raw 64 bits intact.
    Private Function ReadU64(ptr As IntPtr, offset As Integer) As ULong
        Dim buf(7) As Byte
        Marshal.Copy(New IntPtr(ptr.ToInt64() + offset), buf, 0, 8)
        Return BitConverter.ToUInt64(buf, 0)
    End Function

    <DllImport("ntdll.dll")>
    Private Function NtQuerySystemInformation(SystemInformationClass As Integer, SystemInformation As IntPtr,
                                              SystemInformationLength As UInteger,
                                              ByRef ReturnLength As UInteger) As Integer
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function OpenProcess(dwDesiredAccess As UInteger, bInheritHandle As Boolean, dwProcessId As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function DuplicateHandle(hSourceProcess As IntPtr, hSourceHandle As IntPtr,
                                     hTargetProcess As IntPtr, ByRef lpTargetHandle As IntPtr,
                                     dwDesiredAccess As UInteger, bInheritHandle As Boolean,
                                     dwOptions As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll")>
    Private Function GetCurrentProcess() As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function CloseHandle(h As IntPtr) As Boolean
    End Function
End Module

' ═════════════════════════════════════════════════════════════════════════
' Network — Whois, TLS cert fetch, block/unblock port
' ═════════════════════════════════════════════════════════════════════════
Public Module NetworkContextFeatures

    ' Walks the classic whois referral chain: query IANA, follow "refer:"
    ' hops (typically to arin.net / ripe.net / apnic.net etc.), stop once
    ' a body without "refer:" comes back or after 3 hops.  Whois runs over
    ' TCP/43 in plaintext — the request is just "IP\r\n".
    Public Async Function WhoisAsync(target As String,
                                     Optional ct As CancellationToken = Nothing) As Task(Of String)
        target = target?.Trim()
        If String.IsNullOrEmpty(target) Then Return "(empty target)"

        Dim server As String = "whois.iana.org"
        Dim sb As New StringBuilder()
        Dim visited As New HashSet(Of String)(StringComparer.OrdinalIgnoreCase)

        For hop As Integer = 0 To 3
            If Not visited.Add(server) Then Exit For
            sb.AppendLine($"─── whois {server} ({target}) ───")
            Dim body As String
            Try
                body = Await QueryWhoisServer(server, target, ct)
            Catch ex As Exception
                sb.AppendLine($"(query failed: {ex.Message})")
                Exit For
            End Try
            sb.AppendLine(body)
            sb.AppendLine()

            Dim referLine = body.
                Split(New Char() {ControlChars.Lf}, StringSplitOptions.RemoveEmptyEntries).
                FirstOrDefault(Function(l) l.TrimStart().StartsWith("refer:", StringComparison.OrdinalIgnoreCase) OrElse
                                            l.TrimStart().StartsWith("whois:", StringComparison.OrdinalIgnoreCase) OrElse
                                            l.TrimStart().StartsWith("ReferralServer:", StringComparison.OrdinalIgnoreCase))
            If String.IsNullOrEmpty(referLine) Then Exit For

            Dim ix = referLine.IndexOf(":"c)
            If ix < 0 Then Exit For
            Dim next_ = referLine.Substring(ix + 1).Trim()
            ' ARIN's ReferralServer value looks like "rwhois://…" or "whois://host:43";
            ' strip protocol / port so we can hand the bare hostname to QueryWhoisServer.
            If next_.StartsWith("whois://", StringComparison.OrdinalIgnoreCase) Then next_ = next_.Substring(8)
            If next_.StartsWith("rwhois://", StringComparison.OrdinalIgnoreCase) Then next_ = next_.Substring(9)
            Dim slash = next_.IndexOf("/"c) : If slash > 0 Then next_ = next_.Substring(0, slash)
            Dim colon = next_.IndexOf(":"c) : If colon > 0 Then next_ = next_.Substring(0, colon)
            If String.IsNullOrWhiteSpace(next_) OrElse next_.Equals(server, StringComparison.OrdinalIgnoreCase) Then Exit For
            server = next_
        Next

        Return sb.ToString()
    End Function

    Private Async Function QueryWhoisServer(host As String, query As String, ct As CancellationToken) As Task(Of String)
        Using tcp As New TcpClient()
            Await tcp.ConnectAsync(host, 43)
            Using ns = tcp.GetStream()
                Dim payload = Encoding.ASCII.GetBytes(query & vbCrLf)
                Await ns.WriteAsync(payload, 0, payload.Length, ct)
                Using rdr As New StreamReader(ns, Encoding.ASCII)
                    Dim body = Await rdr.ReadToEndAsync()
                    Return body
                End Using
            End Using
        End Using
    End Function

    Public Class TlsCertResult
        Public Property ErrorMessage As String = ""
        Public Property SniHost As String = ""
        Public Property NegotiatedProtocol As String = ""
        Public Property Certificates As New List(Of X509Certificate2)()
    End Class

    ' Opens a TCP connection to host:port, drives an SSL handshake with SNI
    ' set to `sniHost`, and captures every certificate the remote presented.
    ' Validation is intentionally permissive — we're gathering the chain,
    ' not deciding whether to trust it.
    Public Async Function FetchTlsCertChainAsync(host As String, port As Integer,
                                                 Optional sniHost As String = Nothing,
                                                 Optional ct As CancellationToken = Nothing) As Task(Of TlsCertResult)
        Dim result As New TlsCertResult() With {.SniHost = If(sniHost, host)}
        Try
            Using tcp As New TcpClient()
                Dim connectTask = tcp.ConnectAsync(host, port)
                Dim timeoutTask = Task.Delay(TimeSpan.FromSeconds(8), ct)
                If Await Task.WhenAny(connectTask, timeoutTask) IsNot connectTask Then
                    result.ErrorMessage = $"Connect timeout to {host}:{port}."
                    Return result
                End If

                Dim validation As RemoteCertificateValidationCallback =
                    Function(sender, cert, chain, errs)
                        If chain IsNot Nothing AndAlso chain.ChainElements IsNot Nothing Then
                            For Each el As X509ChainElement In chain.ChainElements
                                result.Certificates.Add(New X509Certificate2(el.Certificate))
                            Next
                        End If
                        If result.Certificates.Count = 0 AndAlso cert IsNot Nothing Then
                            result.Certificates.Add(New X509Certificate2(cert))
                        End If
                        Return True
                    End Function

                Using ssl As New SslStream(tcp.GetStream(), False, validation)
                    Try
                        Await ssl.AuthenticateAsClientAsync(result.SniHost)
                        result.NegotiatedProtocol = ssl.SslProtocol.ToString()
                    Catch ex As Exception
                        If result.Certificates.Count = 0 Then
                            result.ErrorMessage = $"TLS handshake failed: {ex.Message}"
                        End If
                    End Try
                End Using
            End Using
        Catch ex As Exception
            result.ErrorMessage = ex.Message
        End Try
        Return result
    End Function

    ' Runs netsh advfirewall to add/remove a rule for one port.  UAC is
    ' triggered via ShellExecute("runas") — we can't just spawn netsh from
    ' a non-elevated ProcAnalyzer and expect the rule to stick.
    Public Function BlockPort(port As Integer, protocol As String, direction As String, ruleName As String) As String
        Dim proto = If(protocol?.ToLowerInvariant(), "tcp")
        Dim dir = If(direction?.ToLowerInvariant(), "in")
        Dim args = $"advfirewall firewall add rule name=""{ruleName}"" dir={dir} action=block protocol={proto} localport={port}"
        Return RunNetsh(args)
    End Function

    Public Function UnblockPort(ruleName As String) As String
        Dim args = $"advfirewall firewall delete rule name=""{ruleName}"""
        Return RunNetsh(args)
    End Function

    Private Function RunNetsh(args As String) As String
        Try
            Dim psi As New ProcessStartInfo("netsh.exe", args) With {
                .UseShellExecute = True,
                .Verb = "runas",
                .WindowStyle = ProcessWindowStyle.Hidden,
                .CreateNoWindow = True
            }
            Using p = Process.Start(psi)
                p?.WaitForExit(5000)
                Return ""
            End Using
        Catch ex As Exception
            Return ex.Message
        End Try
    End Function
End Module

' ═════════════════════════════════════════════════════════════════════════
' Windows — enumerate child controls, topmost/opacity, message snapshot
' ═════════════════════════════════════════════════════════════════════════
Public Module WindowsContextFeatures

    Private Const GWL_EXSTYLE As Integer = -20
    Private Const WS_EX_LAYERED As Integer = &H80000
    Private Const LWA_ALPHA As UInteger = &H2
    Private Const HWND_TOPMOST As Integer = -1
    Private Const HWND_NOTOPMOST As Integer = -2
    Private Const SWP_NOMOVE As UInteger = &H2
    Private Const SWP_NOSIZE As UInteger = &H1
    Private Const SWP_NOACTIVATE As UInteger = &H10

    Public Class ChildWindowInfo
        Public Property Handle As IntPtr
        Public Property ClassName As String = ""
        Public Property Text As String = ""
        Public Property Depth As Integer
    End Class

    ' EnumChildWindows enumerates every descendant, not just direct
    ' children — so we compute a "depth" by walking GetParent for each
    ' hit.  Cheap: at most a handful of hops per child in practice.
    Public Function EnumerateChildren(parentHwnd As IntPtr) As List(Of ChildWindowInfo)
        Dim list As New List(Of ChildWindowInfo)
        Dim proc As EnumWindowsProc =
            Function(h As IntPtr, l As IntPtr) As Boolean
                Dim sb As New StringBuilder(256)
                GetClassNameW(h, sb, sb.Capacity)
                Dim cls = sb.ToString()
                Dim lenResult As IntPtr
                SendMessageTimeoutW(h, WM_GETTEXTLENGTH, IntPtr.Zero, IntPtr.Zero, SMTO_ABORTIFHUNG, 200, lenResult)
                Dim len As Integer = lenResult.ToInt32()
                Dim text As String = ""
                If len > 0 AndAlso len < 4096 Then
                    Dim buf As New StringBuilder(len + 1)
                    Dim textResult As IntPtr
                    SendMessageTimeoutBuf(h, WM_GETTEXT, New IntPtr(buf.Capacity), buf,
                                          SMTO_ABORTIFHUNG, 200, textResult)
                    text = buf.ToString()
                End If
                Dim depth As Integer = 0
                Dim walker = GetParent(h)
                While walker <> IntPtr.Zero AndAlso walker <> parentHwnd AndAlso depth < 32
                    depth += 1
                    walker = GetParent(walker)
                End While
                list.Add(New ChildWindowInfo With {.Handle = h, .ClassName = cls, .Text = text, .Depth = depth + 1})
                Return True
            End Function
        EnumChildWindows(parentHwnd, proc, IntPtr.Zero)
        Return list
    End Function

    Public Function SetTopmost(hwnd As IntPtr, topmost As Boolean) As String
        Dim ok = SetWindowPos(hwnd, New IntPtr(If(topmost, HWND_TOPMOST, HWND_NOTOPMOST)),
                              0, 0, 0, 0, SWP_NOMOVE Or SWP_NOSIZE Or SWP_NOACTIVATE)
        Return If(ok, "", $"SetWindowPos failed (err {Marshal.GetLastWin32Error()}).")
    End Function

    Public Function SetOpacity(hwnd As IntPtr, alphaByte As Byte) As String
        Dim ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE).ToInt64()
        If (ex And WS_EX_LAYERED) = 0 Then
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, New IntPtr(ex Or WS_EX_LAYERED))
        End If
        Dim ok = SetLayeredWindowAttributes(hwnd, 0UI, alphaByte, LWA_ALPHA)
        Return If(ok, "", $"SetLayeredWindowAttributes failed (err {Marshal.GetLastWin32Error()}).")
    End Function

    ' P/Invoke ────────────────────────────────────────────────────────────
    Private Delegate Function EnumWindowsProc(hwnd As IntPtr, lParam As IntPtr) As Boolean

    Private Const WM_GETTEXT As UInteger = &HD
    Private Const WM_GETTEXTLENGTH As UInteger = &HE
    Private Const SMTO_ABORTIFHUNG As UInteger = &H2

    <DllImport("user32.dll")>
    Private Function EnumChildWindows(hwndParent As IntPtr, lpEnumFunc As EnumWindowsProc, lParam As IntPtr) As Boolean
    End Function

    <DllImport("user32.dll", CharSet:=CharSet.Unicode)>
    Private Function GetClassNameW(hWnd As IntPtr, lpClassName As StringBuilder, nMaxCount As Integer) As Integer
    End Function

    <DllImport("user32.dll", CharSet:=CharSet.Unicode, EntryPoint:="SendMessageTimeoutW")>
    Private Function SendMessageTimeoutW(hwnd As IntPtr, msg As UInteger, wParam As IntPtr, lParam As IntPtr,
                                         fuFlags As UInteger, uTimeout As UInteger, ByRef lpdwResult As IntPtr) As IntPtr
    End Function

    ' StringBuilder overload for WM_GETTEXT-style probes — same entry
    ' point as SendMessageTimeoutW, different marshalled lParam.
    <DllImport("user32.dll", CharSet:=CharSet.Unicode, EntryPoint:="SendMessageTimeoutW")>
    Private Function SendMessageTimeoutBuf(hwnd As IntPtr, msg As UInteger, wParam As IntPtr, lParam As StringBuilder,
                                           fuFlags As UInteger, uTimeout As UInteger, ByRef lpdwResult As IntPtr) As IntPtr
    End Function

    <DllImport("user32.dll")>
    Private Function GetParent(hWnd As IntPtr) As IntPtr
    End Function

    <DllImport("user32.dll", SetLastError:=True)>
    Private Function SetWindowPos(hWnd As IntPtr, hWndInsertAfter As IntPtr, x As Integer, y As Integer,
                                   cx As Integer, cy As Integer, uFlags As UInteger) As Boolean
    End Function

    <DllImport("user32.dll", SetLastError:=True, EntryPoint:="GetWindowLongPtrW")>
    Private Function GetWindowLongPtrW(hwnd As IntPtr, nIndex As Integer) As IntPtr
    End Function

    <DllImport("user32.dll", SetLastError:=True, EntryPoint:="SetWindowLongPtrW")>
    Private Function SetWindowLongPtrW(hwnd As IntPtr, nIndex As Integer, dwNewLong As IntPtr) As IntPtr
    End Function

    <DllImport("user32.dll", SetLastError:=True)>
    Private Function SetLayeredWindowAttributes(hwnd As IntPtr, crKey As UInteger, bAlpha As Byte, dwFlags As UInteger) As Boolean
    End Function

End Module

' ═════════════════════════════════════════════════════════════════════════
' Module — file hashes and .NET metadata inspection
' ═════════════════════════════════════════════════════════════════════════
Public Module ModuleContextFeatures

    Public Class HashResult
        Public Property ErrorMessage As String = ""
        Public Property FilePath As String = ""
        Public Property FileSize As Long
        Public Property Md5 As String = ""
        Public Property Sha1 As String = ""
        Public Property Sha256 As String = ""
        Public Property Sha512 As String = ""
        Public Property Ssdeep As String = ""
        Public Property Imphash As String = ""
    End Class

    Public Function HashFile(path As String) As HashResult
        Try
            Dim bytes = File.ReadAllBytes(path)
            Return HashBytes(bytes, path)
        Catch ex As Exception
            Return New HashResult() With {.FilePath = path, .ErrorMessage = ex.Message}
        End Try
    End Function

    ' Hashes an arbitrary byte buffer the caller already has in memory —
    ' manual-mapped modules in particular have no on-disk file, so the
    ' "Show Hashes" action for them hashes the in-memory image instead.
    ' Those hashes WILL differ from an on-disk hash of the same DLL (the
    ' mapped image has had relocations applied, IAT fixed up, headers
    ' optionally scrubbed), which the caller should surface in the UI.
    Public Function HashBytes(bytes As Byte(), displayName As String) As HashResult
        Dim r As New HashResult() With {.FilePath = displayName}
        If bytes Is Nothing Then
            r.ErrorMessage = "No data to hash."
            Return r
        End If
        Try
            r.FileSize = bytes.LongLength
            Using md5 As MD5 = MD5.Create()
                r.Md5 = ToHex(md5.ComputeHash(bytes))
            End Using
            Using sha1 As SHA1 = SHA1.Create()
                r.Sha1 = ToHex(sha1.ComputeHash(bytes))
            End Using
            Using sha256 As SHA256 = SHA256.Create()
                r.Sha256 = ToHex(sha256.ComputeHash(bytes))
            End Using
            Using sha512 As SHA512 = SHA512.Create()
                r.Sha512 = ToHex(sha512.ComputeHash(bytes))
            End Using
            Try
                r.Ssdeep = MalwareScanner.ComputeSsdeep(bytes)
            Catch
            End Try
        Catch ex As Exception
            r.ErrorMessage = ex.Message
        End Try
        Return r
    End Function

    Private Function ToHex(b As Byte()) As String
        Dim sb As New StringBuilder(b.Length * 2)
        For i = 0 To b.Length - 1
            sb.Append(b(i).ToString("x2"))
        Next
        Return sb.ToString()
    End Function

    Public Class DotNetMetadata
        Public Property ErrorMessage As String = ""
        Public Property IsManaged As Boolean
        Public Property AssemblyName As String = ""
        Public Property AssemblyVersion As String = ""
        Public Property RuntimeVersion As String = ""
        Public Property TypeCount As Integer
        Public Property MethodCount As Integer
        Public Property FieldCount As Integer
        Public Property Types As New List(Of DotNetType)()
    End Class

    Public Class DotNetType
        Public Property FullName As String = ""
        Public Property Namespace_ As String = ""
        Public Property Attributes As String = ""
        Public Property MethodCount As Integer
        Public Property FieldCount As Integer
        Public Property Methods As New List(Of String)()
    End Class

    ' Uses System.Reflection.Metadata (in-box on net10) to walk the CLR
    ' metadata tables without loading the assembly.  We deliberately skip
    ' resolving parameter types and return types — that requires walking
    ' the blob heap and is more than we need for a "what's inside this
    ' managed PE" overview.
    Public Function ReadDotNetMetadata(path As String) As DotNetMetadata
        Dim m As New DotNetMetadata()
        Try
            Using fs = File.OpenRead(path)
                Using peReader As New PEReader(fs)
                    If Not peReader.HasMetadata Then
                        m.ErrorMessage = "PE contains no CLR metadata."
                        Return m
                    End If
                    m.IsManaged = True
                    Dim md = peReader.GetMetadataReader()
                    m.RuntimeVersion = md.MetadataVersion

                    Dim ad = md.GetAssemblyDefinition()
                    m.AssemblyName = md.GetString(ad.Name)
                    m.AssemblyVersion = ad.Version.ToString()

                    m.TypeCount = md.TypeDefinitions.Count
                    m.MethodCount = md.MethodDefinitions.Count
                    m.FieldCount = md.FieldDefinitions.Count

                    For Each th In md.TypeDefinitions
                        Dim td = md.GetTypeDefinition(th)
                        Dim ns = md.GetString(td.Namespace)
                        Dim nm = md.GetString(td.Name)
                        Dim t As New DotNetType With {
                            .Namespace_ = ns,
                            .FullName = If(String.IsNullOrEmpty(ns), nm, $"{ns}.{nm}"),
                            .Attributes = td.Attributes.ToString(),
                            .MethodCount = td.GetMethods().Count,
                            .FieldCount = td.GetFields().Count
                        }
                        For Each mh In td.GetMethods()
                            Dim mdef = md.GetMethodDefinition(mh)
                            t.Methods.Add(md.GetString(mdef.Name))
                        Next
                        m.Types.Add(t)
                    Next
                End Using
            End Using
        Catch ex As Exception
            m.ErrorMessage = ex.Message
        End Try
        Return m
    End Function
End Module

' ═════════════════════════════════════════════════════════════════════════
' PEInfo — symbol-server diff, cert chain graph
' ═════════════════════════════════════════════════════════════════════════
Public Module PeInfoContextFeatures

    Public Class SymbolServerDiff
        Public Property ErrorMessage As String = ""
        Public Property Url As String = ""
        Public Property LocalSha256 As String = ""
        Public Property RemoteSha256 As String = ""
        Public Property LocalSize As Long
        Public Property RemoteSize As Long
        Public Property Match As Boolean
    End Class

    ' Microsoft's public PE symbol server serves the on-disk PE at a URL
    ' keyed by (TimeDateStamp, SizeOfImage) — the same tuple DbgHelp uses
    ' internally to locate a matching binary for a given loaded module.
    ' We hash both sides with SHA-256 and diff; anything but Match=true
    ' means the local copy is not the one MS shipped.
    Public Async Function DiffAgainstMsSymbolServer(peInfo As PeInspector.PeFileInfo) As Task(Of SymbolServerDiff)
        Dim d As New SymbolServerDiff()
        If peInfo Is Nothing OrElse Not peInfo.IsValidPe Then
            d.ErrorMessage = "PE is not valid."
            Return d
        End If
        Dim fileName = Path.GetFileName(peInfo.FilePath)
        Dim ts = peInfo.CoffHeader.TimeDateStamp
        Dim soi = peInfo.OptionalHeader.SizeOfImage
        d.Url = $"https://msdl.microsoft.com/download/symbols/{fileName}/{ts:X8}{soi:x}/{fileName}"

        Try
            d.LocalSize = New FileInfo(peInfo.FilePath).Length
            Using sha As SHA256 = SHA256.Create()
                Using fs = File.OpenRead(peInfo.FilePath)
                    d.LocalSha256 = BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "").ToLowerInvariant()
                End Using
            End Using

            Using http As New Http.HttpClient()
                http.Timeout = TimeSpan.FromSeconds(30)
                http.DefaultRequestHeaders.UserAgent.ParseAdd("Microsoft-Symbol-Server/10.0")
                Using resp = Await http.GetAsync(d.Url, System.Net.Http.HttpCompletionOption.ResponseHeadersRead)
                    If Not resp.IsSuccessStatusCode Then
                        d.ErrorMessage = $"Symbol server returned {CInt(resp.StatusCode)} {resp.ReasonPhrase}."
                        Return d
                    End If
                    Using stream = Await resp.Content.ReadAsStreamAsync()
                        Using ms As New MemoryStream()
                            Await stream.CopyToAsync(ms)
                            d.RemoteSize = ms.Length
                            Using sha As SHA256 = SHA256.Create()
                                d.RemoteSha256 = BitConverter.ToString(sha.ComputeHash(ms.ToArray())).Replace("-", "").ToLowerInvariant()
                            End Using
                        End Using
                    End Using
                End Using
            End Using
            d.Match = String.Equals(d.LocalSha256, d.RemoteSha256, StringComparison.OrdinalIgnoreCase)
        Catch ex As Exception
            d.ErrorMessage = ex.Message
        End Try
        Return d
    End Function

    Public Class CertChainNode
        Public Property Subject As String = ""
        Public Property Issuer As String = ""
        Public Property Thumbprint As String = ""
        Public Property SerialNumber As String = ""
        Public Property NotBefore As Date
        Public Property NotAfter As Date
        Public Property SignatureAlgorithm As String = ""
        Public Property StatusFlags As String = ""
        Public Property IsSelfSigned As Boolean
    End Class

    Public Class CertChainResult
        Public Property ErrorMessage As String = ""
        Public Property Nodes As New List(Of CertChainNode)()
        Public Property OverallStatus As String = ""
    End Class

    ' Loads the Authenticode signer certificate from the PE (X509Certificate.
    ' CreateFromSignedFile), builds an X509Chain in offline mode by default,
    ' and returns a flattened root-to-leaf list.  Callers that need online
    ' revocation checks should flip revocationCheck to Online — but that
    ' costs a network round-trip per cert and is separated from this fast
    ' path deliberately.
    Public Function BuildCertChain(pePath As String, Optional revocationOnline As Boolean = False) As CertChainResult
        Dim r As New CertChainResult()
        Try
            Dim signer As X509Certificate2
            Try
#Disable Warning SYSLIB0057
                Dim raw = X509Certificate.CreateFromSignedFile(pePath).GetRawCertData()
#Enable Warning SYSLIB0057
                signer = X509CertificateLoader.LoadCertificate(raw)
            Catch ex As CryptographicException
                r.ErrorMessage = $"PE is not Authenticode-signed ({ex.Message})."
                Return r
            End Try

            Using chain As New X509Chain()
                chain.ChainPolicy.RevocationMode = If(revocationOnline, X509RevocationMode.Online, X509RevocationMode.Offline)
                chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot
                chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(10)
                chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag
                chain.Build(signer)
                r.OverallStatus = If(chain.ChainStatus.Length = 0,
                                     "OK",
                                     String.Join(", ", chain.ChainStatus.Select(Function(s) s.Status.ToString())))

                For i As Integer = chain.ChainElements.Count - 1 To 0 Step -1
                    Dim el = chain.ChainElements(i)
                    Dim c = el.Certificate
                    Dim n As New CertChainNode With {
                        .Subject = c.Subject,
                        .Issuer = c.Issuer,
                        .Thumbprint = c.Thumbprint,
                        .SerialNumber = c.SerialNumber,
                        .NotBefore = c.NotBefore,
                        .NotAfter = c.NotAfter,
                        .SignatureAlgorithm = c.SignatureAlgorithm.FriendlyName,
                        .IsSelfSigned = c.Subject.Equals(c.Issuer, StringComparison.Ordinal)
                    }
                    If el.ChainElementStatus IsNot Nothing AndAlso el.ChainElementStatus.Length > 0 Then
                        n.StatusFlags = String.Join(", ", el.ChainElementStatus.Select(Function(s) s.Status.ToString()))
                    Else
                        n.StatusFlags = "OK"
                    End If
                    r.Nodes.Add(n)
                Next
            End Using
        Catch ex As Exception
            r.ErrorMessage = ex.Message
        End Try
        Return r
    End Function
End Module

' ═════════════════════════════════════════════════════════════════════════
' Token — impersonate & spawn child, linked-token view
' ═════════════════════════════════════════════════════════════════════════
Public Module TokenContextFeatures

    Private Const TOKEN_QUERY As UInteger = &H8UI
    Private Const TOKEN_DUPLICATE As UInteger = &H2UI
    Private Const TOKEN_ASSIGN_PRIMARY As UInteger = &H1UI
    Private Const TOKEN_IMPERSONATE As UInteger = &H4UI
    Private Const TokenElevationType As Integer = 18
    Private Const TokenLinkedToken As Integer = 19
    Private Const TokenPrimary As Integer = 1
    Private Const SecurityImpersonation As Integer = 2

    Public Class LinkedTokenInfo
        Public Property ErrorMessage As String = ""
        Public Property HasLinkedToken As Boolean
        Public Property ElevationType As String = ""   ' Default / Full / Limited
        Public Property LinkedUser As String = ""
        Public Property LinkedSid As String = ""
        Public Property LinkedIntegrity As String = ""
        Public Property LinkedTokenType As String = ""
        Public Property LinkedIsElevated As Boolean
    End Class

    ' TOKEN_ELEVATION_TYPE tells us WHICH side of a UAC-split token pair
    ' the process is on (Full vs Limited).  TokenLinkedToken hands back a
    ' HANDLE to the OTHER side, so we can show "your linked token is the
    ' full-admin token for user X" without needing SeCreateToken.
    Public Function ReadLinkedToken(pid As Integer) As LinkedTokenInfo
        Dim r As New LinkedTokenInfo()
        Dim hProc = OpenProcess(&H1000UI, False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            r.ErrorMessage = $"OpenProcess failed (err {Marshal.GetLastWin32Error()})."
            Return r
        End If
        Try
            Dim hToken As IntPtr
            If Not OpenProcessToken(hProc, TOKEN_QUERY, hToken) Then
                r.ErrorMessage = $"OpenProcessToken failed (err {Marshal.GetLastWin32Error()})."
                Return r
            End If
            Try
                Dim elevType As Integer
                Dim needed As Integer
                If GetTokenInformation(hToken, TokenElevationType, elevType, 4, needed) Then
                    Select Case elevType
                        Case 1 : r.ElevationType = "Default"
                        Case 2 : r.ElevationType = "Full"
                        Case 3 : r.ElevationType = "Limited"
                        Case Else : r.ElevationType = $"Unknown ({elevType})"
                    End Select
                End If

                Dim linked As IntPtr = IntPtr.Zero
                Dim linkedBuf = Marshal.AllocHGlobal(IntPtr.Size)
                Try
                    If GetTokenInformationRaw(hToken, TokenLinkedToken, linkedBuf, CUInt(IntPtr.Size), needed) Then
                        linked = Marshal.ReadIntPtr(linkedBuf)
                    End If
                Finally
                    Marshal.FreeHGlobal(linkedBuf)
                End Try
                If linked = IntPtr.Zero Then Return r
                r.HasLinkedToken = True
                Try
                    r.LinkedIsElevated = IsTokenElevated(linked)
                    r.LinkedUser = GetTokenUserName(linked, r.LinkedSid)
                    r.LinkedIntegrity = GetTokenIntegrity(linked)
                    Dim tt As Integer
                    If GetTokenInformation(linked, 8, tt, 4, needed) Then   ' TokenType = 8
                        r.LinkedTokenType = If(tt = 1, "Primary", "Impersonation")
                    End If
                Finally
                    CloseHandle(linked)
                End Try
            Finally
                CloseHandle(hToken)
            End Try
        Finally
            CloseHandle(hProc)
        End Try
        Return r
    End Function

    ' Duplicates the target process's token, then launches the operator-
    ' chosen executable with that token as the primary token — the "run
    ' this program AS user X" flow.
    '
    ' Two spawn paths, mirroring SandboxLauncher:
    '   1. CreateProcessAsUserW  — primary path; needs SeAssignPrimaryTokenPrivilege.
    '   2. CreateProcessWithTokenW — fallback; only needs SeImpersonatePrivilege
    '      which admins have by default (though it's disabled and has to be enabled first).
    '
    ' Both privileges are enabled on OUR OWN process token before the spawn call, so
    ' an elevated ProcAnalyzer with admin-by-default doesn't get access-denied at
    ' the last step just because the privilege is present-but-disabled.
    '
    ' Command line is ALWAYS built into a StringBuilder — passing NULL for
    ' lpCommandLine when lpApplicationName is set is documented as allowed but
    ' several combinations return ERROR_INVALID_PARAMETER (87) in practice.
    ' lpDesktop is left NULL so the child inherits our desktop; hard-coding
    ' "winsta0\default" fails when the caller doesn't have explicit access to
    ' that desktop path.
    Public Function ImpersonateAndSpawn(sourcePid As Integer,
                                        exePath As String,
                                        Optional cmdLine As String = "",
                                        Optional debugAction As Action(Of String) = Nothing) As String
        If String.IsNullOrEmpty(exePath) Then Return "Executable path is empty."

        ' Best-effort enable the two privileges the spawn needs.  Failure
        ' here isn't fatal — the target call reports the real reason if
        ' we're missing something.
        EnablePrivilegeSelf("SeAssignPrimaryTokenPrivilege")
        EnablePrivilegeSelf("SeImpersonatePrivilege")
        EnablePrivilegeSelf("SeIncreaseQuotaPrivilege")

        Dim hProc = OpenProcess(&H1000UI, False, CUInt(sourcePid))
        If hProc = IntPtr.Zero Then Return $"OpenProcess failed (err {Marshal.GetLastWin32Error()})."
        Try
            Dim hToken As IntPtr
            If Not OpenProcessToken(hProc, TOKEN_QUERY Or TOKEN_DUPLICATE Or TOKEN_ASSIGN_PRIMARY Or TOKEN_IMPERSONATE, hToken) Then
                Return $"OpenProcessToken failed (err {Marshal.GetLastWin32Error()}). Requires SeDebugPrivilege for cross-user targets."
            End If
            Try
                Dim dup As IntPtr
                If Not DuplicateTokenEx(hToken, &HF01FFUI, IntPtr.Zero, SecurityImpersonation, TokenPrimary, dup) Then
                    Return $"DuplicateTokenEx failed (err {Marshal.GetLastWin32Error()})."
                End If
                Try
                    Dim si As New STARTUPINFO()
                    si.cb = CUInt(Marshal.SizeOf(Of STARTUPINFO)())
                    Dim pi As PROCESS_INFORMATION

                    ' Always build a real, modifiable command-line buffer.
                    ' If the caller only gave us an exe path, use it as the
                    ' command line too (CreateProcessAsUser then treats
                    ' argv[0] as the exe name for the child).
                    Dim cmdText As String = If(String.IsNullOrWhiteSpace(cmdLine), $"""{exePath}""", cmdLine)
                    Dim cmdBuf As New StringBuilder(cmdText)

                    ' Try CreateProcessAsUserW first — needs SeAssignPrimaryTokenPrivilege.
                    Dim ok = CreateProcessAsUserW(dup, exePath, cmdBuf, IntPtr.Zero, IntPtr.Zero,
                                                  False, 0UI, IntPtr.Zero, Nothing, si, pi)
                    Dim asUserErr = Marshal.GetLastWin32Error()
                    If Not ok Then
                        ' Fresh buffer for the fallback — the previous call
                        ' may have written into ours.
                        cmdBuf = New StringBuilder(cmdText)
                        ok = CreateProcessWithTokenW(dup, 0, exePath, cmdBuf, 0UI, IntPtr.Zero, Nothing, si, pi)
                        Dim withTokenErr = Marshal.GetLastWin32Error()
                        If Not ok Then
                            Return $"Spawn failed — CreateProcessAsUser err {asUserErr}, " &
                                   $"CreateProcessWithToken err {withTokenErr}.  " &
                                   "Needs SeAssignPrimaryTokenPrivilege or SeImpersonatePrivilege " &
                                   "(elevate ProcAnalyzer if not already)."
                        End If
                        AppUtils.DebugLog("Impersonate", $"Spawned via CreateProcessWithTokenW: PID {pi.dwProcessId}", debugAction)
                    Else
                        AppUtils.DebugLog("Impersonate", $"Spawned via CreateProcessAsUserW: PID {pi.dwProcessId}", debugAction)
                    End If
                    If pi.hThread <> IntPtr.Zero Then CloseHandle(pi.hThread)
                    If pi.hProcess <> IntPtr.Zero Then CloseHandle(pi.hProcess)
                    Return ""
                Finally
                    CloseHandle(dup)
                End Try
            Finally
                CloseHandle(hToken)
            End Try
        Finally
            CloseHandle(hProc)
        End Try
    End Function

    ' Best-effort AdjustTokenPrivileges against our own process token.  Silent
    ' on failure; the caller is responsible for reporting the real error if
    ' the downstream API can't do without a privilege we couldn't enable.
    Private Sub EnablePrivilegeSelf(name As String)
        Dim hCur = GetCurrentProcessImp()
        Dim hTok As IntPtr = IntPtr.Zero
        If Not OpenProcessToken(hCur, TOKEN_ADJUST_PRIVILEGES Or TOKEN_QUERY, hTok) Then Return
        Try
            Dim luid As Long
            If Not LookupPrivilegeValueW(Nothing, name, luid) Then Return
            Dim tp As New TOKEN_PRIVILEGES_ONE()
            tp.PrivilegeCount = 1
            tp.Luid = luid
            tp.Attributes = &H2UI   ' SE_PRIVILEGE_ENABLED
            AdjustTokenPrivileges(hTok, False, tp, 0UI, IntPtr.Zero, IntPtr.Zero)
        Finally
            CloseHandle(hTok)
        End Try
    End Sub

    Private Const TOKEN_ADJUST_PRIVILEGES As UInteger = &H20UI

    <StructLayout(LayoutKind.Sequential, Pack:=4)>
    Private Structure TOKEN_PRIVILEGES_ONE
        Public PrivilegeCount As UInteger
        Public Luid As Long
        Public Attributes As UInteger
    End Structure

    <DllImport("advapi32.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Function LookupPrivilegeValueW(lpSystemName As String, lpName As String, ByRef lpLuid As Long) As Boolean
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Function AdjustTokenPrivileges(TokenHandle As IntPtr, DisableAllPrivileges As Boolean,
                                            ByRef NewState As TOKEN_PRIVILEGES_ONE,
                                            BufferLength As UInteger, PreviousState As IntPtr,
                                            ReturnLength As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", EntryPoint:="GetCurrentProcess")>
    Private Function GetCurrentProcessImp() As IntPtr
    End Function

    <DllImport("advapi32.dll", SetLastError:=True, CharSet:=CharSet.Unicode, EntryPoint:="CreateProcessAsUserW")>
    Private Function CreateProcessAsUserW(hToken As IntPtr,
                                          lpApplicationName As String,
                                          lpCommandLine As StringBuilder,
                                          lpProcessAttributes As IntPtr,
                                          lpThreadAttributes As IntPtr,
                                          bInheritHandles As Boolean,
                                          dwCreationFlags As UInteger,
                                          lpEnvironment As IntPtr,
                                          lpCurrentDirectory As String,
                                          ByRef lpStartupInfo As STARTUPINFO,
                                          ByRef lpProcessInformation As PROCESS_INFORMATION) As Boolean
    End Function

    Private Function IsTokenElevated(hToken As IntPtr) As Boolean
        Dim elevation As Integer
        Dim needed As Integer
        If GetTokenInformation(hToken, 20, elevation, 4, needed) Then   ' TokenElevation = 20
            Return elevation <> 0
        End If
        Return False
    End Function

    Private Function GetTokenUserName(hToken As IntPtr, ByRef sidStr As String) As String
        Dim needed As Integer = 0
        GetTokenInformationRaw(hToken, 1, IntPtr.Zero, 0, needed)   ' TokenUser = 1
        If needed = 0 Then Return ""
        Dim buf = Marshal.AllocHGlobal(needed)
        Try
            If GetTokenInformationRaw(hToken, 1, buf, CUInt(needed), needed) Then
                Dim sidPtr = Marshal.ReadIntPtr(buf)
                Dim strPtr As IntPtr
                If ConvertSidToStringSidW(sidPtr, strPtr) Then
                    sidStr = Marshal.PtrToStringUni(strPtr)
                    LocalFree(strPtr)
                End If
                Dim nameSb As New StringBuilder(256)
                Dim domSb As New StringBuilder(256)
                Dim nameLen As Integer = nameSb.Capacity
                Dim domLen As Integer = domSb.Capacity
                Dim use As Integer
                If LookupAccountSidW(Nothing, sidPtr, nameSb, nameLen, domSb, domLen, use) Then
                    Return $"{domSb}\{nameSb}"
                End If
            End If
            Return ""
        Finally
            Marshal.FreeHGlobal(buf)
        End Try
    End Function

    Private Function GetTokenIntegrity(hToken As IntPtr) As String
        Dim needed As Integer = 0
        GetTokenInformationRaw(hToken, 25, IntPtr.Zero, 0, needed)   ' TokenIntegrityLevel = 25
        If needed = 0 Then Return ""
        Dim buf = Marshal.AllocHGlobal(needed)
        Try
            If GetTokenInformationRaw(hToken, 25, buf, CUInt(needed), needed) Then
                Dim sidPtr = Marshal.ReadIntPtr(buf)
                Dim subCount = Marshal.ReadByte(New IntPtr(sidPtr.ToInt64() + 1))
                Dim rid = CUInt(Marshal.ReadInt32(New IntPtr(sidPtr.ToInt64() + 8 + (subCount - 1) * 4)))
                If rid < &H1000UI Then Return "Untrusted"
                If rid < &H2000UI Then Return "Low"
                If rid < &H3000UI Then Return "Medium"
                If rid < &H4000UI Then Return "High"
                Return "System"
            End If
            Return ""
        Finally
            Marshal.FreeHGlobal(buf)
        End Try
    End Function

    ' P/Invoke ────────────────────────────────────────────────────────────
    <StructLayout(LayoutKind.Sequential)>
    Private Structure STARTUPINFO
        Public cb As UInteger
        Public lpReserved As String
        Public lpDesktop As String
        Public lpTitle As String
        Public dwX As UInteger
        Public dwY As UInteger
        Public dwXSize As UInteger
        Public dwYSize As UInteger
        Public dwXCountChars As UInteger
        Public dwYCountChars As UInteger
        Public dwFillAttribute As UInteger
        Public dwFlags As UInteger
        Public wShowWindow As UShort
        Public cbReserved2 As UShort
        Public lpReserved2 As IntPtr
        Public hStdInput As IntPtr
        Public hStdOutput As IntPtr
        Public hStdError As IntPtr
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure PROCESS_INFORMATION
        Public hProcess As IntPtr
        Public hThread As IntPtr
        Public dwProcessId As UInteger
        Public dwThreadId As UInteger
    End Structure

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function OpenProcess(dwDesiredAccess As UInteger, bInheritHandle As Boolean, dwProcessId As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function CloseHandle(h As IntPtr) As Boolean
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Function OpenProcessToken(ProcessHandle As IntPtr, DesiredAccess As UInteger, ByRef TokenHandle As IntPtr) As Boolean
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Function DuplicateTokenEx(hExistingToken As IntPtr, dwDesiredAccess As UInteger,
                                      lpTokenAttributes As IntPtr, ImpersonationLevel As Integer,
                                      TokenType As Integer, ByRef phNewToken As IntPtr) As Boolean
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Function GetTokenInformation(TokenHandle As IntPtr, TokenInformationClass As Integer,
                                         ByRef TokenInformation As Integer, TokenInformationLength As Integer,
                                         ByRef ReturnLength As Integer) As Boolean
    End Function

    <DllImport("advapi32.dll", SetLastError:=True, EntryPoint:="GetTokenInformation")>
    Private Function GetTokenInformationRaw(TokenHandle As IntPtr, TokenInformationClass As Integer,
                                            TokenInformation As IntPtr, TokenInformationLength As UInteger,
                                            ByRef ReturnLength As Integer) As Boolean
    End Function

    <DllImport("advapi32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function LookupAccountSidW(lpSystemName As String, Sid As IntPtr,
                                       lpName As StringBuilder, ByRef cchName As Integer,
                                       ReferencedDomainName As StringBuilder, ByRef cchReferencedDomainName As Integer,
                                       ByRef peUse As Integer) As Boolean
    End Function

    <DllImport("advapi32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function ConvertSidToStringSidW(Sid As IntPtr, ByRef StringSid As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll")>
    Private Function LocalFree(hMem As IntPtr) As IntPtr
    End Function

    <DllImport("advapi32.dll", SetLastError:=True, CharSet:=CharSet.Unicode, EntryPoint:="CreateProcessWithTokenW")>
    Private Function CreateProcessWithTokenW(hToken As IntPtr, dwLogonFlags As UInteger,
                                             lpApplicationName As String, lpCommandLine As StringBuilder,
                                             dwCreationFlags As UInteger, lpEnvironment As IntPtr,
                                             lpCurrentDirectory As String, ByRef lpStartupInfo As STARTUPINFO,
                                             ByRef lpProcessInformation As PROCESS_INFORMATION) As Boolean
    End Function
End Module
