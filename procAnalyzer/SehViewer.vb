Option Strict On
Option Infer On

Imports System.ComponentModel
Imports System.Diagnostics
Imports System.Runtime.InteropServices

' Table-based SEH enumeration for a target process.
'
' On x64 Windows, per-thread FS:[0] SEH chains are gone — the runtime uses
' table-based unwind info sourced from each module's .pdata directory
' (loader-registered) or from RtlAddFunctionTable / RtlInstallFunctionTable-
' Callback (dynamic).  Static image-based tables are implicit in the module
' list; dynamic ones are the interesting artefact.
'
' Windows tracks dynamic tables in ntdll!RtlpDynamicFunctionTable — a
' process-wide list of DYNAMIC_FUNCTION_TABLE entries.  This is what:
'   * The manual-mapper's stub populates (via RtlAddFunctionTable on the
'     injected DLL's .pdata) so SEH inside the injected code unwinds.
'   * JIT engines (CLR, V8, JVM) populate for their generated code.
'   * Reflective loaders / packers populate for their unpacked stages.
'
' Walking this list cross-process gives you a direct view of "who registered
' SEH for non-image code" — an entry pointing into a MEM_PRIVATE region is
' a strong manual-map fingerprint.
'
' Approach:
'   1. Look up RtlpDynamicFunctionTable's RVA in ntdll via SymbolResolver
'      (same DbgHelp/PDB path VehViewer uses for LdrpVectorHandlerList).
'   2. ntdll is a KnownDLL — its base is identical in our process and in the
'      target for the current boot, so we compute the absolute VA in our
'      process and reuse it.
'   3. Self-register a probe DYNAMIC_FUNCTION_TABLE with a known-unique
'      MinimumAddress in our own process.  Walk the list-head as a
'      circular LIST_ENTRY; when we find the entry whose bytes contain our
'      probe value at offset +32 (the documented MinimumAddress offset),
'      layout is confirmed.  Unregister the probe.
'   4. Repeat the walk against the target's ntdll using ReadProcessMemory.
'
' Layout limits:
'   * x64 native only.  32-bit ntdll has a different DYNAMIC_FUNCTION_TABLE
'     layout (all ULONG_PTR fields halve to 4 bytes).
'   * Only walks the LIST_ENTRY view.  Modern ntdll ALSO maintains an AVL
'     tree at the same symbol on Win10+, but historically keeps the
'     LIST_ENTRY in sync — every dynamic entry appears in both.  If a
'     future Windows drops the list, add a tree walker here.
Public Module SehViewer

    Private Const PROCESS_QUERY_INFORMATION As UInteger = &H400UI
    ' LIMITED is enough for the VM reads we do here and lets us open PPL /
    ' low-integrity targets that would refuse the stricter flag. Keep
    ' QUERY_INFORMATION as a fallback in case LIMITED is somehow unavailable.
    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI
    Private Const PROCESS_VM_READ As UInteger = &H10UI

    ' Classic DYNAMIC_FUNCTION_TABLE offsets (winnt.h; Win7 → Win11 24H2 x64):
    '   +0    LIST_ENTRY Links            (16 bytes: Flink, Blink)
    '   +16   PRUNTIME_FUNCTION FunctionTable
    '   +24   LARGE_INTEGER TimeStamp
    '   +32   ULONG_PTR MinimumAddress
    '   +40   ULONG_PTR MaximumAddress
    '   +48   ULONG_PTR BaseAddress
    '   +56   PGET_RUNTIME_FUNCTION_CALLBACK Callback
    '   +64   PVOID Context
    '   +72   PWSTR OutOfProcessCallbackDll
    '   +80   FUNCTION_TABLE_TYPE Type    (enum, 4 bytes)
    '   +84   ULONG EntryCount
    ' Total = 88 bytes.  Verified against a self-registered probe on first use.
    Private Const DFT_SIZE As Integer = 88
    Private Const DFT_OFF_FUNCTION_TABLE As Integer = 16
    Private Const DFT_OFF_MIN_ADDRESS As Integer = 32
    Private Const DFT_OFF_MAX_ADDRESS As Integer = 40
    Private Const DFT_OFF_BASE_ADDRESS As Integer = 48
    Private Const DFT_OFF_CALLBACK As Integer = 56
    Private Const DFT_OFF_TYPE As Integer = 80
    Private Const DFT_OFF_ENTRY_COUNT As Integer = 84

    ' A unique cookie for self-probe.  Chosen so it can't collide with a
    ' realistic MinimumAddress from a real JIT / manual-map — high bits set
    ' put it outside the user-mode range.
    Private Const PROBE_MIN_ADDRESS As ULong = &HDEADBEEFCAFEBABEUL
    Private Const PROBE_MAX_ADDRESS As ULong = &HDEADBEEFCAFEC000UL

    ' ─────────────────────────────────────────────────────────────────────
    ' P/Invoke
    ' ─────────────────────────────────────────────────────────────────────
    <DllImport("kernel32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function GetModuleHandleW(lpModuleName As String) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Ansi, BestFitMapping:=False)>
    Private Function GetProcAddress(hModule As IntPtr, lpProcName As String) As IntPtr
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
    Private Const PAGE_READWRITE As UInteger = &H4UI
    Private Const PAGE_WRITECOPY As UInteger = &H8UI
    Private Const PAGE_EXECUTE_READWRITE As UInteger = &H40UI
    Private Const PAGE_EXECUTE_WRITECOPY As UInteger = &H80UI

    ' SIZE_T params use IntPtr so the native 8-byte write to the out-param
    ' lands in a correctly-sized managed slot — see the identical fix in
    ' XExeAndXDll / VehViewer for the full story.
    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function ReadProcessMemory(hProcess As IntPtr, lpBaseAddress As IntPtr,
                                       lpBuffer As Byte(), nSize As IntPtr,
                                       ByRef lpNumberOfBytesRead As IntPtr) As Boolean
    End Function

    ' RtlAddFunctionTable is straight ntdll — kernel32 doesn't re-export it
    ' but linking against ntdll.dll from managed code is fine.
    <DllImport("ntdll.dll")>
    Private Function RtlAddFunctionTable(FunctionTable As IntPtr,
                                          EntryCount As UInteger,
                                          BaseAddress As ULong) As Byte
    End Function

    <DllImport("ntdll.dll")>
    Private Function RtlDeleteFunctionTable(FunctionTable As IntPtr) As Byte
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Public result types
    ' ─────────────────────────────────────────────────────────────────────
    Public Class SehTableEntry
        Public Property Index As Integer
        Public Property NodeAddress As ULong            ' address of DYNAMIC_FUNCTION_TABLE in target
        Public Property FunctionTable As ULong          ' PRUNTIME_FUNCTION
        Public Property MinimumAddress As ULong         ' start of covered code range
        Public Property MaximumAddress As ULong         ' end of covered code range
        Public Property BaseAddress As ULong            ' HMODULE for image-registered; 0 otherwise
        Public Property Callback As ULong               ' PGET_RUNTIME_FUNCTION_CALLBACK (RF_CALLBACK only)
        Public Property EntryCount As UInteger
        Public Property TypeCode As UInteger            ' 0=RF_SORTED, 1=RF_UNSORTED, 2=RF_CALLBACK, 3=RF_KERNEL_DYNAMIC
    End Class

    Public Class SehTableResult
        Public Property Tables As New List(Of SehTableEntry)
        Public Property TableHeadVa As ULong
        Public Property ErrorMessage As String = String.Empty
    End Class

    Private ReadOnly _discoverLock As New Object()
    Private _layoutVerified As Boolean = False
    Private _rtlpDynamicFunctionTableVa As ULong = 0UL
    Private ReadOnly _selfHandle As IntPtr = New IntPtr(-1)

    ' ─────────────────────────────────────────────────────────────────────
    ' Public entry point
    ' ─────────────────────────────────────────────────────────────────────
    Public Function EnumerateDynamicFunctionTables(pid As Integer,
                                                    Optional debugAction As Action(Of String) = Nothing,
                                                    Optional ct As Threading.CancellationToken = Nothing) As SehTableResult
        Dim result As New SehTableResult()

        If IntPtr.Size <> 8 Then
            result.ErrorMessage = "SEH viewer requires a 64-bit host process."
            Return result
        End If

        ' Up-front liveness check — matches VehViewer.EnumerateVeh.  The
        ' main window's process list does not auto-refresh, so a stale
        ' PID would otherwise fail later with a misleading error.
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
            result.ErrorMessage = $"PID {pid} is no longer running — refresh the process list and pick a running target."
            Return result
        End Try

        If Not DiscoverAndVerifyLayout(debugAction) Then
            result.ErrorMessage = "Could not verify DYNAMIC_FUNCTION_TABLE layout against a self-registered probe.  See log for detail."
            Return result
        End If

        result.TableHeadVa = _rtlpDynamicFunctionTableVa

        ' LIMITED first for broader PPL / low-integrity target coverage;
        ' fall back to QUERY_INFORMATION if LIMITED is somehow refused.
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
            WalkList(hProc, _rtlpDynamicFunctionTableVa, result.Tables, debugAction, ct)

            ' RtlInstallFunctionTableCallback stores its Callback via
            ' RtlEncodeSystemPointer — same scheme as a vectored exception
            ' handler.  Decoding uses the target process's cookie, so read
            ' it once (reusing VehViewer's cookie-location discovery) and
            ' decode every RF_CALLBACK entry's Callback field in place.
            ' If cookie read fails we leave the encoded values as-is; the
            ' viewer will show them raw and the "non-image callback" red
            ' flag will fire — not ideal, but safer than printing lies.
            Dim hasRfCallback As Boolean = False
            For Each t In result.Tables
                If t.TypeCode = 2UI AndAlso t.Callback <> 0UL Then
                    hasRfCallback = True
                    Exit For
                End If
            Next
            If hasRfCallback Then
                Dim cookie As UInteger = 0UI
                Dim cookieErr As String = Nothing
                If VehViewer.TryReadTargetProcessCookie(hProc, cookie, cookieErr, debugAction) Then
                    For Each t In result.Tables
                        If t.TypeCode = 2UI AndAlso t.Callback <> 0UL Then
                            t.Callback = VehViewer.DecodeSystemPointer(t.Callback, cookie)
                        End If
                    Next
                Else
                    AppUtils.DebugLog("SEH", $"RF_CALLBACK callback decode skipped — {cookieErr}", debugAction)
                End If
            End If
        Finally
            CloseHandle(hProc)
        End Try

        Dim byType = result.Tables.GroupBy(Function(t) TypeCodeName(t.TypeCode)).
                                    OrderBy(Function(g) g.Key).
                                    Select(Function(g) $"{g.Count()}× {g.Key}").ToList()
        Dim typeHistogram As String = If(byType.Count = 0, "(none)", String.Join(", ", byType))
        Dim cancelNote As String = If(ct.IsCancellationRequested, " [cancelled]", "")
        AppUtils.DebugLog("SEH",
            $"complete [PID {pid}]{cancelNote}: {result.Tables.Count} table(s) — {typeHistogram}",
            debugAction)
        Return result
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Layout discovery — done ONCE, cached.
    '
    ' Registers a probe entry with a known-unique MinimumAddress in our own
    ' process, walks the list-head as a circular LIST_ENTRY, and confirms
    ' that the entry with our probe value at +32 turns up.  If it does, the
    ' classic DYNAMIC_FUNCTION_TABLE layout matches the running Windows
    ' build and cross-process reads at the same offsets will work.
    ' ─────────────────────────────────────────────────────────────────────
    Private Function DiscoverAndVerifyLayout(debugAction As Action(Of String)) As Boolean
        SyncLock _discoverLock
            If _layoutVerified Then Return True

            Dim ntdllBase = GetModuleHandleW("ntdll.dll")
            If ntdllBase = IntPtr.Zero Then Return False

            ' 1. Register a probe table with a distinctive MinimumAddress.
            '    A single RUNTIME_FUNCTION covering a small dummy range is
            '    enough — the OS doesn't validate the covered code until an
            '    exception actually unwinds through it.  The probe stays
            '    registered across the whole discovery pass so we can walk
            '    candidate list-heads and confirm the right one by finding it.
            Dim probeRfnBuf = Marshal.AllocHGlobal(12)
            Try
                ' RUNTIME_FUNCTION { DWORD BeginAddress; DWORD EndAddress; DWORD UnwindInfoAddress; }
                Marshal.WriteInt32(probeRfnBuf, 0, 0)
                Marshal.WriteInt32(probeRfnBuf, 4, &H10)
                Marshal.WriteInt32(probeRfnBuf, 8, 0)

                Dim addResult As Byte = RtlAddFunctionTable(probeRfnBuf, 1UI, PROBE_MIN_ADDRESS)
                If addResult = 0 Then
                    AppUtils.DebugLog("SEH", "RtlAddFunctionTable(probe) returned FALSE.", debugAction)
                    Return False
                End If

                Try
                    ' 2. Try the ntdll PDB first for RtlpDynamicFunctionTable.
                    '    Public PDBs on Win10/11 have historically stripped
                    '    this symbol, so treat a miss as expected and fall
                    '    back rather than failing.
                    Dim head As ULong = 0UL
                    Dim ntdllPath = System.IO.Path.Combine(Environment.SystemDirectory, "ntdll.dll")
                    Dim symRva As ULong = 0UL
                    If SymbolResolver.LookupSymbolRva(ntdllPath, "RtlpDynamicFunctionTable", symRva, debugAction) AndAlso symRva <> 0UL Then
                        Dim candidate As ULong = CULng(ntdllBase.ToInt64()) + symRva
                        If VerifyHeadFindsProbe(candidate, debugAction) Then
                            head = candidate
                            AppUtils.DebugLog("SEH", $"RtlpDynamicFunctionTable @ 0x{head:X} (via PDB)", debugAction)
                        End If
                    End If

                    ' 3. PDB miss (or symbol stripped) — scan RtlAddFunctionTable's
                    '    first few dozen bytes for RIP-relative LEAs.  The
                    '    function acquires an SRW lock adjacent to the list
                    '    head and dereferences the head to insert into it, so
                    '    both symbols get referenced by LEA in the prologue.
                    '    We try each candidate as a list-head; only the real
                    '    one produces a walk containing our probe.
                    If head = 0UL Then
                        head = ScanRtlAddFunctionTableForHead(ntdllBase, debugAction)
                        If head <> 0UL Then
                            AppUtils.DebugLog("SEH", $"RtlpDynamicFunctionTable @ 0x{head:X} (via pattern scan)", debugAction)
                        End If
                    End If

                    If head = 0UL Then
                        AppUtils.DebugLog("SEH",
                            "could not locate RtlpDynamicFunctionTable via PDB or pattern scan.", debugAction)
                        Return False
                    End If

                    _rtlpDynamicFunctionTableVa = head
                    _layoutVerified = True
                    Return True
                Finally
                    RtlDeleteFunctionTable(probeRfnBuf)
                End Try
            Finally
                Marshal.FreeHGlobal(probeRfnBuf)
            End Try
        End SyncLock
    End Function

    ' Walks the candidate head as a LIST_ENTRY in our own address space and
    ' returns true iff our probe entry (unique MinimumAddress) shows up.
    ' Cheap: bounded to a few thousand nodes.
    Private Function VerifyHeadFindsProbe(candidate As ULong, debugAction As Action(Of String)) As Boolean
        Dim probes As New List(Of SehTableEntry)
        WalkList(_selfHandle, candidate, probes, Nothing, Nothing)
        Return probes.Any(Function(t) t.MinimumAddress = PROBE_MIN_ADDRESS)
    End Function

    ' Reads RtlAddFunctionTable's first ~192 bytes and enumerates every
    ' `lea r64, [rip+disp32]` (REX.W | REX.WR, opcode 8D, modrm mod=00 rm=101).
    ' Each such target is a candidate for RtlpDynamicFunctionTable — could
    ' also be the adjacent SRW lock or a different global.  We filter to
    ' targets that live in an ntdll-owned writable data page, then confirm
    ' by list-walk.  The first candidate whose walk contains our probe wins.
    Private Function ScanRtlAddFunctionTableForHead(ntdllBase As IntPtr, debugAction As Action(Of String)) As ULong
        Dim fn = GetProcAddress(ntdllBase, "RtlAddFunctionTable")
        If fn = IntPtr.Zero Then
            AppUtils.DebugLog("SEH", "scan:RtlAddFunctionTable not exported (unexpected).", debugAction)
            Return 0UL
        End If

        Const ScanLen As Integer = 192
        Dim code(ScanLen - 1) As Byte
        Try
            Marshal.Copy(fn, code, 0, ScanLen)
        Catch ex As Exception
            AppUtils.DebugLog("SEH", $"scan:could not copy RtlAddFunctionTable bytes: {ex.Message}", debugAction)
            Return 0UL
        End Try

        Dim seen As New HashSet(Of ULong)
        For i As Integer = 0 To ScanLen - 7
            Dim rex As Byte = code(i)
            If rex <> &H48 AndAlso rex <> &H4C Then Continue For
            If code(i + 1) <> &H8D Then Continue For
            ' modrm: mod=00 (bits 6-7 = 00) AND rm=101 (bits 0-2 = 101) => RIP-relative
            Dim modrm As Byte = code(i + 2)
            If (modrm And &HC7) <> &H5 Then Continue For

            Dim disp32 As Integer = BitConverter.ToInt32(code, i + 3)
            Dim nextRip As ULong = CULng(fn.ToInt64()) + CULng(i) + 7UL
            Dim target As ULong = CULng(CLng(nextRip) + CLng(disp32))

            If Not seen.Add(target) Then Continue For
            If Not IsInNtdllWritable(target, ntdllBase) Then Continue For

            If VerifyHeadFindsProbe(target, debugAction) Then Return target
        Next
        Return 0UL
    End Function

    Private Function IsInNtdllWritable(addr As ULong, ntdllBase As IntPtr) As Boolean
        Dim mbi As MEMORY_BASIC_INFORMATION = Nothing
        Dim mbiSize = New IntPtr(Marshal.SizeOf(GetType(MEMORY_BASIC_INFORMATION)))
        If VirtualQuery(New IntPtr(CLng(addr)), mbi, mbiSize) = IntPtr.Zero Then Return False
        If mbi.AllocationBase <> ntdllBase Then Return False
        If mbi.State <> MEM_COMMIT Then Return False
        Return (mbi.Protect And PAGE_READWRITE) <> 0UI OrElse
               (mbi.Protect And PAGE_WRITECOPY) <> 0UI OrElse
               (mbi.Protect And PAGE_EXECUTE_READWRITE) <> 0UI OrElse
               (mbi.Protect And PAGE_EXECUTE_WRITECOPY) <> 0UI
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Walk the LIST_ENTRY head as a circular doubly-linked list.  headVa is
    ' the address of the LIST_ENTRY inside RtlpDynamicFunctionTable; each
    ' DYNAMIC_FUNCTION_TABLE starts with its own LIST_ENTRY (Links at +0),
    ' so a node's address equals its Links address.
    ' ─────────────────────────────────────────────────────────────────────
    Private Sub WalkList(hProc As IntPtr, headVa As ULong, out As List(Of SehTableEntry),
                          debugAction As Action(Of String),
                          ct As Threading.CancellationToken)
        Const MaxNodes As Integer = 4096

        Dim headBytes(15) As Byte
        If Not ReadBytes(hProc, New IntPtr(CLng(headVa)), headBytes) Then
            AppUtils.DebugLog("SEH", $"read of list head at 0x{headVa:X} failed.", debugAction)
            Return
        End If
        Dim firstFlink As ULong = BitConverter.ToUInt64(headBytes, 0)
        If firstFlink = 0UL OrElse firstFlink = headVa Then Return    ' empty list

        Dim node As ULong = firstFlink
        Dim idx As Integer = 0
        Dim entryBuf(DFT_SIZE - 1) As Byte
        While node <> 0UL AndAlso node <> headVa AndAlso idx < MaxNodes AndAlso Not ct.IsCancellationRequested
            If Not ReadBytes(hProc, New IntPtr(CLng(node)), entryBuf) Then
                AppUtils.DebugLog("SEH", $"read of node 0x{node:X} failed; aborting walk.", debugAction)
                Return
            End If

            Dim minAddr As ULong = BitConverter.ToUInt64(entryBuf, DFT_OFF_MIN_ADDRESS)
            Dim maxAddr As ULong = BitConverter.ToUInt64(entryBuf, DFT_OFF_MAX_ADDRESS)

            ' Sanity guard: a byte-shifted misread produces Min > Max.  When
            ' that happens during discovery (self-walk) DiscoverAndVerify-
            ' Layout will notice the probe didn't match and abort; during
            ' cross-process walk we skip the bad row and keep going.
            If maxAddr < minAddr Then
                AppUtils.DebugLog("SEH", $"skipping node 0x{node:X} — Max < Min (likely layout drift).", debugAction)
            Else
                out.Add(New SehTableEntry With {
                    .Index = idx,
                    .NodeAddress = node,
                    .FunctionTable = BitConverter.ToUInt64(entryBuf, DFT_OFF_FUNCTION_TABLE),
                    .MinimumAddress = minAddr,
                    .MaximumAddress = maxAddr,
                    .BaseAddress = BitConverter.ToUInt64(entryBuf, DFT_OFF_BASE_ADDRESS),
                    .Callback = BitConverter.ToUInt64(entryBuf, DFT_OFF_CALLBACK),
                    .TypeCode = BitConverter.ToUInt32(entryBuf, DFT_OFF_TYPE),
                    .EntryCount = BitConverter.ToUInt32(entryBuf, DFT_OFF_ENTRY_COUNT)
                })
                idx += 1
            End If

            node = BitConverter.ToUInt64(entryBuf, 0)     ' Flink of THIS node
        End While

        If idx = MaxNodes Then
            AppUtils.DebugLog("SEH", $"walk truncated at {MaxNodes} nodes.", debugAction)
        End If
    End Sub

    Public Function TypeCodeName(t As UInteger) As String
        Select Case t
            Case 0UI : Return "RF_SORTED"
            Case 1UI : Return "RF_UNSORTED"
            Case 2UI : Return "RF_CALLBACK"
            Case 3UI : Return "RF_KERNEL_DYNAMIC"
            Case Else : Return $"0x{t:X}"
        End Select
    End Function

    Private Function ReadBytes(hProc As IntPtr, addr As IntPtr, buf As Byte()) As Boolean
        Dim readN As IntPtr = IntPtr.Zero
        Return ReadProcessMemory(hProc, addr, buf, New IntPtr(buf.Length), readN) AndAlso
               readN.ToInt64() = CLng(buf.Length)
    End Function

End Module
