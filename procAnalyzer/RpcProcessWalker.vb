Option Strict On
Option Infer On

Imports System.IO
Imports System.Runtime.InteropServices

' Phase-2a foundation for the per-process rpcrt4 walker.
'
' Attaches to a target PID with PROCESS_VM_READ + PROCESS_QUERY_LIMITED_INFORMATION,
' locates rpcrt4.dll in its module list, resolves a set of well-known rpcrt4
' globals via PDB (through SymbolResolver.LookupSymbolRva) and returns each
' one's target-space VA plus the dereferenced pointer at that VA.
'
' 2a intentionally stops at "resolved and dereferenced pointers".  Walking
' the SIMPLE_DICT and RPC_ADDRESS / RPC_INTERFACE records they point at is
' phase 2b / 2c work — those layouts are undocumented and version-fragile,
' and I want to prove the address-resolution plumbing lands correctly before
' adding hardcoded struct offsets.
'
' Bitness note: 2a supports x64 host + x64 target only.  A WOW64 target's
' rpcrt4 lives in \SysWOW64\rpcrt4.dll and its pointers are 32-bit — a
' different codepath the phase-2b walker will grow when needed.  For now
' a non-native target is refused with a clear message.
Public Module RpcProcessWalker

    ' ─────────────────────────────────────────────────────────────────────
    ' Public API surface
    ' ─────────────────────────────────────────────────────────────────────

    ' The rpcrt4 root globals we want as walker entry points.  Naming has
    ' shifted several times across Windows builds — RpcView-era names
    ' (RpcpAddressDict / RpcpInterfaceDict) are gone on Win 10.0.26200; the
    ' modern (current-build-observed) globals below are AssociationDict,
    ' AddressList / AddressListLock, and GlobalManagementInterface.  Each
    ' row lists candidates in preferred-name order — we take the first hit.
    '
    ' If a Windows update renames one, the walker's post-lookup diagnostic
    ' logs the plain-C globals matching *Dict*, *ddress*, *nterface*, plus
    ' the Rpcp* / g_* / List* prefixes — enough to spot the new name and
    ' add it here without a code archaeology dig.
    Public ReadOnly DefaultRpcrt4Globals As (Label As String, Candidates As String())() = {
        ("AddressList",
            New String() {"AddressList", "gAddressList", "g_AddressList",
                          "RpcpAddressList", "RpcpAddressDict", "AddressDict"}),
        ("AddressListLock",
            New String() {"AddressListLock", "gAddressListLock", "g_AddressListLock"}),
        ("AssociationDict",
            New String() {"AssociationDict", "gAssociationDict", "g_AssociationDict"}),
        ("GlobalMgmtInterface",
            New String() {"GlobalManagementInterface", "gGlobalManagementInterface", "g_GlobalManagementInterface"}),
        ("InterfaceDict",
            New String() {"RpcpInterfaceDict", "InterfaceDict", "gInterfaceDict",
                          "FwRtIfDict", "FwRtIfDictCopy"})
    }

    Public Class ResolvedGlobal
        Public Property Label As String = String.Empty   ' short conceptual name shown in UI
        Public Property SymbolName As String = String.Empty ' actual PDB symbol we matched
        Public Property CandidatesTried As String = String.Empty
        Public Property Rva As ULong                     ' 0 if not resolved
        Public Property TargetVa As ULong                ' rpcrt4Base + Rva
        Public Property DereferencedPtr As ULong         ' *(PVOID*)TargetVa; 0 if read failed
        Public Property ResolveError As String           ' Nothing on success
        Public Property ReadError As String              ' Nothing on success

        ' Hex window: 64 bytes read starting at TargetVa (embedded-struct
        ' view) and — when the deref pointer is non-null and sane — 64
        ' bytes at DereferencedPtr too (pointed-to-struct view).  These
        ' let the UI show the actual memory shape at each global so we can
        ' distinguish "empty pointer" from "embedded struct starting with
        ' a null field" without a second attach.
        Public Property PeekBytes As Byte()
        Public Property DereferencedPeek As Byte()
    End Class

    ' ─────────────────────────────────────────────────────────────────────
    ' Phase 2b: SIMPLE_DICT reader
    ' ─────────────────────────────────────────────────────────────────────
    ' Legacy rpcrt4 layout (x64), still current on Win 10/11 for the dicts
    ' we've observed:
    '   struct SIMPLE_DICT {
    '     PVOID*  Array;         // 0x00 — heap array of Used PVOIDs, or NULL
    '     ULONG   Size;          // 0x08 — allocated slot count (0 = never grown)
    '     ULONG   Used;          // 0x0C — currently-populated slots
    '     ULONG   SizeIncrement; // 0x10 — growth stride
    '   };
    ' 24 bytes total after ULONG padding.  A struct that fails the sanity
    ' filter (Size > MaxSaneSize, Used > Size, Array outside a valid VA
    ' range while Used > 0) means we're reading something other than a
    ' SIMPLE_DICT and the caller shouldn't trust the entry list.
    Public Const SimpleDictSize As Integer = 24
    Public Const SimpleDictMaxSaneSize As UInteger = 262144UI  ' 256K slots
    Public Const SimpleDictMaxWalkEntries As Integer = 4096    ' UI safety cap

    Public Class SimpleDict
        Public Property SourceVa As ULong        ' where in the target we read the header
        Public Property ArrayPtr As ULong        ' Array field
        Public Property Size As UInteger
        Public Property Used As UInteger
        Public Property SizeIncrement As UInteger
        Public Property LooksSane As Boolean     ' passed the bounds/sanity filter
        Public Property SanityNote As String     ' populated when LooksSane = False
        Public Property Entries As New List(Of SimpleDictEntry)()
        Public Property ReadError As String
    End Class

    Public Class SimpleDictEntry
        Public Property Index As Integer         ' slot index in Array (0..Used-1)
        Public Property SlotVa As ULong          ' address of the array slot itself
        Public Property EntryPtr As ULong        ' pointer value read from that slot
        Public Property Peek As Byte()           ' 32 bytes read at EntryPtr (Nothing if entry is null / read failed)
        Public Property ReadError As String
    End Class

    Public Class RpcProcessAttachment
        Public Property Pid As Integer
        Public Property ProcessName As String = String.Empty
        Public Property Rpcrt4Base As ULong
        Public Property Rpcrt4Size As UInteger
        Public Property Rpcrt4Path As String = String.Empty
        Public Property IsWow64 As Boolean
        Public Property IsTargetX64 As Boolean
        Public Property AttachError As String            ' populated on OpenProcess / discovery failure
        Public Property Globals As New List(Of ResolvedGlobal)()
    End Class

    ' ─────────────────────────────────────────────────────────────────────
    ' P/Invoke
    ' ─────────────────────────────────────────────────────────────────────

    Private Const PROCESS_VM_READ As UInteger = &H10UI
    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI

    ' Image machine constants from IMAGE_FILE_MACHINE_*.  Used by
    ' IsWow64Process2 to tell us the process and native architectures.
    Private Const IMAGE_FILE_MACHINE_UNKNOWN As UShort = 0
    Private Const IMAGE_FILE_MACHINE_I386 As UShort = &H14C
    Private Const IMAGE_FILE_MACHINE_AMD64 As UShort = &H8664
    Private Const IMAGE_FILE_MACHINE_ARM64 As UShort = &HAA64

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function OpenProcess(dwDesiredAccess As UInteger,
                                 bInheritHandle As Boolean,
                                 dwProcessId As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function CloseHandle(hObject As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function ReadProcessMemory(hProcess As IntPtr,
                                       lpBaseAddress As IntPtr,
                                       lpBuffer As Byte(),
                                       nSize As IntPtr,
                                       ByRef lpNumberOfBytesRead As IntPtr) As Boolean
    End Function

    ' IsWow64Process2 (Win10+) — first out-param carries IMAGE_FILE_MACHINE_*
    ' of the emulation (or UNKNOWN when the process runs natively), second
    ' carries the host machine's native architecture.  Preferred over
    ' IsWow64Process, which can't disambiguate ARM64 vs AMD64 hosts.
    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function IsWow64Process2(hProcess As IntPtr,
                                     ByRef pProcessMachine As UShort,
                                     ByRef pNativeMachine As UShort) As Boolean
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Main entry point
    ' ─────────────────────────────────────────────────────────────────────

    ' Attach to `pid`, find rpcrt4, and resolve every entry in `symbolSets`
    ' (defaults to DefaultRpcrt4Globals) to its target-VA and dereferenced
    ' pointer.  Each set is (Label, Candidates) — we try the candidate names
    ' in order and take the first one whose PDB lookup succeeds.  Never
    ' throws — every failure route is captured onto the returned attachment
    ' via AttachError or per-symbol ResolveError / ReadError, so the UI can
    ' render a diagnostic view for any target.
    Public Function AttachAndProbe(pid As Integer,
                                   Optional symbolSets As IEnumerable(Of (Label As String, Candidates As String())) = Nothing,
                                   Optional debugAction As Action(Of String) = Nothing) As RpcProcessAttachment
        Dim att As New RpcProcessAttachment() With {.Pid = pid}
        Try
            att.ProcessName = Process.GetProcessById(pid).ProcessName
        Catch
            ' Fine — the process may be gone or refuse OpenProcess.  We'll
            ' surface the specific failure below.
        End Try

        ' Pre-flight the symbol cache location so the log tells us up front
        ' whether the on-disk PDB store even exists — most "err 126" reports
        ' from LookupSymbolRva ultimately trace back to symsrv silently
        ' failing to write to a non-existent / read-only cache directory.
        LogSymbolCachePreflight(debugAction)

        Dim hProc = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            att.AttachError = $"OpenProcess failed (Win32 error {Marshal.GetLastWin32Error()}).  Elevate ProcAnalyzer, or the target is a protected process."
            Return att
        End If

        Try
            ' Bitness probe.  A WOW64 target needs a different rpcrt4 (32-bit)
            ' plus 4-byte pointer reads; refuse it up front rather than silently
            ' handing back garbage pointers.
            Dim procMachine As UShort, nativeMachine As UShort
            If IsWow64Process2(hProc, procMachine, nativeMachine) Then
                att.IsWow64 = (procMachine <> IMAGE_FILE_MACHINE_UNKNOWN)
                att.IsTargetX64 = (Not att.IsWow64) AndAlso (nativeMachine = IMAGE_FILE_MACHINE_AMD64)
            Else
                ' Fall back — assume x64 native, note the failure.
                att.IsTargetX64 = True
                AppUtils.DebugLog("RpcWalker", $"IsWow64Process2 failed for PID {pid}: {Marshal.GetLastWin32Error()}", debugAction)
            End If

            If att.IsWow64 Then
                att.AttachError = $"Target is a WOW64 (32-bit) process — phase 2a supports x64 targets only.  Skipping."
                Return att
            End If

            ' Find rpcrt4 in the target's module list.  ProcessModuleSnapshot
            ' already handles the Toolhelp → psapi fallback for packaged and
            ' AppContainer targets, so we don't have to.
            Dim modules = ProcessModuleSnapshot.Enumerate(pid, hProc)
            Dim rpcrt4 = modules?.FirstOrDefault(Function(m) String.Equals(m.Name, "rpcrt4.dll", StringComparison.OrdinalIgnoreCase))
            If rpcrt4 Is Nothing Then
                att.AttachError = "rpcrt4.dll is not loaded in this process (or the module list was unavailable)."
                Return att
            End If

            att.Rpcrt4Base = CULng(rpcrt4.BaseAddress.ToInt64())
            att.Rpcrt4Size = rpcrt4.Size
            att.Rpcrt4Path = If(rpcrt4.FullPath, String.Empty)

            ' Resolve every requested global.  LookupSymbolRva reuses the
            ' bundled dbghelp + symbol cache, so a cold session downloads the
            ' rpcrt4 PDB once and every subsequent attach in this session is
            ' fast.
            Dim sets = If(symbolSets, DefaultRpcrt4Globals)
            Dim anyResolved = False
            For Each entry In sets
                Dim g As New ResolvedGlobal() With {
                    .Label = entry.Label,
                    .CandidatesTried = String.Join(", ", entry.Candidates)
                }
                If String.IsNullOrEmpty(att.Rpcrt4Path) Then
                    g.ResolveError = "rpcrt4 on-disk path unknown"
                    att.Globals.Add(g)
                    Continue For
                End If

                Dim rva As ULong = 0UL
                Dim matched As String = Nothing
                For Each candidate In entry.Candidates
                    If SymbolResolver.LookupSymbolRva(att.Rpcrt4Path, candidate, rva, debugAction) Then
                        matched = candidate
                        Exit For
                    End If
                Next

                If matched Is Nothing Then
                    g.ResolveError = $"none of {{ {g.CandidatesTried} }} found in PDB (build renamed the symbol, or PDB download failed — check the symbol cache path in the log)"
                    att.Globals.Add(g)
                    Continue For
                End If

                g.SymbolName = matched
                g.Rva = rva
                g.TargetVa = att.Rpcrt4Base + rva
                anyResolved = True

                ' Deref one pointer-sized value at the target VA.  For a
                ' healthy pointer-to-dict global (SIMPLE_DICT*) this is a
                ' heap pointer to the dict struct we'll walk in phase 2b;
                ' for an embedded-dict global the same 8 bytes are the
                ' dict's Array field.  The hex peeks below let the UI show
                ' which shape we've hit.
                Dim ptrValue As ULong = 0UL
                Dim readErr As String = Nothing
                If TryReadUlong(hProc, g.TargetVa, ptrValue, readErr) Then
                    g.DereferencedPtr = ptrValue
                Else
                    g.ReadError = readErr
                End If

                ' 64-byte peek at TargetVa — shows embedded-struct layouts
                ' (SIMPLE_DICT / RTL_CRITICAL_SECTION / RPC_SERVER_INTERFACE
                ' when embedded) without a second attach.
                Dim peekErr As String = Nothing
                g.PeekBytes = TryReadBytes(hProc, g.TargetVa, 64, peekErr)

                ' Second 64-byte peek at DereferencedPtr — shows the
                ' pointed-to struct when the global is a PVOID*.  Skip on
                ' null / obviously-not-a-pointer values.
                If IsPlausibleUserAddress(g.DereferencedPtr) Then
                    Dim derefErr As String = Nothing
                    g.DereferencedPeek = TryReadBytes(hProc, g.DereferencedPtr, 64, derefErr)
                End If
                att.Globals.Add(g)
            Next

            ' Zero resolutions is the "either the PDB didn't download or the
            ' public build strips these globals" case.  Distinguish the two
            ' post-hoc: check the cache and enumerate a broad dict-shaped
            ' mask to reveal what the PDB actually contains.  This is the
            ' honest answer to "why can't you find RpcpAddressDict?" —
            ' either the PDB is empty of it, or symsrv gave us nothing.
            If Not anyResolved AndAlso debugAction IsNot Nothing Then
                LogPostLookupDiagnostics(att.Rpcrt4Path, debugAction)
            End If
        Finally
            CloseHandle(hProc)
        End Try
        Return att
    End Function

    ' Called only when every configured symbol candidate missed.  Two goals:
    '   1. Say whether an rpcrt4.pdb ever landed in the cache after the
    '      failed lookups (proves whether the download actually happened).
    '   2. Enumerate any symbol whose name contains "Dict" / "Address" /
    '      "Interface" so we can see what the PDB really carries and update
    '      DefaultRpcrt4Globals for the current Windows build.
    Private Sub LogPostLookupDiagnostics(rpcrt4Path As String, debugAction As Action(Of String))
        Dim cache = AppSettings.SymbolCachePath
        Dim pdbSubtree = Path.Combine(cache, "rpcrt4.pdb")
        Dim pdbPresent = Directory.Exists(pdbSubtree)
        AppUtils.DebugLog("RpcWalker",
            $"Post-lookup: rpcrt4.pdb subtree {If(pdbPresent, "exists", "still missing")} at {pdbSubtree}",
            debugAction)

        If Not pdbPresent Then
            AppUtils.DebugLog("RpcWalker",
                "PDB never landed — likely symsrv/network issue.  Try in an elevated shell, verify symbol_server_url in settings.json, and check whether msdl.microsoft.com is reachable.",
                debugAction)
            Return
        End If

        ' PDB is there — the RpcView-era names just moved.  Sample the
        ' shape with two passes:
        '
        '   Pass 1 — feature-shaped masks (*Dict*, *ddress*, *nterface*)
        '            filtered to plain C-style globals: names without "::",
        '            "<", or "`" — C++ methods and template instantiations
        '            are dispatch code, not data we can dereference.
        '   Pass 2 — prefix-shaped masks (Rpcp*, g_*, RpcServer*, TheRpc*)
        '            unfiltered.  Catches root-of-runtime globals (e.g. a
        '            singleton RPC_SERVER pointer) that don't happen to
        '            contain any of the pass-1 substrings.
        '
        ' Each pass logs the full count and up to 40 hits; that's enough
        ' bandwidth to spot the singleton or replacement dict without
        ' spamming.  The user pastes the log back and we update
        ' DefaultRpcrt4Globals with the surviving names.
        Dim featureMasks = {"*Dict*", "*ddress*", "*nterface*", "*List*"}
        Dim prefixMasks = {"Rpcp*", "g_*", "RpcServer*", "TheRpc*", "AddressList*", "Association*"}
        Dim shownAny As Boolean = False

        For Each mask In featureMasks
            Dim hits = SymbolResolver.EnumerateMatchingSymbols(rpcrt4Path, mask, debugAction)
            Dim globals = hits.Where(AddressOf IsPlainCGlobalName).ToList()
            AppUtils.DebugLog("RpcWalker",
                $"'{mask}': {hits.Count} total, {globals.Count} plain-C globals (showing first 40 of those)",
                debugAction)
            For Each hit In globals.Take(40)
                AppUtils.DebugLog("RpcWalker", $"  {hit.Name}  (RVA 0x{hit.Rva:X})", debugAction)
            Next
            If globals.Count > 0 Then shownAny = True
        Next

        For Each mask In prefixMasks
            Dim hits = SymbolResolver.EnumerateMatchingSymbols(rpcrt4Path, mask, debugAction)
            AppUtils.DebugLog("RpcWalker",
                $"'{mask}': {hits.Count} matches (showing first 40)",
                debugAction)
            For Each hit In hits.Take(40)
                AppUtils.DebugLog("RpcWalker", $"  {hit.Name}  (RVA 0x{hit.Rva:X})", debugAction)
            Next
            If hits.Count > 0 Then shownAny = True
        Next

        If Not shownAny Then
            AppUtils.DebugLog("RpcWalker",
                "The public PDB carries no *Dict*/*ddress*/*nterface* globals AND no Rpcp*/g_*/RpcServer*/TheRpc* symbols — Microsoft has fully stripped rpcrt4's internal state from the public PDB on this build.  Phase 2 will need a build-specific offset database, RpcView-style.",
                debugAction)
        End If
    End Sub

    ' Filter helper: is this a plain C-style global name (something we can
    ' dereference via ReadProcessMemory), rather than a C++ method / template
    ' instantiation / MSVC synthetic (::`vftable', ::filt$0, etc.)?
    Private Function IsPlainCGlobalName(hit As (Name As String, Rva As ULong)) As Boolean
        If String.IsNullOrEmpty(hit.Name) Then Return False
        If hit.Name.Contains("::") Then Return False
        If hit.Name.Contains("<") Then Return False
        If hit.Name.Contains("`") Then Return False
        Return True
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Read helpers
    ' ─────────────────────────────────────────────────────────────────────

    ' One-shot pre-flight the log-reader can lean on: prints the resolved
    ' cache path plus whether it exists, whether it's writable, and whether
    ' an rpcrt4.pdb subtree is already there.  Auto-creates the directory
    ' if it doesn't exist yet — otherwise symsrv's first write attempt
    ' fails silently and every symbol lookup returns ERROR_MOD_NOT_FOUND.
    Private Sub LogSymbolCachePreflight(debugAction As Action(Of String))
        If debugAction Is Nothing Then Return
        Dim cache = AppSettings.SymbolCachePath
        If String.IsNullOrEmpty(cache) Then
            AppUtils.DebugLog("RpcWalker", "Symbol cache path is empty (no AppData?) — LookupSymbolRva will fail.", debugAction)
            Return
        End If

        Dim existed = Directory.Exists(cache)
        If Not existed Then
            Try
                Directory.CreateDirectory(cache)
            Catch ex As Exception
                AppUtils.DebugLog("RpcWalker", $"Symbol cache '{cache}' does not exist and could not be created: {ex.Message}", debugAction)
                Return
            End Try
        End If

        Dim writable As Boolean = False
        Try
            Dim probe = Path.Combine(cache, ".rpcwalker-write-probe")
            File.WriteAllText(probe, "")
            File.Delete(probe)
            writable = True
        Catch
            writable = False
        End Try

        Dim rpcrt4Cached = Directory.Exists(Path.Combine(cache, "rpcrt4.pdb"))
        AppUtils.DebugLog("RpcWalker",
            $"Symbol cache: {cache} (existed={existed}, writable={writable}, rpcrt4.pdb subtree present={rpcrt4Cached})",
            debugAction)
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' Phase 2b: opens the target, walks the SIMPLE_DICT rooted at (or
    ' pointed to by) `rootVa`, and returns up to SimpleDictMaxWalkEntries
    ' entries with a 32-byte peek at each.  `interpretation`:
    '   "pointer" — read the dict struct at *(PVOID*)rootVa (typical for
    '               AssociationDict-style globals).
    '   "embedded" — read the dict struct at rootVa (typical for globals
    '               where the SIMPLE_DICT lives inline in .data).
    ' On any failure the returned SimpleDict has LooksSane = False and
    ' SanityNote / ReadError set — the UI renders those instead of
    ' pretending we got a list back.
    ' ─────────────────────────────────────────────────────────────────────
    Public Function WalkSimpleDict(pid As Integer,
                                   rootVa As ULong,
                                   interpretation As String,
                                   Optional maxEntries As Integer = 256) As SimpleDict
        Dim result As New SimpleDict()
        If pid <= 0 OrElse rootVa = 0UL Then
            result.SanityNote = "invalid pid or root VA"
            Return result
        End If

        Dim hProc = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            result.ReadError = $"OpenProcess failed ({Marshal.GetLastWin32Error()})"
            Return result
        End If

        Try
            Dim dictVa As ULong = rootVa
            If String.Equals(interpretation, "pointer", StringComparison.OrdinalIgnoreCase) Then
                Dim ptrErr As String = Nothing
                Dim deref As ULong
                If Not TryReadUlong(hProc, rootVa, deref, ptrErr) Then
                    result.ReadError = ptrErr
                    Return result
                End If
                If deref = 0UL Then
                    result.SanityNote = "pointer at root is NULL — dict is empty or never initialised"
                    Return result
                End If
                If Not IsPlausibleUserAddress(deref) Then
                    result.SanityNote = $"dereferenced pointer 0x{deref:X16} is not a plausible user-space VA"
                    Return result
                End If
                dictVa = deref
            End If
            result.SourceVa = dictVa

            ' Header read.
            Dim hdrErr As String = Nothing
            Dim hdr = TryReadBytes(hProc, dictVa, SimpleDictSize, hdrErr)
            If hdr Is Nothing Then
                result.ReadError = If(hdrErr, "unknown ReadProcessMemory failure at dict header")
                Return result
            End If
            result.ArrayPtr = BitConverter.ToUInt64(hdr, 0)
            result.Size = BitConverter.ToUInt32(hdr, 8)
            result.Used = BitConverter.ToUInt32(hdr, 12)
            result.SizeIncrement = BitConverter.ToUInt32(hdr, 16)

            ' Sanity filter.  Kept conservative — a genuine SIMPLE_DICT
            ' never has Used > Size or Size > 256K in any rpcrt4 dict I've
            ' seen; if we're mis-interpreting some other struct as a dict,
            ' one of these usually catches it.
            If result.Size > SimpleDictMaxSaneSize Then
                result.SanityNote = $"Size={result.Size} exceeds sanity cap ({SimpleDictMaxSaneSize}); probably not a SIMPLE_DICT"
                Return result
            End If
            If result.Used > result.Size Then
                result.SanityNote = $"Used={result.Used} > Size={result.Size}; probably not a SIMPLE_DICT"
                Return result
            End If
            If result.Used > 0 AndAlso Not IsPlausibleUserAddress(result.ArrayPtr) Then
                result.SanityNote = $"Array=0x{result.ArrayPtr:X16} not plausible (Used={result.Used}); probably not a SIMPLE_DICT"
                Return result
            End If

            result.LooksSane = True

            Dim toRead = CInt(Math.Min(CULng(result.Used), CULng(Math.Min(maxEntries, SimpleDictMaxWalkEntries))))
            For i As Integer = 0 To toRead - 1
                Dim slotVa = result.ArrayPtr + CULng(i) * 8UL
                Dim entry As New SimpleDictEntry() With {.Index = i, .SlotVa = slotVa}

                Dim slotErr As String = Nothing
                Dim entryPtr As ULong
                If TryReadUlong(hProc, slotVa, entryPtr, slotErr) Then
                    entry.EntryPtr = entryPtr
                    If IsPlausibleUserAddress(entryPtr) Then
                        Dim peekErr As String = Nothing
                        entry.Peek = TryReadBytes(hProc, entryPtr, 32, peekErr)
                        If entry.Peek Is Nothing Then entry.ReadError = peekErr
                    End If
                Else
                    entry.ReadError = slotErr
                End If
                result.Entries.Add(entry)
            Next
        Finally
            CloseHandle(hProc)
        End Try
        Return result
    End Function

    ' Cheap heuristic for "this looks like a user-space VA on x64 Windows".
    ' User space is 0x00000000_00010000 .. 0x00007FFF_FFFFFFFF (positive
    ' canonical half); anything outside that range is either kernel-space,
    ' negative-canonical, or too low to be a valid VirtualAlloc result.
    Private Function IsPlausibleUserAddress(va As ULong) As Boolean
        If va < &H10000UL Then Return False
        If va > &H7FFFFFFFFFFFUL Then Return False
        Return True
    End Function

    ' Fixed-length ReadProcessMemory into a fresh byte[].  Returns Nothing
    ' on any short read or Win32 failure, with `err` populated.
    Private Function TryReadBytes(hProc As IntPtr, targetVa As ULong, count As Integer, ByRef err As String) As Byte()
        err = Nothing
        If count <= 0 Then Return New Byte(-1) {}
        Dim buf(count - 1) As Byte
        Dim bytesRead As IntPtr
        Dim ok = ReadProcessMemory(hProc, New IntPtr(CLng(targetVa)), buf, New IntPtr(count), bytesRead)
        If Not ok Then
            err = $"ReadProcessMemory failed at 0x{targetVa:X16} (Win32 error {Marshal.GetLastWin32Error()})"
            Return Nothing
        End If
        If bytesRead.ToInt64() <> count Then
            err = $"short read at 0x{targetVa:X16} ({bytesRead.ToInt64()} of {count} bytes)"
            Return Nothing
        End If
        Return buf
    End Function

    ' 8-byte pointer read.  ReadProcessMemory is happy to return short reads
    ' near page boundaries so we insist on the full 8 bytes before trusting
    ' the value.
    Private Function TryReadUlong(hProc As IntPtr, targetVa As ULong, ByRef value As ULong, ByRef err As String) As Boolean
        value = 0UL
        err = Nothing
        Dim buf(7) As Byte
        Dim bytesRead As IntPtr
        Dim ok = ReadProcessMemory(hProc, New IntPtr(CLng(targetVa)), buf, New IntPtr(8), bytesRead)
        If Not ok Then
            err = $"ReadProcessMemory failed at 0x{targetVa:X16} (Win32 error {Marshal.GetLastWin32Error()})"
            Return False
        End If
        If bytesRead.ToInt64() <> 8 Then
            err = $"short read at 0x{targetVa:X16} ({bytesRead.ToInt64()} of 8 bytes)"
            Return False
        End If
        value = BitConverter.ToUInt64(buf, 0)
        Return True
    End Function

End Module
