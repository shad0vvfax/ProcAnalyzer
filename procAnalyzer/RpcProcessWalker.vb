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
    ' shifted several times across Windows builds — the RpcView-era names
    ' (RpcpAddressDict / RpcpInterfaceDict) are gone on Win 10.0.26200; the
    ' modern set is the one observed in Microsoft's public PDB via the
    ' post-lookup / Dump-symbols enumeration.  Each row lists candidates
    ' in preferred-name order — we take the first hit.
    '
    ' Grouped roughly:
    '   • Registration roots  — dictionaries / tables that hold servers,
    '     addresses, transports, security providers, objects, thread pool
    '   • Configuration       — the built-in management interface record,
    '     the firewall table
    '   • Activity counters   — non-zero values immediately tell us
    '     whether the target actually does RPC as client or server
    '
    ' If a Windows update renames one, the walker's post-lookup diagnostic
    ' logs the plain-C globals matching *Dict*, *ddress*, *nterface*, *List*,
    ' *Hash*, *Table*, plus the Rpcp* / g_* / gp* / Async* prefixes — enough
    ' to spot a rename without a code archaeology dig.
    ' Rows are grouped conceptually (registration roots first, then
    ' configuration, then activity counters) — VB doesn't allow comments
    ' inside a collection initializer, so the grouping is implicit in the
    ' declaration order rather than tagged inline.
    Public ReadOnly DefaultRpcrt4Globals As (Label As String, Candidates As String())() = {
        ("AddressList",
            New String() {"AddressList", "gAddressList", "g_AddressList",
                          "RpcpAddressList", "RpcpAddressDict", "AddressDict"}),
        ("AddressListLock",
            New String() {"AddressListLock", "gAddressListLock", "g_AddressListLock"}),
        ("AssociationDict",
            New String() {"AssociationDict", "gAssociationDict", "g_AssociationDict"}),
        ("ObjectTable",
            New String() {"ObjectTable", "gObjectTable", "g_ObjectTable"}),
        ("TransportTable",
            New String() {"TransportTable", "gTransportTable"}),
        ("ThreadListHead",
            New String() {"ThreadListHead", "gThreadListHead"}),
        ("ProviderList",
            New String() {"ProviderList", "gProviderList"}),
        ("GlobalMgmtInterface",
            New String() {"GlobalManagementInterface", "gGlobalManagementInterface", "g_GlobalManagementInterface"}),
        ("FwRtIfDict",
            New String() {"FwRtIfDict", "FwRtIfDictCopy"}),
        ("pFirewallTable",
            New String() {"pFirewallTable"}),
        ("AsyncCallsMade",
            New String() {"AsyncCallsMade"}),
        ("AsyncCallsReceived",
            New String() {"AsyncCallsReceived"}),
        ("AsyncPipeCallsMade",
            New String() {"AsyncPipeCallsMade"}),
        ("AsyncPipeCallsReceived",
            New String() {"AsyncPipeCallsReceived"})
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

        ' 128-byte peek at SourceVa, populated on every walk (including the
        ' cases where sanity checking rejected the struct as a SIMPLE_DICT).
        ' Lets the UI show the raw layout when the parse fails so the
        ' operator can eyeball what the struct actually is — hash table,
        ' LIST_ENTRY head, custom container, etc.
        Public Property SourcePeek As Byte()

        ' Container kind that produced this result — SimpleDict / ListEntry /
        ' HashDirectory / CriticalSection.  Lets the UI phrase the header
        ' correctly regardless of which walker ran.
        Public Property Kind As ContainerKind = ContainerKind.SimpleDict

        ' One-line verdict rendered at the top of each walk section — a
        ' human-readable "what the walker thinks it found".  Populated by
        ' every walker/inspector before returning.  Lets the operator read
        ' the pass/fail answer first, before scrolling past dozens of
        ' entries and raw-hex rows.
        Public Property Verdict As String = String.Empty
    End Class

    Public Class SimpleDictEntry
        Public Property Index As Integer         ' slot index in Array (0..Used-1)
        Public Property SlotVa As ULong          ' address of the array slot itself
        Public Property EntryPtr As ULong        ' first 8 bytes read from that slot (may be a tag, not a pointer)
        Public Property SlotPeek As Byte()       ' `stride` bytes read AT SlotVa — the raw slot record (tag/ptr/etc.)
        Public Property Peek As Byte()           ' 128 bytes at EntryPtr (Nothing when EntryPtr isn't a plausible user VA)
        Public Property ReadError As String

        ' Populated by the typed decoders when WalkSimpleDict is called with
        ' a decoderKind.  Kind names the type ("PROVIDER", "LRPC_CASSOCIATION*",
        ' "OBJECT-guess"), Summary is a one-liner for the entries grid, and
        ' Details / Notes drive the hex-pane's typed section.
        Public Property Kind As String = String.Empty
        Public Property TypedSummary As String = String.Empty
        Public Property TypedDetails As New List(Of (Name As String, Value As String))()
        Public Property TypedNotes As New List(Of String)()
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

        ' Full module inventory of the target, captured once at attach.
        ' Used by the object decoder to classify callback / DLL-base
        ' pointers as "modname+0xoffset" instead of raw VAs.
        Public Property LoadedModules As List(Of ProcessModuleSnapshot.ModuleRecord)
    End Class

    ' Shared cache — the module list of the target currently being walked.
    ' Set by AttachAndProbe before it hands the attachment back; consulted
    ' by ClassifyPointerAsModuleOffset() during typed decoding.  A per-walk
    ' field is acceptable because each walk runs single-threaded end-to-end.
    Private _currentTargetModules As List(Of ProcessModuleSnapshot.ModuleRecord) = Nothing
    Private _currentTargetWow64 As Boolean = False

    ' Per-session cache for FormatModuleSymbol: va -> formatted
    ' "modname!symbol+0xDisp" (or "modname+0xoffset" when symbol
    ' resolution fails, or "" when the VA isn't in any loaded module).
    ' Cleared at every AttachAndProbe so a fresh target starts clean.
    ' SymbolResolver.LookupSymbolAtRva is relatively expensive (SymInit +
    ' SymLoadModuleEx per call) so this cache is important when the same
    ' callback VA shows up in multiple decoder entries.
    Private _symbolTagCache As New Dictionary(Of ULong, String)()

    ' Known heap-fill / debug-fill / past-array noise patterns.  When a
    ' struct's bytes repeat one of these for the first 16 bytes it's
    ' almost certainly freed, uninitialised, or past-the-array-end — the
    ' decoder should bail out and emit a [DEAD] marker instead of parsing
    ' the bytes as a real record.  Patterns are 4-byte LE repeating
    ' sequences — the ones Windows's debug CRT and the MSVC compiler use.
    Private ReadOnly _deadMagicPatterns As (Pattern As Byte(), Name As String)() = {
        (New Byte() {&HCC, &HCC, &HCC, &HCC}, "0xCCCCCCCC (uninit stack / debug fill)"),
        (New Byte() {&HCD, &HCD, &HCD, &HCD}, "0xCDCDCDCD (uninit heap)"),
        (New Byte() {&HFE, &HEE, &HFE, &HEE}, "0xFEEEFEEE (freed heap)"),
        (New Byte() {&HFD, &HFD, &HFD, &HFD}, "0xFDFDFDFD (heap tail guard)"),
        (New Byte() {&HAB, &HAB, &HAB, &HAB}, "0xABABABAB (heap tail LFH)"),
        (New Byte() {&HBA, &HAD, &HF0, &HD}, "0xBAADF00D (uninit LocalAlloc)"),
        (New Byte() {&HDE, &HAD, &HBE, &HEF}, "0xDEADBEEF (freed marker)"),
        (New Byte() {&HDE, &HAD, &HDE, &HAD}, "0xDEADDEAD (DeadLand)"),
        (New Byte() {&HEF, &HBE, &HAD, &HDE}, "0xEFBEADDE (byte-swapped 0xDEADBEEF)")
    }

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
        _symbolTagCache.Clear()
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

            ' WOW64 support: attach, symbol resolution, hex peeks, and
            ' generic container walks all work — the target's rpcrt4 lives
            ' at %WINDIR%\SysWOW64\rpcrt4.dll and its symbol names match
            ' the 64-bit build.  The typed decoders switch to arch-aware
            ' offset paths on WOW64: LIST_ENTRY / SIMPLE_DICT / RTL_CS use
            ' verified pointer-shrunk offsets; the Thread decoder uses
            ' scan-based probes for UUID/Name/State; Provider / Association
            ' / Object use best-guess pointer-shrunk offsets with per-entry
            ' "unvalidated" notes, since we don't yet have populated x86
            ' Provider/Object tables to spot-check against.
            If att.IsWow64 Then
                LogIfSet(debugAction, $"Target is WOW64 (x86-on-x64) — attaching with 32-bit rpcrt4.  Typed decoders use arch-aware offsets (Thread verified on Battle.net; Provider/Association/Object are best-guess until populated x86 targets validate them).")
            End If

            ' Find rpcrt4 in the target's module list.  ProcessModuleSnapshot
            ' already handles the Toolhelp → psapi fallback for packaged and
            ' AppContainer targets, so we don't have to.  Keep the full
            ' module list around too — the decoders use it to classify
            ' callback pointers as "modname+0xoffset".
            Dim modules = ProcessModuleSnapshot.Enumerate(pid, hProc)
            att.LoadedModules = modules
            _currentTargetModules = modules
            Dim rpcrt4 = modules?.FirstOrDefault(Function(m) String.Equals(m.Name, "rpcrt4.dll", StringComparison.OrdinalIgnoreCase))
            If rpcrt4 Is Nothing Then
                att.AttachError = "rpcrt4.dll is not loaded in this process (or the module list was unavailable)."
                Return att
            End If

            att.Rpcrt4Base = CULng(rpcrt4.BaseAddress.ToInt64())
            att.Rpcrt4Size = rpcrt4.Size
            att.Rpcrt4Path = If(rpcrt4.FullPath, String.Empty)

            ' WOW64 targets report their rpcrt4 path as "C:\Windows\System32\RPCRT4.dll"
            ' from the 32-bit process's own view (the filesystem redirector maps
            ' System32 → SysWOW64 for them).  Opening that path from our 64-bit
            ' walker gets the *64-bit* rpcrt4 — whose RVAs differ from the 32-bit
            ' build, breaking every symbol resolution.  Override to the explicit
            ' SysWOW64 path, which reads the 32-bit DLL directly from any bitness.
            If att.IsWow64 Then
                Dim winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows)
                If Not String.IsNullOrEmpty(winDir) Then
                    Dim wow64Path = IO.Path.Combine(winDir, "SysWOW64", "rpcrt4.dll")
                    If IO.File.Exists(wow64Path) Then
                        LogIfSet(debugAction, $"WOW64 target: overriding rpcrt4 symbol path from '{att.Rpcrt4Path}' to '{wow64Path}' (32-bit DLL for correct RVAs).")
                        att.Rpcrt4Path = wow64Path
                    Else
                        LogIfSet(debugAction, $"WOW64 target: expected SysWOW64\rpcrt4.dll at '{wow64Path}' but file was not found.  Symbol resolution will use the target-reported path and produce wrong RVAs.")
                    End If
                End If
            End If

            _currentTargetWow64 = att.IsWow64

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

                ' Deref one pointer-sized value at the target VA.  On x64
                ' that's 8 bytes; on WOW64 targets the 32-bit rpcrt4 stores
                ' 4-byte pointers, so reading 8 bytes would splice in the
                ' next field's bytes and produce a nonsense value.
                Dim ptrValue As ULong = 0UL
                Dim readErr As String = Nothing
                If TryReadTargetPtr(hProc, g.TargetVa, att.IsWow64, ptrValue, readErr) Then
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
    ' Known type kinds understood by the typed decoders.  Values are the
    ' strings callers pass as `decoderKind`; matched case-insensitively.
    Public Const DecoderKindProvider As String = "provider"
    Public Const DecoderKindAssociation As String = "association"
    Public Const DecoderKindObject As String = "object"
    Public Const DecoderKindThread As String = "thread"
    Public Const DecoderKindAddress As String = "address"
    Public Const DecoderKindTransport As String = "transport"
    Public Const DecoderKindFirewall As String = "firewall"

    ' Container kinds understood by the unified WalkContainer entry point.
    ' SimpleDict is the classic PVOID*/Size/Used array; ListEntry follows a
    ' Windows LIST_ENTRY Flink chain until it loops back to the head;
    ' HashDirectory reads an array of LIST_ENTRY* buckets and walks each
    ' non-sentinel bucket's chain; CriticalSection is a leaf inspection —
    ' single "entry" that decodes an RTL_CRITICAL_SECTION in place.
    ' Scalar reads a ULONG/ULONG64 at a VA — for the Async*Calls* counters.
    ' RpcServerInterface decodes the documented RPC_SERVER_INTERFACE struct
    ' embedded at a VA — for GlobalMgmtInterface.
    Public Enum ContainerKind
        SimpleDict
        ListEntry
        HashDirectory
        CriticalSection
        Scalar
        RpcServerInterface
        FixedArray
    End Enum

    Public Function WalkSimpleDict(pid As Integer,
                                   rootVa As ULong,
                                   interpretation As String,
                                   Optional maxEntries As Integer = 256,
                                   Optional entryStride As Integer = 8,
                                   Optional decoderKind As String = Nothing,
                                   Optional log As Action(Of String) = Nothing) As SimpleDict
        Dim result As New SimpleDict()
        If pid <= 0 OrElse rootVa = 0UL Then
            result.SanityNote = "invalid pid or root VA"
            Return result
        End If
        ' Min stride is one PVOID: 4 on x86 (WOW64), 8 on x64.  A caller
        ' passing stride=4 on x64 has almost certainly made a mistake
        ' (there's nothing 4-byte wide in x64 rpcrt4 dicts) — keep the
        ' minimum tied to arch so the sanity gate stays a real check
        ' instead of a permanent floor.
        Dim minStride = If(IsCurrentTargetWow64(), 4, 8)
        If entryStride < minStride OrElse entryStride > 256 Then
            result.SanityNote = $"entryStride {entryStride} out of range [{minStride}..256] on this arch"
            Return result
        End If
        LogIfSet(log, $"WalkSimpleDict: pid={pid} rootVa=0x{rootVa:X16} interp={interpretation} stride={entryStride} decoder={If(decoderKind, "(none)")}")

        Dim hProc = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            result.ReadError = $"OpenProcess failed ({Marshal.GetLastWin32Error()})"
            LogIfSet(log, result.ReadError)
            Return result
        End If

        Dim isWow64 = IsCurrentTargetWow64()
        ' entryStride is the caller's responsibility: it names the record
        ' width, and for tagged records that shrinks with arch (e.g.
        ' ProviderList is 16 on x64 with u64/u64, 8 on x86 with u32/u32).
        ' Blanket "shrink stride 8 → 4 on WOW64" is wrong for ProviderList
        ' on x86 where 8 IS the record width, so we do NOT auto-adjust —
        ' every caller that dispatches by Label picks the arch-correct
        ' stride itself, and manual walkers pick ArchPtrSize when they
        ' mean "plain PVOID slot".

        Try
            ' Pre-populate SourcePeek with 128 bytes at the ROOT VA so the
            ' banner's "see raw hex below" advice always has something to
            ' show, even on the early-return paths (NULL deref, bad VA).
            ' Overwritten below with the dict-struct bytes when the walker
            ' makes it past the deref.
            Dim preErr As String = Nothing
            result.SourceVa = rootVa
            result.SourcePeek = TryReadBytes(hProc, rootVa, 128, preErr)
            If result.SourcePeek Is Nothing Then
                LogIfSet(log, $"  root-VA pre-peek failed: {preErr}")
            End If

            Dim dictVa As ULong = rootVa
            If String.Equals(interpretation, "pointer", StringComparison.OrdinalIgnoreCase) Then
                Dim ptrErr As String = Nothing
                Dim deref As ULong
                If Not TryReadTargetPtr(hProc, rootVa, isWow64, deref, ptrErr) Then
                    result.ReadError = ptrErr
                    Return result
                End If
                If deref = 0UL Then
                    result.SanityNote = "pointer at root is NULL — dict is empty or never initialised (hex below is the root VA, which holds the NULL pointer)"
                    Return result
                End If
                If Not IsPlausibleUserAddress(deref) Then
                    result.SanityNote = $"dereferenced pointer 0x{deref:X16} is not a plausible user-space VA (hex below is the root VA, which holds the bad pointer)"
                    Return result
                End If
                dictVa = deref
            End If
            result.SourceVa = dictVa

            ' Peek 128 bytes at the dict struct — surfaced by the UI
            ' regardless of whether the SIMPLE_DICT parse works, so a
            ' non-dict struct (hash-table / LIST_ENTRY / custom container)
            ' is still visible as raw hex instead of an empty pane.
            ' Only overwrite the pre-populated root-VA peek on success —
            ' keep the root bytes visible if this dict-struct read fails.
            Dim wideErr As String = Nothing
            Dim dictBytes = TryReadBytes(hProc, dictVa, 128, wideErr)
            If dictBytes IsNot Nothing Then
                result.SourcePeek = dictBytes
            Else
                LogIfSet(log, $"  SourceVa peek failed: {wideErr} — keeping root-VA peek")
            End If

            ' Header read — 16 bytes on x86, 24 on x64.
            Dim hdrSize = ArchSimpleDictHdrSize(isWow64)
            Dim hdrErr As String = Nothing
            Dim hdr = TryReadBytes(hProc, dictVa, hdrSize, hdrErr)
            If hdr Is Nothing Then
                result.ReadError = If(hdrErr, "unknown ReadProcessMemory failure at dict header")
                Return result
            End If
            result.ArrayPtr = ArchReadPtrFromBytes(hdr, ArchSimpleDictArrayOff(isWow64), isWow64)
            result.Size = ArchReadUlongFromBytes(hdr, ArchSimpleDictSizeOff(isWow64))
            result.Used = ArchReadUlongFromBytes(hdr, ArchSimpleDictUsedOff(isWow64))
            result.SizeIncrement = ArchReadUlongFromBytes(hdr, ArchSimpleDictIncOff(isWow64))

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

            ' Validated on real svchost: TransportTable and FwRtIfDict read
            ' Size=Used=0 (so the Used-vs-Size and Array checks pass) but
            ' SizeIncrement is a stray heap pointer / huge value bleeding
            ' in from the next field — because the struct at this VA is a
            ' different shape (fixed-size array / unused region).  A real
            ' SIMPLE_DICT's SizeIncrement is a small growth stride (we've
            ' never seen > 32 in practice); anything above a few hundred
            ' is almost certainly not this struct.
            If result.Size = 0UI AndAlso result.Used = 0UI AndAlso result.SizeIncrement > 1024UI Then
                result.SanityNote = $"Size=Used=0 and SizeIncrement=0x{result.SizeIncrement:X} is implausibly large (looks like a stray pointer / bleed-in from the next field); this VA is probably not a SIMPLE_DICT"
                Return result
            End If

            result.LooksSane = True

            Dim toRead = CInt(Math.Min(CULng(result.Used), CULng(Math.Min(maxEntries, SimpleDictMaxWalkEntries))))
            LogIfSet(log, $"  header: Array=0x{result.ArrayPtr:X16} Size={result.Size} Used={result.Used} — walking {toRead} entries at stride {entryStride}")
            For i As Integer = 0 To toRead - 1
                Dim slotVa = result.ArrayPtr + CULng(i) * CULng(entryStride)
                Dim entry As New SimpleDictEntry() With {.Index = i, .SlotVa = slotVa}

                ' Peek `entryStride` bytes at the slot — for plain-PVOID
                ' dicts that's just the pointer; for tagged records it's
                ' the whole inline record (kind/pointer/etc.).
                Dim slotPeekErr As String = Nothing
                entry.SlotPeek = TryReadBytes(hProc, slotVa, entryStride, slotPeekErr)
                If entry.SlotPeek Is Nothing Then
                    entry.ReadError = slotPeekErr
                    LogIfSet(log, $"  slot#{i} @ 0x{slotVa:X16}: {slotPeekErr}")
                    result.Entries.Add(entry)
                    Continue For
                End If

                ' First pointer-width bytes as a candidate pointer.  For
                ' classic SIMPLE_DICT this IS the entry; for tagged records
                ' this is the tag (which typically fails
                ' IsPlausibleUserAddress) and the real pointer lives further
                ' in — the decoder handles that.
                If entry.SlotPeek.Length >= ArchPtrSize(isWow64) Then
                    entry.EntryPtr = ArchReadPtrFromBytes(entry.SlotPeek, 0, isWow64)
                End If
                If IsPlausibleUserAddress(entry.EntryPtr) Then
                    Dim peekErr As String = Nothing
                    entry.Peek = TryReadBytes(hProc, entry.EntryPtr, 128, peekErr)
                    If entry.Peek Is Nothing Then entry.ReadError = peekErr
                End If

                ' Dispatch to typed decoder if one was requested.  The decoder
                ' populates Kind / TypedSummary / TypedDetails / TypedNotes and
                ' may issue extra RPM reads (following payload pointers) — all
                ' logged.
                If Not String.IsNullOrEmpty(decoderKind) Then
                    Try
                        DispatchDecoder(decoderKind, hProc, entry, log)
                    Catch ex As Exception
                        entry.TypedNotes.Add($"decoder threw: {ex.GetType().Name}: {ex.Message}")
                        LogIfSet(log, $"  slot#{i}: decoder threw: {ex.Message}")
                    End Try
                End If
                result.Entries.Add(entry)
            Next
            LogIfSet(log, $"WalkSimpleDict: done, {result.Entries.Count} entries collected.")
            result.Verdict = BuildSimpleDictVerdict(result, decoderKind)
        Finally
            CloseHandle(hProc)
        End Try
        Return result
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Unified dispatch entry point.  UI callers construct one of these per
    ' click; the walker picks the right underlying routine based on `kind`.
    ' Extra params are only meaningful for some kinds:
    '   SimpleDict      — uses interpretation, entryStride
    '   ListEntry       — rootVa IS the head; other params ignored
    '   HashDirectory   — rootVa is where the bucket array starts (caller
    '                     adds any header offset before calling)
    '   CriticalSection — rootVa is the crit-section VA; leaf inspection
    ' ─────────────────────────────────────────────────────────────────────
    Public Function WalkContainer(pid As Integer,
                                  kind As ContainerKind,
                                  rootVa As ULong,
                                  Optional interpretation As String = "pointer",
                                  Optional entryStride As Integer = 8,
                                  Optional decoderKind As String = Nothing,
                                  Optional maxEntries As Integer = 256,
                                  Optional log As Action(Of String) = Nothing) As SimpleDict
        ' On WOW64 the decoders switch to arch-aware offset tables
        ' (pointer-shrunk from x64 by the standard rules: PVOID 8→4,
        ' LIST_ENTRY 16→8, UNICODE_STRING 16→8, GUID stays 16, ULONG stays
        ' 4).  The x86 layouts are best-guess and not yet verified against
        ' a private PDB — each decoded entry carries an explicit "x86
        ' unvalidated" note so the operator can spot-check against the raw
        ' hex.  If a layout turns out wrong on a given build, add a note
        ' here and adjust the offset table in the decoder body.
        If IsCurrentTargetWow64() AndAlso Not String.IsNullOrEmpty(decoderKind) Then
            LogIfSet(log, $"WalkContainer: WOW64 target — decoder '{decoderKind}' will use x86 (pointer-shrunk) offsets.  Verify against hex.")
        End If

        Select Case kind
            Case ContainerKind.SimpleDict
                Return WalkSimpleDict(pid, rootVa, interpretation, maxEntries, entryStride, decoderKind, log)
            Case ContainerKind.ListEntry
                Return WalkListEntry(pid, rootVa, decoderKind, maxEntries, log)
            Case ContainerKind.HashDirectory
                Return WalkHashDirectory(pid, rootVa, decoderKind, maxEntries, log)
            Case ContainerKind.CriticalSection
                Return InspectCriticalSection(pid, rootVa, log)
            Case ContainerKind.Scalar
                Return InspectScalar(pid, rootVa, log)
            Case ContainerKind.RpcServerInterface
                Return InspectRpcServerInterface(pid, rootVa, log)
            Case ContainerKind.FixedArray
                ' entryStride is the record width (bytes); maxEntries caps
                ' how many records to read.  interpretation is ignored —
                ' the walker always reads rootVa as the array's embedded
                ' start address (the common shape in rpcrt4's .data).
                Return WalkFixedArray(pid, rootVa, entryStride, maxEntries, decoderKind, log)
            Case Else
                Dim r As New SimpleDict() With {.Kind = kind, .SourceVa = rootVa}
                r.SanityNote = $"unknown container kind: {kind}"
                Return r
        End Select
    End Function

    ' Authoritative WOW64 flag captured at attach time.  Path-parsing the
    ' target's rpcrt4.FullPath is unreliable — WOW64 targets report their
    ' 32-bit DLL as living under System32 (via the file-system redirector),
    ' so a path check returns False when the process is actually WOW64.
    Private Function IsCurrentTargetWow64() As Boolean
        Return _currentTargetWow64
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' LIST_ENTRY chain walker.
    ' Reads the head at `headVa` (16 bytes: Flink@0, Blink@8), then follows
    ' Flink through each entry until we cycle back to the head or exceed
    ' maxEntries.  Each entry gets a 128-byte peek of its containing record.
    ' ─────────────────────────────────────────────────────────────────────
    Public Function WalkListEntry(pid As Integer,
                                  headVa As ULong,
                                  Optional decoderKind As String = Nothing,
                                  Optional maxEntries As Integer = 256,
                                  Optional log As Action(Of String) = Nothing) As SimpleDict
        Dim result As New SimpleDict() With {.Kind = ContainerKind.ListEntry, .SourceVa = headVa}
        If pid <= 0 OrElse headVa = 0UL Then
            result.SanityNote = "invalid pid or head VA"
            Return result
        End If
        LogIfSet(log, $"WalkListEntry: pid={pid} headVa=0x{headVa:X16} decoder={If(decoderKind, "(none)")}")

        Dim hProc = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            result.ReadError = $"OpenProcess failed ({Marshal.GetLastWin32Error()})"
            LogIfSet(log, result.ReadError)
            Return result
        End If

        Dim isWow64 = IsCurrentTargetWow64()
        Dim ptrSize = ArchPtrSize(isWow64)

        Try
            Dim headErr As String = Nothing
            result.SourcePeek = TryReadBytes(hProc, headVa, 128, headErr)

            Dim headFlink As ULong, headBlink As ULong
            Dim readErr As String = Nothing
            If Not TryReadTargetPtr(hProc, headVa, isWow64, headFlink, readErr) Then
                result.ReadError = readErr
                LogIfSet(log, $"  read Flink at head failed: {readErr}")
                Return result
            End If
            If Not TryReadTargetPtr(hProc, headVa + CULng(ptrSize), isWow64, headBlink, readErr) Then
                result.ReadError = readErr
                LogIfSet(log, $"  read Blink at head failed: {readErr}")
                Return result
            End If

            result.ArrayPtr = headFlink
            result.LooksSane = True
            LogIfSet(log, $"  head: Flink=0x{headFlink:X16} Blink=0x{headBlink:X16}")

            If headFlink = headVa Then
                result.SanityNote = "list is empty (Flink loops back to head)"
                LogIfSet(log, "  list is empty (Flink loops back to head)")
                Return result
            End If

            ' Cycle detection — a chain node can point back to itself
            ' (empty-bucket sentinel reached via an outer chain) or to an
            ' earlier node in the chain.  Without tracking visited VAs we
            ' silently loop until maxEntries.  Validated on msrdc PID 29212
            ' ObjectTable head at 0x7FFEDEC34388, whose first Flink
            ' (0x0000025E334DC940) is a bucket head that self-references —
            ' the old walker emitted 256 identical rows.
            Dim seen As New HashSet(Of ULong)()
            Dim current = headFlink
            Dim idx As Integer = 0
            While idx < maxEntries AndAlso current <> headVa
                If Not IsPlausibleUserAddress(current) Then
                    LogIfSet(log, $"  entry #{idx} @ 0x{current:X16} not a plausible VA — aborting walk")
                    Exit While
                End If
                If Not seen.Add(current) Then
                    LogIfSet(log, $"  entry #{idx} @ 0x{current:X16} already visited — chain has a cycle, stopping walk")
                    result.SanityNote = $"chain cycled at entry #{idx}: 0x{current:X16} points back to an earlier node (bucket sentinel or stale link)"
                    Exit While
                End If

                Dim entry As New SimpleDictEntry() With {
                    .Index = idx,
                    .SlotVa = current,
                    .EntryPtr = current
                }
                Dim peekErr As String = Nothing
                entry.Peek = TryReadBytes(hProc, current, 128, peekErr)
                If entry.Peek IsNot Nothing AndAlso entry.Peek.Length >= 32 Then
                    Dim sp(31) As Byte
                    Array.Copy(entry.Peek, 0, sp, 0, 32)
                    entry.SlotPeek = sp
                End If
                If entry.Peek Is Nothing Then
                    entry.ReadError = peekErr
                    result.Entries.Add(entry)
                    LogIfSet(log, $"  entry #{idx} @ 0x{current:X16}: {peekErr}")
                    Exit While
                End If

                If Not String.IsNullOrEmpty(decoderKind) Then
                    Try
                        DispatchDecoder(decoderKind, hProc, entry, log)
                    Catch ex As Exception
                        entry.TypedNotes.Add($"decoder threw: {ex.GetType().Name}: {ex.Message}")
                        LogIfSet(log, $"  entry #{idx}: decoder threw: {ex.Message}")
                    End Try
                End If

                result.Entries.Add(entry)
                current = ArchReadPtrFromBytes(entry.Peek, 0, isWow64)
                idx += 1
            End While

            result.Used = CUInt(result.Entries.Count)
            result.Size = result.Used
            LogIfSet(log, $"WalkListEntry: done, {result.Entries.Count} entries collected.")
            result.Verdict = BuildListEntryVerdict(result, headFlink, headVa)
        Finally
            CloseHandle(hProc)
        End Try
        Return result
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Hash-directory walker.
    ' Reads `maxBuckets` pointers at `dirVa`, picks the most-common pointer
    ' as the "empty bucket" sentinel, then walks each non-sentinel bucket
    ' as a LIST_ENTRY chain.  Bucket walks are depth-capped separately so
    ' one pathological chain can't monopolise the total entry budget.
    '
    ' Confidence: MEDIUM — the sentinel heuristic assumes most buckets are
    ' empty on lightly-loaded tables.  On a saturated table the "sentinel"
    ' might be a real bucket that happens to repeat, but that's rare in
    ' practice for rpcrt4-internal tables.
    ' ─────────────────────────────────────────────────────────────────────
    Public Function WalkHashDirectory(pid As Integer,
                                      dirVa As ULong,
                                      Optional decoderKind As String = Nothing,
                                      Optional maxEntries As Integer = 256,
                                      Optional log As Action(Of String) = Nothing,
                                      Optional maxBuckets As Integer = 64) As SimpleDict
        Dim result As New SimpleDict() With {.Kind = ContainerKind.HashDirectory, .SourceVa = dirVa}
        If pid <= 0 OrElse dirVa = 0UL Then
            result.SanityNote = "invalid pid or directory VA"
            Return result
        End If
        LogIfSet(log, $"WalkHashDirectory: pid={pid} dirVa=0x{dirVa:X16} decoder={If(decoderKind, "(none)")} maxBuckets={maxBuckets}")

        Dim hProc = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            result.ReadError = $"OpenProcess failed ({Marshal.GetLastWin32Error()})"
            Return result
        End If

        Dim isWow64 = IsCurrentTargetWow64()
        Dim ptrSize = ArchPtrSize(isWow64)

        Try
            Dim byteLen = maxBuckets * ptrSize
            Dim readErr As String = Nothing
            Dim bucketBytes = TryReadBytes(hProc, dirVa, byteLen, readErr)
            If bucketBytes IsNot Nothing AndAlso bucketBytes.Length >= 128 Then
                Dim sp(127) As Byte
                Array.Copy(bucketBytes, 0, sp, 0, 128)
                result.SourcePeek = sp
            Else
                result.SourcePeek = bucketBytes
            End If
            If bucketBytes Is Nothing Then
                result.ReadError = readErr
                LogIfSet(log, $"  read directory failed: {readErr}")
                Return result
            End If

            Dim buckets As New List(Of ULong)()
            For i As Integer = 0 To maxBuckets - 1
                buckets.Add(ArchReadPtrFromBytes(bucketBytes, i * ptrSize, isWow64))
            Next

            ' Sentinel detection.  NULL is treated as "unused slot", not as
            ' the shared "empty bucket" sentinel — otherwise a directory
            ' with lots of unused slots picks 0 and then walks every real
            ' non-null bucket (including the actual sentinel) as if it were
            ' data, blowing the entry budget.  Rule: find the most-common
            ' NON-NULL, plausible-VA value; that's the sentinel.  Both NULL
            ' and this sentinel are skipped when walking.
            Dim nonNullBuckets = buckets.Where(
                Function(v) v <> 0UL AndAlso IsPlausibleUserAddress(v)).ToList()
            Dim sentinel As ULong = 0UL
            If nonNullBuckets.Count > 0 Then
                Dim g = nonNullBuckets.GroupBy(Function(x) x) _
                                      .OrderByDescending(Function(gg) gg.Count()) _
                                      .First()
                ' Only treat it as a shared sentinel if it appears at least
                ' twice — a one-off pointer is more likely real data.
                If g.Count() >= 2 Then sentinel = g.Key
            End If
            Dim nullSlots = buckets.Where(Function(v) v = 0UL).Count()
            Dim sentinelHits = If(sentinel = 0UL, 0, buckets.Where(Function(v) v = sentinel).Count())
            LogIfSet(log, $"  bucket-value analysis: {nullSlots} NULL slots + " &
                          If(sentinel <> 0UL,
                             $"sentinel 0x{sentinel:X16} × {sentinelHits}",
                             "no non-null sentinel detected"))
            result.ArrayPtr = sentinel
            result.Size = CUInt(maxBuckets)

            ' Deduplicate: walking chains that share tail structure (or
            ' hitting a real cycle) can otherwise revisit entries indefinitely.
            Dim seen As New HashSet(Of ULong)()
            Dim nonEmpty As Integer = 0
            Dim idx As Integer = 0
            For bucketIdx As Integer = 0 To maxBuckets - 1
                Dim bucketPtr = buckets(bucketIdx)
                If bucketPtr = 0UL Then Continue For
                If bucketPtr = sentinel Then Continue For
                If Not IsPlausibleUserAddress(bucketPtr) Then Continue For

                nonEmpty += 1
                Dim slotVa = dirVa + CULng(bucketIdx * ptrSize)
                LogIfSet(log, $"  bucket #{bucketIdx} @ 0x{slotVa:X16}: 0x{bucketPtr:X16} — walking chain")

                Dim current = bucketPtr
                Dim depth As Integer = 0
                While idx < maxEntries AndAlso depth < 32
                    If Not IsPlausibleUserAddress(current) Then
                        LogIfSet(log, $"    chain node #{depth} @ 0x{current:X16} not plausible — aborting this chain")
                        Exit While
                    End If
                    If Not seen.Add(current) Then
                        LogIfSet(log, $"    chain node #{depth} @ 0x{current:X16} already seen — chain converges, stopping")
                        Exit While
                    End If

                    Dim entry As New SimpleDictEntry() With {
                        .Index = idx,
                        .SlotVa = current,
                        .EntryPtr = current
                    }
                    Dim peekErr2 As String = Nothing
                    entry.Peek = TryReadBytes(hProc, current, 128, peekErr2)
                    If entry.Peek IsNot Nothing AndAlso entry.Peek.Length >= 32 Then
                        Dim sp2(31) As Byte
                        Array.Copy(entry.Peek, 0, sp2, 0, 32)
                        entry.SlotPeek = sp2
                    End If
                    ' Increment `idx` before every possible add so consecutive
                    ' bucket walks don't reuse the same index when a chain
                    ' aborts on the first read.
                    idx += 1
                    If entry.Peek Is Nothing Then
                        entry.ReadError = peekErr2
                        result.Entries.Add(entry)
                        Exit While
                    End If

                    If Not String.IsNullOrEmpty(decoderKind) Then
                        Try
                            DispatchDecoder(decoderKind, hProc, entry, log)
                        Catch ex As Exception
                            entry.TypedNotes.Add($"decoder threw: {ex.Message}")
                        End Try
                    End If
                    result.Entries.Add(entry)

                    Dim nextP = ArchReadPtrFromBytes(entry.Peek, 0, isWow64)
                    If nextP = slotVa OrElse nextP = bucketPtr Then
                        LogIfSet(log, $"    chain looped back at depth {depth + 1}")
                        Exit While
                    End If
                    current = nextP
                    depth += 1
                End While
            Next

            result.Used = CUInt(nonEmpty)
            result.LooksSane = True
            LogIfSet(log, $"WalkHashDirectory: {result.Entries.Count} entries across {nonEmpty} non-empty buckets (of {maxBuckets} scanned)")
            result.Verdict = BuildHashDirVerdict(result, maxBuckets, sentinel, nullSlots)
        Finally
            CloseHandle(hProc)
        End Try
        Return result
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' RTL_CRITICAL_SECTION leaf inspector.
    ' Reads the 40-byte struct at `va`, decodes it, and returns a single
    ' "entry" so the existing viewer form can render it just like any walk.
    ' ─────────────────────────────────────────────────────────────────────
    Public Function InspectCriticalSection(pid As Integer, va As ULong, Optional log As Action(Of String) = Nothing) As SimpleDict
        Dim result As New SimpleDict() With {.Kind = ContainerKind.CriticalSection, .SourceVa = va}
        If pid <= 0 OrElse va = 0UL Then
            result.SanityNote = "invalid pid or VA"
            Return result
        End If
        LogIfSet(log, $"InspectCriticalSection: pid={pid} va=0x{va:X16}")

        Dim isWow64 = IsCurrentTargetWow64()
        Dim hProc = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            result.ReadError = $"OpenProcess failed ({Marshal.GetLastWin32Error()})"
            Return result
        End If
        Try
            Dim err As String = Nothing
            result.SourcePeek = TryReadBytes(hProc, va, 64, err)
            If result.SourcePeek Is Nothing Then
                result.ReadError = err
                LogIfSet(log, $"  read failed: {err}")
                Return result
            End If

            Dim entry As New SimpleDictEntry() With {
                .Index = 0,
                .SlotVa = va,
                .EntryPtr = va,
                .Kind = "RTL_CRITICAL_SECTION",
                .SlotPeek = result.SourcePeek
            }
            DecodeCriticalSectionBytes(result.SourcePeek, entry.TypedDetails, entry.TypedNotes, isWow64)
            entry.TypedSummary = String.Join("  ",
                entry.TypedDetails.Take(3).Select(Function(kv) $"{kv.Name}={kv.Value}"))

            ' Invariants: a real RTL_CRITICAL_SECTION has DebugInfo = -1
            ' (RTL_CRITICAL_SECTION_FLAG_NO_DEBUG_INFO sentinel) or a valid
            ' heap pointer; LockCount is >= -1 (never-locked = -1).  All-zero
            ' bytes mean "never initialised" which is a legit state but
            ' useful to call out.
            Dim ptr = ArchPtrSize(isWow64)
            Dim debugInfo = ArchReadPtrFromBytes(result.SourcePeek, 0, isWow64)
            Dim lockCount = BitConverter.ToInt32(result.SourcePeek, ptr)
            Dim sentinel = If(isWow64, CULng(&HFFFFFFFFUI), &HFFFFFFFFFFFFFFFFUL)
            Dim debugLooksOk = (debugInfo = sentinel) OrElse (debugInfo = 0UL) OrElse IsPlausibleUserAddress(debugInfo)
            AssertInvariant(entry, debugLooksOk,
                            "DebugInfo is sentinel / NULL / plausible VA",
                            $"0x{debugInfo:X}",
                            $"0x{debugInfo:X} is none of -1, NULL, or a user VA")
            AssertInvariant(entry, lockCount >= -1,
                            "LockCount >= -1",
                            $"{lockCount}",
                            $"{lockCount} is less than -1 — field may be wrong offset")

            result.Entries.Add(entry)
            result.LooksSane = True
            result.Used = 1UI
            result.Size = 1UI
            LogIfSet(log, $"InspectCriticalSection: done — {entry.TypedSummary}")
            Dim lockNote = entry.TypedNotes.FirstOrDefault()
            result.Verdict = $"RTL_CRITICAL_SECTION leaf — {If(String.IsNullOrEmpty(lockNote), entry.TypedSummary, lockNote)}"
        Finally
            CloseHandle(hProc)
        End Try
        Return result
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Scalar leaf inspector — for the Async*Calls* ULONG counters.
    ' Reads 16 bytes at the VA and surfaces both u32 and u64 interpretations
    ' so the operator can tell at a glance whether the counter is a 32-bit
    ' or 64-bit field.  All four Async* counters have been 32-bit on every
    ' build we've seen; the u64 line is a sanity check, not a format pick.
    ' ─────────────────────────────────────────────────────────────────────
    Public Function InspectScalar(pid As Integer, va As ULong, Optional log As Action(Of String) = Nothing) As SimpleDict
        Dim result As New SimpleDict() With {.Kind = ContainerKind.Scalar, .SourceVa = va}
        If pid <= 0 OrElse va = 0UL Then
            result.SanityNote = "invalid pid or VA"
            Return result
        End If
        LogIfSet(log, $"InspectScalar: pid={pid} va=0x{va:X16}")

        Dim hProc = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            result.ReadError = $"OpenProcess failed ({Marshal.GetLastWin32Error()})"
            Return result
        End If
        Try
            Dim err As String = Nothing
            result.SourcePeek = TryReadBytes(hProc, va, 16, err)
            If result.SourcePeek Is Nothing Then
                result.ReadError = err
                LogIfSet(log, $"  read failed: {err}")
                Return result
            End If

            Dim u32 = BitConverter.ToUInt32(result.SourcePeek, 0)
            Dim u64 = BitConverter.ToUInt64(result.SourcePeek, 0)
            Dim entry As New SimpleDictEntry() With {
                .Index = 0,
                .SlotVa = va,
                .EntryPtr = va,
                .Kind = "SCALAR",
                .SlotPeek = result.SourcePeek
            }
            entry.TypedDetails.Add(("u32 @+0x0", $"{u32:N0} (0x{u32:X8})"))
            entry.TypedDetails.Add(("u64 @+0x0", $"{u64:N0} (0x{u64:X16})"))
            entry.TypedSummary = $"u32={u32:N0}  u64={u64:N0}"
            If u64 > &HFFFFFFFFUL Then
                entry.TypedNotes.Add("high 32 bits non-zero — field may genuinely be 64-bit, or the ULONG next in .data has non-zero value")
            End If
            result.Entries.Add(entry)
            result.LooksSane = True
            result.Used = 1UI
            result.Size = 1UI
            LogIfSet(log, $"InspectScalar: u32={u32}  u64={u64}")
            result.Verdict = $"ULONG scalar — u32={u32:N0}  u64={u64:N0}"
        Finally
            CloseHandle(hProc)
        End Try
        Return result
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' RPC_SERVER_INTERFACE leaf inspector — for GlobalMgmtInterface.
    '
    ' Layout is publicly documented in <rpcdcep.h>:
    '   +0x00   ULONG   Length
    '   +0x04   RPC_SYNTAX_IDENTIFIER InterfaceId     {GUID(16) + ver(4)}
    '   +0x18   RPC_SYNTAX_IDENTIFIER TransferSyntax  {GUID(16) + ver(4)}
    '   +0x2C   (x64 pad 4 bytes to align DispatchTable)
    '   +0x30/+0x2C   PRPC_DISPATCH_TABLE DispatchTable
    '   +0x38/+0x30   ULONG RpcProtseqEndpointCount
    '   +0x40/+0x34   PRPC_PROTSEQ_ENDPOINT RpcProtseqEndpoint
    '   +0x48/+0x38   PVOID DefaultManagerEpv
    '   +0x50/+0x3C   PVOID InterpreterInfo
    '   +0x58/+0x40   ULONG Flags
    ' Total: 0x5C (x64) / 0x44 (x86).
    ' ─────────────────────────────────────────────────────────────────────
    Public Function InspectRpcServerInterface(pid As Integer, va As ULong, Optional log As Action(Of String) = Nothing) As SimpleDict
        Dim result As New SimpleDict() With {.Kind = ContainerKind.RpcServerInterface, .SourceVa = va}
        If pid <= 0 OrElse va = 0UL Then
            result.SanityNote = "invalid pid or VA"
            Return result
        End If
        LogIfSet(log, $"InspectRpcServerInterface: pid={pid} va=0x{va:X16}")

        Dim isWow64 = IsCurrentTargetWow64()
        Dim hProc = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            result.ReadError = $"OpenProcess failed ({Marshal.GetLastWin32Error()})"
            Return result
        End If
        Try
            Dim size = If(isWow64, &H44, &H5C)
            Dim err As String = Nothing
            result.SourcePeek = TryReadBytes(hProc, va, size, err)
            If result.SourcePeek Is Nothing Then
                result.ReadError = err
                LogIfSet(log, $"  read failed: {err}")
                Return result
            End If

            Dim entry As New SimpleDictEntry() With {
                .Index = 0,
                .SlotVa = va,
                .EntryPtr = va,
                .Kind = "RPC_SERVER_INTERFACE",
                .SlotPeek = result.SourcePeek
            }
            DecodeRpcServerInterfaceBytes(result.SourcePeek, entry.TypedDetails, entry.TypedNotes, isWow64)
            entry.TypedSummary = String.Join("  ",
                entry.TypedDetails.Take(3).Select(Function(kv) $"{kv.Name}={kv.Value}"))

            ' Invariants: when the Length matched the expected RPC_SERVER_INTERFACE
            ' size, inspect the TransferSyntax GUID — it must be NDR20 or
            ' NDR64 on every real interface we've ever seen.  When Length
            ' didn't match, DecodeRpcServerInterfaceBytes already added the
            ' loud "implausible Length" note; we re-surface that as [FAIL].
            Dim expectedLen = If(isWow64, &H44, &H5C)
            Dim lenValidates As Boolean = False
            If result.SourcePeek.Length >= 4 Then
                Dim lenVal = BitConverter.ToUInt32(result.SourcePeek, 0)
                lenValidates = (lenVal = CUInt(expectedLen))
                AssertInvariant(entry, lenValidates,
                                $"Length matches expected 0x{expectedLen:X}",
                                $"0x{lenVal:X}",
                                $"got 0x{lenVal:X}, want 0x{expectedLen:X} — not a plain embedded RPC_SERVER_INTERFACE")
            End If

            ' When the RPC_SERVER_INTERFACE validates, follow its
            ' DispatchTable pointer and decode the documented
            ' RPC_DISPATCH_TABLE struct (count + function-pointer array),
            ' symbolizing each entry.  Documented in <rpcdcep.h>:
            '   ULONG DispatchTableCount
            '   PFN*  DispatchTable
            '   LONG_PTR Reserved
            ' Only runs on the happy path — if Length didn't validate,
            ' the DispatchTable field at +0x30 is bytes we don't trust.
            If lenValidates Then
                Dim dispOff = If(isWow64, &H2C, &H30)
                Dim dispatch = ArchReadPtrFromBytes(result.SourcePeek, dispOff, isWow64)
                If IsPlausibleUserAddress(dispatch) Then
                    FollowRpcDispatchTable(hProc, dispatch, isWow64, entry, log)
                End If
            End If
            If result.SourcePeek.Length >= &H28 Then
                Dim xferGuid = TryReadGuidFromBytes(result.SourcePeek, &H18)
                If xferGuid.HasValue Then
                    Dim xferText = xferGuid.Value.ToString("D").ToUpperInvariant()
                    Dim isNdr20 = xferText.StartsWith("8A885D04", StringComparison.OrdinalIgnoreCase)
                    Dim isNdr64 = xferText.StartsWith("71710533", StringComparison.OrdinalIgnoreCase)
                    AssertInvariant(entry, isNdr20 OrElse isNdr64,
                                    "TransferSyntax is NDR20 or NDR64",
                                    If(isNdr20, "NDR20", If(isNdr64, "NDR64", "")),
                                    $"got {xferText} — unknown transfer syntax")
                End If
            End If

            result.Entries.Add(entry)
            result.LooksSane = True
            result.Used = 1UI
            result.Size = 1UI
            LogIfSet(log, $"InspectRpcServerInterface: done — {entry.TypedSummary}")
            Dim badLen = entry.TypedNotes.Any(Function(n) n.Contains("implausible"))
            result.Verdict = If(badLen,
                                "RPC_SERVER_INTERFACE leaf — WRONG SHAPE (Length doesn't match expected 0x5C/0x44; see note)",
                                "RPC_SERVER_INTERFACE leaf — Length matches expected")
        Finally
            CloseHandle(hProc)
        End Try
        Return result
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' FixedArray walker — reads N contiguous records of a given stride.
    ' Used for globals whose shape is a static array of fixed-size records
    ' rather than a SIMPLE_DICT / LIST_ENTRY (e.g. TransportTable, a 32-byte
    ' transport-registration record × N).  No header, no size field — the
    ' caller supplies the record stride and a max-entries cap, and the
    ' walker reads `stride * maxEntries` bytes in one RPM call, splits them
    ' into per-entry SlotPeeks, and dispatches the decoder per entry.
    '
    ' Entries are kept even when they look like empty slots (all-zero or
    ' no decoder output) so the operator can see the full array shape and
    ' confirm the record count visually.
    ' ─────────────────────────────────────────────────────────────────────
    Public Function WalkFixedArray(pid As Integer,
                                   rootVa As ULong,
                                   recordStride As Integer,
                                   Optional maxEntries As Integer = 16,
                                   Optional decoderKind As String = Nothing,
                                   Optional log As Action(Of String) = Nothing) As SimpleDict
        Dim result As New SimpleDict() With {.Kind = ContainerKind.FixedArray, .SourceVa = rootVa}
        If pid <= 0 OrElse rootVa = 0UL Then
            result.SanityNote = "invalid pid or root VA"
            Return result
        End If
        If recordStride <= 0 OrElse recordStride > 1024 Then
            result.SanityNote = $"recordStride {recordStride} out of range [1..1024]"
            Return result
        End If
        If maxEntries <= 0 Then maxEntries = 16
        ' Cap total read at 2KB — prevents overrun into adjacent globals
        ' when the caller passes a generic big maxEntries (e.g. 256) that
        ' wasn't tuned for this record stride.  2KB covers 64 × 32-byte
        ' records, more than enough for every array we care about.
        If recordStride * maxEntries > 2048 Then
            maxEntries = 2048 \ recordStride
        End If
        LogIfSet(log, $"WalkFixedArray: pid={pid} rootVa=0x{rootVa:X16} stride={recordStride} maxEntries={maxEntries} decoder={If(decoderKind, "(none)")}")

        Dim hProc = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            result.ReadError = $"OpenProcess failed ({Marshal.GetLastWin32Error()})"
            Return result
        End If

        Dim isWow64 = IsCurrentTargetWow64()
        Try
            Dim total = recordStride * maxEntries
            Dim err As String = Nothing
            Dim bytes = TryReadBytes(hProc, rootVa, total, err)
            If bytes Is Nothing Then
                result.ReadError = err
                LogIfSet(log, $"  read failed: {err}")
                Return result
            End If

            ' Peek: up to the first 128 bytes of the array for the UI's
            ' "struct raw" pane.
            Dim peekLen = Math.Min(128, bytes.Length)
            Dim sp(peekLen - 1) As Byte
            Array.Copy(bytes, 0, sp, 0, peekLen)
            result.SourcePeek = sp

            ' Auto-stop heuristic: once a decoder flags 3 consecutive
            ' records as "past-end-guess" (its Kind contains that string),
            ' stop the walk — further records are reading adjacent data
            ' and produce only noise.  Validated on vmwp PID 29036 where
            ' TransportTable has ~16 real entries followed by garbage from
            ' the next global's bytes.
            Dim consecutivePastEnd As Integer = 0
            For i As Integer = 0 To maxEntries - 1
                Dim slotOff = i * recordStride
                Dim slotVa = rootVa + CULng(slotOff)
                Dim rec(recordStride - 1) As Byte
                Array.Copy(bytes, slotOff, rec, 0, recordStride)
                Dim entry As New SimpleDictEntry() With {
                    .Index = i,
                    .SlotVa = slotVa,
                    .EntryPtr = slotVa,
                    .SlotPeek = rec,
                    .Peek = rec
                }

                If Not String.IsNullOrEmpty(decoderKind) Then
                    Try
                        DispatchDecoder(decoderKind, hProc, entry, log)
                    Catch ex As Exception
                        entry.TypedNotes.Add($"decoder threw: {ex.GetType().Name}: {ex.Message}")
                        LogIfSet(log, $"  rec #{i}: decoder threw: {ex.Message}")
                    End Try
                End If
                result.Entries.Add(entry)

                If entry.Kind IsNot Nothing AndAlso entry.Kind.Contains("past-end") Then
                    consecutivePastEnd += 1
                    If consecutivePastEnd >= 3 Then
                        LogIfSet(log, $"  stopping walk at rec #{i} — 3 consecutive past-end-guess records")
                        Exit For
                    End If
                Else
                    consecutivePastEnd = 0
                End If
            Next

            result.ArrayPtr = rootVa
            result.Size = CUInt(maxEntries)
            result.Used = CUInt(result.Entries.Count)
            result.SizeIncrement = CUInt(recordStride)
            result.LooksSane = True
            LogIfSet(log, $"WalkFixedArray: {result.Entries.Count} records read.")
            result.Verdict = BuildFixedArrayVerdict(result, decoderKind)
        Finally
            CloseHandle(hProc)
        End Try
        Return result
    End Function

    ' Decode an RPC_SERVER_INTERFACE at the start of the buffer.  Length,
    ' interface/transfer syntax GUIDs with versions, and the five tail
    ' pointers go into `details`; obvious mismatches (Length doesn't match
    ' the struct size for this arch) go into `notes`.
    Friend Sub DecodeRpcServerInterfaceBytes(bytes As Byte(),
                                              details As List(Of (Name As String, Value As String)),
                                              notes As List(Of String),
                                              Optional isWow64 As Boolean = False)
        Dim ptrHex = If(isWow64, "X8", "X16")
        Dim expectedLen = If(isWow64, &H44, &H5C)
        If bytes.Length < expectedLen Then
            notes.Add($"buffer too short ({bytes.Length}) for RPC_SERVER_INTERFACE (need {expectedLen} on {If(isWow64, "x86", "x64")})")
            Return
        End If

        Dim length = BitConverter.ToUInt32(bytes, 0)
        details.Add(("Length @+0x0", $"{length} (0x{length:X})"))

        ' Validated against real svchost (PID 1356) on Win 10.0.26200:
        ' modern rpcrt4's "GlobalManagementInterface" symbol does NOT point
        ' at an embedded RPC_SERVER_INTERFACE — the first 4 bytes decode as
        ' the low 32 of a heap pointer, not a 0x5C Length.  So when Length
        ' is implausible, skip the field dump entirely rather than printing
        ' pointer bytes as "InterfaceId v607.0".  The sanity gates: must be
        ' == expectedLen, or at least within 0x40..0x100 and not look like
        ' the low word of a pointer (anything > 0x1000 is suspicious).
        Dim lengthLooksSane = (length = CUInt(expectedLen)) OrElse
                              (length >= &H40UI AndAlso length <= &H100UI)
        If Not lengthLooksSane Then
            notes.Add($"Length=0x{length:X} is implausible for RPC_SERVER_INTERFACE on {If(isWow64, "x86", "x64")} (expected 0x{expectedLen:X}, ±0x40 tolerance). This VA is NOT a plain embedded RPC_SERVER_INTERFACE — it may be a pointer-wrapper, a different struct, or an opaque handle.  Skipping the field dump; inspect the raw bytes to identify the real shape.")
            Return
        End If

        ' InterfaceId
        Dim ifaceGuid = TryReadGuidFromBytes(bytes, &H4)
        Dim ifaceMajor = BitConverter.ToUInt16(bytes, &H14)
        Dim ifaceMinor = BitConverter.ToUInt16(bytes, &H16)
        If ifaceGuid.HasValue Then
            Dim guidText = ifaceGuid.Value.ToString("D").ToUpperInvariant()
            Dim named = RpcWellKnownUuids.LookupWithSource(ifaceGuid.Value)
            Dim valStr = $"{guidText} v{ifaceMajor}.{ifaceMinor}"
            If Not String.IsNullOrEmpty(named.Name) Then
                valStr &= $"  — {named.Name} ({named.Source})"
            End If
            details.Add(("InterfaceId @+0x4", valStr))
        End If

        ' TransferSyntax (expect NDR20 8A885D04-1CEB-11C9-9FE8-08002B104860
        ' or NDR64 71710533-BEBA-4937-8319-B5DBEF9CCC36)
        Dim xferGuid = TryReadGuidFromBytes(bytes, &H18)
        Dim xferMajor = BitConverter.ToUInt16(bytes, &H28)
        Dim xferMinor = BitConverter.ToUInt16(bytes, &H2A)
        If xferGuid.HasValue Then
            Dim guidText = xferGuid.Value.ToString("D").ToUpperInvariant()
            Dim named = RpcWellKnownUuids.LookupWithSource(xferGuid.Value)
            Dim valStr = $"{guidText} v{xferMajor}.{xferMinor}"
            If Not String.IsNullOrEmpty(named.Name) Then
                valStr &= $"  — {named.Name} ({named.Source})"
            ElseIf guidText.StartsWith("8A885D04") Then
                valStr &= "  — NDR20"
            ElseIf guidText.StartsWith("71710533") Then
                valStr &= "  — NDR64"
            End If
            details.Add(("TransferSyntax @+0x18", valStr))
        End If

        Dim dispOff = If(isWow64, &H2C, &H30)
        Dim countOff = If(isWow64, &H30, &H38)
        Dim endpointOff = If(isWow64, &H34, &H40)
        Dim epvOff = If(isWow64, &H38, &H48)
        Dim interpOff = If(isWow64, &H3C, &H50)
        Dim flagsOff = If(isWow64, &H40, &H58)

        Dim dispatch = ArchReadPtrFromBytes(bytes, dispOff, isWow64)
        details.Add(($"DispatchTable @+0x{dispOff:X}", $"0x{dispatch.ToString(ptrHex)}{FormatModuleTag(dispatch)}"))

        Dim endpointCount = BitConverter.ToUInt32(bytes, countOff)
        details.Add(($"RpcProtseqEndpointCount @+0x{countOff:X}", $"{endpointCount}"))

        Dim endpointPtr = ArchReadPtrFromBytes(bytes, endpointOff, isWow64)
        details.Add(($"RpcProtseqEndpoint @+0x{endpointOff:X}", $"0x{endpointPtr.ToString(ptrHex)}{FormatModuleTag(endpointPtr)}"))

        Dim epv = ArchReadPtrFromBytes(bytes, epvOff, isWow64)
        details.Add(($"DefaultManagerEpv @+0x{epvOff:X}", $"0x{epv.ToString(ptrHex)}{FormatModuleTag(epv)}"))

        Dim interp = ArchReadPtrFromBytes(bytes, interpOff, isWow64)
        details.Add(($"InterpreterInfo @+0x{interpOff:X}", $"0x{interp.ToString(ptrHex)}{FormatModuleTag(interp)}"))

        If bytes.Length >= flagsOff + 4 Then
            Dim flags = BitConverter.ToUInt32(bytes, flagsOff)
            details.Add(($"Flags @+0x{flagsOff:X}", $"0x{flags:X8}"))
        End If
    End Sub

    ' Follow an RPC_DISPATCH_TABLE pointer, read the (Count, Table*, Reserved)
    ' triple at that VA, then follow Table and symbolize each of the first
    ' N function pointers.  Writes new rows into entry.TypedDetails.
    '
    ' Struct layout (publicly documented in <rpcdcep.h>):
    '   x64 (24 bytes):   ULONG Count @+0x00
    '                     PFN*  Table @+0x08 (8 bytes with 4-byte pad)
    '                     LONG_PTR Reserved @+0x10
    '   x86 (12 bytes):   ULONG Count @+0x00
    '                     PFN*  Table @+0x04
    '                     LONG_PTR Reserved @+0x08
    '
    ' Count is sanity-capped at 256 — real management interfaces have
    ' ~5-20 opnums; anything above a few hundred is a bad read.
    Private Sub FollowRpcDispatchTable(hProc As IntPtr, dispatchVa As ULong,
                                        isWow64 As Boolean, entry As SimpleDictEntry,
                                        log As Action(Of String))
        Dim ptrHex = If(isWow64, "X8", "X16")
        Dim hdrSize = If(isWow64, 12, 24)
        Dim tableOff = If(isWow64, 4, 8)
        Dim err As String = Nothing
        Dim hdr = TryReadBytes(hProc, dispatchVa, hdrSize, err)
        If hdr Is Nothing Then
            entry.TypedDetails.Add(("DispatchTable follow", $"read failed: {err}"))
            Return
        End If
        Dim count = BitConverter.ToUInt32(hdr, 0)
        Dim tablePtr = ArchReadPtrFromBytes(hdr, tableOff, isWow64)
        entry.TypedDetails.Add(("  → DispatchTable.Count", $"{count}"))
        entry.TypedDetails.Add(("  → DispatchTable.Table", $"0x{tablePtr.ToString(ptrHex)}{FormatModuleTag(tablePtr)}"))

        If count = 0UI OrElse count > 256UI Then
            AddWarn(entry, $"DispatchTable.Count={count} outside sane range [1..256] — skipping function array read")
            Return
        End If
        If Not IsPlausibleUserAddress(tablePtr) Then
            AddWarn(entry, $"DispatchTable.Table=0x{tablePtr.ToString(ptrHex)} not a plausible VA — skipping function array read")
            Return
        End If

        Dim ptrSize = ArchPtrSize(isWow64)
        Dim arrSize = CInt(count) * ptrSize
        Dim arr = TryReadBytes(hProc, tablePtr, arrSize, err)
        If arr Is Nothing Then
            entry.TypedDetails.Add(("  → DispatchTable array", $"read failed: {err}"))
            Return
        End If
        For i As Integer = 0 To CInt(count) - 1
            Dim fnPtr = ArchReadPtrFromBytes(arr, i * ptrSize, isWow64)
            Dim tag = FormatModuleTag(fnPtr)
            entry.TypedDetails.Add(($"    [{i}]", $"0x{fnPtr.ToString(ptrHex)}{tag}"))
        Next
        LogIfSet(log, $"  FollowRpcDispatchTable: decoded {count} dispatch function(s) at 0x{tablePtr.ToString(ptrHex)}")
    End Sub

    ' Decode a RTL_CRITICAL_SECTION at the start of the buffer.  Layout
    ' width scales with pointer size:
    '   x64 (40 bytes): DebugInfo(8) LockCount(4) RecursionCount(4)
    '                   OwningThread(8) LockSemaphore(8) SpinCount(8)
    '   x86 (24 bytes): DebugInfo(4) LockCount(4) RecursionCount(4)
    '                   OwningThread(4) LockSemaphore(4) SpinCount(4)
    ' Reused by DecodeAssociationEntry / GlobalMgmtInterface probes when
    ' those decoders spot a critical-section-shaped block inside a larger
    ' record.  Callers that don't know the target arch can pass isWow64=False
    ' — that's the safe default for the 64-bit-only decoder paths.
    Friend Sub DecodeCriticalSectionBytes(bytes As Byte(),
                                          details As List(Of (Name As String, Value As String)),
                                          notes As List(Of String),
                                          Optional isWow64 As Boolean = False)
        Dim needed = ArchCritSectionSize(isWow64)
        If bytes.Length < needed Then
            notes.Add($"buffer too short ({bytes.Length}) for RTL_CRITICAL_SECTION (need {needed} on {If(isWow64, "x86", "x64")})")
            Return
        End If

        Dim ptr = ArchPtrSize(isWow64)
        Dim debugInfo = ArchReadPtrFromBytes(bytes, 0, isWow64)
        Dim lockCount = BitConverter.ToInt32(bytes, ptr)
        Dim recursionCount = BitConverter.ToInt32(bytes, ptr + 4)
        Dim owningThread = ArchReadPtrFromBytes(bytes, ptr + 8, isWow64)
        Dim lockSemaphore = ArchReadPtrFromBytes(bytes, ptr + 8 + ptr, isWow64)
        Dim spinCount = ArchReadPtrFromBytes(bytes, ptr + 8 + ptr * 2, isWow64)

        Dim sentinel = If(isWow64, CULng(&HFFFFFFFFUI), &HFFFFFFFFFFFFFFFFUL)
        Dim debugStr As String
        If debugInfo = sentinel Then
            debugStr = "-1 (RTL_CRITICAL_SECTION_FLAG_NO_DEBUG_INFO)"
        ElseIf debugInfo = 0UL Then
            debugStr = "NULL (uninitialised?)"
        Else
            debugStr = $"0x{debugInfo:X} (debug info block)"
        End If
        details.Add(("DebugInfo", debugStr))

        ' Zero-across-the-board is "never initialised", not "locked" — the
        ' loader zeroes .data at startup and RtlInitializeCriticalSection
        ' has never run for this address.  Distinguish that from a real
        ' lock (LockCount ≥ 0 with a non-null owner or a non-null
        ' DebugInfo).
        Dim looksUninitialised = (debugInfo = 0UL AndAlso lockCount = 0 AndAlso
                                  recursionCount = 0 AndAlso owningThread = 0UL AndAlso
                                  lockSemaphore = 0UL AndAlso spinCount = 0UL)

        Dim lockStr = lockCount.ToString()
        If looksUninitialised Then
            lockStr &= " (never initialised)"
        ElseIf lockCount = -1 Then
            lockStr &= " (unlocked)"
        ElseIf lockCount >= 0 Then
            lockStr &= " (locked)"
        End If
        details.Add(("LockCount", lockStr))
        details.Add(("RecursionCount", recursionCount.ToString()))
        details.Add(("OwningThread (TID)", $"{owningThread} (0x{owningThread:X})"))
        details.Add(("LockSemaphore", $"0x{lockSemaphore:X}"))
        details.Add(("SpinCount", $"0x{spinCount:X}"))

        If looksUninitialised Then
            notes.Add("all fields zero — critical section has never been initialised (RtlInitializeCriticalSection hasn't run for this address)")
        ElseIf lockCount = -1 AndAlso recursionCount = 0 AndAlso owningThread = 0UL Then
            notes.Add("looks like a fully-initialised, unlocked critical section")
        ElseIf lockCount >= 0 AndAlso owningThread > 0UL Then
            notes.Add($"locked by TID {owningThread} (recursion={recursionCount})")
        End If
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' Typed decoders — best-guess struct interpretations for known dicts
    ' ─────────────────────────────────────────────────────────────────────
    '
    ' None of these layouts are documented; each is inferred from the hex
    ' peeks the generic walker produced.  Every extraction that would be
    ' fragile (guessed offset, follow-pointer read, GUID parse) is logged
    ' and any warning is added to entry.TypedNotes so the UI can render it
    ' honestly.  Change confidence: LOW.  Update as more evidence lands.

    ' ─────────────────────────────────────────────────────────────────────
    ' Per-field invariant helpers.  Each decoder emits a short block of
    ' PASS / FAIL / WARN rows at the end of its TypedDetails list so the
    ' operator can confirm the decode is sensible without hand-eyeballing
    ' the hex.  Rows show up as "[PASS] Vtable in a loaded module" etc.
    ' ─────────────────────────────────────────────────────────────────────
    Private Sub AddPass(entry As SimpleDictEntry, name As String, Optional detail As String = "")
        entry.TypedDetails.Add(($"[PASS] {name}", detail))
    End Sub

    Private Sub AddFail(entry As SimpleDictEntry, name As String, Optional detail As String = "")
        entry.TypedDetails.Add(($"[FAIL] {name}", detail))
    End Sub

    Private Sub AddWarn(entry As SimpleDictEntry, name As String, Optional detail As String = "")
        entry.TypedDetails.Add(($"[WARN] {name}", detail))
    End Sub

    ' Convenience: pass when `cond` holds; fail with `failDetail` otherwise.
    Private Sub AssertInvariant(entry As SimpleDictEntry, cond As Boolean, name As String,
                                 Optional passDetail As String = "",
                                 Optional failDetail As String = "")
        If cond Then
            AddPass(entry, name, passDetail)
        Else
            AddFail(entry, name, failDetail)
        End If
    End Sub

    Private Sub DispatchDecoder(kind As String, hProc As IntPtr, entry As SimpleDictEntry, log As Action(Of String))
        ' Dead-fill short-circuit: when the entry's bytes are a known
        ' debug / freed-heap / past-array noise pattern, emit a [DEAD]
        ' marker and skip the real decoder — otherwise it would parse
        ' garbage bytes into bogus field values.
        Dim deadBuf = If(entry.Peek, entry.SlotPeek)
        Dim deadFill = DetectDeadFill(deadBuf)
        If deadFill IsNot Nothing Then
            entry.Kind = $"DEAD ({kind})"
            entry.TypedSummary = $"[DEAD] {deadFill}"
            entry.TypedNotes.Add($"struct contents are {deadFill} — freed, uninitialised, or past-array-end; decoder skipped")
            LogIfSet(log, $"  slot#{entry.Index}: DEAD fill detected ({deadFill})")
            Return
        End If
        Select Case kind.ToLowerInvariant()
            Case DecoderKindProvider : DecodeProviderEntry(hProc, entry, log)
            Case DecoderKindAssociation : DecodeAssociationEntry(hProc, entry, log)
            Case DecoderKindObject : DecodeObjectEntry(hProc, entry, log)
            Case DecoderKindThread : DecodeThreadRecord(hProc, entry, log)
            Case DecoderKindAddress : DecodeAddressEntry(hProc, entry, log)
            Case DecoderKindTransport : DecodeTransportEntry(hProc, entry, log)
            Case DecoderKindFirewall : DecodeFirewallEntry(hProc, entry, log)
            Case Else
                entry.TypedNotes.Add($"unknown decoderKind '{kind}'")
                LogIfSet(log, $"  slot#{entry.Index}: unknown decoderKind '{kind}'")
        End Select
    End Sub

    ' Thread record hanging off ThreadListHead.
    '
    ' x64 (observed on real svchost, offsets are fixed):
    '   +0x00  LIST_ENTRY.Flink   (16-byte LIST_ENTRY)
    '   +0x1C  ULONG   State-or-flags
    '   +0x20  GUID    UUID
    '   +0x38  WCHAR   Name[…]
    '
    ' x86 (observed on Battle.net 32-bit; layout is NOT a pure "halve
    ' every pointer" shrink of the x64 record):
    '   +0x00  LIST_ENTRY.Flink   (8-byte LIST_ENTRY)
    '   +0x30  WCHAR   Name[…]    (verified: Battle.net's env-block record
    '                              had "BDK_BIN_PATH=C:\\Program File" at
    '                              this exact offset)
    '   • UUID and State offsets are unknown — the bytes at +0x14 and the
    '     other candidate offsets on this build decode to nonsense GUIDs
    '     (mostly 000000000-A278-198B pattern where the "Data2/Data3" are
    '     actually pointer bytes into the 0x19xxxxxx heap range).  Skip
    '     the fixed UUID probe on x86 and scan-probe instead — much
    '     lower false-positive rate.
    Private Sub DecodeThreadRecord(hProc As IntPtr, entry As SimpleDictEntry, log As Action(Of String))
        entry.Kind = "THREAD_RECORD"
        Dim isWow64 = IsCurrentTargetWow64()
        Dim ptrHex = If(isWow64, "X8", "X16")
        Dim offBlink = If(isWow64, 4, 8)
        Dim minLen = If(isWow64, 16, 64)
        If entry.Peek Is Nothing OrElse entry.Peek.Length < minLen Then
            entry.TypedNotes.Add($"peek too short for thread-record decode (need {minLen} bytes on {If(isWow64, "x86", "x64")})")
            Return
        End If

        Dim flink = ArchReadPtrFromBytes(entry.Peek, 0, isWow64)
        Dim blink = ArchReadPtrFromBytes(entry.Peek, offBlink, isWow64)
        entry.TypedDetails.Add(("Flink", $"0x{flink.ToString(ptrHex)}"))
        entry.TypedDetails.Add(($"Blink @+0x{offBlink:X}", $"0x{blink.ToString(ptrHex)}"))

        Dim uuidText As String = Nothing
        Dim uuidName As String = Nothing
        Dim uuidOffFound As Integer = -1
        Dim nameText As String = Nothing
        Dim nameOffFound As Integer = -1
        Dim stateValue As UInteger = 0
        Dim stateOffFound As Integer = -1

        If isWow64 Then
            ' Scan for the first plausible GUID at 4-byte-aligned offsets
            ' after the LIST_ENTRY (0x08 .. 0x40).  Report only the first
            ' hit — real thread records only carry one UUID at most.
            For probeOff As Integer = 8 To Math.Min(entry.Peek.Length - 16, &H40) Step 4
                Dim g = TryReadGuidFromBytes(entry.Peek, probeOff)
                If g.HasValue AndAlso LooksLikePlausibleGuid(g.Value) Then
                    uuidText = g.Value.ToString("D").ToUpperInvariant()
                    uuidOffFound = probeOff
                    Dim named = RpcWellKnownUuids.LookupWithSource(g.Value)
                    If Not String.IsNullOrEmpty(named.Name) Then
                        uuidName = named.Name
                        entry.TypedDetails.Add(($"UUID @+0x{probeOff:X} (scan)", $"{uuidText}  — {named.Name} ({named.Source})"))
                    Else
                        entry.TypedDetails.Add(($"UUID @+0x{probeOff:X} (scan)", uuidText))
                    End If
                    Exit For
                End If
            Next
            If uuidOffFound < 0 Then
                entry.TypedNotes.Add("no plausible GUID at +0x08..+0x40 — this record may not carry a UUID")
            End If

            ' Scan for the first WCHAR run (≥4 printable ASCII chars) at
            ' 2-byte-aligned offsets from 0x18 onwards.  Real records
            ' either have a Name field (env block, thread name, DLL path)
            ' or don't; missing is a valid answer.
            For probeOff As Integer = &H18 To Math.Min(entry.Peek.Length - 8, &H50) Step 2
                Dim candidate = ExtractWideAsciiRun(entry.Peek, probeOff, 32)
                If candidate.Length >= 4 Then
                    nameText = candidate
                    nameOffFound = probeOff
                    entry.TypedDetails.Add(($"Name @+0x{probeOff:X} (scan)", $"""{candidate}"""))
                    Exit For
                End If
            Next

            ' State-or-flags scan: a small non-zero ULONG (< 0x100) at an
            ' aligned offset in [0x08..0x20].  Usually 3 / 7 in observed
            ' records; skip when nothing plausible fits.
            For probeOff As Integer = 8 To Math.Min(entry.Peek.Length - 4, &H20) Step 4
                Dim v = BitConverter.ToUInt32(entry.Peek, probeOff)
                If v > 0UI AndAlso v < &H100UI Then
                    stateValue = v
                    stateOffFound = probeOff
                    entry.TypedDetails.Add(($"State (u32 @+0x{probeOff:X}, scan)", $"{v} (0x{v:X})"))
                    Exit For
                End If
            Next
        Else
            ' x64 — fixed offsets, well tested.
            Dim state = BitConverter.ToUInt32(entry.Peek, &H1C)
            entry.TypedDetails.Add(("State (u32 @+0x1C)", $"{state} (0x{state:X})"))
            stateValue = state
            stateOffFound = &H1C

            If entry.Peek.Length >= &H30 Then
                Dim g = TryReadGuidFromBytes(entry.Peek, &H20)
                If g.HasValue AndAlso LooksLikePlausibleGuid(g.Value) Then
                    uuidText = g.Value.ToString("D").ToUpperInvariant()
                    uuidOffFound = &H20
                    Dim named = RpcWellKnownUuids.LookupWithSource(g.Value)
                    If Not String.IsNullOrEmpty(named.Name) Then
                        uuidName = named.Name
                        entry.TypedDetails.Add(("UUID @+0x20", $"{uuidText}  — {named.Name} ({named.Source})"))
                    Else
                        entry.TypedDetails.Add(("UUID @+0x20", uuidText))
                    End If
                ElseIf g.HasValue Then
                    entry.TypedNotes.Add($"+0x20 does not look like a UUID (raw: {g.Value.ToString("D").ToUpperInvariant()})")
                End If
            End If

            If entry.Peek.Length >= &H40 Then
                Dim candidate = ExtractWideAsciiRun(entry.Peek, &H38, 32)
                If candidate.Length > 0 Then
                    nameText = candidate
                    nameOffFound = &H38
                    entry.TypedDetails.Add(("Name @+0x38", $"""{candidate}"""))
                End If
            End If
        End If

        If isWow64 Then
            entry.TypedNotes.Add("x86 decoder — scan-based probes for UUID / Name / State (fixed offsets differ per build); LIST_ENTRY offsets are fixed")
        End If

        Dim parts As New List(Of String)()
        parts.Add($"va=0x{entry.EntryPtr.ToString(ptrHex)}")
        If uuidText IsNot Nothing Then
            parts.Add(If(uuidName IsNot Nothing, $"iid={uuidName}", $"uuid={uuidText}@+0x{uuidOffFound:X}"))
        End If
        If nameText IsNot Nothing Then parts.Add($"name=""{nameText}""@+0x{nameOffFound:X}")
        entry.TypedSummary = String.Join("  ", parts)

        ' Invariants: a thread record's LIST_ENTRY must have plausible Flink
        ' and Blink; the UUID (when present) should ideally be well-known;
        ' State should be a small value (observed 0..0x1F for live threads,
        ' up to 0x340030 for setup records).
        AssertInvariant(entry, IsPlausibleUserAddress(flink), "Flink is a plausible user VA",
                        $"0x{flink.ToString(ptrHex)}", $"0x{flink.ToString(ptrHex)} is not")
        AssertInvariant(entry, IsPlausibleUserAddress(blink), "Blink is a plausible user VA",
                        $"0x{blink.ToString(ptrHex)}", $"0x{blink.ToString(ptrHex)} is not")
        If uuidText IsNot Nothing Then
            If uuidName IsNot Nothing Then
                AddPass(entry, "UUID resolves to a well-known IID", uuidName)
            Else
                AddWarn(entry, "UUID present but not in RpcWellKnownUuids", uuidText)
            End If
        Else
            AddWarn(entry, "no UUID found at common offsets")
        End If
        If stateOffFound >= 0 Then
            AssertInvariant(entry, stateValue < &H1000000UI, "State value fits in 24 bits",
                            $"{stateValue} (0x{stateValue:X})", $"{stateValue} looks oversized")
        End If
    End Sub

    ' Extract a UTF-16LE ASCII run starting at `offset`, up to `maxChars`
    ' code units, stopping at NUL / non-printable.  Returns just the
    ' printable prefix — no dots substituted — so a run of "AAAA" followed
    ' by binary junk returns "AAAA", not "AAAA........".  Empty string
    ' when no printable char sits at `offset`.
    Private Function ExtractWideAsciiRun(bytes As Byte(), offset As Integer, maxChars As Integer) As String
        Dim sb As New Text.StringBuilder()
        Dim i As Integer = offset
        While i + 1 < bytes.Length AndAlso sb.Length < maxChars
            Dim hi = bytes(i + 1)
            If hi <> 0 Then Exit While   ' not ASCII UTF-16
            Dim ch = bytes(i)
            If ch = 0 Then Exit While
            If ch < 32 OrElse ch > 126 Then Exit While
            sb.Append(ChrW(ch))
            i += 2
        End While
        Return sb.ToString()
    End Function

    ' ProviderList entry layout.
    ' x64 (observed on real svchost):
    '   +0x00  ULONG64  Kind     (security-package tag; 0x0D on one svchost)
    '   +0x08  PVOID    Payload  (heap pointer to the provider struct)
    '   → 16-byte tagged record; ProviderList walked as SIMPLE_DICT with
    '     stride=16, "embedded".
    ' x86 (pointer-shrunk best-guess, UNVALIDATED):
    '   +0x00  ULONG    Kind     (tag)
    '   +0x04  PVOID    Payload  (4-byte pointer)
    '   → 8-byte tagged record; ProviderList should be walked with stride=8
    '     on WOW64.  RpcProcessViewerForm.OpenTypedWalker sets this.
    '
    ' The pointed-to payload is a SECURITY_PACKAGE-like record whose first
    ' field is a UNICODE_STRING (Length/MaxLength/[pad]/Buffer).  On x64
    ' the padding pushes Buffer to +0x08; on x86 there's no padding so
    ' Buffer sits at +0x04.  We try the arch-native UNICODE_STRING first
    ' and fall back to raw first-pointer-as-wstr.
    Private Sub DecodeProviderEntry(hProc As IntPtr, entry As SimpleDictEntry, log As Action(Of String))
        entry.Kind = "PROVIDER"
        Dim isWow64 = IsCurrentTargetWow64()
        Dim slotSize = If(isWow64, 8, 16)
        Dim payloadOff = If(isWow64, 4, 8)
        Dim ptrHex = If(isWow64, "X8", "X16")

        If entry.SlotPeek Is Nothing OrElse entry.SlotPeek.Length < slotSize Then
            entry.TypedNotes.Add($"slot peek < {slotSize} bytes — cannot decode Provider fields on {If(isWow64, "x86", "x64")}")
            Return
        End If

        Dim tag As ULong
        If isWow64 Then
            tag = CULng(BitConverter.ToUInt32(entry.SlotPeek, 0))
        Else
            tag = BitConverter.ToUInt64(entry.SlotPeek, 0)
        End If
        Dim payload = ArchReadPtrFromBytes(entry.SlotPeek, payloadOff, isWow64)
        entry.TypedDetails.Add(($"Kind ({If(isWow64, "u32", "u64")} @0)", $"0x{tag:X} ({tag})"))
        entry.TypedDetails.Add(($"Payload ptr @+0x{payloadOff:X}", $"0x{payload.ToString(ptrHex)}"))
        entry.TypedSummary = $"kind=0x{tag:X}  payload=0x{payload.ToString(ptrHex)}"

        If Not IsPlausibleUserAddress(payload) Then
            If payload <> 0UL Then entry.TypedNotes.Add($"payload 0x{payload.ToString(ptrHex)} not a plausible VA")
            Return
        End If

        Dim err As String = Nothing
        Dim payloadBytes = TryReadBytes(hProc, payload, 128, err)
        If payloadBytes Is Nothing Then
            entry.TypedNotes.Add($"payload read failed: {err}")
            LogIfSet(log, $"  slot#{entry.Index}: payload read failed: {err}")
            Return
        End If

        ' UNICODE_STRING at offset 0 of the payload record.  Buffer offset
        ' is arch-dependent: +0x08 on x64 (natural alignment of PWSTR after
        ' USHORT/USHORT/ULONG pad), +0x04 on x86 (no pad — PWSTR is 4).
        Dim usBufOff = If(isWow64, 4, 8)
        Dim uslen = BitConverter.ToUInt16(payloadBytes, 0)
        Dim usmax = BitConverter.ToUInt16(payloadBytes, 2)
        Dim usbuf = ArchReadPtrFromBytes(payloadBytes, usBufOff, isWow64)
        If uslen > 0 AndAlso uslen <= usmax AndAlso usmax <= 512 AndAlso
           (uslen And 1) = 0 AndAlso IsPlausibleUserAddress(usbuf) Then
            Dim maxChars = Math.Min(64, CInt(usmax \ 2))
            Dim s = TryReadShortWideString(hProc, usbuf, maxChars, log)
            If Not String.IsNullOrEmpty(s) Then
                entry.TypedDetails.Add(("Payload → UNICODE_STRING",
                    $"Len={uslen} Max={usmax} Buf=0x{usbuf.ToString(ptrHex)} → ""{s}"""))
                entry.TypedSummary &= $"  name=""{s}"""
                CountPlausibleCodePointers(payloadBytes, slotSize, 96, entry, isWow64)
                EnumerateSymbolicPointers(payloadBytes, slotSize, 120, entry, isWow64, maxReport:=12)
                If isWow64 Then entry.TypedNotes.Add("x86 decoder — offsets are pointer-shrunk from x64 (unvalidated)")
                AddPass(entry, "Payload is a plausible user VA", $"0x{payload.ToString(ptrHex)}")
                AddPass(entry, "Payload UNICODE_STRING is readable", $"""{s}""")
                Return
            End If
        End If

        ' Fallback: interpret payload's first pointer-width bytes as a
        ' pointer-to-wstr.  Rare on real records but harmless on ones where
        ' the first field isn't a UNICODE_STRING at all.
        Dim firstPtr = ArchReadPtrFromBytes(payloadBytes, 0, isWow64)
        entry.TypedDetails.Add(($"Payload[0..{ArchPtrSize(isWow64)}]", $"0x{firstPtr.ToString(ptrHex)}"))
        Dim fallbackStr As String = Nothing
        If IsPlausibleUserAddress(firstPtr) Then
            fallbackStr = TryReadShortWideString(hProc, firstPtr, 32, log)
            If Not String.IsNullOrEmpty(fallbackStr) Then
                entry.TypedDetails.Add(($"Payload[0..{ArchPtrSize(isWow64)}] as WSTR", $"""{fallbackStr}"""))
                entry.TypedSummary &= $"  name~""{fallbackStr}"""
            End If
        End If

        CountPlausibleCodePointers(payloadBytes, ArchPtrSize(isWow64), 120, entry, isWow64)
        EnumerateSymbolicPointers(payloadBytes, ArchPtrSize(isWow64), 120, entry, isWow64, maxReport:=12)
        If isWow64 Then entry.TypedNotes.Add("x86 decoder — offsets are pointer-shrunk from x64 (unvalidated); verify against payload raw bytes")
        AddPass(entry, "Payload is a plausible user VA", $"0x{payload.ToString(ptrHex)}")
        If Not String.IsNullOrEmpty(fallbackStr) Then
            AddWarn(entry, "Payload has no UNICODE_STRING, PWSTR-fallback hit", $"""{fallbackStr}""")
        Else
            AddWarn(entry, "Payload has no readable UNICODE_STRING / PWSTR")
        End If
    End Sub

    ' Count how many pointer-aligned pointers in the given byte-window look
    ' like user-space VAs.  In a SECURITY_PACKAGE-shaped record the tail
    ' is a function-pointer table (Init/Get/…); a high count is a strong
    ' hint we're looking at the right kind of struct.  Stride matches the
    ' target's pointer width so the same helper works on x64 and WOW64.
    Private Sub CountPlausibleCodePointers(bytes As Byte(),
                                           firstOffset As Integer,
                                           lastOffset As Integer,
                                           entry As SimpleDictEntry,
                                           isWow64 As Boolean)
        Dim n As Integer = 0
        Dim ptrSize = ArchPtrSize(isWow64)
        Dim last = Math.Min(lastOffset, bytes.Length - ptrSize)
        Dim off = firstOffset
        While off <= last
            Dim p = ArchReadPtrFromBytes(bytes, off, isWow64)
            If IsPlausibleUserAddress(p) Then n += 1
            off += ptrSize
        End While
        entry.TypedDetails.Add(($"Plausible-VA slots @+0x{firstOffset:X}..0x{lastOffset:X}", n.ToString()))
    End Sub

    ' Enumerate pointer-aligned slots in [firstOffset, lastOffset) that
    ' point to a known-module symbol, emitting each as a TypedDetails row
    ' tagged with its offset and the resolved module!symbol name.  Used
    ' by DecodeProviderEntry to surface the SSPI function table pointers
    ' (SpInitialize, AcquireCredentialsHandle, InitializeSecurityContext,
    ' …) with their real names via PDB lookup, instead of just reporting
    ' "Plausible-VA slots: 15".  Capped at `maxReport` rows to keep the
    ' per-entry output readable.  Slots that don't classify into a known
    ' module are skipped (not reported as unknowns — that would just add
    ' noise).
    Private Sub EnumerateSymbolicPointers(bytes As Byte(),
                                          firstOffset As Integer,
                                          lastOffset As Integer,
                                          entry As SimpleDictEntry,
                                          isWow64 As Boolean,
                                          Optional maxReport As Integer = 12)
        Dim ptrSize = ArchPtrSize(isWow64)
        Dim ptrHex = If(isWow64, "X8", "X16")
        Dim last = Math.Min(lastOffset, bytes.Length - ptrSize)
        Dim reported As Integer = 0
        Dim off = firstOffset
        While off <= last AndAlso reported < maxReport
            Dim p = ArchReadPtrFromBytes(bytes, off, isWow64)
            If IsPlausibleUserAddress(p) Then
                Dim symTag = FormatModuleSymbol(p)
                If Not String.IsNullOrEmpty(symTag) AndAlso symTag.Contains("!") Then
                    entry.TypedDetails.Add(($"FuncPtr @+0x{off:X}", $"0x{p.ToString(ptrHex)}  ({symTag})"))
                    reported += 1
                End If
            End If
            off += ptrSize
        End While
    End Sub

    ' AssociationDict entry layout: pointer-width plain PVOID slot →
    ' LRPC_CASSOCIATION record.  Without the private PDB the fields we
    ' can call out with confidence are limited to the first pointer
    ' (usually vtable on a C++ class) and the next pointer-width word
    ' (often refcount).  Vtable sanity + module-tagging is the strongest
    ' cross-check: real C++ vtables live in the module's .rdata, so a
    ' plausible-VA vtable classified into a real DLL is a good sign.
    Private Sub DecodeAssociationEntry(hProc As IntPtr, entry As SimpleDictEntry, log As Action(Of String))
        entry.Kind = "LRPC_CASSOCIATION*"
        Dim isWow64 = IsCurrentTargetWow64()
        Dim ptrSize = ArchPtrSize(isWow64)
        Dim ptrHex = If(isWow64, "X8", "X16")

        If entry.EntryPtr = 0UL Then
            entry.TypedNotes.Add("null slot")
            Return
        End If
        If Not IsPlausibleUserAddress(entry.EntryPtr) Then
            entry.TypedNotes.Add($"entry pointer 0x{entry.EntryPtr.ToString(ptrHex)} not a plausible VA")
            Return
        End If
        If entry.Peek Is Nothing OrElse entry.Peek.Length < ptrSize Then
            entry.TypedNotes.Add("no payload peek available")
            Return
        End If

        Dim vtable = ArchReadPtrFromBytes(entry.Peek, 0, isWow64)
        entry.TypedDetails.Add(("VA", $"0x{entry.EntryPtr.ToString(ptrHex)}"))
        entry.TypedDetails.Add(("Vtable (guess)", $"0x{vtable.ToString(ptrHex)}{FormatModuleTag(vtable)}"))
        If entry.Peek.Length >= 2 * ptrSize Then
            Dim word1 = ArchReadPtrFromBytes(entry.Peek, ptrSize, isWow64)
            entry.TypedDetails.Add(($"+0x{ptrSize:X}", $"0x{word1.ToString(ptrHex)}"))
        End If
        entry.TypedSummary = $"assoc=0x{entry.EntryPtr.ToString(ptrHex)}  vtable=0x{vtable.ToString(ptrHex)}"

        If Not IsPlausibleUserAddress(vtable) Then
            entry.TypedNotes.Add("vtable slot doesn't look like a code pointer — may not be an LRPC_CASSOCIATION")
        End If
        If isWow64 Then
            entry.TypedNotes.Add("x86 decoder — pointer-shrunk from x64 (unvalidated); verify vtable falls in a module")
        End If

        ' Invariants: a real LRPC_CASSOCIATION has a C++ vtable at +0x00
        ' which MUST live in a loaded module (its .rdata section).  A
        ' vtable that doesn't classify to any module is a strong "this
        ' isn't an association" signal.
        AssertInvariant(entry, IsPlausibleUserAddress(vtable), "Vtable is a plausible user VA",
                        $"0x{vtable.ToString(ptrHex)}", $"0x{vtable.ToString(ptrHex)} fails VA sanity")
        Dim vtableModTag = ClassifyPointerAsModuleOffset(vtable)
        AssertInvariant(entry, Not String.IsNullOrEmpty(vtableModTag), "Vtable in a loaded module",
                        vtableModTag, $"0x{vtable.ToString(ptrHex)} is not in any module's range")
    End Sub

    ' ObjectTable entry — a real rpcrt4-internal object record (not a
    ' UUID-keyed COM object).
    '
    ' x64 (observed across dozens of entries on Windows 10.0.26200):
    '   +0x00  LIST_ENTRY  Chain1 (Flink, Blink)          — hash-bucket
    '   +0x10  LIST_ENTRY  Chain2                          — secondary list
    '   +0x20  LIST_ENTRY  Chain3                          — tertiary list
    '   +0x30  PVOID       vtable / callback pointer       (into a DLL)
    '   +0x38  PVOID       vtable / callback pointer 2
    '   +0x40  ULONG64     size or state value
    '   +0x48  UNICODE_STRING  str1 { Length, MaxLen, pad, Buffer }
    '   +0x58  UNICODE_STRING  str2
    '   +0x68  ULONG       marker (0xA2CC pattern)
    '   +0x70..0x78  two pointers (usually same value = tail sentinel)
    '
    ' x86 (pointer-shrunk best-guess, UNVALIDATED):
    '   +0x00  LIST_ENTRY (8) Chain1
    '   +0x08  LIST_ENTRY (8) Chain2
    '   +0x10  LIST_ENTRY (8) Chain3
    '   +0x18  PVOID (4) callback1
    '   +0x1C  PVOID (4) callback2
    '   +0x20  ULONG (4) size-or-state       (was ULONG64 on x64 — likely
    '                                         still 4-byte on x86 given the
    '                                         natural x86 packing of an
    '                                         ULONG_PTR)
    '   +0x24  UNICODE_STRING (8) str1 { USHORT, USHORT, PWSTR }
    '   +0x2C  UNICODE_STRING (8) str2
    '   +0x34  ULONG marker
    '   +0x38..0x40  two pointers
    '
    ' Two UNICODE_STRINGs carry the object's identifying names.  Loaded-
    ' module records show up as a `C:\…\foo.dll` FullPath + `foo.dll`
    ' short-name pair; we promote those to Kind = LOADED_MODULE.
    Private Sub DecodeObjectEntry(hProc As IntPtr, entry As SimpleDictEntry, log As Action(Of String))
        entry.Kind = "RPC_OBJECT"
        Dim isWow64 = IsCurrentTargetWow64()
        Dim ptrHex = If(isWow64, "X8", "X16")

        If entry.EntryPtr = 0UL Then
            entry.TypedNotes.Add("null slot")
            Return
        End If
        If Not IsPlausibleUserAddress(entry.EntryPtr) Then
            entry.TypedNotes.Add($"entry pointer 0x{entry.EntryPtr.ToString(ptrHex)} not a plausible VA")
            Return
        End If

        ' Arch-aware offset table.  See the layout comments above for the
        ' shrink derivation.  Names match the x64 field names — only the
        ' offsets change.
        Dim offCb1 = If(isWow64, &H18, &H30)
        Dim offCb2 = If(isWow64, &H1C, &H38)
        Dim offStr1 = If(isWow64, &H24, &H48)
        Dim offStr2 = If(isWow64, &H2C, &H58)
        Dim minLen = If(isWow64, offStr2 + 8, offStr2 + 16)
        If entry.Peek Is Nothing OrElse entry.Peek.Length < minLen Then
            entry.TypedNotes.Add($"payload peek too short for {If(isWow64, "x86", "x64")} object decode (need {minLen} bytes)")
            Return
        End If

        ' Pattern B: entry points to a PE module header (MZ signature).
        ' Validated on FileCoAuth PID 22720 entry #38 where the hash chain
        ' led us to a module base address.  Skip the usual decode — this
        ' is just a module image, not a heap-allocated object record.
        If entry.Peek.Length >= 2 AndAlso entry.Peek(0) = &H4D AndAlso entry.Peek(1) = &H5A Then
            entry.Kind = "MODULE_IMAGE_HEADER"
            entry.TypedSummary = $"obj=0x{entry.EntryPtr.ToString(ptrHex)}  → PE module header at this VA{FormatModuleTag(entry.EntryPtr)}"
            entry.TypedDetails.Add(("Object VA", $"0x{entry.EntryPtr.ToString(ptrHex)}"))
            entry.TypedDetails.Add(("Interpretation", "MZ header — hash chain pointer landed on a PE image base"))
            entry.TypedDetails.Add(("Module tag", If(FormatModuleTag(entry.EntryPtr), "(not in loaded-module list)")))
            AddWarn(entry, "Hash chain followed a pointer into a loaded module's image — subtype we don't yet model")
            Return
        End If

        ' Pattern A: entry points INTO a loaded module's .text (common x64
        ' prologue bytes at offset 0).  Mis-followed chain into code; the
        ' usual UUID / Callback probes would misread opcode bytes as GUID
        ' fields.  Validated on FileCoAuth PID 22720 entries #35/#36/#37
        ' where decoding produced bogus UUIDs like 83485340-20EC-DB33-...
        ' from `sub rsp,20h; xor ebx,ebx; mov [rcx+18h],ecx` byte stream.
        '
        ' Two gating signals, either one suffices:
        '   — entryPtr classifies into our captured loaded-module list
        '   — entryPtr has the canonical x64 user-mode DLL prefix
        '     (top-24 bits = 0x7F, i.e. 0x00007Fxx_xxxxxxxx).  This covers
        '     modules that loaded AFTER attach, which happens on msrdc
        '     PID 29212 entry #107 (entryPtr=0x00007FFEDFD1C140 wasn't in
        '     our module list but was clearly in DLL VA space).  Heap
        '     pointers never have this prefix.
        Dim entryModTag = ClassifyPointerAsModuleOffset(entry.EntryPtr)
        Dim entryInDllVa = ((entry.EntryPtr >> 40) = &H7FUL)
        If (Not String.IsNullOrEmpty(entryModTag) OrElse entryInDllVa) AndAlso LooksLikeX64CodeBytes(entry.Peek) Then
            entry.Kind = "CODE_BYTES"
            Dim locationTag = If(Not String.IsNullOrEmpty(entryModTag), entryModTag,
                                 $"unknown DLL @ 0x{entry.EntryPtr.ToString(ptrHex)} (not in attach-time module list)")
            entry.TypedSummary = $"obj=0x{entry.EntryPtr.ToString(ptrHex)}  → inside loaded-module code ({locationTag})"
            entry.TypedDetails.Add(("Object VA", $"0x{entry.EntryPtr.ToString(ptrHex)}"))
            entry.TypedDetails.Add(("Module tag", locationTag))
            entry.TypedDetails.Add(("Interpretation", "x64 opcode byte stream — hash chain pointer landed in .text"))
            AddWarn(entry, "Hash chain followed a pointer into module code — not a real object record")
            Return
        End If

        entry.TypedDetails.Add(("Object VA", $"0x{entry.EntryPtr.ToString(ptrHex)}"))

        Dim v1 = ArchReadPtrFromBytes(entry.Peek, offCb1, isWow64)
        Dim v2 = ArchReadPtrFromBytes(entry.Peek, offCb2, isWow64)

        Dim str1 = TryReadEmbeddedUnicodeString(hProc, entry.Peek, offStr1, isWow64, log)
        Dim str2 = TryReadEmbeddedUnicodeString(hProc, entry.Peek, offStr2, isWow64, log)

        Dim s1 = If(str1, "").Trim(""""c)
        Dim s2 = If(str2, "").Trim(""""c)
        Dim isModule = Not String.IsNullOrEmpty(s1) AndAlso Not String.IsNullOrEmpty(s2) AndAlso
                       (s1.Contains(":\") OrElse s1.StartsWith("\\")) AndAlso
                       s1.EndsWith(s2, StringComparison.OrdinalIgnoreCase)

        If isModule Then
            entry.Kind = "LOADED_MODULE"
            If IsPlausibleUserAddress(v1) Then entry.TypedDetails.Add(($"DllBase @+0x{offCb1:X}", $"0x{v1.ToString(ptrHex)}{FormatModuleTag(v1)}"))
            If IsPlausibleUserAddress(v2) Then entry.TypedDetails.Add(($"EntryPoint @+0x{offCb2:X}", $"0x{v2.ToString(ptrHex)}{FormatModuleTag(v2)}"))
            entry.TypedDetails.Add(($"FullPath @+0x{offStr1:X}", str1))
            entry.TypedDetails.Add(($"ShortName @+0x{offStr2:X}", str2))
            LogIfSet(log, $"  slot#{entry.Index}: LOADED_MODULE {s2} base=0x{v1.ToString(ptrHex)}")
        Else
            If IsPlausibleUserAddress(v1) Then entry.TypedDetails.Add(($"Callback @+0x{offCb1:X}", $"0x{v1.ToString(ptrHex)}{FormatModuleTag(v1)}"))
            If IsPlausibleUserAddress(v2) Then entry.TypedDetails.Add(($"Callback @+0x{offCb2:X}", $"0x{v2.ToString(ptrHex)}{FormatModuleTag(v2)}"))
            If str1 IsNot Nothing Then entry.TypedDetails.Add(($"Name1 @+0x{offStr1:X}", str1))
            If str2 IsNot Nothing Then entry.TypedDetails.Add(($"Name2 @+0x{offStr2:X}", str2))

            ' Non-LOADED_MODULE records in ObjectTable use different field
            ' offsets (ObjectTable hosts a mix of subtypes).  When the
            ' primary +0x48/+0x58 string probes miss, scan a wider range
            ' of pointer-aligned offsets for an embedded UNICODE_STRING
            ' that resolves to printable text — covers the alternate
            ' subtypes we've seen (vmwp PID 29036 entry #34 has a real
            ' UNICODE_STRING at +0x30 the hard-coded probes miss).
            ' Capped at 3 hits to keep output readable.
            If str1 Is Nothing AndAlso str2 Is Nothing Then
                Dim usSize = If(isWow64, 8, 16)
                Dim scanStart = If(isWow64, 4, 8)
                Dim scanEnd = Math.Min(entry.Peek.Length - usSize, &H70)
                Dim hits As Integer = 0
                Dim off As Integer = scanStart
                While off <= scanEnd AndAlso hits < 3
                    If off <> offStr1 AndAlso off <> offStr2 Then
                        Dim s = TryReadEmbeddedUnicodeString(hProc, entry.Peek, off, isWow64, log)
                        If s IsNot Nothing Then
                            entry.TypedDetails.Add(($"UNICODE_STRING @+0x{off:X} (scan)", s))
                            hits += 1
                        End If
                    End If
                    off += If(isWow64, 4, 8)
                End While
            End If

            ' Classify the subtype based on which signals (UNICODE_STRING,
            ' UUID, inline WCHAR, nothing) landed.  Replaces the generic
            ' "RPC_OBJECT" kind with a more informative RPC_OBJECT:<subtype>
            ' tag so a glance at the entries grid tells the operator what
            ' KIND of alternate record they're looking at, even when we
            ' can't decode specific fields.
            Dim subtype = ClassifyObjectSubtype(entry.Peek, hProc, isWow64, log)
            entry.Kind = $"RPC_OBJECT:{subtype.Label}"
            entry.TypedDetails.Add(("Subtype classifier", $"{subtype.Label} — {subtype.Reasoning}"))
        End If

        ' Fallback UUID probe — some entries use a different subtype.  Probe
        ' offsets are LIST_ENTRY boundaries + a couple near the start; on
        ' x86 the same relative positions are half the numeric offset.
        Dim uuidHit As String = Nothing
        Dim uuidOff As Integer = -1
        Dim uuidName As String = Nothing
        Dim uuidProbes = If(isWow64,
                            New Integer() {&H8, &HC, &H10, &H4, 0},
                            New Integer() {&H10, &H18, &H20, &H8, 0})
        For Each off In uuidProbes
            If entry.Peek.Length < off + 16 Then Continue For
            Dim g = TryReadGuidFromBytes(entry.Peek, off)
            If g.HasValue AndAlso LooksLikePlausibleGuid(g.Value) Then
                uuidHit = g.Value.ToString("D").ToUpperInvariant()
                uuidOff = off
                Dim named = RpcWellKnownUuids.LookupWithSource(g.Value)
                If Not String.IsNullOrEmpty(named.Name) Then
                    uuidName = named.Name
                    entry.TypedDetails.Add(($"UUID @+0x{off:X}", $"{uuidHit}  — {named.Name} ({named.Source})"))
                Else
                    entry.TypedDetails.Add(($"UUID @+0x{off:X}", uuidHit))
                End If
                Exit For
            End If
        Next

        Dim summary As New List(Of String)()
        summary.Add($"obj=0x{entry.EntryPtr.ToString(ptrHex)}")
        If isModule Then
            summary.Add($"module={s2}")
            If IsPlausibleUserAddress(v1) Then summary.Add($"base=0x{v1.ToString(ptrHex)}")
        Else
            If str1 IsNot Nothing Then summary.Add($"name1={str1}")
            If str2 IsNot Nothing Then summary.Add($"name2={str2}")
        End If
        If uuidHit IsNot Nothing Then
            summary.Add(If(uuidName IsNot Nothing, $"iid@+0x{uuidOff:X}={uuidName}", $"uuid@+0x{uuidOff:X}={uuidHit}"))
        End If
        entry.TypedSummary = String.Join("  ", summary)

        If Not isModule AndAlso str1 Is Nothing AndAlso str2 Is Nothing AndAlso uuidHit Is Nothing Then
            entry.TypedNotes.Add($"no readable strings at +0x{offStr1:X}/+0x{offStr2:X} and no UUID at common offsets — either a different object subtype or the strings live at other offsets")
        End If
        If isWow64 Then
            entry.TypedNotes.Add("x86 decoder — offsets are pointer-shrunk from x64 (unvalidated); if strings/UUID all fail, offsets may be off — check raw hex")
        End If

        ' Invariants.  The Callback @+0x30/+0x38 slots only make sense in
        ' the LOADED_MODULE record layout — ObjectTable actually hosts a
        ' mix of record subtypes (validated on vmwp PID 29036 where only
        ' bucket-head entries are modules; later entries carry totally
        ' different structs where those offsets land on strings / tags /
        ' flags).  So we only assert on them when isModule=True;
        ' otherwise we fall back to the identity check (UNICODE_STRING /
        ' UUID present) which is the record-subtype-agnostic signal.
        If isModule Then
            Dim cb1Tag = ClassifyPointerAsModuleOffset(v1)
            AssertInvariant(entry, IsPlausibleUserAddress(v1) OrElse v1 = 0UL,
                            "DllBase is a plausible user VA (or null)",
                            $"0x{v1.ToString(ptrHex)}", $"0x{v1.ToString(ptrHex)} fails VA sanity")
            If v1 <> 0UL Then
                AssertInvariant(entry, Not String.IsNullOrEmpty(cb1Tag), "DllBase in a loaded module",
                                cb1Tag, $"0x{v1.ToString(ptrHex)} is not in any module")
            End If
            AddPass(entry, "Classified as LOADED_MODULE (FullPath endsWith ShortName)",
                    $"{s2} @ 0x{v1.ToString(ptrHex)}")
        Else
            Dim hasName = (str1 IsNot Nothing) OrElse (str2 IsNot Nothing)
            Dim hasUuid = (uuidHit IsNot Nothing)
            AssertInvariant(entry, hasName OrElse hasUuid,
                            "Record has at least one UNICODE_STRING or UUID",
                            If(hasName, "name present", "UUID present"),
                            "no identifying name/UUID found at expected offsets")
            If hasName OrElse hasUuid Then
                AddWarn(entry, "Non-LOADED_MODULE object subtype — Callback @+0x30/+0x38 offsets may not apply")
            End If
        End If
    End Sub

    ' AddressList entry — RPC_ADDRESS, a C++ class.  Layout is not publicly
    ' documented, so this decoder is heuristic:
    '   • first pointer is treated as a vtable candidate (tagged against
    '     the module list — real RPC_ADDRESS vtables live in rpcrt4's .rdata)
    '   • scan pointer-aligned offsets up to +0x70 for embedded
    '     UNICODE_STRINGs that resolve to printable wide text (protseq,
    '     endpoint, network address are the usual fields)
    '   • also try bare PWSTR interpretation at early offsets for records
    '     that store short strings without a UNICODE_STRING wrapper.
    ' Up to 4 found strings are surfaced so the operator can match them
    ' against expected protseq/endpoint shapes.
    Private Sub DecodeAddressEntry(hProc As IntPtr, entry As SimpleDictEntry, log As Action(Of String))
        entry.Kind = "RPC_ADDRESS*"
        Dim isWow64 = IsCurrentTargetWow64()
        Dim ptrSize = ArchPtrSize(isWow64)
        Dim ptrHex = If(isWow64, "X8", "X16")

        If entry.EntryPtr = 0UL Then
            entry.TypedNotes.Add("null slot")
            Return
        End If
        If Not IsPlausibleUserAddress(entry.EntryPtr) Then
            entry.TypedNotes.Add($"entry pointer 0x{entry.EntryPtr.ToString(ptrHex)} not a plausible VA")
            Return
        End If
        If entry.Peek Is Nothing OrElse entry.Peek.Length < ptrSize * 2 Then
            entry.TypedNotes.Add("no payload peek available")
            Return
        End If

        Dim vtable = ArchReadPtrFromBytes(entry.Peek, 0, isWow64)
        entry.TypedDetails.Add(("VA", $"0x{entry.EntryPtr.ToString(ptrHex)}"))
        entry.TypedDetails.Add(("Vtable (guess)", $"0x{vtable.ToString(ptrHex)}{FormatModuleTag(vtable)}"))

        Dim usSize = If(isWow64, 8, 16)
        Dim strs As New List(Of (Off As Integer, Text As String))()
        Dim scanEnd = Math.Min(entry.Peek.Length - usSize, &H70)
        Dim off As Integer = ptrSize
        While off <= scanEnd AndAlso strs.Count < 4
            Dim s = TryReadEmbeddedUnicodeString(hProc, entry.Peek, off, isWow64, log)
            If s IsNot Nothing Then
                strs.Add((off, s))
            End If
            off += ptrSize
        End While

        ' Bare PWSTR fallback for short strings not wrapped in UNICODE_STRING.
        Dim bareOff = ptrSize
        While bareOff <= Math.Min(entry.Peek.Length - ptrSize, &H40) AndAlso strs.Count < 4
            If Not strs.Any(Function(h) h.Off = bareOff) Then
                Dim p = ArchReadPtrFromBytes(entry.Peek, bareOff, isWow64)
                If IsPlausibleUserAddress(p) Then
                    Dim s = TryReadShortWideString(hProc, p, 32, log)
                    If Not String.IsNullOrEmpty(s) AndAlso s.Length >= 3 Then
                        strs.Add((bareOff, $"""{s}"" (PWSTR)"))
                    End If
                End If
            End If
            bareOff += ptrSize
        End While

        For Each hit In strs
            entry.TypedDetails.Add(($"String @+0x{hit.Off:X}", hit.Text))
        Next

        Dim summary As New List(Of String)()
        summary.Add($"addr=0x{entry.EntryPtr.ToString(ptrHex)}")
        summary.Add($"vtable=0x{vtable.ToString(ptrHex)}")
        If strs.Count > 0 Then
            summary.Add($"strs={strs.Count}:{strs.First().Text}")
        End If
        entry.TypedSummary = String.Join("  ", summary)

        If Not IsPlausibleUserAddress(vtable) Then
            entry.TypedNotes.Add("vtable slot doesn't look like a code pointer — may not be an RPC_ADDRESS")
        End If
        If strs.Count = 0 Then
            entry.TypedNotes.Add("no readable strings in first 0x70 bytes — struct may use different offsets or carry no inline strings")
        End If
        If isWow64 Then
            entry.TypedNotes.Add("x86 decoder — same heuristic as x64 (pointer-shrunk; unvalidated)")
        End If

        ' Invariants: a real RPC_ADDRESS has a C++ vtable at +0 and
        ' typically carries at least one inline UNICODE_STRING/PWSTR
        ' (protseq name, endpoint, or network address).
        Dim vtableModTag = ClassifyPointerAsModuleOffset(vtable)
        AssertInvariant(entry, IsPlausibleUserAddress(vtable), "Vtable is a plausible user VA",
                        $"0x{vtable.ToString(ptrHex)}", $"0x{vtable.ToString(ptrHex)} fails VA sanity")
        AssertInvariant(entry, Not String.IsNullOrEmpty(vtableModTag), "Vtable in a loaded module",
                        vtableModTag, $"0x{vtable.ToString(ptrHex)} is not in any module")
        AssertInvariant(entry, strs.Count > 0, "At least one readable string in first 0x70 bytes",
                        $"{strs.Count} strings", "none readable")
    End Sub

    ' TransportTable entry — transport-provider record keyed by protseq
    ' ("ncacn_ip_tcp", "ncalrpc", …).  Same undocumented territory as
    ' RPC_ADDRESS; the signature we scan for here is a near-top PWSTR
    ' starting with "nca", which is distinctive enough to confirm the
    ' record type when it hits.  Any plausible-VA code pointers in the
    ' first 0x80 bytes are counted — transports carry a function-pointer
    ' table and a module handle, so a non-zero count is a soft confirm.
    Private Sub DecodeTransportEntry(hProc As IntPtr, entry As SimpleDictEntry, log As Action(Of String))
        Dim isWow64 = IsCurrentTargetWow64()
        Dim ptrSize = ArchPtrSize(isWow64)
        Dim ptrHex = If(isWow64, "X8", "X16")

        ' FixedArray mode: TransportTable's observed shape on real svchost
        ' (PID 1356, Win 10.0.26200) is a static array of 16-byte records:
        '   +0x00  u32   ProtocolId  (7=ncalrpc, 9, 15=0xF, 17=0x11,
        '                             31=0x1F — small internal indices)
        '   +0x04  u32   Flags/Id2
        '   +0x08  PVOID TransportCallback (into rpcrt4 .text, or NULL
        '                                   for an unregistered slot)
        ' Many consecutive records at the same ID appear in the real data
        ' (e.g. four 1F/09/NULL rows in a row) — likely one record per
        ' endpoint on that protseq, not a single-record-per-protseq table.
        ' SlotPeek is exactly 16 bytes in FixedArray mode, so we can detect
        ' this shape by length and dispatch to the slot decoder.
        If entry.SlotPeek IsNot Nothing AndAlso entry.SlotPeek.Length = 16 Then
            DecodeTransportFixedSlot(entry, isWow64, ptrHex)
            Return
        End If

        ' SimpleDict mode: entry.EntryPtr is a RPC_TRANSPORT_INTERFACE*
        ' pointer and entry.Peek is 128 bytes read at that pointer.  Scan
        ' for a protseq name.
        entry.Kind = "TRANSPORT_INTERFACE*"
        If entry.EntryPtr = 0UL Then
            entry.TypedNotes.Add("null slot")
            Return
        End If
        If Not IsPlausibleUserAddress(entry.EntryPtr) Then
            entry.TypedNotes.Add($"entry pointer 0x{entry.EntryPtr.ToString(ptrHex)} not a plausible VA")
            Return
        End If
        If entry.Peek Is Nothing OrElse entry.Peek.Length < ptrSize * 2 Then
            entry.TypedNotes.Add("no payload peek available")
            Return
        End If

        entry.TypedDetails.Add(("VA", $"0x{entry.EntryPtr.ToString(ptrHex)}"))

        Dim protseq As String = Nothing
        Dim protseqOff As Integer = -1
        Dim strings As New List(Of (Off As Integer, Text As String))()
        Dim scanEnd = Math.Min(entry.Peek.Length - ptrSize, &H60)
        Dim off As Integer = 0
        While off <= scanEnd AndAlso strings.Count < 4
            Dim p = ArchReadPtrFromBytes(entry.Peek, off, isWow64)
            If IsPlausibleUserAddress(p) Then
                Dim s = TryReadShortWideString(hProc, p, 32, log)
                If Not String.IsNullOrEmpty(s) AndAlso s.Length >= 4 Then
                    strings.Add((off, s))
                    If protseq Is Nothing AndAlso s.StartsWith("nca", StringComparison.OrdinalIgnoreCase) Then
                        protseq = s
                        protseqOff = off
                    End If
                End If
            End If
            off += ptrSize
        End While

        For Each hit In strings
            Dim label = If(hit.Off = protseqOff, $"Protseq @+0x{hit.Off:X}", $"String @+0x{hit.Off:X}")
            entry.TypedDetails.Add((label, $"""{hit.Text}"""))
        Next

        CountPlausibleCodePointers(entry.Peek, 0, Math.Min(entry.Peek.Length, &H80), entry, isWow64)

        Dim summary As New List(Of String)()
        summary.Add($"xport=0x{entry.EntryPtr.ToString(ptrHex)}")
        If protseq IsNot Nothing Then
            summary.Add($"protseq=""{protseq}""")
        ElseIf strings.Count > 0 Then
            summary.Add($"strs={strings.Count}:""{strings.First().Text}""")
        End If
        entry.TypedSummary = String.Join("  ", summary)

        If strings.Count = 0 Then
            entry.TypedNotes.Add("no readable strings in first 0x60 bytes — struct may use different offsets")
        ElseIf protseq Is Nothing Then
            entry.TypedNotes.Add("no 'nca…' protseq name found — may be an auxiliary record (e.g. transport loader state)")
        End If
        If isWow64 Then
            entry.TypedNotes.Add("x86 decoder — same heuristic as x64 (unvalidated)")
        End If
    End Sub

    ' Decode a TransportTable fixed-array slot — 32-byte record.  See the
    ' layout comment in DecodeTransportEntry for field offsets.  An all-zero
    ' record is reported as EMPTY so the operator can see unused slots.
    Private Sub DecodeTransportFixedSlot(entry As SimpleDictEntry, isWow64 As Boolean, ptrHex As String)
        Dim bytes = entry.SlotPeek
        Dim allZero As Boolean = True
        For Each b In bytes
            If b <> 0 Then
                allZero = False
                Exit For
            End If
        Next
        If allZero Then
            entry.Kind = "TRANSPORT_SLOT (empty)"
            entry.TypedSummary = "empty slot"
            Return
        End If

        entry.Kind = "TRANSPORT_SLOT"
        Dim id1 = BitConverter.ToUInt32(bytes, &H0)
        Dim id2 = BitConverter.ToUInt32(bytes, &H4)
        Dim callback = ArchReadPtrFromBytes(bytes, &H8, isWow64)

        ' Past-end guess: real transport slots have ProtocolId < 0x100
        ' (0..31 observed across every build).  Anything larger is almost
        ' certainly adjacent rpcrt4 .data bleed-in — mark the entry so the
        ' FixedArray walker's "N consecutive past-end" heuristic can stop
        ' the walk before it produces dozens of garbage rows.
        If id1 > &H1000UI Then
            entry.Kind = "TRANSPORT_SLOT (past-end-guess)"
        End If

        entry.TypedDetails.Add(("Slot VA", $"0x{entry.SlotVa.ToString(ptrHex)}"))
        entry.TypedDetails.Add(($"ProtocolId @+0x0", $"{id1} (0x{id1:X})  {ProtseqIdToName(id1)}"))
        entry.TypedDetails.Add(($"Id2/Flags @+0x4", $"{id2} (0x{id2:X})"))
        If callback <> 0UL Then
            entry.TypedDetails.Add(($"Callback @+0x8", $"0x{callback.ToString(ptrHex)}{FormatModuleTag(callback)}"))
        Else
            entry.TypedDetails.Add(($"Callback @+0x8", "NULL (unregistered)"))
        End If

        Dim name = ProtseqIdToName(id1)
        Dim summary As New List(Of String)()
        summary.Add($"id={id1}")
        If Not String.IsNullOrEmpty(name) AndAlso Not name.StartsWith("(") Then
            summary.Add($"({name})")
        End If
        If callback <> 0UL Then
            summary.Add($"cb=0x{callback.ToString(ptrHex)}")
        Else
            summary.Add("cb=NULL")
        End If
        entry.TypedSummary = String.Join("  ", summary)

        If callback <> 0UL AndAlso Not IsPlausibleUserAddress(callback) Then
            entry.TypedNotes.Add($"callback 0x{callback.ToString(ptrHex)} not a plausible VA — slot may be a different shape")
        End If

        ' Invariants: a real transport slot has a known small ProtocolId
        ' and either a NULL callback (unregistered) or a callback that
        ' falls inside rpcrt4's .text section (where TransportXxxLoad
        ' lives on every build we've seen).
        Dim knownProtseq = Not String.IsNullOrEmpty(name) AndAlso Not name.StartsWith("(")
        AssertInvariant(entry, knownProtseq OrElse id1 = 0UI,
                        "ProtocolId is a known protseq ID (or 0 = empty)",
                        name, $"{id1} is outside the known-ID set — may be past the array end")
        If callback <> 0UL Then
            Dim cbTag = ClassifyPointerAsModuleOffset(callback)
            Dim cbInRpcrt4 = Not String.IsNullOrEmpty(cbTag) AndAlso cbTag.StartsWith("RPCRT4", StringComparison.OrdinalIgnoreCase)
            AssertInvariant(entry, cbInRpcrt4, "Callback lives in rpcrt4.dll",
                            cbTag, $"{If(String.IsNullOrEmpty(cbTag), $"0x{callback.ToString(ptrHex)} not in any module", $"{cbTag} (expected rpcrt4)")}")
        Else
            AddPass(entry, "Callback is NULL (unregistered slot)")
        End If
    End Sub

    ' RPC transport internal IDs — these are rpcrt4's own table indices,
    ' NOT the MS-public RPC_PROTSEQ_NC* constants from rpcdcep.h.  The
    ' three values below are confirmed by matching the slot's Callback
    ' pointer to the rpcrt4 PDB symbol it resolves to
    ' (XXX_TransportInterface).  Validated across svchost RPCSS PID 1356,
    ' vmwp PID 29036, AMDRSServ PID 26540 — same ID→symbol mapping on
    ' every target.
    ' Earlier revisions had guessed IDs for ncacn_http, ncalrpc, etc. by
    ' extrapolating from the public constants; those guesses were wrong
    ' (id=7 was labelled "ncalrpc" when the symbol says TCP).  Only emit
    ' names we've confirmed against the PDB.
    Private Function ProtseqIdToName(id As UInteger) As String
        Select Case id
            Case 7UI : Return "ncacn_ip_tcp"     ' RPCRT4!TCP_TransportInterface
            Case 15UI : Return "ncacn_np"         ' RPCRT4!NMP_TransportInterface
            Case 31UI : Return "ncacn_hvsocket"   ' RPCRT4!HVSOCKET_TransportInterface
            Case Else : Return $"(unknown id {id})"
        End Select
    End Function

    ' FwRtIfDict / pFirewallTable entry — firewall-filtered interface
    ' record.  The identifying field is an RPC_IF_ID: GUID(16) + USHORT
    ' MajorVersion + USHORT MinorVersion.  We scan pointer-aligned offsets
    ' up to +0x40 for the first plausible GUID, report its interface IID
    ' (named when RpcWellKnownUuids has it) and version, and leave the
    ' rest of the record as raw hex for the operator to review.
    Private Sub DecodeFirewallEntry(hProc As IntPtr, entry As SimpleDictEntry, log As Action(Of String))
        entry.Kind = "FW_INTERFACE"
        Dim isWow64 = IsCurrentTargetWow64()
        Dim ptrSize = ArchPtrSize(isWow64)
        Dim ptrHex = If(isWow64, "X8", "X16")

        If entry.Peek Is Nothing OrElse entry.Peek.Length < 20 Then
            entry.TypedNotes.Add("no payload peek available (need at least 20 bytes for RPC_IF_ID)")
            Return
        End If

        entry.TypedDetails.Add(("VA", $"0x{entry.EntryPtr.ToString(ptrHex)}"))

        Dim uuidHit As String = Nothing
        Dim uuidName As String = Nothing
        Dim uuidOff As Integer = -1
        Dim versionText As String = Nothing
        Dim scanEnd = Math.Min(entry.Peek.Length - 20, &H40)
        Dim step4 = ptrSize
        For probeOff As Integer = 0 To scanEnd Step step4
            Dim g = TryReadGuidFromBytes(entry.Peek, probeOff)
            If g.HasValue AndAlso LooksLikePlausibleGuid(g.Value) Then
                Dim major = BitConverter.ToUInt16(entry.Peek, probeOff + 16)
                Dim minor = BitConverter.ToUInt16(entry.Peek, probeOff + 18)
                ' Reject obviously-wrong version halves (negative-shaped MSB
                ' set in both halves is nearly always pointer bytes bleeding
                ' into the version field).
                If major = &HFFFF AndAlso minor = &HFFFF Then Continue For
                uuidHit = g.Value.ToString("D").ToUpperInvariant()
                uuidOff = probeOff
                versionText = $"v{major}.{minor}"
                Dim named = RpcWellKnownUuids.LookupWithSource(g.Value)
                Dim valStr = $"{uuidHit} {versionText}"
                If Not String.IsNullOrEmpty(named.Name) Then
                    uuidName = named.Name
                    valStr &= $"  — {named.Name} ({named.Source})"
                End If
                entry.TypedDetails.Add(($"IF_ID @+0x{probeOff:X}", valStr))
                Exit For
            End If
        Next

        Dim summary As New List(Of String)()
        summary.Add($"fw=0x{entry.EntryPtr.ToString(ptrHex)}")
        If uuidHit IsNot Nothing Then
            summary.Add(If(uuidName IsNot Nothing,
                           $"iid={uuidName} {versionText}",
                           $"uuid={uuidHit} {versionText}@+0x{uuidOff:X}"))
        End If
        entry.TypedSummary = String.Join("  ", summary)

        If uuidHit Is Nothing Then
            entry.TypedNotes.Add("no plausible IF_ID GUID in first 0x40 bytes — may be a different firewall record layout, or an empty slot")
        End If
        If isWow64 Then
            entry.TypedNotes.Add("x86 decoder — same scan heuristic as x64")
        End If

        ' Invariants: a real firewall interface record carries an RPC_IF_ID
        ' (GUID + Major + Minor).  Major versions should be in a sensible
        ' small range (observed <= 10 across every public IDL I've seen);
        ' Minor is similar.
        AssertInvariant(entry, uuidHit IsNot Nothing, "IF_ID GUID found in first 0x40 bytes",
                        If(uuidHit, "none"), "no plausible GUID found")
        If uuidHit IsNot Nothing Then
            ' versionText is "vMajor.Minor" — reparse to check magnitudes.
            Dim parts = versionText.TrimStart("v"c).Split("."c)
            Dim major As Integer = 0, minor As Integer = 0
            Integer.TryParse(parts(0), major)
            If parts.Length > 1 Then Integer.TryParse(parts(1), minor)
            AssertInvariant(entry, major < 100 AndAlso minor < 1000,
                            "IF_ID version magnitudes are sensible (major<100, minor<1000)",
                            versionText,
                            $"{versionText} looks oversized — may be pointer bytes bleeding into the version field")
            If uuidName IsNot Nothing Then
                AddPass(entry, "IF_ID resolves to a well-known IID", uuidName)
            Else
                AddWarn(entry, "IF_ID GUID not in RpcWellKnownUuids", uuidHit)
            End If
        End If
    End Sub

    ' Classify a non-LOADED_MODULE ObjectTable record subtype based on
    ' what recognizable signals land in its first ~0x70 bytes.  Validated
    ' against 7 datasets (RPCSS, vmwp, AMDRSServ, FileCoAuth, OverwolfBrowser,
    ' msrdc × 2) where ObjectTable held a mix of subtypes we can't lock
    ' down field offsets for without a private PDB.  Priority order
    ' matters — we return the FIRST signal that fires, not all of them.
    '
    ' Labels (short, UPPER_SNAKE so they slot into Kind="RPC_OBJECT:<X>"):
    '   UNINITIALIZED       all-zero or dead-fill
    '   NAMED_OBJECT        a readable UNICODE_STRING at some offset
    '   UUID_KEYED_OBJECT   a valid UUID at +0x10 / +0x18 / +0x20
    '   INLINE_STRING       UTF-16 ASCII run at +0x10+ without wrapper
    '   OPAQUE              none of the above (hash/crypto blob etc.)
    Private Function ClassifyObjectSubtype(peek As Byte(), hProc As IntPtr,
                                            isWow64 As Boolean,
                                            log As Action(Of String)) _
                                            As (Label As String, Reasoning As String)
        If peek Is Nothing OrElse peek.Length < 32 Then
            Return ("UNKNOWN", "peek too short to classify")
        End If

        ' All-zero / dead-fill first.
        Dim deadFill = DetectDeadFill(peek)
        If deadFill IsNot Nothing Then
            Return ("UNINITIALIZED", deadFill)
        End If
        Dim allZero As Boolean = True
        For i As Integer = 0 To Math.Min(peek.Length, 64) - 1
            If peek(i) <> 0 Then
                allZero = False
                Exit For
            End If
        Next
        If allZero Then Return ("UNINITIALIZED", "first 64 bytes all zero")

        ' Scan for a UNICODE_STRING shape — strongest subtype signal
        ' (named-object records always have at least one).
        Dim stringProbes = If(isWow64,
                              New Integer() {&H10, &H14, &H18, &H1C, &H20, &H24, &H28, &H2C, &H30, &H34},
                              New Integer() {&H10, &H18, &H20, &H28, &H30, &H38, &H40, &H48})
        For Each off In stringProbes
            Dim s = TryReadEmbeddedUnicodeString(hProc, peek, off, isWow64, Nothing)
            If s IsNot Nothing Then
                Return ("NAMED_OBJECT", $"UNICODE_STRING @+0x{off:X} = {s}")
            End If
        Next

        ' Valid UUID at common offsets.  LooksLikePlausibleGuid is now
        ' tight enough (post 7-dataset tuning) that a hit here is strong.
        For Each off In {&H10, &H18, &H20}
            If peek.Length < off + 16 Then Continue For
            Dim g = TryReadGuidFromBytes(peek, off)
            If g.HasValue AndAlso LooksLikePlausibleGuid(g.Value) Then
                Return ("UUID_KEYED_OBJECT", $"UUID @+0x{off:X} = {g.Value.ToString("D").ToUpperInvariant()}")
            End If
        Next

        ' Inline UTF-16 wchar run (not UNICODE_STRING-wrapped) at an
        ' early offset.  Lower-confidence than UNICODE_STRING but still
        ' identifiable: 4+ consecutive printable ASCII chars with every
        ' other byte zero.
        For Each off In {&H10, &H18, &H20, &H28, &H30, &H38}
            If peek.Length < off + 8 Then Continue For
            If LooksLikeUtf16AsciiRun(peek, off, 8) Then
                Dim preview = ExtractWideAsciiRun(peek, off, 16)
                Return ("INLINE_STRING", $"UTF-16 run @+0x{off:X} = ""{preview}""")
            End If
        Next

        ' Count plausible-VA pointer slots to distinguish "pointer-heavy"
        ' records (likely a vtable-based object with multiple callbacks)
        ' from pure opaque data.
        Dim ptrSize = ArchPtrSize(isWow64)
        Dim ptrCount As Integer = 0
        Dim off2 As Integer = 0
        While off2 <= peek.Length - ptrSize AndAlso off2 < &H70
            Dim p = ArchReadPtrFromBytes(peek, off2, isWow64)
            If IsPlausibleUserAddress(p) Then ptrCount += 1
            off2 += ptrSize
        End While
        If ptrCount >= 3 Then
            Return ("POINTER_HEAVY", $"{ptrCount} plausible-VA slots in first 0x70 bytes — likely a vtable-based struct we don't yet model")
        End If

        Return ("OPAQUE", "no recognizable UNICODE_STRING / UUID / wchar / pointer-table shape")
    End Function

    ' Read a UNICODE_STRING at `bytes[offset .. offset+size)` and, if the
    ' fields sanity-check, follow the Buffer pointer to read the wide-string
    ' from the target process.  Returns the string (quoted, at most ~64
    ' chars) or Nothing if the field doesn't look like a UNICODE_STRING or
    ' the read fails.
    '
    ' UNICODE_STRING layout:
    '   x64 (16 bytes): USHORT Length; USHORT MaxLen; ULONG pad; PVOID Buffer
    '   x86  (8 bytes): USHORT Length; USHORT MaxLen;             PWSTR Buffer
    ' The 4-byte pad only exists on x64 to align the 8-byte Buffer pointer.
    Private Function TryReadEmbeddedUnicodeString(hProc As IntPtr, bytes As Byte(), offset As Integer, isWow64 As Boolean, log As Action(Of String)) As String
        Dim size = If(isWow64, 8, 16)
        Dim bufOff = If(isWow64, 4, 8)
        If bytes Is Nothing OrElse offset + size > bytes.Length Then Return Nothing
        Dim len = BitConverter.ToUInt16(bytes, offset)
        Dim maxLen = BitConverter.ToUInt16(bytes, offset + 2)
        Dim buf = ArchReadPtrFromBytes(bytes, offset + bufOff, isWow64)

        ' Gate: len > 0, len ≤ maxLen ≤ 1024, len even, Buffer plausible.
        If len = 0 Then Return Nothing
        If len > maxLen Then Return Nothing
        If maxLen > 1024 Then Return Nothing
        If (len And 1) <> 0 Then Return Nothing
        If Not IsPlausibleUserAddress(buf) Then Return Nothing

        Dim maxChars = Math.Min(64, CInt(len \ 2))
        Dim s = TryReadShortWideString(hProc, buf, maxChars, log)
        If String.IsNullOrEmpty(s) Then Return Nothing
        Return $"""{s}"""
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Small decoder helpers
    ' ─────────────────────────────────────────────────────────────────────

    Private Function TryReadGuidFromBytes(bytes As Byte(), offset As Integer) As Guid?
        If bytes Is Nothing OrElse offset + 16 > bytes.Length Then Return Nothing
        Dim g(15) As Byte
        Array.Copy(bytes, offset, g, 0, 16)
        Return New Guid(g)
    End Function

    ' Filter obvious garbage GUIDs.  Layered rejections, most specific first:
    '
    '   1. all-zero / all-0xFF Data1..Data3 halves → uninitialised memory
    '   2. first 8 bytes decode as a plausible user-space VA → pointer bytes
    '      mis-cast as a GUID (e.g. Flink of a LIST_ENTRY at the wrong
    '      offset).  Legitimate low-value COM IIDs like 00000136-…
    '      (IObjectExporter) have Data1 way below the min-VA threshold, so
    '      this check doesn't cost us any real hits.
    '   3. On WOW64 targets, any 4-byte-aligned window at offsets 4 or 8
    '      that looks like a plausible 32-bit user VA → the {u32 zero, u32
    '      ptr, u32 flags} tuple shape shows up all over rpcrt4's per-thread
    '      records and gets misread as GUID {Data1, Data2/Data3, Data4}.
    '      Real GUIDs' bytes are essentially random; the probability that a
    '      real GUID's bytes at these windows happen to be a page-aligned
    '      value in [0x10000..0x7FFFFFFF] is negligible.
    '   4. Data4[0] variant bits in the reserved-for-future range
    '      (top 3 bits = 111) — no shipping UUID uses that variant
    '   5. UTF-16-ASCII pattern in the first 8 bytes (every odd byte = 0
    '      AND at least four even bytes are printable ASCII) → the "GUID"
    '      is actually an inline wide-string field the decoder mis-cast.
    '      This catches cases like `0073006D-0076-0063-…` where the bytes
    '      spell "msvc…" in UTF-16.  No real UUID matches this pattern —
    '      GUIDs have random bytes throughout, so the "every odd byte
    '      is exactly zero" constraint is astronomically unlikely.
    Private Function LooksLikePlausibleGuid(g As Guid) As Boolean
        Dim b = g.ToByteArray()
        Dim allZero As Boolean = True
        Dim allFf As Boolean = True
        For i As Integer = 0 To 7
            If b(i) <> 0 Then allZero = False
            If b(i) <> &HFF Then allFf = False
        Next
        If allZero OrElse allFf Then Return False

        Dim asPtr = BitConverter.ToUInt64(b, 0)
        If IsPlausibleUserAddress(asPtr) Then Return False

        ' Also check the second 8 bytes.  Validated on vmwp PID 29036
        ' entry #34 where bytes 0..7 are a small u32 (0x052C0013) and
        ' bytes 8..15 are a heap pointer (0x000001E04FB1F9C0) — the
        ' pattern {u32 count, u32 flag, PVOID ptr} mis-cast as a GUID.
        Dim asPtr2 = BitConverter.ToUInt64(b, 8)
        If IsPlausibleUserAddress(asPtr2) Then Return False

        ' Lenient (unaligned-tolerant) VA check on the first 8 bytes.
        ' Validated on AMDRSServ PID 26540 ObjectTable where every entry
        ' carries a {PVOID, hash} pair at +0x10 whose pointer bytes are
        ' 4-byte-aligned but not 8-byte-aligned (e.g. 0x00007FFFF896F2A4
        ' with low bits = 4).  The characteristic Data2=0x7FFF Data3=0
        ' giveaway is just bits 32-47 and 48-63 of a canonical user VA
        ' being decoded as separate GUID fields.
        ' Safe for well-known COM IIDs: IRemUnknown/IRundown have
        ' Data1 < 0x10000 so they fall below the VA floor; IObjectExporter
        ' has u64 bytes > 0x7FFFFFFFFFFF (canonical cap).  IDispatch
        ' (Data1=0x20400) is already caught by the strict check above.
        If asPtr >= &H10000UL AndAlso asPtr <= &H7FFFFFFFFFFFUL AndAlso
           (asPtr And &HFFFFFFFFUL) <> 0UL Then
            Return False
        End If

        If IsCurrentTargetWow64() Then
            Dim mid1 = BitConverter.ToUInt32(b, 4)
            Dim mid2 = BitConverter.ToUInt32(b, 8)
            If IsPlausibleUserAddress32(mid1) Then Return False
            If IsPlausibleUserAddress32(mid2) Then Return False
        End If

        If (b(8) And &HE0) = &HE0 Then Return False

        If LooksLikeUtf16AsciiRun(b, 0, 8) Then Return False
        ' Also check the full 16-byte window.  Validated on OverwolfBrowser
        ' PID 21276 entry #10 whose "UUID" at +0x20 was really inline
        ' UTF-16 text "FuncNam" (continuing to "FuncName" at +0x30).  All
        ' 8 odd bytes are zero and 7/8 even bytes are printable ASCII —
        ' structurally impossible for a real random UUID.
        If LooksLikeUtf16AsciiRun(b, 0, 16) Then Return False

        ' Reject implausibly-small Data1 values.  Validated on vmwp
        ' PID 29036 where ObjectTable entries carry small count/flag
        ' fields where the real decoder expects a UUID (e.g. 0x0C read
        ' as the start of {0000000C-D0C0-F0E0-...}).  The lowest known
        ' COM IID is IRemUnknown=0x131, so a 0x100 floor is safely below.
        Dim data1 = BitConverter.ToUInt32(b, 0)
        If data1 < &H100UI Then Return False

        ' Reject GUIDs whose Data3 + Data4 (10 trailing bytes) are all
        ' zero.  Real UUIDs don't have 10 consecutive zero bytes at the
        ' tail — this pattern is characteristic of {u32 count, u32 flag,
        ' u64 ptr=0} tuples being mis-cast as a GUID.  Validated on
        ' vmwp PID 29036 entry #34's bogus {0000035E-0020-0000-0000-...}.
        Dim tailAllZero As Boolean = True
        For i As Integer = 6 To 15
            If b(i) <> 0 Then
                tailAllZero = False
                Exit For
            End If
        Next
        If tailAllZero Then Return False

        ' Reject GUIDs whose Data4 (last 8 bytes) are all zero.  Real
        ' UUIDs have random Data4; probability of all-zero ≈ (1/256)^8 ≈
        ' 10^-20.  Validated on FileCoAuth PID 22720 entry #43's bogus
        ' {E60B77A0-370D-8E00-0000-000000000000}.
        Dim data4AllZero As Boolean = True
        For i As Integer = 8 To 15
            If b(i) <> 0 Then
                data4AllZero = False
                Exit For
            End If
        Next
        If data4AllZero Then Return False

        Return True
    End Function

    ' Cheap heuristic for "this looks like a user-space VA on 32-bit Windows".
    ' User space is 0x00010000 .. 0x7FFFFFFF (2 GB) — kernel space starts at
    ' 0x80000000.  4-byte alignment matches heap-allocated blocks and any
    ' loaded-module section a pointer would sensibly reference on x86.
    ' Values whose top bit is clear but which sit above 0x7FFFFFFF are
    ' technically LARGEADDRESSAWARE user space, but rpcrt4 records don't
    ' typically encode those, so the 2 GB gate is fine for false-positive
    ' filtering.
    Private Function IsPlausibleUserAddress32(va As UInteger) As Boolean
        If va < &H10000UI Then Return False
        If va >= &H80000000UI Then Return False
        If (va And 3UI) <> 0UI Then Return False
        Return True
    End Function

    ' True when bytes[offset..offset+len) match the UTF-16LE ASCII pattern:
    ' every odd byte is exactly 0, and at least half the even bytes are
    ' printable ASCII (0x20..0x7E).  Requires len to be even and ≥ 4.  Used
    ' to catch inline wide-string fields that leak into GUID decoding.
    Private Function LooksLikeUtf16AsciiRun(bytes As Byte(), offset As Integer, len As Integer) As Boolean
        If bytes Is Nothing OrElse len < 4 OrElse (len And 1) <> 0 Then Return False
        If offset + len > bytes.Length Then Return False
        ' Two orientations:
        '   LE-aligned  — every odd byte = 0 (UTF-16LE of ASCII).
        '   BE / LE at odd offset — every even byte = 0.  Validated on
        '   msrdc PID 29212 entry #18 whose "UUID" 6F006400-7700-7300-...
        '   was an unaligned UTF-16LE string "dows.storage.dll,-21770"
        '   read starting one byte before the real WCHAR boundary.
        ' Hard requirement (either orientation): the "zero" lane must be
        ' entirely zero — a 1-in-4-billion event for a 4-WCHAR window in
        ' random bytes.  75% of the other lane must be printable ASCII.
        Dim positions As Integer = len \ 2
        For orientation As Integer = 0 To 1
            Dim printable As Integer = 0
            Dim valid As Boolean = True
            For i As Integer = 0 To len - 1 Step 2
                Dim zeroByte As Byte = If(orientation = 0, bytes(offset + i + 1), bytes(offset + i))
                Dim chByte As Byte = If(orientation = 0, bytes(offset + i), bytes(offset + i + 1))
                If zeroByte <> 0 Then
                    valid = False
                    Exit For
                End If
                If chByte >= &H20 AndAlso chByte < &H7F Then printable += 1
            Next
            If valid AndAlso printable * 4 >= positions * 3 Then Return True
        Next
        Return False
    End Function

    ' Best-effort UTF-16LE readout at a target VA.  Reads up to `maxChars`
    ' code units and stops at the first NUL.  Non-printable characters are
    ' replaced with '.' so a mis-guessed pointer doesn't spam control codes
    ' into the log.
    Private Function TryReadShortWideString(hProc As IntPtr, targetVa As ULong, maxChars As Integer, log As Action(Of String)) As String
        If maxChars <= 0 Then Return String.Empty
        Dim byteLen = maxChars * 2
        Dim err As String = Nothing
        Dim bytes = TryReadBytes(hProc, targetVa, byteLen, err)
        If bytes Is Nothing Then
            LogIfSet(log, $"  wide-string read at 0x{targetVa:X16} failed: {err}")
            Return String.Empty
        End If
        Dim sb As New Text.StringBuilder()
        For i As Integer = 0 To maxChars - 1
            Dim ch As Integer = bytes(i * 2) Or (CInt(bytes(i * 2 + 1)) << 8)
            If ch = 0 Then Exit For
            If ch < 32 OrElse ch > 126 Then
                sb.Append("."c)
            Else
                sb.Append(ChrW(ch))
            End If
        Next
        Return sb.ToString()
    End Function

    Private Sub LogIfSet(log As Action(Of String), msg As String)
        If log IsNot Nothing Then log(msg)
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' Per-walk verdict builders.  Each produces a one-line summary rendered
    ' at the top of the walk section so the operator can read the pass/fail
    ' answer before scrolling past the entries + raw-hex.
    ' ─────────────────────────────────────────────────────────────────────
    Private Function BuildSimpleDictVerdict(result As SimpleDict, decoderKind As String) As String
        If Not result.LooksSane Then
            Return $"SIMPLE_DICT [FAILED]: {If(result.SanityNote, If(result.ReadError, "unknown failure"))}"
        End If
        Dim decoded = result.Entries.Where(Function(e) Not String.IsNullOrEmpty(e.TypedSummary) AndAlso Not e.TypedSummary.StartsWith("[DEAD]")).Count()
        Dim dead = result.Entries.Where(Function(e) e.TypedSummary IsNot Nothing AndAlso e.TypedSummary.StartsWith("[DEAD]")).Count()
        Dim parts As New List(Of String)()
        parts.Add($"SIMPLE_DICT [sane]")
        parts.Add($"Size={result.Size} Used={result.Used}")
        If result.Entries.Count > 0 Then
            parts.Add($"{decoded}/{result.Entries.Count} decoded")
            If dead > 0 Then parts.Add($"{dead} [DEAD]")
        End If
        Return String.Join("  ", parts)
    End Function

    Private Function BuildListEntryVerdict(result As SimpleDict, headFlink As ULong, headVa As ULong) As String
        If Not String.IsNullOrEmpty(result.ReadError) Then
            Return $"LIST_ENTRY [FAILED]: {result.ReadError}"
        End If
        If headFlink = headVa Then
            Return "LIST_ENTRY [sane, empty]: Flink loops back to head"
        End If
        Dim decoded = result.Entries.Where(Function(e) Not String.IsNullOrEmpty(e.TypedSummary) AndAlso Not e.TypedSummary.StartsWith("[DEAD]")).Count()
        Dim dead = result.Entries.Where(Function(e) e.TypedSummary IsNot Nothing AndAlso e.TypedSummary.StartsWith("[DEAD]")).Count()
        Dim parts As New List(Of String)()
        parts.Add("LIST_ENTRY [sane]")
        parts.Add($"{result.Entries.Count} walked")
        parts.Add($"{decoded} decoded")
        If dead > 0 Then parts.Add($"{dead} [DEAD]")
        ' SanityNote can be set even when LooksSane stays true (e.g. a
        ' chain that terminated early due to a cycle at an interior node
        ' is still a valid partial walk, not a sanity failure).  Surface
        ' it in the verdict so the operator sees WHY the walk stopped.
        If Not String.IsNullOrEmpty(result.SanityNote) Then
            parts.Add($"— {result.SanityNote}")
        End If
        Return String.Join("  ", parts)
    End Function

    Private Function BuildHashDirVerdict(result As SimpleDict, maxBuckets As Integer, sentinel As ULong, nullSlots As Integer) As String
        If Not String.IsNullOrEmpty(result.ReadError) Then
            Return $"HashDir [FAILED]: {result.ReadError}"
        End If
        Dim decoded = result.Entries.Where(Function(e) Not String.IsNullOrEmpty(e.TypedSummary) AndAlso Not e.TypedSummary.StartsWith("[DEAD]")).Count()
        Dim dead = result.Entries.Where(Function(e) e.TypedSummary IsNot Nothing AndAlso e.TypedSummary.StartsWith("[DEAD]")).Count()
        Dim parts As New List(Of String)()
        parts.Add("HashDir [sane]")
        parts.Add($"{result.Used}/{maxBuckets} non-empty buckets")
        parts.Add($"{result.Entries.Count} chain entries ({decoded} decoded)")
        If dead > 0 Then parts.Add($"{dead} [DEAD]")
        If sentinel <> 0UL Then parts.Add($"sentinel=0x{sentinel:X16}")
        Return String.Join("  ", parts)
    End Function

    Private Function BuildFixedArrayVerdict(result As SimpleDict, decoderKind As String) As String
        If Not String.IsNullOrEmpty(result.ReadError) Then
            Return $"FixedArray [FAILED]: {result.ReadError}"
        End If
        Dim emptyCount = result.Entries.Where(Function(e) e.Kind IsNot Nothing AndAlso e.Kind.Contains("(empty)")).Count()
        Dim dead = result.Entries.Where(Function(e) e.TypedSummary IsNot Nothing AndAlso e.TypedSummary.StartsWith("[DEAD]")).Count()
        Dim decoded = result.Entries.Where(Function(e) Not String.IsNullOrEmpty(e.TypedSummary) AndAlso
                                                       Not e.TypedSummary.StartsWith("[DEAD]") AndAlso
                                                       Not (e.Kind IsNot Nothing AndAlso e.Kind.Contains("(empty)"))).Count()

        ' TransportTable-specific fingerprint: enumerate the known protseqs
        ' that landed and surface them.  Lets a quick glance confirm the
        ' decoder caught the real transports vs picked up random noise.
        Dim fingerprint As String = Nothing
        If String.Equals(decoderKind, DecoderKindTransport, StringComparison.OrdinalIgnoreCase) Then
            Dim named = result.Entries _
                .Where(Function(e) e.TypedDetails IsNot Nothing) _
                .SelectMany(Function(e) e.TypedDetails.Where(Function(kv) kv.Name.StartsWith("ProtocolId"))) _
                .Select(Function(kv) kv.Value) _
                .Where(Function(v) v.Contains("nca")) _
                .Distinct() _
                .Select(Function(v)
                            Dim idx = v.IndexOf("nca", StringComparison.Ordinal)
                            Return If(idx >= 0, v.Substring(idx), v)
                        End Function) _
                .ToList()
            If named.Count > 0 Then
                fingerprint = $"protseqs: {String.Join(", ", named)}"
            End If
        End If

        Dim parts As New List(Of String)()
        parts.Add($"FixedArray(stride={result.SizeIncrement})")
        parts.Add($"{result.Entries.Count} records")
        parts.Add($"{decoded} decoded")
        parts.Add($"{emptyCount} empty")
        If dead > 0 Then parts.Add($"{dead} [DEAD]")
        If fingerprint IsNot Nothing Then parts.Add(fingerprint)
        Return String.Join("  ", parts)
    End Function

    ' Format helper: appends `  (modname!symbol+0xDisp)` when the VA
    ' falls in a loaded module AND its PDB resolves to a symbol; falls
    ' back to `  (modname+0xoffset)` when only the module is known;
    ' returns "" when the VA isn't in any loaded module.  Backed by a
    ' per-session cache since many decoder entries resolve to the same
    ' handful of callback / vtable VAs.
    Private Function FormatModuleTag(va As ULong) As String
        Dim tag = FormatModuleSymbol(va)
        Return If(String.IsNullOrEmpty(tag), "", $"  ({tag})")
    End Function

    ' PDB-aware pointer classifier.  First falls back to module+offset
    ' (via ClassifyPointerAsModuleOffset); then, if the module has a
    ' FullPath on disk, asks SymbolResolver.LookupSymbolAtRva to turn
    ' the RVA into a symbol name.  Cached per VA so repeated resolutions
    ' are free.  Returns bare "" when the VA isn't in any module.
    Private Function FormatModuleSymbol(va As ULong) As String
        If _currentTargetModules Is Nothing OrElse va = 0UL Then Return String.Empty
        Dim cached As String = Nothing
        If _symbolTagCache.TryGetValue(va, cached) Then Return cached

        Dim m As ProcessModuleSnapshot.ModuleRecord = Nothing
        Dim rva As ULong = 0UL
        For Each mod_ In _currentTargetModules
            Dim base = CULng(mod_.BaseAddress.ToInt64())
            If base = 0UL Then Continue For
            Dim size = CULng(mod_.Size)
            If va >= base AndAlso va < base + size Then
                m = mod_
                rva = va - base
                Exit For
            End If
        Next
        If m Is Nothing Then
            _symbolTagCache(va) = String.Empty
            Return String.Empty
        End If

        Dim moduleOffset = $"{m.Name}+0x{rva:X}"
        Dim symbolName As String = Nothing
        Dim displacement As ULong = 0UL
        Dim modulePath = m.FullPath

        ' WOW64 target: the module's reported FullPath is the 32-bit DLL's
        ' redirected path (System32).  For the current target's rpcrt4 we
        ' already overrode this to the explicit SysWOW64 path at attach,
        ' but other modules still have the redirected path.  Trying the
        ' explicit SysWOW64 path first is cheap and correct.
        If _currentTargetWow64 AndAlso Not String.IsNullOrEmpty(modulePath) AndAlso
           modulePath.IndexOf("\System32\", StringComparison.OrdinalIgnoreCase) >= 0 Then
            Dim wowPath = modulePath.Replace("\System32\", "\SysWOW64\")
            If IO.File.Exists(wowPath) Then modulePath = wowPath
        End If

        Dim resolved As String = moduleOffset
        If Not String.IsNullOrEmpty(modulePath) AndAlso IO.File.Exists(modulePath) Then
            Try
                If SymbolResolver.LookupSymbolAtRva(modulePath, rva, symbolName, displacement) AndAlso
                   Not String.IsNullOrEmpty(symbolName) Then
                    ' Displacement sanity gate: SymFromAddr sometimes
                    ' returns the nearest-after-us symbol when there's no
                    ' symbol at-or-before the queried RVA (e.g. a lookup
                    ' at the module base).  The negative offset wraps to
                    ' near-ULong.MaxValue when returned as unsigned.
                    ' Reject matches whose displacement is bigger than any
                    ' sensible function body (1 MB) and fall back to the
                    ' plain module+offset tag.
                    If displacement <= &H100000UL Then
                        resolved = If(displacement = 0UL,
                                      $"{m.Name}!{symbolName}",
                                      $"{m.Name}!{symbolName}+0x{displacement:X}")
                    End If
                End If
            Catch
                ' Fall through to module+offset — PDB may be missing or
                ' DbgHelp may have failed; the fallback is still useful.
            End Try
        End If

        _symbolTagCache(va) = resolved
        Return resolved
    End Function

    ' Classify a target-space VA against the cached module list.  Returns
    ' `<modname>+0x<offset>` when `va` falls inside a loaded module's
    ' [base .. base+size) range, or empty string when it doesn't (heap
    ' addresses, unloaded modules, or when the module list wasn't captured).
    ' Kept as a separate entry point for callers that only want the cheap
    ' module-level classification without the PDB symbol lookup.
    Private Function ClassifyPointerAsModuleOffset(va As ULong) As String
        If _currentTargetModules Is Nothing OrElse va = 0UL Then Return String.Empty
        Dim uva = va
        For Each m In _currentTargetModules
            Dim base = CULng(m.BaseAddress.ToInt64())
            If base = 0UL Then Continue For
            Dim size = CULng(m.Size)
            If uva >= base AndAlso uva < base + size Then
                Return $"{m.Name}+0x{(uva - base):X}"
            End If
        Next
        Return String.Empty
    End Function

    ' Heuristic: do the first 32 bytes look like x64 opcode byte
    ' sequences rather than a struct?  Validated across 7 datasets where
    ' chain pointers into module .text produced "object records" whose
    ' bytes were real function prologues (`48 83 EC XX` = sub rsp, imm;
    ' `48 89 5C 24 08` = mov [rsp+8], rbx; etc.).  We look for the REX.W
    ' prefix 0x48 followed by common ModRM/opcode bytes — real object
    ' records basically never start with these pairs.
    '
    ' The scan covers the full 32-byte window because:
    '   • real code can have a 10-byte `mov r64, imm64` at offset 0 that
    '     pushes the identifying REX+MOV match down to offset 10 (msrdc
    '     PID 29212 entry #107 bytes: `48 BA 00 00 F0 48 F5 7D 00 00 48
    '     8B C1 48 C1 E8` — the REX+8B sits at position 10).
    '   • chain pointers can land at a function TAIL where the first 16
    '     bytes are RET + INT3 padding and the actual prologue starts at
    '     offset 16 (MidiSrv PID 31540 entry #4 bytes: `C2 00 00 CC CC CC
    '     CC CC CC CC CC CC CC CC CC CC 48 89 5C 24 08 57 48 83 EC 20`
    '     — the REX+89 sits at position 16).
    ' Also explicitly detect the RET+INT3-fill pattern itself as a
    ' function-boundary tell: 0xC2/0xC3 near the start followed by 4+
    ' consecutive 0xCC bytes.
    Friend Function LooksLikeX64CodeBytes(bytes As Byte()) As Boolean
        If bytes Is Nothing OrElse bytes.Length < 8 Then Return False
        Dim scanLimit = Math.Min(bytes.Length - 2, 30)
        For i As Integer = 0 To scanLimit
            Dim b0 = bytes(i)
            Dim b1 = bytes(i + 1)
            If (b0 = &H48 OrElse b0 = &H49 OrElse b0 = &H4C OrElse b0 = &H4D) Then
                ' 0x83 (add/sub/cmp r64, imm8), 0x89 (mov r/m64, r64),
                ' 0x8B (mov r64, r/m64), 0x8D (lea r64, m), 0x8D 0x15
                ' (lea rdx, [rip+..]) all extremely common in x64 code.
                If b1 = &H83 OrElse b1 = &H89 OrElse b1 = &H8B OrElse b1 = &H8D Then
                    Return True
                End If
            End If
            ' E8 call rel32 / E9 jmp rel32 followed by 0xCC INT3 padding
            ' (the common "function stub padding" shape).
            If (b0 = &HE8 OrElse b0 = &HE9) AndAlso bytes.Length >= 10 Then
                Dim padCount As Integer = 0
                For j As Integer = 5 To Math.Min(bytes.Length - 1, 15)
                    If bytes(j) = &HCC Then padCount += 1
                Next
                If padCount >= 4 Then Return True
            End If
            ' RET (0xC3) or RET imm16 (0xC2 XX XX) followed by 4+ 0xCC
            ' padding bytes.  Only check at low offsets (i <= 4) since
            ' the RET should be close to the start of our window if the
            ' chain pointer landed at a function tail.
            If i <= 4 AndAlso (b0 = &HC2 OrElse b0 = &HC3) Then
                Dim ccStart = If(b0 = &HC2, i + 3, i + 1)
                Dim padCount As Integer = 0
                For j As Integer = ccStart To Math.Min(bytes.Length - 1, ccStart + 11)
                    If bytes(j) = &HCC Then padCount += 1
                Next
                If padCount >= 4 Then Return True
            End If
        Next
        Return False
    End Function

    ' Dead-fill detection: when the first 16 bytes of a buffer are a
    ' repeating known debug/heap/freed pattern, the buffer is almost
    ' certainly not a real struct.  Returns the pattern name, or Nothing
    ' when no pattern matches.
    Friend Function DetectDeadFill(bytes As Byte()) As String
        If bytes Is Nothing OrElse bytes.Length < 16 Then Return Nothing
        For Each p In _deadMagicPatterns
            Dim allMatch As Boolean = True
            For i As Integer = 0 To 15
                If bytes(i) <> p.Pattern(i Mod 4) Then
                    allMatch = False
                    Exit For
                End If
            Next
            If allMatch Then Return p.Name
        Next
        Return Nothing
    End Function

    ' Cheap heuristic for "this looks like a user-space VA on x64 Windows".
    ' User space is 0x00000000_00010000 .. 0x00007FFF_FFFFFFFF (positive
    ' canonical half).  We also require 8-byte alignment (every heap block
    ' and module-loaded section a pointer would sensibly reference is at
    ' least 8-byte aligned on x64) and reject values whose low 32 bits are
    ' zero (a legitimate address whose low DWORD is exactly 0 is possible
    ' but astronomically rare; the pattern nearly always means a corrupted
    ' pointer where only the high half was written).
    Private Function IsPlausibleUserAddress(va As ULong) As Boolean
        If va < &H10000UL Then Return False
        If va > &H7FFFFFFFFFFFUL Then Return False
        If (va And 7UL) <> 0UL Then Return False
        If (va And &HFFFFFFFFUL) = 0UL Then Return False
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

    ' Target-arch-aware pointer read: 8 bytes on x64, 4 bytes on WOW64.
    ' The returned value is zero-extended to ULong either way so callers
    ' see a uniform representation.
    Private Function TryReadTargetPtr(hProc As IntPtr, targetVa As ULong, isWow64 As Boolean,
                                       ByRef value As ULong, ByRef err As String) As Boolean
        value = 0UL
        err = Nothing
        Dim size = If(isWow64, 4, 8)
        Dim buf(size - 1) As Byte
        Dim bytesRead As IntPtr
        Dim ok = ReadProcessMemory(hProc, New IntPtr(CLng(targetVa)), buf, New IntPtr(size), bytesRead)
        If Not ok Then
            err = $"ReadProcessMemory failed at 0x{targetVa:X16} (Win32 error {Marshal.GetLastWin32Error()})"
            Return False
        End If
        If bytesRead.ToInt64() <> size Then
            err = $"short read at 0x{targetVa:X16} ({bytesRead.ToInt64()} of {size} bytes)"
            Return False
        End If
        If isWow64 Then
            value = CULng(BitConverter.ToUInt32(buf, 0))
        Else
            value = BitConverter.ToUInt64(buf, 0)
        End If
        Return True
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Architecture helpers — pointer width and struct sizes per target arch
    ' ─────────────────────────────────────────────────────────────────────
    Private Function ArchPtrSize(isWow64 As Boolean) As Integer
        Return If(isWow64, 4, 8)
    End Function

    ' SIMPLE_DICT: {PVOID Array; ULONG Size; ULONG Used; ULONG SizeIncrement}
    ' → 16 bytes on x86, 24 bytes on x64 (Array widens + padding after Used).
    Private Function ArchSimpleDictHdrSize(isWow64 As Boolean) As Integer
        Return If(isWow64, 16, SimpleDictSize)
    End Function

    ' Reads a pointer-width value at a byte-array offset (uses ArchPtrSize).
    Private Function ArchReadPtrFromBytes(bytes As Byte(), offset As Integer, isWow64 As Boolean) As ULong
        If isWow64 Then Return CULng(BitConverter.ToUInt32(bytes, offset))
        Return BitConverter.ToUInt64(bytes, offset)
    End Function

    ' Reads a ULONG at a byte-array offset (always 4 bytes; used for Size /
    ' Used / SizeIncrement, which are ULONG regardless of arch).
    Private Function ArchReadUlongFromBytes(bytes As Byte(), offset As Integer) As UInteger
        Return BitConverter.ToUInt32(bytes, offset)
    End Function

    ' Byte offsets of the SIMPLE_DICT fields per arch.
    Private Function ArchSimpleDictArrayOff(isWow64 As Boolean) As Integer
        Return 0
    End Function

    Private Function ArchSimpleDictSizeOff(isWow64 As Boolean) As Integer
        Return If(isWow64, 4, 8)
    End Function

    Private Function ArchSimpleDictUsedOff(isWow64 As Boolean) As Integer
        Return If(isWow64, 8, 12)
    End Function

    Private Function ArchSimpleDictIncOff(isWow64 As Boolean) As Integer
        Return If(isWow64, 12, 16)
    End Function

    ' LIST_ENTRY: {PVOID Flink; PVOID Blink} → 8 bytes on x86, 16 bytes on x64.
    Private Function ArchListEntrySize(isWow64 As Boolean) As Integer
        Return If(isWow64, 8, 16)
    End Function

    ' RTL_CRITICAL_SECTION: {PVOID DebugInfo; LONG LockCount; LONG RecursionCount;
    ' HANDLE OwningThread; HANDLE LockSemaphore; ULONG_PTR SpinCount}.
    ' 24 bytes on x86, 40 on x64 (each HANDLE / ULONG_PTR widens).
    Private Function ArchCritSectionSize(isWow64 As Boolean) As Integer
        Return If(isWow64, 24, 40)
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
