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

            ' WOW64 support is scoped: attach, symbol resolution, hex peeks,
            ' and generic container walks all work — the target's rpcrt4
            ' lives at %WINDIR%\SysWOW64\rpcrt4.dll and its symbol names
            ' match the 64-bit build.  The typed decoders however use
            ' offsets researched against 64-bit rpcrt4 (0x30/0x38/0x48/…)
            ' which are different on x86; running them would produce
            ' garbage.  We let the walk proceed but flag decoders off.
            If att.IsWow64 Then
                LogIfSet(debugAction, $"Target is WOW64 (x86-on-x64) — attaching with 32-bit rpcrt4, but typed decoders are disabled (their offsets are x64-specific).")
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

    ' Container kinds understood by the unified WalkContainer entry point.
    ' SimpleDict is the classic PVOID*/Size/Used array; ListEntry follows a
    ' Windows LIST_ENTRY Flink chain until it loops back to the head;
    ' HashDirectory reads an array of LIST_ENTRY* buckets and walks each
    ' non-sentinel bucket's chain; CriticalSection is a leaf inspection —
    ' single "entry" that decodes an RTL_CRITICAL_SECTION in place.
    Public Enum ContainerKind
        SimpleDict
        ListEntry
        HashDirectory
        CriticalSection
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
        If entryStride < 8 OrElse entryStride > 256 Then
            result.SanityNote = $"entryStride {entryStride} out of range [8..256]"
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
        ' Default entryStride of 8 is a plain PVOID slot on x64; on WOW64
        ' the same "plain PVOID" is 4 bytes.  Larger caller-supplied strides
        ' (16 for ProviderList tagged records, etc.) are preserved as-is —
        ' they describe a record shape, not a pointer, so they don't scale
        ' with pointer size.
        If isWow64 AndAlso entryStride = 8 Then
            entryStride = 4
            LogIfSet(log, "  WOW64 target — entryStride 8 auto-adjusted to 4 (PVOID width).")
        End If

        Try
            Dim dictVa As ULong = rootVa
            If String.Equals(interpretation, "pointer", StringComparison.OrdinalIgnoreCase) Then
                Dim ptrErr As String = Nothing
                Dim deref As ULong
                If Not TryReadTargetPtr(hProc, rootVa, isWow64, deref, ptrErr) Then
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

            ' Peek 128 bytes at the struct — surfaced by the UI regardless of
            ' whether the SIMPLE_DICT parse works, so a non-dict struct
            ' (hash-table / LIST_ENTRY / custom container) is still visible
            ' as raw hex instead of an empty pane.
            Dim wideErr As String = Nothing
            result.SourcePeek = TryReadBytes(hProc, dictVa, 128, wideErr)
            If result.SourcePeek Is Nothing Then
                LogIfSet(log, $"  SourceVa peek failed: {wideErr}")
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
        ' Suppress typed decoders on WOW64 targets.  Their struct offsets
        ' were reverse-engineered against 64-bit rpcrt4; the 32-bit build
        ' packs fields at half-width (ptr 4, LIST_ENTRY 8, UNICODE_STRING
        ' 8, RTL_CS 24) so the same numeric offsets land on wrong fields
        ' and produce misleading output.  Detected via the target-modules
        ' cache: rpcrt4 loaded from SysWOW64 == WOW64 target.
        If IsCurrentTargetWow64() AndAlso Not String.IsNullOrEmpty(decoderKind) Then
            LogIfSet(log, $"WalkContainer: WOW64 target detected — disabling typed decoder '{decoderKind}' (offsets are x64-specific).")
            decoderKind = Nothing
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

            Dim current = headFlink
            Dim idx As Integer = 0
            While idx < maxEntries AndAlso current <> headVa
                If Not IsPlausibleUserAddress(current) Then
                    LogIfSet(log, $"  entry #{idx} @ 0x{current:X16} not a plausible VA — aborting walk")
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
            result.Entries.Add(entry)
            result.LooksSane = True
            result.Used = 1UI
            result.Size = 1UI
            LogIfSet(log, $"InspectCriticalSection: done — {entry.TypedSummary}")
        Finally
            CloseHandle(hProc)
        End Try
        Return result
    End Function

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

    Private Sub DispatchDecoder(kind As String, hProc As IntPtr, entry As SimpleDictEntry, log As Action(Of String))
        Select Case kind.ToLowerInvariant()
            Case DecoderKindProvider : DecodeProviderEntry(hProc, entry, log)
            Case DecoderKindAssociation : DecodeAssociationEntry(hProc, entry, log)
            Case DecoderKindObject : DecodeObjectEntry(hProc, entry, log)
            Case DecoderKindThread : DecodeThreadRecord(hProc, entry, log)
            Case Else
                entry.TypedNotes.Add($"unknown decoderKind '{kind}'")
                LogIfSet(log, $"  slot#{entry.Index}: unknown decoderKind '{kind}'")
        End Select
    End Sub

    ' Thread record hanging off ThreadListHead.  Observed layout on a real
    ' svchost's rpcrt4 (from the phase-2a hex peek):
    '   +0x00  LIST_ENTRY.Flink
    '   +0x08  LIST_ENTRY.Blink
    '   +0x10  reserved / zero
    '   +0x18  reserved / zero
    '   +0x1C  ULONG  State-or-flags   (saw value 7 on a live thread)
    '   +0x20  GUID   UUID              (saw the DCE-1.0 mgmt-if UUID)
    '   +0x30  ULONG  count / next word (saw value 3)
    '   +0x38  WCHAR  Name[…]           (saw "mca…")
    ' Confidence: MEDIUM — offsets from one process; may vary by build.
    Private Sub DecodeThreadRecord(hProc As IntPtr, entry As SimpleDictEntry, log As Action(Of String))
        entry.Kind = "THREAD_RECORD"
        If entry.Peek Is Nothing OrElse entry.Peek.Length < 64 Then
            entry.TypedNotes.Add("peek too short for thread-record decode")
            Return
        End If

        Dim flink = BitConverter.ToUInt64(entry.Peek, 0)
        Dim blink = BitConverter.ToUInt64(entry.Peek, 8)
        entry.TypedDetails.Add(("Flink", $"0x{flink:X16}"))
        entry.TypedDetails.Add(("Blink", $"0x{blink:X16}"))

        If entry.Peek.Length >= &H20 Then
            Dim state = BitConverter.ToUInt32(entry.Peek, &H1C)
            entry.TypedDetails.Add(("State (u32 @0x1C)", $"{state} (0x{state:X})"))
        End If

        Dim uuidText As String = Nothing
        Dim uuidName As String = Nothing
        If entry.Peek.Length >= &H30 Then
            Dim g = TryReadGuidFromBytes(entry.Peek, &H20)
            If g.HasValue AndAlso LooksLikePlausibleGuid(g.Value) Then
                uuidText = g.Value.ToString("D").ToUpperInvariant()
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

        Dim nameText As String = Nothing
        If entry.Peek.Length >= &H40 Then
            Dim sbName As New Text.StringBuilder()
            Dim i As Integer = &H38
            While i + 1 < entry.Peek.Length AndAlso sbName.Length < 32
                Dim ch As Integer = entry.Peek(i) Or (CInt(entry.Peek(i + 1)) << 8)
                If ch = 0 Then Exit While
                If ch < 32 OrElse ch > 126 Then sbName.Append("."c) Else sbName.Append(ChrW(ch))
                i += 2
            End While
            If sbName.Length > 0 Then
                nameText = sbName.ToString()
                entry.TypedDetails.Add(("Name @+0x38", $"""{nameText}"""))
            End If
        End If

        Dim parts As New List(Of String)()
        parts.Add($"va=0x{entry.EntryPtr:X16}")
        If uuidText IsNot Nothing Then
            parts.Add(If(uuidName IsNot Nothing, $"iid={uuidName}", $"uuid={uuidText}"))
        End If
        If nameText IsNot Nothing Then parts.Add($"name=""{nameText}""")
        entry.TypedSummary = String.Join("  ", parts)
    End Sub

    ' ProviderList entry layout observed in a real svchost's rpcrt4:
    '   offset 0x00: ULONG64  Kind      (security-package tag; 0x0D was the
    '                                    observed value on one svchost — the
    '                                    stable RPC_C_AUTHN_* mapping is
    '                                    inconsistent so we log raw + hex)
    '   offset 0x08: PVOID    Payload   (heap pointer to the provider struct)
    ' The pointed-to payload appears to be a SECURITY_PACKAGE record whose
    ' first field is either a UNICODE_STRING (Length/Max/Buffer) or a pointer
    ' to a wide-string name.  We try UNICODE_STRING first (more informative)
    ' and fall back to raw first-pointer-as-wstr.
    Private Sub DecodeProviderEntry(hProc As IntPtr, entry As SimpleDictEntry, log As Action(Of String))
        entry.Kind = "PROVIDER"
        If entry.SlotPeek Is Nothing OrElse entry.SlotPeek.Length < 16 Then
            entry.TypedNotes.Add("slot peek is < 16 bytes — cannot decode Provider fields")
            Return
        End If

        Dim tag = BitConverter.ToUInt64(entry.SlotPeek, 0)
        Dim payload = BitConverter.ToUInt64(entry.SlotPeek, 8)
        entry.TypedDetails.Add(("Kind (u64 @0)", $"0x{tag:X} ({tag})"))
        entry.TypedDetails.Add(("Payload ptr", $"0x{payload:X16}"))
        entry.TypedSummary = $"kind=0x{tag:X}  payload=0x{payload:X16}"

        If Not IsPlausibleUserAddress(payload) Then
            If payload <> 0UL Then entry.TypedNotes.Add($"payload 0x{payload:X16} not a plausible VA")
            Return
        End If

        Dim err As String = Nothing
        Dim payloadBytes = TryReadBytes(hProc, payload, 128, err)
        If payloadBytes Is Nothing Then
            entry.TypedNotes.Add($"payload read failed: {err}")
            LogIfSet(log, $"  slot#{entry.Index}: payload read failed: {err}")
            Return
        End If

        ' Try UNICODE_STRING at offset 0: USHORT Length, USHORT MaxLength,
        ' ULONG pad, PVOID Buffer.  Sanity gates ensure a random 8 bytes
        ' won't be mis-decoded as a valid string header.
        Dim uslen = BitConverter.ToUInt16(payloadBytes, 0)
        Dim usmax = BitConverter.ToUInt16(payloadBytes, 2)
        Dim usbuf = BitConverter.ToUInt64(payloadBytes, 8)
        If uslen > 0 AndAlso uslen <= usmax AndAlso usmax <= 512 AndAlso
           (uslen And 1) = 0 AndAlso IsPlausibleUserAddress(usbuf) Then
            Dim maxChars = Math.Min(64, CInt(usmax \ 2))
            Dim s = TryReadShortWideString(hProc, usbuf, maxChars, log)
            If Not String.IsNullOrEmpty(s) Then
                entry.TypedDetails.Add(("Payload → UNICODE_STRING",
                    $"Len={uslen} Max={usmax} Buf=0x{usbuf:X16} → ""{s}"""))
                entry.TypedSummary &= $"  name=""{s}"""
                CountPluasibleCodePointers(payloadBytes, 16, 96, entry)
                Return
            End If
        End If

        ' Fallback: interpret first 8 bytes at payload as pointer-to-wstr.
        Dim firstPtr = BitConverter.ToUInt64(payloadBytes, 0)
        entry.TypedDetails.Add(("Payload[0..8]", $"0x{firstPtr:X16}"))
        If IsPlausibleUserAddress(firstPtr) Then
            Dim s2 = TryReadShortWideString(hProc, firstPtr, 32, log)
            If Not String.IsNullOrEmpty(s2) Then
                entry.TypedDetails.Add(("Payload[0..8] as WSTR", $"""{s2}"""))
                entry.TypedSummary &= $"  name~""{s2}"""
            End If
        End If

        CountPluasibleCodePointers(payloadBytes, 8, 120, entry)
    End Sub

    ' Count how many 8-byte-aligned pointers in the given byte-window look
    ' like user-space VAs.  In a SECURITY_PACKAGE-shaped record the tail
    ' is a function-pointer table (Init/Get/…); a high count is a strong
    ' hint we're looking at the right kind of struct.
    Private Sub CountPluasibleCodePointers(bytes As Byte(),
                                           firstOffset As Integer,
                                           lastOffset As Integer,
                                           entry As SimpleDictEntry)
        Dim n As Integer = 0
        Dim last = Math.Min(lastOffset, bytes.Length - 8)
        Dim off = firstOffset
        While off <= last
            Dim p = BitConverter.ToUInt64(bytes, off)
            If IsPlausibleUserAddress(p) Then n += 1
            off += 8
        End While
        entry.TypedDetails.Add(($"Plausible-VA slots @+0x{firstOffset:X}..0x{lastOffset:X}", n.ToString()))
    End Sub

    ' AssociationDict entry layout: 8-byte plain PVOID → LRPC_CASSOCIATION.
    ' We follow the pointer and read 128 bytes; without the private PDB the
    ' fields we can call out with confidence are limited to the first word
    ' (usually vtable on a C++ class) and the second (often refcount).
    Private Sub DecodeAssociationEntry(hProc As IntPtr, entry As SimpleDictEntry, log As Action(Of String))
        entry.Kind = "LRPC_CASSOCIATION*"
        If entry.EntryPtr = 0UL Then
            entry.TypedNotes.Add("null slot")
            Return
        End If
        If Not IsPlausibleUserAddress(entry.EntryPtr) Then
            entry.TypedNotes.Add($"entry pointer 0x{entry.EntryPtr:X16} not a plausible VA")
            Return
        End If
        If entry.Peek Is Nothing Then
            entry.TypedNotes.Add("no payload peek available")
            Return
        End If

        Dim vtable = BitConverter.ToUInt64(entry.Peek, 0)
        entry.TypedDetails.Add(("VA", $"0x{entry.EntryPtr:X16}"))
        entry.TypedDetails.Add(("Vtable (guess)", $"0x{vtable:X16}"))
        If entry.Peek.Length >= 16 Then
            Dim word1 = BitConverter.ToUInt64(entry.Peek, 8)
            entry.TypedDetails.Add(("+0x08", $"0x{word1:X16}"))
        End If
        entry.TypedSummary = $"assoc=0x{entry.EntryPtr:X16}  vtable=0x{vtable:X16}"

        ' Vtable sanity: real C++ vtables live in the module's .rdata, so a
        ' plausible-VA vtable is a good sign we're reading the right thing.
        If Not IsPlausibleUserAddress(vtable) Then
            entry.TypedNotes.Add("vtable slot doesn't look like a code pointer — may not be an LRPC_CASSOCIATION")
        End If
    End Sub

    ' ObjectTable entry — a real rpcrt4-internal object record (not a
    ' UUID-keyed COM object).  Observed layout across dozens of entries on
    ' modern Windows 10.0.26200:
    '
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
    ' The two UNICODE_STRINGs are the interesting fields — they carry the
    ' object's identifying names (interface name / endpoint / whatever).
    ' We also try a GUID at a handful of offsets as a fallback in case a
    ' different object type sits in the same table.
    Private Sub DecodeObjectEntry(hProc As IntPtr, entry As SimpleDictEntry, log As Action(Of String))
        entry.Kind = "RPC_OBJECT"
        If entry.EntryPtr = 0UL Then
            entry.TypedNotes.Add("null slot")
            Return
        End If
        If Not IsPlausibleUserAddress(entry.EntryPtr) Then
            entry.TypedNotes.Add($"entry pointer 0x{entry.EntryPtr:X16} not a plausible VA")
            Return
        End If
        If entry.Peek Is Nothing OrElse entry.Peek.Length < 40 Then
            entry.TypedNotes.Add("payload peek too short for object decode")
            Return
        End If

        entry.TypedDetails.Add(("Object VA", $"0x{entry.EntryPtr:X16}"))

        ' Two pointers at +0x30 and +0x38.  In practice the majority of
        ' entries in this table are loaded-module records (see below): +0x30
        ' is the DLL base (page-aligned to 64 KB), +0x38 is a specific
        ' function pointer inside the DLL (entry point / init routine).
        ' We label them generically here and rewrite the labels below once
        ' we know the record type.
        Dim v1 As ULong = 0UL
        Dim v2 As ULong = 0UL
        If entry.Peek.Length >= &H40 Then
            v1 = BitConverter.ToUInt64(entry.Peek, &H30)
            v2 = BitConverter.ToUInt64(entry.Peek, &H38)
        End If

        ' UNICODE_STRINGs at +0x48 and +0x58.
        Dim str1 = TryReadEmbeddedUnicodeString(hProc, entry.Peek, &H48, log)
        Dim str2 = TryReadEmbeddedUnicodeString(hProc, entry.Peek, &H58, log)

        ' Loaded-module recognition: the surrounding-quote strings look
        ' like a `C:\…\foo.dll` full path plus `foo.dll` short name.  Test
        ' both trimmed of the wrapping quotes.  When it matches, promote
        ' the record kind and label the callback slots accurately.
        Dim s1 = If(str1, "").Trim(""""c)
        Dim s2 = If(str2, "").Trim(""""c)
        Dim isModule = Not String.IsNullOrEmpty(s1) AndAlso Not String.IsNullOrEmpty(s2) AndAlso
                       (s1.Contains(":\") OrElse s1.StartsWith("\\")) AndAlso
                       s1.EndsWith(s2, StringComparison.OrdinalIgnoreCase)

        If isModule Then
            entry.Kind = "LOADED_MODULE"
            If IsPlausibleUserAddress(v1) Then entry.TypedDetails.Add(("DllBase @+0x30", $"0x{v1:X16}{FormatModuleTag(v1)}"))
            If IsPlausibleUserAddress(v2) Then entry.TypedDetails.Add(("EntryPoint @+0x38", $"0x{v2:X16}{FormatModuleTag(v2)}"))
            entry.TypedDetails.Add(("FullPath @+0x48", str1))
            entry.TypedDetails.Add(("ShortName @+0x58", str2))
            LogIfSet(log, $"  slot#{entry.Index}: LOADED_MODULE {s2} base=0x{v1:X16}")
        Else
            If IsPlausibleUserAddress(v1) Then entry.TypedDetails.Add(("Callback @+0x30", $"0x{v1:X16}{FormatModuleTag(v1)}"))
            If IsPlausibleUserAddress(v2) Then entry.TypedDetails.Add(("Callback @+0x38", $"0x{v2:X16}{FormatModuleTag(v2)}"))
            If str1 IsNot Nothing Then entry.TypedDetails.Add(("Name1 @+0x48", str1))
            If str2 IsNot Nothing Then entry.TypedDetails.Add(("Name2 @+0x58", str2))
        End If

        ' Fallback UUID probe — some entries in the same table use a
        ' different type (we saw one such at MIDL 0x89ABCDEF marker).
        Dim uuidHit As String = Nothing
        Dim uuidOff As Integer = -1
        Dim uuidName As String = Nothing
        For Each off In New Integer() {&H10, &H18, &H20, &H8, 0}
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

        ' Summary — for a module record, lead with the short name so the
        ' entries list reads as a legible module inventory; otherwise fall
        ' back to raw name / UUID / VA.
        Dim summary As New List(Of String)()
        summary.Add($"obj=0x{entry.EntryPtr:X16}")
        If isModule Then
            summary.Add($"module={s2}")
            If IsPlausibleUserAddress(v1) Then summary.Add($"base=0x{v1:X16}")
        Else
            If str1 IsNot Nothing Then summary.Add($"name1={str1}")
            If str2 IsNot Nothing Then summary.Add($"name2={str2}")
        End If
        If uuidHit IsNot Nothing Then
            summary.Add(If(uuidName IsNot Nothing, $"iid@+0x{uuidOff:X}={uuidName}", $"uuid@+0x{uuidOff:X}={uuidHit}"))
        End If
        entry.TypedSummary = String.Join("  ", summary)

        If Not isModule AndAlso str1 Is Nothing AndAlso str2 Is Nothing AndAlso uuidHit Is Nothing Then
            entry.TypedNotes.Add("no readable strings at +0x48/+0x58 and no UUID at common offsets — either a different object subtype or the strings live at other offsets")
        End If
    End Sub

    ' Read a UNICODE_STRING at `bytes[offset .. offset+16)` and, if the
    ' fields sanity-check, follow the Buffer pointer to read the wide-string
    ' from the target process.  Returns the string (quoted, at most ~64
    ' chars) or Nothing if the field doesn't look like a UNICODE_STRING or
    ' the read fails.
    '
    ' UNICODE_STRING layout on x64:
    '   +0x00  USHORT  Length          (bytes, not chars)
    '   +0x02  USHORT  MaximumLength
    '   +0x04  ULONG   pad             (alignment)
    '   +0x08  PWSTR   Buffer
    ' Total 16 bytes.
    Private Function TryReadEmbeddedUnicodeString(hProc As IntPtr, bytes As Byte(), offset As Integer, log As Action(Of String)) As String
        If bytes Is Nothing OrElse offset + 16 > bytes.Length Then Return Nothing
        Dim len = BitConverter.ToUInt16(bytes, offset)
        Dim maxLen = BitConverter.ToUInt16(bytes, offset + 2)
        Dim buf = BitConverter.ToUInt64(bytes, offset + 8)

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
    '   3. Data4[0] variant bits in the reserved-for-future range
    '      (top 3 bits = 111) — no shipping UUID uses that variant
    '   4. UTF-16-ASCII pattern in the first 8 bytes (every odd byte = 0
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

        If (b(8) And &HE0) = &HE0 Then Return False

        If LooksLikeUtf16AsciiRun(b, 0, 8) Then Return False

        Return True
    End Function

    ' True when bytes[offset..offset+len) match the UTF-16LE ASCII pattern:
    ' every odd byte is exactly 0, and at least half the even bytes are
    ' printable ASCII (0x20..0x7E).  Requires len to be even and ≥ 4.  Used
    ' to catch inline wide-string fields that leak into GUID decoding.
    Private Function LooksLikeUtf16AsciiRun(bytes As Byte(), offset As Integer, len As Integer) As Boolean
        If bytes Is Nothing OrElse len < 4 OrElse (len And 1) <> 0 Then Return False
        If offset + len > bytes.Length Then Return False
        Dim printable As Integer = 0
        For i As Integer = 0 To len - 1 Step 2
            If bytes(offset + i + 1) <> 0 Then Return False
            Dim ch = bytes(offset + i)
            If ch >= &H20 AndAlso ch < &H7F Then printable += 1
        Next
        Return printable * 2 >= len   ' at least half printable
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

    ' Format helper: appends `  (modname+0xoffset)` when the VA falls in
    ' one of the target's loaded modules, otherwise returns "".
    Private Function FormatModuleTag(va As ULong) As String
        Dim tag = ClassifyPointerAsModuleOffset(va)
        Return If(String.IsNullOrEmpty(tag), "", $"  ({tag})")
    End Function

    ' Classify a target-space VA against the cached module list.  Returns
    ' `<modname>+0x<offset>` when `va` falls inside a loaded module's
    ' [base .. base+size) range, or empty string when it doesn't (heap
    ' addresses, unloaded modules, or when the module list wasn't captured).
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
