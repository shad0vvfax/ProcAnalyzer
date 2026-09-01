Option Strict Off
Option Infer On

Imports System.IO
Imports System.Runtime.InteropServices

' One-stop "is this process being tampered with in memory?" scanner.
' Combines every heuristic the two ancestor scanners (sleep-obf +
' reflective/sRDI) surfaced into a single report:
'
'   PE       — a full image sits in unbacked private executable
'              memory.  Manual map / reflective inject.
'   Loader   — a named reflective-loader stub at the head of an
'              unbacked private region (sRDI, Fewer, Cobalt Strike,
'              Metasploit, generic GetPC).
'   Shellcode — a generic shellcode-shape prologue (MSFVenom-shape,
'              syscall stub, direct-syscall, short-jmp bootstrap).
'   RWX      — an unbacked private region with PAGE_EXECUTE_READWRITE.
'   Thread   — a thread whose start address lands in unbacked private
'              executable memory (beacon worker signature).
'   ImportCombo — a non-system module imports the combo needed to run
'                 Ekko-shape or Foliage-shape sleep obfuscation.
'
' All signals share one Address column for correlation — you can eyeball
' PE + Loader + Thread landing on the same base and know it's the same
' payload.  Managed targets (CLR hosted) get PE-less signals downgraded
' because JIT is a very legitimate source of anonymous RX memory.
Public Module SuspiciousMemoryScanner

    Public Class Finding
        Public Property Severity As String = "Low"
        Public Property SignalName As String = ""
        Public Property Address As ULong
        Public Property Size As ULong
        Public Property Protect As String = ""
        Public Property ModuleOrThread As String = ""
        Public Property Detail As String = ""
        Public Property Note As String = ""
    End Class

    Public Class Result
        Public Property Findings As New List(Of Finding)
        Public Property ErrorMessage As String = ""
        Public Property TargetIsManaged As Boolean
        ' V8 / Chromium / Electron / Node.js host.  Treated the same as
        ' TargetIsManaged for the RWX-downgrade path — anonymous RX/RWX
        ' memory in a V8 process is JIT until proven otherwise.
        Public Property TargetIsJitRuntime As Boolean
        Public Property RegionsScanned As Integer
    End Class

    Private Const PROCESS_VM_READ As UInteger = &H10UI
    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function OpenProcess(access As UInteger, inherit As Boolean, pid As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll")>
    Private Function CloseHandle(h As IntPtr) As Boolean
    End Function

    Public Function Scan(pid As Integer) As Result
        Dim r As New Result
        If pid <= 0 Then
            r.ErrorMessage = "Invalid PID."
            Return r
        End If

        Dim hProc = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            r.ErrorMessage = $"OpenProcess Win32 error {Marshal.GetLastWin32Error()}"
            Return r
        End If

        Try
            Dim modules = ProcessModuleSnapshot.Enumerate(pid, hProc)
            r.TargetIsManaged = ProcessModuleSnapshot.IsManagedProcess(modules)
            r.TargetIsJitRuntime = ProcessModuleSnapshot.IsJitRuntimeProcess(modules)

            ' Positively-classified CoreCLR JIT code heap ranges via the
            ' dynamic function table walker.  When a region we're about
            ' to flag as "unbacked RWX" falls inside one of these, we
            ' know it's not private shellcode — it's the CLR's own JIT
            ' segment.  Skip the RegionsScanned count for those and
            ' label the row "— confirmed" so the operator sees the
            ' positive attribution instead of the generic "could be JIT".
            Dim jitHeapRanges As List(Of (Min As ULong, [Max] As ULong)) = Nothing
            If r.TargetIsManaged Then
                jitHeapRanges = BuildCoreClrJitHeapRanges(pid, modules)
            End If

            ' Module range table — used both for the loader-.pdata-ext
            ' adjacency check (see the region loop below) and to keep
            ' the RWX-loop cost predictable regardless of how many
            ' modules the target has loaded.
            Dim moduleRanges As New List(Of (Base As ULong, [End] As ULong, Name As String))
            If modules IsNot Nothing Then
                For Each m In modules
                    Dim b As ULong = CULng(m.BaseAddress.ToInt64())
                    moduleRanges.Add((b, b + CULng(m.Size), If(m.Name, "")))
                Next
            End If

            ' Combined downgrade flag: any JIT-host runtime (CLR or V8)
            ' is enough to shift PE-less RWX signals from Medium → Low.
            Dim isJitHost As Boolean = r.TargetIsManaged OrElse r.TargetIsJitRuntime

            ' ── Regions ─────────────────────────────────────────────────
            Dim regions = SuspiciousMemoryEngine.EnumerateExecRegions(pid, hProc)
            Dim unbackedIndex As New Dictionary(Of ULong, SuspiciousMemoryEngine.RegionInfo)()   ' base → info

            For Each rg In regions
                If Not rg.IsPrivate OrElse rg.IsBackedByModule Then Continue For

                Dim signals = SuspiciousMemoryEngine.Classify(rg.HeadBytes)
                Dim protLabel = SuspiciousMemoryEngine.ProtName(rg.Protect)
                Dim head = SuspiciousMemoryEngine.HeadHex(rg.HeadBytes, 16)
                Dim sizeLabel = SuspiciousMemoryEngine.SizeLabel(rg.Size)

                ' Preserve the region info for the later thread-start
                ' correlation pass — dedupes with what's already been
                ' emitted so we don't double-count.
                unbackedIndex(rg.BaseAddress) = rg

                ' Positive CoreCLR JIT attribution: emit an informational
                ' row and skip both the noisy heuristic classifiers
                ' (Loader / Shellcode / RWX below) and the scan-counter
                ' bump.  This trims the count to genuinely-unclassified
                ' regions instead of leaving a long list of Low RWX rows
                ' that are all attributable to the CLR.
                Dim inConfirmedJitHeap As Boolean =
                    jitHeapRanges IsNot Nothing AndAlso
                    jitHeapRanges.Any(Function(rng) rg.BaseAddress >= rng.Min AndAlso rg.BaseAddress < rng.Max)

                If inConfirmedJitHeap Then
                    r.Findings.Add(New Finding With {
                        .Severity = "Low",
                        .SignalName = "RWX",
                        .Address = rg.BaseAddress,
                        .Size = rg.Size,
                        .Protect = protLabel,
                        .ModuleOrThread = "-",
                        .Detail = "unbacked RWX private region",
                        .Note = $"{sizeLabel}   first bytes: {head}   (CoreCLR JIT code heap — confirmed)"
                    })
                    Continue For
                End If

                ' Loader dynamic .pdata extension: 4 KiB RWX page
                ' immediately adjacent to (or one page past) a loaded
                ' module's image range.  The Windows loader allocates
                ' one of these per module to hold out-of-image
                ' RUNTIME_FUNCTION unwind entries (CFG dispatchers,
                ' retpoline trampolines, delay-import thunks).  The
                ' first eight bytes are zero, then a self-referential
                ' pointer near the tail — matches Rows 7-8 in the
                ' Discord scan.  Same treatment as confirmed JIT: emit
                ' an informational row, skip the counter, don't hand
                ' it to the shellcode classifier.
                Dim loaderExtOwner As String = ClassifyLoaderPdataExtensionRegion(rg.BaseAddress, rg.Size, moduleRanges)
                If Not String.IsNullOrEmpty(loaderExtOwner) Then
                    r.Findings.Add(New Finding With {
                        .Severity = "Low",
                        .SignalName = "RWX",
                        .Address = rg.BaseAddress,
                        .Size = rg.Size,
                        .Protect = protLabel,
                        .ModuleOrThread = "-",
                        .Detail = "unbacked RWX private region",
                        .Note = $"{sizeLabel}   first bytes: {head}   (loader dynamic .pdata ext of {loaderExtOwner})"
                    })
                    Continue For
                End If

                r.RegionsScanned += 1

                Dim hasPe = signals.Any(Function(s) s.Category = SuspiciousMemoryEngine.SignalCategory.PeHeader)
                Dim hasLoader = signals.Any(Function(s) s.Category = SuspiciousMemoryEngine.SignalCategory.LoaderPrologue)
                Dim hasShellcode = signals.Any(Function(s) s.Category = SuspiciousMemoryEngine.SignalCategory.Shellcode)
                Dim isRwx = rg.Protect = SuspiciousMemoryEngine.PAGE_EXECUTE_READWRITE

                ' Emit the strongest single row per region: PE + Loader
                ' collapses to one High row rather than two.  Weaker
                ' signals only speak up when nothing louder fired.
                If hasPe AndAlso hasLoader Then
                    Dim peSig = signals.First(Function(s) s.Category = SuspiciousMemoryEngine.SignalCategory.PeHeader)
                    Dim loaderSig = signals.First(Function(s) s.Category = SuspiciousMemoryEngine.SignalCategory.LoaderPrologue)
                    r.Findings.Add(New Finding With {
                        .Severity = "High",
                        .SignalName = "PE+Loader",
                        .Address = rg.BaseAddress,
                        .Size = rg.Size,
                        .Protect = protLabel,
                        .ModuleOrThread = "-",
                        .Detail = $"{loaderSig.Label} + {peSig.Label}",
                        .Note = $"{sizeLabel}   first bytes: {head}"
                    })
                ElseIf hasPe Then
                    Dim peSig = signals.First(Function(s) s.Category = SuspiciousMemoryEngine.SignalCategory.PeHeader)
                    r.Findings.Add(New Finding With {
                        .Severity = "High",
                        .SignalName = "PE",
                        .Address = rg.BaseAddress,
                        .Size = rg.Size,
                        .Protect = protLabel,
                        .ModuleOrThread = "-",
                        .Detail = peSig.Label,
                        .Note = $"{sizeLabel}   first bytes: {head}"
                    })
                ElseIf hasLoader Then
                    Dim loaderSig = signals.First(Function(s) s.Category = SuspiciousMemoryEngine.SignalCategory.LoaderPrologue)
                    Dim sev = If(isJitHost, "Low", "High")
                    Dim note = $"{sizeLabel}   first bytes: {head}"
                    If isJitHost Then note &= "   " & JitHostNote(r) & " — likely JIT stub"
                    r.Findings.Add(New Finding With {
                        .Severity = sev,
                        .SignalName = "Loader",
                        .Address = rg.BaseAddress,
                        .Size = rg.Size,
                        .Protect = protLabel,
                        .ModuleOrThread = "-",
                        .Detail = loaderSig.Label,
                        .Note = note
                    })
                ElseIf hasShellcode Then
                    Dim scSig = signals.First(Function(s) s.Category = SuspiciousMemoryEngine.SignalCategory.Shellcode)
                    Dim sev = If(isJitHost, "Low", "Medium")
                    Dim note = $"{sizeLabel}   first bytes: {head}"
                    If isJitHost Then note &= "   " & JitHostNote(r) & " — likely JIT stub"
                    r.Findings.Add(New Finding With {
                        .Severity = sev,
                        .SignalName = "Shellcode",
                        .Address = rg.BaseAddress,
                        .Size = rg.Size,
                        .Protect = protLabel,
                        .ModuleOrThread = "-",
                        .Detail = scSig.Label,
                        .Note = note
                    })
                ElseIf isRwx Then
                    Dim sev = If(isJitHost, "Low", "Medium")
                    Dim note = $"{sizeLabel}   first bytes: {head}"
                    ' Positive per-shape attribution.  Order matters:
                    '   * CoreCLR StubPrecode is uniquely identifiable
                    '     by its EE FF EE FF 02 00 00 00 sentinel.
                    '   * V8 emits inline-cache trampoline tables as
                    '     repeated `E9 rel32 + CC CC CC` blocks.
                    '   * Otherwise fall back to the generic
                    '     "JIT host — could be JIT heap" note when a
                    '     runtime is loaded, or leave it unannotated.
                    If r.TargetIsManaged AndAlso IsCoreClrStubPrecodeHead(rg.HeadBytes) Then
                        note &= "   (CoreCLR StubPrecode)"
                    ElseIf r.TargetIsJitRuntime AndAlso IsV8TrampolineTableHead(rg.HeadBytes) Then
                        note &= "   (V8 JIT trampoline table)"
                    ElseIf isJitHost Then
                        note &= "   " & JitHostNote(r) & " — could be JIT heap"
                    End If
                    r.Findings.Add(New Finding With {
                        .Severity = sev,
                        .SignalName = "RWX",
                        .Address = rg.BaseAddress,
                        .Size = rg.Size,
                        .Protect = protLabel,
                        .ModuleOrThread = "-",
                        .Detail = "unbacked RWX private region",
                        .Note = note
                    })
                End If
            Next

            ' ── Threads starting in unbacked exec memory ────────────────
            ' Managed threads legitimately start inside clr!… which is
            ' module-backed, so this fires cleanly on managed targets
            ' too — no downgrade needed.  We use VirtualQueryEx on the
            ' start address (via our own region snapshot) so we know
            ' the *containing* region even if it's a different base
            ' from any unbackedIndex entry (e.g., large region we've
            ' already flagged as PE, thread points at some offset).
            Dim threads = HandleEnumerator.EnumerateThreadsNative(pid)
            If threads IsNot Nothing Then
                For Each t In threads
                    Dim startVa As ULong
                    If Not TryParseHex(t.StartAddress, startVa) Then Continue For
                    If startVa = 0UL Then Continue For

                    ' Look for the containing region in our exec-region
                    ' snapshot.  If it's module-backed we ignore — the
                    ' start address is a normal loader thread.
                    Dim host = regions.FirstOrDefault(Function(rgn) startVa >= rgn.BaseAddress AndAlso startVa < rgn.BaseAddress + rgn.Size)
                    If host Is Nothing OrElse host.IsBackedByModule Then Continue For

                    Dim waitPart = If(String.IsNullOrEmpty(t.WaitReasonName), "", $"   wait={t.WaitReasonName}")
                    r.Findings.Add(New Finding With {
                        .Severity = "High",
                        .SignalName = "Thread",
                        .Address = startVa,
                        .Size = 0UL,
                        .Protect = SuspiciousMemoryEngine.ProtName(host.Protect),
                        .ModuleOrThread = $"TID {t.ThreadId}",
                        .Detail = $"start address in unbacked {SuspiciousMemoryEngine.ProtName(host.Protect)} region",
                        .Note = $"thread not backed by any loaded module{waitPart}"
                    })
                Next
            End If

            ' ── Import combos in non-system modules ─────────────────────
            ' Sleep-obfuscation frameworks need a very narrow API cocktail
            ' to work.  Any single import is common; the AND across three
            ' or four uncommon APIs in the same non-system module is a
            ' good tell for Ekko / Foliage / Zilean-derived beacons.
            For Each m In modules
                If String.IsNullOrEmpty(m.FullPath) OrElse Not File.Exists(m.FullPath) Then Continue For
                If ProcessModuleSnapshot.IsSystemPath(m.FullPath) Then Continue For

                Dim pe As PeInspector.PeFileInfo = Nothing
                Try
                    pe = PeInspector.ParsePe(m.FullPath)
                Catch
                End Try
                If pe Is Nothing OrElse Not pe.IsValidPe Then Continue For

                Dim combo = CheckSleepObfCombo(pe)
                If combo.Matched Then
                    ' Softer verdict when the carrier is a Node.js
                    ' native addon (.node) loaded alongside a V8/
                    ' Chromium/Node runtime.  Every non-trivial
                    ' Node addon that ships JIT-emitted code (WebRTC,
                    ' Opus codec, Discord voice, VS Code language
                    ' servers, …) lands on this same
                    ' APC + memory-protect + NtContinue cocktail
                    ' for legitimate reasons.  Drop High → Medium
                    ' and say so — still surfaced, no longer shouting.
                    Dim isNodeAddon As Boolean = Not String.IsNullOrEmpty(m.Name) AndAlso
                        m.Name.EndsWith(".node", StringComparison.OrdinalIgnoreCase)
                    Dim sev As String = "High"
                    Dim note As String = combo.Explanation
                    If isNodeAddon AndAlso r.TargetIsJitRuntime Then
                        sev = "Medium"
                        note &= "   (Node.js addon in V8/Chromium host — often legitimate; review anyway)"
                    End If
                    r.Findings.Add(New Finding With {
                        .Severity = sev,
                        .SignalName = "ImportCombo",
                        .Address = CULng(m.BaseAddress.ToInt64()),
                        .Size = m.Size,
                        .Protect = "-",
                        .ModuleOrThread = m.Name,
                        .Detail = combo.Family,
                        .Note = note
                    })
                End If
            Next

            Return r
        Finally
            CloseHandle(hProc)
        End Try
    End Function

    ' Sleep-obfuscation import fingerprint.  Ekko needs timer-queue +
    ' VEH + memory-protect together; Foliage swaps timer-queue for APC
    ' queue and adds NtContinue.  Getting all three parts in one
    ' non-system module is exceptionally narrow — legit apps rarely
    ' bundle that particular cocktail.
    Private Function CheckSleepObfCombo(pe As PeInspector.PeFileInfo) As (Matched As Boolean, Family As String, Explanation As String)
        Dim imps As New HashSet(Of String)(StringComparer.Ordinal)
        If pe.ImportDescriptors IsNot Nothing Then
            For Each d In pe.ImportDescriptors
                If d.Functions Is Nothing Then Continue For
                For Each f In d.Functions
                    If Not String.IsNullOrEmpty(f.Name) Then imps.Add(f.Name)
                Next
            Next
        End If
        If pe.DelayImportDescriptors IsNot Nothing Then
            For Each d In pe.DelayImportDescriptors
                If d.Functions Is Nothing Then Continue For
                For Each f In d.Functions
                    If Not String.IsNullOrEmpty(f.Name) Then imps.Add(f.Name)
                Next
            Next
        End If

        Dim hasTimerQueue = imps.Contains("CreateTimerQueueTimer") OrElse imps.Contains("NtCreateTimer2") OrElse imps.Contains("RtlCreateTimer")
        Dim hasApc = imps.Contains("NtQueueApcThread") OrElse imps.Contains("NtQueueApcThreadEx") OrElse imps.Contains("QueueUserAPC")
        Dim hasVeh = imps.Contains("AddVectoredExceptionHandler") OrElse imps.Contains("RtlAddVectoredExceptionHandler") OrElse
                     imps.Contains("AddVectoredContinueHandler") OrElse imps.Contains("RtlAddVectoredContinueHandler")
        Dim hasProt = imps.Contains("VirtualProtect") OrElse imps.Contains("VirtualProtectEx") OrElse
                      imps.Contains("NtProtectVirtualMemory") OrElse imps.Contains("ZwProtectVirtualMemory")
        Dim hasNtContinue = imps.Contains("NtContinue") OrElse imps.Contains("RtlCaptureContext")

        If hasTimerQueue AndAlso hasVeh AndAlso hasProt Then
            Return (True, "Ekko-shape sleep-obf",
                    "Imports timer-queue + vectored-EH + memory-protect: matches the Ekko PoC / beacon pattern.")
        End If
        If hasApc AndAlso hasProt AndAlso hasNtContinue Then
            Return (True, "Foliage-shape sleep-obf",
                    "Imports NtQueueApcThread + memory-protect + NtContinue/RtlCaptureContext: matches Foliage pattern.")
        End If
        Return (False, "", "")
    End Function

    Private Function TryParseHex(s As String, ByRef v As ULong) As Boolean
        v = 0UL
        If String.IsNullOrEmpty(s) Then Return False
        Dim t = s
        If t.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then t = t.Substring(2)
        Return ULong.TryParse(t, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, v)
    End Function

    ' Positively-classified CoreCLR JIT code heap ranges.  Walks the
    ' target's dynamic function tables and applies the same shape
    ' checks the SEH Function Tables view uses (RF_CALLBACK with a
    ' coreclr/clr callback backing, or RF_KERNEL_DYNAMIC single-entry
    ' tables with table-inside-a-large-range or table-just-past-Max —
    ' both are CLR EEJitManager registration shapes).  Loader
    ' dynamic-.pdata-extension pages get excluded via adjacency to a
    ' loaded module range, matching the SEH view's classifier.  A
    ' region that falls inside any returned range is confirmably CLR
    ' JIT allocation, not shellcode.
    Private Function BuildCoreClrJitHeapRanges(pid As Integer,
                                                modules As IList(Of ProcessModuleSnapshot.ModuleRecord)) _
                                            As List(Of (Min As ULong, [Max] As ULong))
        Dim ranges As New List(Of (Min As ULong, [Max] As ULong))
        Try
            Dim sehResult = SehViewer.EnumerateDynamicFunctionTables(pid)
            If sehResult Is Nothing OrElse sehResult.Tables Is Nothing Then Return ranges

            ' Module range table used for the loader-.pdata-extension
            ' exclusion.  Adjacent-to-a-module 4 KiB RF_KERNEL_DYNAMIC
            ' pages are the loader's own out-of-image .pdata blocks,
            ' not CoreCLR heaps.
            Dim modRanges As New List(Of (Base As ULong, [End] As ULong))
            If modules IsNot Nothing Then
                For Each m In modules
                    Dim b As ULong = CULng(m.BaseAddress.ToInt64())
                    modRanges.Add((b, b + CULng(m.Size)))
                Next
            End If

            For Each t In sehResult.Tables
                Dim minA As ULong = t.MinimumAddress
                Dim maxA As ULong = t.MaximumAddress
                Dim rangeSize As ULong = If(maxA > minA, maxA - minA, 0UL)
                If rangeSize = 0UL Then Continue For

                Dim isJitHeap As Boolean = False

                If t.TypeCode = 2UI Then    ' RF_CALLBACK
                    ' Resolve the callback into a module name via the
                    ' local module ranges — no reach into DisplayForm.
                    If t.Callback <> 0UL Then
                        For Each m In modules
                            Dim mBase As ULong = CULng(m.BaseAddress.ToInt64())
                            Dim mEnd As ULong = mBase + CULng(m.Size)
                            If t.Callback >= mBase AndAlso t.Callback < mEnd Then
                                Dim name = If(m.Name, "")
                                If name.StartsWith("coreclr.dll", StringComparison.OrdinalIgnoreCase) OrElse
                                   name.StartsWith("clr.dll", StringComparison.OrdinalIgnoreCase) Then
                                    isJitHeap = True
                                End If
                                Exit For
                            End If
                        Next
                    End If
                ElseIf t.TypeCode = 3UI AndAlso t.EntryCount = 1UI Then    ' RF_KERNEL_DYNAMIC
                    ' Exclude loader dynamic .pdata extensions (4 KiB
                    ' pages adjacent to a loaded module's image range).
                    Dim isLoaderExt As Boolean = False
                    If rangeSize <= &H4000UL Then
                        Const AdjacencyBytes As ULong = &H2000UL
                        For Each mr In modRanges
                            If (minA >= mr.End AndAlso minA - mr.End < AdjacencyBytes) OrElse
                               (maxA <= mr.Base AndAlso mr.Base - maxA < AdjacencyBytes) Then
                                isLoaderExt = True
                                Exit For
                            End If
                        Next
                    End If

                    If Not isLoaderExt Then
                        ' Arm 2a — table inside a > 4 KiB range → reserved code-heap segment.
                        If rangeSize > &H1000UL AndAlso t.FunctionTable >= minA AndAlso t.FunctionTable < maxA Then
                            isJitHeap = True
                        End If
                        ' Arm 2b — table within one page past Max → HeapList block layout.
                        If Not isJitHeap AndAlso rangeSize >= &H1000UL AndAlso
                           t.FunctionTable >= maxA AndAlso t.FunctionTable - maxA < &H1000UL Then
                            isJitHeap = True
                        End If
                    End If
                End If

                If isJitHeap Then ranges.Add((minA, maxA))
            Next
        Catch
            ' Enumerator failures are non-fatal — worst case we don't
            ' downgrade and the operator sees the old "could be JIT" note.
        End Try
        Return ranges
    End Function

    ' CoreCLR StubPrecode header sentinel — the 32-bit "EE FF EE FF"
    ' word followed by the type-discriminator dword "02 00 00 00" at
    ' offset 8 in each StubPrecode record.  Bytes 0..7 hold the target
    ' pointer + method-descriptor, which vary per stub; the tail is a
    ' stable CLR-owned signature.
    Private Function IsCoreClrStubPrecodeHead(head As Byte()) As Boolean
        If head Is Nothing OrElse head.Length < 16 Then Return False
        Return head(8) = &HEE AndAlso head(9) = &HFF AndAlso
               head(10) = &HEE AndAlso head(11) = &HFF AndAlso
               head(12) = &H2 AndAlso head(13) = 0 AndAlso
               head(14) = 0 AndAlso head(15) = 0
    End Function

    ' V8 inline-cache trampoline table fingerprint: repeating
    '   E9 <rel32:4>  CC CC CC       (jmp target ; int3 padding)
    ' blocks.  V8 aligns each trampoline to 8 bytes and pads the tail
    ' with `int3`s so a stray fall-through hard-traps rather than
    ' misbehaving.  Two back-to-back matching blocks are enough — pure
    ' shellcode almost never lines up this cleanly.
    Private Function IsV8TrampolineTableHead(head As Byte()) As Boolean
        If head Is Nothing OrElse head.Length < 16 Then Return False
        If head(0) <> &HE9 Then Return False
        If head(5) <> &HCC OrElse head(6) <> &HCC OrElse head(7) <> &HCC Then Return False
        If head(8) <> &HE9 Then Return False
        If head(13) <> &HCC OrElse head(14) <> &HCC OrElse head(15) <> &HCC Then Return False
        Return True
    End Function

    ' Renders the JIT-host label for note text.  Falls out of the two
    ' Result flags rather than being hard-coded so a future third
    ' family (Mono, LuaJIT, custom) drops in cleanly.
    Private Function JitHostNote(r As Result) As String
        If r.TargetIsManaged AndAlso r.TargetIsJitRuntime Then Return "(managed + V8/Chromium host)"
        If r.TargetIsManaged Then Return "(managed target)"
        Return "(V8/Chromium/Node host)"
    End Function

    ' 4 KiB private RWX pages that sit immediately adjacent to (or one
    ' page past) a loaded module's image range are the loader's own
    ' out-of-image RUNTIME_FUNCTION extension blocks — same pattern
    ' the SEH Function Tables view labels via
    ' ClassifyLoaderPdataExtension.  Two pages of tolerance either
    ' side matches what we observed on Win10/11.  A larger region is
    ' never the loader; short-circuit to "no match" so a big private
    ' JIT arena that happens to abut a module doesn't get swept up.
    Private Function ClassifyLoaderPdataExtensionRegion(minAddr As ULong,
                                                        rangeSize As ULong,
                                                        modRanges As List(Of (Base As ULong, [End] As ULong, Name As String))) As String
        If rangeSize = 0UL OrElse rangeSize > &H2000UL Then Return ""
        Const AdjacencyBytes As ULong = &H2000UL
        Dim maxAddr As ULong = minAddr + rangeSize
        For Each m In modRanges
            If minAddr >= m.End AndAlso minAddr - m.End < AdjacencyBytes Then Return m.Name
            If maxAddr <= m.Base AndAlso m.Base - maxAddr < AdjacencyBytes Then Return m.Name
        Next
        Return ""
    End Function

End Module
