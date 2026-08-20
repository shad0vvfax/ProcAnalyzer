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

            ' ── Regions ─────────────────────────────────────────────────
            Dim regions = SuspiciousMemoryEngine.EnumerateExecRegions(pid, hProc)
            Dim unbackedIndex As New Dictionary(Of ULong, SuspiciousMemoryEngine.RegionInfo)()   ' base → info

            For Each rg In regions
                If Not rg.IsPrivate OrElse rg.IsBackedByModule Then Continue For
                r.RegionsScanned += 1

                Dim signals = SuspiciousMemoryEngine.Classify(rg.HeadBytes)
                Dim protLabel = SuspiciousMemoryEngine.ProtName(rg.Protect)
                Dim head = SuspiciousMemoryEngine.HeadHex(rg.HeadBytes, 16)
                Dim sizeLabel = SuspiciousMemoryEngine.SizeLabel(rg.Size)

                ' Preserve the region info for the later thread-start
                ' correlation pass — dedupes with what's already been
                ' emitted so we don't double-count.
                unbackedIndex(rg.BaseAddress) = rg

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
                    Dim sev = If(r.TargetIsManaged, "Low", "High")
                    Dim note = $"{sizeLabel}   first bytes: {head}"
                    If r.TargetIsManaged Then note &= "   (managed target — likely JIT stub)"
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
                    Dim sev = If(r.TargetIsManaged, "Low", "Medium")
                    Dim note = $"{sizeLabel}   first bytes: {head}"
                    If r.TargetIsManaged Then note &= "   (managed target — likely JIT stub)"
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
                    Dim sev = If(r.TargetIsManaged, "Low", "Medium")
                    Dim note = $"{sizeLabel}   first bytes: {head}"
                    If r.TargetIsManaged Then note &= "   (managed target — could be JIT heap)"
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
                    r.Findings.Add(New Finding With {
                        .Severity = "High",
                        .SignalName = "ImportCombo",
                        .Address = CULng(m.BaseAddress.ToInt64()),
                        .Size = m.Size,
                        .Protect = "-",
                        .ModuleOrThread = m.Name,
                        .Detail = combo.Family,
                        .Note = combo.Explanation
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

End Module
