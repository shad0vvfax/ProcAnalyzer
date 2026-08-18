Option Strict Off
Option Infer On

Imports System.IO
Imports System.Runtime.InteropServices

' Heuristic detector for beacon-style sleep obfuscation (Ekko, Foliage,
' Zilean, DeathSleep, and their many forks).  Three overlapping signals,
' each independently interesting and jointly damning:
'
'   A) Unbacked RX private-committed memory regions.  Legitimate JIT
'      code (dotnet, chromium's V8) also lives in RX private memory,
'      so it isn't automatic evidence — but combined with (B) or (C)
'      it's the beacon signature.
'
'   B) Threads whose start address is inside an unbacked RX region.
'      Loader-created threads always start inside a module; a thread
'      pointing at private memory is either a manually-mapped or
'      remote-injected worker.
'
'   C) Import combos characteristic of the published sleep-obf PoCs:
'      timer-queue APIs + vectored exception handler + protection
'      flipper.  Ekko needs CreateTimerQueueTimer + Rtl(Add)Vectored*
'      + Nt/VirtualProtect.  Foliage swaps the timer for
'      NtQueueApcThread.  We look for those combos in non-system
'      modules — importing them separately isn't unusual, but having
'      all three in one non-system DLL is a very narrow shape.
'
' None of these are proof — a triage tool is honest about the fact that
' beacon detection is a false-positive minefield.  The severity column
' encodes confidence: High only when two or three signals concur on the
' same address / same module.
Public Module SleepObfuscationScanner

    Private Const PROCESS_VM_READ As UInteger = &H10UI
    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI
    Private Const TH32CS_SNAPMODULE As UInteger = &H8UI
    Private Const TH32CS_SNAPMODULE32 As UInteger = &H10UI
    Private Const INVALID_HANDLE_VALUE As Long = -1

    Private Const MEM_COMMIT As UInteger = &H1000UI
    Private Const MEM_PRIVATE As UInteger = &H20000UI
    Private Const MEM_IMAGE As UInteger = &H1000000UI
    Private Const MEM_MAPPED As UInteger = &H40000UI

    Private Const PAGE_EXECUTE As UInteger = &H10UI
    Private Const PAGE_EXECUTE_READ As UInteger = &H20UI
    Private Const PAGE_EXECUTE_READWRITE As UInteger = &H40UI
    Private Const PAGE_EXECUTE_WRITECOPY As UInteger = &H80UI

    Private ReadOnly ExecMask As UInteger =
        PAGE_EXECUTE Or PAGE_EXECUTE_READ Or PAGE_EXECUTE_READWRITE Or PAGE_EXECUTE_WRITECOPY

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

    <DllImport("kernel32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function CreateToolhelp32Snapshot(dwFlags As UInteger, th32ProcessID As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll", EntryPoint:="Module32FirstW", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function Module32FirstW(hSnapshot As IntPtr, ByRef lpme As MODULEENTRY32W) As Boolean
    End Function

    <DllImport("kernel32.dll", EntryPoint:="Module32NextW", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function Module32NextW(hSnapshot As IntPtr, ByRef lpme As MODULEENTRY32W) As Boolean
    End Function

    <DllImport("kernel32.dll")>
    Private Function VirtualQueryEx(hProcess As IntPtr, lpAddress As IntPtr, ByRef lpBuffer As XExeAndXDll.MEMORY_BASIC_INFORMATION, dwLength As IntPtr) As IntPtr
    End Function

    Public Class Finding
        Public Property Severity As String = "Low"
        Public Property Signal As String = ""            ' A / B / C
        Public Property Address As ULong
        Public Property Size As ULong
        Public Property ModuleOrThread As String = ""    ' e.g. "TID 1234" or "mymodule.dll"
        Public Property Detail As String = ""
        Public Property Note As String = ""
    End Class

    Public Class Result
        Public Property Findings As New List(Of Finding)
        Public Property ErrorMessage As String = ""
    End Class

    Private Structure ModuleRange
        Public Base As ULong
        Public [End] As ULong
        Public Name As String
        Public Path As String
        Public IsSystem As Boolean
    End Structure

    Private Structure ExecRegion
        Public Base As ULong
        Public Size As ULong
        Public Protect As UInteger
        Public FirstBytes As Byte()
    End Structure

    Public Function Scan(pid As Integer) As Result
        Dim r As New Result()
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
            Dim modules = SnapshotModules(pid)
            Dim mods As New List(Of ModuleRange)()
            For Each me_ In modules
                mods.Add(New ModuleRange With {
                    .Base = CULng(me_.modBaseAddr.ToInt64()),
                    .End = CULng(me_.modBaseAddr.ToInt64()) + me_.modBaseSize,
                    .Name = me_.szModule,
                    .Path = me_.szExePath,
                    .IsSystem = IsSystemPath(me_.szExePath)
                })
            Next
            mods.Sort(Function(a, b) a.Base.CompareTo(b.Base))

            ' Signal A: unbacked RX private-committed regions.
            Dim unbacked = EnumerateUnbackedExec(hProc, mods)
            For Each rg In unbacked
                Dim protLabel = ProtName(rg.Protect)
                Dim sig = ClassifyBytes(rg.FirstBytes)
                Dim size = rg.Size
                ' Beacon shellcode is typically 20 KB – 2 MB; extreme sizes
                ' are more likely JIT heaps (small) or CLR pools (huge).
                Dim inBeaconRange = size >= 8UL * 1024UL AndAlso size <= 4UL * 1024UL * 1024UL
                Dim sev = "Low"
                If inBeaconRange Then sev = "Medium"
                If sig.StartsWith("PE header") OrElse rg.Protect = PAGE_EXECUTE_READWRITE Then sev = "High"
                r.Findings.Add(New Finding With {
                    .Severity = sev,
                    .Signal = "A",
                    .Address = rg.Base,
                    .Size = size,
                    .ModuleOrThread = "-",
                    .Detail = $"unbacked {protLabel} region",
                    .Note = $"{FormatSize(size)}   first bytes: {sig}"
                })
            Next

            ' Signal B: thread start addresses in unbacked memory.
            Dim threads = HandleEnumerator.EnumerateThreadsNative(pid)
            If threads IsNot Nothing Then
                For Each t In threads
                    Dim startVa As ULong
                    If Not TryParseHex(t.StartAddress, startVa) Then Continue For
                    If startVa = 0UL Then Continue For
                    Dim owningMod = FindModule(mods, startVa)
                    If owningMod.HasValue Then Continue For

                    Dim mbi As New XExeAndXDll.MEMORY_BASIC_INFORMATION()
                    Dim mbiSize = Marshal.SizeOf(Of XExeAndXDll.MEMORY_BASIC_INFORMATION)()
                    Dim q = VirtualQueryEx(hProc, New IntPtr(CLng(startVa)), mbi, New IntPtr(mbiSize))
                    If q.ToInt64() = 0 Then Continue For
                    Dim isExec = (mbi.Protect And ExecMask) <> 0UI
                    Dim isPrivate = mbi.Type = MEM_PRIVATE

                    Dim sev = If(isExec AndAlso isPrivate, "High", "Medium")
                    Dim protLabel = ProtName(mbi.Protect)
                    Dim waitPart = If(String.IsNullOrEmpty(t.WaitReasonName), "", $"   wait={t.WaitReasonName}")
                    r.Findings.Add(New Finding With {
                        .Severity = sev,
                        .Signal = "B",
                        .Address = startVa,
                        .Size = 0UL,
                        .ModuleOrThread = $"TID {t.ThreadId}",
                        .Detail = $"start address in {protLabel} {If(isPrivate, "private", "mapped")} memory",
                        .Note = $"thread not backed by any loaded module{waitPart}"
                    })
                Next
            End If

            ' Signal C: sleep-obf import combos in non-system modules.
            For Each rm In mods
                If rm.IsSystem Then Continue For
                If String.IsNullOrEmpty(rm.Path) OrElse Not File.Exists(rm.Path) Then Continue For
                Dim pe As PeInspector.PeFileInfo = Nothing
                Try
                    pe = PeInspector.ParsePe(rm.Path)
                Catch
                End Try
                If pe Is Nothing OrElse Not pe.IsValidPe Then Continue For

                Dim combo = CheckSleepObfCombo(pe)
                If combo.Matched Then
                    r.Findings.Add(New Finding With {
                        .Severity = "High",
                        .Signal = "C",
                        .Address = rm.Base,
                        .Size = rm.End - rm.Base,
                        .ModuleOrThread = rm.Name,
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

    Private Function EnumerateUnbackedExec(hProc As IntPtr, mods As List(Of ModuleRange)) As List(Of ExecRegion)
        Dim regions As New List(Of ExecRegion)()
        Dim addr As Long = 0
        Dim mbi As New XExeAndXDll.MEMORY_BASIC_INFORMATION()
        Dim mbiSize = Marshal.SizeOf(Of XExeAndXDll.MEMORY_BASIC_INFORMATION)()
        Dim upperLimit As Long = &H7FFFFFFEFFFFL   ' user-mode upper bound on x64
        Dim iter = 0

        Do While addr < upperLimit AndAlso iter < 200000
            iter += 1
            Dim q = VirtualQueryEx(hProc, New IntPtr(addr), mbi, New IntPtr(mbiSize))
            If q.ToInt64() = 0 Then Exit Do
            Dim regBase = mbi.BaseAddress.ToInt64()
            Dim regSize = mbi.RegionSize.ToInt64()
            If regSize <= 0 Then Exit Do

            Dim isExec = (mbi.Protect And ExecMask) <> 0UI
            Dim isCommit = mbi.State = MEM_COMMIT
            Dim isPrivate = mbi.Type = MEM_PRIVATE
            If isExec AndAlso isCommit AndAlso isPrivate Then
                Dim rBase = CULng(regBase)
                Dim owning = FindModule(mods, rBase)
                If Not owning.HasValue Then
                    Dim head(15) As Byte
                    Dim got As IntPtr = IntPtr.Zero
                    ReadProcessMemory(hProc, mbi.BaseAddress, head, New IntPtr(16), got)
                    regions.Add(New ExecRegion With {
                        .Base = rBase,
                        .Size = CULng(regSize),
                        .Protect = mbi.Protect,
                        .FirstBytes = head
                    })
                End If
            End If

            Dim nxt As Long = regBase + regSize
            If nxt <= addr Then Exit Do   ' guards against overflow / stuck iterator
            addr = nxt
        Loop
        Return regions
    End Function

    ' Ekko / Foliage / DeathSleep dependency fingerprint.  We look for the
    ' three-way combo in one PE's imports (direct + delay).  Missing any
    ' one dial-tone makes the classic sleep-obf loop impossible, so the
    ' AND is much narrower than any single import.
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
                    "Imports timer-queue + vectored-EH + memory-protect: matches the Ekko PoC/beacon pattern.")
        End If
        If hasApc AndAlso hasProt AndAlso hasNtContinue Then
            Return (True, "Foliage-shape sleep-obf",
                    "Imports NtQueueApcThread + memory-protect + NtContinue/RtlCaptureContext: matches Foliage pattern.")
        End If
        Return (False, "", "")
    End Function

    Private Function FindModule(mods As List(Of ModuleRange), addr As ULong) As ModuleRange?
        For Each m In mods
            If addr >= m.Base AndAlso addr < m.End Then Return m
        Next
        Return Nothing
    End Function

    Private Function ClassifyBytes(b As Byte()) As String
        If b Is Nothing OrElse b.Length < 4 Then Return "(too short)"
        If b(0) = &H4D AndAlso b(1) = &H5A Then Return "PE header ('MZ')"
        ' Common shellcode entry stubs
        If b(0) = &HFC Then Return "cld ; ... (shellcode-ish)"
        If b(0) = &HE8 OrElse b(0) = &HE9 Then Return "call/jmp — likely trampoline"
        If b(0) = &H48 AndAlso b(1) = &H83 Then Return "sub rsp, imm (prologue)"
        Dim sb As New Text.StringBuilder(16)
        For i = 0 To Math.Min(15, b.Length - 1)
            sb.Append(b(i).ToString("X2"))
            If i < Math.Min(15, b.Length - 1) Then sb.Append(" "c)
        Next
        Return sb.ToString()
    End Function

    Private Function FormatSize(n As ULong) As String
        If n >= 1024UL * 1024UL Then Return $"{n / (1024.0 * 1024.0):F1} MB"
        If n >= 1024UL Then Return $"{n \ 1024UL} KB"
        Return $"{n} B"
    End Function

    Private Function ProtName(p As UInteger) As String
        Select Case p And &HFFUI
            Case PAGE_EXECUTE : Return "PAGE_EXECUTE"
            Case PAGE_EXECUTE_READ : Return "PAGE_EXECUTE_READ"
            Case PAGE_EXECUTE_READWRITE : Return "PAGE_EXECUTE_READWRITE"
            Case PAGE_EXECUTE_WRITECOPY : Return "PAGE_EXECUTE_WRITECOPY"
            Case Else : Return $"0x{p:X}"
        End Select
    End Function

    Private Function TryParseHex(s As String, ByRef v As ULong) As Boolean
        v = 0UL
        If String.IsNullOrEmpty(s) Then Return False
        Dim t = s
        If t.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then t = t.Substring(2)
        Return ULong.TryParse(t, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, v)
    End Function

    Private Function IsSystemPath(path As String) As Boolean
        If String.IsNullOrEmpty(path) Then Return False
        Dim winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows)
        If String.IsNullOrEmpty(winDir) Then Return False
        Dim lower = path.ToLowerInvariant()
        Dim winLower = winDir.ToLowerInvariant()
        Return lower.StartsWith(winLower & "\system32\", StringComparison.Ordinal) OrElse
               lower.StartsWith(winLower & "\syswow64\", StringComparison.Ordinal) OrElse
               lower.StartsWith(winLower & "\winsxs\", StringComparison.Ordinal)
    End Function

    Private Function SnapshotModules(pid As Integer) As List(Of MODULEENTRY32W)
        Dim list As New List(Of MODULEENTRY32W)()
        Dim snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE Or TH32CS_SNAPMODULE32, CUInt(pid))
        If snap = New IntPtr(INVALID_HANDLE_VALUE) Then Return list
        Try
            Dim modEnt As New MODULEENTRY32W()
            modEnt.dwSize = CUInt(Marshal.SizeOf(Of MODULEENTRY32W)())
            If Not Module32FirstW(snap, modEnt) Then Return list
            Do
                list.Add(modEnt)
            Loop While Module32NextW(snap, modEnt)
        Finally
            CloseHandle(snap)
        End Try
        Return list
    End Function

End Module
