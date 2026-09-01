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
' This helper tries Toolhelp first (fast, name/path is right there),
' falls back to psapi EnumProcessModulesEx (works on the targets
' Toolhelp refuses), and produces a single flat list of module records.
' Every scanner that needs "iterate the loaded modules and open their
' on-disk PE" now goes through here.
Public Module ProcessModuleSnapshot

    Public Class ModuleRecord
        Public Property BaseAddress As IntPtr
        Public Property Size As UInteger
        Public Property Name As String = ""
        Public Property FullPath As String = ""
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

    ' Two-shape entry point: callers that already hold a process handle
    ' should pass it in (skips a redundant OpenProcess); everyone else
    ' passes IntPtr.Zero and we open + close one for the psapi path.
    ' Toolhelp never uses the handle, so it always runs regardless.
    Public Function Enumerate(pid As Integer, Optional hProc As IntPtr = Nothing) As List(Of ModuleRecord)
        Dim result As New List(Of ModuleRecord)()
        If pid <= 0 Then Return result

        If TryToolhelp(pid, result) AndAlso result.Count > 0 Then Return result

        Dim ownHandle As Boolean = False
        If hProc = IntPtr.Zero Then
            hProc = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
            If hProc = IntPtr.Zero Then Return result
            ownHandle = True
        End If
        Try
            TryPsapi(hProc, result)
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

    ' Same shape as IsManagedProcess but for the OTHER family of JIT
    ' runtimes we see in the wild: V8 (Chromium / Electron / Node.js /
    ' Node-based desktop apps like VS Code, Discord, Slack, etc.).
    ' These emit huge amounts of anonymous RX/RWX memory the same way
    ' the CLR does — every "unbacked private RWX" row on a V8 target
    ' is JIT noise unless positively classified otherwise.
    '
    ' Detection markers:
    '   * Any `.node` file (Node.js native addon — pulls V8/libuv in).
    '   * Any libv8*.dll / v8*.dll (V8 standalone or as an embed).
    '   * Chromium content shell / CEF / Electron main.
    '   * Node.js standalone (`node.exe` main image or libnode.dll).
    Public Function IsJitRuntimeProcess(modules As IEnumerable(Of ModuleRecord)) As Boolean
        If modules Is Nothing Then Return False
        For Each m In modules
            Dim n = If(m.Name, "").ToLowerInvariant()
            Select Case n
                Case "node.exe", "libnode.dll",
                     "v8.dll", "v8_libbase.dll", "v8_libplatform.dll", "libv8.dll",
                     "libcef.dll", "electron.dll", "chrome_elf.dll", "chrome.dll"
                    Return True
            End Select
            ' Any Node.js native addon.  These bring V8's JIT along
            ' whether or not node.exe / libnode.dll is the main image
            ' (Discord voice bundles them inside a plain Electron host).
            If n.EndsWith(".node", StringComparison.Ordinal) Then Return True
        Next
        Return False
    End Function

End Module
