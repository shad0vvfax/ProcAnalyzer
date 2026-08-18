Option Strict Off
Option Infer On

Imports System.IO
Imports System.Runtime.InteropServices

' Compares the first 16 bytes of a curated set of AMSI / ETW-TI /
' NtTrace exports against the on-disk image of the same DLL and
' classifies any drift into the well-known bypass shapes:
'
'   ret                                → C3
'   xor eax,eax + ret                  → 33 C0 C3   or   48 31 C0 C3
'   mov eax, imm32 + ret               → B8 ii ii ii ii C3
'   jmp near / short (trampoline)      → E9 xx xx xx xx  |  EB xx
'   anything else                      → generic "Modified"
'
' No relocation fixup is applied because every function on the watch
' list starts with instructions that don't carry HIGHLOW/DIR64 fixups
' at offsets < 16 (verified on 10.0.19041 → 26100).  If a future
' Windows introduces an early fixup we'll get a false positive — cheap
' to filter later.
'
' The scanner *doesn't* require amsi.dll to be loaded — if the process
' hasn't touched AMSI (e.g. a native EXE that never loaded clr/pwsh),
' the AMSI rows come back with status "(not loaded)".  ETW exports live
' in ntdll and are always present.
Public Module AmsiEtwPatchScanner

    Private Const PROCESS_VM_READ As UInteger = &H10UI
    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI
    Private Const TH32CS_SNAPMODULE As UInteger = &H8UI
    Private Const TH32CS_SNAPMODULE32 As UInteger = &H10UI
    Private Const INVALID_HANDLE_VALUE As Long = -1
    Private Const CheckBytes As Integer = 16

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

    Public Class PatchFinding
        Public Property ModuleName As String = ""
        Public Property FunctionName As String = ""
        Public Property VA As ULong
        Public Property Status As String = ""         ' "Clean" | "Modified" | "(not loaded)" | error
        Public Property PatchType As String = ""      ' Classification bucket
        Public Property LiveBytes As String = ""
        Public Property DiskBytes As String = ""
        Public Property IsPatched As Boolean
    End Class

    Public Class Result
        Public Property Findings As New List(Of PatchFinding)
        Public Property ErrorMessage As String = ""
    End Class

    ' (moduleName, exportName).  Order shapes the row order in the grid.
    Private ReadOnly Targets As (Module_ As String, Func As String)() = {
        ("amsi.dll", "AmsiScanBuffer"),
        ("amsi.dll", "AmsiScanString"),
        ("amsi.dll", "AmsiOpenSession"),
        ("amsi.dll", "AmsiInitialize"),
        ("ntdll.dll", "EtwEventWrite"),
        ("ntdll.dll", "EtwEventWriteFull"),
        ("ntdll.dll", "EtwEventWriteEx"),
        ("ntdll.dll", "NtTraceEvent"),
        ("ntdll.dll", "NtTraceControl"),
        ("ntdll.dll", "EtwNotificationRegister")
    }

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
            Dim loaded = SnapshotModules(pid)
            ' Group by module so we only re-parse each PE once.
            Dim byModule = Targets.GroupBy(Function(t) t.Module_, StringComparer.OrdinalIgnoreCase)
            For Each grp In byModule
                Dim modLower = grp.Key.ToLowerInvariant()
                Dim modInfo As MODULEENTRY32W? = Nothing
                For Each m In loaded
                    If String.Equals(m.szModule, grp.Key, StringComparison.OrdinalIgnoreCase) OrElse
                       String.Equals(m.szModule.ToLowerInvariant(), modLower, StringComparison.OrdinalIgnoreCase) Then
                        modInfo = m
                        Exit For
                    End If
                Next

                If Not modInfo.HasValue Then
                    For Each t In grp
                        r.Findings.Add(New PatchFinding With {
                            .ModuleName = t.Module_,
                            .FunctionName = t.Func,
                            .Status = "(not loaded)",
                            .PatchType = "-"
                        })
                    Next
                    Continue For
                End If

                Dim me_ = modInfo.Value
                Dim pe As PeInspector.PeFileInfo = Nothing
                Try
                    If File.Exists(me_.szExePath) Then
                        pe = PeInspector.ParsePe(me_.szExePath)
                    End If
                Catch
                    pe = Nothing
                End Try

                If pe Is Nothing OrElse Not pe.IsValidPe OrElse pe.ExportDirectory Is Nothing Then
                    For Each t In grp
                        r.Findings.Add(New PatchFinding With {
                            .ModuleName = t.Module_,
                            .FunctionName = t.Func,
                            .Status = "(cannot parse on-disk PE)",
                            .PatchType = "-"
                        })
                    Next
                    Continue For
                End If

                For Each t In grp
                    r.Findings.Add(CheckOne(hProc, me_, pe, t.Func))
                Next
            Next

            Return r
        Finally
            CloseHandle(hProc)
        End Try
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

    Private Function CheckOne(hProc As IntPtr, me_ As MODULEENTRY32W, pe As PeInspector.PeFileInfo, funcName As String) As PatchFinding
        Dim f As New PatchFinding With {
            .ModuleName = me_.szModule,
            .FunctionName = funcName
        }

        Dim exp = pe.ExportDirectory.Functions.FirstOrDefault(
            Function(x) Not x.IsForwarder AndAlso
                        Not String.IsNullOrEmpty(x.Name) AndAlso
                        String.Equals(x.Name, funcName, StringComparison.Ordinal))
        If exp Is Nothing Then
            f.Status = "(export missing)"
            f.PatchType = "-"
            Return f
        End If

        Dim va As ULong = CULng(me_.modBaseAddr.ToInt64()) + exp.FunctionRva
        f.VA = va

        Dim diskOff = pe.RvaToOffset(exp.FunctionRva)
        If diskOff < 0 OrElse diskOff + CheckBytes > pe.FileBytes.Length Then
            f.Status = "(disk RVA out of range)"
            f.PatchType = "-"
            Return f
        End If
        Dim diskBytes(CheckBytes - 1) As Byte
        Buffer.BlockCopy(pe.FileBytes, diskOff, diskBytes, 0, CheckBytes)

        Dim liveBytes(CheckBytes - 1) As Byte
        Dim got As IntPtr = IntPtr.Zero
        If Not ReadProcessMemory(hProc, New IntPtr(CLng(va)), liveBytes, New IntPtr(CheckBytes), got) OrElse got.ToInt32() < CheckBytes Then
            f.Status = $"(RPM failed, err {Marshal.GetLastWin32Error()})"
            f.PatchType = "-"
            Return f
        End If

        f.LiveBytes = ToHex(liveBytes)
        f.DiskBytes = ToHex(diskBytes)

        Dim differs As Boolean = False
        For i = 0 To CheckBytes - 1
            If liveBytes(i) <> diskBytes(i) Then
                differs = True
                Exit For
            End If
        Next
        If Not differs Then
            f.Status = "Clean"
            f.PatchType = "-"
            Return f
        End If

        f.IsPatched = True
        f.Status = "Modified"
        f.PatchType = Classify(liveBytes)
        Return f
    End Function

    Private Function Classify(b As Byte()) As String
        If b Is Nothing OrElse b.Length = 0 Then Return "Modified"
        ' ret
        If b(0) = &HC3 Then Return "ret (return without effect)"
        ' xor eax,eax ; ret     (33 C0 C3)
        If b.Length >= 3 AndAlso b(0) = &H33 AndAlso b(1) = &HC0 AndAlso b(2) = &HC3 Then _
            Return "xor eax,eax ; ret (returns 0)"
        ' xor rax,rax ; ret     (48 31 C0 C3)
        If b.Length >= 4 AndAlso b(0) = &H48 AndAlso b(1) = &H31 AndAlso b(2) = &HC0 AndAlso b(3) = &HC3 Then _
            Return "xor rax,rax ; ret (returns 0)"
        ' mov eax, imm32 ; ret  (B8 ii ii ii ii C3)
        If b.Length >= 6 AndAlso b(0) = &HB8 AndAlso b(5) = &HC3 Then
            Dim imm = BitConverter.ToUInt32(b, 1)
            Return $"mov eax, 0x{imm:X} ; ret"
        End If
        ' jmp rel32
        If b(0) = &HE9 Then Return "jmp rel32 (trampoline hook)"
        ' short jmp
        If b(0) = &HEB Then Return "jmp short (trampoline hook)"
        ' push imm / ret (return-target shellcode redirect)
        If b.Length >= 6 AndAlso b(0) = &H68 AndAlso b(5) = &HC3 Then _
            Return "push imm32 ; ret (redirected)"
        ' mov rax, imm64 ; jmp rax   (48 B8 ... FF E0)
        If b.Length >= 12 AndAlso b(0) = &H48 AndAlso b(1) = &HB8 AndAlso b(10) = &HFF AndAlso b(11) = &HE0 Then _
            Return "mov rax,imm64 ; jmp rax"
        Return "Modified (unknown pattern)"
    End Function

    Private Function ToHex(b As Byte()) As String
        Dim sb As New Text.StringBuilder(b.Length * 3)
        For i = 0 To b.Length - 1
            sb.Append(b(i).ToString("X2"))
            If i < b.Length - 1 Then sb.Append(" "c)
        Next
        Return sb.ToString()
    End Function

End Module
