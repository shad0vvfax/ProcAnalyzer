Option Strict Off
Option Infer On

Imports System.Runtime.InteropServices
Imports System.Text

' Reads a target process's environment block by walking PEB →
' ProcessParameters → Environment.  Returns the parsed NAME=VALUE pairs
' or an error message.
'
' The Environment pointer sits at a fixed offset inside
' RTL_USER_PROCESS_PARAMETERS (see phnt/ntrtl.h).  Rather than compute
' EnvironmentSize from the offset that appears further down in the
' struct (which is Windows-version-sensitive and requires walking past
' a variable-sized CurrentDirectories array), we scan the environment
' block itself for the terminating double-NUL WCHAR, capped at
' MaxEnvBytes.  This matches Sysinternals Process Explorer's approach
' and works on every Windows version since XP.
'
' WOW64 targets aren't supported yet — the PEB returned by
' NtQueryInformationProcess(ProcessBasicInformation) is the 64-bit PEB,
' and a 32-bit process's real ProcessParameters live in the PEB32
' anchored via ProcessWow64Information.  Callers should detect via
' IsWow64Process and surface an actionable message.
Public Module ProcessEnvironmentReader

    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI
    Private Const PROCESS_VM_READ As UInteger = &H10UI

    ' PROCESSINFOCLASS.ProcessBasicInformation from phnt.
    Private Const ProcessBasicInformation As Integer = 0

    ' RTL_USER_PROCESS_PARAMETERS.Environment offset on x64.  Stable
    ' across every version of Windows since Vista — the struct only
    ' grows past the EnvironmentSize field.
    Private Const RUPP_Environment_x64 As Integer = &H80

    ' PEB.ProcessParameters offset on x64.
    Private Const PEB_ProcessParameters_x64 As Integer = &H20

    ' Hard cap so a corrupt / malicious block doesn't cause us to read
    ' megabytes.  Real environment blocks are single-digit KB even for
    ' the most environment-heavy dev processes.
    Private Const MaxEnvBytes As Integer = 256 * 1024

    <StructLayout(LayoutKind.Sequential)>
    Private Structure PROCESS_BASIC_INFO
        Public ExitStatus As IntPtr
        Public PebBaseAddress As IntPtr
        Public AffinityMask As IntPtr
        Public BasePriority As IntPtr
        Public UniqueProcessId As IntPtr
        Public InheritedFromUniqueProcessId As IntPtr
    End Structure

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function OpenProcess(access As UInteger, inherit As Boolean, pid As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll")>
    Private Function CloseHandle(h As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function ReadProcessMemory(hProc As IntPtr, baseAddr As IntPtr,
                                       buffer As Byte(), size As IntPtr,
                                       ByRef bytesRead As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function IsWow64Process(hProc As IntPtr, ByRef wow64Process As Boolean) As Boolean
    End Function

    <DllImport("ntdll.dll")>
    Private Function NtQueryInformationProcess(hProc As IntPtr,
                                               infoClass As Integer,
                                               ByRef info As PROCESS_BASIC_INFO,
                                               infoLen As Integer,
                                               ByRef returnLen As Integer) As Integer
    End Function

    Public Class EnvironmentEntry
        Public Property Name As String = ""
        Public Property Value As String = ""
    End Class

    Public Class Result
        Public Property Succeeded As Boolean
        Public Property Message As String = ""
        Public Property Entries As New List(Of EnvironmentEntry)
        Public Property IsWow64 As Boolean
        Public Property RawBytes As Integer
    End Class

    Public Function Read(pid As Integer) As Result
        Dim r As New Result
        If pid <= 0 Then
            r.Message = "Invalid PID."
            Return r
        End If

        Dim h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION Or PROCESS_VM_READ,
                            False, CUInt(pid))
        If h = IntPtr.Zero Then
            r.Message = $"OpenProcess Win32 error {Marshal.GetLastWin32Error()}"
            Return r
        End If

        Try
            Dim isWow As Boolean = False
            IsWow64Process(h, isWow)
            r.IsWow64 = isWow

            If isWow Then
                r.Message = "WOW64 (32-bit) targets are not supported in this build."
                Return r
            End If

            Dim pbi As New PROCESS_BASIC_INFO()
            Dim retLen As Integer = 0
            Dim status = NtQueryInformationProcess(h, ProcessBasicInformation, pbi,
                                                   Marshal.SizeOf(Of PROCESS_BASIC_INFO)(), retLen)
            If status < 0 Then
                r.Message = $"NtQueryInformationProcess NTSTATUS 0x{status:X8}"
                Return r
            End If
            If pbi.PebBaseAddress = IntPtr.Zero Then
                r.Message = "Zero PEB base address (protected process?)"
                Return r
            End If

            ' Walk PEB → ProcessParameters → Environment
            Dim rupp As IntPtr = ReadPtr(h, IntPtr.Add(pbi.PebBaseAddress, PEB_ProcessParameters_x64), r)
            If rupp = IntPtr.Zero Then Return r

            Dim envPtr As IntPtr = ReadPtr(h, IntPtr.Add(rupp, RUPP_Environment_x64), r)
            If envPtr = IntPtr.Zero Then Return r

            ' Read up to MaxEnvBytes and scan for double-NUL terminator.
            Dim buf(MaxEnvBytes - 1) As Byte
            Dim bytesRead As IntPtr = IntPtr.Zero
            If Not ReadProcessMemory(h, envPtr, buf, New IntPtr(MaxEnvBytes), bytesRead) Then
                Dim err = Marshal.GetLastWin32Error()
                ' ERROR_PARTIAL_COPY (299) is expected when the environment
                ' block ends before MaxEnvBytes — the block sits at the tail
                ' of an allocation and reads past it fail.  We take whatever
                ' bytes did copy and parse them.
                If err <> 299 OrElse bytesRead.ToInt32() = 0 Then
                    r.Message = $"ReadProcessMemory(Environment) err {err}"
                    Return r
                End If
            End If

            Dim gotBytes = bytesRead.ToInt32()
            r.RawBytes = gotBytes

            ' Find the terminating double-NUL WCHAR.  Environment blocks
            ' are NAME=VALUE\0NAME=VALUE\0…\0\0 in UTF-16.  The scan bails
            ' at MaxEnvBytes-2 to leave room for the check itself.
            Dim end_ As Integer = gotBytes
            For i As Integer = 0 To gotBytes - 4 Step 2
                If buf(i) = 0 AndAlso buf(i + 1) = 0 AndAlso buf(i + 2) = 0 AndAlso buf(i + 3) = 0 Then
                    end_ = i + 2   ' include the last NAME\0 but stop before the terminating NUL
                    Exit For
                End If
            Next

            Dim text = Encoding.Unicode.GetString(buf, 0, end_)
            For Each entry In text.Split(ChrW(0))
                If String.IsNullOrEmpty(entry) Then Continue For
                Dim eqIdx = entry.IndexOf("="c)
                If eqIdx < 0 Then
                    r.Entries.Add(New EnvironmentEntry With {.Name = entry, .Value = ""})
                Else
                    r.Entries.Add(New EnvironmentEntry With {
                        .Name = entry.Substring(0, eqIdx),
                        .Value = entry.Substring(eqIdx + 1)
                    })
                End If
            Next

            r.Succeeded = True
            Return r
        Catch ex As Exception
            r.Message = $"Exception: {ex.Message}"
            Return r
        Finally
            CloseHandle(h)
        End Try
    End Function

    ' Reads a native-sized pointer from the target.  On x64 that's 8
    ' bytes.  Populates result.Message on failure and returns IntPtr.Zero.
    Private Function ReadPtr(h As IntPtr, addr As IntPtr, result As Result) As IntPtr
        Dim buf(7) As Byte
        Dim gotBytes As IntPtr
        If Not ReadProcessMemory(h, addr, buf, New IntPtr(8), gotBytes) OrElse gotBytes.ToInt32() < 8 Then
            result.Message = $"ReadProcessMemory(pointer at 0x{addr.ToInt64():X}) err {Marshal.GetLastWin32Error()}"
            Return IntPtr.Zero
        End If
        Return New IntPtr(BitConverter.ToInt64(buf, 0))
    End Function

End Module
