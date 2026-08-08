Option Strict Off
Option Infer On

Imports System.Runtime.InteropServices
Imports System.Text

' Reads the security / containment properties of a target process that
' Task Manager / Process Explorer surface: PPL type + signer, job
' membership, UWP package identity, and Windows-critical flag.  All of
' this is queryable with PROCESS_QUERY_LIMITED_INFORMATION so it works
' against protected processes we couldn't OpenProcess for read/write.
'
' Detailed job limits (memory / CPU rate / active-process caps) are not
' surfaced here — QueryInformationJobObject needs a handle to the job
' object itself, and anonymous jobs (which is what AssignProcessToJobObject
' creates for most processes) can't be re-opened from a process handle.
' We report Yes/No membership and leave limit inspection to a caller
' running inside the same job.
Public Module ProcessSecurityInfo

    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI

    ' PROCESSINFOCLASS values (from phnt/ntpsapi.h)
    Private Const ProcessProtectionInformation As Integer = 61
    Private Const ProcessBreakOnTermination As Integer = 29

    ' ERROR_INSUFFICIENT_BUFFER — GetPackageFullName's expected first
    ' response when the process is packaged and our buffer is undersized.
    Private Const APPMODEL_ERROR_NO_PACKAGE As Integer = 15700

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function OpenProcess(access As UInteger, inherit As Boolean, pid As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll")>
    Private Function CloseHandle(h As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function IsProcessInJob(hProcess As IntPtr,
                                    hJob As IntPtr,
                                    ByRef result As Boolean) As Boolean
    End Function

    ' Returns the package full name for a packaged (UWP / MSIX) process.
    ' packageFullNameLength is in/out: characters INCLUDING the null.
    ' Returns ERROR_SUCCESS (0) on success, APPMODEL_ERROR_NO_PACKAGE
    ' (15700) for non-packaged processes.
    <DllImport("kernel32.dll", SetLastError:=False, CharSet:=CharSet.Unicode)>
    Private Function GetPackageFullName(hProcess As IntPtr,
                                        ByRef packageFullNameLength As UInteger,
                                        packageFullName As StringBuilder) As Integer
    End Function

    <DllImport("kernel32.dll", SetLastError:=False, CharSet:=CharSet.Unicode)>
    Private Function GetPackageFamilyName(hProcess As IntPtr,
                                          ByRef packageFamilyNameLength As UInteger,
                                          packageFamilyName As StringBuilder) As Integer
    End Function

    <DllImport("kernel32.dll", SetLastError:=False, CharSet:=CharSet.Unicode)>
    Private Function GetApplicationUserModelId(hProcess As IntPtr,
                                               ByRef applicationUserModelIdLength As UInteger,
                                               applicationUserModelId As StringBuilder) As Integer
    End Function

    <DllImport("ntdll.dll")>
    Private Function NtQueryInformationProcess(hProc As IntPtr,
                                               infoClass As Integer,
                                               info As IntPtr,
                                               infoLen As Integer,
                                               ByRef returnLen As Integer) As Integer
    End Function

    Public Class SecurityInfoResult
        Public Property Succeeded As Boolean
        Public Property Message As String = ""

        ' PPL — populated when the kernel returned PS_PROTECTION.  Type
        ' 0 = None; anything else means the process is protected (PPL
        ' variants).  SignerName is empty when Type is None.
        Public Property ProtectionTypeName As String = "None"
        Public Property ProtectionSignerName As String = ""
        Public Property ProtectionAudit As Boolean

        ' Job / critical-flag membership.  IsInJob does NOT tell us
        ' anything about the specific limits — see module comment.
        Public Property IsInJob As Boolean
        Public Property IsCritical As Boolean

        ' UWP / MSIX packaging.  Empty string = not packaged, not an
        ' error.  AppUserModelId is set for packaged processes but also
        ' by non-packaged apps that register one explicitly via
        ' SetCurrentProcessExplicitAppUserModelID.
        Public Property PackageFullName As String = ""
        Public Property PackageFamilyName As String = ""
        Public Property AppUserModelId As String = ""
    End Class

    Public Function Query(pid As Integer) As SecurityInfoResult
        Dim r As New SecurityInfoResult
        If pid <= 0 Then
            r.Message = "Invalid PID."
            Return r
        End If

        Dim h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If h = IntPtr.Zero Then
            r.Message = $"OpenProcess Win32 error {Marshal.GetLastWin32Error()}"
            Return r
        End If

        Try
            ' Protection info — one-byte PS_PROTECTION struct in a
            ' four-byte aligned buffer.  Absent (returns
            ' STATUS_INVALID_INFO_CLASS) on Windows < 8.1; treat as
            ' "None" in that case.
            Dim protBuf = Marshal.AllocHGlobal(4)
            Try
                For i = 0 To 3
                    Marshal.WriteByte(protBuf, i, 0)
                Next
                Dim retLen As Integer = 0
                Dim status = NtQueryInformationProcess(h, ProcessProtectionInformation,
                                                       protBuf, 4, retLen)
                If status >= 0 Then
                    Dim raw = Marshal.ReadByte(protBuf, 0)
                    Dim ptype = raw And &H7
                    Dim audit = (raw And &H8) <> 0
                    Dim signer = (CInt(raw) >> 4) And &HF
                    r.ProtectionTypeName = ProtectionTypeName(ptype)
                    r.ProtectionSignerName = ProtectionSignerName(signer)
                    r.ProtectionAudit = audit
                End If
            Finally
                Marshal.FreeHGlobal(protBuf)
            End Try

            ' Critical-process flag (BreakOnTermination): raising Nt-
            ' TerminateProcess against one bugchecks the machine.  csrss,
            ' wininit, smss, lsass, services all carry this bit.
            Dim critBuf = Marshal.AllocHGlobal(4)
            Try
                Marshal.WriteInt32(critBuf, 0, 0)
                Dim retLen As Integer = 0
                Dim status = NtQueryInformationProcess(h, ProcessBreakOnTermination,
                                                       critBuf, 4, retLen)
                If status >= 0 Then
                    r.IsCritical = (Marshal.ReadInt32(critBuf, 0) <> 0)
                End If
            Finally
                Marshal.FreeHGlobal(critBuf)
            End Try

            Dim inJob As Boolean = False
            IsProcessInJob(h, IntPtr.Zero, inJob)
            r.IsInJob = inJob

            r.PackageFullName = QueryFullName(h)
            r.PackageFamilyName = QueryFamilyName(h)
            r.AppUserModelId = QueryAppUserModelId(h)

            r.Succeeded = True
            Return r
        Finally
            CloseHandle(h)
        End Try
    End Function

    ' The three GetPackage* / GetApp* wrappers duplicate the same
    ' probe-and-retry shape rather than share it — VB won't let us
    ' construct a Func delegate around a ByRef-taking DllImport method,
    ' and marshalling the length as IntPtr would fight the API contract
    ' (which is `UINT32*`, sensitive to size).
    Private Function QueryFullName(h As IntPtr) As String
        Dim len As UInteger = 256UI
        Dim sb As New StringBuilder(CInt(len))
        Dim rc = GetPackageFullName(h, len, sb)
        If rc = 122 Then
            sb = New StringBuilder(CInt(len))
            rc = GetPackageFullName(h, len, sb)
        End If
        If rc = 0 Then Return sb.ToString()
        Return ""
    End Function

    Private Function QueryFamilyName(h As IntPtr) As String
        Dim len As UInteger = 256UI
        Dim sb As New StringBuilder(CInt(len))
        Dim rc = GetPackageFamilyName(h, len, sb)
        If rc = 122 Then
            sb = New StringBuilder(CInt(len))
            rc = GetPackageFamilyName(h, len, sb)
        End If
        If rc = 0 Then Return sb.ToString()
        Return ""
    End Function

    Private Function QueryAppUserModelId(h As IntPtr) As String
        Dim len As UInteger = 256UI
        Dim sb As New StringBuilder(CInt(len))
        Dim rc = GetApplicationUserModelId(h, len, sb)
        If rc = 122 Then
            sb = New StringBuilder(CInt(len))
            rc = GetApplicationUserModelId(h, len, sb)
        End If
        If rc = 0 Then Return sb.ToString()
        Return ""
    End Function

    Private Function ProtectionTypeName(t As Integer) As String
        Select Case t
            Case 0 : Return "None"
            Case 1 : Return "Protected Light (PPL)"
            Case 2 : Return "Protected"
            Case Else : Return $"Unknown ({t})"
        End Select
    End Function

    ' ─────────────────────────────────────────────────────────────────────────
    ' Sandbox / containment label — the short string Task Manager surfaces in
    ' its "Isolated" column.  Precedence AppContainer > Restricted > integrity
    ' level; Medium IL (default) returns empty string so the column stays
    ' un-noisy for the 99% of processes that are just normal user apps.
    ' ─────────────────────────────────────────────────────────────────────────

    Private Const TOKEN_QUERY As UInteger = &H8
    Private Const TokenIntegrityLevel As Integer = 25
    Private Const TokenHasRestrictions As Integer = 40
    Private Const TokenIsAppContainer As Integer = 29
    Private Const TokenIsLessPrivilegedAppContainer As Integer = 42

    Private Const SECURITY_MANDATORY_UNTRUSTED_RID As UInteger = 0UI
    Private Const SECURITY_MANDATORY_LOW_RID As UInteger = &H1000UI
    Private Const SECURITY_MANDATORY_MEDIUM_RID As UInteger = &H2000UI
    Private Const SECURITY_MANDATORY_HIGH_RID As UInteger = &H3000UI
    Private Const SECURITY_MANDATORY_SYSTEM_RID As UInteger = &H4000UI

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Function OpenProcessToken(processHandle As IntPtr, desiredAccess As UInteger,
                                       ByRef tokenHandle As IntPtr) As Boolean
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Function GetTokenInformation(tokenHandle As IntPtr, tokenInformationClass As Integer,
                                          tokenInformation As IntPtr, tokenInformationLength As UInteger,
                                          ByRef returnLength As UInteger) As Boolean
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Function GetSidSubAuthority(pSid As IntPtr, nSubAuthority As UInteger) As IntPtr
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Function GetSidSubAuthorityCount(pSid As IntPtr) As IntPtr
    End Function

    Public Function GetSandboxLabel(pid As Integer) As String
        If pid <= 0 Then Return ""
        Dim h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If h = IntPtr.Zero Then Return ""
        Try
            Dim hToken As IntPtr = IntPtr.Zero
            If Not OpenProcessToken(h, TOKEN_QUERY, hToken) Then Return ""
            Try
                ' AppContainer wins over everything — an AC process is also
                ' technically at Low IL, but "AppContainer" is the more
                ' informative label.  LPAC (Less-Privileged AppContainer,
                ' used by Chromium renderers) is a stricter subvariant.
                If QueryTokenBool(hToken, TokenIsAppContainer) Then
                    If QueryTokenBool(hToken, TokenIsLessPrivilegedAppContainer) Then Return "AppContainer (LPAC)"
                    Return "AppContainer"
                End If

                If QueryTokenBool(hToken, TokenHasRestrictions) Then Return "Restricted"

                Select Case QueryIntegrityLevelRid(hToken)
                    Case SECURITY_MANDATORY_UNTRUSTED_RID : Return "Untrusted IL"
                    Case SECURITY_MANDATORY_LOW_RID : Return "Low IL"
                    Case SECURITY_MANDATORY_HIGH_RID : Return "High IL"
                    Case SECURITY_MANDATORY_SYSTEM_RID : Return "System"
                    Case Else : Return ""
                End Select
            Finally
                CloseHandle(hToken)
            End Try
        Finally
            CloseHandle(h)
        End Try
    End Function

    Private Function QueryTokenBool(hToken As IntPtr, infoClass As Integer) As Boolean
        Dim buf = Marshal.AllocHGlobal(4)
        Try
            Marshal.WriteInt32(buf, 0, 0)
            Dim retLen As UInteger = 0
            If Not GetTokenInformation(hToken, infoClass, buf, 4UI, retLen) Then Return False
            Return Marshal.ReadInt32(buf, 0) <> 0
        Finally
            Marshal.FreeHGlobal(buf)
        End Try
    End Function

    Private Function QueryIntegrityLevelRid(hToken As IntPtr) As UInteger
        Dim retLen As UInteger = 0
        GetTokenInformation(hToken, TokenIntegrityLevel, IntPtr.Zero, 0UI, retLen)
        If retLen = 0 Then Return SECURITY_MANDATORY_MEDIUM_RID
        Dim buf = Marshal.AllocHGlobal(CInt(retLen))
        Try
            If Not GetTokenInformation(hToken, TokenIntegrityLevel, buf, retLen, retLen) Then
                Return SECURITY_MANDATORY_MEDIUM_RID
            End If
            ' TOKEN_MANDATORY_LABEL = { SID_AND_ATTRIBUTES Label } — SID
            ' pointer sits at offset 0.  The integrity RID is the last
            ' sub-authority of that SID.
            Dim pSid = Marshal.ReadIntPtr(buf, 0)
            If pSid = IntPtr.Zero Then Return SECURITY_MANDATORY_MEDIUM_RID
            Dim countPtr = GetSidSubAuthorityCount(pSid)
            If countPtr = IntPtr.Zero Then Return SECURITY_MANDATORY_MEDIUM_RID
            Dim count = Marshal.ReadByte(countPtr)
            If count = 0 Then Return SECURITY_MANDATORY_MEDIUM_RID
            Dim ridPtr = GetSidSubAuthority(pSid, CUInt(count - 1))
            If ridPtr = IntPtr.Zero Then Return SECURITY_MANDATORY_MEDIUM_RID
            Return CUInt(Marshal.ReadInt32(ridPtr))
        Finally
            Marshal.FreeHGlobal(buf)
        End Try
    End Function

    Private Function ProtectionSignerName(s As Integer) As String
        Select Case s
            Case 0 : Return ""
            Case 1 : Return "Authenticode"
            Case 2 : Return "CodeGen"
            Case 3 : Return "Antimalware"
            Case 4 : Return "Lsa"
            Case 5 : Return "Windows"
            Case 6 : Return "WinTcb"
            Case 7 : Return "WinSystem"
            Case 8 : Return "App"
            Case Else : Return $"Unknown ({s})"
        End Select
    End Function

End Module
