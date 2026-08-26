Option Strict On
Option Infer On

Imports System.IO
Imports System.Linq
Imports System.Runtime.InteropServices
Imports System.Security.AccessControl
Imports System.Security.Principal
Imports System.Text
Imports System.Text.RegularExpressions
Imports System.Threading.Tasks

' System-wide named pipe server enumeration.
'
' Walks "\\.\pipe\" (the Win32 alias for the NamedPipe device directory) via
' System.IO.Directory, then queries each pipe for owner PID and instance
' stats using GetNamedPipeServerProcessId / GetNamedPipeInfo /
' GetNamedPipeHandleState.  Opens each pipe with FILE_READ_ATTRIBUTES only —
' same access Process Hacker uses — which does not disturb a listening
' server the way opening the pipe with GENERIC_READ would.
'
' Per-process pipe/ALPC listing lives in ShowProcHandles already (pipe
' handles come back as ObjectType="File" with "\Device\NamedPipe\..." names,
' ALPC as ObjectType="ALPC Port"), so there is no per-process entry point
' here.
Public Module PipeAlpcEnumerator

    ' ─────────────────────────────────────────────────────────────────────
    ' P/Invoke
    ' ─────────────────────────────────────────────────────────────────────
    Private Const FILE_READ_ATTRIBUTES As UInteger = &H80UI
    Private Const OPEN_EXISTING As UInteger = 3UI
    Private Const FILE_ATTRIBUTE_NORMAL As UInteger = &H80UI
    ' IntPtr isn't a compile-time constant type in VB, so this must be ReadOnly.
    Private ReadOnly INVALID_HANDLE_VALUE As IntPtr = New IntPtr(-1)
    Private Const ERROR_SUCCESS As Integer = 0

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Function CreateFileW(lpFileName As String,
                                 dwDesiredAccess As UInteger,
                                 dwShareMode As UInteger,
                                 lpSecurityAttributes As IntPtr,
                                 dwCreationDisposition As UInteger,
                                 dwFlagsAndAttributes As UInteger,
                                 hTemplateFile As IntPtr) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function GetNamedPipeServerProcessId(hPipe As IntPtr, ByRef pid As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function GetNamedPipeInfo(hPipe As IntPtr,
                                      ByRef flags As UInteger,
                                      ByRef outBufSize As UInteger,
                                      ByRef inBufSize As UInteger,
                                      ByRef maxInstances As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function GetNamedPipeHandleStateW(hPipe As IntPtr,
                                              ByRef state As UInteger,
                                              ByRef curInstances As UInteger,
                                              ByRef maxCollectionCount As IntPtr,
                                              ByRef collectDataTimeout As IntPtr,
                                              userName As IntPtr,
                                              nMaxUserNameSize As UInteger) As Boolean
    End Function

    ' PIPE_UNLIMITED_INSTANCES sentinel used by named pipe APIs.
    Private Const PIPE_UNLIMITED_INSTANCES As UInteger = 255UI

    ' GetNamedPipeInfo lpFlags: message vs byte-stream data type.  (The
    ' server/client-end bit in the same field only reflects the query handle
    ' we open — always the client end — so it is not surfaced.)
    Private Const PIPE_TYPE_MESSAGE As UInteger = &H4UI

    ' Access rights / share modes used by the security and peek probes.
    Private Const READ_CONTROL As UInteger = &H20000UI
    Private Const GENERIC_READ As UInteger = &H80000000UI
    Private Const FILE_SHARE_READ As UInteger = &H1UI
    Private Const FILE_SHARE_WRITE As UInteger = &H2UI

    ' GetSecurityInfo object type + SECURITY_INFORMATION bits.
    Private Const SE_KERNEL_OBJECT As Integer = 6
    Private Const OWNER_SECURITY_INFORMATION As Integer = 1
    Private Const GROUP_SECURITY_INFORMATION As Integer = 2
    Private Const DACL_SECURITY_INFORMATION As Integer = 4

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function PeekNamedPipe(hNamedPipe As IntPtr,
                                   lpBuffer As IntPtr,
                                   nBufferSize As UInteger,
                                   ByRef lpBytesRead As UInteger,
                                   ByRef lpTotalBytesAvail As UInteger,
                                   ByRef lpBytesLeftThisMessage As UInteger) As Boolean
    End Function

    ' Returns a Win32 error code (0 = ERROR_SUCCESS); on success ppSecurityDescriptor
    ' points at a single LocalAlloc'd self-relative SD that the caller must LocalFree.
    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Function GetSecurityInfo(handle As IntPtr,
                                     objectType As Integer,
                                     securityInfo As Integer,
                                     ByRef ppsidOwner As IntPtr,
                                     ByRef ppsidGroup As IntPtr,
                                     ByRef ppDacl As IntPtr,
                                     ByRef ppSacl As IntPtr,
                                     ByRef ppSecurityDescriptor As IntPtr) As Integer
    End Function

    <DllImport("advapi32.dll")>
    Private Function GetSecurityDescriptorLength(pSecurityDescriptor As IntPtr) As UInteger
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Public result type
    ' ─────────────────────────────────────────────────────────────────────
    Public Class NamedPipeServerInfo
        Public Property Name As String = String.Empty        ' pipe name, without the \\.\pipe\ prefix
        Public Property OwnerPid As Integer = 0              ' 0 = unknown
        Public Property OwnerProcess As String = String.Empty
        Public Property CurrentInstances As Integer = -1     ' -1 = unknown
        Public Property MaxInstances As Integer = -1         ' -1 = unknown, 255 => "unlimited"
        Public Property InBufferSize As Integer = -1
        Public Property OutBufferSize As Integer = -1
        Public Property Note As String = String.Empty        ' e.g. "access denied" when we could not query
        Public Property RawInfoFlags As Integer = -1         ' GetNamedPipeInfo lpFlags; -1 = not queried
    End Class

    ' Directory.EnumerateFileSystemEntries("\\.\pipe\") is Microsoft's
    ' documented Win32 alias for the NamedPipe device directory — the same
    ' listing Process Hacker's "Named Pipes" tab shows.  For each pipe we
    ' open a query-only handle (FILE_READ_ATTRIBUTES) to read owner PID
    ' and buffer info; that access mode does not perform a client
    ' connect, so an idle server is not disturbed.
    Public Function EnumerateSystemNamedPipes(Optional debugAction As Action(Of String) = Nothing) As List(Of NamedPipeServerInfo)
        Dim result As New List(Of NamedPipeServerInfo)
        Const PipeRoot As String = "\\.\pipe\"

        Dim names As IEnumerable(Of String) = Nothing
        Try
            names = Directory.EnumerateFileSystemEntries(PipeRoot)
        Catch ex As Exception
            AppUtils.DebugLog("PipeAlpc", $"EnumerateSystemNamedPipes: could not list pipe directory: {ex.Message}", debugAction)
            Return result
        End Try

        ' Cache PID→process name so we don't call Process.GetProcessById for
        ' every pipe (thousands of them on a busy machine).
        Dim pidNameCache As New Dictionary(Of Integer, String)

        For Each fullName In names
            Dim shortName As String = fullName
            Dim lastBackslash As Integer = fullName.LastIndexOf("\"c)
            If lastBackslash >= 0 AndAlso lastBackslash < fullName.Length - 1 Then
                shortName = fullName.Substring(lastBackslash + 1)
            End If

            Dim info As New NamedPipeServerInfo With {.Name = shortName}

            Dim hPipe As IntPtr = CreateFileW(fullName,
                                              FILE_READ_ATTRIBUTES,
                                              0UI, IntPtr.Zero,
                                              OPEN_EXISTING,
                                              FILE_ATTRIBUTE_NORMAL,
                                              IntPtr.Zero)
            If hPipe = INVALID_HANDLE_VALUE Then
                info.Note = $"open failed (err {Marshal.GetLastWin32Error()})"
                result.Add(info)
                Continue For
            End If

            Try
                Dim pid As UInteger = 0
                If GetNamedPipeServerProcessId(hPipe, pid) Then
                    info.OwnerPid = CInt(pid)
                    Dim procName As String = Nothing
                    If Not pidNameCache.TryGetValue(info.OwnerPid, procName) Then
                        Try
                            Using p = Process.GetProcessById(info.OwnerPid)
                                procName = p.ProcessName
                            End Using
                        Catch
                            procName = "(unknown)"
                        End Try
                        pidNameCache(info.OwnerPid) = procName
                    End If
                    info.OwnerProcess = procName
                End If

                Dim flags As UInteger, outBufSz As UInteger, inBufSz As UInteger, maxInst As UInteger
                If GetNamedPipeInfo(hPipe, flags, outBufSz, inBufSz, maxInst) Then
                    info.MaxInstances = CInt(maxInst)
                    info.InBufferSize = CInt(inBufSz)
                    info.OutBufferSize = CInt(outBufSz)
                    info.RawInfoFlags = CInt(flags)
                End If

                Dim state As UInteger, curInst As UInteger
                Dim dummy1 As IntPtr, dummy2 As IntPtr
                If GetNamedPipeHandleStateW(hPipe, state, curInst,
                                            dummy1, dummy2,
                                            IntPtr.Zero, 0UI) Then
                    info.CurrentInstances = CInt(curInst)
                End If
            Finally
                CloseHandle(hPipe)
            End Try

            result.Add(info)
        Next

        Return result
    End Function

    ' Convenience: "unlimited" as a nicer display than 255.
    Public Function FormatMaxInstances(v As Integer) As String
        If v < 0 Then Return "?"
        If CUInt(v) = PIPE_UNLIMITED_INSTANCES Then Return "unlimited"
        Return v.ToString()
    End Function

    ' Message vs byte-stream is the one GetNamedPipeInfo flag that describes
    ' the pipe itself (both ends share it), so it is surfaced as a grid column
    ' rather than a per-row popup.  "?" when the flags could not be read.
    Public Function PipeDataTypeLabel(rawInfoFlags As Integer) As String
        If rawInfoFlags < 0 Then Return "?"
        Return If((CUInt(rawInfoFlags) And PIPE_TYPE_MESSAGE) <> 0, "Message", "Byte")
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Suspicious pipe-name classifier.
    '
    ' Deliberately a curated list of high-confidence offensive-tool defaults,
    ' NOT a broad "looks random / GUID-shaped" heuristic: the live \\.\pipe\
    ' directory is full of legitimately GUID-named RPC and WinRT pipes, so a
    ' loose rule would bury real hits under false positives.  A hit is an
    ' indicator worth a closer look, not proof; absence of a hit proves
    ' nothing.
    ' ─────────────────────────────────────────────────────────────────────
    Private Structure PipeIoc
        Public Rx As Regex
        Public Reason As String
    End Structure

    Private ReadOnly _suspiciousPipes As PipeIoc() = {
        New PipeIoc With {.Rx = New Regex("^msagent_[0-9a-f]{2}$", RegexOptions.IgnoreCase Or RegexOptions.Compiled),
                          .Reason = "Cobalt Strike SMB beacon (default 'msagent_##')"},
        New PipeIoc With {.Rx = New Regex("^status_[0-9]{1,3}$", RegexOptions.IgnoreCase Or RegexOptions.Compiled),
                          .Reason = "Cobalt Strike named-pipe stager (default 'status_##')"},
        New PipeIoc With {.Rx = New Regex("^postex(_ssh)?_[0-9a-f]{4}$", RegexOptions.IgnoreCase Or RegexOptions.Compiled),
                          .Reason = "Cobalt Strike post-exploitation pipe (default 'postex_####')"},
        New PipeIoc With {.Rx = New Regex("^MSSE-[0-9]+-server$", RegexOptions.IgnoreCase Or RegexOptions.Compiled),
                          .Reason = "Cobalt Strike default pipe ('MSSE-#-server')"},
        New PipeIoc With {.Rx = New Regex("^gruntsvc", RegexOptions.IgnoreCase Or RegexOptions.Compiled),
                          .Reason = "Covenant Grunt default pipe"},
        New PipeIoc With {.Rx = New Regex("^PSEXESVC(-.*)?$", RegexOptions.IgnoreCase Or RegexOptions.Compiled),
                          .Reason = "PsExec service pipe (remote exec / lateral movement)"},
        New PipeIoc With {.Rx = New Regex("^paexec", RegexOptions.IgnoreCase Or RegexOptions.Compiled),
                          .Reason = "PAExec service pipe (remote exec / lateral movement)"},
        New PipeIoc With {.Rx = New Regex("^(csexecsvc|remcom_communicaton)", RegexOptions.IgnoreCase Or RegexOptions.Compiled),
                          .Reason = "CSExec / RemCom service pipe (remote exec / lateral movement)"}
    }

    ' Returns a short reason string when the name matches a known indicator,
    ' otherwise an empty string.
    Public Function ClassifySuspiciousPipe(name As String) As String
        If String.IsNullOrEmpty(name) Then Return ""
        For Each ioc In _suspiciousPipes
            If ioc.Rx.IsMatch(name) Then Return ioc.Reason
        Next
        Return ""
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Pipe DACL / owner — the standout for the malware-analysis angle.  A
    ' NULL DACL, or an Everyone/Anonymous allow ACE, on a pipe owned by a
    ' user-mode process is a classic weak-IPC / privesc red flag.
    ' ─────────────────────────────────────────────────────────────────────
    Public Class NamedPipeAce
        Public Property Allowed As Boolean
        Public Property Account As String = ""
        Public Property Sid As String = ""
        Public Property Mask As Integer
        Public Property Rights As String = ""
    End Class

    Public Class NamedPipeSecurityInfo
        Public Property Success As Boolean
        Public Property [Error] As String = ""
        Public Property Owner As String = ""
        Public Property Group As String = ""
        Public Property IsNullDacl As Boolean       ' no DACL present => everyone full control
        Public Property WorldAccess As Boolean      ' allow ACE for Everyone (S-1-1-0)
        Public Property AnonymousAccess As Boolean  ' allow ACE for Anonymous (S-1-5-7)
        Public Property Aces As New List(Of NamedPipeAce)
    End Class

    Public Function QueryPipeSecurity(name As String) As NamedPipeSecurityInfo
        Dim r As New NamedPipeSecurityInfo
        Dim full As String = "\\.\pipe\" & name

        Dim h As IntPtr = CreateFileW(full, READ_CONTROL, 0UI, IntPtr.Zero,
                                      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero)
        If h = INVALID_HANDLE_VALUE Then
            r.Error = $"open failed (err {Marshal.GetLastWin32Error()})"
            Return r
        End If

        Dim pSd As IntPtr = IntPtr.Zero
        Try
            Dim pOwner, pGroup, pDacl, pSacl As IntPtr
            Dim rc = GetSecurityInfo(h, SE_KERNEL_OBJECT,
                                     OWNER_SECURITY_INFORMATION Or GROUP_SECURITY_INFORMATION Or DACL_SECURITY_INFORMATION,
                                     pOwner, pGroup, pDacl, pSacl, pSd)
            If rc <> ERROR_SUCCESS Then
                r.Error = $"GetSecurityInfo failed (err {rc})"
                Return r
            End If

            Dim sdLen As Integer = CInt(GetSecurityDescriptorLength(pSd))
            Dim sdBytes(sdLen - 1) As Byte
            Marshal.Copy(pSd, sdBytes, 0, sdLen)
            Dim rsd As New RawSecurityDescriptor(sdBytes, 0)

            r.Owner = TranslateSid(rsd.Owner)
            r.Group = TranslateSid(rsd.Group)

            Dim daclPresent As Boolean = (rsd.ControlFlags And ControlFlags.DiscretionaryAclPresent) <> ControlFlags.None
            If Not daclPresent OrElse rsd.DiscretionaryAcl Is Nothing Then
                ' A NULL DACL is not the same as an empty one: it grants
                ' everyone full control.  An empty (present, zero-ACE) DACL
                ' denies everyone.
                r.IsNullDacl = True
            Else
                For Each ace As GenericAce In rsd.DiscretionaryAcl
                    Dim ca = TryCast(ace, CommonAce)
                    If ca Is Nothing Then Continue For
                    Dim allowed As Boolean = (ca.AceType = AceType.AccessAllowed)
                    Dim sidVal As String = ca.SecurityIdentifier.Value
                    r.Aces.Add(New NamedPipeAce With {
                        .Allowed = allowed,
                        .Account = TranslateSid(ca.SecurityIdentifier),
                        .Sid = sidVal,
                        .Mask = ca.AccessMask,
                        .Rights = DecodePipeAccessMask(ca.AccessMask)})
                    If allowed Then
                        If sidVal = "S-1-1-0" Then r.WorldAccess = True
                        If sidVal = "S-1-5-7" Then r.AnonymousAccess = True
                    End If
                Next
            End If

            r.Success = True
            Return r
        Catch ex As Exception
            r.Error = ex.Message
            Return r
        Finally
            If pSd <> IntPtr.Zero Then LocalFree(pSd)
            CloseHandle(h)
        End Try
    End Function

    Private Function TranslateSid(sid As SecurityIdentifier) As String
        If sid Is Nothing Then Return "(none)"
        Try
            Return CType(sid.Translate(GetType(NTAccount)), NTAccount).Value
        Catch
            Return sid.Value
        End Try
    End Function

    ' File/pipe access-mask bits, decoded to the handful that matter for a
    ' pipe.  Falls back to the raw hex when nothing named is set.
    Private Function DecodePipeAccessMask(mask As Integer) As String
        Dim u = CUInt(mask)
        Dim parts As New List(Of String)
        If (u And &H10000000UI) <> 0 Then parts.Add("GENERIC_ALL")
        If (u And &H80000000UI) <> 0 Then parts.Add("GENERIC_READ")
        If (u And &H40000000UI) <> 0 Then parts.Add("GENERIC_WRITE")
        If (u And &H1UI) <> 0 Then parts.Add("READ_DATA")
        If (u And &H2UI) <> 0 Then parts.Add("WRITE_DATA")
        If (u And &H4UI) <> 0 Then parts.Add("CREATE_INSTANCE")
        If (u And &H80UI) <> 0 Then parts.Add("READ_ATTRS")
        If (u And &H100UI) <> 0 Then parts.Add("WRITE_ATTRS")
        If (u And &H10000UI) <> 0 Then parts.Add("DELETE")
        If (u And &H40000UI) <> 0 Then parts.Add("WRITE_DAC")
        If (u And &H80000UI) <> 0 Then parts.Add("WRITE_OWNER")
        If parts.Count = 0 Then Return $"0x{u:X8}"
        Return String.Join(", ", parts)
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Peek — the one intrusive probe.  Unlike enumeration (which opens with
    ' FILE_READ_ATTRIBUTES only, disturbing nothing), this opens a real
    ' client handle with GENERIC_READ: it consumes a pipe instance and the
    ' server can observe the connection.  Callers must gate it behind an
    ' explicit confirmation.  PeekNamedPipe previews buffered data without
    ' removing it from the pipe.
    ' ─────────────────────────────────────────────────────────────────────
    Public Class PipePeekResult
        Public Property Success As Boolean
        Public Property [Error] As String = ""
        Public Property TotalBytesAvailable As Integer
        Public Property Preview As Byte() = Nothing
    End Class

    Public Function PeekPipe(name As String, maxPreview As Integer) As PipePeekResult
        Dim r As New PipePeekResult
        If maxPreview <= 0 Then maxPreview = 512
        Dim full As String = "\\.\pipe\" & name

        Dim h As IntPtr = CreateFileW(full, GENERIC_READ,
                                      FILE_SHARE_READ Or FILE_SHARE_WRITE, IntPtr.Zero,
                                      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero)
        If h = INVALID_HANDLE_VALUE Then
            r.Error = $"open failed (err {Marshal.GetLastWin32Error()})"
            Return r
        End If

        Dim buf(maxPreview - 1) As Byte
        Dim gc As GCHandle = GCHandle.Alloc(buf, GCHandleType.Pinned)
        Try
            Dim bytesRead As UInteger, avail As UInteger, leftThisMsg As UInteger
            If Not PeekNamedPipe(h, gc.AddrOfPinnedObject(), CUInt(maxPreview),
                                 bytesRead, avail, leftThisMsg) Then
                r.Error = $"PeekNamedPipe failed (err {Marshal.GetLastWin32Error()})"
                Return r
            End If
            r.TotalBytesAvailable = CInt(avail)
            Dim n As Integer = CInt(Math.Min(bytesRead, CUInt(maxPreview)))
            Dim outBytes(Math.Max(n - 1, -1)) As Byte
            If n > 0 Then Array.Copy(buf, outBytes, n)
            r.Preview = If(n > 0, outBytes, Array.Empty(Of Byte)())
            r.Success = True
            Return r
        Catch ex As Exception
            r.Error = ex.Message
            Return r
        Finally
            gc.Free()
            CloseHandle(h)
        End Try
    End Function

End Module
