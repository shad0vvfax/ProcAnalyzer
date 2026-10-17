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

    ' NtQueryDirectoryFile — used to enumerate \Device\NamedPipe\ without
    ' opening each pipe.  NPFS reuses two of the FILE_DIRECTORY_INFORMATION
    ' fields to carry pipe-specific state (Process Hacker uses the same
    ' trick):
    '   EndOfFile.LowPart      = current instance count
    '   AllocationSize.LowPart = maximum instance count (255 = unlimited)
    ' So a single call gets us instance counts even for pipes whose every
    ' instance is already claimed by a listening client — the case where a
    ' plain CreateFile can't attach a query handle.
    <StructLayout(LayoutKind.Sequential)>
    Private Structure IO_STATUS_BLOCK
        Public Status As IntPtr
        Public Information As IntPtr
    End Structure

    ' Directory information class used by NtQueryDirectoryFile.
    Private Const FileDirectoryInformation As Integer = 1

    ' Directory-open dispositions / options for CreateFileW.
    Private Const FILE_LIST_DIRECTORY As UInteger = &H1UI
    Private Const FILE_FLAG_BACKUP_SEMANTICS As UInteger = &H2000000UI

    <DllImport("ntdll.dll", CharSet:=CharSet.Unicode)>
    Private Function NtQueryDirectoryFile(FileHandle As IntPtr,
                                          Event_ As IntPtr,
                                          ApcRoutine As IntPtr,
                                          ApcContext As IntPtr,
                                          ByRef IoStatusBlock As IO_STATUS_BLOCK,
                                          FileInformation As IntPtr,
                                          Length As UInteger,
                                          FileInformationClass As Integer,
                                          ReturnSingleEntry As Boolean,
                                          FileName As IntPtr,
                                          RestartScan As Boolean) As Integer
    End Function

    Private Const STATUS_NO_MORE_FILES As Integer = &H80000006
    Private Const STATUS_SUCCESS As Integer = 0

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

    ' Two-pass enumeration:
    '   1. Walk \Device\NamedPipe\ via NtQueryDirectoryFile — this returns
    '      the full pipe list including current + max instances even for
    '      pipes whose every instance is busy (Chromium mojo, Crashpad,
    '      dotnet-diagnostic, etc.).  Nothing here opens a pipe, so idle
    '      servers stay undisturbed.
    '   2. For each pipe try a query-only CreateFile handle
    '      (FILE_READ_ATTRIBUTES) to fill in owner PID, buffer sizes, and
    '      type flags.  When that fails (usually ERROR_PIPE_BUSY) the row
    '      still carries name + instance counts from step 1, and we
    '      infer the owner PID from well-known naming conventions.
    Public Function EnumerateSystemNamedPipes(Optional debugAction As Action(Of String) = Nothing) As List(Of NamedPipeServerInfo)
        Dim result As New List(Of NamedPipeServerInfo)
        Const PipeRoot As String = "\\.\pipe\"

        ' Cache PID→process name so we don't call Process.GetProcessById for
        ' every pipe (thousands of them on a busy machine).
        Dim pidNameCache As New Dictionary(Of Integer, String)

        ' Step 1: NtQueryDirectoryFile walk.  Populates a Name → (current,
        ' max) map that step 2 uses to fill in what CreateFile couldn't.
        Dim dirInfo = WalkPipeDirectory(debugAction)

        Dim names As IEnumerable(Of String) = Nothing
        Try
            ' Prefer the NtQueryDirectoryFile-derived list when it succeeded
            ' — it matches what step 2 uses as its lookup key.  Fall back to
            ' the framework enumerator for parity with the old behaviour if
            ' step 1 returned nothing (very rare — the NamedPipe device is
            ' always readable).
            If dirInfo IsNot Nothing AndAlso dirInfo.Count > 0 Then
                names = dirInfo.Keys.Select(Function(n) PipeRoot & n)
            Else
                names = Directory.EnumerateFileSystemEntries(PipeRoot)
            End If
        Catch ex As Exception
            AppUtils.DebugLog("PipeAlpc", $"EnumerateSystemNamedPipes: could not list pipe directory: {ex.Message}", debugAction)
            Return result
        End Try

        For Each fullName In names
            Dim shortName As String = fullName
            Dim lastBackslash As Integer = fullName.LastIndexOf("\"c)
            If lastBackslash >= 0 AndAlso lastBackslash < fullName.Length - 1 Then
                shortName = fullName.Substring(lastBackslash + 1)
            End If

            Dim info As New NamedPipeServerInfo With {.Name = shortName}

            ' Seed instance counts from the directory walk before we open
            ' anything.  For a healthy pipe the CreateFile path below
            ' overwrites these with the same values via GetNamedPipeInfo /
            ' GetNamedPipeHandleState; for a busy pipe they're the only
            ' numbers we get.
            Dim dirEntry As (Current As Integer, Max As Integer) = (-1, -1)
            If dirInfo IsNot Nothing AndAlso dirInfo.TryGetValue(shortName, dirEntry) Then
                info.CurrentInstances = dirEntry.Current
                info.MaxInstances = dirEntry.Max
            End If

            Dim hPipe As IntPtr = CreateFileW(fullName,
                                              FILE_READ_ATTRIBUTES,
                                              0UI, IntPtr.Zero,
                                              OPEN_EXISTING,
                                              FILE_ATTRIBUTE_NORMAL,
                                              IntPtr.Zero)
            If hPipe = INVALID_HANDLE_VALUE Then
                Dim gle = Marshal.GetLastWin32Error()
                ' ERROR_PIPE_BUSY (231) = all instances of the pipe are in
                ' use by their listening clients, so CreateFile can't attach
                ' a query handle. This is the normal state for every
                ' Chromium mojo IPC pipe, Crashpad handler pipe, and dotnet
                ' diagnostic pipe — precisely the interesting stuff.  We
                ' still have the instance counts from the directory walk;
                ' recover the owner PID from well-known naming conventions
                ' so the row is still actionable.
                If gle = 231 Then
                    Dim inferredPid = InferOwnerPidFromName(shortName)
                    If inferredPid > 0 Then
                        info.OwnerPid = inferredPid
                        info.OwnerProcess = ResolvePidName(inferredPid, pidNameCache)
                        info.Note = $"busy pipe (all instances in use) — PID inferred from name"
                    Else
                        info.Note = $"busy pipe (all instances in use)"
                    End If
                Else
                    info.Note = $"open failed (err {gle})"
                End If
                result.Add(info)
                Continue For
            End If

            Try
                Dim pid As UInteger = 0
                If GetNamedPipeServerProcessId(hPipe, pid) Then
                    info.OwnerPid = CInt(pid)
                    info.OwnerProcess = ResolvePidName(info.OwnerPid, pidNameCache)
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

    ' Enumerate every entry in \Device\NamedPipe\ via NtQueryDirectoryFile
    ' and return a map of pipe short-name → (current instances, max
    ' instances).  NPFS repurposes two FILE_DIRECTORY_INFORMATION fields
    ' to carry pipe-specific numbers:
    '   EndOfFile.LowPart      → CurrentInstances
    '   AllocationSize.LowPart → MaximumInstances (255 = unlimited)
    ' Returns Nothing on failure (unusual — the caller falls back to the
    ' framework enumerator).
    Private Function WalkPipeDirectory(debugAction As Action(Of String)) _
            As Dictionary(Of String, (Current As Integer, Max As Integer))

        Const PipeRoot As String = "\\.\pipe\"
        Dim hDir As IntPtr = CreateFileW(PipeRoot,
                                          FILE_LIST_DIRECTORY,
                                          FILE_SHARE_READ Or FILE_SHARE_WRITE,
                                          IntPtr.Zero,
                                          OPEN_EXISTING,
                                          FILE_FLAG_BACKUP_SEMANTICS,
                                          IntPtr.Zero)
        If hDir = INVALID_HANDLE_VALUE Then
            AppUtils.DebugLog("PipeAlpc",
                $"WalkPipeDirectory: could not open \\.\pipe\ (err {Marshal.GetLastWin32Error()})",
                debugAction)
            Return Nothing
        End If

        Dim map As New Dictionary(Of String, (Current As Integer, Max As Integer))(StringComparer.Ordinal)

        ' 64 KiB is comfortably above the largest NPFS directory response
        ' (a typical machine has a few hundred pipes; per-entry cost is
        ' ~90 bytes plus the name).  If a batch fills the buffer we loop
        ' with RestartScan=False to fetch the next one.
        Const bufSize As Integer = 65536
        Dim buf As IntPtr = Marshal.AllocHGlobal(bufSize)
        Try
            Dim iosb As IO_STATUS_BLOCK = Nothing
            Dim restart As Boolean = True
            Do
                Dim status = NtQueryDirectoryFile(hDir, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                                                  iosb, buf, CUInt(bufSize),
                                                  FileDirectoryInformation, False, IntPtr.Zero,
                                                  restart)
                restart = False
                If status = STATUS_NO_MORE_FILES Then Exit Do
                If status <> STATUS_SUCCESS Then
                    AppUtils.DebugLog("PipeAlpc",
                        $"WalkPipeDirectory: NtQueryDirectoryFile status 0x{status:X8}", debugAction)
                    Exit Do
                End If

                Dim offset As Integer = 0
                Do
                    Dim entryPtr As IntPtr = IntPtr.Add(buf, offset)
                    Dim nextOff As Integer = Marshal.ReadInt32(entryPtr, 0)      ' NextEntryOffset
                    ' Skip FileIndex (4) + 4 LARGE_INTEGERs (32) = offset 40 to EndOfFile.
                    Dim endOfFileLo As Integer = Marshal.ReadInt32(entryPtr, 40)   ' EndOfFile.LowPart
                    Dim allocSizeLo As Integer = Marshal.ReadInt32(entryPtr, 48)   ' AllocationSize.LowPart
                    Dim nameLen As Integer = Marshal.ReadInt32(entryPtr, 60)       ' FileNameLength (bytes)
                    ' Bound the name read against the slot the kernel claimed
                    ' for this record. nextOff = 0 means "last entry in the
                    ' batch", in which case the slot is everything up to
                    ' bufSize. Clamping defends against a corrupt record
                    ' whose nameLen would otherwise walk past the native
                    ' buffer we allocated.
                    Dim entryEnd As Integer = If(nextOff > 0, offset + nextOff, bufSize)
                    Dim maxNameBytes As Integer = Math.Max(0, entryEnd - offset - 64)
                    If nameLen < 0 OrElse nameLen > maxNameBytes Then nameLen = maxNameBytes
                    Dim nameChars As Integer = nameLen \ 2
                    Dim name As String = If(nameChars > 0,
                                            Marshal.PtrToStringUni(IntPtr.Add(entryPtr, 64), nameChars),
                                            String.Empty)
                    If name.Length > 0 Then
                        map(name) = (endOfFileLo, allocSizeLo)
                    End If

                    If nextOff = 0 Then Exit Do
                    offset += nextOff
                    If offset >= bufSize Then Exit Do
                Loop
            Loop
        Finally
            Marshal.FreeHGlobal(buf)
            CloseHandle(hDir)
        End Try

        Return map
    End Function

    ' Cached PID → process-name lookup, shared between the successful-open
    ' path and the busy-pipe name-inference fallback.
    Private Function ResolvePidName(pid As Integer,
                                     cache As Dictionary(Of Integer, String)) As String
        Dim procName As String = Nothing
        If cache.TryGetValue(pid, procName) Then Return procName
        Try
            Using p = Process.GetProcessById(pid)
                procName = p.ProcessName
            End Using
        Catch
            procName = "(unknown)"
        End Try
        cache(pid) = procName
        Return procName
    End Function

    ' Owner-PID inference from well-known named-pipe conventions.  Every
    ' regex here anchors on the pipe basename, so a pipe called "mojo.…" at
    ' the top level always parses the same way and no substring accidents
    ' fire.  Returns 0 when no pattern matches — the caller stays honest
    ' about "unknown" for those.
    Private ReadOnly _mojoRx As New Regex("^mojo\.(?<pid>\d+)\.\d+\.\d+$", RegexOptions.Compiled)
    Private ReadOnly _crashpadRx As New Regex("^crashpad_(?<pid>\d+)_[A-Z0-9]+$", RegexOptions.Compiled)
    Private ReadOnly _dotnetDiagRx As New Regex("^dotnet-diagnostic-(?<pid>\d+)$", RegexOptions.Compiled)
    Private ReadOnly _pgSignalRx As New Regex("^pgsignal_(?<pid>\d+)$", RegexOptions.Compiled)
    Private ReadOnly _wolfgangRx As New Regex("^WOLFGANG_HELPER_PROC_EXP_(?<pid>\d+)$", RegexOptions.IgnoreCase Or RegexOptions.Compiled)
    Private ReadOnly _shortcutNotifierRx As New Regex("^(?:ShortcutNotifier|FTA|ShellEx)_(?<pid>\d+)$", RegexOptions.Compiled)

    Private Function InferOwnerPidFromName(name As String) As Integer
        If String.IsNullOrEmpty(name) Then Return 0
        For Each rx In {_mojoRx, _crashpadRx, _dotnetDiagRx, _pgSignalRx,
                        _wolfgangRx, _shortcutNotifierRx}
            Dim m As System.Text.RegularExpressions.Match = rx.Match(name)
            If m.Success Then
                Dim pid As Integer
                If Integer.TryParse(m.Groups("pid").Value, pid) AndAlso pid > 0 Then Return pid
            End If
        Next
        Return 0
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
        ' Only meaningful for message-mode pipes: bytes remaining in the
        ' current message beyond what PeekNamedPipe was willing to copy
        ' into our preview buffer.
        Public Property BytesLeftThisMessage As Integer
        Public Property Preview As Byte() = Nothing
    End Class

    Public Function PeekPipe(name As String, maxPreview As Integer) As PipePeekResult
        Dim r As New PipePeekResult
        If maxPreview <= 0 Then maxPreview = 512
        ' NPFS pipe names never contain path separators. Reject them here
        ' rather than concatenating into "\\.\pipe\<name>" — a hypothetical
        ' enumeration bug that returned a name with backslashes would
        ' otherwise compose into an unrelated CreateFileW path.
        If String.IsNullOrEmpty(name) OrElse name.IndexOfAny(New Char() {"\"c, "/"c}) >= 0 Then
            r.Error = "invalid pipe name"
            Return r
        End If
        Dim full As String = "\\.\pipe\" & name

        Dim h As IntPtr = CreateFileW(full, GENERIC_READ,
                                      FILE_SHARE_READ Or FILE_SHARE_WRITE, IntPtr.Zero,
                                      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero)
        If h = INVALID_HANDLE_VALUE Then
            r.Error = $"open failed ({DescribePipeWin32Error(Marshal.GetLastWin32Error())})"
            Return r
        End If

        Dim buf(maxPreview - 1) As Byte
        Dim gc As GCHandle = GCHandle.Alloc(buf, GCHandleType.Pinned)
        Try
            Dim bytesRead As UInteger, avail As UInteger, leftThisMsg As UInteger
            If Not PeekNamedPipe(h, gc.AddrOfPinnedObject(), CUInt(maxPreview),
                                 bytesRead, avail, leftThisMsg) Then
                r.Error = $"PeekNamedPipe failed ({DescribePipeWin32Error(Marshal.GetLastWin32Error())})"
                Return r
            End If
            r.TotalBytesAvailable = CInt(Math.Min(avail, CUInt(Integer.MaxValue)))
            r.BytesLeftThisMessage = CInt(Math.Min(leftThisMsg, CUInt(Integer.MaxValue)))
            Dim n As Integer = CInt(Math.Min(bytesRead, CUInt(maxPreview)))
            Dim outBytes(n - 1) As Byte   ' n = 0 → zero-length array (VB allows UBound = -1)
            Array.Copy(buf, outBytes, n)  ' zero-count copy is a legal no-op
            r.Preview = outBytes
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

    ' Pipe-specific spelling of the common Win32 errors seen when opening or
    ' peeking a pipe. Anything else falls through to the raw code — no need
    ' to duplicate DescribeWin32Error's full table for uses that never see
    ' those codes here.
    Private Function DescribePipeWin32Error(err As Integer) As String
        Select Case err
            Case 2 : Return "ERROR_FILE_NOT_FOUND — pipe server closed since enumeration"
            Case 5 : Return "ERROR_ACCESS_DENIED — DACL denies read to your token; try elevated"
            Case 231 : Return "ERROR_PIPE_BUSY — all pipe instances in use; peek would starve the intended client"
            Case Else : Return $"err {err}"
        End Select
    End Function

End Module
