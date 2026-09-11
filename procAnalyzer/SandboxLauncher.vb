Option Strict Off
Option Infer On

Imports System.Runtime.InteropServices
Imports System.Text

' Launches a child process under one of several Windows sandboxing regimes.
'
'   None          — plain CreateProcess.
'   LowIntegrity  — Low IL token (S-1-16-4096).  Blocks writes to any object
'                   at Medium IL or above; roughly what Chromium renderers
'                   used pre-AppContainer.
'   Untrusted     — Untrusted IL token (S-1-16-0).  Strictest IL; even more
'                   things break, use for read-only analysis targets.
'   Restricted    — CreateRestrictedToken with DISABLE_MAX_PRIVILEGE +
'                   deny-only Administrators SID + RESTRICTED_CODE
'                   restricting SID, then dropped to Low IL.  Approximates
'                   the classic Chromium NaCl / GPU sandbox token.
'   AppContainer  — Fresh AppContainer profile with zero capabilities.
'                   No filesystem/registry access outside the profile's
'                   private root, no network.  Strongest available from
'                   user-mode without a VM.
'
' Optional Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE guarantees
' the child dies when ProcAnalyzer exits (we hold the job handle for the
' remainder of the session — closing it terminates the whole tree).
Public NotInheritable Class SandboxLauncher

    Private Sub New()
    End Sub

    Public Enum SandboxLevel
        None = 0
        LowIntegrity = 1
        Untrusted = 2
        Restricted = 3
        AppContainer = 4
    End Enum

    ' Well-known AppContainer capability SIDs (S-1-15-3-N).  Each grants
    ' the LowBox token access to a specific class of user data or network
    ' surface that would otherwise be blocked by the AC's default zero-
    ' capability sandbox.  Only meaningful when Level = AppContainer.
    <Flags>
    Public Enum AcCapabilities
        None = 0
        InternetClient = 1
        InternetClientServer = 2
        PrivateNetworkClientServer = 4
        PicturesLibrary = 8
        VideosLibrary = 16
        MusicLibrary = 32
        DocumentsLibrary = 64
        RemovableStorage = 128
    End Enum

    Public NotInheritable Class LaunchOptions
        Public Property Level As SandboxLevel = SandboxLevel.None
        ' KillOnClose keeps the child bound to ProcAnalyzer's lifetime via a
        ' JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE job.  Costs one HANDLE per launch.
        Public Property KillOnClose As Boolean = False
        ' 0 = unlimited.  Set to 1 to prevent the target spawning helpers.
        Public Property MaxProcesses As UInteger = 0
        ' Only applied at AppContainer level.  Ignored otherwise.
        Public Property Capabilities As AcCapabilities = AcCapabilities.None
    End Class

    Public NotInheritable Class LaunchResult
        Public Property Pid As Integer
        Public Property Message As String = ""
        Public ReadOnly Property Success As Boolean
            Get
                Return Pid > 0
            End Get
        End Property
    End Class

    ' Per-launch ownership record used to prune handles as soon as the
    ' sandboxed child exits — a RegisterWaitForSingleObject callback
    ' fires on process termination and closes both the process handle
    ' and the job handle (which, with KILL_ON_JOB_CLOSE, also releases
    ' the last reference that was keeping the job kernel object alive).
    ' Held live in _jobBindings so the GC doesn't collect the pinned
    ' delegate context out from under a pending wait callback.
    Private NotInheritable Class JobBinding
        Public JobHandle As IntPtr
        Public ProcessHandle As IntPtr
        Public WaitHandle As IntPtr
        Public GcPin As GCHandle
    End Class
    Private Shared ReadOnly _jobBindings As New List(Of JobBinding)
    ' Delegate instance is field-scoped so the GC can't collect it while
    ' the OS still has a live wait registered pointing at its thunk.
    Private Shared ReadOnly _waitCallback As WaitOrTimerCallback = AddressOf OnProcessExited

    Public Shared Function Launch(exePath As String, args As String, options As LaunchOptions) As LaunchResult
        Dim r As New LaunchResult()
        If options Is Nothing Then options = New LaunchOptions()
        If String.IsNullOrWhiteSpace(exePath) Then
            r.Message = "Empty executable path."
            Return r
        End If
        If Not IO.File.Exists(exePath) Then
            r.Message = $"Executable not found: {exePath}"
            Return r
        End If

        Dim workDir = IO.Path.GetDirectoryName(exePath)
        Dim cmdLine = BuildCommandLine(exePath, args)

        Try
            Select Case options.Level
                Case SandboxLevel.None
                    LaunchPlain(exePath, cmdLine, workDir, options, r)
                Case SandboxLevel.LowIntegrity
                    LaunchWithLoweredIL(exePath, cmdLine, workDir, options, r, IntegritySidLow, restricted:=False)
                Case SandboxLevel.Untrusted
                    LaunchWithLoweredIL(exePath, cmdLine, workDir, options, r, IntegritySidUntrusted, restricted:=False)
                Case SandboxLevel.Restricted
                    LaunchWithLoweredIL(exePath, cmdLine, workDir, options, r, IntegritySidLow, restricted:=True)
                Case SandboxLevel.AppContainer
                    LaunchInAppContainer(exePath, cmdLine, workDir, options, r)
            End Select
        Catch ex As Exception
            r.Pid = 0
            r.Message = $"{ex.GetType().Name}: {ex.Message}"
        End Try
        Return r
    End Function

    ' CreateProcess needs a modifiable command line buffer.  Quote the exe
    ' path so paths with spaces are not misparsed (CreateProcess's own
    ' longest-prefix disambiguation is fine but unnecessary when we know
    ' the boundary).
    Private Shared Function BuildCommandLine(exePath As String, args As String) As String
        Dim quoted = """" & exePath & """"
        If String.IsNullOrEmpty(args) Then Return quoted
        Return quoted & " " & args
    End Function

    ' ── Level: None ──────────────────────────────────────────────────────────

    Private Shared Sub LaunchPlain(exePath As String, cmdLine As String, workDir As String,
                             options As LaunchOptions, r As LaunchResult)
        Dim si As New STARTUPINFOW()
        si.cb = CUInt(Marshal.SizeOf(GetType(STARTUPINFOW)))
        Dim pi As PROCESS_INFORMATION = Nothing

        Dim flags As UInteger = If(options.KillOnClose OrElse options.MaxProcesses > 0,
                                   CREATE_SUSPENDED, 0UI)
        Dim cmdBuf As New StringBuilder(cmdLine)
        If Not CreateProcessW(exePath, cmdBuf, IntPtr.Zero, IntPtr.Zero, False,
                              flags, IntPtr.Zero, workDir, si, pi) Then
            r.Message = $"CreateProcess failed (err {Marshal.GetLastWin32Error()})"
            Return
        End If

        AttachJobAndFinish(pi, options, flags, r)
    End Sub

    ' ── Levels: LowIntegrity / Untrusted / Restricted ────────────────────────

    Private Shared Sub LaunchWithLoweredIL(exePath As String, cmdLine As String, workDir As String,
                                     options As LaunchOptions, r As LaunchResult,
                                     integritySid As String, restricted As Boolean)
        Dim hCurrent As IntPtr = IntPtr.Zero
        Dim hDup As IntPtr = IntPtr.Zero
        Dim hRestricted As IntPtr = IntPtr.Zero
        Try
            If Not OpenProcessToken(GetCurrentProcess(),
                                    TOKEN_DUPLICATE Or TOKEN_ADJUST_DEFAULT Or
                                    TOKEN_QUERY Or TOKEN_ASSIGN_PRIMARY, hCurrent) Then
                r.Message = $"OpenProcessToken failed (err {Marshal.GetLastWin32Error()})"
                Return
            End If

            If Not DuplicateTokenEx(hCurrent, MAXIMUM_ALLOWED, IntPtr.Zero,
                                    SecurityImpersonation, TokenPrimary, hDup) Then
                r.Message = $"DuplicateTokenEx failed (err {Marshal.GetLastWin32Error()})"
                Return
            End If

            Dim tokenToUse = hDup

            If restricted Then
                ' Strip all privileges except SeChangeNotifyPrivilege (the
                ' one privilege you can't cleanly run a Win32 process
                ' without — it gates directory traversal notifications).
                ' Deny BUILTIN\Administrators so admin group membership
                ' can't grant access even if the file ACL permits it.
                ' Restricting SIDs: a restricted token does a SECOND access
                ' check using only these SIDs, and access requires both
                ' checks to pass.  RESTRICTED_CODE alone is what Chromium
                ' uses for its most locked-down sandboxes but almost no
                ' files ACL for it, so the target can't even open its own
                ' image — hence adding BUILTIN\Users and Authenticated
                ' Users, which most user-readable files grant.  Matches
                ' Chromium's GPU-process restriction level.
                Dim denySids() As SID_AND_ATTRIBUTES = BuildDenyOnlySidList(BuiltinAdministratorsSid)
                Dim restrictSids() As SID_AND_ATTRIBUTES = BuildRestrictingSidList(
                    RestrictedCodeSid, BuiltinUsersSid, AuthenticatedUsersSid)
                If Not TryCreateRestrictedToken(hDup, denySids, restrictSids, hRestricted, r) Then Return
                tokenToUse = hRestricted
            End If

            If Not SetTokenIntegrityLevel(tokenToUse, integritySid, r) Then Return

            ' CreateProcessAsUserW is the fast path — works when the token
            ' is derived from the caller's own token (as ours is).  If the
            ' caller lacks SeAssignPrimaryTokenPrivilege we fall back to
            ' CreateProcessWithTokenW (needs only SeImpersonatePrivilege,
            ' which admins get by default).
            Dim si As New STARTUPINFOW()
            si.cb = CUInt(Marshal.SizeOf(GetType(STARTUPINFOW)))
            Dim pi As PROCESS_INFORMATION = Nothing

            Dim flags As UInteger = If(options.KillOnClose OrElse options.MaxProcesses > 0,
                                       CREATE_SUSPENDED, 0UI)
            ' Restricted tokens often can't traverse the target's parent
            ' directory (RESTRICTED_CODE is not on the folder's ACL), which
            ' surfaces as CreateProcessAsUserW err 267 (ERROR_DIRECTORY).
            ' Passing NULL makes the child inherit ProcAnalyzer's CWD
            ' instead — that path is already validated against the
            ' caller's token, not the child's.
            Dim effectiveWorkDir As String = If(restricted, Nothing, workDir)

            Dim cmdBuf As New StringBuilder(cmdLine)
            Dim ok = CreateProcessAsUserW(tokenToUse, exePath, cmdBuf, IntPtr.Zero, IntPtr.Zero,
                                          False, flags, IntPtr.Zero, effectiveWorkDir, si, pi)
            Dim err = Marshal.GetLastWin32Error()
            If Not ok Then
                cmdBuf = New StringBuilder(cmdLine)
                ok = CreateProcessWithTokenW(tokenToUse, 0, exePath, cmdBuf, flags,
                                             IntPtr.Zero, effectiveWorkDir, si, pi)
                err = Marshal.GetLastWin32Error()
                If Not ok Then
                    r.Message = $"CreateProcessAsUser/WithToken failed (err {err})"
                    Return
                End If
            End If

            AttachJobAndFinish(pi, options, flags, r)
        Finally
            If hRestricted <> IntPtr.Zero Then CloseHandle(hRestricted)
            If hDup <> IntPtr.Zero Then CloseHandle(hDup)
            If hCurrent <> IntPtr.Zero Then CloseHandle(hCurrent)
        End Try
    End Sub

    Private Shared Function TryCreateRestrictedToken(hSource As IntPtr,
                                              denySids() As SID_AND_ATTRIBUTES,
                                              restrictSids() As SID_AND_ATTRIBUTES,
                                              ByRef hOut As IntPtr,
                                              r As LaunchResult) As Boolean
        Dim pDeny As IntPtr = MarshalSidArray(denySids)
        Dim pRestrict As IntPtr = MarshalSidArray(restrictSids)
        Try
            If Not CreateRestrictedToken(hSource, DISABLE_MAX_PRIVILEGE,
                                         CUInt(denySids.Length), pDeny,
                                         0, IntPtr.Zero,
                                         CUInt(restrictSids.Length), pRestrict,
                                         hOut) Then
                r.Message = $"CreateRestrictedToken failed (err {Marshal.GetLastWin32Error()})"
                Return False
            End If
            Return True
        Finally
            If pDeny <> IntPtr.Zero Then Marshal.FreeHGlobal(pDeny)
            If pRestrict <> IntPtr.Zero Then Marshal.FreeHGlobal(pRestrict)
            For Each s In denySids
                If s.Sid <> IntPtr.Zero Then LocalFree(s.Sid)
            Next
            For Each s In restrictSids
                If s.Sid <> IntPtr.Zero Then LocalFree(s.Sid)
            Next
        End Try
    End Function

    Private Shared Function SetTokenIntegrityLevel(hToken As IntPtr, integritySidStr As String, r As LaunchResult) As Boolean
        Dim pSid As IntPtr = IntPtr.Zero
        If Not ConvertStringSidToSidW(integritySidStr, pSid) Then
            r.Message = $"ConvertStringSidToSid({integritySidStr}) failed (err {Marshal.GetLastWin32Error()})"
            Return False
        End If
        Try
            Dim tml As New TOKEN_MANDATORY_LABEL()
            tml.Label.Sid = pSid
            tml.Label.Attributes = SE_GROUP_INTEGRITY
            Dim size = CUInt(Marshal.SizeOf(GetType(TOKEN_MANDATORY_LABEL))) + GetLengthSid(pSid)
            Dim pTml = Marshal.AllocHGlobal(CInt(size))
            Try
                Marshal.StructureToPtr(tml, pTml, False)
                If Not SetTokenInformation(hToken, TokenIntegrityLevel, pTml, size) Then
                    r.Message = $"SetTokenInformation(IntegrityLevel) failed (err {Marshal.GetLastWin32Error()})"
                    Return False
                End If
                Return True
            Finally
                Marshal.FreeHGlobal(pTml)
            End Try
        Finally
            LocalFree(pSid)
        End Try
    End Function

    Private Shared Function BuildDenyOnlySidList(ParamArray sidStrings() As String) As SID_AND_ATTRIBUTES()
        Dim list As New List(Of SID_AND_ATTRIBUTES)
        For Each s In sidStrings
            Dim pSid As IntPtr = IntPtr.Zero
            If ConvertStringSidToSidW(s, pSid) Then
                list.Add(New SID_AND_ATTRIBUTES With {.Sid = pSid, .Attributes = SE_GROUP_USE_FOR_DENY_ONLY})
            End If
        Next
        Return list.ToArray()
    End Function

    Private Shared Function BuildRestrictingSidList(ParamArray sidStrings() As String) As SID_AND_ATTRIBUTES()
        Dim list As New List(Of SID_AND_ATTRIBUTES)
        For Each s In sidStrings
            Dim pSid As IntPtr = IntPtr.Zero
            If ConvertStringSidToSidW(s, pSid) Then
                list.Add(New SID_AND_ATTRIBUTES With {.Sid = pSid, .Attributes = 0})
            End If
        Next
        Return list.ToArray()
    End Function

    Private Shared Function MarshalSidArray(arr() As SID_AND_ATTRIBUTES) As IntPtr
        If arr Is Nothing OrElse arr.Length = 0 Then Return IntPtr.Zero
        Dim sz = Marshal.SizeOf(GetType(SID_AND_ATTRIBUTES))
        Dim p = Marshal.AllocHGlobal(sz * arr.Length)
        For i = 0 To arr.Length - 1
            Marshal.StructureToPtr(arr(i), IntPtr.Add(p, i * sz), False)
        Next
        Return p
    End Function

    ' ── Level: AppContainer ─────────────────────────────────────────────────

    ' Persistent-per-machine profile name — Windows caches these under
    ' HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\
    ' CurrentVersion\AppContainer\Mappings\<sid>.  Re-launching reuses the
    ' same profile so the AppContainer's private data survives sessions.
    Private Const AppContainerProfileName As String = "ProcAnalyzer.Sandbox.v1"

    Private Shared Sub LaunchInAppContainer(exePath As String, cmdLine As String, workDir As String,
                                      options As LaunchOptions, r As LaunchResult)
        Dim pAcSid As IntPtr = IntPtr.Zero
        Dim capSids As SID_AND_ATTRIBUTES() = Nothing
        Dim pCapArray As IntPtr = IntPtr.Zero
        Dim pCaps As IntPtr = IntPtr.Zero
        Dim pAttrList As IntPtr = IntPtr.Zero
        Dim attrListInitialized As Boolean = False
        Try
            Dim hr = CreateAppContainerProfile(AppContainerProfileName,
                                                AppContainerProfileName,
                                                "ProcAnalyzer sandbox target",
                                                IntPtr.Zero, 0, pAcSid)
            ' 0x800700B7 = HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS) — expected
            ' after the first launch; DeriveAppContainerSidFromAppContainerName
            ' then returns the existing SID.
            If hr < 0 Then
                If (hr And &HFFFF) = 183 Then ' ERROR_ALREADY_EXISTS
                    hr = DeriveAppContainerSidFromAppContainerName(AppContainerProfileName, pAcSid)
                End If
                If hr < 0 Then
                    r.Message = $"CreateAppContainerProfile failed (hr 0x{hr:X8})"
                    Return
                End If
            End If

            ' Translate the AcCapabilities flag set into an array of
            ' SID_AND_ATTRIBUTES pointing at well-known capability SIDs.
            ' Each SID is allocated by ConvertStringSidToSid and must be
            ' released with LocalFree once CreateProcess has consumed
            ' the SECURITY_CAPABILITIES pointer.
            capSids = BuildCapabilitySids(options.Capabilities)
            pCapArray = MarshalSidArray(capSids)

            Dim caps As New SECURITY_CAPABILITIES()
            caps.AppContainerSid = pAcSid
            caps.Capabilities = pCapArray
            caps.CapabilityCount = CUInt(capSids.Length)
            caps.Reserved = 0

            pCaps = Marshal.AllocHGlobal(Marshal.SizeOf(caps))
            Marshal.StructureToPtr(caps, pCaps, False)

            Dim attrListSize As IntPtr = IntPtr.Zero
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, attrListSize)
            pAttrList = Marshal.AllocHGlobal(attrListSize.ToInt32())

            If Not InitializeProcThreadAttributeList(pAttrList, 1, 0, attrListSize) Then
                r.Message = $"InitializeProcThreadAttributeList failed (err {Marshal.GetLastWin32Error()})"
                Return
            End If
            attrListInitialized = True

            If Not UpdateProcThreadAttribute(pAttrList, 0,
                                             PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                                             pCaps, New IntPtr(Marshal.SizeOf(caps)),
                                             IntPtr.Zero, IntPtr.Zero) Then
                r.Message = $"UpdateProcThreadAttribute failed (err {Marshal.GetLastWin32Error()})"
                Return
            End If

            Dim siex As New STARTUPINFOEXW()
            siex.StartupInfo.cb = CUInt(Marshal.SizeOf(GetType(STARTUPINFOEXW)))
            siex.lpAttributeList = pAttrList
            Dim pi As PROCESS_INFORMATION = Nothing

            Dim flags As UInteger = EXTENDED_STARTUPINFO_PRESENT
            If options.KillOnClose OrElse options.MaxProcesses > 0 Then flags = flags Or CREATE_SUSPENDED

            Dim cmdBuf As New StringBuilder(cmdLine)
            If Not CreateProcessW(exePath, cmdBuf, IntPtr.Zero, IntPtr.Zero, False,
                                   flags, IntPtr.Zero, workDir, siex, pi) Then
                Dim err = Marshal.GetLastWin32Error()
                Dim hint As String = ""
                Select Case err
                    Case 5   ' ERROR_ACCESS_DENIED
                        hint = " — grant ALL APPLICATION PACKAGES read/execute on the exe folder."
                    Case 740 ' ERROR_ELEVATION_REQUIRED
                        hint = " — target requires elevation; incompatible with AppContainer."
                    Case 623 ' seen with binaries whose manifest requests admin-only execution
                        hint = " — target's manifest is likely incompatible with AppContainer " &
                               "(requestedExecutionLevel=highestAvailable / requireAdministrator, " &
                               "or an IL/policy annotation that blocks LowBox activation)."
                End Select
                r.Message = $"CreateProcess(AppContainer) failed (err {err}){hint}"
                Return
            End If

            AttachJobAndFinish(pi, options, flags, r)
        Finally
            If attrListInitialized Then DeleteProcThreadAttributeList(pAttrList)
            If pAttrList <> IntPtr.Zero Then Marshal.FreeHGlobal(pAttrList)
            If pCaps <> IntPtr.Zero Then Marshal.FreeHGlobal(pCaps)
            If pCapArray <> IntPtr.Zero Then Marshal.FreeHGlobal(pCapArray)
            If capSids IsNot Nothing Then
                For Each c In capSids
                    If c.Sid <> IntPtr.Zero Then LocalFree(c.Sid)
                Next
            End If
            If pAcSid <> IntPtr.Zero Then FreeSid(pAcSid)
        End Try
    End Sub

    Private Shared Function BuildCapabilitySids(caps As AcCapabilities) As SID_AND_ATTRIBUTES()
        Dim list As New List(Of SID_AND_ATTRIBUTES)
        Dim add = Sub(flag As AcCapabilities, sidStr As String)
                      If (caps And flag) = 0 Then Return
                      Dim pSid As IntPtr = IntPtr.Zero
                      If ConvertStringSidToSidW(sidStr, pSid) Then
                          list.Add(New SID_AND_ATTRIBUTES With {.Sid = pSid, .Attributes = SE_GROUP_ENABLED})
                      End If
                  End Sub
        add(AcCapabilities.InternetClient, "S-1-15-3-1")
        add(AcCapabilities.InternetClientServer, "S-1-15-3-2")
        add(AcCapabilities.PrivateNetworkClientServer, "S-1-15-3-3")
        add(AcCapabilities.PicturesLibrary, "S-1-15-3-4")
        add(AcCapabilities.VideosLibrary, "S-1-15-3-5")
        add(AcCapabilities.MusicLibrary, "S-1-15-3-6")
        add(AcCapabilities.DocumentsLibrary, "S-1-15-3-7")
        add(AcCapabilities.RemovableStorage, "S-1-15-3-10")
        Return list.ToArray()
    End Function

    ' ── Job Object + finalise ────────────────────────────────────────────────

    Private Shared Sub AttachJobAndFinish(pi As PROCESS_INFORMATION, options As LaunchOptions,
                                    creationFlags As UInteger, r As LaunchResult)
        Dim hJob As IntPtr = IntPtr.Zero
        Try
            If options.KillOnClose OrElse options.MaxProcesses > 0 Then
                hJob = CreateJobObjectW(IntPtr.Zero, Nothing)
                If hJob = IntPtr.Zero Then
                    r.Message = $"CreateJobObject failed (err {Marshal.GetLastWin32Error()})"
                    TerminateProcess(pi.hProcess, 1)
                    Return
                End If
                Dim info As New JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
                If options.KillOnClose Then
                    info.BasicLimitInformation.LimitFlags = info.BasicLimitInformation.LimitFlags Or
                                                            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                End If
                If options.MaxProcesses > 0 Then
                    info.BasicLimitInformation.LimitFlags = info.BasicLimitInformation.LimitFlags Or
                                                            JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                    info.BasicLimitInformation.ActiveProcessLimit = options.MaxProcesses
                End If
                Dim pInfo = Marshal.AllocHGlobal(Marshal.SizeOf(info))
                Try
                    Marshal.StructureToPtr(info, pInfo, False)
                    If Not SetInformationJobObject(hJob, JobObjectExtendedLimitInformation,
                                                    pInfo, CUInt(Marshal.SizeOf(info))) Then
                        r.Message = $"SetInformationJobObject failed (err {Marshal.GetLastWin32Error()})"
                        CloseHandle(hJob) : hJob = IntPtr.Zero
                        TerminateProcess(pi.hProcess, 1)
                        Return
                    End If
                Finally
                    Marshal.FreeHGlobal(pInfo)
                End Try
                If Not AssignProcessToJobObject(hJob, pi.hProcess) Then
                    r.Message = $"AssignProcessToJobObject failed (err {Marshal.GetLastWin32Error()})"
                    CloseHandle(hJob) : hJob = IntPtr.Zero
                    TerminateProcess(pi.hProcess, 1)
                    Return
                End If
            End If

            If (creationFlags And CREATE_SUSPENDED) <> 0 Then
                ResumeThread(pi.hThread)
            End If

            r.Pid = CInt(pi.dwProcessId)

            ' Sandboxed launches — especially Untrusted IL and heavily
            ' restricted tokens — often survive CreateProcess but die
            ' during ntdll init or CSRSS registration before running any
            ' user code.  A short wait catches those cases so we don't
            ' report a "successful" PID that vanished 5 ms later.  Skip
            ' for plain launches — nothing about a non-sandboxed process
            ' warrants the 250 ms of latency.
            If options.Level <> SandboxLevel.None Then
                Dim waitResult = WaitForSingleObject(pi.hProcess, 250)
                If waitResult = WAIT_OBJECT_0 Then
                    Dim exitCode As UInteger = 0
                    GetExitCodeProcess(pi.hProcess, exitCode)
                    r.Pid = 0
                    r.Message = $"Started but exited immediately (code 0x{exitCode:X8}) — sandbox likely too restrictive for this binary"
                    Return  ' Finally closes hJob and pi handles
                End If
            End If

            ' Child survived init — hand hJob + hProcess to a wait-callback
            ' binding.  The binding closes both handles the moment the child
            ' eventually exits, keeping ProcAnalyzer's HANDLE count flat
            ' across many launches.  Zeroing pi.hProcess suppresses the
            ' Finally-block close now that ownership has moved.
            If hJob <> IntPtr.Zero Then
                RegisterJobBinding(hJob, pi.hProcess)
                pi.hProcess = IntPtr.Zero
                hJob = IntPtr.Zero
            End If
        Finally
            If pi.hThread <> IntPtr.Zero Then CloseHandle(pi.hThread)
            If pi.hProcess <> IntPtr.Zero Then CloseHandle(pi.hProcess)
            If hJob <> IntPtr.Zero Then CloseHandle(hJob)
        End Try
    End Sub

    ' Takes ownership of hJob and hProcess unconditionally.  Registers a
    ' thread-pool wait on the process handle; when the child exits the
    ' callback closes both handles and drops the binding.  jb.WaitHandle is
    ' populated by RegisterWaitForSingleObject before it returns, so a
    ' callback that fires immediately (target already signaled) still sees
    ' a valid handle.  On registration failure we release the binding so
    ' failed launches don't grow the list forever.
    Private Shared Sub RegisterJobBinding(hJob As IntPtr, hProcess As IntPtr)
        Dim jb As New JobBinding With {
            .JobHandle = hJob,
            .ProcessHandle = hProcess
        }
        jb.GcPin = GCHandle.Alloc(jb, GCHandleType.Normal)
        SyncLock _jobBindings
            _jobBindings.Add(jb)
        End SyncLock
        Dim ok = RegisterWaitForSingleObject(jb.WaitHandle, hProcess, _waitCallback,
                                              GCHandle.ToIntPtr(jb.GcPin),
                                              INFINITE, WT_EXECUTEONLYONCE)
        If Not ok Then
            SyncLock _jobBindings
                _jobBindings.Remove(jb)
            End SyncLock
            If jb.ProcessHandle <> IntPtr.Zero Then CloseHandle(jb.ProcessHandle)
            If jb.JobHandle <> IntPtr.Zero Then CloseHandle(jb.JobHandle)
            Try : jb.GcPin.Free() : Catch : End Try
        End If
    End Sub

    ' Fires on the thread pool when the target process exits.  Calling
    ' UnregisterWaitEx(handle, NULL) from inside the callback is
    ' documented-safe (no self-deadlock).
    Private Shared Sub OnProcessExited(context As IntPtr,
                                        <MarshalAs(UnmanagedType.U1)> timerOrWaitFired As Boolean)
        Dim gch As GCHandle
        Dim jb As JobBinding = Nothing
        Try
            gch = GCHandle.FromIntPtr(context)
            jb = TryCast(gch.Target, JobBinding)
        Catch
            Return
        End Try
        If jb Is Nothing Then
            Try : gch.Free() : Catch : End Try
            Return
        End If
        Try
            SyncLock _jobBindings
                _jobBindings.Remove(jb)
            End SyncLock
            If jb.WaitHandle <> IntPtr.Zero Then
                UnregisterWaitEx(jb.WaitHandle, IntPtr.Zero)
            End If
            If jb.ProcessHandle <> IntPtr.Zero Then CloseHandle(jb.ProcessHandle)
            If jb.JobHandle <> IntPtr.Zero Then CloseHandle(jb.JobHandle)
        Finally
            Try : gch.Free() : Catch : End Try
        End Try
    End Sub

    ' ── SID / integrity constants ────────────────────────────────────────────

    Private Const IntegritySidUntrusted As String = "S-1-16-0"
    Private Const IntegritySidLow As String = "S-1-16-4096"
    Private Const BuiltinAdministratorsSid As String = "S-1-5-32-544"
    Private Const BuiltinUsersSid As String = "S-1-5-32-545"
    Private Const AuthenticatedUsersSid As String = "S-1-5-11"
    Private Const RestrictedCodeSid As String = "S-1-5-12"

    Private Const TOKEN_DUPLICATE As UInteger = &H2
    Private Const TOKEN_QUERY As UInteger = &H8
    Private Const TOKEN_ADJUST_DEFAULT As UInteger = &H80
    Private Const TOKEN_ASSIGN_PRIMARY As UInteger = &H1
    Private Const MAXIMUM_ALLOWED As UInteger = &H2000000
    Private Const SecurityImpersonation As Integer = 2
    Private Const TokenPrimary As Integer = 1
    Private Const TokenIntegrityLevel As Integer = 25
    Private Const SE_GROUP_INTEGRITY As UInteger = &H20
    Private Const SE_GROUP_USE_FOR_DENY_ONLY As UInteger = &H10
    Private Const SE_GROUP_ENABLED As UInteger = &H4
    Private Const DISABLE_MAX_PRIVILEGE As UInteger = &H1

    Private Const CREATE_SUSPENDED As UInteger = &H4
    Private Const EXTENDED_STARTUPINFO_PRESENT As UInteger = &H80000
    ' PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x20009.  Declared as a
    ' ReadOnly IntPtr (not a Const) because VB Const forbids non-intrinsic
    ' target types.
    Private Shared ReadOnly PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES As IntPtr = New IntPtr(&H20009)

    Private Const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE As UInteger = &H2000
    Private Const JOB_OBJECT_LIMIT_ACTIVE_PROCESS As UInteger = &H8
    Private Const JobObjectExtendedLimitInformation As Integer = 9

    ' ── Structures ───────────────────────────────────────────────────────────

    <StructLayout(LayoutKind.Sequential)>
    Private Structure PROCESS_INFORMATION
        Public hProcess As IntPtr
        Public hThread As IntPtr
        Public dwProcessId As UInteger
        Public dwThreadId As UInteger
    End Structure

    <StructLayout(LayoutKind.Sequential, CharSet:=CharSet.Unicode)>
    Private Structure STARTUPINFOW
        Public cb As UInteger
        Public lpReserved As String
        Public lpDesktop As String
        Public lpTitle As String
        Public dwX As UInteger
        Public dwY As UInteger
        Public dwXSize As UInteger
        Public dwYSize As UInteger
        Public dwXCountChars As UInteger
        Public dwYCountChars As UInteger
        Public dwFillAttribute As UInteger
        Public dwFlags As UInteger
        Public wShowWindow As UShort
        Public cbReserved2 As UShort
        Public lpReserved2 As IntPtr
        Public hStdInput As IntPtr
        Public hStdOutput As IntPtr
        Public hStdError As IntPtr
    End Structure

    <StructLayout(LayoutKind.Sequential, CharSet:=CharSet.Unicode)>
    Private Structure STARTUPINFOEXW
        Public StartupInfo As STARTUPINFOW
        Public lpAttributeList As IntPtr
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure SID_AND_ATTRIBUTES
        Public Sid As IntPtr
        Public Attributes As UInteger
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure TOKEN_MANDATORY_LABEL
        Public Label As SID_AND_ATTRIBUTES
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure SECURITY_CAPABILITIES
        Public AppContainerSid As IntPtr
        Public Capabilities As IntPtr
        Public CapabilityCount As UInteger
        Public Reserved As UInteger
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure JOBOBJECT_BASIC_LIMIT_INFORMATION
        Public PerProcessUserTimeLimit As Long
        Public PerJobUserTimeLimit As Long
        Public LimitFlags As UInteger
        Public MinimumWorkingSetSize As IntPtr
        Public MaximumWorkingSetSize As IntPtr
        Public ActiveProcessLimit As UInteger
        Public Affinity As IntPtr
        Public PriorityClass As UInteger
        Public SchedulingClass As UInteger
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure IO_COUNTERS
        Public ReadOperationCount As ULong
        Public WriteOperationCount As ULong
        Public OtherOperationCount As ULong
        Public ReadTransferCount As ULong
        Public WriteTransferCount As ULong
        Public OtherTransferCount As ULong
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        Public BasicLimitInformation As JOBOBJECT_BASIC_LIMIT_INFORMATION
        Public IoInfo As IO_COUNTERS
        Public ProcessMemoryLimit As IntPtr
        Public JobMemoryLimit As IntPtr
        Public PeakProcessMemoryUsed As IntPtr
        Public PeakJobMemoryUsed As IntPtr
    End Structure

    ' ── P/Invoke ─────────────────────────────────────────────────────────────

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function GetCurrentProcess() As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function CloseHandle(hObject As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function ResumeThread(hThread As IntPtr) As UInteger
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function WaitForSingleObject(hHandle As IntPtr, dwMilliseconds As UInteger) As UInteger
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function GetExitCodeProcess(hProcess As IntPtr, ByRef lpExitCode As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function TerminateProcess(hProcess As IntPtr, uExitCode As UInteger) As Boolean
    End Function

    <UnmanagedFunctionPointer(CallingConvention.StdCall)>
    Private Delegate Sub WaitOrTimerCallback(context As IntPtr,
                                              <MarshalAs(UnmanagedType.U1)> timerOrWaitFired As Boolean)

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function RegisterWaitForSingleObject(ByRef phNewWaitObject As IntPtr,
                                                         hObject As IntPtr,
                                                         callback As WaitOrTimerCallback,
                                                         context As IntPtr,
                                                         dwMilliseconds As UInteger,
                                                         dwFlags As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function UnregisterWaitEx(hWaitHandle As IntPtr, hCompletionEvent As IntPtr) As Boolean
    End Function

    Private Const WAIT_OBJECT_0 As UInteger = 0UI
    Private Const INFINITE As UInteger = &HFFFFFFFFUI
    Private Const WT_EXECUTEONLYONCE As UInteger = &H8UI

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function LocalFree(hMem As IntPtr) As IntPtr
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Shared Function OpenProcessToken(processHandle As IntPtr, desiredAccess As UInteger,
                                       ByRef tokenHandle As IntPtr) As Boolean
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Shared Function DuplicateTokenEx(hExistingToken As IntPtr, dwDesiredAccess As UInteger,
                                       lpTokenAttributes As IntPtr,
                                       impersonationLevel As Integer, tokenType As Integer,
                                       ByRef phNewToken As IntPtr) As Boolean
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Shared Function SetTokenInformation(tokenHandle As IntPtr, tokenInformationClass As Integer,
                                          tokenInformation As IntPtr, tokenInformationLength As UInteger) As Boolean
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Shared Function CreateRestrictedToken(existingTokenHandle As IntPtr, flags As UInteger,
                                            disableSidCount As UInteger, sidsToDisable As IntPtr,
                                            deletePrivilegeCount As UInteger, privilegesToDelete As IntPtr,
                                            restrictedSidCount As UInteger, sidsToRestrict As IntPtr,
                                            ByRef newTokenHandle As IntPtr) As Boolean
    End Function

    <DllImport("advapi32.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Shared Function ConvertStringSidToSidW(<MarshalAs(UnmanagedType.LPWStr)> stringSid As String,
                                             ByRef sid As IntPtr) As Boolean
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Shared Function GetLengthSid(pSid As IntPtr) As UInteger
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Shared Function FreeSid(pSid As IntPtr) As IntPtr
    End Function

    <DllImport("advapi32.dll", SetLastError:=True, CharSet:=CharSet.Unicode, EntryPoint:="CreateProcessAsUserW")>
    Private Shared Function CreateProcessAsUserW(hToken As IntPtr,
                                           <MarshalAs(UnmanagedType.LPWStr)> lpApplicationName As String,
                                           lpCommandLine As StringBuilder,
                                           lpProcessAttributes As IntPtr,
                                           lpThreadAttributes As IntPtr,
                                           bInheritHandles As Boolean,
                                           dwCreationFlags As UInteger,
                                           lpEnvironment As IntPtr,
                                           <MarshalAs(UnmanagedType.LPWStr)> lpCurrentDirectory As String,
                                           ByRef lpStartupInfo As STARTUPINFOW,
                                           ByRef lpProcessInformation As PROCESS_INFORMATION) As Boolean
    End Function

    <DllImport("advapi32.dll", SetLastError:=True, CharSet:=CharSet.Unicode, EntryPoint:="CreateProcessWithTokenW")>
    Private Shared Function CreateProcessWithTokenW(hToken As IntPtr, dwLogonFlags As UInteger,
                                              <MarshalAs(UnmanagedType.LPWStr)> lpApplicationName As String,
                                              lpCommandLine As StringBuilder,
                                              dwCreationFlags As UInteger,
                                              lpEnvironment As IntPtr,
                                              <MarshalAs(UnmanagedType.LPWStr)> lpCurrentDirectory As String,
                                              ByRef lpStartupInfo As STARTUPINFOW,
                                              ByRef lpProcessInformation As PROCESS_INFORMATION) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Unicode, EntryPoint:="CreateProcessW")>
    Private Shared Function CreateProcessW(<MarshalAs(UnmanagedType.LPWStr)> lpApplicationName As String,
                                     lpCommandLine As StringBuilder,
                                     lpProcessAttributes As IntPtr, lpThreadAttributes As IntPtr,
                                     bInheritHandles As Boolean, dwCreationFlags As UInteger,
                                     lpEnvironment As IntPtr,
                                     <MarshalAs(UnmanagedType.LPWStr)> lpCurrentDirectory As String,
                                     ByRef lpStartupInfo As STARTUPINFOW,
                                     ByRef lpProcessInformation As PROCESS_INFORMATION) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Unicode, EntryPoint:="CreateProcessW")>
    Private Shared Function CreateProcessW(<MarshalAs(UnmanagedType.LPWStr)> lpApplicationName As String,
                                     lpCommandLine As StringBuilder,
                                     lpProcessAttributes As IntPtr, lpThreadAttributes As IntPtr,
                                     bInheritHandles As Boolean, dwCreationFlags As UInteger,
                                     lpEnvironment As IntPtr,
                                     <MarshalAs(UnmanagedType.LPWStr)> lpCurrentDirectory As String,
                                     ByRef lpStartupInfo As STARTUPINFOEXW,
                                     ByRef lpProcessInformation As PROCESS_INFORMATION) As Boolean
    End Function

    <DllImport("userenv.dll", CharSet:=CharSet.Unicode)>
    Private Shared Function CreateAppContainerProfile(<MarshalAs(UnmanagedType.LPWStr)> pszAppContainerName As String,
                                                <MarshalAs(UnmanagedType.LPWStr)> pszDisplayName As String,
                                                <MarshalAs(UnmanagedType.LPWStr)> pszDescription As String,
                                                pCapabilities As IntPtr,
                                                dwCapabilityCount As UInteger,
                                                ByRef ppSidAppContainerSid As IntPtr) As Integer
    End Function

    <DllImport("userenv.dll", CharSet:=CharSet.Unicode)>
    Private Shared Function DeriveAppContainerSidFromAppContainerName(<MarshalAs(UnmanagedType.LPWStr)> pszAppContainerName As String,
                                                                ByRef ppsidAppContainerSid As IntPtr) As Integer
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function InitializeProcThreadAttributeList(lpAttributeList As IntPtr,
                                                        dwAttributeCount As UInteger,
                                                        dwFlags As UInteger,
                                                        ByRef lpSize As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function UpdateProcThreadAttribute(lpAttributeList As IntPtr,
                                                dwFlags As UInteger,
                                                Attribute As IntPtr,
                                                lpValue As IntPtr,
                                                cbSize As IntPtr,
                                                lpPreviousValue As IntPtr,
                                                lpReturnSize As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Sub DeleteProcThreadAttributeList(lpAttributeList As IntPtr)
    End Sub

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Unicode, EntryPoint:="CreateJobObjectW")>
    Private Shared Function CreateJobObjectW(lpJobAttributes As IntPtr,
                                       <MarshalAs(UnmanagedType.LPWStr)> lpName As String) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function SetInformationJobObject(hJob As IntPtr, JobObjectInfoClass As Integer,
                                              lpJobObjectInfo As IntPtr, cbJobObjectInfoLength As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function AssignProcessToJobObject(hJob As IntPtr, hProcess As IntPtr) As Boolean
    End Function

End Class
