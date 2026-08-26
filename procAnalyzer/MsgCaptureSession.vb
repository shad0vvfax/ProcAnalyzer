Option Strict On
Option Infer On

Imports System.IO
Imports System.Reflection
Imports System.Runtime.InteropServices
Imports System.Threading

' Live WH_CALLWNDPROC message-queue capture.
'
' Same delivery mechanism as ApiTracer:
'   1. CompileAndRun.CompileSnippet builds msg_capture.cpp → DLL.
'   2. XExeAndXDll.InjectDllEx remote-thread-injects it into the target.
'   3. CallRemoteFunctionMultiArg calls the DLL's Install(target_thread_id)
'      export, which sets a WH_CALLWNDPROC hook from inside the target so
'      the hook proc lives in the hooked thread's own address space
'      (required by user32).
'   4. Host polls the shared-memory ring buffer at ~20 Hz (PollEvents).
'   5. StopCapture calls Uninstall + EjectDll.
'
' Payload is narrower than ApiTracer's — each event is 48 bytes:
'   (timestamp, hwnd, wparam, lparam, msg, tid, sent_by_self, reserved).
'
' See Includes\snippets\msg_capture.cpp for the writer side and the ring
' layout this module reads.
Public Module MsgCaptureSession

    ' Must match sizeof(MsgEvent) / MsgRing in msg_capture.cpp.
    Public Const MaxEvents As Integer = 4096
    ' Header is: writer(8) + reader(8) + buffer_size(8) + dropped(8) +
    '            callwnd_fires(8) + getmsg_fires(8) + _pad[2](16) = 64 bytes.
    Public Const RingHeaderSize As Integer = 64
    Public Const EventSize As Integer = 48
    Public Const RingBufferBytes As Integer = RingHeaderSize + MaxEvents * EventSize

    ' Offsets into the header the reader cares about.
    Public Const OffWriterIndex As Integer = 0
    Public Const OffCallWndFires As Integer = 32
    Public Const OffGetMsgFires As Integer = 40
    Public Const OffCallWndHooksInstalled As Integer = 48
    Public Const OffGetMsgHooksInstalled As Integer = 52
    Public Const OffThreadsSeen As Integer = 56
    Public Const OffSelftestPosted As Integer = 60

    <StructLayout(LayoutKind.Sequential, Pack:=8)>
    Public Structure MsgEvent
        Public Timestamp As ULong
        Public Hwnd As ULong
        Public WParam As ULong
        Public LParam As ULong
        Public Msg As UInteger
        Public Tid As UInteger
        Public Source As UInteger        ' 0 = WH_CALLWNDPROC, 1 = WH_GETMESSAGE
        Public SentBySelf As UInteger    ' meaningful only when Source == 0
    End Structure

    Public Class CaptureSession
        Public Property Pid As Integer
        Public Property TargetThreadId As UInteger
        Public Property DllPath As String = String.Empty
        Public Property DllFileName As String = String.Empty
        Public Property Namespace_ As String = "Global"
        Friend _hReaderMap As IntPtr = IntPtr.Zero
        Friend _readerView As IntPtr = IntPtr.Zero
        Friend _localReadCursor As ULong = 0UL

        Public ReadOnly Property IsActive As Boolean
            Get
                Return _readerView <> IntPtr.Zero
            End Get
        End Property
    End Class

    Public Function GetSnippetSourcePath() As String
        Dim exeDir As String = Path.GetDirectoryName(Assembly.GetEntryAssembly()?.Location)
        Return Path.Combine(exeDir, "Includes\snippets\msg_capture.cpp")
    End Function

    ' Compile + inject + Install.
    '   targetThreadId != 0 → single-thread mode
    '   targetThreadId == 0 → all-threads-in-target mode.  The DLL
    '     enumerates every thread in its own (target) process and hooks
    '     each one.  Preferred default for modern UI frameworks (WinUI,
    '     XAML, Electron) where the top-level HWND's owning thread is
    '     often not the thread pumping messages — hooking just that
    '     one thread catches nothing.
    Public Function StartCapture(pid As Integer,
                                 targetThreadId As UInteger,
                                 Optional debugAction As Action(Of String) = Nothing) As CaptureSession
        If XExeAndXDll.IsRemoteProcess32Bit(pid) Then
            AppUtils.DebugLog("MsgCapture", "target is 32-bit; only x64 targets are supported in v1.", debugAction)
            Return Nothing
        End If

        Dim src As String = GetSnippetSourcePath()
        If Not File.Exists(src) Then
            AppUtils.DebugLog("MsgCapture", $"snippet source not found at {src}", debugAction)
            Return Nothing
        End If

        AppUtils.DebugLog("MsgCapture", "compiling snippet DLL…", debugAction)
        Dim compiled = CompileAndRun.CompileSnippet(src, 8, debugAction)
        If Not compiled.Succeeded Then
            AppUtils.DebugLog("MsgCapture", $"compile failed:{Environment.NewLine}{compiled.CompilerStdErr}", debugAction)
            Return Nothing
        End If

        Dim s As New CaptureSession With {
            .Pid = pid,
            .TargetThreadId = targetThreadId,
            .DllPath = compiled.OutputDllPath,
            .DllFileName = Path.GetFileName(compiled.OutputDllPath)
        }

        AppUtils.DebugLog("MsgCapture", $"injecting {s.DllFileName} into PID {pid}…", debugAction)
        Dim inject = XExeAndXDll.InjectDllEx(pid, s.DllPath, 5000UI, debugAction)
        If Not inject.Succeeded Then
            AppUtils.DebugLog("MsgCapture", $"inject failed: {inject.Message}", debugAction)
            Return Nothing
        End If

        Dim hProcess As IntPtr = XExeAndXDll.OpenProcessForWrite(pid)
        If hProcess = IntPtr.Zero Then
            AppUtils.DebugLog("MsgCapture", "OpenProcess failed after inject; ejecting.", debugAction)
            XExeAndXDll.EjectDll(pid, s.DllFileName, 5000UI, debugAction)
            Return Nothing
        End If

        Try
            Dim installAddr = XExeAndXDll.GetRemoteFunctionAddr(pid, s.DllFileName, "Install", debugAction)
            If installAddr = IntPtr.Zero Then
                AppUtils.DebugLog("MsgCapture", "could not resolve Install export.", debugAction)
                XExeAndXDll.EjectDll(pid, s.DllFileName, 5000UI, debugAction)
                Return Nothing
            End If
            Dim gleAddr = XExeAndXDll.GetRemoteFunctionAddr(pid, "kernel32.dll", "GetLastError", debugAction)
            Dim call1 = XExeAndXDll.CallRemoteFunctionMultiArg(
                hProcess, installAddr,
                New Long() {CLng(targetThreadId)},
                gleAddr, False, debugAction,
                Nothing, XExeAndXDll.CallingConvention32.Cdecl)

            ' Decode the Install status bits from msg_capture.cpp so a
            ' single failed hook still shows up in the log even when the
            ' other one installed cleanly (the capture is still useful
            ' with just one of the two hooks — no reason to bail).
            Dim status As ULong = CULng(call1.ReturnValue)
            Dim fatalBits As ULong = &H1UL Or &H10UL Or &H20UL
            If Not call1.Succeeded OrElse (status And fatalBits) <> 0UL Then
                Dim reason As String = "unknown"
                If Not call1.Succeeded Then
                    reason = "remote call failed"
                ElseIf (status And &H1UL) <> 0UL Then
                    reason = "ring buffer allocation failed"
                ElseIf (status And &H10UL) <> 0UL Then
                    reason = "owner-thread creation failed"
                ElseIf (status And &H20UL) <> 0UL Then
                    reason = "owner thread didn't signal ready inside timeout"
                End If
                AppUtils.DebugLog("MsgCapture",
                    $"Install fatal — status=0x{status:X} ({reason}), " &
                    $"LastError=0x{call1.LastError:X}", debugAction)
                XExeAndXDll.EjectDll(pid, s.DllFileName, 5000UI, debugAction)
                Return Nothing
            End If
            If (status And &H2UL) <> 0UL Then
                AppUtils.DebugLog("MsgCapture",
                    $"WH_CALLWNDPROC hook failed on every thread (LastError=0x{call1.LastError:X}); " &
                    "continuing with WH_GETMESSAGE only.", debugAction)
            End If
            If (status And &H4UL) <> 0UL Then
                AppUtils.DebugLog("MsgCapture",
                    $"WH_GETMESSAGE hook failed on every thread (LastError=0x{call1.LastError:X}); " &
                    "continuing with WH_CALLWNDPROC only.", debugAction)
            End If
        Finally
            XExeAndXDll.CloseProcessHandle(hProcess)
        End Try

        If Not OpenReaderMapping(s, debugAction) Then
            AppUtils.DebugLog("MsgCapture", "could not open shared ring buffer from host — stopping.", debugAction)
            StopCapture(s, debugAction)
            Return Nothing
        End If

        Dim counts = ReadInstallCounts(s)
        Dim scope = If(targetThreadId = 0UI,
                       $"all-threads mode ({counts.ThreadsSeen} thread(s) enumerated)",
                       $"single-thread mode (TID {targetThreadId})")
        AppUtils.DebugLog("MsgCapture",
            $"capturing PID {pid} — {scope}; " &
            $"WH_CALLWNDPROC hooks {counts.CallWndHooks}, WH_GETMESSAGE hooks {counts.GetMsgHooks}, " &
            $"selftest WM_NULL posts {counts.SelftestPosted}.",
            debugAction)
        Return s
    End Function

    Public Sub StopCapture(session As CaptureSession, Optional debugAction As Action(Of String) = Nothing)
        If session Is Nothing Then Return

        Dim hProcess As IntPtr = XExeAndXDll.OpenProcessForWrite(session.Pid)
        If hProcess <> IntPtr.Zero Then
            Try
                Dim addr = XExeAndXDll.GetRemoteFunctionAddr(session.Pid, session.DllFileName, "Uninstall", debugAction)
                If addr <> IntPtr.Zero Then
                    Dim gleAddr = XExeAndXDll.GetRemoteFunctionAddr(session.Pid, "kernel32.dll", "GetLastError", debugAction)
                    XExeAndXDll.CallRemoteFunctionMultiArg(
                        hProcess, addr,
                        New Long() {},
                        gleAddr, False, debugAction,
                        Nothing, XExeAndXDll.CallingConvention32.Cdecl)
                End If
            Catch ex As Exception
                AppUtils.DebugLog("MsgCapture", $"StopCapture:Uninstall call failed: {ex.Message}", debugAction)
            Finally
                XExeAndXDll.CloseProcessHandle(hProcess)
            End Try
        End If

        CloseReaderMapping(session)
        Thread.Sleep(150)

        Try
            XExeAndXDll.EjectDll(session.Pid, session.DllFileName, 5000UI, debugAction)
        Catch ex As Exception
            AppUtils.DebugLog("MsgCapture", $"StopCapture:EjectDll failed: {ex.Message}", debugAction)
        End Try

        AppUtils.DebugLog("MsgCapture", $"stopped for PID {session.Pid}.", debugAction)
    End Sub

    Public Function PollEvents(session As CaptureSession) As List(Of MsgEvent)
        Dim results As New List(Of MsgEvent)
        If session Is Nothing OrElse session._readerView = IntPtr.Zero Then Return results

        Dim writer As ULong = BitConverter.ToUInt64(ReadHeaderBytes(session, OffWriterIndex, 8), 0)
        Dim local As ULong = session._localReadCursor
        If writer = local Then Return results
        If writer - local > CULng(MaxEvents) Then local = writer - CULng(MaxEvents)

        Dim eventsBase As IntPtr = IntPtr.Add(session._readerView, RingHeaderSize)
        Dim toRead As ULong = writer - local
        For i As ULong = 0UL To toRead - 1UL
            Dim slot As Integer = CInt((local + i) Mod CULng(MaxEvents))
            Dim evPtr As IntPtr = IntPtr.Add(eventsBase, slot * EventSize)
            results.Add(Marshal.PtrToStructure(Of MsgEvent)(evPtr))
        Next

        session._localReadCursor = writer
        Return results
    End Function

    ' Reads the (callwnd_fires, getmsg_fires) counters the hook procs
    ' bump on every invocation, regardless of whether they wrote a full
    ' event.  Lets the viewer tell "hook installed but target idle" apart
    ' from "hook never called at all".
    Public Function ReadHookFireCounts(session As CaptureSession) As (CallWnd As ULong, GetMsg As ULong)
        If session Is Nothing OrElse session._readerView = IntPtr.Zero Then Return (0UL, 0UL)
        Dim cwp = BitConverter.ToUInt64(ReadHeaderBytes(session, OffCallWndFires, 8), 0)
        Dim gm = BitConverter.ToUInt64(ReadHeaderBytes(session, OffGetMsgFires, 8), 0)
        Return (cwp, gm)
    End Function

    ' Reads the per-type install counts + total threads iterated from the
    ' ring header (populated once by Install and static thereafter).
    ' The ratio "N hooks installed / M threads seen" tells the operator
    ' which threads in the target actually accept a hook — Protected /
    ' PPL threads (system, MediaFoundation workers, etc.) legitimately
    ' refuse SetWindowsHookEx.
    Public Function ReadInstallCounts(session As CaptureSession) As (CallWndHooks As UInteger, GetMsgHooks As UInteger, ThreadsSeen As UInteger, SelftestPosted As UInteger)
        If session Is Nothing OrElse session._readerView = IntPtr.Zero Then Return (0UI, 0UI, 0UI, 0UI)
        Dim cwp = BitConverter.ToUInt32(ReadHeaderBytes(session, OffCallWndHooksInstalled, 4), 0)
        Dim gm = BitConverter.ToUInt32(ReadHeaderBytes(session, OffGetMsgHooksInstalled, 4), 0)
        Dim ts = BitConverter.ToUInt32(ReadHeaderBytes(session, OffThreadsSeen, 4), 0)
        Dim st = BitConverter.ToUInt32(ReadHeaderBytes(session, OffSelftestPosted, 4), 0)
        Return (cwp, gm, ts, st)
    End Function

    Private Function ReadHeaderBytes(session As CaptureSession, offset As Integer, len As Integer) As Byte()
        Dim buf(len - 1) As Byte
        Marshal.Copy(New IntPtr(session._readerView.ToInt64() + offset), buf, 0, len)
        Return buf
    End Function

    Private Const FILE_MAP_READ As UInteger = &H4UI

    <DllImport("kernel32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function OpenFileMappingW(dwDesiredAccess As UInteger, bInheritHandle As Boolean, lpName As String) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function MapViewOfFile(hFileMappingObject As IntPtr, dwDesiredAccess As UInteger,
                                    dwFileOffsetHigh As UInteger, dwFileOffsetLow As UInteger,
                                    dwNumberOfBytesToMap As UIntPtr) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function UnmapViewOfFile(lpBaseAddress As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function CloseHandle(h As IntPtr) As Boolean
    End Function

    Private Function OpenReaderMapping(s As CaptureSession, debugAction As Action(Of String)) As Boolean
        Dim tries As String() = {
            $"Global\ProcAnalyzer_MsgCapture_{s.Pid}_Buf",
            $"Local\ProcAnalyzer_MsgCapture_{s.Pid}_Buf"
        }
        For Each name In tries
            Dim h = OpenFileMappingW(FILE_MAP_READ, False, name)
            If h <> IntPtr.Zero Then
                Dim v = MapViewOfFile(h, FILE_MAP_READ, 0UI, 0UI, New UIntPtr(CUInt(RingBufferBytes)))
                If v <> IntPtr.Zero Then
                    s._hReaderMap = h
                    s._readerView = v
                    s.Namespace_ = If(name.StartsWith("Global"), "Global", "Local")
                    AppUtils.DebugLog("MsgCapture", $"opened reader mapping {name}", debugAction)
                    Return True
                End If
                CloseHandle(h)
            End If
        Next
        Return False
    End Function

    Private Sub CloseReaderMapping(s As CaptureSession)
        If s._readerView <> IntPtr.Zero Then
            UnmapViewOfFile(s._readerView)
            s._readerView = IntPtr.Zero
        End If
        If s._hReaderMap <> IntPtr.Zero Then
            CloseHandle(s._hReaderMap)
            s._hReaderMap = IntPtr.Zero
        End If
    End Sub

End Module
