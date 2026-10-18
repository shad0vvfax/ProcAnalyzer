Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Threading
Imports System.Threading.Tasks
Imports ScintillaNET

' Captures OutputDebugString messages from one or all processes by monitoring
' the DBWIN_BUFFER shared-memory segment and its associated kernel events.
' This is the same mechanism used by Sysinternals DbgView.
Public Class DebugStringCaptureForm
    Inherits Form

    ' ── P/Invokes ─────────────────────────────────────────────────────────────

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Shared Function CreateFileMapping(hFile As IntPtr,
                                               lpAttributes As IntPtr,
                                               flProtect As UInteger,
                                               dwMaxSizeHigh As UInteger,
                                               dwMaxSizeLow As UInteger,
                                               lpName As String) As IntPtr
    End Function

    ' Overload that takes a SECURITY_ATTRIBUTES struct directly (for world-accessible mapping).
    <DllImport("kernel32.dll", EntryPoint:="CreateFileMappingW", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Shared Function CreateFileMappingWithSA(hFile As IntPtr,
                                                     ByRef lpAttributes As SECURITY_ATTRIBUTES,
                                                     flProtect As UInteger,
                                                     dwMaxSizeHigh As UInteger,
                                                     dwMaxSizeLow As UInteger,
                                                     lpName As String) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Shared Function CreateEvent(lpEventAttributes As IntPtr,
                                         bManualReset As Boolean,
                                         bInitialState As Boolean,
                                         lpName As String) As IntPtr
    End Function

    ' Overload that takes SECURITY_ATTRIBUTES for world-accessible events.
    ' When ProcAnalyzer runs elevated, the default DACL would deny medium-IL
    ' targets (including packaged apps) the ability to OpenEvent() these objects.
    <DllImport("kernel32.dll", EntryPoint:="CreateEventW", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Shared Function CreateEventWithSA(ByRef lpEventAttributes As SECURITY_ATTRIBUTES,
                                               bManualReset As Boolean,
                                               bInitialState As Boolean,
                                               lpName As String) As IntPtr
    End Function

    <DllImport("advapi32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Shared Function ConvertStringSecurityDescriptorToSecurityDescriptor(
        StringSecurityDescriptor As String,
        StringSDRevision As UInteger,
        ByRef SecurityDescriptor As IntPtr,
        SecurityDescriptorSize As IntPtr) As Boolean
    End Function

    <StructLayout(LayoutKind.Sequential)>
    Private Structure SECURITY_ATTRIBUTES
        Public nLength As Integer
        Public lpSecurityDescriptor As IntPtr
        Public bInheritHandle As Integer
    End Structure

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function MapViewOfFile(hFileMappingObject As IntPtr,
                                           dwDesiredAccess As UInteger,
                                           dwFileOffsetHigh As UInteger,
                                           dwFileOffsetLow As UInteger,
                                           dwNumberOfBytesToMap As UIntPtr) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function UnmapViewOfFile(lpBaseAddress As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function SetEvent(hEvent As IntPtr) As Boolean
    End Function

    Private Const FILE_MAP_READ As UInteger = &H4UI
    Private Const FILE_MAP_WRITE As UInteger = &H2UI
    Private Const DBWIN_BUFFER_SIZE As Integer = 4096

    ' ── State ─────────────────────────────────────────────────────────────────

    Private ReadOnly _targetPid As Integer
    Private _cts As CancellationTokenSource = Nothing
    Private _filterToTarget As Boolean = True  ' safe to read from bg thread (Boolean reads are atomic)

    ' ── Controls ──────────────────────────────────────────────────────────────

    Private WithEvents BtnStart As Button
    Private WithEvents BtnStop As Button
    Private WithEvents BtnClear As Button
    Private WithEvents ChkFilter As CheckBox
    Private TxtLog As Scintilla
    Private LblStatus As Label

    ' ── Constructor ───────────────────────────────────────────────────────────

    Public Sub New(targetPid As Integer)
        _targetPid = targetPid
        InitForm()
    End Sub

    Private Sub InitForm()
        Me.Text = $"Debug String Capture — PID {_targetPid}"
        Me.Size = New Drawing.Size(880, 580)
        Me.MinimumSize = New Drawing.Size(600, 350)
        Me.StartPosition = FormStartPosition.CenterScreen
        Me.AutoScaleMode = AutoScaleMode.Dpi
        Me.AutoScaleDimensions = New Drawing.SizeF(96.0!, 96.0!)

        ' Top toolbar panel
        Dim topPanel As New Panel() With {.Dock = DockStyle.Top, .Height = 42}

        BtnStart = New Button() With {
            .Text = "Start Capture", .Width = 110, .Left = 6, .Top = 7, .Height = 28
        }
        BtnStop = New Button() With {
            .Text = "Stop", .Width = 70, .Left = 120, .Top = 7, .Height = 28, .Enabled = False
        }
        BtnClear = New Button() With {
            .Text = "Clear", .Width = 70, .Left = 194, .Top = 7, .Height = 28
        }
        ChkFilter = New CheckBox() With {
            .Text = $"Filter to PID {_targetPid} only",
            .Left = 278, .Top = 10, .Width = 210, .AutoSize = True,
            .Checked = True
        }
        LblStatus = New Label() With {
            .Text = "Stopped.",
            .Left = 496, .Top = 12, .Width = 380, .AutoSize = True,
            .ForeColor = Drawing.Color.DimGray
        }

        topPanel.Controls.AddRange({BtnStart, BtnStop, BtnClear, ChkFilter, LblStatus})

        ' Log view — dark theme matches the DbgView-style black surface.
        TxtLog = CodeEditor.CreateLogView(darkTheme:=True)

        Me.Controls.Add(TxtLog)
        Me.Controls.Add(topPanel)
    End Sub

    ' ── Button handlers ───────────────────────────────────────────────────────

    Private Sub BtnStart_Click(sender As Object, e As EventArgs) Handles BtnStart.Click
        If _cts IsNot Nothing Then Return
        _filterToTarget = ChkFilter.Checked
        _cts = New CancellationTokenSource()
        BtnStart.Enabled = False
        BtnStop.Enabled = True
        SetStatus("Capturing…", Drawing.Color.ForestGreen)
        Task.Run(Sub() CaptureLoop(_cts.Token))
    End Sub

    Private Sub BtnStop_Click(sender As Object, e As EventArgs) Handles BtnStop.Click
        StopCapture()
    End Sub

    Private Sub BtnClear_Click(sender As Object, e As EventArgs) Handles BtnClear.Click
        CodeEditor.ClearLog(TxtLog)
    End Sub

    Private Sub ChkFilter_CheckedChanged(sender As Object, e As EventArgs) Handles ChkFilter.CheckedChanged
        _filterToTarget = ChkFilter.Checked
    End Sub

    Protected Overrides Sub OnFormClosing(e As FormClosingEventArgs)
        StopCapture()
        MyBase.OnFormClosing(e)
    End Sub

    Private Sub StopCapture()
        If _cts IsNot Nothing Then
            Dim prev = _cts
            _cts = Nothing
            Try
                prev.Cancel()
            Catch
            End Try
            ' Previous version only null'd _cts, which leaked the CTS until
            ' GC. Dispose on every Start/Stop cycle so a long session
            ' with repeated captures doesn't accumulate them.
            prev.Dispose()
        End If
        SetStatus("Stopped.", Drawing.Color.DimGray)
        ' Form may already have closed if StopCapture is called from the
        ' capture loop's tail after Finally.
        If Me.IsDisposed Then Return
        Try
            If InvokeRequired Then
                Invoke(Sub()
                           If Me.IsDisposed Then Return
                           BtnStart.Enabled = True
                           BtnStop.Enabled = False
                       End Sub)
            Else
                BtnStart.Enabled = True
                BtnStop.Enabled = False
            End If
        Catch
            ' Invoke can throw ObjectDisposedException on a form that
            ' finishes closing between the IsDisposed check and the
            ' marshaled call — swallow; nothing to update anyway.
        End Try
    End Sub

    Private Sub SetStatus(msg As String, color As Drawing.Color)
        If Me.IsDisposed Then Return
        Try
            If InvokeRequired Then
                Invoke(Sub() SetStatus(msg, color))
                Return
            End If
            LblStatus.Text = msg
            LblStatus.ForeColor = color
        Catch
        End Try
    End Sub

    ' ── Capture loop (background thread) ─────────────────────────────────────

    Private Sub CaptureLoop(token As CancellationToken)
        ' Build a world-accessible security descriptor once and reuse it for
        ' every kernel object we create.  This matters when ProcAnalyzer runs
        ' elevated (high IL): the default DACL would restrict access to
        ' Administrators only, so a medium-IL target process (or a packaged-app
        ' process with a filtered token) would get ACCESS_DENIED when its copy
        ' of ntdll tries to OpenEvent("DBWIN_BUFFER_READY") or
        ' OpenEvent("DBWIN_DATA_READY"), causing OutputDebugString to silently
        ' give up.
        Dim pSD As IntPtr = IntPtr.Zero
        Dim sa As New SECURITY_ATTRIBUTES() With {
            .nLength = Marshal.SizeOf(GetType(SECURITY_ATTRIBUTES)),
            .lpSecurityDescriptor = IntPtr.Zero,
            .bInheritHandle = 0
        }
        Dim hasSA As Boolean = ConvertStringSecurityDescriptorToSecurityDescriptor(
            "D:(A;;GA;;;WD)", 1UI, pSD, IntPtr.Zero)
        If hasSA Then sa.lpSecurityDescriptor = pSD

        ' All handles created below; freed in the Finally block.
        Dim hMapping As IntPtr = IntPtr.Zero
        Dim pView As IntPtr = IntPtr.Zero
        Dim hReady As IntPtr = IntPtr.Zero      ' DBWIN_BUFFER_READY
        Dim hDataReady As IntPtr = IntPtr.Zero  ' DBWIN_DATA_READY

        Try
            ' ── shared memory ─────────────────────────────────────────────────
            ' Buffer layout: [DWORD pid][ANSI msg up to 4092 bytes, null-terminated]
            If hasSA Then
                hMapping = CreateFileMappingWithSA(
                    New IntPtr(-1L), sa, PAGE_READWRITE, 0UI, CUInt(DBWIN_BUFFER_SIZE), "DBWIN_BUFFER")
            End If
            If hMapping = IntPtr.Zero Then
                hMapping = CreateFileMapping(
                    New IntPtr(-1L), IntPtr.Zero, PAGE_READWRITE, 0UI, CUInt(DBWIN_BUFFER_SIZE), "DBWIN_BUFFER")
            End If
            If hMapping = IntPtr.Zero Then
                AppendLog("[ERROR] CreateFileMapping(DBWIN_BUFFER) failed. Another capture tool may own it.")
                StopCapture()
                Return
            End If

            pView = MapViewOfFile(hMapping,
                                  FILE_MAP_READ Or FILE_MAP_WRITE,
                                  0UI, 0UI,
                                  New UIntPtr(CUInt(DBWIN_BUFFER_SIZE)))
            If pView = IntPtr.Zero Then
                AppendLog("[ERROR] MapViewOfFile failed.")
                StopCapture()
                Return
            End If

            ' ── events ────────────────────────────────────────────────────────
            ' DBWIN_BUFFER_READY — auto-reset, initially signaled.
            '   Signals to OutputDebugString senders that the buffer is free.
            '   ntdll waits on this before writing; we re-signal after each read.
            '
            ' DBWIN_DATA_READY — auto-reset, initially not signaled.
            '   ntdll signals this after writing; we wait on it.
            '
            ' NOTE: the event name MUST be "DBWIN_BUFFER_READY" (not "DBWIN_READY").
            ' ntdll's OutputDebugString looks up the exact name "DBWIN_BUFFER_READY"
            ' via OpenEvent; any other name means it can't find the event and
            ' silently discards the message.
            If hasSA Then
                hReady = CreateEventWithSA(sa, False, True, "DBWIN_BUFFER_READY")
                hDataReady = CreateEventWithSA(sa, False, False, "DBWIN_DATA_READY")
            End If
            If hReady = IntPtr.Zero Then
                hReady = CreateEvent(IntPtr.Zero, False, True, "DBWIN_BUFFER_READY")
            End If
            If hDataReady = IntPtr.Zero Then
                hDataReady = CreateEvent(IntPtr.Zero, False, False, "DBWIN_DATA_READY")
            End If

            If hReady = IntPtr.Zero OrElse hDataReady = IntPtr.Zero Then
                AppendLog("[ERROR] Could not create DBWIN events.")
                StopCapture()
                Return
            End If

            AppendLog($"[{DateTime.Now:HH:mm:ss}] Capture started. Waiting for OutputDebugString...")

            ' ── receive loop ──────────────────────────────────────────────────
            Do While Not token.IsCancellationRequested
                ' Poll with a short timeout so we can check the cancellation token.
                Dim wait = WaitForSingleObject(hDataReady, 500UI)

                If token.IsCancellationRequested Then Exit Do

                If wait = WAIT_OBJECT_0 Then
                    ' Read sender PID from first 4 bytes of buffer.
                    Dim senderPid As UInteger = CUInt(Marshal.ReadInt32(pView))

                    ' Read null-terminated ANSI message starting at byte 4.
                    Dim msg As String = Marshal.PtrToStringAnsi(New IntPtr(pView.ToInt64() + 4L))
                    If msg Is Nothing Then msg = ""
                    msg = msg.TrimEnd(vbCr, vbLf)

                    ' Release the buffer so the next sender can write.
                    SetEvent(hReady)

                    ' Skip if filtering by PID and this isn't the target.
                    If _filterToTarget AndAlso CInt(senderPid) <> _targetPid Then
                        Continue Do
                    End If

                    Dim ts = DateTime.Now.ToString("HH:mm:ss.fff")
                    AppendLog($"[{ts}] PID {senderPid}: {msg}")
                End If
            Loop

        Finally
            If hDataReady <> IntPtr.Zero Then CloseHandle(hDataReady)
            If hReady <> IntPtr.Zero Then CloseHandle(hReady)
            If pView <> IntPtr.Zero Then UnmapViewOfFile(pView)
            If hMapping <> IntPtr.Zero Then CloseHandle(hMapping)
            If pSD <> IntPtr.Zero Then LocalFree(pSD)
        End Try

        AppendLog($"[{DateTime.Now:HH:mm:ss}] Capture stopped.")
        StopCapture()
    End Sub

    Private Sub AppendLog(msg As String)
        ' Capture-loop runs on a background thread and can keep posting
        ' briefly after the form starts closing. IsDisposed check + try
        ' around Invoke keeps the final "Capture stopped" line from
        ' crashing the thread pool on a dead form.
        If Me.IsDisposed Then Return
        Try
            If InvokeRequired Then
                Invoke(Sub()
                           If Me.IsDisposed Then Return
                           CodeEditor.AppendLog(TxtLog, msg & vbCrLf)
                       End Sub)
                Return
            End If
            CodeEditor.AppendLog(TxtLog, msg & vbCrLf)
        Catch
        End Try
    End Sub

End Class
