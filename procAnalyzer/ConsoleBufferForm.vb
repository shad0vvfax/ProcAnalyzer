Option Strict Off
Option Infer On

Imports System.IO
Imports System.Runtime.InteropServices
Imports System.Text
Imports ScintillaNET

' Reads a target console app's screen buffer by attaching to its
' console with AttachConsole(pid), opening CONOUT$, and calling
' ReadConsoleOutputCharacterW.  Detaches with FreeConsole when the
' form closes.
'
' Constraints of the underlying API:
'   • Only one console can be attached to a caller at a time; every
'     capture pass does FreeConsole → AttachConsole → read → detach so
'     multiple ConsoleBufferForms don't fight.  We serialize with a
'     static lock; a live-refresh window won't starve another one that
'     briefly wants a snapshot.
'   • AttachConsole fails on GUI targets (no console at all) with
'     ERROR_INVALID_HANDLE; we report that cleanly rather than looping.
'   • Target's screen buffer is process-shared with its conhost, so
'     reads are always current — no cache to invalidate.
'
' The ProcAnalyzer host is a WinExe with no console of its own, so
' Attach/Free doesn't disturb any of our own I/O.  A hypothetical
' console-based build would need to save and restore the caller's
' STD_* handles across each pass; we don't bother because it's moot.
Public Class ConsoleBufferForm
    Inherits Form

    Private ReadOnly _pid As Integer
    Private ReadOnly _procName As String

    Private WithEvents _timer As New Timer()
    Private _txt As Scintilla
    Private _btnStartStop As Button
    Private _btnSnapshot As Button
    Private _btnCopy As Button
    Private _btnSave As Button
    Private _cbInterval As ComboBox
    Private _rbVisible As RadioButton
    Private _rbAll As RadioButton
    Private _lblStatus As Label

    Private _running As Boolean = False

    ' Global serialization for all Attach/Free/read cycles across the
    ' whole app.  Every call to CaptureBuffer takes this; contention
    ' is short (a few ms per capture) so a naked lock is fine.
    Private Shared ReadOnly ConsoleLock As New Object()

    Public Sub New(pid As Integer, procName As String)
        _pid = pid
        _procName = If(procName, "?")
        InitializeUi()
    End Sub

    Private Sub InitializeUi()
        Me.Text = $"Console Buffer — PID {_pid} ({_procName})"
        Me.Size = New Size(1000, 620)
        Me.MinimumSize = New Size(600, 300)

        Dim tbl As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 1,
            .RowCount = 3,
            .Padding = New Padding(6)
        }
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        Me.Controls.Add(tbl)

        Dim top As New FlowLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .FlowDirection = FlowDirection.LeftToRight,
            .WrapContents = False,
            .AutoSize = True,
            .Margin = New Padding(0, 0, 0, 6)
        }
        top.Controls.Add(New Label() With {.Text = "Refresh:", .AutoSize = True, .Margin = New Padding(0, 6, 4, 0)})
        _cbInterval = New ComboBox() With {
            .DropDownStyle = ComboBoxStyle.DropDownList,
            .Width = 90,
            .Margin = New Padding(0, 2, 12, 0)
        }
        _cbInterval.Items.AddRange(New Object() {"250 ms", "500 ms", "1 s", "2 s", "5 s"})
        _cbInterval.SelectedIndex = 1

        _rbVisible = New RadioButton() With {.Text = "Visible window", .Checked = True, .AutoSize = True, .Margin = New Padding(0, 4, 8, 0)}
        _rbAll = New RadioButton() With {.Text = "Entire buffer", .AutoSize = True, .Margin = New Padding(0, 4, 12, 0)}

        _btnStartStop = New Button() With {.Text = "Start Live", .AutoSize = True, .Margin = New Padding(0, 0, 6, 0)}
        _btnSnapshot = New Button() With {.Text = "Snapshot", .AutoSize = True, .Margin = New Padding(0, 0, 6, 0)}
        _btnCopy = New Button() With {.Text = "Copy", .AutoSize = True, .Margin = New Padding(0, 0, 6, 0)}
        ' Explicit Margin — without it, the default (3,3,3,3) leaves
        ' 3 px of top padding that makes Save render lower than its
        ' siblings inside the FlowLayoutPanel.
        _btnSave = New Button() With {.Text = "Save…", .AutoSize = True, .Margin = New Padding(0, 0, 0, 0)}

        top.Controls.Add(_cbInterval)
        top.Controls.Add(_rbVisible)
        top.Controls.Add(_rbAll)
        top.Controls.Add(_btnStartStop)
        top.Controls.Add(_btnSnapshot)
        top.Controls.Add(_btnCopy)
        top.Controls.Add(_btnSave)
        tbl.Controls.Add(top, 0, 0)

        _txt = CodeEditor.CreateLogView(darkTheme:=True)
        tbl.Controls.Add(_txt, 0, 1)

        _lblStatus = New Label() With {.Dock = DockStyle.Fill, .AutoEllipsis = True, .Text = "Ready. Click Snapshot or Start Live.", .TextAlign = ContentAlignment.MiddleLeft}
        tbl.Controls.Add(_lblStatus, 0, 2)

        AddHandler _btnStartStop.Click, AddressOf OnStartStop
        AddHandler _btnSnapshot.Click, Sub(s, e) DoOneCapture()
        ' Clipboard.SetText can throw under RDP / Citrix / locked clipboard
        ' races; wrap to keep an unhandled exception off the UI pump.
        AddHandler _btnCopy.Click, Sub(s, e)
                                       If String.IsNullOrEmpty(_txt.Text) Then Return
                                       Try
                                           Clipboard.SetText(_txt.Text)
                                       Catch ex As Exception
                                           AppUtils.Log("ConsoleBuffer", $"Clipboard copy failed: {ex.Message}")
                                       End Try
                                   End Sub
        AddHandler _btnSave.Click, AddressOf OnSave
        AddHandler _cbInterval.SelectedIndexChanged, Sub(s, e) If _running Then _timer.Interval = ParseInterval()
        AddHandler Me.FormClosed, Sub(s, e)
                                      StopLive()
                                      ' System.Windows.Forms.Timer is a Component
                                      ' but we never added it to Me.Components, so
                                      ' WinForms' auto-dispose doesn't reach it.
                                      ' Release the OS timer handle explicitly.
                                      Try
                                          _timer.Dispose()
                                      Catch
                                      End Try
                                  End Sub
    End Sub

    Private Function ParseInterval() As Integer
        Select Case _cbInterval.SelectedIndex
            Case 0 : Return 250
            Case 1 : Return 500
            Case 2 : Return 1000
            Case 3 : Return 2000
            Case 4 : Return 5000
            Case Else : Return 500
        End Select
    End Function

    Private Sub OnStartStop(sender As Object, e As EventArgs)
        If _running Then
            StopLive()
        Else
            _timer.Interval = ParseInterval()
            _timer.Start()
            _running = True
            _btnStartStop.Text = "Stop Live"
            DoOneCapture()
        End If
    End Sub

    Private Sub StopLive()
        If Not _running Then Return
        _timer.Stop()
        _running = False
        _btnStartStop.Text = "Start Live"
    End Sub

    Private Sub _timer_Tick(sender As Object, e As EventArgs) Handles _timer.Tick
        DoOneCapture()
    End Sub

    Private Sub DoOneCapture()
        ' Pre-flight target-exists check.  If the target went away
        ' between ticks, AttachConsole returns ERROR_INVALID_PARAMETER
        ' (87) rather than a "hard stop"-flagged error, so without this
        ' the live loop would spin forever on a dead PID.
        If TargetHasExited() Then
            _lblStatus.Text = $"PID {_pid} has exited."
            StopLive()
            Return
        End If

        Dim wantAll = _rbAll.Checked
        Dim result As CaptureResult
        Try
            result = CaptureBuffer(_pid, wantAll)
        Catch ex As Exception
            _lblStatus.Text = $"Capture failed: {ex.Message}"
            StopLive()
            Return
        End Try

        If Not result.Ok Then
            _lblStatus.Text = result.Error
            ' Live loop bailing out on transient errors would be
            ' annoying (e.g., target briefly blocked our Attach) — but
            ' a hard "no console attached" isn't transient, so stop.
            If result.HardStop Then StopLive()
            Return
        End If

        ' Only redraw if content changed, so scroll position sticks
        ' when nothing is happening on the target's console.
        If _txt.Text <> result.Text Then
            Dim savedTop = _txt.FirstVisibleLine
            _txt.ReadOnly = False
            Try
                _txt.Text = result.Text
            Finally
                _txt.ReadOnly = True
            End Try
            _txt.EmptyUndoBuffer()
            ' Jump to the last line so live output stays in view; when
            ' paused, restore the top-visible line so the user's scroll
            ' offset survives the redraw.
            If _running Then
                _txt.GotoPosition(_txt.TextLength)
                _txt.ScrollCaret()
            Else
                _txt.LineScroll(savedTop - _txt.FirstVisibleLine, 0)
            End If
        End If

        _lblStatus.Text = $"{result.Cols} × {result.Rows}   cursor=({result.CursorX},{result.CursorY})   captured at {DateTime.Now:HH:mm:ss.fff}"
    End Sub

    Private Sub OnSave(sender As Object, e As EventArgs)
        Using sfd As New SaveFileDialog()
            sfd.Title = "Save Console Buffer"
            sfd.Filter = "Text (*.txt)|*.txt|All files (*.*)|*.*"
            sfd.FileName = $"conbuf_pid{_pid}_{DateTime.Now:yyyyMMdd_HHmmss}.txt"
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return
            ' File.WriteAllText can throw on full disk, read-only path,
            ' permission denied, path too long, etc. Catch so an IO error
            ' lands in the log + status bar instead of as an unhandled
            ' exception on the UI thread.
            Try
                File.WriteAllText(sfd.FileName, _txt.Text)
                AppUtils.Log("ConsoleBuffer", $"saved → {sfd.FileName}")
                _lblStatus.Text = $"Saved to {sfd.FileName}"
            Catch ex As Exception
                AppUtils.Log("ConsoleBuffer", $"save failed: {ex.Message}")
                _lblStatus.Text = $"Save failed: {ex.Message}"
            End Try
        End Using
    End Sub

    ' ═════════════════════════════════════════════════════════════════════
    ' Native capture
    ' ═════════════════════════════════════════════════════════════════════

    Private Structure CaptureResult
        Public Ok As Boolean
        Public [Error] As String
        Public HardStop As Boolean       ' true when it's not worth retrying
        Public Text As String
        Public Cols As Integer
        Public Rows As Integer
        Public CursorX As Integer
        Public CursorY As Integer
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure COORD
        Public X As Short
        Public Y As Short
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure SMALL_RECT
        Public Left As Short
        Public Top As Short
        Public Right As Short
        Public Bottom As Short
    End Structure

    <StructLayout(LayoutKind.Sequential)>
    Private Structure CONSOLE_SCREEN_BUFFER_INFO
        Public dwSize As COORD
        Public dwCursorPosition As COORD
        Public wAttributes As UShort
        Public srWindow As SMALL_RECT
        Public dwMaximumWindowSize As COORD
    End Structure

    Private Const GENERIC_READ As UInteger = &H80000000UI
    Private Const GENERIC_WRITE As UInteger = &H40000000UI
    Private Const FILE_SHARE_READ As UInteger = &H1UI
    Private Const FILE_SHARE_WRITE As UInteger = &H2UI
    Private Const OPEN_EXISTING As UInteger = 3UI
    Private Const INVALID_HANDLE_VALUE As Long = -1

    Private Const ERROR_INVALID_HANDLE As Integer = 6
    Private Const ERROR_ACCESS_DENIED As Integer = 5
    Private Const ERROR_GEN_FAILURE As Integer = 31
    ' AttachConsole raises this when the PID doesn't exist — same shape
    ' as ERROR_INVALID_HANDLE from a "no console at all" GUI target, but
    ' a different reason (target is dead vs. never had a console).
    Private Const ERROR_INVALID_PARAMETER As Integer = 87
    Private Const ATTACH_PARENT_PROCESS As UInteger = &HFFFFFFFFUI

    ' Cheap per-tick check so the live loop stops instead of spinning
    ' on AttachConsole failures forever after the target exits.
    Private Function TargetHasExited() As Boolean
        Try
            Using p = Process.GetProcessById(_pid)
                Return p.HasExited
            End Using
        Catch
            Return True
        End Try
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function AttachConsole(dwProcessId As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function FreeConsole() As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function GetConsoleWindow() As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function SetConsoleCtrlHandler(handler As IntPtr, add As Boolean) As Boolean
    End Function

    <DllImport("kernel32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Shared Function CreateFileW(lpFileName As String,
                                        dwDesiredAccess As UInteger,
                                        dwShareMode As UInteger,
                                        lpSecurityAttributes As IntPtr,
                                        dwCreationDisposition As UInteger,
                                        dwFlagsAndAttributes As UInteger,
                                        hTemplateFile As IntPtr) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function CloseHandle(h As IntPtr) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function GetConsoleScreenBufferInfo(hConsoleOutput As IntPtr,
                                                       ByRef lpConsoleScreenBufferInfo As CONSOLE_SCREEN_BUFFER_INFO) As Boolean
    End Function

    <DllImport("kernel32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Shared Function ReadConsoleOutputCharacterW(hConsoleOutput As IntPtr,
                                                         lpCharacter As Char(),
                                                         nLength As UInteger,
                                                         dwReadCoord As COORD,
                                                         ByRef lpNumberOfCharsRead As UInteger) As Boolean
    End Function

    Private Shared Function CaptureBuffer(pid As Integer, wantAll As Boolean) As CaptureResult
        Dim r As New CaptureResult
        SyncLock ConsoleLock
            ' Belt-and-braces: if we somehow still hold a console from
            ' a previous failed cycle, drop it before trying to attach.
            FreeConsole()

            ' Ignore Ctrl+C events while attached so the target's
            ' shortcut can't kill us.  NULL handler + Add=TRUE means
            ' "eat the signal."
            SetConsoleCtrlHandler(IntPtr.Zero, True)

            If Not AttachConsole(CUInt(pid)) Then
                Dim err = Marshal.GetLastWin32Error()
                r.Error = ClassifyAttachError(err, pid)
                ' Hard-stop the live loop when the failure means "no
                ' point in retrying": target has no console at all
                ' (ERROR_INVALID_HANDLE) or target is gone
                ' (ERROR_INVALID_PARAMETER).
                r.HardStop = (err = ERROR_INVALID_HANDLE) OrElse (err = ERROR_INVALID_PARAMETER)
                SetConsoleCtrlHandler(IntPtr.Zero, False)
                Return r
            End If

            Dim hOut As IntPtr = IntPtr.Zero
            Try
                hOut = CreateFileW("CONOUT$",
                                   GENERIC_READ Or GENERIC_WRITE,
                                   FILE_SHARE_READ Or FILE_SHARE_WRITE,
                                   IntPtr.Zero, OPEN_EXISTING, 0UI, IntPtr.Zero)
                If hOut.ToInt64() = INVALID_HANDLE_VALUE OrElse hOut = IntPtr.Zero Then
                    r.Error = $"CreateFile(CONOUT$) failed (err {Marshal.GetLastWin32Error()})"
                    Return r
                End If

                Dim csbi As New CONSOLE_SCREEN_BUFFER_INFO()
                If Not GetConsoleScreenBufferInfo(hOut, csbi) Then
                    r.Error = $"GetConsoleScreenBufferInfo failed (err {Marshal.GetLastWin32Error()})"
                    Return r
                End If

                ' Decide the read window:
                '   Visible  → srWindow rectangle only (what a user
                '              would see on the target's console right
                '              now, exclusive of scrollback).
                '   Entire   → the full buffer, from (0,0) to
                '              (dwSize.X-1, dwSize.Y-1) — this includes
                '              all off-screen scrollback.  Can be many
                '              MB on a busy console.
                Dim cols As Integer = csbi.dwSize.X
                Dim startRow As Integer = 0
                Dim rowCount As Integer
                If wantAll Then
                    rowCount = csbi.dwSize.Y
                Else
                    startRow = csbi.srWindow.Top
                    rowCount = csbi.srWindow.Bottom - csbi.srWindow.Top + 1
                End If

                Dim sb As New StringBuilder(cols * rowCount + rowCount)
                Dim rowBuf(cols - 1) As Char
                For y = startRow To startRow + rowCount - 1
                    Dim read As UInteger = 0
                    Dim coord As New COORD With {.X = 0, .Y = CShort(y)}
                    If Not ReadConsoleOutputCharacterW(hOut, rowBuf, CUInt(cols), coord, read) Then
                        Continue For
                    End If
                    ' Trim trailing spaces per row so the display isn't
                    ' padded to full width; the raw buffer is always
                    ' space-filled to dwSize.X.
                    Dim line = New String(rowBuf, 0, CInt(Math.Min(read, CUInt(cols)))).TrimEnd()
                    sb.AppendLine(line)
                Next

                r.Ok = True
                r.Text = sb.ToString()
                r.Cols = cols
                r.Rows = rowCount
                r.CursorX = csbi.dwCursorPosition.X
                r.CursorY = csbi.dwCursorPosition.Y
                Return r
            Finally
                If hOut <> IntPtr.Zero AndAlso hOut.ToInt64() <> INVALID_HANDLE_VALUE Then
                    CloseHandle(hOut)
                End If
                FreeConsole()
                SetConsoleCtrlHandler(IntPtr.Zero, False)
            End Try
        End SyncLock
    End Function

    Private Shared Function ClassifyAttachError(err As Integer, pid As Integer) As String
        Select Case err
            Case ERROR_INVALID_HANDLE
                Return $"PID {pid} has no console (GUI app, or hasn't started one yet)."
            Case ERROR_ACCESS_DENIED
                Return $"PID {pid} is on a different session / higher integrity — Attach denied."
            Case ERROR_GEN_FAILURE
                Return $"AttachConsole reported ERROR_GEN_FAILURE (target may be exiting)."
            Case ERROR_INVALID_PARAMETER
                Return $"PID {pid} does not exist (target exited)."
            Case Else
                Return $"AttachConsole failed for PID {pid} (err {err})."
        End Select
    End Function

End Class
