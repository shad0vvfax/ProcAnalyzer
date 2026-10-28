Imports System.IO
Imports System.Threading.Tasks
Imports System.Text
Imports ScintillaNET

' Shellcode editor with live Iced disassembly.
' Accepts \x48\x31\xf6, x48x31xf6, 48 31 f6, 0x48,0x31,0xf6, or raw hex.
' Optionally injects into a target process when constructed with a PID.
Public Class ShellcodeInputForm
    Inherits Form

    ' ── State ─────────────────────────────────────────────────────────────────

    Private ReadOnly _targetPid As Integer    ' -1 = no target, editor-only mode
    Private ReadOnly _procName As String
    Private ReadOnly _debugAction As Action(Of String)  ' propagated to XExeAndXDll injectors so custom log sinks receive stub-level detail
    Private _disasmTimer As Timer             ' debounce timer for auto-disassemble
    Private _lastBytes() As Byte = {}        ' most recently parsed bytes

    ' Guard against a runaway file selection blowing up the hex formatter or
    ' Iced disassembler.  256 KB is far above any real shellcode payload
    ' (typical is < 4 KB) and low enough that formatting stays instant.
    Private Const MAX_LOAD_BYTES As Integer = 262144

    ' ── Controls ──────────────────────────────────────────────────────────────

    Private WithEvents TxtHex As Scintilla
    Private TxtDisasm As Scintilla
    Private WithEvents CmbBitness As ComboBox
    Private WithEvents BtnInject As Button
    Private WithEvents BtnLoad As Button
    Private WithEvents CmbMethod As ComboBox
    Private LblMethodHint As Label
    Private TxtStatus As Scintilla

    ' Rolling log state: transient entries (parse feedback, which re-fires on
    ' every debounce tick) replace the previous transient line so rapid typing
    ' doesn't drown out real events.  Persistent entries (loads, inject
    ' results, hard errors) always append.
    Private _statusLastLineTransient As Boolean = False
    Private _statusLastLineStart As Integer = 0
    Private Const STATUS_MAX_CHARS As Integer = 32768

    ' Per-color style slots in TxtStatus.  Scintilla style IDs 0–31 are
    ' free for user use; we allocate from 10 upward, one per unique
    ' colour SetStatus/SetTransientStatus is called with.
    Private ReadOnly _statusStyleByColor As New Dictionary(Of Integer, Integer)
    Private _nextStatusStyle As Integer = 10

    ' ── Constructor ───────────────────────────────────────────────────────────

    Public Sub New(Optional targetPid As Integer = -1,
                   Optional procName As String = "",
                   Optional debugAction As Action(Of String) = Nothing)
        _targetPid = targetPid
        _procName = procName
        _debugAction = debugAction
        InitForm()
    End Sub

    Private Sub InitForm()
        Me.Text = If(_targetPid > 0,
            $"Shellcode Editor — Inject into PID {_targetPid} ({_procName})",
            "Shellcode Editor")
        Me.Size = New Drawing.Size(1000, 620)
        Me.MinimumSize = New Drawing.Size(700, 400)
        Me.StartPosition = FormStartPosition.CenterScreen
        Me.AutoScaleMode = AutoScaleMode.Dpi
        Me.AutoScaleDimensions = New Drawing.SizeF(96.0!, 96.0!)

        ' ── Toolbar (two rows: controls, method hint) ─────────────────────────
        Dim toolbar As New Panel() With {.Dock = DockStyle.Top, .Height = 66}

        BtnLoad = New Button() With {
            .Text = "Load File...", .Width = 100, .Left = 6, .Top = 7, .Height = 28
        }

        Dim lblBitness As New Label() With {
            .Text = "Bitness:", .Left = 114, .Top = 12, .AutoSize = True
        }

        CmbBitness = New ComboBox() With {
            .Left = 174, .Top = 8, .Width = 72, .Height = 28,
            .DropDownStyle = ComboBoxStyle.DropDownList
        }
        CmbBitness.Items.AddRange({"x64", "x86"})
        CmbBitness.SelectedIndex = 0

        Dim lblMethod As New Label() With {
            .Text = "Method:", .Left = 254, .Top = 12, .AutoSize = True
        }

        CmbMethod = New ComboBox() With {
            .Left = 308, .Top = 8, .Width = 180, .Height = 28,
            .DropDownStyle = ComboBoxStyle.DropDownList
        }
        CmbMethod.Items.AddRange({"RWX + CreateRemoteThread", "APC (QueueUserAPC)", "Section View (NtCreate/MapView)"})
        CmbMethod.SelectedIndex = 0

        BtnInject = New Button() With {
            .Text = If(_targetPid > 0, $"Inject into PID {_targetPid}", "No Target"),
            .Width = 160, .Left = 496, .Top = 7, .Height = 28,
            .Enabled = _targetPid > 0,
            .BackColor = If(_targetPid > 0, Drawing.Color.IndianRed, Drawing.SystemColors.Control),
            .ForeColor = If(_targetPid > 0, Drawing.Color.White, Drawing.SystemColors.ControlText)
        }

        ' Row 2: method hint — describes whichever injection method is selected.
        ' Kept separate from LblStatus so switching methods can't clobber the
        ' operational feedback (parse errors, byte counts, inject results).
        LblMethodHint = New Label() With {
            .Left = 6, .Top = 42, .Height = 18,
            .Width = toolbar.Width - 12,
            .Anchor = AnchorStyles.Left Or AnchorStyles.Right Or AnchorStyles.Top,
            .ForeColor = Drawing.Color.DimGray,
            .Font = New Drawing.Font(Me.Font, Drawing.FontStyle.Italic)
        }

        toolbar.Controls.AddRange({BtnLoad, lblBitness, CmbBitness, lblMethod, CmbMethod, BtnInject, LblMethodHint})

        UpdateMethodHint()

        ' ── Bottom status log — colored, timestamped, retains history ─────────
        Dim statusPanel As New Panel() With {.Dock = DockStyle.Bottom, .Height = 130}

        Dim lblStatusHdr As New Label() With {
            .Text = "Status log",
            .Dock = DockStyle.Top, .Height = 20,
            .Font = New Drawing.Font(Me.Font, Drawing.FontStyle.Bold),
            .Padding = New Padding(2, 2, 0, 0)
        }
        TxtStatus = CodeEditor.CreateLogView(darkTheme:=False)
        statusPanel.Controls.Add(TxtStatus)
        statusPanel.Controls.Add(lblStatusHdr)

        ' ── Split container ───────────────────────────────────────────────────
        Dim split As New SplitContainer() With {
            .Dock = DockStyle.Fill,
            .Orientation = Orientation.Vertical
        }

        ' Left: hex input
        Dim lblHex As New Label() With {
            .Text = "Shellcode (any hex format)",
            .Dock = DockStyle.Top, .Height = 20,
            .Font = New Drawing.Font(Me.Font, Drawing.FontStyle.Bold),
            .Padding = New Padding(2, 2, 0, 0)
        }
        TxtHex = CodeEditor.CreateHexView(darkTheme:=True)
        split.Panel1.Controls.Add(TxtHex)
        split.Panel1.Controls.Add(lblHex)

        ' Right: disassembly output
        Dim lblDisasm As New Label() With {
            .Text = "Disassembly (Iced / NASM)",
            .Dock = DockStyle.Top, .Height = 20,
            .Font = New Drawing.Font(Me.Font, Drawing.FontStyle.Bold),
            .Padding = New Padding(2, 2, 0, 0)
        }
        TxtDisasm = CodeEditor.CreateAsmView(darkTheme:=True)
        split.Panel2.Controls.Add(TxtDisasm)
        split.Panel2.Controls.Add(lblDisasm)

        Me.Controls.Add(split)
        Me.Controls.Add(statusPanel)
        Me.Controls.Add(toolbar)

        AppendStatus("Paste shellcode on the left.", Drawing.Color.DimGray, isTransient:=True)

        ' ── Auto-disassemble timer (debounce 400 ms) ─────────────────────────
        _disasmTimer = New Timer() With {.Interval = 400}
        AddHandler _disasmTimer.Tick, AddressOf DisasmTimer_Tick
    End Sub

    ' ── Event handlers ────────────────────────────────────────────────────────

    Private Sub TxtHex_TextChanged(sender As Object, e As EventArgs) Handles TxtHex.TextChanged
        _disasmTimer.Stop()
        _disasmTimer.Start()
    End Sub

    Private Sub CmbBitness_SelectedIndexChanged(sender As Object, e As EventArgs) Handles CmbBitness.SelectedIndexChanged
        RunDisassembly()
    End Sub

    Private Sub DisasmTimer_Tick(sender As Object, e As EventArgs)
        _disasmTimer.Stop()
        RunDisassembly()
    End Sub

    Private Sub BtnLoad_Click(sender As Object, e As EventArgs) Handles BtnLoad.Click
        Using ofd As New OpenFileDialog()
            ofd.Title = "Load Shellcode"
            ofd.Filter = "Shellcode (*.bin;*.asm;*.s)|*.bin;*.asm;*.s|Binary Files (*.bin)|*.bin|NASM Source (*.asm;*.s)|*.asm;*.s|All Files (*.*)|*.*"
            ofd.InitialDirectory = System.IO.Path.GetDirectoryName(Application.ExecutablePath) & "\Includes\shellcode"
            If ofd.ShowDialog(Me) <> DialogResult.OK Then Return

            Dim path = ofd.FileName
            Dim ext = System.IO.Path.GetExtension(path).ToLowerInvariant()
            Dim isAsm As Boolean = (ext = ".asm" OrElse ext = ".s")

            Dim data() As Byte = {}
            If isAsm Then
                If Not TryAssembleWithNasm(path, data) Then Return
            Else
                ' Cap the load up front so a mispicked multi-MB file doesn't lock the
                ' UI in the hex formatter / Iced disassembler pipeline.
                Try
                    Dim fi As New FileInfo(path)
                    If fi.Length > MAX_LOAD_BYTES Then
                        SetStatus($"File too large ({fi.Length:N0} bytes; max {MAX_LOAD_BYTES:N0}).", Drawing.Color.OrangeRed)
                        Return
                    End If
                Catch ex As Exception
                    SetStatus($"Cannot stat file: {ex.Message}", Drawing.Color.OrangeRed)
                    Return
                End Try

                Try
                    data = File.ReadAllBytes(path)
                Catch ex As Exception
                    SetStatus($"Read failed: {ex.Message}", Drawing.Color.OrangeRed)
                    Return
                End Try
            End If

            ' Format as \xNN\xNN..., 16 bytes per line
            Dim sb As New StringBuilder(data.Length * 5)
            For i As Integer = 0 To data.Length - 1
                sb.Append($"\x{data(i):X2}")
                If (i + 1) Mod 16 = 0 AndAlso i < data.Length - 1 Then sb.AppendLine()
            Next
            CodeEditor.SetText(TxtHex, sb.ToString())
            SetStatus($"Loaded {data.Length:N0} bytes from {System.IO.Path.GetFileName(ofd.FileName)}.",
                      Drawing.Color.SteelBlue)
        End Using
    End Sub

    Private Sub CmbMethod_SelectedIndexChanged(sender As Object, e As EventArgs) Handles CmbMethod.SelectedIndexChanged
        UpdateMethodHint()
    End Sub

    Private Sub UpdateMethodHint()
        If LblMethodHint Is Nothing OrElse CmbMethod Is Nothing Then Return
        Select Case CmbMethod.SelectedIndex
            Case 1
                LblMethodHint.Text = "APC: shellcode runs when a thread enters an alertable wait. Target can crash"
            Case 2
                LblMethodHint.Text = "Section View: no VirtualAllocEx / WriteProcessMemory in the target; view is RX only."
            Case Else
                LblMethodHint.Text = "RWX + CreateRemoteThread: allocates RWX memory and spawns a new remote thread at the entry point."
        End Select
    End Sub

    Private Sub BtnInject_Click(sender As Object, e As EventArgs) Handles BtnInject.Click
        If _lastBytes Is Nothing OrElse _lastBytes.Length = 0 Then
            SetStatus("Nothing to inject — enter or load shellcode first.", Drawing.Color.OrangeRed)
            Return
        End If

        Dim methodIdx = CmbMethod.SelectedIndex
        Dim useApc = methodIdx = 1
        Dim useSection = methodIdx = 2
        Dim methodLabel As String
        If useApc Then
            methodLabel = "APC (QueueUserAPC)"
        ElseIf useSection Then
            methodLabel = "Section View (NtCreate/MapView)"
        Else
            methodLabel = "RWX + CreateRemoteThread"
        End If

        ' Arch sanity check — an x86 blob queued into a WOW64 thread (or an
        ' x64 blob into a 32-bit target) faults the moment execution reaches
        ' it.  ApcInject warns internally; mirror the check here so both
        ' methods surface the same guard, and let the operator confirm they
        ' intended the mismatch rather than silently crashing the target.
        Dim editorIs64 As Boolean = CmbBitness.SelectedIndex = 0
        Dim targetIs32 As Boolean = XExeAndXDll.IsRemoteProcess32Bit(_targetPid)
        Dim archMismatch As Boolean = (editorIs64 AndAlso targetIs32) OrElse (Not editorIs64 AndAlso Not targetIs32)
        Dim archWarn As String = ""
        If archMismatch Then
            archWarn = vbCrLf & vbCrLf &
                       $"WARNING: bitness mismatch — editor is {(If(editorIs64, "x64", "x86"))} but target PID {_targetPid} is " &
                       $"{(If(targetIs32, "32-bit (WOW64)", "64-bit"))}.  Execution will fault on the first instruction."
        End If

        Dim confirm = MessageBox.Show(
            Me,
            $"Inject {_lastBytes.Length} byte(s) into PID {_targetPid} ({_procName}) via {methodLabel}?{archWarn}",
            "Confirm Shellcode Injection",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning)
        If confirm <> DialogResult.Yes Then Return

        Dim result As InjectionResult
        If useApc Then
            result = XExeAndXDll.ApcInject(_targetPid, _lastBytes, debugAction:=_debugAction)
        ElseIf useSection Then
            result = XExeAndXDll.InjectShellcodeViaSection(_targetPid, _lastBytes, debugAction:=_debugAction)
        Else
            result = XExeAndXDll.InjectShellcode(_targetPid, _lastBytes, debugAction:=_debugAction)
        End If

        If result.Succeeded Then
            SetStatus($"Injected ({methodLabel}): {result.Message}", Drawing.Color.LimeGreen)
        Else
            SetStatus($"Failed: {result.Message}", Drawing.Color.OrangeRed)
        End If
    End Sub

    ' ── Parse and disassemble ─────────────────────────────────────────────────

    Private Sub RunDisassembly()
        If TxtHex Is Nothing OrElse TxtDisasm Is Nothing Then Return
        Dim raw = TxtHex.Text
        If String.IsNullOrWhiteSpace(raw) Then
            _lastBytes = {}
            CodeEditor.SetText(TxtDisasm, "")
            SetTransientStatus("Paste shellcode on the left.", Drawing.Color.DimGray)
            Return
        End If

        Dim bytes() As Byte = Nothing
        Dim parseErr As String = ""
        If Not TryParseShellcode(raw, bytes, parseErr) Then
            _lastBytes = {}
            CodeEditor.SetText(TxtDisasm, "")
            SetTransientStatus($"Parse error: {parseErr}", Drawing.Color.OrangeRed)
            Return
        End If

        _lastBytes = bytes
        Dim bitness As Integer = If(CmbBitness.SelectedIndex = 0, 64, 32)

        ' 5000 is a generous ceiling for pasted shellcode — covers full
        ' Metasploit stages and reflective-loader bodies with headroom —
        ' while still bounding the StringBuilder growth for pathological
        ' pastes (someone drops in a megabyte of RWX dump by accident).
        Dim instrs = PeInspector.DisassembleBytes(bytes, 0UL, bitness, 0L, maxInstructions:=5000)

        Dim sb As New StringBuilder()
        For Each di In instrs
            If Not String.IsNullOrEmpty(di.Text) Then
                sb.AppendLine(di.Text)
            Else
                Dim offsetStr = $"{di.RVA:X4}"
                Dim bytesCol = di.Bytes.PadRight(18)
                Dim mnemonicCol = di.Mnemonic.PadRight(8)
                sb.AppendLine($"{offsetStr}  {bytesCol}  {mnemonicCol}{di.Operands}")
            End If
        Next

        ' SetText resets the scroll to position 0, so no explicit
        ' ScrollToCaret follow-up is needed the way the TextBox path did.
        CodeEditor.SetText(TxtDisasm, sb.ToString())

        SetTransientStatus($"{bytes.Length} bytes  |  {instrs.Count} instruction(s)  |  {bitness}-bit",
                           Drawing.Color.DimGray)
    End Sub

    ' Accepts all common shellcode hex formats:
    '   \x48\x31\xf6\x56      (C/Python escape)
    '   x48x31xf6x56          (no backslash)
    '   48 31 f6 56            (space-separated)
    '   48,31,f6,56            (comma-separated)
    '   0x48,0x31,0xf6         (0x prefix)
    '   4831f65648             (raw hex run)
    Private Shared Function TryParseShellcode(input As String,
                                               ByRef result() As Byte,
                                               ByRef errMsg As String) As Boolean
        result = Nothing
        errMsg = ""

        ' Normalise: strip \x and x prefixes, 0x prefixes, then collect hex digit pairs
        Dim s = input.Trim()

        ' Replace \xNN or xNN → NN (with optional preceding delimiters)
        s = System.Text.RegularExpressions.Regex.Replace(s, "\\x([0-9A-Fa-f]{2})", "$1")
        s = System.Text.RegularExpressions.Regex.Replace(s, "\bx([0-9A-Fa-f]{2})", "$1")
        s = System.Text.RegularExpressions.Regex.Replace(s, "0x([0-9A-Fa-f]{2})", "$1")

        ' Strip all non-hex characters (spaces, commas, newlines, etc.)
        s = System.Text.RegularExpressions.Regex.Replace(s, "[^0-9A-Fa-f]", "")

        If s.Length = 0 Then
            errMsg = "No hex digits found."
            Return False
        End If
        If s.Length Mod 2 <> 0 Then
            errMsg = $"Odd number of hex digits ({s.Length}) — incomplete byte at end."
            Return False
        End If

        Dim bytes(s.Length \ 2 - 1) As Byte
        Try
            For i As Integer = 0 To bytes.Length - 1
                bytes(i) = Convert.ToByte(s.Substring(i * 2, 2), 16)
            Next
        Catch ex As Exception
            errMsg = $"Hex parse error: {ex.Message}"
            Return False
        End Try

        result = bytes
        Return True
    End Function

    ' ── NASM integration ─────────────────────────────────────────────────────
    ' Assemble a .asm/.s source with `nasm -f bin` into the raw bytes it emits.
    ' Returns True on success (data populated).  On failure, logs the reason
    ' (nasm not found, non-zero exit, timeout, unreadable output) and returns
    ' False so the caller can bail without a further status message.
    Private Function TryAssembleWithNasm(asmPath As String, ByRef data() As Byte) As Boolean
        data = Nothing

        Dim nasm = FindNasmExe()
        If nasm Is Nothing Then
            SetStatus("nasm.exe not found. Install NASM (nasm.us), add it to PATH, or drop nasm.exe into Includes\.",
                      Drawing.Color.OrangeRed)
            Return False
        End If

        ' Emit the .bin next to the .asm so it persists as a build artifact
        ' (same behaviour as running `nasm -f bin foo.asm -o foo.bin` by hand).
        Dim outPath = System.IO.Path.Combine(
            System.IO.Path.GetDirectoryName(asmPath),
            System.IO.Path.GetFileNameWithoutExtension(asmPath) & ".bin")

        Try
            Dim psi As New Diagnostics.ProcessStartInfo(nasm) With {
                .UseShellExecute = False,
                .CreateNoWindow = True,
                .RedirectStandardError = True,
                .RedirectStandardOutput = True,
                .WorkingDirectory = System.IO.Path.GetDirectoryName(asmPath)
            }
            psi.ArgumentList.Add("-f")
            psi.ArgumentList.Add("bin")
            psi.ArgumentList.Add("-o")
            psi.ArgumentList.Add(outPath)
            psi.ArgumentList.Add(asmPath)

            Using p = Diagnostics.Process.Start(psi)
                If p Is Nothing Then
                    SetStatus("Failed to launch nasm.exe.", Drawing.Color.OrangeRed)
                    Return False
                End If
                Dim stderrTask = p.StandardError.ReadToEndAsync()
                Dim stdoutTask = p.StandardOutput.ReadToEndAsync()
                If Not p.WaitForExit(15000) Then
                    Try : p.Kill() : Catch : End Try
                    SetStatus("nasm timed out (>15s).", Drawing.Color.OrangeRed)
                    Return False
                End If
                Dim stderr = stderrTask.Result.Trim()
                If p.ExitCode <> 0 Then
                    ' NASM diagnostics on stderr already carry file:line info.
                    Dim detail = If(String.IsNullOrEmpty(stderr), $"exit {p.ExitCode}", stderr)
                    SetStatus($"nasm error: {detail}", Drawing.Color.OrangeRed)
                    Return False
                End If
                If Not String.IsNullOrEmpty(stderr) Then
                    ' Warnings still make it to stderr even on success — surface them.
                    SetStatus($"nasm: {stderr}", Drawing.Color.DarkGoldenrod)
                End If
            End Using

            Dim fi As New FileInfo(outPath)
            If Not fi.Exists Then
                SetStatus("nasm produced no output file.", Drawing.Color.OrangeRed)
                Return False
            End If
            If fi.Length > MAX_LOAD_BYTES Then
                SetStatus($"Assembled output too large ({fi.Length:N0} bytes; max {MAX_LOAD_BYTES:N0}).",
                          Drawing.Color.OrangeRed)
                Return False
            End If

            data = File.ReadAllBytes(outPath)
            SetStatus($"Assembled → {System.IO.Path.GetFileName(outPath)} ({data.Length:N0} bytes).",
                      Drawing.Color.SteelBlue)
            Return True

        Catch ex As Exception
            SetStatus($"nasm invocation failed: {ex.Message}", Drawing.Color.OrangeRed)
            Return False
        End Try
    End Function

    ' Locate nasm.exe: bundled → PATH → common install locations.
    Private Shared Function FindNasmExe() As String
        Dim exeDir = System.IO.Path.GetDirectoryName(Application.ExecutablePath)
        Dim candidates As New List(Of String) From {
            System.IO.Path.Combine(exeDir, "Includes", "nasm.exe"),
            System.IO.Path.Combine(exeDir, "nasm.exe")
        }

        Dim pathVar = Environment.GetEnvironmentVariable("PATH")
        If Not String.IsNullOrEmpty(pathVar) Then
            For Each pathDir In pathVar.Split(System.IO.Path.PathSeparator)
                If Not String.IsNullOrWhiteSpace(pathDir) Then
                    Try
                        candidates.Add(System.IO.Path.Combine(pathDir.Trim(), "nasm.exe"))
                    Catch
                    End Try
                End If
            Next
        End If

        Dim pf = Environment.GetEnvironmentVariable("ProgramFiles")
        Dim pfx86 = Environment.GetEnvironmentVariable("ProgramFiles(x86)")
        If Not String.IsNullOrEmpty(pf) Then candidates.Add(System.IO.Path.Combine(pf, "NASM", "nasm.exe"))
        If Not String.IsNullOrEmpty(pfx86) Then candidates.Add(System.IO.Path.Combine(pfx86, "NASM", "nasm.exe"))

        For Each c In candidates
            Try
                If File.Exists(c) Then Return c
            Catch
            End Try
        Next
        Return Nothing
    End Function

    ' Persistent event — always appended (loads, inject results, hard errors).
    Private Sub SetStatus(msg As String, color As Drawing.Color)
        AppendStatus(msg, color, isTransient:=False)
    End Sub

    ' Transient event — replaces the previous transient line if one is at the
    ' tail of the log.  Used for parse feedback that re-fires per keystroke.
    Private Sub SetTransientStatus(msg As String, color As Drawing.Color)
        AppendStatus(msg, color, isTransient:=True)
    End Sub

    Private Sub AppendStatus(msg As String, color As Drawing.Color, isTransient As Boolean)
        If TxtStatus Is Nothing Then Return
        Dim line = $"[{DateTime.Now:HH:mm:ss}] {msg}" & Environment.NewLine

        ' CreateLogView starts read-only; drop that for the write pass the
        ' way CodeEditor.AppendLog does, otherwise SCI_REPLACESEL is a
        ' no-op on this document.
        Dim wasReadOnly = TxtStatus.ReadOnly
        TxtStatus.ReadOnly = False
        Try
            ' Replace the previous transient tail line if one is pending.
            If _statusLastLineTransient AndAlso _statusLastLineStart <= TxtStatus.TextLength Then
                TxtStatus.DeleteRange(_statusLastLineStart, TxtStatus.TextLength - _statusLastLineStart)
            End If

            ' Trim from the front if the log is getting huge — keep it bounded so
            ' a long editing session with rapid parse ticks doesn't grow forever.
            If TxtStatus.TextLength > STATUS_MAX_CHARS Then
                Dim trimCount = TxtStatus.TextLength - (STATUS_MAX_CHARS \ 2)
                TxtStatus.DeleteRange(0, trimCount)
            End If

            Dim startPos = TxtStatus.TextLength
            _statusLastLineStart = startPos
            TxtStatus.AppendText(line)

            Dim styleIdx = GetOrCreateStatusStyle(color)
            TxtStatus.StartStyling(startPos)
            TxtStatus.SetStyling(line.Length, styleIdx)

            _statusLastLineTransient = isTransient
            TxtStatus.GotoPosition(TxtStatus.TextLength)
            TxtStatus.ScrollCaret()
        Finally
            TxtStatus.ReadOnly = wasReadOnly
        End Try
    End Sub

    ' Allocate (or reuse) a Scintilla style slot for a given per-line
    ' colour.  Font/size inherit from Style.Default via StyleClearAll in
    ' CreateLogView, so we only override the foreground.
    Private Function GetOrCreateStatusStyle(color As Drawing.Color) As Integer
        Dim key = color.ToArgb()
        Dim idx As Integer
        If _statusStyleByColor.TryGetValue(key, idx) Then Return idx
        idx = _nextStatusStyle
        _nextStatusStyle += 1
        TxtStatus.Styles(idx).ForeColor = color
        _statusStyleByColor(key) = idx
        Return idx
    End Function

    Protected Overrides Sub OnShown(e As EventArgs)
        MyBase.OnShown(e)
        ' Apply splitter constraints now that the container has its real pixel width.
        Dim sc = Controls.OfType(Of SplitContainer)().FirstOrDefault()
        If sc IsNot Nothing Then
            sc.Panel1MinSize = 150
            sc.Panel2MinSize = 150
            sc.SplitterDistance = CInt(sc.Width * 0.5)
        End If
    End Sub

    Protected Overrides Sub OnFormClosed(e As FormClosedEventArgs)
        _disasmTimer.Dispose()
        MyBase.OnFormClosed(e)
    End Sub

End Class
