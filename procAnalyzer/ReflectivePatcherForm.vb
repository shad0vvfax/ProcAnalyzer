Option Strict Off
Option Infer On

Imports System.IO

' UI for ReflectiveLoaderPatcher.  One input DLL, one output DLL, a "Patch"
' button, and a log pane that captures every step of the surgery so an
' operator can see exactly what happened to the image.
'
' Code-only form (no .Designer.vb), matching DeleteOnRebootForm's shape.
Public Class ReflectivePatcherForm
    Inherits Form

    Private ReadOnly _txtInput As TextBox
    Private ReadOnly _btnBrowseInput As Button
    Private ReadOnly _txtOutput As TextBox
    Private ReadOnly _btnBrowseOutput As Button
    Private ReadOnly _txtSection As TextBox
    Private ReadOnly _chkOverwrite As CheckBox
    Private ReadOnly _btnPatch As Button
    Private ReadOnly _btnBuildLoaders As Button
    Private ReadOnly _btnOpenLoaderDir As Button
    Private ReadOnly _txtLog As TextBox
    Private ReadOnly _lblStatus As Label

    Public Sub New()
        Me.Text = "Patch DLL — Add Reflective Loader"
        Me.Size = New Size(900, 620)
        Me.MinimumSize = New Size(720, 420)
        Me.StartPosition = FormStartPosition.CenterParent

        ' 3-column layout: [Label | stretchy content | trailing button].
        ' Rows with more than three controls pack them into a nested
        ' FlowLayoutPanel so they stay visually grouped rather than spraying
        ' across the whole window.
        Dim root As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 3,
            .RowCount = 6,
            .Padding = New Padding(10)
        }
        root.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        root.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100))
        root.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        root.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        root.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        root.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        root.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        root.RowStyles.Add(New RowStyle(SizeType.Percent, 100))
        root.RowStyles.Add(New RowStyle(SizeType.AutoSize))

        ' Row 0: input picker
        root.Controls.Add(New Label() With {.Text = "Input DLL:", .AutoSize = True, .Anchor = AnchorStyles.Left, .Margin = New Padding(0, 6, 8, 0)}, 0, 0)
        _txtInput = New TextBox() With {.Dock = DockStyle.Fill, .Margin = New Padding(0, 3, 4, 3)}
        AddHandler _txtInput.TextChanged, AddressOf OnInputChanged
        root.Controls.Add(_txtInput, 1, 0)
        _btnBrowseInput = New Button() With {.Text = "Browse…", .AutoSize = True, .Margin = New Padding(0, 0, 0, 0)}
        AddHandler _btnBrowseInput.Click, AddressOf OnBrowseInput
        root.Controls.Add(_btnBrowseInput, 2, 0)

        ' Row 1: output picker
        root.Controls.Add(New Label() With {.Text = "Output:", .AutoSize = True, .Anchor = AnchorStyles.Left, .Margin = New Padding(0, 6, 8, 0)}, 0, 1)
        _txtOutput = New TextBox() With {.Dock = DockStyle.Fill, .Margin = New Padding(0, 3, 4, 3)}
        root.Controls.Add(_txtOutput, 1, 1)
        _btnBrowseOutput = New Button() With {.Text = "Browse…", .AutoSize = True, .Margin = New Padding(0, 0, 0, 0)}
        AddHandler _btnBrowseOutput.Click, AddressOf OnBrowseOutput
        root.Controls.Add(_btnBrowseOutput, 2, 1)

        ' Row 2: section name + overwrite checkbox (packed left), "Open
        ' loader folder" kept in col 2 so it right-edges with the Browse
        ' buttons above it.
        root.Controls.Add(New Label() With {.Text = "Section name:", .AutoSize = True, .Anchor = AnchorStyles.Left, .Margin = New Padding(0, 6, 8, 0)}, 0, 2)
        Dim sectionCluster As New FlowLayoutPanel() With {
            .AutoSize = True,
            .FlowDirection = FlowDirection.LeftToRight,
            .Anchor = AnchorStyles.Left,
            .Margin = New Padding(0, 0, 0, 0),
            .WrapContents = False
        }
        _txtSection = New TextBox() With {
            .Text = ".rload",
            .Width = 100,
            .Margin = New Padding(0, 3, 12, 3)
        }
        sectionCluster.Controls.Add(_txtSection)
        _chkOverwrite = New CheckBox() With {
            .Text = "Overwrite output",
            .AutoSize = True,
            .Margin = New Padding(0, 6, 0, 0)
        }
        sectionCluster.Controls.Add(_chkOverwrite)
        root.Controls.Add(sectionCluster, 1, 2)
        _btnOpenLoaderDir = New Button() With {.Text = "Open loader folder", .AutoSize = True, .Margin = New Padding(0, 0, 0, 0)}
        AddHandler _btnOpenLoaderDir.Click, AddressOf OnOpenLoaderDir
        root.Controls.Add(_btnOpenLoaderDir, 2, 2)

        ' Row 3: action buttons (Patch + Build loader blobs), packed in a
        ' FlowLayoutPanel so they sit next to each other at the form's left
        ' edge with a fixed gap, independent of column widths.
        Dim actionBar As New FlowLayoutPanel() With {
            .AutoSize = True,
            .FlowDirection = FlowDirection.LeftToRight,
            .Anchor = AnchorStyles.Left,
            .Margin = New Padding(0, 10, 0, 6),
            .WrapContents = False
        }
        _btnPatch = New Button() With {
            .Text = "Patch →",
            .AutoSize = True,
            .Padding = New Padding(16, 4, 16, 4),
            .Margin = New Padding(0, 0, 12, 0)
        }
        AddHandler _btnPatch.Click, AddressOf OnPatch
        actionBar.Controls.Add(_btnPatch)

        _btnBuildLoaders = New Button() With {
            .Text = "Build loader blobs",
            .AutoSize = True,
            .Padding = New Padding(8, 4, 8, 4),
            .Margin = New Padding(0, 0, 0, 0)
        }
        AddHandler _btnBuildLoaders.Click, AddressOf OnBuildLoaders
        actionBar.Controls.Add(_btnBuildLoaders)

        root.Controls.Add(actionBar, 0, 3)
        root.SetColumnSpan(actionBar, 3)

        ' Row 4: log (both scrollbars — individual log lines carry absolute
        ' paths that overflow the form's width at typical sizes).
        _txtLog = New TextBox() With {
            .Dock = DockStyle.Fill,
            .Multiline = True,
            .ScrollBars = ScrollBars.Both,
            .ReadOnly = True,
            .Font = New Font("Consolas", 9.5F),
            .WordWrap = False
        }
        root.Controls.Add(_txtLog, 0, 4)
        root.SetColumnSpan(_txtLog, 3)

        ' Row 5: status
        _lblStatus = New Label() With {
            .AutoSize = False,
            .Dock = DockStyle.Fill,
            .TextAlign = ContentAlignment.MiddleLeft,
            .Height = 24
        }
        root.Controls.Add(_lblStatus, 0, 5)
        root.SetColumnSpan(_lblStatus, 3)

        Me.Controls.Add(root)

        LogLine("Reflective-loader patcher ready.")
        LogLine("Blobs directory: " & ReflectiveLoaderPatcher.GetLoaderBlobsDirectory())
        LogLine("  x64 loader: " & IfBlobState(True))
        LogLine("  x86 loader: " & IfBlobState(False))
        LogLine("")
        If Not (ReflectiveLoaderPatcher.LoaderBlobExists(True) AndAlso ReflectiveLoaderPatcher.LoaderBlobExists(False)) Then
            LogLine("One or both loader blobs are missing — press ""Build loader blobs"" to produce them.")
            LogLine("(Needs a Visual Studio / Build Tools install with the C++ workload.)")
        Else
            LogLine("Pick an input DLL and press Patch — the bitness of the DLL picks the blob.")
        End If
    End Sub

    Private Function IfBlobState(is64 As Boolean) As String
        Dim p = ReflectiveLoaderPatcher.GetLoaderBlobPath(is64)
        If ReflectiveLoaderPatcher.LoaderBlobExists(is64) Then
            Dim fi As New FileInfo(p)
            Return $"present ({fi.Length:N0} bytes) — {p}"
        Else
            Return "MISSING — " & p
        End If
    End Function

    Private Sub OnBrowseInput(sender As Object, e As EventArgs)
        Using ofd As New OpenFileDialog()
            ofd.Title = "Select DLL to patch"
            ofd.Filter = "DLL (*.dll)|*.dll|All Files (*.*)|*.*"
            ofd.CheckFileExists = True
            If ofd.ShowDialog(Me) <> DialogResult.OK Then Return
            _txtInput.Text = ofd.FileName
        End Using
    End Sub

    Private Sub OnInputChanged(sender As Object, e As EventArgs)
        ' Auto-suggest an output path of the form <input>_reflective.dll —
        ' only when the output box is empty or mirrors a prior auto-suggestion
        ' (so a user who's already edited it doesn't get stomped).
        If String.IsNullOrEmpty(_txtInput.Text) Then Return
        Dim current = _txtOutput.Text
        If Not String.IsNullOrEmpty(current) AndAlso
           Not current.EndsWith("_reflective.dll", StringComparison.OrdinalIgnoreCase) Then
            Return
        End If
        Try
            Dim dir = Path.GetDirectoryName(_txtInput.Text)
            Dim name = Path.GetFileNameWithoutExtension(_txtInput.Text)
            _txtOutput.Text = Path.Combine(dir, name & "_reflective.dll")
        Catch
            ' Invalid path characters — leave output alone, user will fix.
        End Try
    End Sub

    Private Sub OnBrowseOutput(sender As Object, e As EventArgs)
        Using sfd As New SaveFileDialog()
            sfd.Title = "Save patched DLL as"
            sfd.Filter = "DLL (*.dll)|*.dll|All Files (*.*)|*.*"
            sfd.OverwritePrompt = False  ' we have our own overwrite checkbox
            If Not String.IsNullOrEmpty(_txtOutput.Text) Then
                sfd.FileName = _txtOutput.Text
            End If
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return
            _txtOutput.Text = sfd.FileName
        End Using
    End Sub

    Private Sub OnOpenLoaderDir(sender As Object, e As EventArgs)
        Dim dir = ReflectiveLoaderPatcher.GetLoaderBlobsDirectory()
        If String.IsNullOrEmpty(dir) Then
            MessageBox.Show(Me, "Could not resolve the running exe's Includes\reflective folder.",
                            "Open Loader Folder", MessageBoxButtons.OK, MessageBoxIcon.Warning)
            Return
        End If
        Try
            Directory.CreateDirectory(dir)
            Process.Start(New ProcessStartInfo(dir) With {.UseShellExecute = True})
        Catch ex As Exception
            MessageBox.Show(Me, "Failed to open folder: " & ex.Message, "Open Loader Folder",
                            MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End Try
    End Sub

    Private Sub OnBuildLoaders(sender As Object, e As EventArgs)
        _btnBuildLoaders.Enabled = False
        _btnPatch.Enabled = False
        _lblStatus.Text = "Building loader blobs…"
        Try
            LogLine("")
            LogLine("─── Build loader blobs ───────────────────────────────────")
            Dim r = ReflectiveLoaderPatcher.BuildLoaderBlobs(Sub(m) AppUtils.Log("ReflectiveBuild", m))
            For Each line In r.Log
                LogLine("  " & line)
            Next
            If r.Success Then
                LogLine("OK — " & r.Message)
                _lblStatus.Text = r.Message
                LogLine("")
                LogLine("  x64 loader: " & IfBlobState(True))
                LogLine("  x86 loader: " & IfBlobState(False))
                AppUtils.Log("ReflectiveBuild", r.Message)
            Else
                LogLine("FAILED — " & r.Message)
                _lblStatus.Text = "Build failed: " & r.Message
                AppUtils.Log("ReflectiveBuild", "Build failed: " & r.Message)
            End If
        Catch ex As Exception
            LogLine("EXCEPTION — " & ex.ToString())
            _lblStatus.Text = "Exception: " & ex.Message
        Finally
            _btnBuildLoaders.Enabled = True
            _btnPatch.Enabled = True
        End Try
    End Sub

    Private Sub OnPatch(sender As Object, e As EventArgs)
        _btnPatch.Enabled = False
        _lblStatus.Text = "Patching…"
        Try
            Dim opts As New ReflectiveLoaderPatcher.PatchOptions() With {
                .InputPath = _txtInput.Text.Trim(),
                .OutputPath = _txtOutput.Text.Trim(),
                .SectionName = If(String.IsNullOrWhiteSpace(_txtSection.Text), ".rload", _txtSection.Text.Trim()),
                .OverwriteOutput = _chkOverwrite.Checked
            }
            LogLine("")
            LogLine("─── Patch run ─────────────────────────────────────────────")
            Dim r = ReflectiveLoaderPatcher.Patch(opts)
            For Each line In r.Log
                LogLine("  " & line)
            Next
            If r.Success Then
                LogLine($"OK — ReflectiveLoader @ RVA 0x{r.LoaderRva:X8} ({r.Bitness}); exports {r.ExportCountOriginal} → {r.ExportCountFinal}.")
                _lblStatus.Text = "Patched: " & opts.OutputPath
                AppUtils.Log("ReflectivePatcher", $"Patched ""{opts.InputPath}"" → ""{opts.OutputPath}"" ({r.Bitness}, RVA 0x{r.LoaderRva:X}).")
            Else
                LogLine("FAILED — " & r.Message)
                _lblStatus.Text = "Failed: " & r.Message
                AppUtils.Log("ReflectivePatcher", "Patch failed: " & r.Message)
            End If
        Catch ex As Exception
            LogLine("EXCEPTION — " & ex.ToString())
            _lblStatus.Text = "Exception: " & ex.Message
        Finally
            _btnPatch.Enabled = True
        End Try
    End Sub

    Private Sub LogLine(s As String)
        If _txtLog Is Nothing Then Return
        _txtLog.AppendText(s & Environment.NewLine)
    End Sub

End Class
