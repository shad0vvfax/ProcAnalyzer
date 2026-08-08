Imports System.IO
Imports System.Threading
Imports System.Threading.Tasks

' ---------------------------------------------------------------------------
' BatchScanForm — scan a folder recursively, showing per-file results in a
' grid as they complete. Deliberately runs one file at a time on a single
' background worker: MalwareScanner reads whole files into memory (for
' entropy/hashing), and letting many run in parallel across a full drive is
' the fast path to swap thrash and out-of-memory. Sequential is fast enough
' for triage workloads and keeps memory usage bounded.
'
' Double-clicking a completed row opens the full MalwareScanReportForm for
' that file. Cancel is honored between files, not mid-scan — an individual
' scan of a very large file is on the order of a few seconds and cancelling
' mid-scan would leave the ScanResult partial.
' ---------------------------------------------------------------------------
Public Class BatchScanForm
    Inherits Form

    Private _dgv As DataGridView
    Private _txtFolder As TextBox
    Private _btnBrowse As Button
    Private _btnStart As Button
    Private _btnStop As Button
    Private _btnClose As Button
    Private _txtFilter As TextBox
    Private _chkRecurse As CheckBox
    Private _lblStatus As ToolStripStatusLabel
    Private _lblProgress As ToolStripStatusLabel
    Private _progressBar As ToolStripProgressBar
    Private _status As StatusStrip

    Private _cts As CancellationTokenSource
    Private _running As Boolean

    Public Sub New()
        InitDialog()
    End Sub

    Public Sub New(startFolder As String)
        InitDialog()
        If Not String.IsNullOrEmpty(startFolder) Then _txtFolder.Text = startFolder
    End Sub

    Private Sub InitDialog()
        Me.AutoScaleDimensions = New SizeF(96.0!, 96.0!)
        Me.AutoScaleMode = AutoScaleMode.Dpi
        Me.Text = "Batch malware scan"
        Me.Width = 1100
        Me.Height = 640
        Me.MinimumSize = New Size(900, 500)
        Me.StartPosition = FormStartPosition.CenterParent
        Me.Font = New Font("Segoe UI", 9.0!)

        ' Two stacked TableLayoutPanels — one per row — instead of a single
        ' TLP with row-spanning cells. In a single TLP the columns are
        ' shared across rows, so an "Extensions:" label in row 1 was
        ' constraining the Folder textbox's width in row 0, pushing the
        ' Browse button into the middle of the form. Separate TLPs give
        ' each row its own independent column budget.
        Dim row1 As New TableLayoutPanel() With {
            .Dock = DockStyle.Top,
            .ColumnCount = 3,
            .RowCount = 1,
            .Padding = New Padding(8, 8, 8, 0),
            .Height = 38,
            .AutoSize = False
        }
        row1.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))         ' "Folder:" label
        row1.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))  ' folder textbox
        row1.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))         ' Browse
        row1.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))

        Dim lblFolder As New Label() With {.Text = "Folder:", .AutoSize = True,
                                            .Anchor = AnchorStyles.Left Or AnchorStyles.Right,
                                            .TextAlign = ContentAlignment.MiddleRight,
                                            .Padding = New Padding(0, 4, 6, 0)}
        _txtFolder = New TextBox() With {.Dock = DockStyle.Fill, .Margin = New Padding(0, 3, 6, 3)}
        _btnBrowse = New Button() With {.Text = "Browse...", .AutoSize = True,
                                         .Margin = New Padding(0),
                                         .MinimumSize = New Size(90, 26),
                                         .Anchor = AnchorStyles.Left Or AnchorStyles.Right}
        row1.Controls.Add(lblFolder, 0, 0)
        row1.Controls.Add(_txtFolder, 1, 0)
        row1.Controls.Add(_btnBrowse, 2, 0)

        Dim row2 As New TableLayoutPanel() With {
            .Dock = DockStyle.Top,
            .ColumnCount = 5,
            .RowCount = 1,
            .Padding = New Padding(8, 4, 8, 8),
            .Height = 42,
            .AutoSize = False
        }
        row2.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))          ' Recurse checkbox
        row2.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))   ' spacer (grows to fill)
        row2.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))          ' "Extensions:" label
        row2.ColumnStyles.Add(New ColumnStyle(SizeType.Absolute, 260.0!))  ' extensions textbox
        row2.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))          ' Start/Stop pair
        row2.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))

        _chkRecurse = New CheckBox() With {.Text = "Recurse into subfolders", .AutoSize = True,
                                            .Checked = True, .Margin = New Padding(0, 6, 12, 0),
                                            .Anchor = AnchorStyles.Left Or AnchorStyles.Right}
        Dim lblFilter As New Label() With {.Text = "Extensions:", .AutoSize = True,
                                            .Anchor = AnchorStyles.Left Or AnchorStyles.Right,
                                            .TextAlign = ContentAlignment.MiddleRight,
                                            .Padding = New Padding(0, 4, 6, 0)}
        _txtFilter = New TextBox() With {.Dock = DockStyle.Fill,
                                          .Text = ".exe;.dll;.sys;.ocx;.drv;.cpl;.scr",
                                          .Margin = New Padding(0, 3, 6, 3)}

        ' Start/Stop in a small FlowLayoutPanel so they stay glued together.
        ' WrapContents=False is essential: the FlowLayoutPanel default wraps
        ' contents onto a second row the moment the panel is even one pixel
        ' narrower than the two buttons want, and the result is Stop stacked
        ' under Start instead of next to it.
        Dim btnPanel As New FlowLayoutPanel() With {
            .AutoSize = True, .AutoSizeMode = AutoSizeMode.GrowAndShrink,
            .FlowDirection = FlowDirection.LeftToRight,
            .WrapContents = False,
            .Margin = New Padding(0), .Anchor = AnchorStyles.Left Or AnchorStyles.Right
        }
        _btnStart = New Button() With {.Text = "Start", .MinimumSize = New Size(80, 26),
                                        .Margin = New Padding(0, 0, 6, 0)}
        _btnStop = New Button() With {.Text = "Stop", .MinimumSize = New Size(80, 26),
                                       .Margin = New Padding(0), .Enabled = False}
        btnPanel.Controls.AddRange({_btnStart, _btnStop})

        row2.Controls.Add(_chkRecurse, 0, 0)
        ' Col 1 is an empty spacer that stretches — pushes the following
        ' controls to the right side of the row.
        row2.Controls.Add(New Label() With {.AutoSize = False, .Margin = New Padding(0)}, 1, 0)
        row2.Controls.Add(lblFilter, 2, 0)
        row2.Controls.Add(_txtFilter, 3, 0)
        row2.Controls.Add(btnPanel, 4, 0)

        _dgv = New DataGridView() With {
            .Dock = DockStyle.Fill, .ReadOnly = True,
            .AllowUserToAddRows = False, .AllowUserToDeleteRows = False,
            .AllowUserToResizeRows = False, .RowHeadersVisible = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            .AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None
        }
        _dgv.Columns.Add("colPath", "File")
        _dgv.Columns.Add("colScore", "Score")
        _dgv.Columns.Add("colRisk", "Risk")
        _dgv.Columns.Add("colFindings", "Findings")
        _dgv.Columns.Add("colSig", "Signature")
        _dgv.Columns.Add("colSha256", "SHA256")
        _dgv.Columns("colPath").AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill
        _dgv.Columns("colScore").Width = 60
        _dgv.Columns("colRisk").Width = 90
        _dgv.Columns("colFindings").Width = 70
        _dgv.Columns("colSig").Width = 140
        _dgv.Columns("colSha256").Width = 240
        AppUtils.EnableDoubleBuffering(_dgv)
        AddHandler _dgv.CellDoubleClick, AddressOf Dgv_CellDoubleClick

        ' StatusStrip layout: [Idle status | ...spring spacer... | progressbar | count]
        ' Using an empty Spring=True label as a spacer is more reliable than
        ' setting Alignment=Right on individual items — that flag is honored
        ' inconsistently and often leaves right-side items rendered next to
        ' the left ones instead of at the right edge.
        _status = New StatusStrip() With {.Dock = DockStyle.Bottom,
                                           .SizingGrip = False}
        _lblStatus = New ToolStripStatusLabel() With {.Text = "Idle.",
                                                      .AutoSize = True,
                                                      .TextAlign = ContentAlignment.MiddleLeft}
        Dim spacer As New ToolStripStatusLabel() With {.Spring = True, .Text = ""}
        _progressBar = New ToolStripProgressBar() With {.Style = ProgressBarStyle.Continuous,
                                                        .Width = 240}
        _lblProgress = New ToolStripStatusLabel() With {.Text = "",
                                                        .AutoSize = False,
                                                        .Width = 80,
                                                        .TextAlign = ContentAlignment.MiddleRight}
        _status.Items.AddRange(New ToolStripItem() {_lblStatus, spacer, _progressBar, _lblProgress})

        ' _btnClose stays hidden — the form is a plain X-to-close window;
        ' Escape maps to it via CancelButton for keyboard-driven close.
        _btnClose = New Button() With {.Text = "Close", .DialogResult = DialogResult.OK,
                                        .Visible = False}
        Me.Controls.Add(_btnClose)
        Me.CancelButton = _btnClose

        AddHandler _btnBrowse.Click, AddressOf BtnBrowse_Click
        AddHandler _btnStart.Click, AddressOf BtnStart_Click
        AddHandler _btnStop.Click, AddressOf BtnStop_Click

        ' Dock add-order matters: Fill first, then Top/Bottom so the docked
        ' edges carve their space out of what Fill claimed. And within the
        ' Top stack, later-added panels sit closer to the docked edge, so
        ' add row2 BEFORE row1 to end up with [row1][row2][grid][status].
        Me.SuspendLayout()
        Me.Controls.Add(_dgv)
        Me.Controls.Add(row2)
        Me.Controls.Add(row1)
        Me.Controls.Add(_status)
        Me.ResumeLayout(True)

        AddHandler Me.Shown, Sub(s, e) AppUtils.FreezeFillColumn(_dgv.Columns("colPath"))
    End Sub

    Private Sub BtnBrowse_Click(sender As Object, e As EventArgs)
        Using fbd As New FolderBrowserDialog() With {.Description = "Choose a folder to scan"}
            If Not String.IsNullOrEmpty(_txtFolder.Text) AndAlso Directory.Exists(_txtFolder.Text) Then
                fbd.SelectedPath = _txtFolder.Text
            End If
            If fbd.ShowDialog(Me) = DialogResult.OK Then _txtFolder.Text = fbd.SelectedPath
        End Using
    End Sub

    Private Async Sub BtnStart_Click(sender As Object, e As EventArgs)
        If _running Then Return
        Dim folder = _txtFolder.Text.Trim()
        If String.IsNullOrEmpty(folder) OrElse Not Directory.Exists(folder) Then
            MessageBox.Show(Me, "Pick a folder first.", "Batch scan",
                            MessageBoxButtons.OK, MessageBoxIcon.Information)
            Return
        End If

        Dim exts As New HashSet(Of String)(
            _txtFilter.Text.Split({";"c, ","c}, StringSplitOptions.RemoveEmptyEntries).
                Select(Function(s) s.Trim().ToLowerInvariant()),
            StringComparer.OrdinalIgnoreCase)
        Dim recurse = _chkRecurse.Checked

        _dgv.Rows.Clear()
        _cts = New CancellationTokenSource()
        _btnStart.Enabled = False
        _btnStop.Enabled = True
        _btnBrowse.Enabled = False
        _running = True

        Try
            _lblStatus.Text = "Enumerating..."
            Application.DoEvents()
            Dim files = Await Task.Run(Function() EnumerateFiles(folder, recurse, exts, _cts.Token))
            _progressBar.Maximum = Math.Max(1, files.Count)
            _progressBar.Value = 0
            Dim processed As Integer = 0

            For Each path In files
                If _cts.Token.IsCancellationRequested Then Exit For
                _lblStatus.Text = $"Scanning: {path}"
                _lblProgress.Text = $"{processed + 1}/{files.Count}"
                Application.DoEvents()

                Dim result As MalwareScanner.ScanResult = Nothing
                Try
                    result = Await Task.Run(Function() MalwareScanner.ScanPeFile(path))
                Catch ex As Exception
                    AppUtils.Log($"Batch scan error on {path}: {ex.Message}")
                End Try

                If result IsNot Nothing Then
                    Dim idx = _dgv.Rows.Add(path, result.Score, result.RiskLabel,
                                             result.Findings.Count, result.SignatureStatus, result.Sha256)
                    _dgv.Rows(idx).Tag = result
                    _dgv.Rows(idx).DefaultCellStyle.BackColor = ColorForScore(result.Score)
                    If result.Score >= 60 Then _dgv.Rows(idx).DefaultCellStyle.ForeColor = Color.White
                End If

                processed += 1
                _progressBar.Value = Math.Min(processed, _progressBar.Maximum)
            Next

            If _cts.Token.IsCancellationRequested Then
                _lblStatus.Text = $"Cancelled after {processed}/{files.Count} file(s)."
            Else
                _lblStatus.Text = $"Done. Scanned {processed} file(s)."
            End If
        Catch ex As Exception
            AppUtils.Log($"Batch scan failed: {ex.Message}")
            _lblStatus.Text = $"Failed: {ex.Message}"
        Finally
            _btnStart.Enabled = True
            _btnStop.Enabled = False
            _btnBrowse.Enabled = True
            _running = False
        End Try
    End Sub

    Private Sub BtnStop_Click(sender As Object, e As EventArgs)
        If _cts IsNot Nothing Then _cts.Cancel()
        _btnStop.Enabled = False
        _lblStatus.Text = "Stopping (will finish current file)..."
    End Sub

    Private Sub Dgv_CellDoubleClick(sender As Object, e As DataGridViewCellEventArgs)
        If e.RowIndex < 0 Then Return
        Dim r = TryCast(_dgv.Rows(e.RowIndex).Tag, MalwareScanner.ScanResult)
        If r Is Nothing Then Return
        Dim frm As New MalwareScanReportForm(r)
        frm.Show(Me)
    End Sub

    ' Best-effort enumeration — silently skips folders we don't have
    ' permission to read rather than failing the whole scan. Using the
    ' iterator overload of Directory.EnumerateFiles would be nicer but its
    ' error-handling is all-or-nothing; hand-walking gives us per-dir
    ' recovery for the ProgramData / System Volume Information style
    ' folders every user hits when scanning C:\.
    Private Shared Function EnumerateFiles(root As String, recurse As Boolean,
                                           exts As HashSet(Of String),
                                           ct As CancellationToken) As List(Of String)
        Dim result As New List(Of String)
        Dim stack As New Stack(Of String)
        stack.Push(root)
        While stack.Count > 0 AndAlso Not ct.IsCancellationRequested
            Dim dir = stack.Pop()
            Try
                For Each f In Directory.EnumerateFiles(dir)
                    If ct.IsCancellationRequested Then Exit For
                    If exts.Contains(IO.Path.GetExtension(f).ToLowerInvariant()) Then result.Add(f)
                Next
            Catch
            End Try
            If Not recurse Then Continue While
            Try
                For Each d In Directory.EnumerateDirectories(dir)
                    stack.Push(d)
                Next
            Catch
            End Try
        End While
        Return result
    End Function

    Private Function ColorForScore(score As Integer) As Color
        Select Case score
            Case 0 To 14 : Return SystemColors.Window
            Case 15 To 34 : Return Color.FromArgb(40, 93, 120)
            Case 35 To 59 : Return Color.FromArgb(150, 130, 20)
            Case 60 To 79 : Return Color.FromArgb(180, 90, 20)
            Case Else : Return Color.FromArgb(140, 20, 20)
        End Select
    End Function

End Class
