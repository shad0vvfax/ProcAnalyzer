Option Strict Off
Option Infer On

Imports System.IO
Imports System.Net
Imports System.Net.Http
Imports System.Text
Imports System.Threading

' Gobuster-style directory brute-forcer.  Takes a base URL + a wordlist
' (+ optional extension list), issues concurrent HTTP requests for each
' candidate path and shows every response whose status code matches the
' user's filter set.  All requests are made through a single HttpClient
' (with an overridable UA and a redirect-follow toggle) so the process
' does not exhaust ephemeral sockets when the wordlist is big.
'
' Code-only form — no .Designer.vb, matches PortScannerForm / RpcViewerForm.
Public Class DirBusterForm
    Inherits Form

    Private ReadOnly _txtBaseUrl As TextBox
    Private ReadOnly _txtWordlist As TextBox
    Private ReadOnly _btnPickWordlist As Button
    Private ReadOnly _txtExtensions As TextBox
    Private ReadOnly _txtStatusCodes As TextBox
    Private ReadOnly _txtUserAgent As TextBox
    Private ReadOnly _numConcurrency As NumericUpDown
    Private ReadOnly _numTimeout As NumericUpDown
    Private ReadOnly _numRate As NumericUpDown
    Private ReadOnly _chkFollowRedirects As CheckBox
    Private ReadOnly _btnStart As Button
    Private ReadOnly _btnStop As Button
    Private ReadOnly _btnCopy As Button
    Private ReadOnly _dgv As DataGridView
    Private ReadOnly _lblStatus As Label
    Private ReadOnly _progress As ToolStripProgressBar
    Private ReadOnly _statusStrip As StatusStrip

    Private _cts As CancellationTokenSource
    Private _scanTask As Task

    ' Global rate-limit state, shared across every worker for the current
    ' scan.  _rateGapMs is the minimum spacing between two HTTP requests
    ' (0 = unlimited); _rateGate serializes reads/writes to _nextTickMs.
    Private _rateGate As New SemaphoreSlim(1, 1)
    Private _rateGapMs As Integer = 0
    Private _nextTickMs As Long = 0

    Public Sub New()
        Me.Text = "Directory Buster"
        Me.Size = New Size(1100, 680)
        Me.MinimumSize = New Size(760, 460)
        Me.StartPosition = FormStartPosition.Manual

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

        ' ── Two-row toolbar so all the knobs fit ───────────────────────
        Dim toolbar As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 8,
            .RowCount = 2,
            .AutoSize = True,
            .Margin = New Padding(0, 0, 0, 4)
        }
        For i = 0 To 7
            toolbar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        Next
        toolbar.ColumnStyles(1) = New ColumnStyle(SizeType.Percent, 100.0!)
        toolbar.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        toolbar.RowStyles.Add(New RowStyle(SizeType.AutoSize))

        ' Row 0
        Dim lblUrl As New Label() With {.Text = "Base URL:", .AutoSize = True, .Anchor = AnchorStyles.Left, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(0, 6, 6, 0)}
        _txtBaseUrl = New TextBox() With {
            .Anchor = AnchorStyles.Left Or AnchorStyles.Right,
            .Font = New Font("Consolas", 9.0!),
            .PlaceholderText = "https://example.com/"
        }
        Dim lblWl As New Label() With {.Text = "Wordlist:", .AutoSize = True, .Anchor = AnchorStyles.Left, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 6, 6, 0)}
        _txtWordlist = New TextBox() With {
            .Anchor = AnchorStyles.Left,
            .Font = New Font("Consolas", 9.0!),
            .Width = 320,
            .PlaceholderText = "path to newline-separated wordlist"
        }
        _btnPickWordlist = New Button() With {.Text = "…", .AutoSize = True, .Anchor = AnchorStyles.Left, .Margin = New Padding(4, 0, 12, 0)}
        Dim lblExt As New Label() With {.Text = "Extensions:", .AutoSize = True, .Anchor = AnchorStyles.Left, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(0, 6, 6, 0)}
        _txtExtensions = New TextBox() With {
            .Anchor = AnchorStyles.Left,
            .Font = New Font("Consolas", 9.0!),
            .Width = 200,
            .PlaceholderText = "php,html,txt (blank = none)"
        }

        toolbar.Controls.Add(lblUrl, 0, 0)
        toolbar.Controls.Add(_txtBaseUrl, 1, 0)
        toolbar.Controls.Add(lblWl, 2, 0)
        toolbar.Controls.Add(_txtWordlist, 3, 0)
        toolbar.Controls.Add(_btnPickWordlist, 4, 0)
        toolbar.Controls.Add(lblExt, 5, 0)
        toolbar.Controls.Add(_txtExtensions, 6, 0)

        ' Row 1 — the second row of controls
        Dim row1 As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 14,
            .RowCount = 1,
            .AutoSize = True,
            .Margin = New Padding(0)
        }
        For i = 0 To 13
            row1.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        Next
        row1.ColumnStyles(3) = New ColumnStyle(SizeType.Percent, 100.0!)

        Dim lblStatus As New Label() With {.Text = "Show codes:", .AutoSize = True, .Anchor = AnchorStyles.Left, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(0, 6, 6, 0)}
        _txtStatusCodes = New TextBox() With {
            .Font = New Font("Consolas", 9.0!),
            .Text = "200,204,301,302,307,401,403",
            .Width = 220,
            .Anchor = AnchorStyles.Left
        }
        Dim lblUa As New Label() With {.Text = "User-Agent:", .AutoSize = True, .Anchor = AnchorStyles.Left, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 6, 6, 0)}
        _txtUserAgent = New TextBox() With {
            .Anchor = AnchorStyles.Left Or AnchorStyles.Right,
            .Font = New Font("Consolas", 9.0!),
            .Text = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ProcAnalyzer/DirBuster"
        }
        Dim lblConc As New Label() With {.Text = "Threads:", .AutoSize = True, .Anchor = AnchorStyles.Left, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 6, 6, 0)}
        _numConcurrency = New NumericUpDown() With {.Minimum = 1, .Maximum = 512, .Value = 32, .Width = 70}
        Dim lblTo As New Label() With {.Text = "Timeout ms:", .AutoSize = True, .Anchor = AnchorStyles.Left, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 6, 6, 0)}
        _numTimeout = New NumericUpDown() With {.Minimum = 200, .Maximum = 60000, .Value = 5000, .Increment = 500, .Width = 80}
        Dim lblRate As New Label() With {.Text = "Max r/s:", .AutoSize = True, .Anchor = AnchorStyles.Left, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 6, 6, 0)}
        _numRate = New NumericUpDown() With {.Minimum = 0, .Maximum = 5000, .Value = 0, .Increment = 5, .Width = 80}
        _chkFollowRedirects = New CheckBox() With {.Text = "Follow redirects", .AutoSize = True, .Anchor = AnchorStyles.Left, .Margin = New Padding(12, 6, 0, 0)}
        _btnStart = New Button() With {.Text = "Start", .AutoSize = True, .Anchor = AnchorStyles.Left, .Margin = New Padding(12, 0, 4, 0)}
        _btnStop = New Button() With {.Text = "Stop", .AutoSize = True, .Anchor = AnchorStyles.Left, .Enabled = False, .Margin = New Padding(0, 0, 4, 0)}
        _btnCopy = New Button() With {.Text = "Copy", .AutoSize = True, .Anchor = AnchorStyles.Left, .Margin = New Padding(6, 0, 0, 0)}

        row1.Controls.Add(lblStatus, 0, 0)
        row1.Controls.Add(_txtStatusCodes, 1, 0)
        row1.Controls.Add(lblUa, 2, 0)
        row1.Controls.Add(_txtUserAgent, 3, 0)
        row1.Controls.Add(lblConc, 4, 0)
        row1.Controls.Add(_numConcurrency, 5, 0)
        row1.Controls.Add(lblTo, 6, 0)
        row1.Controls.Add(_numTimeout, 7, 0)
        row1.Controls.Add(lblRate, 8, 0)
        row1.Controls.Add(_numRate, 9, 0)
        row1.Controls.Add(_chkFollowRedirects, 10, 0)
        row1.Controls.Add(_btnStart, 11, 0)
        row1.Controls.Add(_btnStop, 12, 0)
        row1.Controls.Add(_btnCopy, 13, 0)

        toolbar.SetColumnSpan(row1, 8)
        toolbar.Controls.Add(row1, 0, 1)

        tbl.Controls.Add(toolbar, 0, 0)

        ' ── Results grid ───────────────────────────────────────────────
        _dgv = New DataGridView() With {
            .Dock = DockStyle.Fill,
            .ReadOnly = True,
            .AllowUserToAddRows = False,
            .AllowUserToDeleteRows = False,
            .AllowUserToResizeRows = False,
            .MultiSelect = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            .RowHeadersVisible = False,
            .AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.None,
            .Font = New Font("Consolas", 9.0!),
            .ClipboardCopyMode = DataGridViewClipboardCopyMode.EnableWithoutHeaderText
        }
        AppUtils.EnableDoubleBuffering(_dgv)
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colStatus", .HeaderText = "Status", .Width = 70})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colLen", .HeaderText = "Length", .Width = 90})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colUrl", .HeaderText = "URL", .Width = 400})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colRedir", .HeaderText = "Redirect / Note", .AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill})
        tbl.Controls.Add(_dgv, 0, 1)

        ' Right-click → open URL in default browser.
        Dim ctx As New ContextMenuStrip()
        Dim miOpen = ctx.Items.Add("Open URL in browser")
        Dim miCopyUrl = ctx.Items.Add("Copy URL")
        AddHandler miOpen.Click, Sub(s, e) OpenCurrentUrl()
        AddHandler miCopyUrl.Click, Sub(s, e) CopyCurrentUrl()
        _dgv.ContextMenuStrip = ctx

        ' ── Status strip ───────────────────────────────────────────────
        _lblStatus = New Label() With {
            .Dock = DockStyle.Fill,
            .AutoEllipsis = True,
            .Text = "Idle.",
            .TextAlign = ContentAlignment.MiddleLeft,
            .Margin = New Padding(0, 4, 0, 0)
        }
        Dim statusPanel As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 2,
            .RowCount = 1,
            .AutoSize = True,
            .Margin = New Padding(0)
        }
        statusPanel.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        statusPanel.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))

        _statusStrip = New StatusStrip() With {.SizingGrip = False, .Dock = DockStyle.None, .AutoSize = True, .Anchor = AnchorStyles.Right}
        _progress = New ToolStripProgressBar() With {.Minimum = 0, .Maximum = 100, .Value = 0, .Size = New Size(220, 16)}
        _statusStrip.Items.Add(_progress)

        statusPanel.Controls.Add(_lblStatus, 0, 0)
        statusPanel.Controls.Add(_statusStrip, 1, 0)
        tbl.Controls.Add(statusPanel, 0, 2)

        ' ── Wiring ─────────────────────────────────────────────────────
        AddHandler _btnStart.Click, AddressOf OnStart
        AddHandler _btnStop.Click, AddressOf OnStop
        AddHandler _btnCopy.Click, AddressOf OnCopy
        AddHandler _btnPickWordlist.Click, AddressOf OnPickWordlist
        AddHandler _dgv.CellDoubleClick, Sub(s, e)
                                             If e.RowIndex >= 0 Then
                                                 _dgv.CurrentCell = _dgv.Rows(e.RowIndex).Cells(0)
                                                 OpenCurrentUrl()
                                             End If
                                         End Sub
        AddHandler Me.FormClosing, Sub(s, e)
                                       If _cts IsNot Nothing Then _cts.Cancel()
                                   End Sub
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' Toolbar handlers
    ' ─────────────────────────────────────────────────────────────────────

    Private Sub OnPickWordlist(sender As Object, e As EventArgs)
        Using dlg As New OpenFileDialog() With {
            .Title = "Pick wordlist",
            .Filter = "Text files (*.txt;*.lst)|*.txt;*.lst|All files (*.*)|*.*",
            .CheckFileExists = True
        }
            If dlg.ShowDialog(Me) = DialogResult.OK Then
                _txtWordlist.Text = dlg.FileName
            End If
        End Using
    End Sub

    Private Sub OpenCurrentUrl()
        If _dgv.CurrentRow Is Nothing Then Return
        Dim url = If(_dgv.CurrentRow.Cells("colUrl").Value?.ToString(), "")
        If String.IsNullOrEmpty(url) Then Return
        Try
            Process.Start(New ProcessStartInfo(url) With {.UseShellExecute = True})
        Catch ex As Exception
            AppUtils.Log("DirBuster", $"Open URL failed: {ex.Message}")
        End Try
    End Sub

    Private Sub CopyCurrentUrl()
        If _dgv.CurrentRow Is Nothing Then Return
        Dim url = If(_dgv.CurrentRow.Cells("colUrl").Value?.ToString(), "")
        If String.IsNullOrEmpty(url) Then Return
        Try : Clipboard.SetText(url) : Catch : End Try
    End Sub

    Private Sub OnCopy(sender As Object, e As EventArgs)
        If _dgv.Rows.Count = 0 Then Return
        Dim sb As New StringBuilder()
        sb.AppendLine("Status" & vbTab & "Length" & vbTab & "URL" & vbTab & "Redirect")
        For Each row As DataGridViewRow In _dgv.Rows
            sb.AppendLine(String.Join(vbTab, row.Cells.Cast(Of DataGridViewCell).Select(Function(c) If(c.Value?.ToString(), ""))))
        Next
        Try : Clipboard.SetText(sb.ToString()) : Catch : End Try
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' Scan orchestration
    ' ─────────────────────────────────────────────────────────────────────

    Private Sub OnStart(sender As Object, e As EventArgs)
        Dim baseUrl = _txtBaseUrl.Text?.Trim()
        If String.IsNullOrEmpty(baseUrl) Then
            MessageBox.Show(Me, "Enter a base URL.", "Directory Buster", MessageBoxButtons.OK, MessageBoxIcon.Information)
            _txtBaseUrl.Focus()
            Return
        End If
        If Not (baseUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase) OrElse
                baseUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) Then
            baseUrl = "http://" & baseUrl
        End If
        If Not baseUrl.EndsWith("/") Then baseUrl &= "/"

        Dim wlPath = _txtWordlist.Text?.Trim()
        If String.IsNullOrEmpty(wlPath) OrElse Not File.Exists(wlPath) Then
            MessageBox.Show(Me, "Pick a wordlist file first.", "Directory Buster", MessageBoxButtons.OK, MessageBoxIcon.Information)
            Return
        End If

        Dim codes As HashSet(Of Integer)
        Try
            codes = ParseCodes(_txtStatusCodes.Text)
        Catch ex As Exception
            MessageBox.Show(Me, $"Bad status-code filter: {ex.Message}", "Directory Buster", MessageBoxButtons.OK, MessageBoxIcon.Warning)
            _txtStatusCodes.Focus()
            Return
        End Try

        Dim exts = ParseExtensions(_txtExtensions.Text)

        Dim words As List(Of String)
        Try
            words = File.ReadAllLines(wlPath).
                Select(Function(l) l.Trim()).
                Where(Function(l) l.Length > 0 AndAlso Not l.StartsWith("#")).
                Distinct().
                ToList()
        Catch ex As Exception
            MessageBox.Show(Me, $"Wordlist read failed: {ex.Message}", "Directory Buster", MessageBoxButtons.OK, MessageBoxIcon.Warning)
            Return
        End Try
        If words.Count = 0 Then
            MessageBox.Show(Me, "Wordlist is empty.", "Directory Buster", MessageBoxButtons.OK, MessageBoxIcon.Information)
            Return
        End If

        ' Build the full candidate list up-front: word + word.ext for every
        ' requested extension.  Cheaper than deciding per-loop-iteration.
        Dim candidates As New List(Of String)(words.Count * (1 + exts.Count))
        For Each w In words
            candidates.Add(w.TrimStart("/"c))
            For Each ext In exts
                candidates.Add(w.TrimStart("/"c) & "." & ext)
            Next
        Next

        _dgv.Rows.Clear()
        _progress.Maximum = candidates.Count
        _progress.Value = 0
        _lblStatus.Text = $"Preparing {candidates.Count} requests against {baseUrl}…"

        _btnStart.Enabled = False
        _btnStop.Enabled = True
        _txtBaseUrl.Enabled = False
        _txtWordlist.Enabled = False
        _btnPickWordlist.Enabled = False
        _txtExtensions.Enabled = False
        _txtStatusCodes.Enabled = False
        _txtUserAgent.Enabled = False
        _numConcurrency.Enabled = False
        _numTimeout.Enabled = False
        _numRate.Enabled = False
        _chkFollowRedirects.Enabled = False

        _cts = New CancellationTokenSource()
        Dim ct = _cts.Token
        Dim concurrency = CInt(_numConcurrency.Value)
        Dim timeoutMs = CInt(_numTimeout.Value)
        Dim ua = _txtUserAgent.Text
        Dim follow = _chkFollowRedirects.Checked

        ' Rate knob: 0 = unlimited.  Otherwise translate r/s into a fixed
        ' inter-request gap in ms — Probe() calls RateLimitAsync before
        ' each SendAsync so the wire rate is capped globally, independent
        ' of how many workers are in flight.
        Dim rps = CInt(_numRate.Value)
        _rateGapMs = If(rps > 0, Math.Max(1, 1000 \ rps), 0)
        _nextTickMs = 0

        _scanTask = Task.Run(Async Function()
                                 Dim handler As New HttpClientHandler() With {
                                     .AllowAutoRedirect = follow,
                                     .AutomaticDecompression = DecompressionMethods.All,
                                     .ServerCertificateCustomValidationCallback = Function(m, c, ch, sp) True
                                 }
                                 Using client As New HttpClient(handler) With {
                                     .Timeout = TimeSpan.FromMilliseconds(timeoutMs)
                                 }
                                     If Not String.IsNullOrWhiteSpace(ua) Then
                                         Try : client.DefaultRequestHeaders.UserAgent.ParseAdd(ua) : Catch : End Try
                                     End If

                                     Dim sem As New SemaphoreSlim(concurrency)
                                     Dim tasks As New List(Of Task)()
                                     Dim done As Integer = 0
                                     Dim found As Integer = 0

                                     AppUtils.Log("DirBuster", $"Start {baseUrl} words={words.Count} exts={exts.Count} candidates={candidates.Count} conc={concurrency}")

                                     For Each c In candidates
                                         If ct.IsCancellationRequested Then Exit For
                                         Await sem.WaitAsync(ct)
                                         Dim path = c
                                         Dim url = baseUrl & path
                                         tasks.Add(Task.Run(Async Function()
                                                                Try
                                                                    Dim r = Await Probe(client, url, ct)
                                                                    If r.HasResult AndAlso codes.Contains(r.Status) Then
                                                                        Interlocked.Increment(found)
                                                                        PostRow(r)
                                                                    End If
                                                                Finally
                                                                    sem.Release()
                                                                    Dim d = Interlocked.Increment(done)
                                                                    PostProgress(d, found)
                                                                End Try
                                                            End Function))
                                     Next

                                     Try
                                         Await Task.WhenAll(tasks)
                                     Catch tce As OperationCanceledException
                                     End Try
                                 End Using

                                 PostStatus(If(ct.IsCancellationRequested, "Cancelled.", "Done."))
                                 PostFinished()
                             End Function, ct)
    End Sub

    Private Sub OnStop(sender As Object, e As EventArgs)
        If _cts IsNot Nothing Then _cts.Cancel()
        _lblStatus.Text = "Cancelling…"
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' UI marshalling helpers
    ' ─────────────────────────────────────────────────────────────────────

    Private Sub PostRow(r As ProbeResult)
        If Me.IsDisposed Then Return
        Try
            Me.BeginInvoke(Sub()
                               If Me.IsDisposed Then Return
                               _dgv.Rows.Add(r.Status.ToString(),
                                             If(r.Length >= 0, r.Length.ToString(), ""),
                                             r.Url,
                                             If(String.IsNullOrEmpty(r.Location), "", "→ " & r.Location))
                           End Sub)
        Catch
        End Try
    End Sub

    Private Sub PostProgress(done As Integer, found As Integer)
        If Me.IsDisposed Then Return
        Try
            Me.BeginInvoke(Sub()
                               If Me.IsDisposed Then Return
                               If done <= _progress.Maximum Then _progress.Value = done
                               _lblStatus.Text = $"Requests: {done}/{_progress.Maximum}   Matches: {found}"
                           End Sub)
        Catch
        End Try
    End Sub

    Private Sub PostStatus(text As String)
        If Me.IsDisposed Then Return
        Try
            Me.BeginInvoke(Sub()
                               If Me.IsDisposed Then Return
                               _lblStatus.Text = text
                           End Sub)
        Catch
        End Try
    End Sub

    Private Sub PostFinished()
        If Me.IsDisposed Then Return
        Try
            Me.BeginInvoke(Sub()
                               If Me.IsDisposed Then Return
                               _btnStart.Enabled = True
                               _btnStop.Enabled = False
                               _txtBaseUrl.Enabled = True
                               _txtWordlist.Enabled = True
                               _btnPickWordlist.Enabled = True
                               _txtExtensions.Enabled = True
                               _txtStatusCodes.Enabled = True
                               _txtUserAgent.Enabled = True
                               _numConcurrency.Enabled = True
                               _numTimeout.Enabled = True
                               _numRate.Enabled = True
                               _chkFollowRedirects.Enabled = True
                           End Sub)
        Catch
        End Try
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' HTTP probe — HEAD first with a GET fallback, since some servers reject
    ' HEAD with 405 even for otherwise valid URLs.
    ' ─────────────────────────────────────────────────────────────────────

    Private Structure ProbeResult
        Public Url As String
        Public Status As Integer
        Public Length As Long
        Public Location As String
        Public HasResult As Boolean
    End Structure

    Private Async Function Probe(client As HttpClient, url As String, ct As CancellationToken) As Task(Of ProbeResult)
        Dim r As New ProbeResult() With {.Url = url, .Length = -1}
        Try
            Await RateLimitAsync(ct)
            Using req As New HttpRequestMessage(HttpMethod.Head, url)
                Using resp = Await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct)
                    r.Status = CInt(resp.StatusCode)
                    r.HasResult = True
                    If resp.Content?.Headers?.ContentLength.HasValue Then
                        r.Length = resp.Content.Headers.ContentLength.Value
                    End If
                    If resp.Headers.Location IsNot Nothing Then
                        r.Location = resp.Headers.Location.ToString()
                    End If
                    ' 405 usually means HEAD is not allowed — retry with GET
                    ' below so we don't miss real content behind that quirk.
                    If r.Status <> 405 Then Return r
                End Using
            End Using

            ' Retry counts as a second request on the wire — gate it too so
            ' a 405-heavy target does not silently double the effective rate.
            Await RateLimitAsync(ct)
            Using req As New HttpRequestMessage(HttpMethod.Get, url)
                Using resp = Await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct)
                    r.Status = CInt(resp.StatusCode)
                    r.HasResult = True
                    If resp.Content?.Headers?.ContentLength.HasValue Then
                        r.Length = resp.Content.Headers.ContentLength.Value
                    Else
                        ' Fall back to reading the body just far enough to
                        ' count bytes without buffering huge payloads.
                        Try
                            Using s = Await resp.Content.ReadAsStreamAsync(ct)
                                Dim buf(4095) As Byte
                                Dim total As Long = 0
                                Dim n As Integer
                                Do
                                    n = Await s.ReadAsync(buf, 0, buf.Length, ct)
                                    total += n
                                    If total > 5_000_000 Then Exit Do
                                Loop While n > 0
                                r.Length = total
                            End Using
                        Catch
                        End Try
                    End If
                    If resp.Headers.Location IsNot Nothing Then
                        r.Location = resp.Headers.Location.ToString()
                    End If
                End Using
            End Using
        Catch tce As OperationCanceledException
        Catch ex As Exception
            ' Silent — the vast majority of misses come back through here
            ' (timeouts, DNS failures on the wrong host, TLS errors).
        End Try
        Return r
    End Function

    ' Fixed-gap rate limiter.  Every worker asks for its slot before a
    ' SendAsync; the "next allowed send" tick advances by exactly
    ' _rateGapMs each time.  A worker that arrives late does not get to
    ' catch up (the slot advances from *now*, not from the missed
    ' deadline) so the wire rate stays capped at the requested r/s.
    Private Async Function RateLimitAsync(ct As CancellationToken) As Task
        If _rateGapMs <= 0 Then Return
        Dim waitMs As Integer = 0
        Await _rateGate.WaitAsync(ct)
        Try
            Dim now = Environment.TickCount64
            If _nextTickMs > now Then
                waitMs = CInt(Math.Min(Integer.MaxValue, _nextTickMs - now))
            End If
            Dim scheduled = If(_nextTickMs > now, _nextTickMs, now)
            _nextTickMs = scheduled + _rateGapMs
        Finally
            _rateGate.Release()
        End Try
        If waitMs > 0 Then Await Task.Delay(waitMs, ct)
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Parsers
    ' ─────────────────────────────────────────────────────────────────────

    Private Shared Function ParseCodes(spec As String) As HashSet(Of Integer)
        Dim set_ As New HashSet(Of Integer)()
        If String.IsNullOrWhiteSpace(spec) Then Return set_
        For Each tok In spec.Split(","c, ";"c, " "c)
            Dim t = tok.Trim()
            If t.Length = 0 Then Continue For
            If t.Contains("-"c) Then
                Dim halves = t.Split("-"c)
                If halves.Length <> 2 Then Throw New Exception($"'{t}' is not a valid range")
                Dim lo = Integer.Parse(halves(0).Trim())
                Dim hi = Integer.Parse(halves(1).Trim())
                If lo < 100 OrElse hi > 599 OrElse lo > hi Then Throw New Exception($"'{t}' out of range")
                For c = lo To hi
                    set_.Add(c)
                Next
            Else
                Dim c = Integer.Parse(t)
                If c < 100 OrElse c > 599 Then Throw New Exception($"'{t}' out of range")
                set_.Add(c)
            End If
        Next
        Return set_
    End Function

    Private Shared Function ParseExtensions(spec As String) As List(Of String)
        Dim out As New List(Of String)()
        If String.IsNullOrWhiteSpace(spec) Then Return out
        For Each tok In spec.Split(","c, ";"c, " "c)
            Dim t = tok.Trim().TrimStart("."c)
            If t.Length > 0 AndAlso Not out.Contains(t, StringComparer.OrdinalIgnoreCase) Then
                out.Add(t)
            End If
        Next
        Return out
    End Function
End Class
