Option Strict Off
Option Infer On

Imports System.Collections.Concurrent
Imports System.Net
Imports System.Net.Sockets
Imports System.Text
Imports System.Threading

' Simple TCP port scanner.  Not trying to be nmap — just async ConnectAsync
' against every port in the requested set, with a fixed concurrency cap and
' a per-connection timeout.  On successful connect we optionally read up to
' _bannerCap bytes with a short receive timeout so services that greet
' first (SSH, SMTP, FTP, IMAP…) show a banner without us sending anything.
'
' Code-only form (no .Designer.vb) — matches RpcViewerForm / ObjectNamespaceForm.
Public Class PortScannerForm
    Inherits Form

    Private ReadOnly _txtTarget As TextBox
    Private ReadOnly _txtPorts As TextBox
    Private ReadOnly _numConcurrency As NumericUpDown
    Private ReadOnly _numTimeout As NumericUpDown
    Private ReadOnly _numRate As NumericUpDown
    Private ReadOnly _chkBanner As CheckBox
    Private ReadOnly _chkOpenOnly As CheckBox
    Private ReadOnly _btnStart As Button
    Private ReadOnly _btnStop As Button
    Private ReadOnly _btnCopy As Button
    Private ReadOnly _dgv As DataGridView
    Private ReadOnly _lblStatus As Label
    Private ReadOnly _progress As ToolStripProgressBar
    Private ReadOnly _statusStrip As StatusStrip

    Private _cts As CancellationTokenSource
    Private _scanTask As Task

    ' Byte budget for optional service banners.  Small on purpose — this is
    ' not meant to be a full protocol probe, just enough to fingerprint the
    ' listener at a glance.
    Private Const _bannerCap As Integer = 128

    ' Global rate-limit state, shared across every worker for the current
    ' scan.  _rateGapMs is the minimum spacing between two connect attempts
    ' (0 = unlimited); _rateGate serializes reads/writes to _nextTickMs so
    ' two workers can't both decide it's their turn.
    Private _rateGate As New SemaphoreSlim(1, 1)
    Private _rateGapMs As Integer = 0
    Private _nextTickMs As Long = 0

    Public Sub New()
        Me.Text = "Port Scanner"
        Me.Size = New Size(1000, 640)
        Me.MinimumSize = New Size(720, 420)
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

        ' ── Toolbar ────────────────────────────────────────────────────
        Dim toolbar As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 15,
            .RowCount = 1,
            .AutoSize = True,
            .Margin = New Padding(0, 0, 0, 4)
        }
        For i = 0 To 14
            toolbar.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        Next
        ' Ports column should stretch.
        toolbar.ColumnStyles(4) = New ColumnStyle(SizeType.Percent, 100.0!)

        Dim lblTarget As New Label() With {.Text = "Target:", .AutoSize = True, .Anchor = AnchorStyles.Left, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(0, 4, 6, 0)}
        _txtTarget = New TextBox() With {
            .Anchor = AnchorStyles.Left Or AnchorStyles.Right,
            .Font = New Font("Consolas", 9.0!),
            .Width = 200,
            .PlaceholderText = "host or IP"
        }
        Dim lblPorts As New Label() With {.Text = "Ports:", .AutoSize = True, .Anchor = AnchorStyles.Left, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 4, 6, 0)}
        _txtPorts = New TextBox() With {
            .Anchor = AnchorStyles.Left Or AnchorStyles.Right,
            .Font = New Font("Consolas", 9.0!),
            .Text = "1-1024",
            .PlaceholderText = "1-1024, 3389, 8080-8090"
        }
        Dim lblConc As New Label() With {.Text = "Threads:", .AutoSize = True, .Anchor = AnchorStyles.Left, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 4, 6, 0)}
        _numConcurrency = New NumericUpDown() With {.Minimum = 1, .Maximum = 4096, .Value = 128, .Width = 70}
        Dim lblTo As New Label() With {.Text = "Timeout ms:", .AutoSize = True, .Anchor = AnchorStyles.Left, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 4, 6, 0)}
        _numTimeout = New NumericUpDown() With {.Minimum = 50, .Maximum = 30000, .Value = 800, .Increment = 100, .Width = 80}
        Dim lblRate As New Label() With {.Text = "Max r/s:", .AutoSize = True, .Anchor = AnchorStyles.Left, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(12, 4, 6, 0)}
        _numRate = New NumericUpDown() With {.Minimum = 0, .Maximum = 20000, .Value = 0, .Increment = 10, .Width = 80}
        _chkBanner = New CheckBox() With {.Text = "Grab banner", .AutoSize = True, .Checked = True, .Anchor = AnchorStyles.Left, .Margin = New Padding(12, 6, 0, 0)}
        _chkOpenOnly = New CheckBox() With {.Text = "Open only", .AutoSize = True, .Checked = True, .Anchor = AnchorStyles.Left, .Margin = New Padding(12, 6, 0, 0)}
        _btnStart = New Button() With {.Text = "Start", .AutoSize = True, .Anchor = AnchorStyles.Left, .Margin = New Padding(12, 0, 4, 0)}
        _btnStop = New Button() With {.Text = "Stop", .AutoSize = True, .Anchor = AnchorStyles.Left, .Enabled = False, .Margin = New Padding(0, 0, 4, 0)}
        _btnCopy = New Button() With {.Text = "Copy", .AutoSize = True, .Anchor = AnchorStyles.Left, .Margin = New Padding(6, 0, 0, 0)}

        toolbar.Controls.Add(lblTarget, 0, 0)
        toolbar.Controls.Add(_txtTarget, 1, 0)
        toolbar.Controls.Add(lblPorts, 2, 0)
        toolbar.Controls.Add(_btnCopy, 3, 0)
        toolbar.Controls.Add(_txtPorts, 4, 0)
        toolbar.Controls.Add(lblConc, 5, 0)
        toolbar.Controls.Add(_numConcurrency, 6, 0)
        toolbar.Controls.Add(lblTo, 7, 0)
        toolbar.Controls.Add(_numTimeout, 8, 0)
        toolbar.Controls.Add(lblRate, 9, 0)
        toolbar.Controls.Add(_numRate, 10, 0)
        toolbar.Controls.Add(_chkBanner, 11, 0)
        toolbar.Controls.Add(_chkOpenOnly, 12, 0)
        toolbar.Controls.Add(_btnStart, 13, 0)
        toolbar.Controls.Add(_btnStop, 14, 0)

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
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colPort", .HeaderText = "Port", .Width = 80})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colState", .HeaderText = "State", .Width = 100})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colService", .HeaderText = "Service", .Width = 160})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colLatency", .HeaderText = "Latency (ms)", .Width = 100})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colBanner", .HeaderText = "Banner", .AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill})
        tbl.Controls.Add(_dgv, 0, 1)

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
        AddHandler Me.FormClosing, Sub(s, e)
                                       If _cts IsNot Nothing Then _cts.Cancel()
                                   End Sub
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' Scan orchestration
    ' ─────────────────────────────────────────────────────────────────────

    Private Sub OnStart(sender As Object, e As EventArgs)
        Dim target = _txtTarget.Text?.Trim()
        If String.IsNullOrEmpty(target) Then
            MessageBox.Show(Me, "Enter a target host or IP.", "Port Scanner", MessageBoxButtons.OK, MessageBoxIcon.Information)
            _txtTarget.Focus()
            Return
        End If

        Dim ports As List(Of Integer)
        Try
            ports = ParsePortSpec(_txtPorts.Text)
        Catch ex As Exception
            MessageBox.Show(Me, $"Bad port spec: {ex.Message}", "Port Scanner", MessageBoxButtons.OK, MessageBoxIcon.Warning)
            _txtPorts.Focus()
            Return
        End Try
        If ports.Count = 0 Then
            MessageBox.Show(Me, "No ports to scan.", "Port Scanner", MessageBoxButtons.OK, MessageBoxIcon.Information)
            Return
        End If

        _dgv.Rows.Clear()
        _progress.Maximum = ports.Count
        _progress.Value = 0
        _lblStatus.Text = $"Resolving {target}…"

        _btnStart.Enabled = False
        _btnStop.Enabled = True
        _txtTarget.Enabled = False
        _txtPorts.Enabled = False
        _numConcurrency.Enabled = False
        _numTimeout.Enabled = False
        _numRate.Enabled = False

        _cts = New CancellationTokenSource()
        Dim ct = _cts.Token
        Dim concurrency = CInt(_numConcurrency.Value)
        Dim timeoutMs = CInt(_numTimeout.Value)
        Dim wantBanner = _chkBanner.Checked
        Dim openOnly = _chkOpenOnly.Checked

        ' Rate knob: 0 = unlimited.  Otherwise translate r/s into a fixed
        ' inter-attempt gap in ms — every worker calls RateLimitAsync just
        ' before its ConnectAsync, so the global cap holds regardless of
        ' how many are in flight.
        Dim rps = CInt(_numRate.Value)
        _rateGapMs = If(rps > 0, Math.Max(1, 1000 \ rps), 0)
        _nextTickMs = 0

        _scanTask = Task.Run(Async Function()
                                 Try
                                     Dim ips = Await Dns.GetHostAddressesAsync(target)
                                     If ips Is Nothing OrElse ips.Length = 0 Then
                                         PostStatus($"Could not resolve {target}.")
                                         Return
                                     End If
                                     Dim ip = ips(0)
                                     PostStatus($"Scanning {target} ({ip}) — {ports.Count} port(s), {concurrency} threads, {timeoutMs}ms timeout.")
                                     AppUtils.Log("PortScan", $"Start {target} ({ip}) ports={ports.Count} conc={concurrency} to={timeoutMs}ms")

                                     Dim sem As New SemaphoreSlim(concurrency)
                                     Dim tasks As New List(Of Task)()
                                     Dim done As Integer = 0

                                     For Each p In ports
                                         If ct.IsCancellationRequested Then Exit For
                                         Await sem.WaitAsync(ct)
                                         Dim port = p
                                         tasks.Add(Task.Run(Async Function()
                                                                Try
                                                                    Dim r = Await ProbePort(ip, port, timeoutMs, wantBanner, ct)
                                                                    If Not openOnly OrElse r.Open Then
                                                                        PostRow(r)
                                                                    End If
                                                                Finally
                                                                    sem.Release()
                                                                    Dim d = Interlocked.Increment(done)
                                                                    PostProgress(d)
                                                                End Try
                                                            End Function))
                                     Next

                                     Try
                                         Await Task.WhenAll(tasks)
                                     Catch tce As OperationCanceledException
                                     End Try

                                     PostStatus(If(ct.IsCancellationRequested, "Cancelled.", "Done."))
                                 Catch ex As Exception
                                     PostStatus($"Scan error: {ex.Message}")
                                     AppUtils.Log("PortScan", $"Scan error: {ex.Message}")
                                 Finally
                                     PostFinished()
                                 End Try
                             End Function, ct)
    End Sub

    Private Sub OnStop(sender As Object, e As EventArgs)
        If _cts IsNot Nothing Then _cts.Cancel()
        _lblStatus.Text = "Cancelling…"
    End Sub

    Private Sub OnCopy(sender As Object, e As EventArgs)
        If _dgv.Rows.Count = 0 Then Return
        Dim sb As New StringBuilder()
        sb.AppendLine("Port" & vbTab & "State" & vbTab & "Service" & vbTab & "Latency(ms)" & vbTab & "Banner")
        For Each row As DataGridViewRow In _dgv.Rows
            sb.AppendLine(String.Join(vbTab, row.Cells.Cast(Of DataGridViewCell).Select(Function(c) If(c.Value?.ToString(), ""))))
        Next
        Try
            Clipboard.SetText(sb.ToString())
        Catch
        End Try
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' UI marshalling helpers — every worker-task callback funnels through
    ' BeginInvoke so DataGridView / label mutations happen on the UI thread.
    ' ─────────────────────────────────────────────────────────────────────

    Private Sub PostRow(r As PortResult)
        If Me.IsDisposed Then Return
        Try
            Me.BeginInvoke(Sub()
                               If Me.IsDisposed Then Return
                               _dgv.Rows.Add(r.Port.ToString(),
                                             If(r.Open, "open", If(String.IsNullOrEmpty(r.Error), "closed", r.Error)),
                                             r.Service,
                                             r.LatencyMs.ToString(),
                                             r.Banner)
                           End Sub)
        Catch
        End Try
    End Sub

    Private Sub PostProgress(done As Integer)
        If Me.IsDisposed Then Return
        Try
            Me.BeginInvoke(Sub()
                               If Me.IsDisposed Then Return
                               If done <= _progress.Maximum Then _progress.Value = done
                               _lblStatus.Text = $"Scanned {done}/{_progress.Maximum}."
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
                               _txtTarget.Enabled = True
                               _txtPorts.Enabled = True
                               _numConcurrency.Enabled = True
                               _numTimeout.Enabled = True
                               _numRate.Enabled = True
                           End Sub)
        Catch
        End Try
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' TCP probe — ConnectAsync bounded by Task.Delay, then optional banner read.
    ' ─────────────────────────────────────────────────────────────────────

    Private Structure PortResult
        Public Port As Integer
        Public Open As Boolean
        Public Service As String
        Public Banner As String
        Public LatencyMs As Integer
        Public [Error] As String
    End Structure

    Private Async Function ProbePort(ip As IPAddress, port As Integer,
                                     timeoutMs As Integer, wantBanner As Boolean,
                                     ct As CancellationToken) As Task(Of PortResult)
        Dim r As New PortResult() With {.Port = port, .Service = LookupService(port)}
        Await RateLimitAsync(ct)
        Dim sw = Stopwatch.StartNew()
        Dim client As New TcpClient() With {.NoDelay = True}
        Try
            Dim connectTask = client.ConnectAsync(ip, port)
            Dim delayTask = Task.Delay(timeoutMs, ct)
            Dim finished = Await Task.WhenAny(connectTask, delayTask)
            If finished IsNot connectTask OrElse Not client.Connected Then
                r.Error = "timeout"
                Return r
            End If
            sw.Stop()
            r.Open = True
            r.LatencyMs = CInt(sw.ElapsedMilliseconds)

            If wantBanner Then
                Try
                    client.ReceiveTimeout = Math.Max(200, timeoutMs \ 2)
                    Dim ns = client.GetStream()
                    Dim buf(_bannerCap - 1) As Byte
                    Dim readTask = ns.ReadAsync(buf, 0, buf.Length)
                    Dim readDelay = Task.Delay(Math.Max(200, timeoutMs \ 2), ct)
                    Dim first = Await Task.WhenAny(readTask, readDelay)
                    If first Is readTask AndAlso readTask.Result > 0 Then
                        r.Banner = SanitizeBanner(buf, readTask.Result)
                    End If
                Catch
                End Try
            End If
        Catch ex As OperationCanceledException
            r.Error = "cancelled"
        Catch ex As SocketException
            r.Error = $"refused ({ex.SocketErrorCode})"
        Catch ex As Exception
            r.Error = ex.Message
        Finally
            Try : client.Close() : Catch : End Try
        End Try
        Return r
    End Function

    ' Fixed-gap rate limiter.  Cheaper and steadier than a token bucket
    ' for this use case: every worker asks for its slot, and the "next
    ' allowed send" tick advances by exactly _rateGapMs each time.  A
    ' worker that arrives late (idle burst) does not get to catch up —
    ' the slot advances from *now*, not from the missed deadline — so
    ' the wire rate stays capped at the requested r/s.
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

    ' Banner sanitizer: keep printable ASCII / drop control chars except
    ' \t \r \n (which we squash to spaces so the grid cell is one line).
    Private Shared Function SanitizeBanner(buf() As Byte, len As Integer) As String
        Dim sb As New StringBuilder(len)
        For i = 0 To len - 1
            Dim b = buf(i)
            If b >= 32 AndAlso b < 127 Then
                sb.Append(ChrW(b))
            ElseIf b = 9 OrElse b = 10 OrElse b = 13 Then
                sb.Append(" "c)
            End If
        Next
        Return sb.ToString().Trim()
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Port-spec parser: comma-separated tokens, each either "N" or "A-B".
    ' Duplicates are collapsed and the final list is sorted.
    ' ─────────────────────────────────────────────────────────────────────

    Private Shared Function ParsePortSpec(spec As String) As List(Of Integer)
        Dim seen As New SortedSet(Of Integer)()
        If String.IsNullOrWhiteSpace(spec) Then Return New List(Of Integer)()
        For Each tok In spec.Split(","c, ";"c)
            Dim t = tok.Trim()
            If t.Length = 0 Then Continue For
            If t.Contains("-"c) Then
                Dim halves = t.Split("-"c)
                If halves.Length <> 2 Then Throw New Exception($"'{t}' is not a valid range")
                Dim lo = Integer.Parse(halves(0).Trim())
                Dim hi = Integer.Parse(halves(1).Trim())
                If lo < 1 OrElse hi > 65535 OrElse lo > hi Then Throw New Exception($"'{t}' out of range")
                For p = lo To hi
                    seen.Add(p)
                Next
            Else
                Dim p = Integer.Parse(t)
                If p < 1 OrElse p > 65535 Then Throw New Exception($"'{t}' out of range")
                seen.Add(p)
            End If
        Next
        Return seen.ToList()
    End Function

    ' Small built-in port → service map.  Not authoritative — just the
    ' ~50 ports users will most often see in results.  For anything else,
    ' the Service column stays blank and the banner (if any) does the
    ' identification work.
    Private Shared ReadOnly _serviceMap As New Dictionary(Of Integer, String) From {
        {7, "echo"}, {9, "discard"}, {13, "daytime"}, {17, "qotd"}, {19, "chargen"},
        {20, "ftp-data"}, {21, "ftp"}, {22, "ssh"}, {23, "telnet"}, {25, "smtp"},
        {37, "time"}, {42, "nameserver"}, {43, "whois"}, {49, "tacacs"},
        {53, "dns"}, {67, "dhcp-s"}, {68, "dhcp-c"}, {69, "tftp"},
        {70, "gopher"}, {79, "finger"}, {80, "http"}, {88, "kerberos"},
        {110, "pop3"}, {111, "sunrpc"}, {113, "ident"}, {119, "nntp"},
        {123, "ntp"}, {135, "msrpc"}, {137, "netbios-ns"}, {138, "netbios-dgm"},
        {139, "netbios-ssn"}, {143, "imap"}, {161, "snmp"}, {162, "snmp-trap"},
        {177, "xdmcp"}, {179, "bgp"}, {194, "irc"}, {220, "imap3"},
        {389, "ldap"}, {443, "https"}, {445, "smb"}, {464, "kpasswd"},
        {465, "smtps"}, {500, "isakmp"}, {512, "exec"}, {513, "rlogin"},
        {514, "syslog"}, {515, "printer"}, {520, "rip"}, {587, "submission"},
        {636, "ldaps"}, {873, "rsync"}, {902, "vmware"}, {989, "ftps-data"},
        {990, "ftps"}, {993, "imaps"}, {995, "pop3s"},
        {1080, "socks"}, {1194, "openvpn"}, {1352, "notes"}, {1433, "mssql"},
        {1434, "mssql-mon"}, {1521, "oracle"}, {1701, "l2tp"}, {1723, "pptp"},
        {1883, "mqtt"}, {1900, "ssdp"},
        {2049, "nfs"}, {2222, "ssh-alt"}, {2375, "docker"}, {2376, "docker-tls"},
        {3128, "http-proxy"}, {3268, "gc-ldap"}, {3306, "mysql"}, {3389, "rdp"},
        {3690, "svn"}, {4444, "krb524"}, {4500, "ipsec-nat"}, {4567, "sinatra"},
        {5000, "upnp/http-alt"}, {5060, "sip"}, {5061, "sips"}, {5222, "xmpp-c"},
        {5223, "xmpp-c-ssl"}, {5269, "xmpp-s"}, {5353, "mdns"}, {5432, "postgres"},
        {5555, "adb"}, {5601, "kibana"}, {5672, "amqp"}, {5900, "vnc"},
        {5985, "winrm"}, {5986, "winrm-s"}, {6379, "redis"}, {6443, "k8s-api"},
        {6667, "irc"}, {6697, "irc-tls"}, {6881, "bittorrent"},
        {7000, "afs"}, {7001, "weblogic"}, {7070, "realserver"},
        {8000, "http-alt"}, {8008, "http-alt"}, {8080, "http-alt"}, {8081, "http-alt"},
        {8088, "http-alt"}, {8089, "splunkd"}, {8123, "polipo"}, {8161, "activemq"},
        {8443, "https-alt"}, {8888, "http-alt"}, {9000, "http-alt/php-fpm"},
        {9042, "cassandra"}, {9090, "openfire"}, {9092, "kafka"}, {9200, "elastic"},
        {9300, "elastic-nodes"}, {9418, "git"}, {9997, "splunk-fwd"}, {9999, "abyss"},
        {10000, "webmin"}, {11211, "memcache"}, {15672, "amqp-mgmt"},
        {25565, "minecraft"}, {27017, "mongodb"}, {28017, "mongo-http"},
        {50000, "sap"}, {50070, "hdfs"}, {50075, "hdfs-datanode"},
        {60000, "http-alt"}
    }

    Private Shared Function LookupService(port As Integer) As String
        Dim s As String = Nothing
        If _serviceMap.TryGetValue(port, s) Then Return s
        Return ""
    End Function
End Class
