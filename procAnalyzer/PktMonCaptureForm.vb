Option Strict On
Option Infer On

Imports System.Collections.Concurrent
Imports System.Diagnostics
Imports System.IO
Imports System.Threading
Imports System.Threading.Tasks
Imports System.Windows.Forms
Imports ScintillaNET

' Full packet capture window — pktmon-driven live viewer that mirrors
' Wireshark's three-pane layout (packet list, dissect tree, hex).
'
' Flow: PktMon.Session arms the driver, PktMonRealtime subscribes to
' Microsoft-Windows-PktMon in real time, each event's frame is
' normalized to Ethernet II, deduped by PacketId across tap points,
' dissected once, streamed to a PCAPNG file we write ourselves, and
' appended to the grid inside a UI-thread drain tick (~150ms) so packet
' rate can't wedge the form.
'
' pktmon does not filter by PID at the wire level (packets don't carry
' that mapping), so this window captures everything on all interfaces;
' filter box on top does per-row substring matching over Src/Dst/
' Protocol/Info if you want to narrow the view.
Public Class PktMonCaptureForm
    Inherits Form
    Implements IHeapReportable

    ' Toolbar geometry — kept as named constants so the filter box's
    ' Left+Right anchor calculation and the Dedupe checkbox's fixed
    ' position stay in sync no matter which one you edit.  ChkDedupWidth
    ' is deliberately generous so 125/150 % DPI doesn't push the label
    ' past its box.
    Private Const ChkDedupWidth As Integer = 150
    Private Const ChkDedupReserve As Integer = ChkDedupWidth + 20   ' width + 10 gap + 10 margin

    Private _btnStart As Button
    Private _btnStop As Button
    Private _btnSave As Button
    Private _btnWireshark As Button
    Private _lblFilter As Label
    Private _txtFilter As TextBox
    Private _chkDedup As CheckBox
    Private _lblComponent As Label
    Private _cmbComponent As ComboBox
    Private _btnRefreshComponents As Button
    Private _lblStatus As Label
    Private _lblStats As Label
    Private _split As SplitContainer
    Private _bottomSplit As SplitContainer
    Private _dgv As DataGridView
    Private _detail As Scintilla
    Private _hex As Scintilla

    Private _session As PktMon.Session
    Private _rtSession As PktMonRealtime.Session
    Private _liveWriter As PcapNgWriter
    Private ReadOnly _liveWriterLock As New Object()
    ' Every parsed packet lives here.  The DGV displays either this list
    ' or a filtered projection depending on whether the filter box is
    ' empty; see _view / RecomputeView.
    '
    ' Bounded ring: on a busy interface at 1 Gbps with MTU-sized frames,
    ' PacketIndex + its LiveBytes payload runs ~1 KB per entry — cap the
    ' in-memory backlog from the shared live-ring budget (settings.json:
    ' live_ring_budget_mb) rather than an unbounded List. The .pcapng on
    ' disk is the authoritative record of the full capture; this list is
    ' only the live-preview ring.  Trimmed from the front in OnLiveTick
    ' whenever Count exceeds MaxPackets.
    Private Const ApproxPacketBytes As Integer = 1024
    Private Shared ReadOnly MaxPackets As Integer =
        AppUtils.CapFromBudget(AppUtils.LiveRingBudgetBytes, ApproxPacketBytes)

    Private ReadOnly _packets As New List(Of PcapNgReader.PacketIndex)()

    ' Ever-incrementing count of packets we've appended to _packets.
    ' _packets itself caps at MaxPackets (trimmed from the front in
    ' OnLiveTick); once this exceeds MaxPackets the preview has wrapped
    ' and oldest packets are only reachable via the .pcapng on disk.
    ' AppUtils.FormatRingFill turns that into a visible signal in the
    ' stats line.  Reset to 0 on Clear.
    Private _totalPacketsAppended As Long
    ' Indices into _packets for whatever the current filter shows.  Null
    ' when the filter is empty (fast path: DGV reads _packets directly).
    Private _view As List(Of Integer)
    ' Compiled filter predicate.  Nothing when the filter is empty; kept
    ' separate from _txtFilter.Text so mid-typing keystrokes don't
    ' affect which incoming packets get appended to the view during the
    ' drain tick.
    Private _filterPredicate As Func(Of PcapNgReader.PacketIndex, Boolean)
    Private _capturePath As String
    Private _initialPid As Integer

    ' Consumer thread → UI thread hand-off.  ConcurrentQueue means the
    ' RT session can enqueue as fast as it likes without touching the
    ' shared _packets list; the timer batches drains at 150 ms so DGV
    ' invalidation stays cheap under load.
    Private ReadOnly _liveQueue As New ConcurrentQueue(Of PcapNgReader.PacketIndex)()
    Private _liveTimer As System.Windows.Forms.Timer

    ' pktmon writes the same physical packet as separate events at each
    ' tap point it flows through (NIC → NDIS filter → TCPIP …).  We
    ' collapse those into one grid row + one PCAPNG record by hashing
    ' the packet bytes and dropping any that arrive within
    ' _dedupWindowMs of a previous hash match.
    '
    ' Why content hash and not PacketId: the u32 at metadata offset 0
    ' looked plausible as a cross-tap correlation id in early samples
    ' but is actually a per-component monotonic counter — meaning taps
    ' of the same packet get *different* ids and PacketId dedup
    ' collapses nothing.  Hashing the bytes directly is unambiguous.
    '
    ' The time window matters because two truly-different packets can
    ' happen to have identical bytes (retransmits, keepalives) far
    ' apart in time; we only want to collapse the near-simultaneous
    ' tap-fanout case.  250 ms is generous — tap-point spread is
    ' typically < 1 ms.
    Private Const _dedupWindowMs As Integer = 250
    Private Const _dedupPruneEvery As Integer = 5000
    Private Const _dedupPruneAgeSeconds As Integer = 2
    Private ReadOnly _recentHashes As New Dictionary(Of ULong, DateTime)()
    Private ReadOnly _recentHashesLock As New Object()
    Private _dedupInserts As Integer

    Private _componentToWriterIface As New Dictionary(Of Integer, Integer)()
    Private _liveNextPacketNumber As Integer
    Private _liveStartedAtUtc As DateTime
    Private _liveWarnedNoEvents As Boolean

    ' Component-ID filter applied in the consumer.  0 = accept all.
    ' pktmon itself captures everything (see PktMon.Session.Start) —
    ' filtering pktmon at the session layer emits zero events on the
    ' setups we've tested, so we filter here where per-event ComponentId
    ' is available from the ETW payload.
    Private _liveComponentFilter As Integer

    Public Sub New(Optional initialPid As Integer = 0)
        _initialPid = initialPid
        Me.Text = "Full Packet Capture (pktmon)"
        Me.Width = 1200
        Me.Height = 780
        Me.StartPosition = FormStartPosition.Manual
        Me.MinimumSize = New Size(800, 500)
        BuildLayout()
        AddHandler Me.FormClosing, AddressOf OnFormClosingHandler
        AddHandler Me.Load, Sub(s, e)
                                Try
                                    If _bottomSplit IsNot Nothing AndAlso _bottomSplit.Width > 0 Then
                                        _bottomSplit.SplitterDistance = _bottomSplit.Width \ 2
                                    End If
                                Catch
                                End Try
                                PopulateComponents()
                            End Sub
    End Sub

    ' Display wrapper for the components ComboBox — carries the id we
    ' pass to pktmon and the human string ComboBox shows.  Kept as a
    ' small typed class rather than an anonymous type so the ComboBox
    ' DisplayMember binding has something stable to reflect against.
    Private Class ComponentItem
        Public Property Id As Integer
        Public Property DisplayText As String
        Public Sub New(id As Integer, text As String)
            Me.Id = id
            Me.DisplayText = text
        End Sub
        Public Overrides Function ToString() As String
            Return DisplayText
        End Function
    End Class

    ' Fill the component ComboBox once at form-load.  pktmon comp list
    ' requires elevation; if it returns nothing (access denied, driver
    ' offline) we leave the ComboBox at just "All components" — the
    ' user still gets a working capture, just without the per-component
    ' knob.  We prefer NICs at the top of the list since that's the
    ' interesting case; filter/protocol layers go below a separator.
    ' Refresh clears the whole ComboBox except the "All components"
    ' sentinel and re-runs PopulateComponents.  Preserves the currently
    ' selected component id when possible so an accidental click
    ' doesn't reset your filter.
    Private Sub OnRefreshComponents(sender As Object, e As EventArgs)
        Dim priorId As Integer = 0
        Dim priorSel = TryCast(_cmbComponent.SelectedItem, ComponentItem)
        If priorSel IsNot Nothing Then priorId = priorSel.Id

        _cmbComponent.BeginUpdate()
        Try
            Dim keep = _cmbComponent.Items(0)                          ' "All components" sentinel
            _cmbComponent.Items.Clear()
            _cmbComponent.Items.Add(keep)
            _cmbComponent.SelectedIndex = 0
        Finally
            _cmbComponent.EndUpdate()
        End Try

        PopulateComponents()

        If priorId > 0 Then
            For i As Integer = 0 To _cmbComponent.Items.Count - 1
                Dim it = TryCast(_cmbComponent.Items(i), ComponentItem)
                If it IsNot Nothing AndAlso it.Id = priorId Then
                    _cmbComponent.SelectedIndex = i
                    Exit For
                End If
            Next
        End If
    End Sub

    Private Sub PopulateComponents()
        Dim comps = PktMon.ListComponents()
        If comps Is Nothing OrElse comps.Count = 0 Then Return

        ' Windows' default `pktmon comp list` output lists NICs only —
        ' no Type column, so TypeName is empty across the board.  When
        ' that's the case, drop the NIC / non-NIC grouping entirely and
        ' show one flat id-sorted list.  When TypeName IS populated
        ' (older/verbose builds), split by type so filters and protocol
        ' layers land below the physical adapters.
        Dim anyTyped = comps.Any(Function(c) Not String.IsNullOrEmpty(c.TypeName))

        _cmbComponent.BeginUpdate()
        Try
            ' "All components" was added in BuildLayout; leave it as [0].
            If Not anyTyped Then
                For Each c In comps.OrderBy(Function(x) x.Id)
                    _cmbComponent.Items.Add(New ComponentItem(c.Id, FormatComponent(c)))
                Next
            Else
                Dim nics = comps.Where(Function(c) c.TypeName.StartsWith("Nic", StringComparison.OrdinalIgnoreCase)).ToList()
                Dim others = comps.Except(nics).ToList()
                For Each c In nics
                    _cmbComponent.Items.Add(New ComponentItem(c.Id, FormatComponent(c)))
                Next
                If nics.Count > 0 AndAlso others.Count > 0 Then
                    _cmbComponent.Items.Add(New ComponentItem(-1, "──────────  Filters / protocol layers  ──────────"))
                End If
                For Each c In others
                    _cmbComponent.Items.Add(New ComponentItem(c.Id, FormatComponent(c)))
                Next
            End If
        Finally
            _cmbComponent.EndUpdate()
        End Try
    End Sub

    ' Prefer Description → Name → "(unnamed)"; append MAC in parens
    ' when present (helps disambiguate multiple Wi-Fi adapters or a
    ' physical NIC vs its Multiplexor); append TypeName in brackets
    ' only when the pktmon build actually populated it.
    Private Shared Function FormatComponent(c As PktMon.Component) As String
        Dim label = If(Not String.IsNullOrEmpty(c.Description), c.Description,
                    If(Not String.IsNullOrEmpty(c.Name), c.Name, "(unnamed)"))
        Dim macPart = If(String.IsNullOrEmpty(c.MacAddress), "", $" ({c.MacAddress})")
        Dim typePart = If(String.IsNullOrEmpty(c.TypeName), "", $" [{c.TypeName}]")
        Return $"{c.Id} — {label}{macPart}{typePart}"
    End Function

    Private Sub BuildLayout()
        _btnStart = New Button With {.Text = "Start", .Location = New Point(10, 8), .Width = 70}
        _btnStop = New Button With {.Text = "Stop", .Location = New Point(85, 8), .Width = 70, .Enabled = False}
        _btnSave = New Button With {.Text = "Save PCAPNG…", .Location = New Point(170, 8), .Width = 110, .Enabled = False}
        _btnWireshark = New Button With {.Text = "Open in Wireshark", .Location = New Point(285, 8), .Width = 130, .Enabled = False}

        _lblFilter = New Label With {
            .Text = "Filter:",
            .Location = New Point(425, 12),
            .AutoSize = True
        }
        ' Filter box stretches to fill the toolbar gap between the
        ' filter label on the left and the Dedupe checkbox pinned on
        ' the right — anchoring Left+Right keeps that fill correct on
        ' form resize.  ChkDedupWidth below is the fixed reserve so the
        ' filter width calculation and the Dedupe placement stay in sync.
        _txtFilter = New TextBox With {
            .Location = New Point(470, 9),
            .Width = ClientSize.Width - 470 - ChkDedupReserve,
            .PlaceholderText = "filter — e.g.  tls && ip.addr == 8.8.8.8 || port == 53",
            .Anchor = AnchorStyles.Top Or AnchorStyles.Left Or AnchorStyles.Right
        }
        ' Apply on Enter only — filtering on every keystroke stalls
        ' the UI once _packets is in the millions.  Escape clears.
        AddHandler _txtFilter.KeyDown, AddressOf OnFilterKeyDown
        Dim tip As New ToolTip()
        tip.SetToolTip(_txtFilter,
            "Wireshark-style display filter." & vbCrLf &
            "  fields: ip.src, ip.dst, ip.addr, sport, dport, port, proto, info, length" & vbCrLf &
            "  ops:    == != contains  (and && || !)" & vbCrLf &
            "  shortcuts: bare word 'tls' → proto contains tls;  bare '443' → port match" & vbCrLf &
            "  Enter to apply, Esc to clear.")

        ' Fixed size (no AutoSize) so the reserved gap next to the
        ' filter textbox stays accurate regardless of DPI scaling —
        ' with AutoSize on, "Dedupe (content)" at 150% DPI got wider
        ' than the reserve and clipped the filter box's right edge.
        _chkDedup = New CheckBox With {
            .Text = "Dedupe (content)",
            .Location = New Point(ClientSize.Width - ChkDedupWidth - 10, 10),
            .Width = ChkDedupWidth,
            .AutoSize = False,
            .Checked = True,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Right
        }

        ' Component picker lives on its own row so the ComboBox can be
        ' wide enough for long adapter names + MAC + type suffix without
        ' crowding the toolbar.  Refresh button re-runs `pktmon comp
        ' list` so newly-plugged adapters show up without reopening
        ' the window.
        _lblComponent = New Label With {
            .Text = "Component:",
            .Location = New Point(10, 46),
            .AutoSize = True
        }
        _cmbComponent = New ComboBox With {
            .Location = New Point(100, 42),
            .Width = ClientSize.Width - 200,
            .DropDownStyle = ComboBoxStyle.DropDownList,
            .DisplayMember = "DisplayText",
            .Anchor = AnchorStyles.Top Or AnchorStyles.Left Or AnchorStyles.Right
        }
        _cmbComponent.Items.Add(New ComponentItem(0, "All components"))
        _cmbComponent.SelectedIndex = 0
        _btnRefreshComponents = New Button With {
            .Text = "Refresh",
            .Location = New Point(ClientSize.Width - 90, 42),
            .Width = 80,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Right
        }
        AddHandler _btnRefreshComponents.Click, AddressOf OnRefreshComponents

        ' Two full-width strips below the toolbar: state+file on top,
        ' counter breakdown below.  Kept as separate labels so a Stop
        ' can replace the file path without wiping the final counter
        ' snapshot the user just captured.  AutoEllipsis draws '…' when
        ' the text still can't fit, so long paths don't clip off-form.
        _lblStatus = New Label With {
            .Text = If(PktMon.IsAvailable(), "Idle", "pktmon.exe not found — Windows 10 1809+ required"),
            .Location = New Point(10, 76),
            .Width = ClientSize.Width - 20,
            .Height = 20,
            .AutoSize = False,
            .AutoEllipsis = True,
            .TextAlign = ContentAlignment.MiddleLeft,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Left Or AnchorStyles.Right
        }
        _lblStats = New Label With {
            .Text = "",
            .Location = New Point(10, 96),
            .Width = ClientSize.Width - 20,
            .Height = 20,
            .AutoSize = False,
            .AutoEllipsis = True,
            .TextAlign = ContentAlignment.MiddleLeft,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Left Or AnchorStyles.Right,
            .ForeColor = SystemColors.GrayText
        }
        AddHandler _btnStart.Click, AddressOf OnStart
        AddHandler _btnStop.Click, AddressOf OnStop
        AddHandler _btnSave.Click, AddressOf OnSave
        AddHandler _btnWireshark.Click, AddressOf OnOpenInWireshark

        _split = New SplitContainer With {
            .Orientation = Orientation.Horizontal,
            .Location = New Point(10, 122),
            .Width = ClientSize.Width - 20,
            .Height = ClientSize.Height - 132,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Bottom Or AnchorStyles.Left Or AnchorStyles.Right,
            .SplitterDistance = 380
        }

        _dgv = New DataGridView With {
            .Dock = DockStyle.Fill,
            .AllowUserToAddRows = False,
            .AllowUserToDeleteRows = False,
            .ReadOnly = True,
            .RowHeadersVisible = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            .MultiSelect = False,
            .AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None,
            .AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.None,
            .VirtualMode = True
        }
        AppUtils.EnableDoubleBuffering(_dgv)
        AddHandler _dgv.CellValueNeeded, AddressOf OnCellValueNeeded
        AddHandler _dgv.SelectionChanged, AddressOf OnSelectionChanged

        _dgv.Columns.Add("colNo", "No")
        _dgv.Columns.Add("colTime", "Time")
        _dgv.Columns.Add("colSrc", "Source")
        _dgv.Columns.Add("colSPort", "SPort")
        _dgv.Columns.Add("colDst", "Destination")
        _dgv.Columns.Add("colDPort", "DPort")
        _dgv.Columns.Add("colProto", "Protocol")
        _dgv.Columns.Add("colLen", "Length")
        _dgv.Columns.Add("colInfo", "Info")
        _dgv.Columns("colNo").Width = 55
        _dgv.Columns("colTime").Width = 125
        _dgv.Columns("colSrc").Width = 140
        _dgv.Columns("colSPort").Width = 55
        _dgv.Columns("colDst").Width = 140
        _dgv.Columns("colDPort").Width = 55
        _dgv.Columns("colProto").Width = 75
        _dgv.Columns("colLen").Width = 60
        _dgv.Columns("colInfo").Width = 440

        ' Bottom split: dissect tree on the left, hex on the right —
        ' Wireshark's classic third pane.  Vertical splitter = panes
        ' side by side.
        _bottomSplit = New SplitContainer With {
            .Dock = DockStyle.Fill,
            .Orientation = Orientation.Vertical,
            .SplitterDistance = 500
        }

        _detail = CodeEditor.CreateLogView()
        _hex = CodeEditor.CreateLogView()

        _split.Panel1.Controls.Add(_dgv)
        _bottomSplit.Panel1.Controls.Add(_detail)
        _bottomSplit.Panel2.Controls.Add(_hex)
        _split.Panel2.Controls.Add(_bottomSplit)

        Me.Controls.AddRange({_btnStart, _btnStop, _btnSave, _btnWireshark,
                              _lblFilter, _txtFilter, _chkDedup,
                              _lblComponent, _cmbComponent, _btnRefreshComponents,
                              _lblStatus, _lblStats, _split})
    End Sub

    Private Sub OnStart(sender As Object, e As EventArgs)
        If Not PktMon.IsAvailable() Then
            MessageBox.Show(Me, "pktmon.exe was not found in System32. Requires Windows 10 1809 or later.",
                            "pktmon", MessageBoxButtons.OK, MessageBoxIcon.Error)
            Return
        End If

        Dim baseName = $"pktmon_{DateTime.Now:yyyyMMdd_HHmmss}" &
                       If(_initialPid > 0, $"_pid{_initialPid}", "")
        Dim dir = Path.Combine(Path.GetTempPath(), "procAnalyzer_pktmon")
        Try
            Directory.CreateDirectory(dir)
        Catch
        End Try
        Dim pcapPath = Path.Combine(dir, baseName & ".pcapng")

        _packets.Clear()
        _totalPacketsAppended = 0
        ' Recompile the filter that was left in the box, if any, so a
        ' fresh capture inherits the same filter without an extra Enter.
        _view = Nothing
        _filterPredicate = Nothing
        If Not String.IsNullOrWhiteSpace(_txtFilter.Text) Then
            Try
                _filterPredicate = PacketFilter.Compile(_txtFilter.Text)
                _view = New List(Of Integer)()
                _txtFilter.BackColor = SystemColors.Window
            Catch ex As Exception
                _txtFilter.BackColor = Color.MistyRose
                AppUtils.Log("PktMon", $"Filter error: {ex.Message}")
            End Try
        End If
        _componentToWriterIface = New Dictionary(Of Integer, Integer)()
        _liveNextPacketNumber = 0
        SyncLock _recentHashesLock
            _recentHashes.Clear()
            _dedupInserts = 0
        End SyncLock
        Dim discard As PcapNgReader.PacketIndex = Nothing
        While _liveQueue.TryDequeue(discard)
        End While
        _dgv.RowCount = 0
        CodeEditor.ClearLog(_detail)
        CodeEditor.ClearLog(_hex)

        _liveComponentFilter = SelectedComponentId()
        _session = New PktMon.Session(AddressOf AppUtils.Log)
        Try
            _session.Start()
        Catch ex As Exception
            MessageBox.Show(Me, $"Failed to arm pktmon:{Environment.NewLine}{ex.Message}",
                            "pktmon", MessageBoxButtons.OK, MessageBoxIcon.Error)
            _session = Nothing
            Return
        End Try

        _capturePath = pcapPath

        Try
            StartLiveConsumer(pcapPath)
        Catch ex As Exception
            MessageBox.Show(Me, $"Live consumer failed to start:{Environment.NewLine}{ex.Message}",
                            "pktmon", MessageBoxButtons.OK, MessageBoxIcon.Error)
            Try
                _session.Stop()
            Catch
            End Try
            _session = Nothing
            Return
        End Try

        _btnStart.Enabled = False
        _btnStop.Enabled = True
        _btnSave.Enabled = False
        ' PCAPNG is being written incrementally; Wireshark can tail it
        ' via FileShare.Read on the writer.
        _btnWireshark.Enabled = True
        _cmbComponent.Enabled = False                                  ' component set is baked into the pktmon session
        _btnRefreshComponents.Enabled = False
        _lblStatus.Text = $"Live — {pcapPath}"
        _lblStats.Text = FormatStats(0, 0, 0L, 0L)
    End Sub

    ' Read the ComboBox selection.  Returns 0 when "All components" is
    ' chosen (or the separator row was somehow selected, which the
    ' DropDownList style shouldn't allow but we guard anyway).  The
    ' consumer treats 0 as "accept every ComponentId".
    Private Function SelectedComponentId() As Integer
        Dim sel = TryCast(_cmbComponent.SelectedItem, ComponentItem)
        If sel Is Nothing Then Return 0
        If sel.Id <= 0 Then Return 0
        Return sel.Id
    End Function

    Private Sub StartLiveConsumer(pcapPath As String)
        _liveWriter = New PcapNgWriter(pcapPath)

        _liveTimer = New System.Windows.Forms.Timer With {.Interval = 150}
        AddHandler _liveTimer.Tick, AddressOf OnLiveTick
        _liveTimer.Start()

        _rtSession = PktMonRealtime.Start(
            onPacket:=AddressOf OnLivePacketFromConsumerThread,
            log:=AddressOf AppUtils.Log)
        _liveStartedAtUtc = DateTime.UtcNow
        _liveWarnedNoEvents = False
    End Sub

    ' Runs on the ETW consumer thread.  Do the minimum: dedupe, dissect,
    ' write to PCAPNG (locked so concurrent frames don't tear the file),
    ' enqueue for the UI drain.  Never touch _dgv from here.
    Private Sub OnLivePacketFromConsumerThread(pkt As PktMonRealtime.RtPacket)
        Try
            ' Component filter — 0 means accept everything.  Applied
            ' before dedup so a filtered-out component doesn't poison the
            ' hash cache for the component we actually want.
            Dim compFilter = Volatile.Read(_liveComponentFilter)
            If compFilter <> 0 AndAlso pkt.ComponentId <> compFilter Then Return

            If _chkDedup.Checked Then
                Dim h = ContentHash(pkt.PacketBytes)
                Dim now = pkt.TimestampUtc
                SyncLock _recentHashesLock
                    Dim last As DateTime
                    If _recentHashes.TryGetValue(h, last) AndAlso
                       (now - last).TotalMilliseconds < _dedupWindowMs Then
                        _recentHashes(h) = now                          ' refresh so a train of taps stays collapsed
                        Return
                    End If
                    _recentHashes(h) = now
                    _dedupInserts += 1
                    If _dedupInserts >= _dedupPruneEvery Then
                        _dedupInserts = 0
                        PruneRecentHashes(now)
                    End If
                End SyncLock
            End If

            Dim d = PacketDissect.Dissect(pkt.PacketBytes, pkt.LinkType)

            Dim writerIfaceId As Integer
            SyncLock _liveWriterLock
                If _liveWriter Is Nothing Then Return           ' stop raced us
                If Not _componentToWriterIface.TryGetValue(pkt.ComponentId, writerIfaceId) Then
                    writerIfaceId = _liveWriter.AddInterface(
                        linkType:=pkt.LinkType,
                        name:=$"PktMon.Component.{pkt.ComponentId}",
                        description:=$"pktmon component {pkt.ComponentId}")
                    _componentToWriterIface(pkt.ComponentId) = writerIfaceId
                End If

                _liveWriter.WritePacket(
                    interfaceId:=writerIfaceId,
                    timestampUtc:=pkt.TimestampUtc,
                    packetBytes:=pkt.PacketBytes,
                    originalLength:=pkt.OriginalLength,
                    direction:=pkt.Direction,
                    packetId:=pkt.PacketId)
            End SyncLock

            Dim idx = New PcapNgReader.PacketIndex With {
                .Number = Interlocked.Increment(_liveNextPacketNumber),
                .TimestampUtc = pkt.TimestampUtc,
                .CapturedLen = pkt.PacketBytes.Length,
                .OriginalLen = pkt.OriginalLength,
                .LinkType = pkt.LinkType,
                .InterfaceId = writerIfaceId,
                .SrcText = d.Src,
                .DstText = d.Dst,
                .SrcPort = d.SrcPort,
                .DstPort = d.DstPort,
                .Protocol = d.Protocol,
                .Info = d.Info,
                .Direction = If(pkt.Direction = 1, "inbound",
                             If(pkt.Direction = 2, "outbound", "")),
                .PacketId = pkt.PacketId,
                .DropCount = pkt.DropCount,
                .LiveBytes = pkt.PacketBytes
            }
            _liveQueue.Enqueue(idx)
        Catch
            ' Callbacks must not throw across the ETW boundary.
        End Try
    End Sub

    Private Sub OnLiveTick(sender As Object, e As EventArgs)
        Dim drained As Integer = 0
        Dim item As PcapNgReader.PacketIndex = Nothing
        Dim wasAtBottom = IsDgvAtBottom()
        Dim viewChanged As Boolean = False
        Dim hasFilter = _view IsNot Nothing AndAlso _filterPredicate IsNot Nothing
        While _liveQueue.TryDequeue(item) AndAlso drained < 500
            _packets.Add(item)
            If hasFilter AndAlso _filterPredicate(item) Then
                _view.Add(_packets.Count - 1)
                viewChanged = True
            End If
            drained += 1
        End While
        _totalPacketsAppended += drained

        ' Trim from the front once we've exceeded MaxPackets.  Done in one
        ' RemoveRange call per tick rather than one RemoveAt(0) per packet —
        ' at 500 drained/tick that's 500× cheaper.  The .pcapng on disk still
        ' has every packet, so trimming only costs us scrollback depth.
        If _packets.Count > MaxPackets Then
            Dim overflow As Integer = _packets.Count - MaxPackets
            _packets.RemoveRange(0, overflow)
            ' _view holds indices into _packets.  Every surviving index
            ' needs to be shifted down by `overflow`; entries that pointed
            ' at trimmed packets (index < overflow) are dropped.  Doing
            ' this in a single compacting pass avoids re-running the
            ' filter predicate across the whole retained window.
            If _view IsNot Nothing Then
                Dim dst As Integer = 0
                For src As Integer = 0 To _view.Count - 1
                    Dim shifted As Integer = _view(src) - overflow
                    If shifted >= 0 Then
                        _view(dst) = shifted
                        dst += 1
                    End If
                Next
                If dst < _view.Count Then
                    _view.RemoveRange(dst, _view.Count - dst)
                End If
                viewChanged = True
            End If
        End If

        If drained > 0 OrElse viewChanged Then
            _dgv.RowCount = If(_view IsNot Nothing, _view.Count, _packets.Count)
            If wasAtBottom AndAlso _dgv.RowCount > 0 Then
                Try
                    _dgv.FirstDisplayedScrollingRowIndex = _dgv.RowCount - 1
                Catch
                End Try
            ElseIf viewChanged Then
                _dgv.Invalidate()
            End If
        End If
        UpdateStatus()
    End Sub

    Private Sub UpdateStatus()
        If _rtSession Is Nothing Then Return
        Dim raw = _rtSession.RawEventCount
        Dim parsed = _rtSession.ParsedPacketCount
        Dim shown = _dgv.RowCount
        _lblStatus.Text = $"Live — {_capturePath}"
        _lblStats.Text = FormatStats(shown, _packets.Count, parsed, raw) &
                         AppUtils.FormatRingFill(_totalPacketsAppended, _packets.Count, MaxPackets)
        If Not _liveWarnedNoEvents AndAlso raw = 0 AndAlso
           (DateTime.UtcNow - _liveStartedAtUtc).TotalSeconds >= 5 Then
            _liveWarnedNoEvents = True
            AppUtils.Log("PktMon", "5s in, zero events. Either the PktMon manifest " &
                         "provider isn't fanning packets out to secondary sessions on " &
                         "this Windows build, or the session/provider enable didn't " &
                         "stick.")
        End If
    End Sub

    ' Common formatter used by both live-tick updates and the final
    ' snapshot at Stop, so the two are visually identical.  Thousands
    ' separators help scan large numbers at a glance.
    Private Shared Function FormatStats(shown As Integer, captured As Integer,
                                        parsed As Long, raw As Long) As String
        Return $"{shown:N0} shown / {captured:N0} captured / {parsed:N0} parsed / {raw:N0} raw ETW"
    End Function

    Private Function IsDgvAtBottom() As Boolean
        Try
            If _dgv.RowCount = 0 Then Return True
            Dim visible = _dgv.DisplayedRowCount(includePartialRow:=False)
            Dim first = _dgv.FirstDisplayedScrollingRowIndex
            If first < 0 Then Return True
            Return (first + visible) >= _dgv.RowCount
        Catch
            Return False
        End Try
    End Function

    ' All filter evaluation goes through the compiled predicate in
    ' _filterPredicate (built by PacketFilter.Compile).  Callers check
    ' _view Is Nothing to skip filtering entirely on the empty-filter
    ' fast path.

    ' Cheap 64-bit rolling hash — XOR + rotate only, no arithmetic ops,
    ' so it can't trigger VB's checked-arithmetic OverflowException path
    ' the way a straight FNV multiply would.  Slightly weaker mixing
    ' than FNV/xxHash proper but the dedup window is only ~5000 entries
    ' wide, well below any birthday-collision worry with a 64-bit key.
    '
    ' Processes 8 bytes per loop iteration when it can — a 1500-byte
    ' Ethernet frame takes ~200 iterations, negligible next to the
    ' packet-arrival overhead.
    Private Shared Function ContentHash(bytes As Byte()) As ULong
        If bytes Is Nothing OrElse bytes.Length = 0 Then Return 0UL
        ' Length seeds the state so packets that differ only by trailing
        ' padding don't collide.
        Dim h As ULong = &HCBF29CE484222325UL Xor CULng(bytes.Length)
        Dim i As Integer = 0
        Do While i + 8 <= bytes.Length
            Dim w As ULong = BitConverter.ToUInt64(bytes, i)
            h = h Xor w
            h = (h << 27) Or (h >> 37)                                 ' rotate-left 27
            i += 8
        Loop
        Do While i < bytes.Length
            h = h Xor CULng(bytes(i))
            h = (h << 5) Or (h >> 59)                                  ' rotate-left 5
            i += 1
        Loop
        Return h
    End Function

    ' Drop hashes older than _dedupPruneAgeSeconds.  Called from inside
    ' the SyncLock in OnLivePacketFromConsumerThread every N inserts —
    ' amortised cost, no separate timer thread.  A dictionary rebuild is
    ' simpler than in-place removal because Dictionary can't be modified
    ' during iteration.
    Private Sub PruneRecentHashes(now As DateTime)
        Dim cutoff = now.AddSeconds(-_dedupPruneAgeSeconds)
        Dim survivors As New Dictionary(Of ULong, DateTime)(_recentHashes.Count)
        For Each kv In _recentHashes
            If kv.Value >= cutoff Then survivors(kv.Key) = kv.Value
        Next
        _recentHashes.Clear()
        For Each kv In survivors
            _recentHashes(kv.Key) = kv.Value
        Next
    End Sub

    Private Sub OnFilterKeyDown(sender As Object, e As KeyEventArgs)
        If e.KeyCode = Keys.Enter Then
            RecomputeView()
            e.Handled = True
            e.SuppressKeyPress = True                                    ' silences the ding
        ElseIf e.KeyCode = Keys.Escape Then
            _txtFilter.Clear()
            RecomputeView()
            e.Handled = True
            e.SuppressKeyPress = True
        End If
    End Sub

    ' Compile the filter and rebuild _view.  On a parse error we show
    ' the message in the status label and leave the current view alone
    ' (so the user can fix the typo without losing their view).  Colour
    ' the textbox red until they either fix it or clear it.
    Private Sub RecomputeView()
        Dim text = _txtFilter.Text
        If String.IsNullOrWhiteSpace(text) Then
            _filterPredicate = Nothing
            _view = Nothing
            _dgv.RowCount = _packets.Count
            _txtFilter.BackColor = SystemColors.Window
            _dgv.Invalidate()
            UpdateStatus()
            Return
        End If

        Dim pred As Func(Of PcapNgReader.PacketIndex, Boolean)
        Try
            pred = PacketFilter.Compile(text)
        Catch ex As PacketFilter.FilterException
            _txtFilter.BackColor = Color.MistyRose
            _lblStatus.Text = "Filter error: " & ex.Message
            Return
        Catch ex As Exception
            _txtFilter.BackColor = Color.MistyRose
            _lblStatus.Text = "Filter error: " & ex.Message
            Return
        End Try

        _filterPredicate = pred
        Dim v As New List(Of Integer)(_packets.Count)
        For i = 0 To _packets.Count - 1
            If pred(_packets(i)) Then v.Add(i)
        Next
        _view = v
        _dgv.RowCount = v.Count
        _txtFilter.BackColor = SystemColors.Window
        _dgv.Invalidate()
        UpdateStatus()
    End Sub

    Private Sub OnStop(sender As Object, e As EventArgs)
        If _session Is Nothing AndAlso _rtSession Is Nothing Then Return
        _btnStop.Enabled = False

        ' Snapshot session counters before StopLiveConsumer nulls the
        ' session out; the second label keeps its final values so the
        ' user can still read the breakdown after Stop.
        Dim finalRaw As Long = If(_rtSession IsNot Nothing, _rtSession.RawEventCount, 0L)
        Dim finalParsed As Long = If(_rtSession IsNot Nothing, _rtSession.ParsedPacketCount, 0L)
        StopLiveConsumer()
        Try
            _session?.Stop()
        Catch
        End Try
        _session = Nothing
        _lblStatus.Text = $"Stopped — {_capturePath}"
        _lblStats.Text = FormatStats(_dgv.RowCount, _packets.Count, finalParsed, finalRaw)
        _btnStart.Enabled = True
        _btnSave.Enabled = _packets.Count > 0
        _btnWireshark.Enabled = _packets.Count > 0
        _cmbComponent.Enabled = True
        _btnRefreshComponents.Enabled = True
    End Sub

    Private Sub StopLiveConsumer()
        If _liveTimer IsNot Nothing Then
            Try
                _liveTimer.Stop()
                _liveTimer.Dispose()
            Catch
            End Try
            _liveTimer = Nothing
        End If
        If _rtSession IsNot Nothing Then
            Try
                _rtSession.Stop()
            Catch
            End Try
            _rtSession = Nothing
        End If
        ' Final drain — anything the consumer queued between last tick
        ' and Stop.
        Dim wasAtBottom = IsDgvAtBottom()
        Dim item As PcapNgReader.PacketIndex = Nothing
        Dim hasFilter = _view IsNot Nothing AndAlso _filterPredicate IsNot Nothing
        While _liveQueue.TryDequeue(item)
            _packets.Add(item)
            If hasFilter AndAlso _filterPredicate(item) Then
                _view.Add(_packets.Count - 1)
            End If
        End While
        _dgv.RowCount = If(_view IsNot Nothing, _view.Count, _packets.Count)
        If wasAtBottom AndAlso _dgv.RowCount > 0 Then
            Try
                _dgv.FirstDisplayedScrollingRowIndex = _dgv.RowCount - 1
            Catch
            End Try
        End If
        SyncLock _liveWriterLock
            _liveWriter?.Dispose()
            _liveWriter = Nothing
        End SyncLock
    End Sub

    Private Sub OnCellValueNeeded(sender As Object, e As DataGridViewCellValueEventArgs)
        If e.RowIndex < 0 Then Return
        Dim p = PacketAt(e.RowIndex)
        If p Is Nothing Then Return
        Select Case e.ColumnIndex
            Case 0 : e.Value = p.Number.ToString()
            Case 1 : e.Value = p.TimestampUtc.ToLocalTime().ToString("HH:mm:ss.ffffff")
            Case 2 : e.Value = p.SrcText
            Case 3 : e.Value = If(p.SrcPort > 0, p.SrcPort.ToString(), "")
            Case 4 : e.Value = p.DstText
            Case 5 : e.Value = If(p.DstPort > 0, p.DstPort.ToString(), "")
            Case 6 : e.Value = p.Protocol
            Case 7 : e.Value = p.OriginalLen.ToString()
            Case 8 : e.Value = p.Info
        End Select
    End Sub

    ' Grid row → packet lookup.  Straight index into _packets when the
    ' filter is empty; via _view otherwise.
    Private Function PacketAt(rowIndex As Integer) As PcapNgReader.PacketIndex
        If _view IsNot Nothing Then
            If rowIndex < 0 OrElse rowIndex >= _view.Count Then Return Nothing
            Dim realIdx = _view(rowIndex)
            If realIdx < 0 OrElse realIdx >= _packets.Count Then Return Nothing
            Return _packets(realIdx)
        End If
        If rowIndex < 0 OrElse rowIndex >= _packets.Count Then Return Nothing
        Return _packets(rowIndex)
    End Function

    Private Sub OnSelectionChanged(sender As Object, e As EventArgs)
        If _dgv.CurrentRow Is Nothing Then Return
        Dim p = PacketAt(_dgv.CurrentRow.Index)
        If p Is Nothing Then Return
        Try
            Dim bytes As Byte() = p.LiveBytes
            If bytes Is Nothing Then Return
            Dim d = PacketDissect.Dissect(bytes, p.LinkType)
            Dim sb As New Text.StringBuilder()
            sb.AppendLine($"Frame {p.Number}: {p.OriginalLen} bytes on wire, {p.CapturedLen} bytes captured")
            sb.AppendLine($"  Time: {p.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss.ffffff}")
            sb.AppendLine($"  Epoch (UTC): {p.TimestampUtc:yyyy-MM-dd HH:mm:ss.ffffff}")
            sb.AppendLine($"  Interface: [{p.InterfaceId}] pktmon component {p.InterfaceId}")
            sb.AppendLine($"  LinkType: {p.LinkType} ({LinkTypeName(p.LinkType)})")
            If Not String.IsNullOrEmpty(p.Direction) Then sb.AppendLine($"  Direction: {p.Direction}")
            If p.PacketId <> 0UL Then sb.AppendLine($"  Packet ID: 0x{p.PacketId:X16}")
            If p.DropCount <> 0UL Then sb.AppendLine($"  Drops since previous event on this component: {p.DropCount}")
            If Not String.IsNullOrEmpty(p.Comment) Then sb.AppendLine($"  Comment: {p.Comment}")

            sb.AppendLine()
            For Each line In d.Lines
                sb.AppendLine(line)
            Next
            CodeEditor.SetText(_detail, sb.ToString())
            CodeEditor.SetText(_hex, PacketDissect.HexDump(bytes))
        Catch ex As Exception
            CodeEditor.SetText(_detail, $"Detail failed: {ex.Message}")
            CodeEditor.SetText(_hex, "")
        End Try
    End Sub

    Private Shared Function LinkTypeName(lt As Integer) As String
        Select Case lt
            Case 1 : Return "Ethernet"
            Case 101 : Return "Raw IP"
            Case 105 : Return "IEEE 802.11"
            Case 113 : Return "Linux SLL"
            Case 127 : Return "Radiotap 802.11"
            Case 143 : Return "DOCSIS"
            Case 162 : Return "PPI"
            Case 228 : Return "IPv4"
            Case 229 : Return "IPv6"
            Case 290 : Return "ETW"
            Case Else : Return "Unknown"
        End Select
    End Function

    Private Sub OnSave(sender As Object, e As EventArgs)
        If String.IsNullOrEmpty(_capturePath) OrElse Not File.Exists(_capturePath) Then Return
        Using sfd As New SaveFileDialog() With {
            .Title = "Save PCAPNG",
            .Filter = "PCAPNG (*.pcapng)|*.pcapng|PCAP (*.pcap)|*.pcap|All Files (*.*)|*.*",
            .DefaultExt = "pcapng",
            .FileName = Path.GetFileName(_capturePath),
            .OverwritePrompt = True,
            .AddExtension = True
        }
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return
            Try
                File.Copy(_capturePath, sfd.FileName, overwrite:=True)
                AppUtils.Log("PktMon", $"Saved capture to {sfd.FileName}")
            Catch ex As Exception
                MessageBox.Show(Me, $"Save failed: {ex.Message}", "pktmon",
                                MessageBoxButtons.OK, MessageBoxIcon.Error)
            End Try
        End Using
    End Sub

    Private Sub OnOpenInWireshark(sender As Object, e As EventArgs)
        If String.IsNullOrEmpty(_capturePath) OrElse Not File.Exists(_capturePath) Then Return
        Try
            ' Rely on the .pcapng file association Wireshark installs.
            ' If Wireshark isn't installed, the shell shows its own
            ' "no app" dialog, which is more useful than us guessing.
            Dim psi As New ProcessStartInfo(_capturePath) With {.UseShellExecute = True}
            Process.Start(psi)
        Catch ex As Exception
            MessageBox.Show(Me, $"Could not open capture: {ex.Message}", "pktmon",
                            MessageBoxButtons.OK, MessageBoxIcon.Error)
        End Try
    End Sub

    Protected Overrides Sub OnFormClosed(e As FormClosedEventArgs)
        ' Drop the virtual-grid row count BEFORE the base dispose cascade.
        ' _liveQueue drains into the DGV as packets arrive, and a long
        ' live capture easily accumulates hundreds of thousands of rows —
        ' same close-lag pattern we fixed on the hex editor / disassembler
        ' / hex-diff forms.
        Try
            _dgv.RowCount = 0
        Catch
        End Try
        MyBase.OnFormClosed(e)
    End Sub

    Private Sub OnFormClosingHandler(sender As Object, e As FormClosingEventArgs)
        Try
            If _rtSession IsNot Nothing Then
                Try
                    _rtSession.Stop()
                Catch
                End Try
                _rtSession = Nothing
            End If
            If _liveTimer IsNot Nothing Then
                Try
                    _liveTimer.Stop()
                    _liveTimer.Dispose()
                Catch
                End Try
                _liveTimer = Nothing
            End If
            SyncLock _liveWriterLock
                _liveWriter?.Dispose()
                _liveWriter = Nothing
            End SyncLock
            If _session IsNot Nothing Then
                Try
                    _session.Stop()
                Catch
                End Try
                _session = Nothing
            End If
        Catch
        End Try
    End Sub

    ' Heap-breakdown participation (see HeapReporter.vb).  The _packets
    ' list dominates on busy captures (LiveBytes payload runs ~1 KB per
    ' entry); the dedup and consumer-queue bookkeeping is usually tiny
    ' but worth seeing.
    Private Sub HeapRegister(sender As Object, e As EventArgs) Handles MyBase.Load
        HeapReporter.Register(Me)
    End Sub

    Private Sub HeapUnregister(sender As Object, e As FormClosedEventArgs) Handles MyBase.FormClosed
        HeapReporter.Unregister(Me)
    End Sub

    Public Sub LogHeapBreakdown() Implements IHeapReportable.LogHeapBreakdown
        Try
            AppUtils.Log("Heap", "PktMonCaptureForm field sizes:")
            Dim packetsBytes As Long = CLng(_packets.Count) * ApproxPacketBytes
            AppUtils.Log("Heap", $"  _packets: {_packets.Count:N0}/{MaxPackets:N0} entries (approx {HeapFormat.Bytes(packetsBytes)})")
            Dim viewCount As Integer = If(_view IsNot Nothing, _view.Count, 0)
            AppUtils.Log("Heap", $"  _view (filtered projection): {viewCount:N0} indices")
            AppUtils.Log("Heap", $"  _liveQueue (pending drain): {_liveQueue.Count:N0} packets")
            Dim hashCount As Integer
            SyncLock _recentHashesLock
                hashCount = _recentHashes.Count
            End SyncLock
            AppUtils.Log("Heap", $"  _recentHashes (dedup window): {hashCount:N0} entries")
            AppUtils.Log("Heap", $"  _componentToWriterIface: {_componentToWriterIface.Count:N0} entries")
            AppUtils.Log("Heap", $"  _totalPacketsAppended (lifetime counter): {_totalPacketsAppended:N0}")
        Catch ex As Exception
            AppUtils.Log("Heap", $"LogHeapBreakdown error: {ex.Message}")
        End Try
    End Sub
End Class
