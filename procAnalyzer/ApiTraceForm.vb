Option Strict On
Option Infer On

Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Threading
Imports System.Threading.Tasks
Imports System.Windows.Forms

' Live API tracer window.  User picks a PID and which APIs to hook, hits
' Start; the form compiles + injects the tracer DLL via ApiTracer.StartTracing
' and polls the shared ring buffer at ~20 Hz.
'
' Display model:
'   * ApiTracer.PollEvents drains the shared kernel-visible ring (up to
'     ApiTracer.MaxEvents = 4096 per call).  Everything it returns is
'     enqueued into _backlog first — we have to drain the kernel ring in
'     full every tick, otherwise events are lost at the source.
'   * From _backlog we move at most MaxPerTick events into _ring per tick.
'     _ring is a fixed-capacity RingBuffer that backs a VirtualMode DGV,
'     so the UI thread never allocates a DataGridViewRow per event.
'     CellValueNeeded formats cells lazily for whatever rows the DGV
'     actually paints.
'   * Once _ring hits capacity the oldest events fall off the top —
'     bounded memory, terminal-tail scrollback.
Public Class ApiTraceForm
    Inherits Form

    Private Const RingCapacity As Integer = 50000
    Private Const MaxPerTick As Integer = 1000

    Private ReadOnly _pid As Integer
    Private _session As ApiTracer.TraceSession
    Private ReadOnly _pollTimer As New System.Windows.Forms.Timer()
    Private ReadOnly _ring As New RingBuffer(Of ApiTracer.TraceEvent)(RingCapacity)
    Private ReadOnly _backlog As New Queue(Of ApiTracer.TraceEvent)()
    ' Long-lived handle to the target process, opened once at Start with
    ' PROCESS_SYNCHRONIZE so WaitForSingleObject can signal on exit.
    ' PROCESS_QUERY_LIMITED_INFORMATION is included so this succeeds
    ' against elevated / PPL targets that would refuse SYNCHRONIZE alone.
    '
    ' NOTE: earlier this used XExeAndXDll.OpenProcessForWrite, which grants
    ' PROCESS_CREATE_THREAD/VM_OPERATION/VM_WRITE/VM_READ but NOT
    ' SYNCHRONIZE — so WaitForSingleObject returned WAIT_FAILED and the
    ' target-exit path never fired.
    Private _hTarget As IntPtr = IntPtr.Zero

    Private Const PROCESS_SYNCHRONIZE As UInteger = &H100000UI

    Private _panel As Panel
    Private _lblPid As Label
    ' TreeView with checkbox nodes, grouped by ApiTracer.ApiCategories.
    ' Parent-node checks cascade to all children; child-node checks bubble
    ' up so the parent's checked state reflects the "all children checked"
    ' condition (WinForms TreeView doesn't have native tri-state, so the
    ' parent just flips on when every child is on and off otherwise).
    '
    ' The tree lives inside _apiDropDown (a floating ToolStripDropDown popped
    ' open by _btnApis) rather than sitting inline in the toolbar — saves ~180px
    ' of vertical panel real estate.  ToolStripControlHost owns the TreeView
    ' so its check state persists across open/close.
    Private _treeApis As TreeView
    Private _apiDropDown As ToolStripDropDown
    Private _suppressCheckSync As Boolean = False
    Private _btnApis As Button
    Private _btnStart As Button
    Private _btnStop As Button
    Private _btnClear As Button
    Private _btnExport As Button
    Private _chkAutoScroll As CheckBox
    Private _chkShowPayload As CheckBox
    Private _lblStatus As Label
    Private _dgv As DataGridView
    ' Horizontal split: DGV on top, hex+ASCII dump of the selected row's
    ' captured payload underneath.  Panel2Collapsed follows _chkShowPayload.
    Private _split As SplitContainer
    Private _detailPane As TextBox

    Private _totalRows As Long

    Public Sub New(pid As Integer)
        _pid = pid
        Me.Text = $"Live API Tracer — PID {pid}"
        Me.Width = 1150
        Me.Height = 680
        Me.MinimumSize = New Size(750, 400)
        Me.StartPosition = FormStartPosition.Manual

        BuildLayout()

        _pollTimer.Interval = 50
        AddHandler _pollTimer.Tick, AddressOf OnPoll
        AddHandler Me.FormClosing, AddressOf OnFormClosingHandler
    End Sub

    Private Sub BuildLayout()
        _lblPid = New Label With {.Text = $"PID: {_pid}", .Location = New Point(10, 10), .AutoSize = True}

        ' TreeView goes into the popup, NOT the panel — size it for the
        ' expanded tree (categories + leaves from ApiTracer.ApiNames) so scrolling is rare.
        _treeApis = New TreeView With {
            .Width = 300,
            .Height = 380,
            .CheckBoxes = True,
            .HideSelection = True,
            .ShowLines = True,
            .ShowPlusMinus = True,
            .ShowRootLines = True,
            .BorderStyle = BorderStyle.None
        }
        PopulateApiTree()
        AddHandler _treeApis.AfterCheck, AddressOf OnTreeAfterCheck

        Dim host = New ToolStripControlHost(_treeApis) With {
            .AutoSize = False,
            .Size = _treeApis.Size,
            .Margin = Padding.Empty,
            .Padding = Padding.Empty
        }
        _apiDropDown = New ToolStripDropDown With {
            .AutoClose = True,
            .Padding = Padding.Empty,
            .DropShadowEnabled = True
        }
        _apiDropDown.Items.Add(host)

        _btnApis = New Button With {
            .Location = New Point(10, 32),
            .Width = 200, .Height = 28,
            .TextAlign = ContentAlignment.MiddleLeft,
            .Text = "APIs to trace  ▾"
        }
        AddHandler _btnApis.Click, Sub(s, ev)
                                       _apiDropDown.Show(_btnApis, 0, _btnApis.Height)
                                   End Sub

        _btnStart = New Button With {.Text = "Start", .Location = New Point(220, 32), .Width = 80, .Height = 28}
        _btnStop = New Button With {.Text = "Stop", .Location = New Point(310, 32), .Width = 80, .Height = 28, .Enabled = False}
        _btnClear = New Button With {.Text = "Clear", .Location = New Point(400, 32), .Width = 80, .Height = 28}
        _btnExport = New Button With {.Text = "Export…", .Location = New Point(490, 32), .Width = 80, .Height = 28}

        _chkAutoScroll = New CheckBox With {
            .Text = "Auto-scroll", .Checked = True, .AutoSize = True,
            .Location = New Point(10, 72)
        }
        _chkShowPayload = New CheckBox With {
            .Text = "Show payload", .Checked = True, .AutoSize = True,
            .Location = New Point(110, 72)
        }
        AddHandler _chkShowPayload.CheckedChanged, AddressOf OnShowPayloadToggle
        _lblStatus = New Label With {.Text = "Idle", .Location = New Point(240, 74), .AutoSize = True}

        AddHandler _btnStart.Click, AddressOf OnStart
        AddHandler _btnStop.Click, AddressOf OnStop
        AddHandler _btnClear.Click, AddressOf OnClear
        AddHandler _btnExport.Click, AddressOf OnExport

        _panel = New Panel With {
            .Dock = DockStyle.Top,
            .Height = 100
        }
        _panel.Controls.AddRange({_lblPid, _btnApis, _btnStart, _btnStop, _btnClear, _btnExport,
                                  _chkAutoScroll, _chkShowPayload, _lblStatus})

        UpdateApisButtonLabel()

        _dgv = New DataGridView With {
            .Dock = DockStyle.Fill,
            .AllowUserToAddRows = False,
            .AllowUserToDeleteRows = False,
            .ReadOnly = True,
            .RowHeadersVisible = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            .AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None,
            .AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.None,
            .VirtualMode = True
        }
        AppUtils.EnableDoubleBuffering(_dgv)
        AddHandler _dgv.CellValueNeeded, AddressOf OnCellValueNeeded
        AddHandler _dgv.SelectionChanged, AddressOf OnDgvSelectionChanged

        _dgv.Columns.Add("colTime", "Time")
        _dgv.Columns.Add("colTid", "TID")
        _dgv.Columns.Add("colApi", "API")
        _dgv.Columns.Add("colArg0", "Arg0")
        _dgv.Columns.Add("colArg1", "Arg1")
        _dgv.Columns.Add("colArg2", "Arg2")
        _dgv.Columns.Add("colArg3", "Arg3")
        _dgv.Columns.Add("colRet", "RetAddr")
        _dgv.Columns("colTime").Width = 110
        _dgv.Columns("colTid").Width = 70
        _dgv.Columns("colApi").Width = 140
        _dgv.Columns("colArg0").Width = 130
        _dgv.Columns("colArg1").Width = 260
        _dgv.Columns("colArg2").Width = 260
        _dgv.Columns("colArg3").Width = 130
        _dgv.Columns("colRet").Width = 130

        _detailPane = New TextBox With {
            .Dock = DockStyle.Fill,
            .Multiline = True,
            .ReadOnly = True,
            .ScrollBars = ScrollBars.Both,
            .WordWrap = False,
            .Font = New Font("Consolas", 9.0F, FontStyle.Regular),
            .BackColor = SystemColors.Window,
            .Text = "(select a row to inspect its captured payload)"
        }

        _split = New SplitContainer With {
            .Dock = DockStyle.Fill,
            .Orientation = Orientation.Horizontal,
            .FixedPanel = FixedPanel.Panel2
        }
        _split.Panel1.Controls.Add(_dgv)
        _split.Panel2.Controls.Add(_detailPane)
        ' Docked-Fill add order (grid first, top panel second) so the top
        ' toolbar wins the docking pass and the split fills the remainder.
        Me.Controls.Add(_split)
        Me.Controls.Add(_panel)

        ' Set SplitterDistance after the container has been added — before
        ' that, its height is 100px and any distance ≥100 throws.
        AddHandler Me.Shown, Sub()
                                 If _split.Height > 200 Then
                                     _split.SplitterDistance = _split.Height - 170
                                 End If
                             End Sub
    End Sub

    Private Sub OnShowPayloadToggle(sender As Object, e As EventArgs)
        _split.Panel2Collapsed = Not _chkShowPayload.Checked
    End Sub

    Private Sub OnDgvSelectionChanged(sender As Object, e As EventArgs)
        If _split Is Nothing OrElse _split.Panel2Collapsed Then Return
        If _dgv.SelectedRows Is Nothing OrElse _dgv.SelectedRows.Count = 0 Then
            _detailPane.Text = "(select a row to inspect its captured payload)"
            Return
        End If
        Dim rowIdx = _dgv.SelectedRows(0).Index
        If rowIdx < 0 OrElse rowIdx >= _ring.Count Then Return
        Dim ev = _ring.Item(rowIdx)
        _detailPane.Text = FormatPayload(ev)
    End Sub

    Private Function FormatPayload(ev As ApiTracer.TraceEvent) As String
        If ev.BytesLen = 0UI Then
            Return $"(no payload captured for {ApiName(ev.ApiId)})"
        End If
        Dim data = ev.BytesArg
        Dim n As Integer = CInt(Math.Min(ev.BytesLen, CUInt(ApiTracer.BytesPerEvent)))
        Dim sb As New StringBuilder(n * 4 + 128)
        sb.AppendLine($"{ApiName(ev.ApiId)}  —  captured {n} of {ev.BytesLen} bytes")
        sb.AppendLine()
        Dim i As Integer = 0
        While i < n
            sb.AppendFormat("{0:X4}  ", i)
            ' Hex bytes column (16 per row, gap after byte 7 for readability).
            For j As Integer = 0 To 15
                If i + j < n Then
                    sb.AppendFormat("{0:X2} ", data(i + j))
                Else
                    sb.Append("   ")
                End If
                If j = 7 Then sb.Append(" "c)
            Next
            sb.Append(" |")
            ' ASCII column — printable 7-bit only, everything else prints as '.'.
            For j As Integer = 0 To 15
                If i + j < n Then
                    Dim b = data(i + j)
                    If b >= 32 AndAlso b < 127 Then
                        sb.Append(ChrW(b))
                    Else
                        sb.Append("."c)
                    End If
                Else
                    sb.Append(" "c)
                End If
            Next
            sb.AppendLine("|")
            i += 16
        End While
        Return sb.ToString()
    End Function

    ' Build the checkable tree.  Category nodes get their .Tag set to Nothing;
    ' leaf (API) nodes store the API index (Integer) in .Tag so the OnStart
    ' bitmap sweep can read it back without another name lookup.
    Private Sub PopulateApiTree()
        _treeApis.Nodes.Clear()
        Dim catNodes As New Dictionary(Of String, TreeNode)
        For Each cat In ApiTracer.CategoryOrder
            Dim parent = New TreeNode(cat) With {.Checked = True}
            catNodes(cat) = parent
            _treeApis.Nodes.Add(parent)
        Next
        For i As Integer = 0 To ApiTracer.ApiNames.Length - 1
            Dim cat = ApiTracer.ApiCategories(i)
            If Not catNodes.ContainsKey(cat) Then
                ' Fallback: unclassified APIs get their own bucket.
                Dim parent = New TreeNode(cat) With {.Checked = True}
                catNodes(cat) = parent
                _treeApis.Nodes.Add(parent)
            End If
            Dim leaf = New TreeNode(ApiTracer.ApiNames(i)) With {
                .Checked = True,
                .Tag = i
            }
            catNodes(cat).Nodes.Add(leaf)
        Next
        _treeApis.ExpandAll()
    End Sub

    Private Sub OnTreeAfterCheck(sender As Object, e As TreeViewEventArgs)
        If _suppressCheckSync Then Return
        _suppressCheckSync = True
        Try
            If e.Node.Nodes.Count > 0 Then
                ' Category node: cascade to children.
                For Each child As TreeNode In e.Node.Nodes
                    child.Checked = e.Node.Checked
                Next
            ElseIf e.Node.Parent IsNot Nothing Then
                ' Leaf node: parent is checked iff all siblings are checked.
                Dim allChecked As Boolean = True
                For Each sib As TreeNode In e.Node.Parent.Nodes
                    If Not sib.Checked Then allChecked = False : Exit For
                Next
                e.Node.Parent.Checked = allChecked
            End If
        Finally
            _suppressCheckSync = False
        End Try
        ' Update button caption AFTER End Try so we don't rebuild the string
        ' once per child during a category cascade — cascade child events all
        ' bail at the _suppressCheckSync guard at the top.
        UpdateApisButtonLabel()
    End Sub

    ' Refreshes the dropdown button's caption to reflect current tick state:
    ' "APIs to trace  (12/25)  ▾".  Cheap — bounded by ApiNames.Length, called
    ' from PopulateApiTree and after each user-driven AfterCheck.
    Private Sub UpdateApisButtonLabel()
        If _btnApis Is Nothing OrElse _treeApis Is Nothing Then Return
        Dim checkedLeaves As Integer = 0
        Dim totalLeaves As Integer = 0
        For Each cat As TreeNode In _treeApis.Nodes
            For Each leaf As TreeNode In cat.Nodes
                totalLeaves += 1
                If leaf.Checked Then checkedLeaves += 1
            Next
        Next
        _btnApis.Text = $"APIs to trace  ({checkedLeaves}/{totalLeaves})  ▾"
    End Sub

    Private Function CollectCheckedApiBitmap() As UInteger
        Dim bitmap As UInteger = 0UI
        For Each cat As TreeNode In _treeApis.Nodes
            For Each leaf As TreeNode In cat.Nodes
                If leaf.Checked AndAlso TypeOf leaf.Tag Is Integer Then
                    Dim idx = CInt(leaf.Tag)
                    bitmap = bitmap Or (1UI << idx)
                End If
            Next
        Next
        Return bitmap
    End Function

    Private Async Sub OnStart(sender As Object, e As EventArgs)
        Dim bitmap = CollectCheckedApiBitmap()
        If bitmap = 0UI Then
            MessageBox.Show(Me, "Pick at least one API to trace.", "API Tracer")
            Return
        End If

        _btnStart.Enabled = False
        _btnApis.Enabled = False
        _lblStatus.Text = "Compiling + injecting…"
        Me.Cursor = Cursors.WaitCursor

        Dim pid = _pid
        Dim bm = bitmap
        Dim s As ApiTracer.TraceSession = Nothing
        Try
            s = Await Task.Run(Function() ApiTracer.StartTracing(pid, bm, AddressOf AppUtils.Log))
        Catch ex As Exception
            AppUtils.Log($"ApiTraceForm: StartTracing threw: {ex.Message}")
        End Try

        Me.Cursor = Cursors.Default

        If s Is Nothing Then
            _btnStart.Enabled = True
            _btnApis.Enabled = True
            _lblStatus.Text = "Start failed — see log."
            Return
        End If

        _session = s
        _hTarget = OpenProcess(PROCESS_SYNCHRONIZE Or PROCESS_QUERY_LIMITED_INFORMATION,
                                False, CUInt(pid))
        If _hTarget = IntPtr.Zero Then
            AppUtils.Log($"ApiTraceForm: could not open PID {pid} for exit-watch (err {Marshal.GetLastWin32Error()}); auto-stop on target exit will not work.")
        End If
        _btnStop.Enabled = True
        _lblStatus.Text = $"Tracing… namespace={s.Namespace_}"
        _pollTimer.Start()
    End Sub

    Private Async Sub OnStop(sender As Object, e As EventArgs)
        _pollTimer.Stop()
        _btnStop.Enabled = False
        _lblStatus.Text = "Stopping…"
        Me.Cursor = Cursors.WaitCursor

        Dim s = _session
        _session = Nothing
        Try
            Await Task.Run(Sub() ApiTracer.StopTracing(s, AddressOf AppUtils.Log))
        Catch ex As Exception
            AppUtils.Log($"ApiTraceForm: StopTracing threw: {ex.Message}")
        End Try

        Me.Cursor = Cursors.Default
        If _hTarget <> IntPtr.Zero Then
            CloseHandle(_hTarget)
            _hTarget = IntPtr.Zero
        End If
        _btnStart.Enabled = True
        _btnApis.Enabled = True
        _lblStatus.Text = $"Stopped. Rows: {_totalRows}"
    End Sub

    Private Sub OnClear(sender As Object, e As EventArgs)
        _ring.Clear()
        _backlog.Clear()
        _dgv.RowCount = 0
        _totalRows = 0
    End Sub

    ' Exports whatever's currently in the display ring to JSON via the shared
    ' AppUtils.ExportDgvToJsonFile helper.  Iterating _dgv.Rows in VirtualMode
    ' Walks _ring directly (not the DGV) so the export can include the full
    ' captured payload bytes for the Nt* buffer-carrying APIs — the DGV only
    ' shows a 12-byte preview per cell.  Formatting for the standard columns
    ' goes through FormatCell so the JSON matches what the user sees on screen.
    '
    ' Payload emission: when TraceEvent.BytesLen > 0, adds a "Payload" field
    ' as space-separated hex ("48 65 6C 6C 6F"). Rows with no snapshot have
    ' no Payload field at all — keeps the noise down for the 99% case where
    ' it doesn't apply.
    Private Sub OnExport(sender As Object, e As EventArgs)
        If _ring.Count = 0 Then
            AppUtils.Log("API tracer: nothing to export.")
            Return
        End If
        Using sfd As New SaveFileDialog() With {
            .Title = "Export API Trace",
            .Filter = "JSON Files (*.json)|*.json|All Files (*.*)|*.*",
            .DefaultExt = "json",
            .FileName = $"api_trace_pid{_pid}_{DateTime.Now:yyyyMMdd_HHmmss}.json",
            .OverwritePrompt = True,
            .AddExtension = True
        }
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return
            Me.Cursor = Cursors.WaitCursor
            Dim rows As Integer = 0
            Dim ok As Boolean = False
            Try
                rows = ExportRingToJson(sfd.FileName)
                ok = True
            Catch ex As Exception
                AppUtils.Log($"API tracer export failed writing '{sfd.FileName}': {ex.Message}")
            End Try
            Me.Cursor = Cursors.Default
            AppUtils.Log(If(ok,
                $"Exported {rows} row(s) to {sfd.FileName}",
                $"Export failed writing {sfd.FileName}"))
        End Using
    End Sub

    Private Function ExportRingToJson(filePath As String) As Integer
        Const BufSize As Integer = 256 * 1024
        Dim written As Integer = 0
        Using w As New IO.StreamWriter(filePath, False, Encoding.UTF8, BufSize)
            w.Write("{""exported"":""")
            w.Write(DateTime.Now.ToString("o"))
            w.Write(""",""source"":")
            w.Write(AppUtils.JsonString(Me.Text))
            w.Write(",""columns"":[""Time"",""TID"",""API"",""Arg0"",""Arg1"",""Arg2"",""Arg3"",""RetAddr"",""Payload""],""rows"":[")

            Dim firstRow As Boolean = True
            For i As Integer = 0 To _ring.Count - 1
                Dim ev = _ring.Item(i)
                If Not firstRow Then w.WriteLine(",")
                firstRow = False

                w.Write("{""Time"":")     : w.Write(AppUtils.JsonString(FormatCell(ev, 0)))
                w.Write(",""TID"":")      : w.Write(AppUtils.JsonString(FormatCell(ev, 1)))
                w.Write(",""API"":")      : w.Write(AppUtils.JsonString(FormatCell(ev, 2)))
                w.Write(",""Arg0"":")     : w.Write(AppUtils.JsonString(FormatCell(ev, 3)))
                w.Write(",""Arg1"":")     : w.Write(AppUtils.JsonString(FormatCell(ev, 4)))
                w.Write(",""Arg2"":")     : w.Write(AppUtils.JsonString(FormatCell(ev, 5)))
                w.Write(",""Arg3"":")     : w.Write(AppUtils.JsonString(FormatCell(ev, 6)))
                w.Write(",""RetAddr"":")  : w.Write(AppUtils.JsonString(FormatCell(ev, 7)))

                If ev.BytesLen > 0UI Then
                    Dim n As Integer = CInt(Math.Min(ev.BytesLen, CUInt(ApiTracer.BytesPerEvent)))
                    Dim hex As New StringBuilder(n * 3)
                    For k As Integer = 0 To n - 1
                        hex.AppendFormat("{0:X2}", ev.BytesArg(k))
                        If k < n - 1 Then hex.Append(" "c)
                    Next
                    w.Write(",""Payload"":")
                    w.Write(AppUtils.JsonString(hex.ToString()))
                End If

                w.Write("}")
                written += 1
            Next

            w.WriteLine()
            w.Write("]}")
        End Using
        Return written
    End Function

    Private Sub OnPoll(sender As Object, e As EventArgs)
        Dim s = _session
        If s Is Nothing Then Return

        ' Detect target exit — if the process object is signaled the target
        ' has died.  Shut down without trying to Uninstall/Eject (there's
        ' nothing to call into any more) and let the user know.
        If _hTarget <> IntPtr.Zero AndAlso WaitForSingleObject(_hTarget, 0UI) = WAIT_OBJECT_0 Then
            HandleTargetExit()
            Return
        End If

        ' Always drain the kernel-visible ring in full — leaving events
        ' behind for the next tick just means the writer laps us and we
        ' lose them at the source.  MaxPerTick is applied downstream when
        ' moving events from _backlog into the display ring.
        Dim events = ApiTracer.PollEvents(s)
        For Each ev In events
            _backlog.Enqueue(ev)
        Next

        If _backlog.Count = 0 Then Return

        Dim moved As Integer = 0
        While moved < MaxPerTick AndAlso _backlog.Count > 0
            _ring.Add(_backlog.Dequeue())
            moved += 1
        End While

        _totalRows += moved
        Dim newCount As Integer = _ring.Count
        If _dgv.RowCount <> newCount Then
            _dgv.RowCount = newCount
        Else
            ' Ring at capacity: RowCount unchanged, but visible rows now
            ' map to newer slots — force a repaint since the setter no-ops.
            _dgv.Invalidate()
        End If
        If _chkAutoScroll.Checked AndAlso newCount > 0 Then
            _dgv.FirstDisplayedScrollingRowIndex = newCount - 1
        End If

        If _backlog.Count > 0 Then
            _lblStatus.Text = $"Tracing… rows: {_totalRows} (backlog: {_backlog.Count})"
        Else
            _lblStatus.Text = $"Tracing… rows: {_totalRows}"
        End If

        ' When the ring is at capacity, older rows fall off the top and each
        ' fixed row index now points at a newer event — including whichever
        ' one the user has selected.  Re-render the detail pane so it stays
        ' in sync with the row the DGV is actually painting there now.
        OnDgvSelectionChanged(Nothing, EventArgs.Empty)
    End Sub

    Private Sub OnCellValueNeeded(sender As Object, e As DataGridViewCellValueEventArgs)
        If e.RowIndex < 0 OrElse e.RowIndex >= _ring.Count Then Return
        e.Value = FormatCell(_ring.Item(e.RowIndex), e.ColumnIndex)
    End Sub

    ' Shared cell formatter — used by both the DGV (via CellValueNeeded) and
    ' the JSON exporter, so the file output matches what the user sees on
    ' screen without a second render path drifting.
    Private Function FormatCell(ev As ApiTracer.TraceEvent, colIdx As Integer) As String
        Select Case colIdx
            Case 0
                Return DateTime.FromFileTimeUtc(CLng(ev.Timestamp)).ToLocalTime().ToString("HH:mm:ss.fff")
            Case 1
                Return ev.Tid.ToString()
            Case 2
                Return ApiName(ev.ApiId)
            Case 3, 4, 5, 6
                Dim argIdx As Integer = colIdx - 3
                Dim rawArg As ULong = {ev.Arg0, ev.Arg1, ev.Arg2, ev.Arg3}(argIdx)

                ' Target-side inline capture: if the hook snapshot a string arg
                ' (str_len > 0), use it directly.  Fully race-free because the
                ' copy happened inside the hook, before the caller could reuse
                ' the buffer.
                If ev.StrLen > 0UI AndAlso ev.ApiId < CUInt(ApiTracer.StringArgIndex.Length) Then
                    Dim strIdx = ApiTracer.StringArgIndex(CInt(ev.ApiId))
                    If strIdx = argIdx Then
                        Dim decoded As String = If(ev.StrArg, "")
                        Return $"""{decoded}"" (0x{rawArg:X})"
                    End If
                End If

                ' Bytes preview: if this arg slot is the one the tracer
                ' snapshotted a payload buffer against, render a short hex
                ' dump inline.  Full dump is in _detailPane below the grid
                ' (and now in the JSON export's "Payload" field).
                If ev.BytesLen > 0UI AndAlso ev.ApiId < CUInt(ApiTracer.BytesArgIndex.Length) Then
                    Dim byteIdx = ApiTracer.BytesArgIndex(CInt(ev.ApiId))
                    If byteIdx = argIdx Then
                        Dim preview As Integer = CInt(Math.Min(ev.BytesLen, 12UI))
                        Dim hex As New StringBuilder(preview * 3)
                        For k As Integer = 0 To preview - 1
                            hex.AppendFormat("{0:X2}", ev.BytesArg(k))
                            If k < preview - 1 Then hex.Append(" "c)
                        Next
                        Dim more = If(CUInt(preview) < ev.BytesLen, "…", "")
                        Return $"[{ev.BytesLen} B] {hex}{more}"
                    End If
                End If

                ' Predefined HKEY sentinel? Only check on arg slots we know
                ' actually carry an HKEY — HkeyArgIndex gates this to the two
                ' Reg* APIs. Applying it universally would misrender
                ' GENERIC_READ (0x80000000) as HKCR in ACCESS_MASK slots.
                If ev.ApiId < CUInt(ApiTracer.HkeyArgIndex.Length) Then
                    Dim hkeyIdx = ApiTracer.HkeyArgIndex(CInt(ev.ApiId))
                    If hkeyIdx = argIdx Then
                        Dim hkeyLabel = ApiTracer.TryFormatHkeySentinel(rawArg)
                        If hkeyLabel IsNot Nothing Then
                            Return $"{hkeyLabel} (0x{rawArg:X})"
                        End If
                    End If
                End If

                Return $"0x{rawArg:X}"
            Case 7
                Return $"0x{ev.RetAddr:X}"
        End Select
        Return String.Empty
    End Function

    Private Function ApiName(id As UInteger) As String
        If id < CUInt(ApiTracer.ApiNames.Length) Then Return ApiTracer.ApiNames(CInt(id))
        Return $"api#{id}"
    End Function

    Private Sub HandleTargetExit()
        _pollTimer.Stop()

        ' Skip StopTracing entirely — Uninstall + Eject would just error
        ' with "process not found".  The target's death has already unmapped
        ' the tracer DLL's shared ring buffer for us; drop our reader view.
        Try
            ApiTracer.CloseReaderMappingPublic(_session)
        Catch
        End Try
        _session = Nothing

        If _hTarget <> IntPtr.Zero Then
            CloseHandle(_hTarget)
            _hTarget = IntPtr.Zero
        End If

        _btnStart.Enabled = True
        _btnApis.Enabled = True
        _btnStop.Enabled = False
        _lblStatus.Text = $"Target PID {_pid} exited. Rows: {_totalRows}"
        AppUtils.Log($"ApiTraceForm: target PID {_pid} exited; tracer session dropped.")
    End Sub

    Private Sub OnFormClosingHandler(sender As Object, e As FormClosingEventArgs)
        _pollTimer.Stop()
        If _session IsNot Nothing Then
            ApiTracer.StopTracing(_session, AddressOf AppUtils.Log)
            _session = Nothing
        End If
        If _hTarget <> IntPtr.Zero Then
            CloseHandle(_hTarget)
            _hTarget = IntPtr.Zero
        End If
    End Sub
End Class
