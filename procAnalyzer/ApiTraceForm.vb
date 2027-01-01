Option Strict On
Option Infer On

Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Threading
Imports System.Threading.Tasks
Imports System.Windows.Forms
Imports ScintillaNET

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
    Implements IHeapReportable

    ' Row size: TraceEvent carries the API id, up to ~6 argument slots
    ' with formatted strings, a return-address string, and a timestamp.
    ' Measured empirically at ~600 bytes per event on real traces.
    Private Const ApproxEventBytes As Integer = 600

    ' Forensic ring: the operator scrubs back through what the target
    ' just did, so depth matters.  Sized from the shared forensic
    ' budget (settings.json: forensic_ring_budget_mb).  API trace and
    ' message capture produce equivalent event volumes in practice, so
    ' they share the same budget.
    Private Shared ReadOnly RingCapacity As Integer =
        AppUtils.CapFromBudget(AppUtils.ForensicRingBudgetBytes, ApproxEventBytes)
    Private Const MaxPerTick As Integer = 1000
    Private Const DupWindow As Integer = 8         ' collapse-adjacent: look back N slots

    Private ReadOnly _pid As Integer
    Private _session As ApiTracer.TraceSession
    Private ReadOnly _pollTimer As New System.Windows.Forms.Timer()
    Private ReadOnly _ring As New RingBuffer(Of ApiTracer.TraceEvent)(RingCapacity)
    ' Parallel to _ring: per-slot dedup counter. 0/1 = singleton, N>1 = this
    ' slot represents N adjacent identical events (same ApiId+args+RetAddr).
    ' Extended via AddOrCollapse in OnPoll; consumed by FormatCell to show
    ' "×N" suffix on the API column.
    Private ReadOnly _counts As New RingBuffer(Of UInteger)(RingCapacity)
    Private ReadOnly _backlog As New Queue(Of ApiTracer.TraceEvent)()

    ' Handle → (kind, name) map, populated from every open/create API's
    ' RetValue as events flow through the poll loop. Consumed by FormatCell
    ' to annotate handle-carrying arg slots with a "[name]" suffix — turns
    ' "0xBD8" into "0xBD8 [upx.exe]" or "0x1DA4 [HKCU\Software\Die]".
    ' Bounded by trimming old entries every N inserts (see MaxHandleEntries).
    Private Structure HandleInfo
        Public Kind As ApiTracer.HandleKind
        Public Name As String
    End Structure
    Private ReadOnly _handles As New Dictionary(Of ULong, HandleInfo)
    Private Const MaxHandleEntries As Integer = 65536

    ' Per-event snapshot of the name(s) resolved from _handles *at the time
    ' the event was captured* — parallel to _ring/_counts. Without this the
    ' live handle→name map loses fidelity whenever a handle is reused (close
    ' then re-open with a different name), because the single-value map
    ' overwrites and every past row referencing that handle re-renders with
    ' the newest name. Snapshotting at poll time freezes the correct name
    ' for the row, so reused-handle traces stay readable without needing to
    ' hook NtClose.
    '
    '   ArgName — name for the handle in the API's handle-carrying arg slot
    '             (per ApiTracer.GetHandleArg). Nothing when no such arg or
    '             when the handle wasn't in the map at event time.
    '   RetName — name for the handle returned by this call (per
    '             ApiTracer.GetReturnedHandleKind). Nothing for APIs that
    '             don't return a handle, or when the open/create failed.
    Private Structure HandleSnapshot
        Public ArgName As String
        Public RetName As String
    End Structure
    Private ReadOnly _snapshots As New RingBuffer(Of HandleSnapshot)(RingCapacity)

    ' Low 2 bits of a HANDLE are reserved for the user (OBJ_INHERIT/OBJ_AUDIT
    ' flags in the handle word). combase and a few other callers routinely
    ' pass `kernelHandle | 2` into NtQuery*, so looking up the raw value in
    ' _handles misses every one of those calls even though it's the same
    ' kernel object. Mask them off on both store and lookup.
    Private Const HandleFlagMask As ULong = &HFFFFFFFFFFFFFFFCUL

    ' Loaded-module snapshot for RetAddr symbolication — populated once at
    ' Start and refreshable via OnRefreshModules. Each entry is (Base, End,
    ' ShortName). ShortName is the module filename without directory or
    ' extension (e.g. "kernel32", "die"). RetAddr resolution is a linear
    ' scan — few hundred modules max, called once per rendered cell, cheap
    ' enough. Sorted by Base ascending so we could switch to binary search
    ' if traces ever get big enough to matter.
    Private Structure ModuleInfo
        Public BaseAddr As ULong
        Public EndAddr As ULong
        Public ShortName As String
    End Structure
    Private _modules As List(Of ModuleInfo) = New List(Of ModuleInfo)()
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
    Private _detailPane As Scintilla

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
            .BorderStyle = System.Windows.Forms.BorderStyle.None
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
            .AllowUserToResizeRows = False,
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
        ' Count column added at the end so column-index numbering (used by
        ' FormatCell's Select Case) stays stable; DisplayIndex reorders it
        ' to sit visually between API and Arg0 where it's most useful.
        _dgv.Columns.Add("colCount", "Count")
        ' Return column holds the API's return value decoded where we can
        ' (handle-returning APIs get "0x<h> [name]" via the event-time
        ' snapshot). Added last so existing FormatCell indices stay stable;
        ' DisplayIndex slots it between Arg3 and RetAddr where it reads
        ' alongside the call's inputs. Blank for APIs whose RetValue the cpp
        ' hook doesn't populate (Nt*Query*, NtEnumerate*, etc.).
        _dgv.Columns.Add("colRetVal", "Return")
        _dgv.Columns("colTime").Width = 110
        _dgv.Columns("colTid").Width = 70
        _dgv.Columns("colApi").Width = 140
        _dgv.Columns("colCount").Width = 55
        _dgv.Columns("colArg0").Width = 260
        _dgv.Columns("colArg1").Width = 260
        _dgv.Columns("colArg2").Width = 260
        _dgv.Columns("colArg3").Width = 130
        _dgv.Columns("colRetVal").Width = 260
        _dgv.Columns("colRet").Width = 260
        _dgv.Columns("colCount").DisplayIndex = 3
        _dgv.Columns("colRetVal").DisplayIndex = 8
        _dgv.Columns("colCount").DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleRight

        _detailPane = CodeEditor.CreateLogView()
        CodeEditor.SetText(_detailPane, "(select a row to inspect its captured payload)")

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
            CodeEditor.SetText(_detailPane, "(select a row to inspect its captured payload)")
            Return
        End If
        Dim rowIdx = _dgv.SelectedRows(0).Index
        If rowIdx < 0 OrElse rowIdx >= _ring.Count Then Return
        Dim ev = _ring.Item(rowIdx)
        CodeEditor.SetText(_detailPane, FormatPayload(ev))
    End Sub

    Private Function FormatPayload(ev As ApiTracer.TraceEvent) As String
        If ev.BytesLen = 0UI AndAlso ev.Bytes2Len = 0UI Then
            Return $"(no payload captured for {ApiName(ev.ApiId)})"
        End If
        Dim sb As New StringBuilder(1024)
        If ev.BytesLen > 0UI Then
            AppendHexDump(sb, "Payload", ev.BytesArg, CInt(ev.BytesLen), CUInt(ev.BytesLen))
        End If
        If ev.Bytes2Len > 0UI Then
            If sb.Length > 0 Then sb.AppendLine()
            ' Nt* second-payload use is currently NtFsControlFile OutputBuffer,
            ' so label accordingly. If other APIs get bytes2 later, generalize
            ' via a parallel-array lookup.
            Dim label = "Payload"
            If ev.ApiId = CUInt(ApiTracer.ApiId.NtFsControlFile) Then label = "OutputBuffer"
            AppendHexDump(sb, label, ev.Bytes2Arg, CInt(ev.Bytes2Len), CUInt(ev.Bytes2Len))
        End If
        Return sb.ToString()
    End Function

    ' hexdump-style output into sb. capturedLen may be less than fullLen when
    ' the source buffer exceeded API_TRACER_BYTES_CAP; header shows the
    ' truncation. Magic tag (if any) shown alongside the header.
    Private Sub AppendHexDump(sb As StringBuilder, label As String,
                              data As Byte(), capturedLen As Integer,
                              fullLen As UInteger)
        Dim magic = DetectMagic(data, capturedLen)
        Dim tag = If(magic Is Nothing, "", $"  {magic}")
        sb.AppendLine($"{label}  —  captured {capturedLen} of {fullLen} bytes{tag}")
        sb.AppendLine()
        Dim i As Integer = 0
        While i < capturedLen
            sb.AppendFormat("{0:X4}  ", i)
            For j As Integer = 0 To 15
                If i + j < capturedLen Then
                    sb.AppendFormat("{0:X2} ", data(i + j))
                Else
                    sb.Append("   ")
                End If
                If j = 7 Then sb.Append(" "c)
            Next
            sb.Append(" |")
            For j As Integer = 0 To 15
                If i + j < capturedLen Then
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
    End Sub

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
        ' Async Sub top-level Try: a throw from SnapshotModules /
        ' OpenProcess / post-await state updates would otherwise escape
        ' to the UI SynchronizationContext as unhandled.
        Try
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
                AppUtils.Log("ApiTrace", $"StartTracing threw: {ex.Message}")
            End Try

            If Me.IsDisposed Then Return
            Me.Cursor = Cursors.Default

            If s Is Nothing Then
                _btnStart.Enabled = True
                _btnApis.Enabled = True
                _lblStatus.Text = "Start failed — see log."
                Return
            End If

            _session = s
            ' Access rights breakdown:
            '   PROCESS_SYNCHRONIZE              — WaitForSingleObject for exit-watch
            '   PROCESS_QUERY_LIMITED_INFORMATION — EnumProcessModulesEx / GetModuleFileNameExW
            '   PROCESS_VM_READ                  — EnumProcessModulesEx also needs this
            '                                      (v1 shipped without and modules silently
            '                                      returned empty, breaking symbolication)
            _hTarget = OpenProcess(
                PROCESS_SYNCHRONIZE Or PROCESS_QUERY_LIMITED_INFORMATION Or NativeMethods.PROCESS_VM_READ,
                False, CUInt(pid))
            If _hTarget = IntPtr.Zero Then
                AppUtils.Log("ApiTrace", $"could not open PID {pid} for exit-watch (err {Marshal.GetLastWin32Error()}); auto-stop on target exit and RetAddr symbolication will not work.")
            End If
            ' Snapshot loaded modules for RetAddr symbolication.
            SnapshotModules()
            _btnStop.Enabled = True
            _lblStatus.Text = $"Tracing… namespace={s.Namespace_}"
            _pollTimer.Start()
        Catch ex As Exception
            AppUtils.Log("ApiTrace", $"OnStart threw: {ex.GetType().Name}: {ex.Message}")
            If Not Me.IsDisposed Then
                _lblStatus.Text = $"Start failed: {ex.Message}"
                _btnStart.Enabled = True
                _btnApis.Enabled = True
                Me.Cursor = Cursors.Default
            End If
        End Try
    End Sub

    Private Async Sub OnStop(sender As Object, e As EventArgs)
        Try
            _pollTimer.Stop()
            _btnStop.Enabled = False
            _lblStatus.Text = "Stopping…"
            Me.Cursor = Cursors.WaitCursor

            ' Everything past WaitCursor runs inside a Finally block so the
            ' cursor restore fires on every exit path — thrown exception,
            ' outer Catch, IsDisposed early-return, everything.  Without it a
            ' failure during Eject / CloseHandle / button re-enable leaves
            ' the whole app stuck with the spinning pointer.
            Try
                Dim s = _session
                _session = Nothing
                Try
                    Await Task.Run(Sub() ApiTracer.StopTracing(s, AddressOf AppUtils.Log))
                Catch ex As Exception
                    AppUtils.Log("ApiTrace", $"StopTracing threw: {ex.Message}")
                End Try

                ' StopTracing can run for seconds (ejects the DLL + closes
                ' the shared ring); the form may have closed during the await.
                If Me.IsDisposed Then
                    If _hTarget <> IntPtr.Zero Then
                        CloseHandle(_hTarget)
                        _hTarget = IntPtr.Zero
                    End If
                    Return
                End If

                If _hTarget <> IntPtr.Zero Then
                    CloseHandle(_hTarget)
                    _hTarget = IntPtr.Zero
                End If
                _btnStart.Enabled = True
                _btnApis.Enabled = True
                _lblStatus.Text = $"Stopped. Rows: {_totalRows}"
            Finally
                If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
            End Try
        Catch ex As Exception
            AppUtils.Log("ApiTrace", $"OnStop threw: {ex.GetType().Name}: {ex.Message}")
        End Try
    End Sub

    Private Sub OnClear(sender As Object, e As EventArgs)
        _ring.Clear()
        _counts.Clear()
        _backlog.Clear()
        _handles.Clear()
        _snapshots.Clear()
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
            AppUtils.Log("ApiTrace", "nothing to export.")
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
                AppUtils.Log("ApiTrace", $"export failed writing '{sfd.FileName}': {ex.Message}")
            End Try
            Me.Cursor = Cursors.Default
            AppUtils.Log("ApiTrace", If(ok,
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
            w.Write(",""columns"":[""Time"",""TID"",""API"",""Arg0"",""Arg1"",""Arg2"",""Arg3"",""RetAddr"",""Count"",""Return"",""Payload"",""Payload2""],""rows"":[")

            Dim firstRow As Boolean = True
            For i As Integer = 0 To _ring.Count - 1
                Dim ev = _ring.Item(i)
                Dim n As UInteger = 1UI
                If i < _counts.Count Then n = _counts.Item(i)
                If n = 0UI Then n = 1UI
                Dim snap As HandleSnapshot = Nothing
                If i < _snapshots.Count Then snap = _snapshots.Item(i)

                If Not firstRow Then w.WriteLine(",")
                firstRow = False

                w.Write("{""Time"":")     : w.Write(AppUtils.JsonString(FormatCell(ev, 0, snap, n)))
                w.Write(",""TID"":")      : w.Write(AppUtils.JsonString(FormatCell(ev, 1, snap, n)))
                w.Write(",""API"":")      : w.Write(AppUtils.JsonString(FormatCell(ev, 2, snap, n)))
                w.Write(",""Arg0"":")     : w.Write(AppUtils.JsonString(FormatCell(ev, 3, snap, n)))
                w.Write(",""Arg1"":")     : w.Write(AppUtils.JsonString(FormatCell(ev, 4, snap, n)))
                w.Write(",""Arg2"":")     : w.Write(AppUtils.JsonString(FormatCell(ev, 5, snap, n)))
                w.Write(",""Arg3"":")     : w.Write(AppUtils.JsonString(FormatCell(ev, 6, snap, n)))
                w.Write(",""RetAddr"":")  : w.Write(AppUtils.JsonString(FormatCell(ev, 7, snap, n)))
                ' Emit Count numerically (not via FormatCell col 8 which returns
                ' "" for singletons) so JSON consumers get a scannable integer.
                w.Write(",""Count"":")    : w.Write(n.ToString())
                ' Decoded return value — same formatter as the grid's Return
                ' column, so the export reads as what the user saw.
                Dim retText As String = FormatCell(ev, 9, snap, n)
                If Not String.IsNullOrEmpty(retText) Then
                    w.Write(",""Return"":")
                    w.Write(AppUtils.JsonString(retText))
                End If

                If ev.BytesLen > 0UI Then
                    w.Write(",""Payload"":")
                    w.Write(AppUtils.JsonString(HexJoin(ev.BytesArg, CInt(ev.BytesLen))))
                End If
                If ev.Bytes2Len > 0UI Then
                    w.Write(",""Payload2"":")
                    w.Write(AppUtils.JsonString(HexJoin(ev.Bytes2Arg, CInt(ev.Bytes2Len))))
                End If

                w.Write("}")
                written += 1
            Next

            w.WriteLine()
            w.Write("]}")
        End Using
        Return written
    End Function

    Private Shared Function HexJoin(buf As Byte(), len As Integer) As String
        Dim cap As Integer = Math.Min(len, ApiTracer.BytesPerEvent)
        Dim sb As New StringBuilder(cap * 3)
        For k As Integer = 0 To cap - 1
            sb.AppendFormat("{0:X2}", buf(k))
            If k < cap - 1 Then sb.Append(" "c)
        Next
        Return sb.ToString()
    End Function

    Private Sub OnPoll(sender As Object, e As EventArgs)
        ' Timer-tick top-level Try — exceptions escaping here would
        ' surface as Application.ThreadException through the UI message
        ' pump.  Transient failures (unmanaged ring parse, DGV race,
        ' handle-map concurrent-modify) are swallowed with a log line
        ' and the next tick carries on.
        Try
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
            Dim ev = _backlog.Dequeue()

            ' Event-time snapshot of the handle→name lookup for the arg slot
            ' that carries a handle (NtQueryKey.Arg0 etc.). Done BEFORE the
            ' map is updated from this event's own RetValue so a self-
            ' aliasing call (shouldn't happen for the current API set, but
            ' cheap to get right) still sees the pre-call map.
            Dim snap As New HandleSnapshot()
            Dim handleArg = ApiTracer.GetHandleArg(ev.ApiId)
            If handleArg.ArgIdx >= 0 Then
                Dim rawArg As ULong = {ev.Arg0, ev.Arg1, ev.Arg2, ev.Arg3}(handleArg.ArgIdx)
                If rawArg <> 0UL Then
                    Dim info As HandleInfo = Nothing
                    If _handles.TryGetValue(rawArg And HandleFlagMask, info) Then
                        snap.ArgName = info.Name
                    End If
                End If
            End If

            ' NtClose: evict the map entry now that the handle is dead in
            ' the kernel.  The snapshot above already captured the name
            ' for this event's row, so the close row itself still reads
            ' as "0x<h> [name]" — this just keeps the map bounded on long
            ' traces so MaxHandleEntries overflow never has to wipe.
            If ev.ApiId = CUInt(ApiTracer.ApiId.NtClose) AndAlso ev.Arg0 <> 0UL Then
                _handles.Remove(ev.Arg0 And HandleFlagMask)
            End If

            ' Populate handle→name map from every open/create RetValue we
            ' recognize. Bounded: clear on overflow (see MaxHandleEntries
            ' commentary — on traces where the NtClose hook catches most
            ' closes this overflow should never fire).  Mask
            ' OBJ_INHERIT/OBJ_AUDIT bits (HandleFlagMask) so later lookups
            ' from callers that OR those bits in still match.
            Dim retKind = ApiTracer.GetReturnedHandleKind(ev.ApiId)
            If retKind <> ApiTracer.HandleKind.None AndAlso
               ev.RetValue <> 0UL AndAlso ev.RetValue <> &HFFFFFFFFFFFFFFFFUL AndAlso
               ev.StrLen > 0UI Then
                If _handles.Count >= MaxHandleEntries Then _handles.Clear()
                Dim name As String = If(ev.StrArg, "")
                _handles(ev.RetValue And HandleFlagMask) = New HandleInfo With {
                    .Kind = retKind,
                    .Name = name
                }
                snap.RetName = name
            End If

            ' Adjacent-duplicate collapse: if this event is byte-identical
            ' (API+args+RetAddr) to the most-recent slot, bump its count
            ' instead of adding a new row. Same-signature bursts (a scan
            ' loop reading a file 1000 times, etc.) compress to a single
            ' row with "×N" — massively easier to read. The collapsed-into
            ' row keeps its original snapshot — same API+args means the
            ' same handle-argument semantics.
            Dim collapsed As Boolean = False
            If _ring.Count > 0 Then
                Dim last = _ring.Item(_ring.Count - 1)
                If IsSameEvent(last, ev) Then
                    Dim c As UInteger = _counts.Item(_counts.Count - 1)
                    _counts.Update(_counts.Count - 1, c + 1UI)
                    collapsed = True
                End If
            End If
            If Not collapsed Then
                _ring.Add(ev)
                _counts.Add(1UI)
                _snapshots.Add(snap)
            End If
            moved += 1
        End While

        _totalRows += moved
        Dim newCount As Integer = _ring.Count
        If _dgv.RowCount <> newCount Then
            _dgv.RowCount = newCount
        Else
            ' Ring at capacity or all collapsed: RowCount unchanged, but
            ' visible rows now map to newer slots or updated counts —
            ' force a repaint since the setter no-ops.
            _dgv.Invalidate()
        End If
        If _chkAutoScroll.Checked AndAlso newCount > 0 Then
            _dgv.FirstDisplayedScrollingRowIndex = newCount - 1
        End If

        ' Status: base line + optional cpp-side drop count + optional ring
        ' fill/wrap signal. drop counter comes from the shared ring header
        ' and reflects source-side losses (writer lapping reader) — distinct
        ' from display ring wrap, which is signaled via AppUtils.FormatRingFill
        ' and hints at raising RingCapacity for heavy workloads.
        Dim sb As New StringBuilder()
        sb.Append($"Tracing… rows: {_totalRows}")
        If _backlog.Count > 0 Then sb.Append($" (backlog: {_backlog.Count})")
        Dim dropped As ULong = ReadDroppedCount()
        If dropped > 0UL Then sb.Append($"  dropped: {dropped}")
        sb.Append(AppUtils.FormatRingFill(_totalRows, newCount, RingCapacity))
        _lblStatus.Text = sb.ToString()

        ' When the ring is at capacity, older rows fall off the top and each
        ' fixed row index now points at a newer event — including whichever
        ' one the user has selected.  Re-render the detail pane so it stays
        ' in sync with the row the DGV is actually painting there now.
        OnDgvSelectionChanged(Nothing, EventArgs.Empty)
        Catch ex As Exception
            AppUtils.Log("ApiTrace", $"OnPoll threw: {ex.GetType().Name}: {ex.Message}")
        End Try
    End Sub

    Private Sub OnCellValueNeeded(sender As Object, e As DataGridViewCellValueEventArgs)
        If e.RowIndex < 0 OrElse e.RowIndex >= _ring.Count Then Return
        Dim n As UInteger = 1UI
        If e.RowIndex < _counts.Count Then n = _counts.Item(e.RowIndex)
        If n = 0UI Then n = 1UI   ' safety: fresh (uninitialised) slot
        Dim snap As HandleSnapshot = Nothing
        If e.RowIndex < _snapshots.Count Then snap = _snapshots.Item(e.RowIndex)
        e.Value = FormatCell(_ring.Item(e.RowIndex), e.ColumnIndex, snap, n)
    End Sub

    ' Shared cell formatter — used by both the DGV (via CellValueNeeded) and
    ' the JSON exporter, so the file output matches what the user sees on
    ' screen without a second render path drifting.
    '
    ' dupCount, when > 1, means this row was collapsed from N adjacent
    ' identical events; the API column shows a "×N" suffix.
    Private Function FormatCell(ev As ApiTracer.TraceEvent, colIdx As Integer,
                                snap As HandleSnapshot,
                                Optional dupCount As UInteger = 1UI) As String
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
                ' dump inline plus any recognized magic-byte tag ([PE], [PNG],
                ' [UTF-16 "…"], …).  Full dump is in _detailPane below the
                ' grid and in the JSON export's "Payload" field.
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
                        Dim magic = DetectMagic(ev.BytesArg, CInt(ev.BytesLen))
                        Dim tag = If(magic Is Nothing, "", $" {magic}")
                        Return $"[{ev.BytesLen} B]{tag} {hex}{more}"
                    End If
                End If

                ' Handle enrichment: if this arg holds a HANDLE whose name
                ' was snapshotted at event time, annotate it. We render the
                ' raw arg bits (masking stripped only for the lookup, not
                ' the display) so low-bit flags a caller set are still
                ' visible to power users.
                Dim handleTag As (ArgIdx As Integer, Kind As ApiTracer.HandleKind) =
                    ApiTracer.GetHandleArg(ev.ApiId)
                If handleTag.ArgIdx = argIdx AndAlso rawArg <> 0UL AndAlso
                   Not String.IsNullOrEmpty(snap.ArgName) Then
                    Return $"0x{rawArg:X} [{snap.ArgName}]"
                End If

                ' Human-readable formatters — HKEY sentinels, enum values,
                ' bitmask decodes, IOCTL names. GetArgFormatter gates on
                ' (apiId, argIdx) so e.g. the HKEY check only fires on Reg*
                ' Arg0 (avoiding the GENERIC_READ vs HKCR collision), and
                ' FormatArg returns Nothing when the formatter can't decode
                ' this specific value (unknown enum, non-sentinel handle).
                Dim fmt = ApiTracer.GetArgFormatter(ev.ApiId, argIdx)
                If fmt <> ApiTracer.ArgFormatterId.None Then
                    Dim decoded = ApiTracer.FormatArg(fmt, rawArg)
                    If decoded IsNot Nothing Then Return decoded
                End If

                Return $"0x{rawArg:X}"
            Case 7
                ' RetAddr: try to resolve to module+offset using the loaded-
                ' modules snapshot taken at trace start (see SnapshotModules).
                ' Falls back to raw hex if the address is outside every
                ' known module — new modules loaded mid-trace won't resolve
                ' until the user hits Refresh Modules.
                Dim sym = SymbolicateAddress(ev.RetAddr)
                If sym Is Nothing Then Return $"0x{ev.RetAddr:X}"
                Return $"{sym} (0x{ev.RetAddr:X})"
            Case 8
                ' Count column — blank for singletons, "×N" for collapsed rows.
                ' Blank (not "1") because most rows are singletons and a wall
                ' of "1 1 1 1" wastes visual bandwidth; the collapsed few
                ' stand out against the empty column instead.
                If dupCount <= 1UI Then Return String.Empty
                Return $"×{dupCount}"
            Case 9
                ' Return column — decoded return value. Currently populated
                ' only for the handle-returning APIs (CreateFileW,
                ' RegOpenKeyExW, NtOpenKey*, NtCreateFile, NtCreateKey) —
                ' the cpp hook leaves ret_value at 0 for the rest. For
                ' those APIs Arg0 on the grid is the out-PHANDLE pointer
                ' the caller passed, so this column is where the real
                ' handle the call produced (and its name) actually shows.
                Dim retKind = ApiTracer.GetReturnedHandleKind(ev.ApiId)
                If retKind = ApiTracer.HandleKind.None Then Return String.Empty
                ' ret_value == 0 means the open/create failed (no handle
                ' written back); surface that explicitly rather than
                ' printing "0x0" which reads like a valid small handle.
                If ev.RetValue = 0UL Then Return "(failed)"
                If ev.RetValue = &HFFFFFFFFFFFFFFFFUL Then Return "INVALID_HANDLE_VALUE"
                If Not String.IsNullOrEmpty(snap.RetName) Then
                    Return $"0x{ev.RetValue:X} [{snap.RetName}]"
                End If
                Return $"0x{ev.RetValue:X}"
        End Select
        Return String.Empty
    End Function

    ' Cheap adjacent-event equality — used by the collapse loop. Compares
    ' the fields a caller can control (API, args, RetAddr). Ignores Timestamp
    ' and Tid deliberately — a tight loop hits the same API+args across
    ' microseconds, and collapsing across TIDs would misrepresent parallel
    ' work, so include Tid too.
    Private Function IsSameEvent(a As ApiTracer.TraceEvent, b As ApiTracer.TraceEvent) As Boolean
        Return a.ApiId = b.ApiId AndAlso
               a.Tid = b.Tid AndAlso
               a.Arg0 = b.Arg0 AndAlso a.Arg1 = b.Arg1 AndAlso
               a.Arg2 = b.Arg2 AndAlso a.Arg3 = b.Arg3 AndAlso
               a.RetAddr = b.RetAddr
    End Function

    ' Sniff the first bytes of a captured buffer for known magic and return
    ' a short tag like "[PE]" or "[UTF-16 \"...\"]".  Returns Nothing when
    ' no pattern matches — the caller then just shows raw hex. Called from
    ' both the DGV inline preview and the detail-pane header.
    Private Function DetectMagic(buf As Byte(), len As Integer) As String
        If buf Is Nothing OrElse len < 2 Then Return Nothing

        ' PE / MZ executable — DOS stub magic.
        If len >= 2 AndAlso buf(0) = &H4D AndAlso buf(1) = &H5A Then Return "[PE]"
        ' ELF — 7F 45 4C 46.
        If len >= 4 AndAlso buf(0) = &H7F AndAlso buf(1) = &H45 AndAlso
           buf(2) = &H4C AndAlso buf(3) = &H46 Then Return "[ELF]"
        ' PNG — 89 50 4E 47 0D 0A 1A 0A.
        If len >= 4 AndAlso buf(0) = &H89 AndAlso buf(1) = &H50 AndAlso
           buf(2) = &H4E AndAlso buf(3) = &H47 Then Return "[PNG]"
        ' JPEG — FF D8 FF.
        If len >= 3 AndAlso buf(0) = &HFF AndAlso buf(1) = &HD8 AndAlso buf(2) = &HFF Then Return "[JPEG]"
        ' GIF — 47 49 46 38.
        If len >= 4 AndAlso buf(0) = &H47 AndAlso buf(1) = &H49 AndAlso
           buf(2) = &H46 AndAlso buf(3) = &H38 Then Return "[GIF]"
        ' ZIP / DOCX / JAR — 50 4B 03 04.
        If len >= 4 AndAlso buf(0) = &H50 AndAlso buf(1) = &H4B AndAlso
           buf(2) = &H3 AndAlso buf(3) = &H4 Then Return "[ZIP]"
        ' PDF — 25 50 44 46.
        If len >= 4 AndAlso buf(0) = &H25 AndAlso buf(1) = &H50 AndAlso
           buf(2) = &H44 AndAlso buf(3) = &H46 Then Return "[PDF]"
        ' UTF-16 LE heuristic: >75% of even-indexed bytes look like ASCII
        ' AND every odd-indexed byte in that run is 0x00. Snapshot up to
        ' first NUL wchar or first 24 chars, whichever comes first.
        Dim probe = Math.Min(len, 48)
        If probe >= 4 AndAlso probe Mod 2 = 0 Then
            Dim asciiCount As Integer = 0
            Dim zeroCount As Integer = 0
            Dim pairs As Integer = probe \ 2
            For k As Integer = 0 To pairs - 1
                Dim lo = buf(k * 2)
                Dim hi = buf(k * 2 + 1)
                If lo >= &H20 AndAlso lo < &H7F Then asciiCount += 1
                If hi = 0 Then zeroCount += 1
            Next
            If pairs > 0 AndAlso asciiCount * 4 >= pairs * 3 AndAlso zeroCount = pairs Then
                Dim sb As New StringBuilder(pairs + 2)
                sb.Append("["c)
                For k As Integer = 0 To Math.Min(pairs, 24) - 1
                    Dim lo = buf(k * 2)
                    If lo = 0 Then Exit For
                    sb.Append(ChrW(lo))
                Next
                sb.Append("]"c)
                Return sb.ToString()
            End If
        End If
        Return Nothing
    End Function

    ' Linear scan through _modules for the range containing addr. Called from
    ' FormatCell (~once per rendered RetAddr cell) — few hundred modules max,
    ' fine unless we're rendering tens of thousands of cells at once. If that
    ' becomes an issue, sort + binary search.
    Private Function SymbolicateAddress(addr As ULong) As String
        If _modules Is Nothing OrElse _modules.Count = 0 OrElse addr = 0UL Then Return Nothing
        For Each m In _modules
            If addr >= m.BaseAddr AndAlso addr < m.EndAddr Then
                Dim offset As ULong = addr - m.BaseAddr
                Return $"{m.ShortName}+0x{offset:X}"
            End If
        Next
        Return Nothing
    End Function

    ' PSAPI declarations for module enumeration + info. LIST_MODULES_ALL
    ' asks for both 32- and 64-bit modules; on an x64 target this is
    ' harmless (returns the same list).
    Private Const LIST_MODULES_ALL As UInteger = 3UI

    <StructLayout(LayoutKind.Sequential)>
    Private Structure PSAPI_MODULE_INFO
        Public lpBaseOfDll As IntPtr
        Public SizeOfImage As UInteger
        Public EntryPoint As IntPtr
    End Structure

    <DllImport("psapi.dll", SetLastError:=True)>
    Private Shared Function EnumProcessModulesEx(hProcess As IntPtr,
                                                 lphModule() As IntPtr,
                                                 cb As UInteger,
                                                 ByRef lpcbNeeded As UInteger,
                                                 dwFilterFlag As UInteger) As Boolean
    End Function

    <DllImport("psapi.dll", SetLastError:=True, CharSet:=CharSet.Unicode, EntryPoint:="GetModuleFileNameExW")>
    Private Shared Function GetModuleFileNameEx(hProcess As IntPtr, hModule As IntPtr,
                                                 lpFilename As StringBuilder,
                                                 nSize As UInteger) As UInteger
    End Function

    <DllImport("psapi.dll", SetLastError:=True)>
    Private Shared Function GetModuleInformation(hProcess As IntPtr, hModule As IntPtr,
                                                  ByRef lpmodinfo As PSAPI_MODULE_INFO,
                                                  cb As UInteger) As Boolean
    End Function

    ' Snapshot the target's currently loaded modules for RetAddr symbolication.
    ' Called from OnStart (after inject+install succeed) and re-callable via
    ' a Refresh Modules button if the trace runs long enough for LoadLibrary
    ' events to change the map. Silently no-ops on failure — traces still
    ' work, RetAddrs just render as raw hex.
    Private Sub SnapshotModules()
        Dim newList As New List(Of ModuleInfo)()
        If _hTarget = IntPtr.Zero Then
            _modules = newList
            Return
        End If

        Dim mods(1023) As IntPtr
        Dim needed As UInteger = 0UI
        If Not EnumProcessModulesEx(_hTarget, mods, CUInt(mods.Length * IntPtr.Size),
                                    needed, LIST_MODULES_ALL) Then
            _modules = newList
            Return
        End If

        Dim count As Integer = CInt(needed) \ IntPtr.Size
        If count > mods.Length Then count = mods.Length

        Dim nameBuf As New StringBuilder(260)
        For i As Integer = 0 To count - 1
            Dim mi As New PSAPI_MODULE_INFO()
            If Not GetModuleInformation(_hTarget, mods(i), mi,
                                        CUInt(Marshal.SizeOf(GetType(PSAPI_MODULE_INFO)))) Then Continue For
            nameBuf.Length = 0
            If GetModuleFileNameEx(_hTarget, mods(i), nameBuf, CUInt(nameBuf.Capacity)) = 0UI Then Continue For

            Dim full As String = nameBuf.ToString()
            Dim shortName As String = IO.Path.GetFileNameWithoutExtension(full).ToLowerInvariant()
            Dim base_ As ULong = CULng(mi.lpBaseOfDll.ToInt64())
            newList.Add(New ModuleInfo With {
                .BaseAddr = base_,
                .EndAddr = base_ + CULng(mi.SizeOfImage),
                .ShortName = shortName
            })
        Next

        newList.Sort(Function(a, b) a.BaseAddr.CompareTo(b.BaseAddr))
        _modules = newList
        AppUtils.Log("ApiTrace", $"symbol snapshot — {_modules.Count} modules loaded in PID {_pid}")
    End Sub

    ' Read the cpp-side dropped counter from the shared ring buffer header.
    ' The tracer increments this each time the writer laps our reader; it
    ' means events were overwritten in the source ring before we drained
    ' them (distinct from _ring capacity in the display buffer). Non-zero
    ' surfaces in the status bar so users know they lost source data.
    Private Function ReadDroppedCount() As ULong
        Dim s = _session
        If s Is Nothing OrElse s._readerView = IntPtr.Zero Then Return 0UL
        Try
            ' Layout: writer(8) + reader(8) + buffer_size(8) + dropped(8) → offset 24
            Return CULng(Marshal.ReadInt64(s._readerView, 24))
        Catch
            Return 0UL
        End Try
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
        AppUtils.Log("ApiTrace", $"target PID {_pid} exited; tracer session dropped.")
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

    Protected Overrides Sub OnFormClosed(e As FormClosedEventArgs)
        ' Drop the virtual-grid row count BEFORE the base dispose cascade.
        ' The ring holds up to RingCapacity rows (sized from
        ' forensic_ring_budget_mb); letting Dispose run against that
        ' count is the same close-lag pattern we fixed on HexEditorForm /
        ' DisassemblerForm / HexDiffViewerForm.
        Try
            _dgv.RowCount = 0
        Catch
        End Try

        ' System.Windows.Forms.Timer is a Component but we never added
        ' it to Me.Components, so WinForms' auto-dispose doesn't reach
        ' it. Release the OS timer handle explicitly (same shape as the
        ' ETW / ConsoleBuffer / DeltaTracker forms).
        Try
            _pollTimer.Dispose()
        Catch
        End Try
        MyBase.OnFormClosed(e)
    End Sub

    ' Heap-breakdown participation (see HeapReporter.vb).  The two rings
    ' are the same capacity (RingCapacity from the forensic budget) so a
    ' single fill number covers both.
    Private Sub HeapRegister(sender As Object, e As EventArgs) Handles MyBase.Load
        HeapReporter.Register(Me)
    End Sub

    Private Sub HeapUnregister(sender As Object, e As FormClosedEventArgs) Handles MyBase.FormClosed
        HeapReporter.Unregister(Me)
    End Sub

    Public Sub LogHeapBreakdown() Implements IHeapReportable.LogHeapBreakdown
        Try
            AppUtils.Log("Heap", $"ApiTraceForm (pid {_pid}) field sizes:")
            Dim ringBytes As Long = CLng(_ring.Capacity) * ApproxEventBytes
            AppUtils.Log("Heap", $"  _ring: {_ring.Count:N0}/{_ring.Capacity:N0} slots -> approx {HeapFormat.Bytes(ringBytes)}")
            Dim countsBytes As Long = CLng(_counts.Capacity) * 4L
            AppUtils.Log("Heap", $"  _counts (dedup parallel): {_counts.Count:N0} slots -> {HeapFormat.Bytes(countsBytes)}")
            AppUtils.Log("Heap", $"  _backlog (pending drain): {_backlog.Count:N0} events")
            AppUtils.Log("Heap", $"  _handles (handle->name map): {_handles.Count:N0} / {MaxHandleEntries:N0} entries")
            AppUtils.Log("Heap", $"  _modules (symbolication snapshot): {_modules.Count:N0} entries")
            AppUtils.Log("Heap", $"  _totalRows (lifetime counter): {_totalRows:N0}")
        Catch ex As Exception
            AppUtils.Log("Heap", $"LogHeapBreakdown error: {ex.Message}")
        End Try
    End Sub
End Class
