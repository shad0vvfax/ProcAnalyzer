Option Strict On
Option Infer On

Imports System.Diagnostics
Imports System.Windows.Forms

' SEH Chain viewer.  Shown from the thread context menu ("Show SEH
' Chain").  Bitness-aware: x86 targets get FS:[0] walking, x64 targets
' get StackWalk64 + UNWIND_INFO decoding.
'
' Lives in its own top-level Form (like WaitChainForm) rather than
' commandeering the parent DisplayForm.Dgv2, so the operator can walk
' several threads' chains side by side without losing the Threads grid
' that got them here.
Public Class SehChainForm
    Inherits Form

    Private ReadOnly _pid As Integer
    Private ReadOnly _tid As UInteger

    Private ReadOnly _dgv As New DataGridView() With {
        .Dock = DockStyle.Fill,
        .AllowUserToAddRows = False,
        .AllowUserToDeleteRows = False,
        .AllowUserToResizeRows = False,
        .ReadOnly = True,
        .RowHeadersVisible = False,
        .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
        .MultiSelect = False,
        .AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None
    }
    Private ReadOnly _banner As New Label() With {
        .Dock = DockStyle.Top,
        .Height = 26,
        .TextAlign = ContentAlignment.MiddleLeft,
        .Padding = New Padding(8, 0, 0, 0)
    }
    Private ReadOnly _btnRefresh As New Button() With {
        .Text = "Refresh", .Dock = DockStyle.Right, .Width = 90
    }
    Private ReadOnly _bottomBar As New Panel() With {
        .Dock = DockStyle.Bottom, .Height = 32
    }

    ' Cached disassembler so successive "Disassemble at Handler" calls
    ' reuse the same window instead of stacking one form per click.
    ' Cleared in FormClosed so its (potentially large) instruction list
    ' becomes collectible when the user is done with it.
    Private _disasmForm As DisassemblerForm

    Public Sub New(pid As Integer, tid As UInteger)
        _pid = pid
        _tid = tid
        Me.Text = $"SEH Chain — PID {pid} TID {tid}"
        Me.Width = 1300
        Me.Height = 460
        Me.MinimumSize = New Size(800, 260)
        Me.StartPosition = FormStartPosition.Manual

        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colIdx", .HeaderText = "#", .Width = 40})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colKind", .HeaderText = "Kind", .Width = 60})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colFrame", .HeaderText = "Frame VA", .Width = 160})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colFrameBacking", .HeaderText = "Frame Backing", .Width = 220})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colFunc", .HeaderText = "Function VA", .Width = 160})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colHandlerKind", .HeaderText = "Handler Kind", .Width = 130})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colHandler", .HeaderText = "Handler VA", .Width = 160})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colHandlerBacking", .HeaderText = "Handler Backing", .Width = 240})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colNote", .HeaderText = "Note",
            .MinimumWidth = 160,
            .Width = 340})
        AppUtils.EnableDoubleBuffering(_dgv)

        BuildContextMenu()

        _bottomBar.Controls.Add(_btnRefresh)
        Me.Controls.Add(_dgv)
        Me.Controls.Add(_banner)
        Me.Controls.Add(_bottomBar)

        AddHandler _btnRefresh.Click, Async Sub() Await Populate()
        AddHandler Me.Shown, Async Sub() Await Populate()
    End Sub

    Private Sub BuildContextMenu()
        Dim ctx As New ContextMenuStrip()
        AddHandler ctx.Opening, AddressOf OnContextMenuOpening
        _dgv.ContextMenuStrip = ctx
    End Sub

    ' Three address columns can each be inspected (disassemble / hex) when
    ' they resolve to something.  Enable rules:
    '   * Handler VA   → whenever present and non-zero.
    '   * Function VA  → whenever present and non-zero (x64 only in practice;
    '                    the field is 0 on x86 because the chain is on the
    '                    stack, not inside functions).
    '   * Frame VA     → hex: always when non-zero (on x86 the stack-resident
    '                    EXCEPTION_REGISTRATION_RECORD is worth seeing raw;
    '                    on x64 it's the frame RIP memory).
    '                  → disassemble: x64 only — on x86 Frame VA points at a
    '                    data record on the stack, not code.
    Private Sub OnContextMenuOpening(sender As Object, e As System.ComponentModel.CancelEventArgs)
        Dim ctx = CType(sender, ContextMenuStrip)
        ctx.Items.Clear()

        Dim row = _dgv.CurrentRow
        Dim kind As String = ""
        Dim frameVa As ULong = 0UL
        Dim funcVa As ULong = 0UL
        Dim handlerVa As ULong = 0UL
        If row IsNot Nothing Then
            kind = If(row.Cells("colKind").Value?.ToString(), "")
            frameVa = ParseHexCell(If(row.Cells("colFrame").Value?.ToString(), ""))
            funcVa = ParseHexCell(If(row.Cells("colFunc").Value?.ToString(), ""))
            handlerVa = ParseHexCell(If(row.Cells("colHandler").Value?.ToString(), ""))
        End If

        Dim frameDisasmOk As Boolean = (kind = "x64" AndAlso frameVa <> 0UL)
        Dim frameHexOk As Boolean = (frameVa <> 0UL)
        Dim funcOk As Boolean = (funcVa <> 0UL)
        Dim handlerOk As Boolean = (handlerVa <> 0UL)

        Dim disasm As New ToolStripMenuItem("Disassemble at")
        Dim disFrame As New ToolStripMenuItem("Frame", Nothing,
            Async Sub(s, args) Await DoDisassemble(frameVa, $"frame @ 0x{frameVa:X}"))
        disFrame.Enabled = frameDisasmOk
        Dim disFunc As New ToolStripMenuItem("Function", Nothing,
            Async Sub(s, args) Await DoDisassemble(funcVa, $"function @ 0x{funcVa:X}"))
        disFunc.Enabled = funcOk
        Dim disHandler As New ToolStripMenuItem("Handler", Nothing,
            Async Sub(s, args) Await DoDisassemble(handlerVa, $"handler @ 0x{handlerVa:X}"))
        disHandler.Enabled = handlerOk
        disasm.DropDownItems.AddRange(New ToolStripItem() {disFrame, disFunc, disHandler})
        disasm.Enabled = frameDisasmOk OrElse funcOk OrElse handlerOk
        ctx.Items.Add(disasm)

        Dim hex As New ToolStripMenuItem("Open in Hex Editor")
        Dim hexFrame As New ToolStripMenuItem("Frame", Nothing,
            Async Sub(s, args) Await DoHexEdit(frameVa, $"frame @ 0x{frameVa:X}"))
        hexFrame.Enabled = frameHexOk
        Dim hexFunc As New ToolStripMenuItem("Function", Nothing,
            Async Sub(s, args) Await DoHexEdit(funcVa, $"function @ 0x{funcVa:X}"))
        hexFunc.Enabled = funcOk
        Dim hexHandler As New ToolStripMenuItem("Handler", Nothing,
            Async Sub(s, args) Await DoHexEdit(handlerVa, $"handler @ 0x{handlerVa:X}"))
        hexHandler.Enabled = handlerOk
        hex.DropDownItems.AddRange(New ToolStripItem() {hexFrame, hexFunc, hexHandler})
        hex.Enabled = frameHexOk OrElse funcOk OrElse handlerOk
        ctx.Items.Add(hex)
    End Sub

    Private Shared Function ParseHexCell(s As String) As ULong
        If String.IsNullOrEmpty(s) OrElse s = "—" Then Return 0UL
        If s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then s = s.Substring(2)
        Dim v As ULong = 0UL
        ULong.TryParse(s, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, v)
        Return v
    End Function

    Private Async Function Populate() As Task
        _dgv.Rows.Clear()
        Me.Cursor = Cursors.WaitCursor
        Cursor.Current = Cursors.WaitCursor
        ' Step-timing so we can pinpoint what's slow when the wait cursor
        ' overstays its welcome (the injection-target case: SEH walk over a
        ' packaged WinUI process with many DLLs can be dominated by any one
        ' of walk / module-snap / row-populate / logger sink).  Elapsed
        ' milliseconds are printed as "SEH populate step:name t=NNms" so a
        ' cursor-still-spinning report can be triaged from the log alone.
        Dim swTotal As Stopwatch = Stopwatch.StartNew()
        Dim swStep As Stopwatch = Stopwatch.StartNew()
        Try
            Dim r As SehChainViewer.SehChainResult = Nothing
            Dim debugAction As Action(Of String) = AddressOf AppUtils.Log
            swStep.Restart()
            Await Task.Run(Sub() r = SehChainViewer.WalkSehChain(_pid, _tid, 64, debugAction))
            AppUtils.Log("SEH", $"populate step:walk t={swStep.ElapsedMilliseconds}ms")

            If r Is Nothing Then
                _banner.BackColor = Color.MistyRose
                _banner.Text = "  Walk returned no result."
                Return
            End If
            If Not String.IsNullOrEmpty(r.ErrorMessage) Then
                AppUtils.Log("SEH", $"chain walk: {r.ErrorMessage}")
                _banner.BackColor = Color.MistyRose
                _banner.Text = "  " & r.ErrorMessage
                Return
            End If

            ' Local module snapshot + address-lookup — same shape
            ' DisplayForm uses for the SEH Function Tables view.  This
            ' form owns its own copy rather than reaching back into the
            ' parent DisplayForm, so it can live standalone.
            swStep.Restart()
            Dim mods = SnapshotTargetModules(_pid)
            AppUtils.Log("SEH", $"populate step:modules t={swStep.ElapsedMilliseconds}ms ({mods.Count} entries)")
            Dim boldFont As New Drawing.Font(_dgv.Font, Drawing.FontStyle.Bold)

            Dim handlerCount As Integer = 0
            Dim redFlagCount As Integer = 0
            Dim amberFlagCount As Integer = 0
            Dim rows As New List(Of DataGridViewRow)

            For Each ent In r.Entries
                Dim handlerStr = If(ent.HandlerAddress = 0UL, "—", $"0x{ent.HandlerAddress:X}")
                Dim handlerBacking As String = ""
                Dim handlerOutside As Boolean = False
                Dim handlerSuspicious As Boolean = False
                If ent.HandlerAddress <> 0UL Then
                    Dim loc = LocateAddressInModules(ent.HandlerAddress, mods, _pid)
                    handlerBacking = loc.Text
                    handlerOutside = loc.OutsideModules
                    handlerSuspicious = loc.Suspicious
                End If

                ' x86 and x64 use different semantics for FrameAddress:
                '   * x86 → the EXCEPTION_REGISTRATION_RECORD address,
                '           which always lives on the thread stack.  It
                '           is by definition non-image; flagging it red
                '           would light up every well-behaved x86 SEH
                '           chain.
                '   * x64 → the RIP of the walker frame.  Should be
                '           inside a loaded module; if it isn't, that's
                '           JIT / manual-map / shellcode territory and
                '           the red flag is the right response.
                ' Label the two cases distinctly so a glance at the
                ' Frame Backing column tells the operator what they're
                ' actually looking at.
                Dim frameBacking As String = ""
                Dim frameOutside As Boolean = False
                Dim frameSuspicious As Boolean = False
                If ent.FrameAddress <> 0UL Then
                    If ent.Kind = "x86" Then
                        frameBacking = "(thread stack)"
                        ' frameOutside stays False — stack presence is normal.
                    Else
                        Dim loc = LocateAddressInModules(ent.FrameAddress, mods, _pid)
                        frameBacking = loc.Text
                        frameOutside = loc.OutsideModules
                        frameSuspicious = loc.Suspicious
                    End If
                End If

                Dim funcStr = If(ent.FunctionBeginAddress = 0UL, "", $"0x{ent.FunctionBeginAddress:X}")

                Dim row As New DataGridViewRow()
                row.CreateCells(_dgv,
                                ent.Index.ToString(),
                                ent.Kind,
                                $"0x{ent.FrameAddress:X}",
                                frameBacking,
                                funcStr,
                                If(String.IsNullOrEmpty(ent.HandlerKind), "—", ent.HandlerKind),
                                handlerStr,
                                handlerBacking,
                                ent.Note)

                ' Three severity tiers now that we classify the non-image
                ' region with VirtualQueryEx:
                '   * Suspicious → red bold (private RWX shellcode-shaped, or
                '     private RX manual-map, or a query we couldn't perform).
                '   * Outside modules but not suspicious → amber (WinUI XAML
                '     runtime code and other legit MEM_MAPPED + RX sections
                '     that Toolhelp/PSAPI don't see).  The frame is still
                '     "non-image" in the counting sense so power-users can
                '     find it, but it's not a red flag.
                '   * Everything else → default.
                If handlerSuspicious OrElse frameSuspicious Then
                    row.DefaultCellStyle.ForeColor = Color.Firebrick
                    row.DefaultCellStyle.Font = boldFont
                    redFlagCount += 1
                ElseIf handlerOutside OrElse frameOutside Then
                    row.DefaultCellStyle.ForeColor = Color.DarkGoldenrod
                    amberFlagCount += 1
                End If
                If ent.HasSehHandler Then handlerCount += 1
                rows.Add(row)
            Next

            swStep.Restart()
            _dgv.SuspendLayout()
            Try
                If rows.Count > 0 Then _dgv.Rows.AddRange(rows.ToArray())
            Finally
                _dgv.ResumeLayout()
            End Try
            AppUtils.Log("SEH", $"populate step:rows t={swStep.ElapsedMilliseconds}ms ({rows.Count} rows)")

            Dim tibSuffix As String = ""
            If r.Bitness = "x86" AndAlso r.TibExceptionListHead <> 0UL Then
                tibSuffix = $"  |  FS:[0]=0x{r.TibExceptionListHead:X}"
            End If

            ' Three banner tones — MistyRose for genuinely-suspicious frames
            ' (private RWX / RX), Cornsilk for amber "non-image but legit"
            ' frames (WinUI XAML mapped code and friends — worth noting but
            ' not a red flag), Honeydew for a clean walk.  Rendering the
            ' amber case distinctly keeps the operator from developing a
            ' "the SEH viewer just always looks red on certain processes" habit.
            If redFlagCount > 0 Then
                _banner.BackColor = Color.MistyRose
                Dim amberPart As String = If(amberFlagCount > 0, $"  |  {amberFlagCount} non-image (mapped runtime)", "")
                _banner.Text = $"  {r.Entries.Count} frame(s) ({r.Bitness})  |  {handlerCount} with handler  |  {redFlagCount} suspicious non-image{amberPart}{tibSuffix}"
            ElseIf r.Entries.Count = 0 Then
                _banner.BackColor = Color.LemonChiffon
                _banner.Text = "  (SEH chain is empty — thread is likely at entrypoint or the walk found no SEH state.)"
            ElseIf amberFlagCount > 0 Then
                _banner.BackColor = Color.Cornsilk
                _banner.Text = $"  {r.Entries.Count} frame(s) ({r.Bitness})  |  {handlerCount} with handler  |  {amberFlagCount} non-image (mapped runtime code — WinUI / JIT / R2R){tibSuffix}"
            Else
                _banner.BackColor = Color.Honeydew
                _banner.Text = $"  {r.Entries.Count} frame(s) ({r.Bitness})  |  {handlerCount} with handler{tibSuffix}"
            End If

            Me.Text = $"SEH Chain — PID {_pid} TID {_tid} ({r.Bitness})"
            AppUtils.Log("SEH",
                $"chain for PID {_pid} TID {_tid}: {r.Entries.Count} frame(s), {handlerCount} with handler.")
        Catch ex As Exception
            AppUtils.Log("SEH", $"SehChainForm.Populate error: {ex.Message}")
            _banner.BackColor = Color.MistyRose
            _banner.Text = "  " & ex.Message
        Finally
            ' Both the form's stored Cursor and the currently-drawn
            ' Cursor.Current get reset — the former decides what the next
            ' WM_SETCURSOR paints, the latter forces the visible bitmap to
            ' redraw right now so we don't wait on a mouse-move.  Also log
            ' the total elapsed so a "wait cursor still spinning" report can
            ' be triaged from the log alone: if the last populate line
            ' printed at t=Nms and the user saw the cursor spinning long
            ' after, the cursor is being re-set from outside this function.
            Me.Cursor = Cursors.Default
            Cursor.Current = Cursors.Default
            AppUtils.Log("SEH", $"populate done t={swTotal.ElapsedMilliseconds}ms")
        End Try
    End Function

    ' ── Row-level actions on a chosen VA (Frame / Function / Handler) ────
    ' We inline the primitives (ReadMemoryRegion → DisassembleBytes / raw
    ' hex) here so this form doesn't have to reach back into DisplayForm;
    ' only the primitive helpers from XExeAndXDll / PeInspector are shared.
    ' The label parameter is folded into the window title so the operator
    ' can tell "frame RIP 0x…" apart from "handler @ 0x…" when both are
    ' open at the same time.

    Private Async Function DoDisassemble(addr As ULong, label As String) As Task
        If addr = 0UL Then
            AppUtils.Log("Disassemble", $"SEH chain {label}: address is 0.")
            Return
        End If

        Const ReadBytes As Integer = 256
        Me.Cursor = Cursors.WaitCursor
        Dim instrs As List(Of PeInspector.DisassembledInstruction) = Nothing
        Try
            Dim pid = _pid
            Await Task.Run(Sub()
                               Dim baseHex = $"0x{addr:X}"
                               Dim res = XExeAndXDll.ReadMemoryRegion(pid, baseHex, ReadBytes)
                               If res.Data Is Nothing Then Throw New Exception(res.ErrorMessage)
                               instrs = PeInspector.DisassembleBytes(res.Data, addr, 64, 0, -1, AddressOf AppUtils.Log)
                               If instrs Is Nothing OrElse instrs.Count = 0 Then
                                   Throw New Exception("No instructions decoded.")
                               End If
                           End Sub)
        Catch ex As Exception
            AppUtils.Log("Disassemble", $"SEH chain {label}: {ex.Message}")
            Return
        Finally
            Me.Cursor = Cursors.Default
            Cursor.Current = Cursors.Default  ' see Populate's Finally for why
        End Try

        If _disasmForm Is Nothing OrElse _disasmForm.IsDisposed Then
            _disasmForm = New DisassemblerForm With {
                .StartPosition = FormStartPosition.Manual,
                .Location = New Point(Me.Left + 60, Me.Top - 100)
            }
            AddHandler _disasmForm.FormClosed, Sub(s, args) _disasmForm = Nothing
        End If
        _disasmForm.LoadData(instrs, $"SEH chain {label}", Nothing)
        If Not _disasmForm.Visible Then _disasmForm.Show()
        _disasmForm.BringToFront()
    End Function

    Private Async Function DoHexEdit(addr As ULong, label As String) As Task
        If addr = 0UL Then
            AppUtils.Log("HexEditor", $"SEH chain {label}: address is 0.")
            Return
        End If

        Const ReadBytes As Integer = 4096
        Me.Cursor = Cursors.WaitCursor
        Dim bytes As Byte() = Nothing
        Try
            Dim pid = _pid
            Await Task.Run(Sub()
                               Dim baseHex = $"0x{addr:X}"
                               Dim res = XExeAndXDll.ReadMemoryRegion(pid, baseHex, ReadBytes)
                               If res.Data Is Nothing Then Throw New Exception(res.ErrorMessage)
                               bytes = res.Data
                           End Sub)
        Catch ex As Exception
            AppUtils.Log("HexEditor", $"SEH chain {label}: {ex.Message}")
            Return
        Finally
            Me.Cursor = Cursors.Default
            Cursor.Current = Cursors.Default  ' see Populate's Finally for why
        End Try

        Dim title = $"SEH chain {label} — PID {_pid}  @  0x{addr:X16}"
        Dim f As New HexEditorForm With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Me.Left + 60, Me.Top - 100)
        }
        f.Show()
        f.LoadBytes(bytes, title, CLng(addr), _pid)
    End Function

    ' ── Local module snapshot & lookup (matches DisplayForm's shape) ──
    Private Structure ModuleRange
        Public Base As ULong
        Public [End] As ULong
        Public Name As String
    End Structure

    Private Shared Function SnapshotTargetModules(pid As Integer) As List(Of ModuleRange)
        Dim ranges As New List(Of ModuleRange)
        Try
            Using p = Process.GetProcessById(pid)
                For Each m As ProcessModule In p.Modules
                    ranges.Add(New ModuleRange With {
                        .Base = CULng(m.BaseAddress.ToInt64()),
                        .End = CULng(m.BaseAddress.ToInt64()) + CULng(m.ModuleMemorySize),
                        .Name = m.ModuleName
                    })
                Next
            End Using
        Catch
            ' Access denied on protected / PPL target — an empty list
            ' means every address renders as raw hex and nothing gets
            ' flagged non-image, which is the safe default.
        End Try
        ranges.Sort(Function(a, b) a.Base.CompareTo(b.Base))
        Return ranges
    End Function

    ' When an address falls in a registered module, we're done — that's the
    ' fast common case.  Otherwise run one VirtualQueryEx via
    ' XExeAndXDll.ClassifyRemoteAddress to distinguish legit mapped runtime
    ' code (WinUI XAML, JIT, R2R — MEM_MAPPED + RX) from actually-suspicious
    ' private allocations (RWX shellcode buffers, RX manual maps).
    ' Suspicious=False on the mapped-runtime case so the row renders amber
    ' instead of red — the pre-classifier version had no such distinction,
    ' so every WinUI target flashed red on frames the walker legitimately
    ' hit in XAML runtime code.
    Private Shared Function LocateAddressInModules(addr As ULong,
                                                    mods As List(Of ModuleRange),
                                                    pid As Integer) _
                                                As (Text As String, OutsideModules As Boolean, Suspicious As Boolean)
        If addr = 0UL Then Return ("(null)", False, False)
        If mods IsNot Nothing Then
            For Each m In mods
                If addr >= m.Base AndAlso addr < m.End Then
                    Return ($"{m.Name}+0x{addr - m.Base:X}", False, False)
                End If
            Next
        End If
        Select Case XExeAndXDll.ClassifyRemoteAddress(pid, addr)
            Case XExeAndXDll.RemoteRegionCategory.MappedRuntimeCode
                Return ("(mapped runtime code — XAML / JIT / R2R)", True, False)
            Case XExeAndXDll.RemoteRegionCategory.PrivateShellcode
                Return ("(non-image RWX — shellcode-shaped)", True, True)
            Case XExeAndXDll.RemoteRegionCategory.PrivateManualMap
                Return ("(non-image RX — manual-map shape)", True, True)
            Case XExeAndXDll.RemoteRegionCategory.InImageModule
                ' MEM_IMAGE but not in our snapshot — the snapshot missed it
                ' (loader race, Toolhelp32 blind spot).  Not suspicious per se,
                ' but call it out so the operator knows the region is a real
                ' PE image we couldn't attribute by name.
                Return ("(image not in module snapshot)", True, False)
            Case XExeAndXDll.RemoteRegionCategory.PrivateOther
                Return ("(non-image data page)", True, False)
            Case Else
                ' Query failed — keep the old generic label so we don't claim
                ' more than we observed.  Treat as suspicious the way the
                ' pre-classifier code did: an executable address we can't
                ' attribute to anything is worth operator attention.
                Return ("(non-image — JIT / manual map / shellcode)", True, True)
        End Select
    End Function

End Class
