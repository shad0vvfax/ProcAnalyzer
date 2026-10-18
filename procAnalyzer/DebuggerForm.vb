Imports System.Text
Imports ScintillaNET

' Pass-1 debugger UI on top of DebugSession.  Live event log, register panel
' refreshed on every stop, and Break/Continue/Step/Detach buttons.  No
' breakpoint UI yet (pass 2) and no stack unwinder (also pass 2 — we do dump
' the top few qwords of the stack read remotely as a rough view).
'
' Everything DebugSession raises comes in on its own worker thread; we marshal
' to the UI thread via BeginInvoke in the two event handlers.
Public Class DebuggerForm
    Inherits Form

    Private ReadOnly _session As DebugSession
    ' PID is known upfront for attach mode; for launch mode we populate it
    ' when the session's Start() fills DebugSession.Pid from CreateProcess.
    ' Same story for _bitness — attach can call IsRemoteProcess32Bit right
    ' away, launch has to wait until the target actually exists.
    Private _pid As UInteger
    Private _bitness As Integer = 64

    Private WithEvents BtnBreak As Button
    Private WithEvents BtnContinue As Button
    Private WithEvents BtnStep As Button
    Private WithEvents BtnStepOver As Button
    Private WithEvents BtnStepOut As Button
    Private WithEvents BtnDetach As Button
    Private WithEvents BtnSetBp As Button
    Private WithEvents BtnUnpacker As Button
    Private WithEvents BtnMemSearch As Button
    ' Anti-anti-debug mode selector.  Combo instead of a checkbox because we
    ' have four modes now — Off, Basic (PEB + NtQIP), Full-BP (adds NtSIT
    ' via INT3 — slow), Full-Patch (adds NtSIT via inline stub — fast).
    ' Take effect is latched at first stop after enable; see DebugSession's
    ' _aadArmed comment for why later toggles are display-only.
    Private WithEvents CmbAad As ComboBox

    Private TxtLog As Scintilla      ' event log — appended in order
    Private TxtRegs As TextBox       ' register snapshot on stop
    Private TxtStack As TextBox      ' raw stack qwords
    Private DgvThreads As DataGridView
    Private DgvBreakpoints As DataGridView
    Private DgvCallStack As DataGridView ' symbolised stack of _focusTid
    Private DgvModules As DataGridView   ' loaded modules from _session.GetLoadedModules
    Private _modulesContextMenu As ContextMenuStrip
    Private _regStack As SplitContainer  ' TxtRegs | TxtStack side-by-side; kept centered

    ' BP-to-BP execution trace.  When active, every Stopped event is
    ' consumed silently: RIP + symbol are appended to the trace log, a
    ' Step-Into is re-issued, and the normal Refresh*Pane cascade is
    ' short-circuited so the loop can keep pace.  The trace ends when RIP
    ' hits _traceStopAddr, the instruction cap is reached, or the user
    ' hits Cancel — at which point normal refresh resumes and the results
    ' are rendered into the DGV.
    Private _traceActive As Boolean = False
    Private _traceStopAddr As Long = 0
    Private _traceMax As Integer = 10000
    Private _traceHits As List(Of (Va As ULong, Sym As String))
    Private DgvTrace As DataGridView
    Private _lblTraceStatus As Label
    Private WithEvents _btnTraceStart As Button
    Private WithEvents _btnTraceCancel As Button
    Private _txtTraceStop As TextBox
    Private _txtTraceMax As TextBox
    Private _chkTraceStepOver As CheckBox
    Private _traceStepOverEnabled As Boolean = False
    Private DgvDisasm As Scintilla    ' bottom-of-form disassembly around RIP
    '   Parallel to DgvDisasm.Lines: the absolute VA for each disasm
    '   line.  ToggleBreakpointOnCurrentRow and BP-marker refresh both
    '   read from here so the address doesn't have to be re-parsed out
    '   of the display text on every operation.
    Private ReadOnly _disasmLineVA As New List(Of Long)()
    '   True while target is running — SetPanesStale applies a text-
    '   foreground override indicator over the whole document, so any
    '   redraw that happens while stale must re-apply it after SetText.
    Private _disasmStale As Boolean = False

    ' Marker slots on the disasm pane's symbol margin.  Two per state:
    ' a glyph marker so the icon shows in the gutter, and a matching
    ' background-fill marker so the entire line tints along with it.
    Private Const RipMarker As Integer = 0        ' current instruction glyph
    Private Const RipBgMarker As Integer = 1      ' current instruction row tint
    Private Const BpMarker As Integer = 2         ' breakpoint glyph
    Private Const BpBgMarker As Integer = 3       ' breakpoint row tint

    ' Indicator slot used to override text foreground when the pane is
    ' in the "stale" state (target running, snapshot no longer live).
    Private Const StaleIndicator As Integer = 8

    ' The most recent stop snapshot from DebugSession — kept so a click on
    ' the threads pane can rebuild regs/stack/disasm for any thread without
    ' waiting for another stop event.
    Private _lastSnap As DebugSession.StopSnapshot = Nothing
    ' Per-module PE parse cache.  Each new stop's disasm needs the PE of
    ' whatever module RIP lands in — parsing costs ~50-500ms for a big DLL,
    ' so we hold onto them.  Keyed by full path (case-insensitive on Windows).
    Private ReadOnly _peCache As New Dictionary(Of String, PeInspector.PeFileInfo)(StringComparer.OrdinalIgnoreCase)
    ' State for PageDown "extend forward" scrolling — the absolute VA
    ' immediately past the last decoded instruction, so ExtendDisasm knows
    ' where to keep reading from.  Reset on every stop by RefreshDisasm.
    Private _disasmNextVA As Long = 0
    ' PE + base of the module the current disasm was decoded against, used
    ' by ExtendDisasm so continuation instructions get the same symbolic
    ' resolution rather than falling back to raw addresses.
    Private _disasmPe As PeInspector.PeFileInfo = Nothing
    Private _disasmBaseOffset As Long = 0

    ' Nav history for the disasm pane.  Every Goto-style RefreshDisasm
    ' (call-stack click, Ctrl+G, module entry-point jump, mem-search hit,
    ' Alt+Left/Right) pushes its previous position so Alt+Left returns to
    ' it.  A live-RIP refresh (pcOverride=0, e.g. on the next stop) resets
    ' both stacks because history relative to the previous stop is stale.
    Private ReadOnly _navBack As New Stack(Of ULong)()
    Private ReadOnly _navForward As New Stack(Of ULong)()
    Private _currentDisasmVa As ULong = 0UL
    ' Focus thread's TID.  On each stop we default to the thread the
    ' exception fired on; clicking a different row in DgvThreads updates
    ' this and re-renders the register/disasm/stack panes.
    Private _focusTid As UInteger = 0
    ' Suppress the SelectionChanged handler while we programmatically refill
    ' DgvThreads on a new stop — otherwise resetting the CurrentRow while
    ' Rows.Clear/Add is running fires SelectionChanged repeatedly with
    ' garbage TIDs before the "focus row" is even added.
    Private _threadsFilling As Boolean = False
    ' Same story for DgvCallStack — clicking a frame jumps the disasm pane to
    ' that frame's PC, and rebuilding the rows on every stop would otherwise
    ' fire SelectionChanged mid-fill and re-decode against a half-built list.
    Private _stackFilling As Boolean = False
    ' Cancels the background thread-RIP backfill when a new stop arrives so
    ' we never race an old fetch task against a new set of DGV rows.  Nothing
    ' until the first stop; replaced (and previous cancelled) on each subsequent.
    Private _threadRipCts As Threading.CancellationTokenSource = Nothing

    ' Distinct colours for Stopped (bright) vs Running (dimmed) so the
    ' user always knows whether the panes reflect current or stale state.
    Private ReadOnly _fgActive As Drawing.Color = Drawing.Color.FromArgb(220, 220, 220)
    Private ReadOnly _fgStale As Drawing.Color = Drawing.Color.FromArgb(110, 110, 110)

    Public Sub New(pid As UInteger)
        _pid = pid
        _bitness = If(XExeAndXDll.IsRemoteProcess32Bit(CInt(pid)), 32, 64)
        _session = New DebugSession(pid)
        AddHandler _session.StateChanged, AddressOf OnSessionStateChanged
        AddHandler _session.EventLogged, AddressOf OnSessionEventLogged
        InitForm()
    End Sub

    ' Launch-mode constructor.  _pid stays 0 until CreateProcess resolves
    ' it inside DebugSession's loop; the form title and bitness get updated
    ' in OnSessionStateChanged once the target actually exists.
    Public Sub New(exePath As String, Optional args As String = "")
        _pid = 0UI
        _bitness = 64      ' initial guess; corrected on first Running event
        _session = New DebugSession(exePath, args)
        AddHandler _session.StateChanged, AddressOf OnSessionStateChanged
        AddHandler _session.EventLogged, AddressOf OnSessionEventLogged
        InitForm()
        Me.Text = $"Debugger — {IO.Path.GetFileName(exePath)} (launching…)"
    End Sub

    Private Sub InitForm()
        Me.Text = $"Debugger — PID {_pid}"
        Me.Size = New Drawing.Size(1100, 720)
        ' Toolbar spans through BtnMemSearch (ends around x=1108) plus a
        ' bit of frame + the title-bar buttons on the right.  1160 keeps
        ' every toolbar control visible at minimum size; the previous
        ' 920 was set before Step Out / Mem Search were added and clipped
        ' the tail of the toolbar.
        Me.MinimumSize = New Drawing.Size(1160, 500)
        Me.StartPosition = FormStartPosition.CenterScreen
        Me.AutoScaleMode = AutoScaleMode.Dpi
        Me.AutoScaleDimensions = New Drawing.SizeF(96.0!, 96.0!)

        ' ── Toolbar ──────────────────────────────────────────────────────────
        Dim toolbar As New Panel() With {.Dock = DockStyle.Top, .Height = 40}

        BtnBreak = New Button() With {.Text = "Break", .Left = 6, .Top = 6, .Width = 70, .Height = 28, .Enabled = False}
        BtnContinue = New Button() With {.Text = "Continue (F5)", .Left = 82, .Top = 6, .Width = 110, .Height = 28, .Enabled = False}
        BtnStep = New Button() With {.Text = "Step Into (F11)", .Left = 198, .Top = 6, .Width = 110, .Height = 28, .Enabled = False}
        BtnStepOver = New Button() With {.Text = "Step Over (F10)", .Left = 314, .Top = 6, .Width = 110, .Height = 28, .Enabled = False}
        BtnStepOut = New Button() With {.Text = "Step Out (⇧F11)", .Left = 430, .Top = 6, .Width = 116, .Height = 28, .Enabled = False}
        BtnDetach = New Button() With {.Text = "Detach", .Left = 552, .Top = 6, .Width = 70, .Height = 28, .Enabled = False}
        BtnSetBp = New Button() With {.Text = "Set BP…", .Left = 628, .Top = 6, .Width = 80, .Height = 28, .Enabled = False}
        ' Unpacker lives in the debugger toolbar because every useful
        ' Unpacker action (arm/re-arm/filter/dump-while-suspended) needs
        ' this session's DebugSession to be attached to make sense.
        ' Enabled only after the initial attach breakpoint fires.
        BtnUnpacker = New Button() With {.Text = "Unpacker…", .Left = 718, .Top = 6, .Width = 100, .Height = 28, .Enabled = False}
        BtnMemSearch = New Button() With {.Text = "Mem Search…", .Left = 998, .Top = 6, .Width = 110, .Height = 28, .Enabled = False}
        ' AAD dropdown.  Small "AAD:" label + a compact combo — same footprint
        ' as the old checkbox but exposes four modes.  DropDownStyle=DropDownList
        ' so the user can't type garbage in.  Items map 1:1 to the enum;
        ' SelectedIndex IS the enum ordinal.
        Dim lblAad As New Label() With {
            .Text = "AAD:", .Left = 828, .Top = 12, .Width = 34, .Height = 20,
            .TextAlign = Drawing.ContentAlignment.MiddleLeft
        }
        CmbAad = New ComboBox() With {
            .Left = 862, .Top = 8, .Width = 130, .Height = 24,
            .DropDownStyle = ComboBoxStyle.DropDownList
        }
        CmbAad.Items.AddRange(New Object() {
            "Off", "Basic", "Full — BP", "Full — Patch"
        })
        CmbAad.SelectedIndex = 0
        AddHandler CmbAad.SelectedIndexChanged,
            Sub()
                If _session Is Nothing Then Return
                _session.AadMode = CType(CmbAad.SelectedIndex, DebugSession.AntiAntiDebugMode)
                ' The arm gate lives inside the debug loop's exception path —
                ' if the target is currently running (no stop pending), arm
                ' would never fire.  Inject a break-in so the loop gets a
                ' stop event; it arms AAD on that stop, the user can then
                ' Continue.  Skip when selecting Off (nothing to arm).
                If _session.AadMode <> DebugSession.AntiAntiDebugMode.Off _
                   AndAlso _session.State = DebugSession.SessionState.Running Then
                    _session.SendBreak()
                End If
            End Sub
        ' Push initial state so an early tick sees the (Off) default.
        _session.AadMode = CType(CmbAad.SelectedIndex, DebugSession.AntiAntiDebugMode)

        toolbar.Controls.AddRange({BtnBreak, BtnContinue, BtnStep, BtnStepOver, BtnStepOut,
                                    BtnDetach, BtnSetBp, BtnUnpacker, lblAad, CmbAad, BtnMemSearch})

        ' ── Outer top/bottom split ───────────────────────────────────────────
        ' Orientation.Horizontal = a horizontal splitter bar = panels stacked
        ' top/bottom.  (WinForms naming is about the bar, not the layout.)
        ' Panel1 holds everything from the previous layout (log + right panes);
        ' Panel2 is the new full-width disassembly view.
        Dim mainSplit As New SplitContainer() With {
            .Dock = DockStyle.Fill, .Orientation = Orientation.Horizontal
        }
        Me.Controls.Add(mainSplit)
        Me.Controls.Add(toolbar)
        toolbar.Dock = DockStyle.Top          ' re-dock explicitly after Add

        ' Top area = left log | right stack of panes.
        Dim topSplit As New SplitContainer() With {
            .Dock = DockStyle.Fill, .Orientation = Orientation.Vertical
        }
        mainSplit.Panel1.Controls.Add(topSplit)

        TxtLog = CodeEditor.CreateLogView(darkTheme:=True)
        topSplit.Panel1.Controls.Add(TxtLog)

        Dim rightTop As New SplitContainer() With {
            .Dock = DockStyle.Fill, .Orientation = Orientation.Horizontal
        }
        topSplit.Panel2.Controls.Add(rightTop)

        ' Tabbed pane: one tab for the thread list, another for the BP list.
        ' Same pane real-estate; no need to shrink the register/stack view.
        Dim tabsInfo As New TabControl() With {.Dock = DockStyle.Fill}
        Dim tabThreads As New TabPage("Threads")
        Dim tabBps As New TabPage("Breakpoints")
        Dim tabStack As New TabPage("Call Stack")
        Dim tabModules As New TabPage("Modules")
        Dim tabTrace As New TabPage("Trace")
        tabsInfo.TabPages.Add(tabThreads)
        tabsInfo.TabPages.Add(tabStack)
        tabsInfo.TabPages.Add(tabBps)
        tabsInfo.TabPages.Add(tabModules)
        tabsInfo.TabPages.Add(tabTrace)
        rightTop.Panel1.Controls.Add(tabsInfo)

        DgvThreads = New DataGridView() With {
            .Dock = DockStyle.Fill,
            .AllowUserToAddRows = False, .AllowUserToDeleteRows = False, .AllowUserToResizeRows = False,
            .ReadOnly = True, .RowHeadersVisible = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect, .MultiSelect = False,
            .BackgroundColor = Drawing.SystemColors.Window
        }
        DgvThreads.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colTid", .HeaderText = "TID", .Width = 80})
        DgvThreads.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colName", .HeaderText = "Name", .Width = 160})
        DgvThreads.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colRip", .HeaderText = "Current RIP", .Width = 240})
        DgvThreads.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colWhy", .HeaderText = "Reason", .Width = 220})
        AppUtils.EnableDoubleBuffering(DgvThreads)
        AddHandler DgvThreads.SelectionChanged, AddressOf DgvThreads_SelectionChanged
        tabThreads.Controls.Add(DgvThreads)

        DgvBreakpoints = New DataGridView() With {
            .Dock = DockStyle.Fill,
            .AllowUserToAddRows = False, .AllowUserToDeleteRows = False, .AllowUserToResizeRows = False,
            .ReadOnly = True, .RowHeadersVisible = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect, .MultiSelect = False,
            .BackgroundColor = Drawing.SystemColors.Window
        }
        DgvBreakpoints.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colBpAddr", .HeaderText = "Address", .Width = 160})
        DgvBreakpoints.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colBpLabel", .HeaderText = "Label", .Width = 200})
        DgvBreakpoints.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colBpFlags", .HeaderText = "Flags", .Width = 80})
        ' Right-click → remove, plus persistence entry points.  Load/Save
        ' are on the SAME menu (rather than a separate button bar) because
        ' the BP list is where users already reach for BP operations —
        ' keeping every action one right-click away.
        Dim bpMenu As New ContextMenuStrip()
        bpMenu.Items.Add("Remove Breakpoint", Nothing, AddressOf RemoveSelectedBreakpoint)
        bpMenu.Items.Add(New ToolStripSeparator())
        bpMenu.Items.Add("Save BPs (this file's SHA256)", Nothing, AddressOf SaveBreakpointsForTarget)
        bpMenu.Items.Add("Load BPs (this file's SHA256)", Nothing, AddressOf LoadBreakpointsForTarget)
        DgvBreakpoints.ContextMenuStrip = bpMenu
        AppUtils.EnableDoubleBuffering(DgvBreakpoints)
        AddHandler DgvBreakpoints.MouseDown, AddressOf DgvBreakpoints_MouseDown
        tabBps.Controls.Add(DgvBreakpoints)

        DgvCallStack = New DataGridView() With {
            .Dock = DockStyle.Fill,
            .AllowUserToAddRows = False, .AllowUserToDeleteRows = False, .AllowUserToResizeRows = False,
            .ReadOnly = True, .RowHeadersVisible = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect, .MultiSelect = False,
            .BackgroundColor = Drawing.SystemColors.Window,
            .AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None
        }
        DgvCallStack.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colFrame", .HeaderText = "#", .Width = 32})
        DgvCallStack.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colPc", .HeaderText = "PC", .Width = 140})
        DgvCallStack.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSym", .HeaderText = "Symbol", .Width = 320})
        DgvCallStack.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSrc", .HeaderText = "Source", .Width = 260})
        AppUtils.EnableDoubleBuffering(DgvCallStack)
        AddHandler DgvCallStack.SelectionChanged, AddressOf DgvCallStack_SelectionChanged
        tabStack.Controls.Add(DgvCallStack)

        DgvModules = New DataGridView() With {
            .Dock = DockStyle.Fill,
            .AllowUserToAddRows = False, .AllowUserToDeleteRows = False, .AllowUserToResizeRows = False,
            .ReadOnly = True, .RowHeadersVisible = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect, .MultiSelect = False,
            .BackgroundColor = Drawing.SystemColors.Window,
            .AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None
        }
        DgvModules.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colModBase", .HeaderText = "Base", .Width = 140})
        DgvModules.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colModName", .HeaderText = "Name", .Width = 180})
        DgvModules.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colModPath", .HeaderText = "Path", .Width = 480})
        AppUtils.EnableDoubleBuffering(DgvModules)
        _modulesContextMenu = New ContextMenuStrip()
        AddHandler _modulesContextMenu.Opening, AddressOf ModulesContextMenu_Opening
        DgvModules.ContextMenuStrip = _modulesContextMenu
        AddHandler DgvModules.MouseDown, AddressOf DgvModules_MouseDown
        tabModules.Controls.Add(DgvModules)

        ' Trace tab: a header input row (Stop addr + Max + Start/Cancel) and
        ' a DGV of RIPs collected between Start and Stop.  Dock order matters
        ' the same way it does on every other tab: DGV first so it Fills,
        ' header and status get their carved-out edges.
        DgvTrace = New DataGridView() With {
            .Dock = DockStyle.Fill,
            .AllowUserToAddRows = False, .AllowUserToDeleteRows = False, .AllowUserToResizeRows = False,
            .ReadOnly = True, .RowHeadersVisible = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect, .MultiSelect = False,
            .BackgroundColor = Drawing.SystemColors.Window,
            .AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None
        }
        DgvTrace.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colTrIdx", .HeaderText = "#", .Width = 60})
        DgvTrace.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colTrAddr", .HeaderText = "RIP", .Width = 160})
        DgvTrace.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colTrSym", .HeaderText = "Symbol", .Width = 480})
        AppUtils.EnableDoubleBuffering(DgvTrace)

        Dim traceHeader As New Panel() With {.Dock = DockStyle.Top, .Height = 36}
        Dim lblStop As New Label() With {.Text = "Stop addr:", .Location = New Point(6, 10), .Width = 70}
        _txtTraceStop = New TextBox() With {
            .Location = New Point(78, 6), .Width = 220,
            .Font = New Font("Consolas", 9.0!)
        }
        Dim lblMax As New Label() With {.Text = "Max:", .Location = New Point(306, 10), .Width = 34}
        _txtTraceMax = New TextBox() With {.Location = New Point(342, 6), .Width = 70, .Text = "10000"}
        _chkTraceStepOver = New CheckBox() With {
            .Text = "Step over calls", .Location = New Point(420, 8), .Width = 130
        }
        _btnTraceStart = New Button() With {.Text = "Start", .Location = New Point(556, 4), .Width = 70, .Height = 26}
        _btnTraceCancel = New Button() With {.Text = "Cancel", .Location = New Point(630, 4), .Width = 70, .Height = 26, .Enabled = False}
        traceHeader.Controls.AddRange({lblStop, _txtTraceStop, lblMax, _txtTraceMax,
                                        _chkTraceStepOver, _btnTraceStart, _btnTraceCancel})

        Dim traceStatus As New Panel() With {.Dock = DockStyle.Bottom, .Height = 22}
        _lblTraceStatus = New Label() With {
            .Text = "Idle. Enter a Stop address, break the target, then Start.",
            .Dock = DockStyle.Fill, .ForeColor = Color.DimGray
        }
        traceStatus.Controls.Add(_lblTraceStatus)

        tabTrace.Controls.Add(DgvTrace)
        tabTrace.Controls.Add(traceStatus)
        tabTrace.Controls.Add(traceHeader)

        AddHandler DgvTrace.CellDoubleClick, AddressOf DgvTrace_CellDoubleClick

        ' Vertical splitter bar = side-by-side panels (WinForms names the
        ' bar orientation, not the layout).  With registers now spanning
        ' 15 lines (GPRs + segments + DR* triplets), giving each pane the
        ' full pane height shows every register + a healthy stack window
        ' without either pane needing to scroll.
        Dim regStack As New SplitContainer() With {
            .Dock = DockStyle.Fill, .Orientation = Orientation.Vertical,
            .Panel1MinSize = 40, .Panel2MinSize = 40,
            .FixedPanel = FixedPanel.None
        }
        _regStack = regStack
        ' Centering the split needs to happen AFTER the container has its
        ' final width — during the constructor's control-tree assembly, the
        ' container is still sized to the SplitContainer default (~150px)
        ' and setting SplitterDistance there computes a distance the layout
        ' engine then scales proportionally, ending up ~25/75 instead of
        ' 50/50.  Shown fires once WinForms has finished the first real
        ' layout pass; SizeChanged handles every subsequent user-resize.
        AddHandler regStack.SizeChanged, Sub() CenterRegStackSplit()
        rightTop.Panel2.Controls.Add(regStack)

        TxtRegs = New TextBox() With {
            .Multiline = True, .ReadOnly = True,
            .ScrollBars = ScrollBars.Both, .WordWrap = False,
            .Dock = DockStyle.Fill,
            .Font = New Drawing.Font("Consolas", 9.5!),
            .BackColor = Drawing.Color.FromArgb(20, 20, 20),
            .ForeColor = Drawing.Color.FromArgb(220, 220, 220)
        }
        regStack.Panel1.Controls.Add(TxtRegs)

        TxtStack = New TextBox() With {
            .Multiline = True, .ReadOnly = True,
            .ScrollBars = ScrollBars.Both, .WordWrap = False,
            .Dock = DockStyle.Fill,
            .Font = New Drawing.Font("Consolas", 9.5!),
            .BackColor = Drawing.Color.FromArgb(20, 20, 20),
            .ForeColor = Drawing.Color.FromArgb(220, 220, 220)
        }
        regStack.Panel2.Controls.Add(TxtStack)

        ' Bottom area: disassembly.  Scintilla with the shared asm-lexer
        ' factory — mnemonics/registers/numbers already coloured for us,
        ' native find, and no repaint pause on ~32-64 rows.  The symbol
        ' margin carries a red BP dot and an amber → RIP arrow so both
        ' are visible even when the row scrolls out of the tint area.
        DgvDisasm = CodeEditor.CreateAsmView(darkTheme:=True)

        ' Symbol margin — margin(1) is reserved in the factory (width 0)
        ' precisely so consumers like this one can turn it on.
        DgvDisasm.Margins(1).Type = MarginType.Symbol
        DgvDisasm.Margins(1).Width = 20
        DgvDisasm.Margins(1).Sensitive = True
        DgvDisasm.Margins(1).Mask = (1 << RipMarker) Or (1 << RipBgMarker) Or
                                    (1 << BpMarker) Or (1 << BpBgMarker)

        ' RIP: amber ShortArrow in the gutter + full-line amber tint,
        ' matching the "current instruction" colour the old DGV used.
        DgvDisasm.Markers(RipMarker).Symbol = MarkerSymbol.ShortArrow
        DgvDisasm.Markers(RipMarker).SetForeColor(Drawing.Color.FromArgb(255, 235, 180))
        DgvDisasm.Markers(RipMarker).SetBackColor(Drawing.Color.FromArgb(200, 160, 60))
        DgvDisasm.Markers(RipBgMarker).Symbol = MarkerSymbol.Background
        DgvDisasm.Markers(RipBgMarker).SetBackColor(Drawing.Color.FromArgb(80, 60, 20))

        ' BP: red Circle in the gutter + full-line dark-red tint, same
        ' colour swatch the old DGV's bpStyle used.
        DgvDisasm.Markers(BpMarker).Symbol = MarkerSymbol.Circle
        DgvDisasm.Markers(BpMarker).SetForeColor(Drawing.Color.FromArgb(255, 200, 200))
        DgvDisasm.Markers(BpMarker).SetBackColor(Drawing.Color.FromArgb(200, 50, 50))
        DgvDisasm.Markers(BpBgMarker).Symbol = MarkerSymbol.Background
        DgvDisasm.Markers(BpBgMarker).SetBackColor(Drawing.Color.FromArgb(90, 30, 30))

        ' Stale indicator: TextFore overrides the lexer-set foreground
        ' across whatever range it's applied to.  We paint the whole
        ' document with it when the target is running (see SetPanesStale)
        ' and clear it on the next stop.
        DgvDisasm.Indicators(StaleIndicator).Style = IndicatorStyle.TextFore
        DgvDisasm.Indicators(StaleIndicator).ForeColor = _fgStale

        ' Right-click → Toggle Breakpoint.  As with the old grid, place
        ' the caret on whichever line the pointer is over before the
        ' menu opens so the action always targets that line.
        Dim disasmMenu As New ContextMenuStrip()
        disasmMenu.Items.Add("Toggle Breakpoint (F9)", Nothing, AddressOf ToggleBreakpointOnCurrentRow)
        DgvDisasm.ContextMenuStrip = disasmMenu
        AddHandler DgvDisasm.MouseDown, AddressOf DgvDisasm_MouseDown
        AddHandler DgvDisasm.KeyDown, AddressOf DgvDisasm_KeyDown

        mainSplit.Panel2.Controls.Add(DgvDisasm)

        ' Split sizes only settle after the form has laid out.  Set them after
        ' Handle exists so the layout math sees real client sizes.  regStack
        ' is Vertical (side-by-side) so its SplitterDistance is Panel1's
        ' WIDTH — CenterRegStackSplit takes the container width and gives
        ' each pane exactly half.
        AddHandler Me.Shown, Sub()
                                 mainSplit.SplitterDistance = CInt(Me.ClientSize.Height * 0.55)
                                 topSplit.SplitterDistance = CInt(topSplit.ClientSize.Width * 0.55)
                                 rightTop.SplitterDistance = CInt(rightTop.ClientSize.Height * 0.28)
                                 CenterRegStackSplit()
                                 _session.Start()
                             End Sub

        ' F5 / F11 shortcuts.  Not wired via KeyPreview so buttons can still
        ' get their own accelerators — this covers "keyboard-driven stepping"
        ' without stealing focus from any child.
        Me.KeyPreview = True
        AddHandler Me.KeyDown, AddressOf OnFormKeyDown
    End Sub

    Private Sub OnFormKeyDown(sender As Object, e As KeyEventArgs)
        Select Case e.KeyCode
            Case Keys.F5
                If BtnContinue.Enabled Then _session.SendContinue()
                e.Handled = True
            Case Keys.F11
                ' Shift+F11 = Step Out.  Plain F11 = Step Into.  Same key
                ' pattern Visual Studio uses.
                If e.Shift Then
                    If BtnStepOut.Enabled Then StepOut()
                Else
                    If BtnStep.Enabled Then _session.SendStepInto()
                End If
                e.Handled = True
            Case Keys.F9
                If BtnSetBp.Enabled Then ToggleBreakpointOnCurrentRow(Nothing, Nothing)
                e.Handled = True
            Case Keys.F10
                If BtnStepOver.Enabled Then StepOver()
                e.Handled = True
            Case Keys.G
                ' Ctrl+G — jump the disassembly pane to a user-typed VA (or
                ' module!export / module+offset).  Only meaningful while
                ' stopped, same rationale as the call-stack click path.
                If e.Control AndAlso BtnContinue.Enabled Then
                    GotoDisasmAddress()
                    e.Handled = True
                End If
            Case Keys.F
                ' Ctrl+F — open the memory search dialog on the target
                ' process.  Doesn't require the target to be stopped, only
                ' attached, so gated on _pid rather than BtnContinue.
                If e.Control AndAlso BtnMemSearch.Enabled Then
                    OpenMemorySearch()
                    e.Handled = True
                End If
            Case Keys.Left
                ' Alt+Left — disasm nav back (browser-style).  Only meaningful
                ' while stopped; live-RIP refresh clears history on Continue.
                If e.Alt AndAlso BtnContinue.Enabled Then
                    NavDisasmBack()
                    e.Handled = True
                End If
            Case Keys.Right
                ' Alt+Right — disasm nav forward.
                If e.Alt AndAlso BtnContinue.Enabled Then
                    NavDisasmForward()
                    e.Handled = True
                End If
        End Select
    End Sub

    ' Puts the registers/stack splitter at the midpoint so both textboxes
    ' end up the same width.  Called from Shown (once WinForms has settled
    ' the first real layout) and from regStack.SizeChanged (so a user resize
    ' of the whole form keeps the split even).  Silently no-ops if the
    ' container is currently too narrow to honor both Panel1MinSize and
    ' Panel2MinSize — otherwise SplitterDistance throws.
    Private Sub CenterRegStackSplit()
        If _regStack Is Nothing Then Return
        Dim minSum As Integer = _regStack.Panel1MinSize + _regStack.Panel2MinSize + _regStack.SplitterWidth
        If _regStack.Width < minSum Then Return
        Try
            _regStack.SplitterDistance = (_regStack.Width - _regStack.SplitterWidth) \ 2
        Catch
        End Try
    End Sub

    Private Sub NavDisasmBack()
        If _navBack.Count = 0 Then Return
        If _lastSnap Is Nothing OrElse _lastSnap.Registers Is Nothing Then Return
        Dim target As ULong = _navBack.Pop()
        ' Push the CURRENT position onto forward-stack so Alt+Right undoes
        ' this Alt+Left.  If we're at the live RIP (_currentDisasmVa = 0),
        ' use the real RIP as the forward-target so nav round-trips work.
        Dim leaving As ULong = If(_currentDisasmVa <> 0UL, _currentDisasmVa, _lastSnap.Registers.Rip)
        _navForward.Push(leaving)
        RefreshDisasm(_lastSnap, target, pushHistory:=False)
    End Sub

    Private Sub NavDisasmForward()
        If _navForward.Count = 0 Then Return
        If _lastSnap Is Nothing OrElse _lastSnap.Registers Is Nothing Then Return
        Dim target As ULong = _navForward.Pop()
        Dim leaving As ULong = If(_currentDisasmVa <> 0UL, _currentDisasmVa, _lastSnap.Registers.Rip)
        _navBack.Push(leaving)
        RefreshDisasm(_lastSnap, target, pushHistory:=False)
    End Sub

    Private Sub BtnMemSearch_Click(sender As Object, e As EventArgs) Handles BtnMemSearch.Click
        OpenMemorySearch()
    End Sub

    ' ── BP-to-BP execution trace ───────────────────────────────────────────

    Private Sub _btnTraceStart_Click(sender As Object, e As EventArgs) Handles _btnTraceStart.Click
        If _traceActive Then Return
        If _lastSnap Is Nothing OrElse _lastSnap.Registers Is Nothing OrElse
           Not _lastSnap.Registers.Success Then
            _lblTraceStatus.Text = "Break the target first, then Start."
            Return
        End If

        ' Stop address is optional — a blank field means "trace until the
        ' Max cap or the user cancels", useful when you don't know where a
        ' function ends but want to see what it touches.
        _traceStopAddr = 0
        If Not String.IsNullOrWhiteSpace(_txtTraceStop.Text) Then
            Dim addr As IntPtr = IntPtr.Zero, label As String = ""
            Dim err = _session.ResolveBreakpointTarget(_txtTraceStop.Text.Trim(), addr, label)
            If err <> "" OrElse addr = IntPtr.Zero Then
                _lblTraceStatus.Text = $"Can't resolve stop addr: {err}"
                Return
            End If
            _traceStopAddr = addr.ToInt64()
        End If

        Dim maxN As Integer
        If Not Integer.TryParse(_txtTraceMax.Text, maxN) OrElse maxN <= 0 Then
            _lblTraceStatus.Text = "Max must be a positive integer."
            Return
        End If
        _traceMax = Math.Min(maxN, 200000)   ' hard cap protects UI/log

        _traceHits = New List(Of (Va As ULong, Sym As String))(_traceMax)
        _traceActive = True
        _traceStepOverEnabled = _chkTraceStepOver.Checked
        _btnTraceStart.Enabled = False
        _btnTraceCancel.Enabled = True
        _chkTraceStepOver.Enabled = False
        DgvTrace.Rows.Clear()
        _lblTraceStatus.Text = "Tracing..."
        AppendLog($"[Trace] start — stop=0x{_traceStopAddr:X} max={_traceMax} " &
                  $"mode={If(_traceStepOverEnabled, "step-over", "step-into")}")

        ' Kick the loop: advance from the current instruction.  In step-into
        ' mode this is just SendStepInto; in step-over mode HandleTraceStop
        ' does the branch on the initial "hit" — but we don't have a hit yet
        ' here, so drop into AdvanceTraceOne to decide from the live RIP.
        AdvanceTraceOne(_lastSnap.Registers.Rip)
    End Sub

    Private Sub _btnTraceCancel_Click(sender As Object, e As EventArgs) Handles _btnTraceCancel.Click
        If Not _traceActive Then Return
        EndTrace("cancelled by user")
    End Sub

    ' Called from the Stopped case in OnStateChanged when _traceActive.
    ' Returns True to indicate the stop was consumed (skip the normal
    ' refresh cascade); False when the trace has ended and the caller
    ' should proceed with normal refresh so the user sees the final state.
    ' Loop-detector knobs.  A trace is "in a tight loop" when the last
    ' TraceLoopWindow RIPs are all inside a small distinct set.  32 samples
    ' with ≤ 4 distinct PCs catches every spin-wait and short delay loop
    ' without false-triggering on ordinary short functions (which typically
    ' show 20+ distinct PCs even when repeated).
    Private Const TraceLoopWindow As Integer = 32
    Private Const TraceLoopMaxDistinct As Integer = 4

    Private Function HandleTraceStop(snap As DebugSession.StopSnapshot) As Boolean
        If snap Is Nothing OrElse snap.Registers Is Nothing OrElse
           Not snap.Registers.Success Then
            EndTrace("register read failed")
            Return False
        End If
        Dim rip As ULong = snap.Registers.Rip
        _traceHits.Add((rip, ""))   ' symbol resolved lazily on render

        ' Stop conditions.  Reaching stop-addr counts the final RIP as an
        ' entry so users see WHERE they landed, not just the step before.
        If _traceStopAddr <> 0 AndAlso CLng(rip) = _traceStopAddr Then
            EndTrace($"reached stop 0x{_traceStopAddr:X}")
            Return False
        End If
        If _traceHits.Count >= _traceMax Then
            EndTrace($"max {_traceMax} instructions reached")
            Return False
        End If

        ' Tight-loop detection.  Once we have enough samples, look at the
        ' tail window: if it's dominated by a handful of PCs, the target
        ' is spinning and burning the trace budget on the same instructions
        ' over and over — stop and tell the user which PCs are involved.
        If _traceHits.Count >= TraceLoopWindow Then
            Dim distinct As New HashSet(Of ULong)()
            For i As Integer = _traceHits.Count - TraceLoopWindow To _traceHits.Count - 1
                distinct.Add(_traceHits(i).Va)
                If distinct.Count > TraceLoopMaxDistinct Then Exit For
            Next
            If distinct.Count <= TraceLoopMaxDistinct Then
                Dim lo As ULong = ULong.MaxValue, hi As ULong = 0UL
                For Each v In distinct
                    If v < lo Then lo = v
                    If v > hi Then hi = v
                Next
                EndTrace($"tight loop detected: {distinct.Count} distinct PC(s) in 0x{lo:X}..0x{hi:X} over last {TraceLoopWindow} steps")
                Return False
            End If
        End If

        ' Keep going.  In step-into mode this is a plain single-step; in
        ' step-over mode AdvanceTraceOne decodes the current instruction
        ' and, if it's a CALL, drops a one-shot BP at the return address
        ' and Continues instead — so a call to a huge library function
        ' counts as one trace entry, not thousands.
        AdvanceTraceOne(rip)
        Return True
    End Function

    ' Shared advance step used both from Start (initial kick) and from
    ' HandleTraceStop (per-hit continuation).  Decides between Step-Into
    ' and a one-shot BP + Continue based on the trace's step-over toggle
    ' and whether the current instruction is a CALL.
    Private Sub AdvanceTraceOne(rip As ULong)
        If Not _traceStepOverEnabled Then
            _session.SendStepInto()
            Return
        End If
        Dim bpMgr = _session.Breakpoints
        Dim hProc = _session.ProcessHandle
        If bpMgr Is Nothing OrElse hProc = IntPtr.Zero Then
            _session.SendStepInto()
            Return
        End If

        Dim bytes = XExeAndXDll.ReadRemoteBytes(hProc, New IntPtr(CLng(rip)), 16, Nothing)
        If bytes Is Nothing OrElse bytes.Length = 0 Then
            _session.SendStepInto()
            Return
        End If
        Dim instrs = PeInspector.DisassembleBytes(
            code:=bytes, startRva:=rip, bitness:=_bitness,
            fileOffset:=0, maxInstructions:=1)
        If instrs Is Nothing OrElse instrs.Count = 0 Then
            _session.SendStepInto()
            Return
        End If
        Dim ins = instrs(0)
        Dim isCall As Boolean = ins.Mnemonic IsNot Nothing AndAlso
                                ins.Mnemonic.StartsWith("call", StringComparison.OrdinalIgnoreCase)
        If Not isCall Then
            _session.SendStepInto()
            Return
        End If
        Dim insLen As Integer = CInt(ins.Length)
        If insLen <= 0 OrElse insLen > 16 Then
            _session.SendStepInto()
            Return
        End If
        Dim retAddr As New IntPtr(CLng(rip) + insLen)
        Dim err = bpMgr.Set(retAddr, "trace-stepover", oneShot:=True)
        If err <> "" Then
            _session.SendStepInto()
            Return
        End If
        _session.SendContinue()
    End Sub

    Private Sub EndTrace(reason As String)
        _traceActive = False
        _btnTraceStart.Enabled = True
        _btnTraceCancel.Enabled = False
        _chkTraceStepOver.Enabled = True
        _lblTraceStatus.Text = $"Done ({_traceHits.Count} instructions) — {reason}"
        AppendLog($"[Trace] end — {reason}, {_traceHits.Count} instructions")

        ' Render hits into the DGV.  Symbol resolution runs here (not per
        ' step) so the trace loop stays fast.  Cap the visible rows at
        ' 20,000 — the underlying _traceHits list keeps the full record.
        Dim show As Integer = Math.Min(_traceHits.Count, 20000)
        For i As Integer = 0 To show - 1
            Dim h = _traceHits(i)
            Dim sym = _session.FormatAddress(New IntPtr(CLng(h.Va)))
            DgvTrace.Rows.Add((i + 1).ToString(), $"0x{h.Va:X}", sym)
        Next
        If _traceHits.Count > show Then
            _lblTraceStatus.Text &= $" (showing first {show:N0} rows)"
        End If
    End Sub

    Private Sub DgvTrace_CellDoubleClick(sender As Object, e As DataGridViewCellEventArgs)
        If e.RowIndex < 0 Then Return
        Dim s = DgvTrace.Rows(e.RowIndex).Cells(1).Value?.ToString()
        If String.IsNullOrEmpty(s) Then Return
        Dim raw = s.Trim().TrimStart("0"c).TrimStart("x"c, "X"c)
        Dim v As ULong = 0UL
        If Not ULong.TryParse(raw, Globalization.NumberStyles.HexNumber,
                              Globalization.CultureInfo.InvariantCulture, v) Then Return
        If _lastSnap Is Nothing OrElse _lastSnap.Registers Is Nothing Then Return
        RefreshDisasm(_lastSnap, v)
    End Sub

    Private _memSearch As MemorySearchForm
    Private Sub OpenMemorySearch()
        If _pid = 0UI Then
            AppendLog("[Mem Search] not attached yet")
            Return
        End If
        If _memSearch IsNot Nothing AndAlso Not _memSearch.IsDisposed Then
            _memSearch.BringToFront()
            _memSearch.Focus()
            Return
        End If
        _memSearch = New MemorySearchForm(CInt(_pid)) With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Drawing.Point(Me.Left + 80, Me.Top + 80)
        }
        ' A double-click on a hit fires JumpRequested — route it into the
        ' existing disasm-goto plumbing so the found address is decoded in
        ' the main pane exactly like Ctrl-G.
        AddHandler _memSearch.JumpRequested,
            Sub(s, va)
                If _lastSnap Is Nothing OrElse _lastSnap.Registers Is Nothing Then
                    AppendLog("[Mem Search] no snapshot — stop the target first to browse code")
                    Return
                End If
                AppendLog($"[Mem Search] jump → 0x{va:X}")
                RefreshDisasm(_lastSnap, va)
            End Sub
        _memSearch.Show(Me)
    End Sub

    Private Sub GotoDisasmAddress()
        If _lastSnap Is Nothing OrElse _lastSnap.Registers Is Nothing OrElse
           Not _lastSnap.Registers.Success Then
            AppendLog("[Goto] no register snapshot available")
            Return
        End If
        Dim input As String = InputBox(
            "Address, module!export, or module+0xOffset:",
            "Go to address in disassembly", "")
        If String.IsNullOrWhiteSpace(input) Then Return

        Dim addr As IntPtr = IntPtr.Zero
        Dim label As String = ""
        Dim err = _session.ResolveBreakpointTarget(input.Trim(), addr, label)
        If err <> "" OrElse addr = IntPtr.Zero Then
            AppendLog($"[Goto] can't resolve '{input}': {err}")
            Return
        End If

        AppendLog($"[Goto] 0x{addr.ToInt64():X} ({label})")
        RefreshDisasm(_lastSnap, CULng(addr.ToInt64()))
    End Sub

    Private Sub BtnStepOut_Click(sender As Object, e As EventArgs) Handles BtnStepOut.Click
        StepOut()
    End Sub

    ' Reads the return address at [RSP] / [ESP], drops a one-shot BP there,
    ' and Continues — the target runs until the current function returns to
    ' its caller.  Fails cleanly if the stack pointer is unreadable or the
    ' return slot is null (top-of-thread), which is what happens on threads
    ' like ntdll!RtlUserThreadStart that have no caller above them.
    Private Sub StepOut()
        Dim bpMgr = _session.Breakpoints
        If bpMgr Is Nothing OrElse _lastSnap Is Nothing OrElse
           _lastSnap.Registers Is Nothing OrElse Not _lastSnap.Registers.Success Then
            AppendLog("[Step Out] no register snapshot available")
            Return
        End If
        Dim hProc = _session.ProcessHandle
        If hProc = IntPtr.Zero Then Return

        Dim r = _lastSnap.Registers
        Dim ptrSize As Integer = If(_bitness = 64, 8, 4)
        ' On a WoW64 target r.Rsp still carries the full 64-bit thread SP;
        ' the actual 32-bit ESP is the low half.
        Dim sp As Long = If(_bitness = 64, CLng(r.Rsp), CLng(r.Rsp And &HFFFFFFFFUL))

        Dim buf = XExeAndXDll.ReadRemoteBytes(hProc, New IntPtr(sp), ptrSize, Nothing)
        If buf Is Nothing OrElse buf.Length < ptrSize Then
            AppendLog($"[Step Out] failed to read return address at SP 0x{sp:X}")
            Return
        End If

        Dim retAddr As Long
        If _bitness = 64 Then
            retAddr = BitConverter.ToInt64(buf, 0)
        Else
            retAddr = CLng(BitConverter.ToUInt32(buf, 0))
        End If
        If retAddr = 0 Then
            AppendLog("[Step Out] return slot is 0 — thread has no caller above this frame")
            Return
        End If

        Dim setErr = bpMgr.Set(New IntPtr(retAddr), "step-out", oneShot:=True)
        If setErr <> "" Then
            AppendLog($"[Step Out] one-shot BP failed: {setErr}")
            Return
        End If
        AppendLog($"[Step Out] one-shot BP at 0x{retAddr:X}")
        RefreshBreakpointsPane()
        _session.SendContinue()
    End Sub

    Private Sub DgvBreakpoints_MouseDown(sender As Object, e As MouseEventArgs)
        If e.Button <> MouseButtons.Right Then Return
        Dim hit = DgvBreakpoints.HitTest(e.X, e.Y)
        If hit.RowIndex >= 0 Then
            Try
                DgvBreakpoints.CurrentCell = DgvBreakpoints.Rows(hit.RowIndex).Cells(0)
            Catch
            End Try
        End If
    End Sub

    Private Sub RemoveSelectedBreakpoint(sender As Object, e As EventArgs)
        If DgvBreakpoints.CurrentRow Is Nothing Then Return
        Dim addrText = DgvBreakpoints.CurrentRow.Cells(0).Value?.ToString()
        Dim flagsText = If(DgvBreakpoints.CurrentRow.Cells(2).Value?.ToString(), "")
        Dim raw = If(addrText, "").Trim()
        If raw.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then raw = raw.Substring(2)
        Dim v As ULong = 0UL
        If Not ULong.TryParse(raw, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, v) Then Return
        Dim addr As New IntPtr(CLng(v))

        ' The Flags column starts with "HW" for hardware BPs, "SW" for
        ' software.  Fall back to the software mgr if we can't tell.
        If flagsText.StartsWith("HW", StringComparison.Ordinal) Then
            Dim hwMgr = _session.HwBreakpoints
            If hwMgr Is Nothing Then Return
            Dim err = hwMgr.Clear(addr)
            AppendLog($"[HW BP] Removed 0x{v:X}" & If(err = "", "", $" — {err}"))
        Else
            Dim bpMgr = _session.Breakpoints
            If bpMgr Is Nothing Then Return
            Dim err = bpMgr.Clear(addr)
            AppendLog($"[BP] Removed 0x{v:X}" & If(err = "", "", $" — {err}"))
        End If

        RefreshBreakpointsPane()
        If _lastSnap IsNot Nothing AndAlso BtnContinue.Enabled Then RefreshDisasm(_lastSnap)
    End Sub

    Private Sub RefreshBreakpointsPane()
        DgvBreakpoints.Rows.Clear()
        Dim bpMgr = _session.Breakpoints
        If bpMgr IsNot Nothing Then
            For Each bp In bpMgr.Breakpoints
                Dim addrText = $"0x{bp.Address.ToInt64():X}"
                Dim flags As String = "SW " & If(bp.OneShot, "one-shot ", "") & If(bp.Enabled, "enabled", "disabled")
                DgvBreakpoints.Rows.Add(addrText, bp.Label, flags.Trim())
            Next
        End If
        Dim hwMgr = _session.HwBreakpoints
        If hwMgr IsNot Nothing Then
            For Each bp In hwMgr.Breakpoints
                Dim addrText = $"0x{bp.Address.ToInt64():X}"
                Dim kind As String
                Select Case bp.BpType
                    Case HardwareBreakpointManager.HwBpType.Execute : kind = "exec"
                    Case HardwareBreakpointManager.HwBpType.Write : kind = "write"
                    Case HardwareBreakpointManager.HwBpType.ReadWrite : kind = "r/w"
                    Case Else : kind = "?"
                End Select
                Dim widthBytes As Integer
                Select Case bp.BpLen
                    Case HardwareBreakpointManager.HwBpLen.Byte1 : widthBytes = 1
                    Case HardwareBreakpointManager.HwBpLen.Byte2 : widthBytes = 2
                    Case HardwareBreakpointManager.HwBpLen.Byte4 : widthBytes = 4
                    Case HardwareBreakpointManager.HwBpLen.Byte8 : widthBytes = 8
                    Case Else : widthBytes = 1
                End Select
                Dim flags = $"HW#{bp.Slot} {kind} len={widthBytes}"
                DgvBreakpoints.Rows.Add(addrText, bp.Label, flags)
            Next
        End If
    End Sub

    ' ── Breakpoint persistence ─────────────────────────────────────────────
    ' Saves the current BP set (both software and hardware) to a JSON file
    ' keyed by the target executable's SHA256.  Storage lives under
    ' %AppData%\ProcAnalyzer\bp_persist so a re-attach to the same binary
    ' can restore its BPs.  Addresses are recorded as (moduleShortName,
    ' offset) whenever possible so ASLR doesn't invalidate them.
    Private Sub SaveBreakpointsForTarget(sender As Object, e As EventArgs)
        Dim exePath = HandleEnumerator.TryGetImagePath(CInt(_pid))
        If String.IsNullOrEmpty(exePath) Then
            AppendLog("[BP-Persist] can't identify target executable path")
            Return
        End If
        Dim sha As String = ""
        Try
            sha = BreakpointPersistence.ComputeFileSha256(exePath)
        Catch ex As Exception
            AppendLog($"[BP-Persist] SHA256 failed: {ex.Message}")
            Return
        End Try
        If String.IsNullOrEmpty(sha) Then
            AppendLog("[BP-Persist] SHA256 empty — target file unreadable?")
            Return
        End If

        Dim snap As New BreakpointPersistence.SavedBpFile() With {
            .File = exePath,
            .Sha256 = sha,
            .SavedUtc = DateTime.UtcNow.ToString("u")
        }

        Dim swMgr = _session.Breakpoints
        If swMgr IsNot Nothing Then
            For Each bp In swMgr.Breakpoints
                ' Skip one-shot BPs — step-over/step-out breakpoints are
                ' ephemeral by definition; persisting them is pointless.
                If bp.OneShot Then Continue For
                snap.Breakpoints.Add(BuildSavedBp(bp.Address, bp.Label, "sw", "", 0))
            Next
        End If
        Dim hwMgr = _session.HwBreakpoints
        If hwMgr IsNot Nothing Then
            For Each bp In hwMgr.Breakpoints
                Dim bpType As String
                Select Case bp.BpType
                    Case HardwareBreakpointManager.HwBpType.Execute : bpType = "exec"
                    Case HardwareBreakpointManager.HwBpType.Write : bpType = "write"
                    Case HardwareBreakpointManager.HwBpType.ReadWrite : bpType = "rw"
                    Case Else : bpType = "exec"
                End Select
                Dim widthBytes As Integer
                Select Case bp.BpLen
                    Case HardwareBreakpointManager.HwBpLen.Byte1 : widthBytes = 1
                    Case HardwareBreakpointManager.HwBpLen.Byte2 : widthBytes = 2
                    Case HardwareBreakpointManager.HwBpLen.Byte4 : widthBytes = 4
                    Case HardwareBreakpointManager.HwBpLen.Byte8 : widthBytes = 8
                    Case Else : widthBytes = 1
                End Select
                snap.Breakpoints.Add(BuildSavedBp(bp.Address, bp.Label, "hw", bpType, widthBytes))
            Next
        End If

        Dim outPath = BreakpointPersistence.StoragePathForSha256(sha)
        Try
            BreakpointPersistence.Save(outPath, snap)
            AppendLog($"[BP-Persist] saved {snap.Breakpoints.Count} BP(s) → {outPath}")
        Catch ex As Exception
            AppendLog($"[BP-Persist] save failed: {ex.Message}")
        End Try
    End Sub

    Private Function BuildSavedBp(addr As IntPtr, label As String, kind As String,
                                    bpType As String, bpLen As Integer) As BreakpointPersistence.SavedBp
        Dim sb As New BreakpointPersistence.SavedBp() With {
            .Label = If(label, ""), .Kind = kind, .BpType = bpType, .BpLen = bpLen
        }
        Dim modBase As IntPtr = IntPtr.Zero, modPath As String = Nothing
        If _session.TryResolveModuleForAddress(addr, modBase, modPath) Then
            sb.Module = IO.Path.GetFileName(If(modPath, ""))
            sb.Offset = CULng(addr.ToInt64() - modBase.ToInt64())
        Else
            sb.Abs = CULng(addr.ToInt64())
        End If
        Return sb
    End Function

    Private Sub LoadBreakpointsForTarget(sender As Object, e As EventArgs)
        Dim exePath = HandleEnumerator.TryGetImagePath(CInt(_pid))
        If String.IsNullOrEmpty(exePath) Then
            AppendLog("[BP-Persist] can't identify target executable path")
            Return
        End If
        Dim sha As String = ""
        Try
            sha = BreakpointPersistence.ComputeFileSha256(exePath)
        Catch ex As Exception
            AppendLog($"[BP-Persist] SHA256 failed: {ex.Message}")
            Return
        End Try
        Dim inPath = BreakpointPersistence.StoragePathForSha256(sha)
        Dim snap As BreakpointPersistence.SavedBpFile = Nothing
        Try
            snap = BreakpointPersistence.Load(inPath)
        Catch ex As Exception
            AppendLog($"[BP-Persist] load failed ({inPath}): {ex.Message}")
            Return
        End Try
        If snap Is Nothing Then
            AppendLog($"[BP-Persist] no saved BPs for this file (looked in {inPath})")
            Return
        End If

        Dim added As Integer = 0, skipped As Integer = 0
        For Each sb In snap.Breakpoints
            Dim addr As IntPtr = IntPtr.Zero
            If Not String.IsNullOrEmpty(sb.Module) Then
                ' Prefer the loaded-module map so ASLR is transparent.
                Dim modBase As IntPtr = IntPtr.Zero, modPath As String = Nothing
                If Not _session.TryResolveModuleByPathSuffix("\" & sb.Module.ToLowerInvariant(), modBase, modPath) Then
                    ' Fall back: match by short filename against every module
                    ' by path — TryResolveModuleByPathSuffix wants a slash
                    ' prefix, which a bare "kernel32.dll" won't satisfy.
                    For Each m In _session.GetLoadedModules()
                        If String.Equals(m.ShortName, sb.Module, StringComparison.OrdinalIgnoreCase) Then
                            modBase = m.BaseAddress
                            modPath = m.FullPath
                            Exit For
                        End If
                    Next
                End If
                If modBase = IntPtr.Zero Then
                    AppendLog($"[BP-Persist] skip: module '{sb.Module}' not loaded ({sb.Label})")
                    skipped += 1
                    Continue For
                End If
                addr = New IntPtr(modBase.ToInt64() + CLng(sb.Offset))
            Else
                addr = New IntPtr(CLng(sb.Abs))
            End If

            Dim err As String = ""
            If sb.Kind = "hw" Then
                Dim hwMgr = _session.HwBreakpoints
                If hwMgr Is Nothing Then
                    err = "HW BP manager not available"
                Else
                    Dim bpType As HardwareBreakpointManager.HwBpType
                    Select Case sb.BpType
                        Case "write" : bpType = HardwareBreakpointManager.HwBpType.Write
                        Case "rw" : bpType = HardwareBreakpointManager.HwBpType.ReadWrite
                        Case Else : bpType = HardwareBreakpointManager.HwBpType.Execute
                    End Select
                    Dim bpLen As HardwareBreakpointManager.HwBpLen
                    Select Case sb.BpLen
                        Case 2 : bpLen = HardwareBreakpointManager.HwBpLen.Byte2
                        Case 4 : bpLen = HardwareBreakpointManager.HwBpLen.Byte4
                        Case 8 : bpLen = HardwareBreakpointManager.HwBpLen.Byte8
                        Case Else : bpLen = HardwareBreakpointManager.HwBpLen.Byte1
                    End Select
                    err = hwMgr.Set(addr, bpType, bpLen, sb.Label)
                End If
            Else
                Dim swMgr = _session.Breakpoints
                If swMgr Is Nothing Then
                    err = "SW BP manager not available"
                Else
                    err = swMgr.Set(addr, sb.Label)
                End If
            End If
            If err <> "" Then
                AppendLog($"[BP-Persist] skip 0x{addr.ToInt64():X} ({sb.Label}): {err}")
                skipped += 1
            Else
                added += 1
            End If
        Next

        AppendLog($"[BP-Persist] loaded {added} BP(s), skipped {skipped}, from {inPath}")
        RefreshBreakpointsPane()
    End Sub

    ' Populates the Modules tab from the DebugSession's loader-event cache.
    ' Called on every stop — LOAD_DLL / UNLOAD_DLL fire mid-run, so a fresh
    ' snapshot each stop is the simplest way to keep the pane honest.
    Private Sub RefreshModulesPane()
        If DgvModules Is Nothing Then Return
        Try
            DgvModules.Rows.Clear()
            Dim mods = _session.GetLoadedModules()
            For Each m In mods.OrderBy(Function(x) x.BaseAddress.ToInt64())
                Dim baseText = $"0x{m.BaseAddress.ToInt64():X}"
                Dim row = DgvModules.Rows.Add(baseText, m.ShortName, m.FullPath)
                DgvModules.Rows(row).Tag = m
            Next
        Catch ex As Exception
            AppendLog($"[Modules] refresh failed: {ex.Message}")
        End Try
    End Sub

    Private Sub DgvModules_MouseDown(sender As Object, e As MouseEventArgs)
        If e.Button <> MouseButtons.Right Then Return
        Dim hit = DgvModules.HitTest(e.X, e.Y)
        If hit.RowIndex >= 0 Then
            Try
                DgvModules.CurrentCell = DgvModules.Rows(hit.RowIndex).Cells(0)
            Catch
            End Try
        End If
    End Sub

    Private Sub ModulesContextMenu_Opening(sender As Object, e As System.ComponentModel.CancelEventArgs)
        _modulesContextMenu.Items.Clear()
        Dim row = DgvModules.CurrentRow
        Dim m = If(row Is Nothing, Nothing, TryCast(row.Tag, DebugSession.LoadedModuleInfo))
        If m Is Nothing Then
            e.Cancel = True
            Return
        End If

        _modulesContextMenu.Items.Add("Copy full path", Nothing,
            Sub(s, ev) TryClipboardSetText(m.FullPath))
        _modulesContextMenu.Items.Add("Copy base address", Nothing,
            Sub(s, ev) TryClipboardSetText($"0x{m.BaseAddress.ToInt64():X}"))
        _modulesContextMenu.Items.Add(New ToolStripSeparator())
        _modulesContextMenu.Items.Add("Jump disasm to base", Nothing,
            Sub(s, ev)
                If _lastSnap Is Nothing OrElse _lastSnap.Registers Is Nothing Then Return
                RefreshDisasm(_lastSnap, CULng(m.BaseAddress.ToInt64()))
            End Sub)
        _modulesContextMenu.Items.Add("Jump disasm to entry point", Nothing,
            Sub(s, ev) JumpDisasmToModuleEntry(m))
        _modulesContextMenu.Items.Add("BP on entry point", Nothing,
            Sub(s, ev) BreakpointOnModuleEntry(m))
        _modulesContextMenu.Items.Add(New ToolStripSeparator())
        _modulesContextMenu.Items.Add("Open containing folder", Nothing,
            Sub(s, ev) OpenModuleContainingFolder(m))
    End Sub

    ' Parses the module's PE on demand to find AddressOfEntryPoint (RVA),
    ' adds it to the loaded base, and jumps the disasm pane there.  Lazy
    ' rather than done up-front so RefreshModulesPane stays cheap on process
    ' with 200+ DLLs — most rows never get clicked.
    Private Sub JumpDisasmToModuleEntry(m As DebugSession.LoadedModuleInfo)
        Dim ep = ResolveModuleEntryPointVa(m)
        If ep = 0UL Then
            AppendLog($"[Modules] no entry point for {m.ShortName}")
            Return
        End If
        If _lastSnap Is Nothing OrElse _lastSnap.Registers Is Nothing Then
            AppendLog("[Modules] no register snapshot — attach and stop first")
            Return
        End If
        AppendLog($"[Modules] jump to {m.ShortName} entry @ 0x{ep:X}")
        RefreshDisasm(_lastSnap, ep)
    End Sub

    Private Sub BreakpointOnModuleEntry(m As DebugSession.LoadedModuleInfo)
        Dim ep = ResolveModuleEntryPointVa(m)
        If ep = 0UL Then
            AppendLog($"[Modules] no entry point for {m.ShortName}")
            Return
        End If
        Dim bpMgr = _session.Breakpoints
        If bpMgr Is Nothing Then Return
        Dim setErr = bpMgr.Set(New IntPtr(CLng(ep)), $"{m.ShortName}!entry")
        If setErr <> "" Then
            AppendLog($"[Modules] BP set failed: {setErr}")
            Return
        End If
        AppendLog($"[Modules] BP at {m.ShortName}!entry (0x{ep:X})")
        RefreshBreakpointsPane()
    End Sub

    Private Function ResolveModuleEntryPointVa(m As DebugSession.LoadedModuleInfo) As ULong
        Try
            If String.IsNullOrEmpty(m.FullPath) OrElse Not IO.File.Exists(m.FullPath) Then Return 0UL
            Dim pe = PeInspector.ParsePe(m.FullPath)
            If pe Is Nothing OrElse Not pe.IsValidPe Then Return 0UL
            Dim epRva As UInteger = pe.OptionalHeader.AddressOfEntryPoint
            If epRva = 0UI Then Return 0UL
            Return CULng(m.BaseAddress.ToInt64() + CLng(epRva))
        Catch ex As Exception
            AppendLog($"[Modules] entry-point parse failed for {m.ShortName}: {ex.Message}")
            Return 0UL
        End Try
    End Function

    Private Sub OpenModuleContainingFolder(m As DebugSession.LoadedModuleInfo)
        Try
            If String.IsNullOrEmpty(m.FullPath) Then Return
            Diagnostics.Process.Start(New Diagnostics.ProcessStartInfo() With {
                .FileName = "explorer.exe",
                .Arguments = $"/select,""{m.FullPath}"""
            })
        Catch ex As Exception
            AppendLog($"[Modules] open-folder failed: {ex.Message}")
        End Try
    End Sub

    Private Sub TryClipboardSetText(s As String)
        Try
            If Not String.IsNullOrEmpty(s) Then Clipboard.SetText(s)
        Catch
        End Try
    End Sub

    Private Sub DgvDisasm_MouseDown(sender As Object, e As MouseEventArgs)
        If e.Button <> MouseButtons.Right Then Return
        ' Map screen y → document position → line.  Scintilla exposes
        ' CharPositionFromPoint (0-indexed), and LineFromPosition takes
        ' the returned position; put the caret at the start of that line
        ' so ToggleBreakpointOnCurrentRow reads the address off it.
        Try
            Dim pos = DgvDisasm.CharPositionFromPoint(e.X, e.Y)
            If pos < 0 Then Return
            Dim lineIdx = DgvDisasm.LineFromPosition(pos)
            If lineIdx < 0 OrElse lineIdx >= DgvDisasm.Lines.Count Then Return
            DgvDisasm.GotoPosition(DgvDisasm.Lines(lineIdx).Position)
        Catch
        End Try
    End Sub

    Private Sub DgvDisasm_KeyDown(sender As Object, e As KeyEventArgs)
        ' PageDown extends the buffer by 32 more instructions.  Down/End at
        ' the last row do the same — matches how most disassembler UIs let
        ' you keep pressing Down until you reach what you want.  Do NOT
        ' handle backward scroll; heuristic reverse decoders on x86 are
        ' unreliable enough that offering it would just mislead.
        Dim lastLine As Integer = Math.Max(0, DgvDisasm.Lines.Count - 1)
        Dim atLastRow As Boolean = DgvDisasm.CurrentLine >= lastLine
        If e.KeyCode = Keys.PageDown OrElse
           (atLastRow AndAlso (e.KeyCode = Keys.Down OrElse e.KeyCode = Keys.End)) Then
            ExtendDisasm(32)
            e.Handled = True
            Return
        End If

        ' Home / Ctrl+Home → jump back to the current RIP row.  Useful after
        ' PageDown'ing forward through a function and wanting to snap back
        ' to where execution actually is.
        If e.KeyCode = Keys.Home Then
            ScrollDisasmToRip()
            e.Handled = True
        End If
    End Sub

    Private Sub ToggleBreakpointOnCurrentRow(sender As Object, e As EventArgs)
        Dim bpMgr = _session.Breakpoints
        If bpMgr Is Nothing Then Return
        Dim lineIdx = DgvDisasm.CurrentLine
        If lineIdx < 0 OrElse lineIdx >= _disasmLineVA.Count Then Return
        Dim va As Long = _disasmLineVA(lineIdx)
        If va = 0 Then Return

        Dim addr As New IntPtr(va)
        If bpMgr.IsBreakpointAt(addr) Then
            Dim err = bpMgr.Clear(addr)
            AppendLog($"[BP] Cleared 0x{va:X}" & If(err = "", "", $" — {err}"))
        Else
            Dim err = bpMgr.Set(addr, "user")
            AppendLog($"[BP] Set 0x{va:X}" & If(err = "", "", $" — {err}"))
        End If
        RefreshBreakpointsPane()
        If _lastSnap IsNot Nothing AndAlso BtnContinue.Enabled Then RefreshDisasm(_lastSnap)
    End Sub

    ' ── Session event marshaling ──────────────────────────────────────────────

    Private Sub OnSessionEventLogged(msg As String)
        If Me.IsDisposed Then Return
        If InvokeRequired Then
            Try : BeginInvoke(Sub() OnSessionEventLogged(msg)) : Catch : End Try
            Return
        End If
        ' During a trace we suppress the per-step "[EXCEPTION] 0x4000001E …
        ' first-chance" spam.  Every trap-flag single-step raises one, and
        ' at ~2 log lines per instruction the log becomes 6000+ rows for a
        ' 2000-instruction trace.  The trace's own summary and any real
        ' second-chance exception still gets through because the filter is
        ' scoped to the specific first-chance single-step signature.
        If _traceActive AndAlso IsTraceStepNoise(msg) Then Return
        AppendLog(msg)
    End Sub

    Private Shared Function IsTraceStepNoise(msg As String) As Boolean
        If String.IsNullOrEmpty(msg) Then Return False
        ' STATUS_SINGLE_STEP (x64) = 0x80000004; STATUS_WX86_SINGLE_STEP (WoW64)
        ' = 0x4000001E.  Both are our trap-flag fire; either is trace noise.
        Return msg.Contains("[EXCEPTION]") AndAlso
               (msg.Contains("0x4000001E") OrElse msg.Contains("0x80000004") OrElse
                msg.Contains("EXCEPTION_SINGLE_STEP"))
    End Function

    Private Sub OnSessionStateChanged(state As DebugSession.SessionState,
                                       snap As DebugSession.StopSnapshot,
                                       msg As String)
        If Me.IsDisposed Then Return
        If InvokeRequired Then
            Try : BeginInvoke(Sub() OnSessionStateChanged(state, snap, msg)) : Catch : End Try
            Return
        End If

        ' Status is surfaced via the log line below — no separate status
        ' label; the log is where users are already looking.  During a
        ' trace the Running/Stopped churn happens once per instruction and
        ' overwhelms the log; skip logging those transitions while the
        ' trace loop is driving them.
        Dim isTraceStepTransition As Boolean =
            _traceActive AndAlso
            (state = DebugSession.SessionState.Running OrElse
             state = DebugSession.SessionState.Stopped)
        If Not isTraceStepTransition Then
            AppendLog($"— {state}: {msg}")
        End If

        ' Launch mode: PID (and consequently bitness) aren't known until
        ' CreateProcess returns inside the session's loop.  As soon as the
        ' session reports a live PID, snapshot both and update the title.
        If _pid = 0UI AndAlso _session.Pid <> 0UI Then
            _pid = _session.Pid
            Try
                _bitness = If(XExeAndXDll.IsRemoteProcess32Bit(CInt(_pid)), 32, 64)
            Catch
                _bitness = 64
            End Try
            Me.Text = $"Debugger — PID {_pid}"
        End If

        Select Case state
            Case DebugSession.SessionState.Running
                BtnBreak.Enabled = True
                BtnContinue.Enabled = False
                BtnStep.Enabled = False
                BtnStepOver.Enabled = False
                BtnStepOut.Enabled = False
                BtnDetach.Enabled = True
                BtnSetBp.Enabled = True
                BtnUnpacker.Enabled = True
                BtnMemSearch.Enabled = True
                SetPanesStale(True)

            Case DebugSession.SessionState.Stopped
                BtnBreak.Enabled = False
                BtnContinue.Enabled = True
                BtnStep.Enabled = True
                BtnStepOver.Enabled = True
                BtnStepOut.Enabled = True
                BtnDetach.Enabled = True
                BtnSetBp.Enabled = True
                BtnUnpacker.Enabled = True
                BtnMemSearch.Enabled = True
                SetPanesStale(False)
                _lastSnap = snap

                ' Trace mode short-circuits the full refresh cascade so the
                ' single-step loop doesn't repaint threads/modules/etc. on
                ' every instruction.  When the trace ends (stop-addr hit,
                ' cap reached, or user cancel), HandleTraceStop renders
                ' results and returns False, letting normal refresh resume.
                If _traceActive AndAlso HandleTraceStop(snap) Then Return

                RefreshSnapshotPanes(snap)
                ' One-shot BPs (step-over) self-clear on hit; make sure the
                ' pane reflects that without waiting for the next user action.
                RefreshBreakpointsPane()
                RefreshModulesPane()

            Case DebugSession.SessionState.Detached,
                 DebugSession.SessionState.ExitedByTarget,
                 DebugSession.SessionState.AttachFailed
                BtnBreak.Enabled = False
                BtnContinue.Enabled = False
                BtnStep.Enabled = False
                BtnStepOver.Enabled = False
                BtnStepOut.Enabled = False
                BtnDetach.Enabled = False
                BtnSetBp.Enabled = False
                BtnUnpacker.Enabled = False
                BtnMemSearch.Enabled = False
                ' Wipe the last-stop content so it isn't presented as
                ' current state.  The DGV row highlight can still move on
                ' click (it's just row selection), but the register /
                ' stack / disasm / call-stack panes get a plain "session
                ' ended" note so nothing stale is visible.
                ClearPanesForEndedSession()

            Case DebugSession.SessionState.Attaching
                ' Buttons remain disabled until we hit Running/Stopped.
        End Select
    End Sub

    Private Sub AppendLog(msg As String)
        ' Prefix every line with a wall-clock timestamp so the user can see
        ' where time is spent — the initial LOAD_DLL / CREATE_THREAD flurry
        ' on attach is dozens of events per second and it's not obvious
        ' otherwise whether a delay is DbgHelp, PDB download, or just the
        ' loader unspooling a large process.  Scintilla scales past the
        ' point where TextBox starts choking on repaint of long buffers.
        CodeEditor.AppendLog(TxtLog, $"[{DateTime.Now:HH:mm:ss.fff}] {msg}{Environment.NewLine}")
    End Sub

    Private Sub RefreshSnapshotPanes(snap As DebugSession.StopSnapshot)
        If snap Is Nothing Then Return

        ' Default focus to the thread the exception fired on.
        _focusTid = snap.Tid

        RefillThreadsPane(snap.Tid, snap.ExceptionCode, snap.ExceptionAddress)
        RefreshFocusThreadPanes()
    End Sub

    ' Enumerates every TID in the target and shows a row per thread.  We
    ' populate Current RIP ONLY for the exception thread here — that's a
    ' fast single-thread lookup.  Every other row is displayed with a
    ' placeholder RIP and its context is fetched lazily when the user
    ' clicks that row.  Fetching all 250+ threads' registers on every stop
    ' was doing >1000 syscalls per stop and — worse — churning
    ' Suspend/Resume across the entire process, which stresses shell
    ' dialogs and other multi-thread UIs enough to hang them.  Lazy is
    ' both faster AND less intrusive.
    Private Sub RefillThreadsPane(exceptionTid As UInteger, exceptionCode As UInteger, exceptionAddr As IntPtr)
        _threadsFilling = True
        Try
            DgvThreads.Rows.Clear()
            Dim tids = XExeAndXDll.ListThreadIds(CInt(_pid))
            Dim focusRow As Integer = -1
            For Each tid In tids
                Dim ripStr As String = "(click to inspect)"
                Dim reason As String = ""
                If tid = exceptionTid Then
                    Dim regs = XExeAndXDll.GetThreadRegisters(tid, CInt(_pid), Nothing)
                    If regs IsNot Nothing AndAlso regs.Success Then
                        If regs.Rip = 0UL Then
                            ripStr = "(no context)"
                        Else
                            ripStr = _session.FormatAddress(New IntPtr(CLng(regs.Rip)))
                        End If
                    Else
                        ripStr = "(unreadable)"
                    End If
                    reason = $"[EXC] 0x{exceptionCode:X8} @ {_session.FormatAddress(exceptionAddr)}"
                End If
                ' kernel32!GetThreadDescription (Win10 1607+).  Silently returns
                ' "" for unnamed threads or older OSes so the column just sits
                ' empty rather than logging noise for every worker thread.
                Dim name As String = ""
                Try
                    name = ThreadContextFeatures.GetDescription(tid)
                Catch
                End Try
                Dim rowIdx = DgvThreads.Rows.Add(tid.ToString(), name, ripStr, reason)
                If tid = exceptionTid Then
                    focusRow = rowIdx
                    ' Tint the exception thread's row so the eye lands on it
                    ' without hunting through hundreds of rows.
                    DgvThreads.Rows(rowIdx).DefaultCellStyle.BackColor = Drawing.Color.FromArgb(70, 55, 30)
                    DgvThreads.Rows(rowIdx).DefaultCellStyle.ForeColor = Drawing.Color.FromArgb(255, 235, 180)
                End If
            Next
            If focusRow >= 0 Then
                DgvThreads.ClearSelection()
                DgvThreads.Rows(focusRow).Selected = True
                DgvThreads.CurrentCell = DgvThreads.Rows(focusRow).Cells(0)
            End If
        Finally
            _threadsFilling = False
        End Try

        ' Background backfill of every non-exception thread's RIP so the
        ' user sees actual values instead of "(click to inspect)".  Runs
        ' after the DGV is already visible so the stop feels instant, and
        ' is cancelled the moment the next stop begins refilling — no
        ' racing an old fetch against a new set of rows.  Threads are
        ' already suspended by the debug loop during a stop, so the
        ' nested SuspendThread inside GetThreadRegisters is a no-op cost.
        _threadRipCts?.Cancel()
        _threadRipCts?.Dispose()
        Dim cts As New Threading.CancellationTokenSource()
        _threadRipCts = cts
        Dim ct = cts.Token
        Dim pid = _pid
        Task.Run(Sub() BackfillThreadRipsAsync(pid, exceptionTid, ct))
    End Sub

    Private Sub BackfillThreadRipsAsync(pid As UInteger, skipTid As UInteger, ct As Threading.CancellationToken)
        Try
            Dim tids = XExeAndXDll.ListThreadIds(CInt(pid))
            For Each tid In tids
                If ct.IsCancellationRequested Then Return
                If tid = skipTid Then Continue For
                Dim regs = XExeAndXDll.GetThreadRegisters(tid, CInt(pid), Nothing)
                If ct.IsCancellationRequested Then Return
                Dim ripDisplay As String
                If regs IsNot Nothing AndAlso regs.Success Then
                    If regs.Rip = 0UL Then
                        ' Success but zero PC — thread caught pre-init or in a
                        ' state where Get/Wow64Get returned no useful context.
                        ' Better UX than "0x0", which reads like a real value.
                        ripDisplay = "(no context)"
                    Else
                        ' BitConverter reinterpret matches the pattern used in
                        ' WalkThreadStack — a ULong with the high bit set would
                        ' throw from CLng, and while user-mode RIPs shouldn't
                        ' reach there, dead / exiting threads occasionally
                        ' report garbage register state.
                        Dim ripLong As Long = BitConverter.ToInt64(BitConverter.GetBytes(regs.Rip), 0)
                        ripDisplay = _session.FormatAddress(New IntPtr(ripLong))
                    End If
                ElseIf regs IsNot Nothing AndAlso regs.ErrorMessage IsNot Nothing AndAlso
                       regs.ErrorMessage.Contains("err 87") Then
                    ripDisplay = "(exited)"
                Else
                    ripDisplay = "(unreadable)"
                End If
                Dim capturedTid = tid
                Dim capturedRip = ripDisplay
                Try
                    BeginInvoke(Sub() UpdateThreadRipRow(capturedTid, capturedRip, ct))
                Catch
                    ' Form disposed mid-fetch.  Nothing to do.
                    Return
                End Try
            Next
        Catch
            ' Any unexpected fault is best-effort — the placeholders remain
            ' and the user can still click a row to fetch on demand.
        End Try
    End Sub

    Private Sub UpdateThreadRipRow(tid As UInteger, ripDisplay As String, ct As Threading.CancellationToken)
        If Me.IsDisposed OrElse ct.IsCancellationRequested Then Return
        For Each row As DataGridViewRow In DgvThreads.Rows
            Dim rowTid As UInteger
            If UInteger.TryParse(row.Cells(0).Value?.ToString(), rowTid) AndAlso rowTid = tid Then
                ' Don't clobber the exception-row highlight already set.
                ' Column 2 is the RIP column (0=TID, 1=Name, 2=RIP).
                If Object.Equals(row.Cells(2).Value, "(click to inspect)") Then
                    row.Cells(2).Value = ripDisplay
                End If
                Exit For
            End If
        Next
    End Sub

    ' Blank the per-thread inspection panes and post a plain "session
    ' ended" note.  Called both when we first transition into a terminal
    ' state and when the user clicks a different thread row afterward —
    ' otherwise the panes stay frozen on the last successful refresh's
    ' content (e.g. "TID 22500 — thread has exited") regardless of which
    ' row the user selects.
    Private Sub ClearPanesForEndedSession()
        Dim label As String
        Select Case _session.State
            Case DebugSession.SessionState.Detached
                label = "Debug session detached — thread state no longer available."
            Case DebugSession.SessionState.ExitedByTarget
                label = "Target process exited — no threads to inspect."
            Case DebugSession.SessionState.AttachFailed
                label = "Attach failed — no debug session established."
            Case Else
                label = "Debug session ended."
        End Select
        TxtRegs.Text = label & Environment.NewLine & "Attach again to inspect threads."
        TxtStack.Text = ""
        ClearDisasmPane()
        ResetOnSessionEnded()
    End Sub

    ' Central "the session ended, wipe everything that was tied to it" reset.
    ' Called from ClearPanesForEndedSession on every Detached / ExitedByTarget /
    ' AttachFailed transition.  Keeps the log intact (it's the analyst's
    ' history of the session) but drops every piece of state that would
    ' otherwise be interpreted as still-live on a re-attach or otherwise
    ' misleadingly persist stale rows in the tabbed info panes.
    Private Sub ResetOnSessionEnded()
        ' Kill any in-flight thread-RIP backfill so it doesn't race the
        ' cleared DGV with rows for a defunct process.
        Try
            _threadRipCts?.Cancel()
        Catch
        End Try
        _threadRipCts = Nothing

        ' Trace: force-end if a trace was mid-run, re-enable input controls.
        ' Doing this before we drop _lastSnap so EndTrace's symbol-resolve
        ' loop still has something to render against.
        If _traceActive Then
            Try : EndTrace("session ended") : Catch : End Try
        End If
        If DgvTrace IsNot Nothing Then DgvTrace.Rows.Clear()
        If _chkTraceStepOver IsNot Nothing Then _chkTraceStepOver.Enabled = True
        If _btnTraceStart IsNot Nothing Then _btnTraceStart.Enabled = False
        If _btnTraceCancel IsNot Nothing Then _btnTraceCancel.Enabled = False
        If _lblTraceStatus IsNot Nothing Then _lblTraceStatus.Text = "Idle — attach a target to trace."

        ' Nav history is only meaningful within a session (VAs may have
        ' moved due to ASLR by the next attach).  Clear both stacks so
        ' Alt+Left doesn't try to jump the disasm to a defunct address.
        _navBack.Clear()
        _navForward.Clear()
        _currentDisasmVa = 0UL

        ' Info tabs: drop every row.  Threads/BPs/Modules all describe live
        ' target state; a blank pane after detach is more honest than a
        ' frozen snapshot from the previous run.  Call Stack was already
        ' cleared by the caller pattern, but re-clear here to keep this
        ' function the single source of truth on reset.
        If DgvThreads IsNot Nothing Then
            _threadsFilling = True
            Try : DgvThreads.Rows.Clear() : Finally : _threadsFilling = False : End Try
        End If
        If DgvBreakpoints IsNot Nothing Then DgvBreakpoints.Rows.Clear()
        If DgvModules IsNot Nothing Then DgvModules.Rows.Clear()
        If DgvCallStack IsNot Nothing Then
            _stackFilling = True
            Try : DgvCallStack.Rows.Clear() : Finally : _stackFilling = False : End Try
        End If

        ' Snapshots and per-target caches.  _peCache holds parsed PE
        ' images from the previous target — a re-attach to a different
        ' EXE would re-populate on demand anyway, and clearing frees
        ' potentially tens of MB of parse state.
        _lastSnap = Nothing
        _focusTid = 0UI
        _peCache.Clear()

        ' Modeless memory-search dialog holds the dead PID and would fail
        ' on its next OpenProcess.  Close it so the user re-opens fresh
        ' against the next target (or none).
        If _memSearch IsNot Nothing AndAlso Not _memSearch.IsDisposed Then
            Try : _memSearch.Close() : Catch : End Try
        End If
        _memSearch = Nothing
    End Sub

    Private Sub DgvThreads_SelectionChanged(sender As Object, e As EventArgs)
        If _threadsFilling Then Return
        If DgvThreads.CurrentRow Is Nothing Then Return
        Dim tidStr = DgvThreads.CurrentRow.Cells(0).Value?.ToString()
        Dim tid As UInteger
        If Not UInteger.TryParse(tidStr, tid) Then Return
        If tid = _focusTid Then Return
        _focusTid = tid
        RefreshFocusThreadPanes()
    End Sub

    ' Re-reads the currently-focused thread's registers and rebuilds the
    ' register / stack / disassembly panes from that.  Called on every stop
    ' (from RefreshSnapshotPanes) and every threads-pane click.  Also used
    ' by the exception thread on stop — the snapshot's Registers are just
    ' the seed, we always re-read here so the "focus thread" path is the
    ' single source of truth for what those three panes display.
    Private Sub RefreshFocusThreadPanes()
        ' Ignore clicks while the target is running.  The enumeration is
        ' from the previous stop, so any specific TID we look up here has
        ' likely died in the meantime (nvwgf2umx / thread-pool workers exit
        ' aggressively).  The user should Break or wait for the next stop
        ' before inspecting a specific thread.
        ' Don't touch the panes while the target is running — the dimmed
        ' "stale" snapshot from the previous stop stays visible, which is
        ' more useful than replacing it with a nag and blanking everything.
        ' The click is effectively a no-op until we're stopped again.
        ' EXCEPT for terminal states (Detached / target exited): those need
        ' the panes actively cleared, otherwise every click on a different
        ' row still shows the last successful refresh's TID and message —
        ' which looks like the click did nothing, since the highlight
        ' moves but the panes are frozen on an unrelated thread.
        If Not BtnContinue.Enabled Then
            Select Case _session.State
                Case DebugSession.SessionState.Detached,
                     DebugSession.SessionState.ExitedByTarget,
                     DebugSession.SessionState.AttachFailed
                    ClearPanesForEndedSession()
            End Select
            Return
        End If

        Dim r = XExeAndXDll.GetThreadRegisters(_focusTid, CInt(_pid), Nothing)

        ' Update the corresponding threads-pane row's RIP column now that we
        ' have a real value — so a row the user has clicked stops showing
        ' "(click to inspect)" and shows the real module+offset instead.
        ' Dead threads (err 87) get flagged in the RIP column so the user can
        ' see at a glance which rows won't respond to clicks anymore.
        Dim threadIsDead As Boolean = r IsNot Nothing AndAlso Not r.Success AndAlso
                                       r.ErrorMessage IsNot Nothing AndAlso
                                       r.ErrorMessage.Contains("err 87")
        For Each row As DataGridViewRow In DgvThreads.Rows
            Dim rowTid As UInteger
            If UInteger.TryParse(row.Cells(0).Value?.ToString(), rowTid) AndAlso rowTid = _focusTid Then
                ' Column 2 is the RIP column (0=TID, 1=Name, 2=RIP).
                If r IsNot Nothing AndAlso r.Success Then
                    If r.Rip = 0UL Then
                        row.Cells(2).Value = "(no context)"
                    Else
                        row.Cells(2).Value = _session.FormatAddress(New IntPtr(CLng(r.Rip)))
                    End If
                ElseIf threadIsDead Then
                    row.Cells(2).Value = "(exited)"
                Else
                    row.Cells(2).Value = "(unreadable)"
                End If
                Exit For
            End If
        Next

        Dim sb As New StringBuilder()
        If r Is Nothing OrElse Not r.Success Then
            If threadIsDead Then
                sb.AppendLine($"TID {_focusTid} — thread has exited since the last stop.")
                sb.AppendLine("Continue to the next stop for a fresh thread list.")
            Else
                sb.AppendLine($"GetThreadRegisters(TID {_focusTid}) failed: {If(r Is Nothing, "(no result)", r.ErrorMessage)}")
            End If
            TxtRegs.Text = sb.ToString()
            TxtStack.Text = ""
            ClearDisasmPane()
            Return
        End If

        sb.AppendLine($"TID {_focusTid}")
        sb.AppendLine()
        sb.AppendLine($"  RIP = 0x{r.Rip:X16}    RSP = 0x{r.Rsp:X16}")
        sb.AppendLine($"  RAX = 0x{r.Rax:X16}    RBX = 0x{r.Rbx:X16}")
        sb.AppendLine($"  RCX = 0x{r.Rcx:X16}    RDX = 0x{r.Rdx:X16}")
        sb.AppendLine($"  RBP = 0x{r.Rbp:X16}    RSI = 0x{r.Rsi:X16}")
        sb.AppendLine($"  RDI = 0x{r.Rdi:X16}    EFL = 0x{r.EFlags:X8}")
        sb.AppendLine($"  R8  = 0x{r.R8:X16}    R9  = 0x{r.R9:X16}")
        sb.AppendLine($"  R10 = 0x{r.R10:X16}    R11 = 0x{r.R11:X16}")
        sb.AppendLine($"  R12 = 0x{r.R12:X16}    R13 = 0x{r.R13:X16}")
        sb.AppendLine($"  R14 = 0x{r.R14:X16}    R15 = 0x{r.R15:X16}")
        sb.AppendLine()
        ' Segment selectors.  On x64 FS/GS are the interesting ones — GS
        ' points to the TEB in x64 processes, FS points to the TEB in
        ' WoW64/x86 threads.  DS/ES/SS are almost always the same flat
        ' selector but shown for completeness (and stand out immediately
        ' when they aren't — a red flag for exotic segment tricks).
        sb.AppendLine($"  CS = 0x{r.SegCs:X4}   DS = 0x{r.SegDs:X4}   ES = 0x{r.SegEs:X4}")
        sb.AppendLine($"  FS = 0x{r.SegFs:X4}   GS = 0x{r.SegGs:X4}   SS = 0x{r.SegSs:X4}")
        sb.AppendLine()
        ' Debug registers.  DR0-DR3 = hardware BP addresses (matches the
        ' HW Breakpoint manager's slot table); DR6 = last-hit status (bits
        ' 0..3 = which DR fired); DR7 = enable/type/length bitfield.
        ' Non-zero DR0-DR3 confirms a HW BP is actually armed in the CPU
        ' for the focus thread — useful when a HW BP isn't firing and you
        ' need to check whether the slot was ever installed.
        sb.AppendLine($"  DR0 = 0x{r.Dr0:X16}    DR1 = 0x{r.Dr1:X16}")
        sb.AppendLine($"  DR2 = 0x{r.Dr2:X16}    DR3 = 0x{r.Dr3:X16}")
        sb.AppendLine($"  DR6 = 0x{r.Dr6:X16}    DR7 = 0x{r.Dr7:X16}")
        TxtRegs.Text = sb.ToString()

        TxtStack.Text = BuildStackDump(New DebugSession.StopSnapshot() With {.Registers = r})
        RefreshCallStack()
        RefreshDisasm(New DebugSession.StopSnapshot() With {.Registers = r})
    End Sub

    ' Rebuild the Call Stack tab from _focusTid using the DebugSession's
    ' persistent DbgHelp handle.  Works for both native x64 and WoW64
    ' targets — the session's WalkThreadStack detects arch from the target's
    ' PEB and drives StackWalk64 with the matching machine type + context.
    Private Sub RefreshCallStack()
        If DgvCallStack Is Nothing Then Return
        _stackFilling = True
        Try
            DgvCallStack.Rows.Clear()

            If _focusTid = 0UI Then Return

            ' Bounded dbghelp-lock wait: a full stack walk inside dbghelp
            ' can block for 20+ seconds if the prewarm thread is parsing a
            ' fat PDB (combase etc.).  Give up after 500ms — a legit walk
            ' even on a deep 60-frame stack with warm symbols finishes
            ' inside that — and show the same "(no frames)" placeholder
            ' we show for an exited thread.  The user can click the row
            ' again after prewarm completes.
            Dim frames = _session.WalkThreadStack(_focusTid,
                                                   lockTimeoutMs:=500)
            If frames Is Nothing OrElse frames.Count = 0 Then
                DgvCallStack.Rows.Add("", "", "(no frames — thread exited, symbols unavailable, or still loading)", "")
                Return
            End If

            For Each f In frames
                Dim pcText = $"0x{f.AddrPc:X16}"
                Dim symText As String
                If Not String.IsNullOrEmpty(f.SymbolName) Then
                    Dim modPart = If(String.IsNullOrEmpty(f.ModuleShortName), "", f.ModuleShortName & "!")
                    symText = If(f.SymbolDisplacement = 0UL,
                                 $"{modPart}{f.SymbolName}",
                                 $"{modPart}{f.SymbolName}+0x{f.SymbolDisplacement:X}")
                ElseIf Not String.IsNullOrEmpty(f.ModuleShortName) AndAlso f.ModuleBase <> 0UL Then
                    ' No public symbol but we know which module — show module+offset
                    ' so unknown frames still tell the reader what code is running.
                    symText = $"{f.ModuleShortName}+0x{(f.AddrPc - f.ModuleBase):X}"
                Else
                    symText = "?"
                End If
                Dim srcText As String = ""
                If Not String.IsNullOrEmpty(f.FileName) Then
                    srcText = $"{IO.Path.GetFileName(f.FileName)}:{f.LineNumber}"
                End If
                Dim rowIdx = DgvCallStack.Rows.Add(f.FrameIndex.ToString(), pcText, symText, srcText)
                ' Stash the frame so the SelectionChanged handler can jump the
                ' disasm pane to AddrPc without re-parsing the PC cell text.
                DgvCallStack.Rows(rowIdx).Tag = f
            Next
        Finally
            _stackFilling = False
        End Try
    End Sub

    ' Clicking a call-stack row jumps the Disassembly pane to that frame's
    ' PC so the user can inspect the code at each caller in the chain.
    ' Registers and stack-dump panes stay pointed at the focus thread's live
    ' context — we don't attempt per-frame register unwind, only PC-driven
    ' disassembly, which is the useful bit and the standard debugger UX.
    Private Sub DgvCallStack_SelectionChanged(sender As Object, e As EventArgs)
        If _stackFilling Then Return
        If DgvCallStack Is Nothing OrElse DgvCallStack.CurrentRow Is Nothing Then Return
        ' Only act while stopped — same rationale as DgvThreads_SelectionChanged:
        ' the frame list is from the previous stop, so a target that's running
        ' again could have moved on and the disasm would be lying.
        If Not BtnContinue.Enabled Then Return
        Dim f = TryCast(DgvCallStack.CurrentRow.Tag, SymbolResolver.StackFrameInfo)
        If f Is Nothing OrElse f.AddrPc = 0UL Then Return

        Dim r = XExeAndXDll.GetThreadRegisters(_focusTid, CInt(_pid), Nothing)
        If r Is Nothing OrElse Not r.Success Then Return
        RefreshDisasm(New DebugSession.StopSnapshot() With {.Registers = r}, f.AddrPc)
    End Sub

    ' Toggles the register/stack/disasm panes into a dimmed "stale — target
    ' is running, this is history" state so the user isn't misled by a
    ' snapshot that looks live but hasn't refreshed since the last stop.
    Private Sub SetPanesStale(stale As Boolean)
        Dim fg = If(stale, _fgStale, _fgActive)
        TxtRegs.ForeColor = fg
        TxtStack.ForeColor = fg
        DgvThreads.DefaultCellStyle.ForeColor = fg
        If DgvCallStack IsNot Nothing Then DgvCallStack.DefaultCellStyle.ForeColor = fg
        ' Disasm pane is Scintilla, so no DefaultCellStyle to swap.
        ' Instead paint / clear a TextFore indicator over the whole
        ' document — that overrides the asm-lexer foreground for as
        ' long as it's applied.  _disasmStale is tracked so future
        ' RefreshDisasm/ExtendDisasm calls can re-apply after the
        ' SetText/AppendLog that drops indicator state.
        _disasmStale = stale
        ApplyDisasmStaleIndicator()
        DgvThreads.Invalidate()
        If DgvCallStack IsNot Nothing Then DgvCallStack.Invalidate()
    End Sub

    ' (Re-)applies or clears the stale-foreground indicator based on
    ' the current _disasmStale flag.  Safe to call any time the disasm
    ' document changes.
    Private Sub ApplyDisasmStaleIndicator()
        If DgvDisasm Is Nothing Then Return
        DgvDisasm.IndicatorCurrent = StaleIndicator
        If DgvDisasm.TextLength > 0 Then
            DgvDisasm.IndicatorClearRange(0, DgvDisasm.TextLength)
            If _disasmStale Then
                DgvDisasm.IndicatorFillRange(0, DgvDisasm.TextLength)
            End If
        End If
    End Sub

    ' Empties the disasm pane and drops the parallel VA list.  Wraps
    ' the ReadOnly toggle Scintilla needs before ClearAll.
    Private Sub ClearDisasmPane()
        If DgvDisasm Is Nothing Then Return
        CodeEditor.ClearLog(DgvDisasm)
        _disasmLineVA.Clear()
    End Sub

    ' Overlays the pre-BP original bytes back into a buffer just read
    ' from remote memory, so the disassembler sees the target's real
    ' instruction stream instead of the 0xCC we injected.  Without
    ' this, every BP address decodes as `int3` and the following
    ' instructions cascade into garbage until the decoder re-syncs
    ' on a valid boundary — a classic software-breakpoint artefact
    ' every serious debugger papers over the same way.
    '
    ' Purely a display-side patch: the buffer is a temp copy in our
    ' process, so the target still has 0xCC at the BP address and
    ' the BP still fires.  Only substitutes BPs whose address falls
    ' inside [startVA, startVA + buf.Length); anything outside is
    ' out of the current disasm window and doesn't matter.
    Private Sub ApplyBreakpointShadow(buf() As Byte, startVA As Long)
        If buf Is Nothing OrElse buf.Length = 0 Then Return
        Dim bpMgr = _session.Breakpoints
        If bpMgr Is Nothing Then Return
        Dim endVA As Long = startVA + buf.Length
        For Each bp In bpMgr.Breakpoints
            Dim bpVA As Long = bp.Address.ToInt64()
            If bpVA >= startVA AndAlso bpVA < endVA Then
                buf(CInt(bpVA - startVA)) = bp.OriginalByte
            End If
        Next
    End Sub

    ' pcOverride = 0 means "disassemble from the focus thread's live RIP"
    ' (the usual on-stop refresh path).  A non-zero value comes from
    ' DgvCallStack_SelectionChanged, Goto, module-entry jump, mem-search
    ' hit, or Alt+Left/Right nav — the "click a caller to see its code" UX.
    '
    ' When symbols resolve for `pc`, decode is anchored at the containing
    ' function's start VA instead of at `pc` itself.  That way the whole
    ' function above `pc` (prologue, prior instructions, register setup)
    ' is visible above the arrow — matching how other RE debuggers show
    ' code — while ExtendDisasm continues to append past the last decoded
    ' insn on PageDown.
    Private Const DisasmReadSize As Integer = 8192
    ' Step-page size for the live debugger view.  Bumped from 500 after
    ' feedback that long linear basic blocks (crypto rounds, big switch
    ' tables, inlined memcpy) were running past the first page.  1000
    ' decoded instructions still fits comfortably in DisasmReadSize at
    ' typical x86/x64 instruction density (~4 bytes each) and has no
    ' noticeable repaint cost on step events.
    Private Const DisasmMaxInstructions As Integer = 1000

    Private Sub RefreshDisasm(snap As DebugSession.StopSnapshot,
                                Optional pcOverride As ULong = 0UL,
                                Optional pushHistory As Boolean = True)
        ClearDisasmPane()
        Dim r = snap.Registers
        If r Is Nothing OrElse Not r.Success Then Return
        Dim hProc = _session.ProcessHandle
        If hProc = IntPtr.Zero Then Return

        Dim pc As ULong = If(pcOverride <> 0UL, pcOverride, r.Rip)

        ' Nav-history bookkeeping.  Only "goto"-style navigations (pcOverride
        ' set) contribute to history.  Live on-stop RIP refresh resets both
        ' stacks so history from a previous run isn't stale after Continue.
        If pcOverride = 0UL Then
            _navBack.Clear()
            _navForward.Clear()
            _currentDisasmVa = 0UL
        ElseIf pushHistory Then
            ' Push the CURRENT view onto back-stack so Alt+Left returns here.
            Dim leaving As ULong = If(_currentDisasmVa <> 0UL, _currentDisasmVa, r.Rip)
            If leaving <> pc Then _navBack.Push(leaving)
            _navForward.Clear()
            _currentDisasmVa = pc
        Else
            ' Nav in progress — _navBack/_navForward already adjusted by the
            ' caller; just track the new view position.
            _currentDisasmVa = pc
        End If

        ' Anchor: prefer the containing function's start so the pane shows
        ' code ABOVE the focus line (which is what most REs want when
        ' browsing).  Only used when the anchor sits within half the read
        ' window of pc; further away and we'd need to read too much just to
        ' reach pc.
        Dim anchor As ULong = _session.TryResolveContainingFunctionStart(New IntPtr(CLng(pc)))
        Dim readStart As ULong = pc
        If anchor <> 0UL AndAlso anchor <= pc AndAlso (pc - anchor) < CULng(DisasmReadSize \ 2) Then
            readStart = anchor
        End If

        ' Resolve the containing module + parsed PE once — the values are
        ' independent of readStart (they're driven by pc's module), so we
        ' don't need to redo them if the anchored decode misses pc and we
        ' fall back to decoding from pc itself.
        Dim modBase As IntPtr = IntPtr.Zero
        Dim modPath As String = Nothing
        Dim modPe As PeInspector.PeFileInfo = Nothing
        Dim baseOffset As Long = 0
        If _session.TryResolveModuleForAddress(New IntPtr(CLng(pc)), modBase, modPath) Then
            If Not _peCache.TryGetValue(modPath, modPe) Then
                Try
                    modPe = PeInspector.ParsePe(modPath)
                Catch
                    modPe = Nothing
                End Try
                _peCache(modPath) = modPe
            End If
            If modPe IsNot Nothing AndAlso modPe.IsValidPe Then
                baseOffset = modBase.ToInt64()
            Else
                modPe = Nothing   ' Parse failed or non-PE — fall back to raw disasm
            End If
        End If

        ' Anchored-first, then pc-fallback.  When pc lands on a byte that
        ' isn't an instruction boundary in the anchor's decode stream —
        ' common on jump-table entries, immediate operand bytes, string
        ' pool bytes that happen to match a pattern search, etc. — the
        ' focus scan below returns focusLine = -1 and the marker/scroll
        ' would fall back to line 0 (the anchor VA), which looks like the
        ' pane jumped to the wrong place.  In that case, redo the decode
        ' starting at pc: line 0 is then pc by construction.
        Dim ripBytes() As Byte = Nothing
        Dim instrs As List(Of PeInspector.DisassembledInstruction) = Nothing
        Dim bpMgr = _session.Breakpoints
        Dim bpLines As New List(Of Integer)()
        Dim focusLine As Integer = -1
        Dim sb As New StringBuilder()

        Dim didFallback As Boolean = False
        Do
            ' Fresh accumulators each pass (retry throws away anchored state).
            _disasmLineVA.Clear()
            bpLines.Clear()
            sb.Clear()
            focusLine = -1

            Dim readSize As Integer = DisasmReadSize
            ripBytes = XExeAndXDll.ReadRemoteBytes(hProc, New IntPtr(CLng(readStart)), readSize, Nothing)
            ' Anchor byte-read failed (module page not present at anchor,
            ' e.g. paged-out prologue) — fall through and retry from pc.
            If (ripBytes Is Nothing OrElse ripBytes.Length = 0) AndAlso readStart <> pc Then
                readStart = pc
                didFallback = True
                Continue Do
            End If
            If ripBytes Is Nothing OrElse ripBytes.Length = 0 Then
                CodeEditor.SetText(DgvDisasm, "(RIP unreadable)" & Environment.NewLine)
                _disasmLineVA.Add(0)
                ApplyDisasmStaleIndicator()
                Return
            End If
            ApplyBreakpointShadow(ripBytes, CLng(readStart))

            Dim decodeStartRva As ULong =
                If(modPe IsNot Nothing, CULng(CLng(readStart) - baseOffset), readStart)
            instrs = PeInspector.DisassembleBytes(
                code:=ripBytes,
                startRva:=decodeStartRva,
                bitness:=_bitness,
                fileOffset:=0,
                maxInstructions:=DisasmMaxInstructions,
                pe:=modPe)

            For Each ins In instrs
                Dim absVA As Long = CLng(ins.RVA) + baseOffset
                Dim addrText As String = If(_bitness = 64,
                    $"0x{absVA:X16}",
                    $"0x{absVA:X8}")
                Dim operandText As String = SymbolizeBranchOperand(ins, baseOffset)
                Dim lineIdx As Integer = _disasmLineVA.Count
                _disasmLineVA.Add(absVA)
                sb.AppendLine(FormatDisasmRow(addrText, ins.Bytes, ins.Mnemonic, operandText))
                If bpMgr IsNot Nothing AndAlso bpMgr.IsBreakpointAt(New IntPtr(absVA)) Then
                    bpLines.Add(lineIdx)
                End If
                If focusLine < 0 AndAlso CULng(absVA) = pc Then focusLine = lineIdx
            Next

            ' If pc was found (anchored decode aligned with it) or we
            ' already tried the pc-fallback, we're done.  Otherwise retry
            ' from pc so at least the target address is the top line.
            If focusLine >= 0 OrElse readStart = pc Then Exit Do
            readStart = pc
            didFallback = True
        Loop

        ' Remember what module/PE we decoded against and where the next
        ' unread byte is, so ExtendDisasm can continue from here on PageDown.
        _disasmPe = modPe
        _disasmBaseOffset = baseOffset

        CodeEditor.SetText(DgvDisasm, sb.ToString())

        ' Symbol margin markers: red BP dot on any line whose VA has an
        ' active breakpoint, amber ShortArrow on the focus line (the true
        ' RIP or the goto target).  A row that is BOTH a BP hit and the
        ' focus row gets both marker sets; the RIP arrow reads as primary
        ' thanks to the gutter icon.
        For Each idx In bpLines
            DgvDisasm.Lines(idx).MarkerAdd(BpMarker)
            DgvDisasm.Lines(idx).MarkerAdd(BpBgMarker)
        Next
        If DgvDisasm.Lines.Count > 0 Then
            Dim markLine As Integer = If(focusLine >= 0, focusLine, 0)
            DgvDisasm.Lines(markLine).MarkerAdd(RipMarker)
            DgvDisasm.Lines(markLine).MarkerAdd(RipBgMarker)
            ' Center the focus line in the viewport when we anchored above
            ' it — otherwise the important instruction sits off-screen at
            ' the bottom of the window (a 500-insn buffer with RIP at line
            ' 30 means the user sees only lines 0..~40 by default).
            Try
                DgvDisasm.GotoPosition(DgvDisasm.Lines(markLine).Position)
                DgvDisasm.ScrollCaret()
            Catch
                DgvDisasm.GotoPosition(0)
            End Try
        End If

        ApplyDisasmStaleIndicator()

        _disasmNextVA = ComputeNextVA(instrs, pc)
    End Sub

    ' Column-aligned disasm line — matches the pixel-width feel of the
    ' old DGV column widths (160/200/90/700 → roughly 18/26/10 chars for
    ' address/bytes/mnemonic, remainder for operands).
    Private Shared Function FormatDisasmRow(addr As String, bytes As String,
                                             mnem As String, ops As String) As String
        Return $"{addr,-18}  {bytes,-26}  {mnem,-10}  {ops}"
    End Function

    ' Scrolls the disasm pane so line 0 (the current RIP) is visible again
    ' after the user has PageDown'd forward.  Bound to Home / Ctrl+Home.
    Private Sub ScrollDisasmToRip()
        If DgvDisasm.Lines.Count = 0 Then Return
        Try
            DgvDisasm.GotoPosition(0)
            DgvDisasm.ScrollCaret()
        Catch
        End Try
    End Sub

    ' Returns the absolute VA one byte past the last decoded instruction —
    ' the address ExtendDisasm should start reading from on PageDown. The
    ' decoded length comes straight off the DisassembledInstruction.Length
    ' field (populated by DisassembleBytes alongside .Bytes, so it's valid
    ' here even when a future caller skips materializing the hex string).
    Private Function ComputeNextVA(instrs As List(Of PeInspector.DisassembledInstruction),
                                     ripFallback As ULong) As Long
        If instrs Is Nothing OrElse instrs.Count = 0 Then Return CLng(ripFallback)
        Dim last = instrs(instrs.Count - 1)
        Dim lastRvaAbs As Long = CLng(last.RVA) + _disasmBaseOffset
        Dim insLen As Integer = CInt(last.Length)
        If insLen <= 0 Then insLen = 1
        Return lastRvaAbs + insLen
    End Function

    ' Reads N more instructions of remote memory past _disasmNextVA and
    ' appends them to the disasm grid without clearing what's already
    ' there.  Forward-only by design — reliably decoding backward from an
    ' arbitrary x86 address is a hard problem (variable-length encoding,
    ' padding, jump tables), and heuristic reverse decoders get it wrong
    ' often enough that not offering it is more honest.
    Private Sub ExtendDisasm(instructionCount As Integer)
        If Not BtnContinue.Enabled Then Return   ' only extend while stopped
        Dim hProc = _session.ProcessHandle
        If hProc = IntPtr.Zero Then Return
        If _disasmNextVA = 0 Then Return

        ' Rough upper bound: 15 bytes per instruction is the x86/x64 max,
        ' so instructionCount * 15 always fits.  Cap at 512 to avoid
        ' hammering RPM with pointlessly large reads.
        Dim readSize As Integer = Math.Min(instructionCount * 15, 512)
        Dim bytes = XExeAndXDll.ReadRemoteBytes(hProc, New IntPtr(_disasmNextVA), readSize, Nothing)
        If bytes Is Nothing OrElse bytes.Length = 0 Then Return
        ApplyBreakpointShadow(bytes, _disasmNextVA)

        Dim startRvaAbs As Long = _disasmNextVA
        Dim decodeStartRva As ULong = If(_disasmPe IsNot Nothing,
                                          CULng(startRvaAbs - _disasmBaseOffset),
                                          CULng(startRvaAbs))

        Dim instrs = PeInspector.DisassembleBytes(
            code:=bytes, startRva:=decodeStartRva, bitness:=_bitness,
            fileOffset:=0, maxInstructions:=instructionCount, pe:=_disasmPe)
        If instrs Is Nothing OrElse instrs.Count = 0 Then Return

        Dim bpMgr = _session.Breakpoints
        Dim sb As New StringBuilder()
        Dim newBpLines As New List(Of Integer)()
        For Each ins In instrs
            Dim absVA As Long = CLng(ins.RVA) + _disasmBaseOffset
            Dim addrText As String = If(_bitness = 64,
                $"0x{absVA:X16}",
                $"0x{absVA:X8}")
            Dim operandText As String = SymbolizeBranchOperand(ins, _disasmBaseOffset)
            Dim lineIdx As Integer = _disasmLineVA.Count
            _disasmLineVA.Add(absVA)
            sb.AppendLine(FormatDisasmRow(addrText, ins.Bytes, ins.Mnemonic, operandText))
            If bpMgr IsNot Nothing AndAlso bpMgr.IsBreakpointAt(New IntPtr(absVA)) Then
                newBpLines.Add(lineIdx)
            End If
        Next
        CodeEditor.AppendLog(DgvDisasm, sb.ToString())
        For Each idx In newBpLines
            DgvDisasm.Lines(idx).MarkerAdd(BpMarker)
            DgvDisasm.Lines(idx).MarkerAdd(BpBgMarker)
        Next
        ApplyDisasmStaleIndicator()
        _disasmNextVA = ComputeNextVA(instrs, CULng(_disasmNextVA))
    End Sub

    ' Post-process a decoded instruction's operand text: if it's still a
    ' bare "0x…" address on a call/jmp/Jcc, try the session's DbgHelp
    ' symboliser and substitute the resolved label.  This picks up cross-
    ' module direct calls (call ntdll!RtlAcquireSRWLockExclusive) and
    ' non-export internal symbols (call ntdll!LdrpDrainWorkQueue) — the
    ' cases DisassembleBytes' PE-only resolver can't reach.  Any comment
    ' after ';' is preserved.
    Private Function SymbolizeBranchOperand(ins As PeInspector.DisassembledInstruction,
                                             baseOffset As Long) As String
        Dim ops As String = If(ins.Operands, "")
        If String.IsNullOrEmpty(ops) OrElse ins.TargetRva = 0UL Then Return ops
        Dim mnem As String = If(ins.Mnemonic, "")
        Dim isBranch As Boolean = mnem.Equals("call", StringComparison.OrdinalIgnoreCase) _
                                   OrElse mnem.Equals("jmp", StringComparison.OrdinalIgnoreCase) _
                                   OrElse (mnem.Length >= 2 AndAlso mnem.StartsWith("j", StringComparison.OrdinalIgnoreCase))
        If Not isBranch Then Return ops

        ' Split off any trailing "; comment" so we don't clobber it.
        Dim semiIdx As Integer = ops.IndexOf(";"c)
        Dim addrPart As String = If(semiIdx >= 0, ops.Substring(0, semiIdx).Trim(), ops.Trim())
        Dim commentPart As String = If(semiIdx >= 0, ops.Substring(semiIdx), "")

        If Not addrPart.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then Return ops
        For Each ch In addrPart.Substring(2)
            If Not Uri.IsHexDigit(ch) Then Return ops
        Next

        Dim targetVA As Long = CLng(ins.TargetRva) + baseOffset
        ' Bounded dbghelp lock wait: this runs once per decoded branch
        ' operand (potentially ~50 calls per RefreshDisasm).  Steady-state
        ' resolution is sub-millisecond; the 20 ms cap keeps the disasm
        ' refresh snappy even if prewarm is contending for the lock.
        Dim label As String = _session.TrySymbolize(New IntPtr(targetVA), lockTimeoutMs:=20)
        If String.IsNullOrEmpty(label) Then Return ops
        Return If(commentPart.Length = 0, label, label & " " & commentPart)
    End Function

    Private Function BuildStackDump(snap As DebugSession.StopSnapshot) As String
        Dim sb As New StringBuilder()
        Dim r = snap.Registers
        If r Is Nothing OrElse Not r.Success Then Return ""

        Dim hProc As IntPtr = _session.ProcessHandle
        If hProc = IntPtr.Zero Then
            sb.AppendLine("Session process handle unavailable — skipping stack/code dump.")
            Return sb.ToString()
        End If

        ' 32 qwords is enough to see caller RIPs, arg-slot spills, and the
        ' return-address chain without wasting screen real estate on padding
        ' zeros.  Bytes at RIP moved to the disassembly pane at the bottom
        ' of the form — decoded rather than raw hex, easier to eyeball.
        sb.AppendLine("Stack (RSP →):")
        Dim rspBytes = XExeAndXDll.ReadRemoteBytes(hProc, New IntPtr(CLng(r.Rsp)), 8 * 32, Nothing)
        If rspBytes IsNot Nothing AndAlso rspBytes.Length >= 8 Then
            For i As Integer = 0 To (rspBytes.Length \ 8) - 1
                Dim val As ULong = BitConverter.ToUInt64(rspBytes, i * 8)
                sb.AppendLine($"  [RSP+{i * 8,3:D}]  0x{val:X16}")
            Next
        Else
            sb.AppendLine("  (unreadable)")
        End If
        Return sb.ToString()
    End Function

    ' ── Button handlers ───────────────────────────────────────────────────────

    Private Sub BtnBreak_Click(sender As Object, e As EventArgs) Handles BtnBreak.Click
        _session.SendBreak()
    End Sub

    Private Sub BtnContinue_Click(sender As Object, e As EventArgs) Handles BtnContinue.Click
        _session.SendContinue()
    End Sub

    Private Sub BtnStep_Click(sender As Object, e As EventArgs) Handles BtnStep.Click
        _session.SendStepInto()
    End Sub

    Private Sub BtnStepOver_Click(sender As Object, e As EventArgs) Handles BtnStepOver.Click
        StepOver()
    End Sub

    ' Decodes the current RIP's instruction.  If it's a CALL, drops a one-
    ' shot breakpoint at (RIP + instruction length) and Continues — the
    ' target runs the CALL and stops on return.  Any other instruction
    ' falls through to Step Into so the user still gets forward motion.
    Private Sub StepOver()
        Dim bpMgr = _session.Breakpoints
        If bpMgr Is Nothing OrElse _lastSnap Is Nothing OrElse _lastSnap.Registers Is Nothing OrElse Not _lastSnap.Registers.Success Then
            _session.SendStepInto()
            Return
        End If

        Dim rip = _lastSnap.Registers.Rip
        Dim hProc = _session.ProcessHandle
        If hProc = IntPtr.Zero Then
            _session.SendStepInto()
            Return
        End If

        ' 16 bytes is the max x86/x64 instruction length — one is enough.
        Dim bytes = XExeAndXDll.ReadRemoteBytes(hProc, New IntPtr(CLng(rip)), 16, Nothing)
        If bytes Is Nothing OrElse bytes.Length = 0 Then
            _session.SendStepInto()
            Return
        End If

        Dim instrs = PeInspector.DisassembleBytes(
            code:=bytes, startRva:=rip, bitness:=_bitness,
            fileOffset:=0, maxInstructions:=1)
        If instrs Is Nothing OrElse instrs.Count = 0 Then
            _session.SendStepInto()
            Return
        End If

        Dim ins = instrs(0)
        Dim isCall As Boolean = ins.Mnemonic IsNot Nothing AndAlso
                                ins.Mnemonic.StartsWith("call", StringComparison.OrdinalIgnoreCase)
        If Not isCall Then
            _session.SendStepInto()
            Return
        End If

        ' Instruction length comes straight off DisassembledInstruction.Length —
        ' no need to Split the hex string to count space-separated pairs.
        Dim insLen As Integer = CInt(ins.Length)
        If insLen <= 0 OrElse insLen > 16 Then
            _session.SendStepInto()
            Return
        End If

        Dim returnAddr As New IntPtr(CLng(rip) + insLen)
        Dim setErr = bpMgr.Set(returnAddr, "step-over", oneShot:=True)
        If setErr <> "" Then
            AppendLog($"[BP] step-over BP failed: {setErr}")
            _session.SendStepInto()
            Return
        End If
        AppendLog($"[BP] step-over one-shot at 0x{returnAddr.ToInt64():X}")
        RefreshBreakpointsPane()
        _session.SendContinue()
    End Sub

    Private Sub BtnDetach_Click(sender As Object, e As EventArgs) Handles BtnDetach.Click
        _session.SendDetach()
    End Sub

    ' Runtime unpacker.  Opens as a modeless child of the debugger and
    ' auto-attaches to this session's PID so the analyst doesn't have to
    ' re-type it (or click Attach & Enumerate).  Closing the debugger
    ' leaves the Unpacker window open but its arm/re-arm buttons will
    ' fail-gracefully once the DebugSession registry entry goes away.
    Private Sub BtnUnpacker_Click(sender As Object, e As EventArgs) Handles BtnUnpacker.Click
        If _pid = 0UI Then
            AppendLog("[Unpacker] Attach not complete yet — try again after the first stop.")
            Return
        End If
        Dim f As New UnpackerForm(_pid) With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Drawing.Point(Me.Left + 60, Me.Top + 60)
        }
        f.Show(Me)
    End Sub

    Private Sub BtnSetBp_Click(sender As Object, e As EventArgs) Handles BtnSetBp.Click
        If _session.Breakpoints Is Nothing Then
            AppendLog("[BP] Not attached yet.")
            Return
        End If

        Dim input As String = ""
        Dim useHw As Boolean = False
        Dim hwType As HardwareBreakpointManager.HwBpType = HardwareBreakpointManager.HwBpType.Execute
        Dim hwLen As HardwareBreakpointManager.HwBpLen = HardwareBreakpointManager.HwBpLen.Byte1
        If Not ShowSetBpDialog(input, useHw, hwType, hwLen) Then Return
        If String.IsNullOrWhiteSpace(input) Then Return

        Dim addr As IntPtr = IntPtr.Zero
        Dim label As String = ""
        Dim resolveErr = _session.ResolveBreakpointTarget(input, addr, label)
        If resolveErr <> "" Then
            AppendLog($"[BP] Could not set: {resolveErr}")
            Return
        End If

        If useHw Then
            Dim hwMgr = _session.HwBreakpoints
            If hwMgr Is Nothing Then
                AppendLog("[HW BP] Manager not ready — try again after the first stop.")
                Return
            End If
            Dim setErr = hwMgr.Set(addr, hwType, hwLen, label)
            If setErr <> "" Then
                AppendLog($"[HW BP] Set failed: {setErr}")
                Return
            End If
            AppendLog($"[HW BP] Set at 0x{addr.ToInt64():X} — {label}")
        Else
            Dim setErr = _session.Breakpoints.Set(addr, label)
            If setErr <> "" Then
                AppendLog($"[BP] Set failed: {setErr}")
                Return
            End If
            AppendLog($"[BP] Set at 0x{addr.ToInt64():X} — {label}")
        End If
        RefreshBreakpointsPane()
        ' Repaint disasm so BP tint on any visible rows updates.
        If _lastSnap IsNot Nothing AndAlso BtnContinue.Enabled Then RefreshDisasm(_lastSnap)
    End Sub

    ' Small dialog that captures the address string, plus HW vs SW and (for
    ' HW) the type + length.  Kept inline rather than pulled out into its own
    ' file — the whole thing is one screen of controls with no reuse elsewhere.
    Private Function ShowSetBpDialog(ByRef input As String,
                                      ByRef useHw As Boolean,
                                      ByRef hwType As HardwareBreakpointManager.HwBpType,
                                      ByRef hwLen As HardwareBreakpointManager.HwBpLen) As Boolean
        Using dlg As New Form()
            dlg.Text = "Set Breakpoint"
            dlg.FormBorderStyle = FormBorderStyle.FixedDialog
            dlg.StartPosition = FormStartPosition.CenterParent
            dlg.MinimizeBox = False : dlg.MaximizeBox = False
            dlg.ClientSize = New Drawing.Size(440, 260)

            Dim lbl As New Label() With {
                .Left = 12, .Top = 10, .Width = 416, .Height = 60,
                .Text = "Address, module!symbol, or module+offset" & vbCrLf &
                        "e.g.  0x7FFB3A9C1C0A   |   ntdll!NtCreateFile   |   kernel32+0x1234"
            }
            Dim txt As New TextBox() With {.Left = 12, .Top = 72, .Width = 416}

            Dim grpKind As New GroupBox() With {.Left = 12, .Top = 106, .Width = 416, .Height = 108, .Text = "Type"}
            Dim rbSw As New RadioButton() With {.Left = 12, .Top = 22, .Width = 180, .Text = "Software (INT3, unlimited)", .Checked = True}
            Dim rbHwX As New RadioButton() With {.Left = 12, .Top = 46, .Width = 180, .Text = "Hardware execute"}
            Dim rbHwW As New RadioButton() With {.Left = 12, .Top = 70, .Width = 180, .Text = "Hardware write"}
            Dim rbHwRw As New RadioButton() With {.Left = 200, .Top = 46, .Width = 180, .Text = "Hardware read/write"}
            Dim lblLen As New Label() With {.Left = 200, .Top = 74, .Width = 40, .Text = "Len:"}
            Dim cmbLen As New ComboBox() With {.Left = 240, .Top = 70, .Width = 60, .DropDownStyle = ComboBoxStyle.DropDownList}
            cmbLen.Items.AddRange(New Object() {"1", "2", "4", "8"})
            cmbLen.SelectedIndex = 0
            cmbLen.Enabled = False
            AddHandler rbSw.CheckedChanged, Sub() cmbLen.Enabled = Not rbSw.Checked AndAlso Not rbHwX.Checked
            AddHandler rbHwX.CheckedChanged, Sub() cmbLen.Enabled = Not rbSw.Checked AndAlso Not rbHwX.Checked
            AddHandler rbHwW.CheckedChanged, Sub() cmbLen.Enabled = Not rbSw.Checked AndAlso Not rbHwX.Checked
            AddHandler rbHwRw.CheckedChanged, Sub() cmbLen.Enabled = Not rbSw.Checked AndAlso Not rbHwX.Checked
            grpKind.Controls.AddRange({rbSw, rbHwX, rbHwW, rbHwRw, lblLen, cmbLen})

            Dim btnOk As New Button() With {.Text = "OK", .Left = 260, .Top = 224, .Width = 80, .DialogResult = DialogResult.OK}
            Dim btnCancel As New Button() With {.Text = "Cancel", .Left = 348, .Top = 224, .Width = 80, .DialogResult = DialogResult.Cancel}
            dlg.AcceptButton = btnOk
            dlg.CancelButton = btnCancel

            dlg.Controls.AddRange({lbl, txt, grpKind, btnOk, btnCancel})

            If dlg.ShowDialog(Me) <> DialogResult.OK Then Return False

            input = txt.Text
            If rbSw.Checked Then
                useHw = False
                Return True
            End If

            useHw = True
            If rbHwX.Checked Then
                hwType = HardwareBreakpointManager.HwBpType.Execute
                hwLen = HardwareBreakpointManager.HwBpLen.Byte1
            Else
                hwType = If(rbHwW.Checked, HardwareBreakpointManager.HwBpType.Write, HardwareBreakpointManager.HwBpType.ReadWrite)
                Select Case cmbLen.SelectedItem?.ToString()
                    Case "1" : hwLen = HardwareBreakpointManager.HwBpLen.Byte1
                    Case "2" : hwLen = HardwareBreakpointManager.HwBpLen.Byte2
                    Case "4" : hwLen = HardwareBreakpointManager.HwBpLen.Byte4
                    Case "8" : hwLen = HardwareBreakpointManager.HwBpLen.Byte8
                    Case Else : hwLen = HardwareBreakpointManager.HwBpLen.Byte1
                End Select
            End If
            Return True
        End Using
    End Function

    Protected Overrides Sub OnFormClosing(e As FormClosingEventArgs)
        ' Send Detach AND wait briefly for the debug loop's Finally to
        ' actually run — it's where BPs get cleared (0xCC restored, DRs
        ' zeroed).  Fire-and-forget would let the user close the window
        ' and immediately quit the app, killing the background thread
        ' before cleanup and leaving the target with corrupt bytes / armed
        ' debug registers that fault to death on the next hit.  Bounded so
        ' a wedged target can't stall window close indefinitely; 750ms is
        ' the same budget MainAppForm's app-shutdown path uses.
        Try
            _session.SendDetach()
            _session.WaitForDetach(750)
        Catch
        End Try
        Try
            _threadRipCts?.Cancel()
            _threadRipCts?.Dispose()
            _threadRipCts = Nothing
        Catch
        End Try
        Try
            _modulesContextMenu?.Dispose()
            _modulesContextMenu = Nothing
        Catch
        End Try
        MyBase.OnFormClosing(e)
    End Sub

    ' Called from MainAppForm.OnFormClosing when the app is shutting down
    ' with active debug sessions.  Sends the Detach command, waits up to
    ' timeoutMs for the debug loop to actually finish (run
    ' DebugActiveProcessStop, CloseHandle, SymCleanup), then closes this
    ' window.  Bounded so a wedged target can't stall app exit.
    Public Sub RequestDetachAndClose(timeoutMs As Integer)
        Try
            _session.SendDetach()
        Catch
        End Try
        Try
            _session.WaitForDetach(timeoutMs)
        Catch
        End Try
        Try
            Me.Close()
        Catch
        End Try
    End Sub

End Class
