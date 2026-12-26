Imports System.Globalization
Imports System.IO
Imports System.Linq
Imports System.Threading.Tasks
Imports System.ComponentModel

Public Class DisplayForm
    Implements IHeapReportable

    <Browsable(False)>
    <DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)>
    Public Property CurrentProcessId As Integer

    <Browsable(False)>
    <DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)>
    Public Property CurrentViewMode As String
        Get
            Return _currentViewMode
        End Get
        Set(value As String)
            Dim previous = _currentViewMode
            _currentViewMode = value
            ' Heap and ModuleIntegrity both put Dgv2 into VirtualMode with their
            ' own CellValueNeeded / CellFormatting handlers; every other view
            ' populates Rows directly, which throws if VirtualMode is still on.
            ' Detach on any transition between distinct views so callers don't
            ' have to know about the mode switch.
            Dim wasVirtual = (previous = "Heap" OrElse previous = "ModuleIntegrity")
            If wasVirtual AndAlso previous <> value Then LeaveAnyVirtualMode()
        End Set
    End Property
    Private _currentViewMode As String = "" 'Handle, Module, Function, PEInfo, MemRegion, Thread, Network, Token, HookScan, Heap, ModuleIntegrity, SystemPipes, Windows, Veh, SehTable, SehChain

    <Browsable(False)>
    <DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)>
    Public Property CurrentModulePath As String

    ' Non-zero while the Function view is showing exports of a manual-mapped
    ' DLL — the module has no on-disk path, so FunctionMenu_BuildCallSnippet can't hand the
    ' snippet pipeline a DllName and let the loader link the target by name.
    ' Set by ViewManualMappedExportedFunctions to the DLL's remote image base,
    ' cleared by any other view.  FunctionMenu_BuildCallSnippet adds the row's export RVA to
    ' this and passes the sum as SnippetCallForm.TargetRemoteAddress, which
    ' routes the pipeline through the RunTargetPtr(void*, void*) path.
    Private _manualMapBase As ULong = 0UL
    ' Display name (e.g. "foo.dll") of the manual-mapped module whose exports
    ' are on screen — paired with _manualMapBase because CurrentModulePath is
    ' empty in this mode.  Used only for SnippetCallForm.DllName cosmetics.
    Private _manualMapName As String = ""

    Private _peInfoPath As String = ""   ' path of the PE currently shown in PEInfo view

    ' Cached module snapshot for the SEH Function Tables view.  Populated once
    ' when the SEH grid loads so the JIT-heap classifier can resolve a row's
    ' Callback address to an owning module without re-snapshotting the target
    ' (which involves a full CreateToolhelp32Snapshot on every filter toggle).
    Private _sehModulesSnapshot As List(Of ModuleRange) = Nothing
    Private memPrevSize As Integer = 128
    Private memPrevDataType As String = "ASCII" 'or "Hex" or "Hex+ASCII"

    Private _disasmForm As DisassemblerForm = Nothing

    ' Cached parsed PE — reused by both DisassembleDotText and FunctionMenu_Disassemble
    ' so we don't re-parse the same file twice in quick succession.
    Private _cachedPe As PeInspector.PeFileInfo = Nothing
    Private _cachedPePath As String = ""

    Private ReadOnly _log As Action(Of String) = Sub(msg) AppUtils.Log(msg)

    ' Bold cell font for flagged rows across the various grid views (SEH chain,
    ' hook scan, etc.).  Created lazily against Dgv2.Font the first time a
    ' view asks for it and reused thereafter — building a new Font per view
    ' load leaked a GDI handle each time because it got attached to
    ' DataGridViewRow.DefaultCellStyle.Font and never disposed.
    '
    ' We deliberately never Dispose or re-create this: the font may still be
    ' referenced by row styles from earlier views (the DataGridView doesn't
    ' own it), and disposing it would leave those rows painting through a
    ' dead GDI handle.  One Font instance for the life of the form — GC on
    ' form dispose is fine.
    Private _flaggedRowBoldFont As Drawing.Font
    Private ReadOnly Property FlaggedRowBoldFont As Drawing.Font
        Get
            If _flaggedRowBoldFont Is Nothing Then
                _flaggedRowBoldFont = New Drawing.Font(Dgv2.Font, Drawing.FontStyle.Bold)
            End If
            Return _flaggedRowBoldFont
        End Get
    End Property

    ' Italic companion to FlaggedRowBoldFont — used by the Managed Runtime
    ' view to visually distinguish Reflection.Emit / dynamic modules from
    ' the on-disk PE assemblies around them.  Same lifetime story:
    ' allocated lazily, held for the lifetime of the form.
    Private _dynamicRowItalicFont As Drawing.Font
    Private ReadOnly Property DynamicRowItalicFont As Drawing.Font
        Get
            If _dynamicRowItalicFont Is Nothing Then
                _dynamicRowItalicFont = New Drawing.Font(Dgv2.Font, Drawing.FontStyle.Italic)
            End If
            Return _dynamicRowItalicFont
        End Get
    End Property

    ' Attached to each export row via DataGridViewRow.Tag so the reverser
    ' can recover the still-mangled name (cell 0 gets replaced with either
    ' the demangled display string or a resolved signature) and the export's
    ' RVA (cell 1 is the "0xNNNN" display).  Set for both the manual-mapped
    ' and disk-based Function views so the same handler shape works either
    ' way — the reverser just picks its byte source based on _manualMapBase.
    Private Class ExportedFunctionRow
        Public Property RawName As String
        Public Property Rva As UInteger
    End Class

    ' Cache of fully-resolved ResolvedFunction objects keyed by function name.
    ' Populated whenever SymbolResolver runs (single-resolve or resolve-all).
    ' Lets FunctionMenu_BuildCallSnippet pass pre-computed out-buf sizes to Form3 without
    ' re-running DbgHelp or re-parsing the signature string.
    Private ReadOnly _resolvedFuncCache As New Dictionary(Of String, SymbolResolver.ResolvedFunction)(StringComparer.OrdinalIgnoreCase)

    ' Cached result list from the last ViewModuleIntegrity run — lets context menu
    ' handlers look up ModulePath (not stored in the grid) by module name.
    Private _integrityResults As List(Of HandleEnumerator.ModuleIntegrityResult) = Nothing

    ' Backing store for the Heap view. Dgv2 runs in VirtualMode while Heap is
    ' active so we don't materialize 50k DataGridViewRow objects up-front —
    ' cells come from _heapBlocks via CellValueNeeded. _heapIdStringCache
    ' memoizes the "0x…" HeapId formatting (there are only a handful of
    ' distinct heap IDs, but they'd otherwise be re-formatted on every scroll).
    Private _heapBlocks As List(Of HandleEnumerator.HeapBlockInfo) = Nothing
    Private ReadOnly _heapIdStringCache As New Dictionary(Of ULong, String)()

    ' Per-heap rollup that HeapSummaryForm reads. Populated in ViewHeap
    ' alongside _heapBlocks so opening the summary window costs nothing.
    Private _heapSummaries As List(Of HandleEnumerator.HeapSummary) = Nothing
    Private _heapExecuteFont As Font = Nothing

    ' Bold font used to highlight tampered rows in the ModuleIntegrity view.
    ' Cached because CellFormatting fires per painted cell and building a Font
    ' object on every callback would churn GDI handles.
    Private _integrityBoldFont As Drawing.Font = Nothing

    ' Guards SystemPipesMenu_Peek against re-entrant clicks. Only matters
    ' now that the peek itself is offloaded to Task.Run — the confirmation
    ' MessageBox alone no longer blocks the message pump while the peek
    ' runs, so a fast right-click → Yes on a second row could otherwise
    ' start a concurrent peek.
    Private _pipePeekInProgress As Boolean = False

    Private dgvContextMenu As New ContextMenuStrip()

    ' Returns the cached PeFileInfo for path, parsing it only when the path differs
    ' from the last call. Must be called from a background thread (Task.Run).
    Private Function GetOrParsePe(path As String) As PeInspector.PeFileInfo
        If _cachedPePath.Equals(path, StringComparison.OrdinalIgnoreCase) AndAlso
           _cachedPe IsNot Nothing AndAlso _cachedPe.IsValidPe Then
            Return _cachedPe
        End If
        Dim pe = PeInspector.ParsePe(path)
        _cachedPe = pe
        _cachedPePath = If(pe IsNot Nothing AndAlso pe.IsValidPe, path, "")
        Return pe
    End Function

    ' Resolves the on-disk PE path the current context-menu action should
    ' target. Module rows carry the path in column 1; PEInfo view keeps it
    ' in _peInfoPath. Returns "" when nothing sensible is selected — callers
    ' should treat that as "no-op" and (optionally) log.
    Private Function ResolveTargetPath() As String
        Select Case CurrentViewMode
            Case "Module"
                If Dgv2.CurrentRow Is Nothing Then Return ""
                Return If(Dgv2.CurrentRow.Cells(1).Value?.ToString(), "")
            Case "PEInfo"
                Return If(_peInfoPath, "")
            Case Else
                Return ""
        End Select
    End Function

    Public Sub New()
        InitializeComponent()
        Dgv2.ContextMenuStrip = dgvContextMenu
        AddHandler dgvContextMenu.Opening, AddressOf DgvContextMenu_Opening
        AddHandler Dgv2.MouseDown, AddressOf Dgv2_MouseDown
        AddHandler Dgv2.CellDoubleClick, AddressOf Dgv2_CellDoubleClick
    End Sub

    Private Sub Form2_Load(sender As Object, e As EventArgs) Handles MyBase.Load
        AppUtils.EnableDoubleBuffering(Dgv2)
        BuildProcessDropdown()
    End Sub

    Private Sub BuildProcessDropdown()
        Dim tsdd As New ToolStripDropDownButton("More...") With {
            .DisplayStyle = ToolStripItemDisplayStyle.Text,
            .ShowDropDownArrow = True,
            .ToolTipText = "More actions... (current process)"
        }

        Dim builder As New ProcMenuBuilder() With {
            .Owner = Me,
            .DebugLog = _log,
            .PidProvider = Function() CurrentProcessId,
            .ProcNameProvider = AddressOf GetCurrentProcName,
            .DisplayFormProvider = Function() Me,
            .ExecutablePathProvider = AddressOf ResolveScanTargetPath,
            .PrependItems = Sub(coll)
                                coll.Add("View Process Tree", Nothing, AddressOf ProcMenu_ViewProcessTree)
                                coll.Add(New ToolStripSeparator())
                            End Sub
        }
        builder.Build(tsdd.DropDownItems)

        Dim sepIdx As Integer = ToolStrip1.Items.IndexOf(ToolStripSeparator3)
        ToolStrip1.Items.Insert(sepIdx, tsdd)
    End Sub

    ' Resolves the on-disk executable path the "Scan For Malware Indicators"
    ' menu item should scan.  Prefers a currently-loaded PE file (the
    ' operator's active investigation focus), falling back to the current
    ' process's main module.  Returns "" when neither is available so the
    ' builder can surface an actionable message.
    Private Function ResolveScanTargetPath() As String
        If Not String.IsNullOrEmpty(_peInfoPath) AndAlso IO.File.Exists(_peInfoPath) Then
            Return _peInfoPath
        End If
        If CurrentProcessId > 0 Then
            ' Try QueryFullProcessImageName first (PROCESS_QUERY_LIMITED_
            ' INFORMATION — works for Session 0 SYSTEM processes when
            ' we're elevated + SeDebug).  Process.MainModule internally
            ' needs PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, which
            ' fails on wininit / csrss / lsass / services even for admin.
            Dim quick As String = HandleEnumerator.TryGetImagePath(CurrentProcessId)
            If Not String.IsNullOrEmpty(quick) Then Return quick

            Try
                Using proc = Process.GetProcessById(CurrentProcessId)
                    Return If(proc.MainModule?.FileName, "")
                End Using
            Catch ex As Exception
                AppUtils.Log("Display", $"Could not get executable path for PID {CurrentProcessId}: {ex.Message}")
            End Try
        End If
        Return ""
    End Function

    Private Sub Dgv2_MouseDown(sender As Object, e As MouseEventArgs)
        If e.Button = MouseButtons.Right Then
            Dim hit = Dgv2.HitTest(e.X, e.Y)
            If hit.RowIndex >= 0 Then
                Try
                    Dgv2.CurrentCell = Dgv2.Rows(hit.RowIndex).Cells(hit.ColumnIndex)
                Catch ex As Exception
                    ' Grid not ready yet — ignore and let the context menu open anyway
                End Try
            End If
        End If
    End Sub

    ' PEInfo's Field/Value grid routinely holds values far wider than the
    ' column — deeply nested field paths, joined relocation/resource lists,
    ' full file paths, etc. Double-clicking either cell of a row pops up the
    ' full text in a resizable, read-only box. Only wired for PEInfo, since
    ' that's the only view mode with "colField"/"colValue" columns — other
    ' view modes use a different column set and aren't affected.
    Private Sub Dgv2_CellDoubleClick(sender As Object, e As DataGridViewCellEventArgs)
        If CurrentViewMode <> "PEInfo" Then Return
        If e.RowIndex < 0 OrElse e.RowIndex >= Dgv2.Rows.Count Then Return
        If Not Dgv2.Columns.Contains("colField") OrElse Not Dgv2.Columns.Contains("colValue") Then Return

        Dim row = Dgv2.Rows(e.RowIndex)
        Dim fieldText As String = If(row.Cells("colField").Value?.ToString(), "")
        Dim valueText As String = If(row.Cells("colValue").Value?.ToString(), "")

        ShowValuePreviewPopup(fieldText, valueText)
    End Sub

    ' Builds and shows the read-only "full value" popup. Same hand-built
    ' Form/TableLayoutPanel approach as SharedMenu_ViewStrings' dialog above, for
    ' consistency — no separate designer-backed form needed for something
    ' this small.
    Private Sub ShowValuePreviewPopup(fieldName As String, value As String)
        Dim dpiScale As Single = Me.DeviceDpi / 96.0!
        Dim dlgW As Integer = CInt(Math.Round(700 * dpiScale))
        Dim dlgH As Integer = CInt(Math.Round(420 * dpiScale))

        Dim dlg As New Form() With {
            .Text = If(String.IsNullOrEmpty(fieldName), "Value", fieldName),
            .Size = New Drawing.Size(dlgW, dlgH),
            .MinimumSize = New Drawing.Size(CInt(Math.Round(350 * dpiScale)), CInt(Math.Round(200 * dpiScale))),
            .StartPosition = FormStartPosition.CenterParent,
            .FormBorderStyle = FormBorderStyle.Sizable,
            .MaximizeBox = True,
            .MinimizeBox = False,
            .AutoScaleMode = AutoScaleMode.Dpi,
            .AutoScaleDimensions = New Drawing.SizeF(96.0!, 96.0!)
        }

        Dim tbl As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 1,
            .RowCount = 2,
            .Padding = New Padding(8)
        }
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))    ' textbox
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))           ' button bar
        dlg.Controls.Add(tbl)

        ' Multiline + WordWrap means the user never has to scroll sideways
        ' to read a single long joined/decoded value — it just wraps.
        ' Normalize newlines to CRLF: a multiline TextBox only breaks on CRLF,
        ' so bare-LF payloads (e.g. whois responses read straight off TCP/43)
        ' would otherwise collapse to one glob even though Copy → Notepad looks fine.
        Dim normalized As String = If(value, "").Replace(vbCrLf, vbLf).Replace(ControlChars.Cr, ControlChars.Lf).Replace(vbLf, vbCrLf)
        Dim txtValue As New TextBox() With {
            .Dock = DockStyle.Fill,
            .Multiline = True,
            .ReadOnly = True,
            .WordWrap = True,
            .ScrollBars = ScrollBars.Vertical,
            .Font = New Drawing.Font("Consolas", 9.0!),
            .Text = normalized,
            .Margin = New Padding(0, 0, 0, 6)
        }
        tbl.Controls.Add(txtValue, 0, 0)

        Dim bottomPanel As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 4,
            .RowCount = 1,
            .AutoSize = True,
            .Margin = New Padding(0)
        }
        bottomPanel.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        bottomPanel.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        bottomPanel.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        bottomPanel.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        bottomPanel.RowStyles.Add(New RowStyle(SizeType.AutoSize))

        Dim btnW As Integer = CInt(Math.Round(88 * dpiScale))
        Dim btnH As Integer = CInt(Math.Round(30 * dpiScale))

        Dim chkWrap As New CheckBox() With {
            .Text = "Word wrap",
            .Checked = True,
            .AutoSize = True,
            .Anchor = AnchorStyles.Left Or AnchorStyles.Right,
            .Margin = New Padding(0, 0, 12, 0)
        }
        bottomPanel.Controls.Add(chkWrap, 0, 0)

        Dim btnCopy As New Button() With {
            .Text = "Copy",
            .Size = New Drawing.Size(btnW, btnH),
            .Margin = New Padding(0, 0, 6, 0)
        }
        bottomPanel.Controls.Add(btnCopy, 2, 0)

        Dim btnClose As New Button() With {
            .Text = "Close",
            .Size = New Drawing.Size(btnW, btnH),
            .Margin = New Padding(0, 0, 0, 0),
            .DialogResult = DialogResult.Cancel
        }
        bottomPanel.Controls.Add(btnClose, 3, 0)
        tbl.Controls.Add(bottomPanel, 0, 1)

        dlg.CancelButton = btnClose
        dlg.AcceptButton = btnClose

        AddHandler btnCopy.Click, Sub(cs As Object, ce As EventArgs)
                                      If Not String.IsNullOrEmpty(txtValue.Text) Then
                                          Clipboard.SetText(txtValue.Text)
                                      End If
                                  End Sub

        ' Toggling WordWrap on a TextBox needs a ScrollBars swap too — Vertical
        ' when wrapping (no horizontal scroll is possible), Both when not, so
        ' long unbroken lines are reachable via the horizontal scrollbar.
        AddHandler chkWrap.CheckedChanged, Sub(cs As Object, ce As EventArgs)
                                               txtValue.WordWrap = chkWrap.Checked
                                               txtValue.ScrollBars = If(chkWrap.Checked, ScrollBars.Vertical, ScrollBars.Both)
                                           End Sub

        dlg.ShowDialog(Me)
    End Sub

    Private Sub DgvContextMenu_Opening(sender As Object, e As System.ComponentModel.CancelEventArgs)

        Dim menu As ContextMenuStrip = CType(sender, ContextMenuStrip)

        menu.Items.Clear()

        Select Case CurrentViewMode

            Case "Module"
                ' The module context menu is split by what works against a
                ' manual-mapped image (no on-disk file): the top-level items
                ' operate on either source — view exports and the three
                ' upgraded items (hex, hashes, disassemble) read from remote
                ' memory for manual-mapped modules, from the file on disk
                ' otherwise.  The "On-Disk Analysis" submenu groups actions
                ' that genuinely require the file (ACL / signature queries,
                ' overlay / resources that are stripped at load time, YARA
                ' and .NET decompile tools that take a path argument, diffs
                ' and PE walks that go through PeInspector.ParsePe).  For a
                ' manual-mapped row that submenu is shown greyed-out so the
                ' operator still sees what's possible on a loader-mapped
                ' module without being able to pick a doomed action here.
                Dim modRow = Dgv2.CurrentRow
                Dim modMi As ProcessModuleSnapshot.ModuleRecord = Nothing
                If modRow IsNot Nothing Then
                    modMi = TryCast(modRow.Tag, ProcessModuleSnapshot.ModuleRecord)
                End If
                Dim modIsMM As Boolean = modMi IsNot Nothing AndAlso modMi.IsManualMapped

                ' ── Works for both loader-mapped and manual-mapped ───
                menu.Items.Add("View Exported Functions", Nothing, AddressOf ModuleMenu_ViewExportedFunctions)
                menu.Items.Add("Open in Hex Editor", Nothing, AddressOf SharedMenu_OpenInHexEditor)
                menu.Items.Add("Show Hashes (MD5 / SHA1 / SHA256 / ssdeep)", Nothing, AddressOf ModuleMenu_ShowHashes)
                menu.Items.Add("Disassemble .text Section", Nothing, AddressOf SharedMenu_DisassembleDotText)
                menu.Items.Add(New ToolStripSeparator())

                ' ── On-disk-only actions, collected in one submenu ───
                Dim diskSub As New ToolStripMenuItem("On-Disk Analysis")
                If modIsMM Then
                    diskSub.Enabled = False
                    diskSub.ToolTipText =
                        "This module was manual-mapped — these actions all need " &
                        "an on-disk file (ACL / signature queries, overlay / " &
                        "resources stripped at load, PE walks through PeInspector.ParsePe)."
                End If
                diskSub.DropDownItems.Add("File Properties…", Nothing, AddressOf SharedMenu_ShowFileProperties)
                diskSub.DropDownItems.Add("View PE Info", Nothing, AddressOf ModuleMenu_ViewPeInfo)
                diskSub.DropDownItems.Add("View Strings", Nothing, AddressOf SharedMenu_ViewStrings)
                diskSub.DropDownItems.Add("View Entropy / Sections Chart", Nothing, AddressOf SharedMenu_ViewPeCharts)
                diskSub.DropDownItems.Add("View File Access Info", Nothing, AddressOf SharedMenu_ViewFileAccessInfo)
                diskSub.DropDownItems.Add("Show TLS Callbacks", Nothing, AddressOf ModuleMenu_ShowTlsCallbacks)
                diskSub.DropDownItems.Add(New ToolStripSeparator())
                diskSub.DropDownItems.Add("Diff Live vs On-Disk", Nothing, AddressOf ModuleMenu_DiffLiveVsDisk)
                diskSub.DropDownItems.Add("Scan For Malware Indicators", Nothing, AddressOf SharedMenu_ScanForMalware)
                diskSub.DropDownItems.Add("Resolve API Hash Against This Module…", Nothing, AddressOf ModuleMenu_ResolveApiHash)
                diskSub.DropDownItems.Add(New ToolStripSeparator())
                diskSub.DropDownItems.Add("View .NET Metadata (if CLR)", Nothing, AddressOf ModuleMenu_ViewDotNetMetadata)
                diskSub.DropDownItems.Add("Decompile (.NET)", Nothing, AddressOf ModuleMenu_DecompileNet)
                diskSub.DropDownItems.Add("View Code-Signing Chain", Nothing, AddressOf SharedMenu_ViewCertChain)
                diskSub.DropDownItems.Add(New ToolStripSeparator())
                diskSub.DropDownItems.Add("Extract Resources", Nothing, AddressOf SharedMenu_ExtractResources)
                diskSub.DropDownItems.Add("Extract Overlay", Nothing, AddressOf SharedMenu_ExtractOverlay)
                menu.Items.Add(diskSub)

                menu.Items.Add(New ToolStripSeparator())
                menu.Items.Add("Eject DLL", Nothing, AddressOf ModuleMenu_EjectDll)

            Case "Function"
                If _manualMapBase <> 0UL Then
                    ' Manual-mapped exports can't be resolved via PDB or phnt
                    ' (no on-disk anchor, no import lib), so the classic
                    ' "Resolve This Function" is a dead end here.  Offer the
                    ' local reverser instead: demangle if the name allows it,
                    ' otherwise walk the target's own prologue bytes.
                    menu.Items.Add("Reverse Params (Manual Mapped)", Nothing, AddressOf FunctionMenu_ReverseParamsManualMapped)
                    menu.Items.Add(New ToolStripSeparator())
                Else
                    menu.Items.Add("Resolve Params (PDB/phnt/SDK)", Nothing, AddressOf FunctionMenu_ResolveParams)
                    menu.Items.Add("Resolve All Params (PDB/phnt/SDK)", Nothing, AddressOf FunctionMenu_ResolveAllParams)
                    ' Fallback for DLLs without PDB/phnt coverage — no
                    ' network dependency, no symbol server hit, just the
                    ' name and the function's own bytes.  Same reverser
                    ' shape as the manual-mapped path, but reads the
                    ' prologue from disk instead of remote memory.
                    menu.Items.Add("Reverse Params (Best Effort)", Nothing, AddressOf FunctionMenu_ReverseParamsBestEffort)
                    menu.Items.Add(New ToolStripSeparator())
                End If
                menu.Items.Add("Disassemble Function", Nothing, AddressOf FunctionMenu_Disassemble)
                menu.Items.Add(New ToolStripSeparator())
                menu.Items.Add("Build Call Snippet", Nothing, AddressOf FunctionMenu_BuildCallSnippet)

            Case "PEInfo"
                menu.Items.Add("View Strings", Nothing, AddressOf SharedMenu_ViewStrings)
                menu.Items.Add("View Entropy / Sections Chart", Nothing, AddressOf SharedMenu_ViewPeCharts)
                menu.Items.Add("View File Access Info", Nothing, AddressOf SharedMenu_ViewFileAccessInfo)
                menu.Items.Add(New ToolStripSeparator())
                menu.Items.Add("Extract Resources", Nothing, AddressOf SharedMenu_ExtractResources)
                menu.Items.Add("Extract Overlay", Nothing, AddressOf SharedMenu_ExtractOverlay)
                menu.Items.Add(New ToolStripSeparator())
                menu.Items.Add("Disassemble .text Section", Nothing, AddressOf SharedMenu_DisassembleDotText)
                menu.Items.Add("Open In Hex Editor", Nothing, AddressOf SharedMenu_OpenInHexEditor)
                menu.Items.Add("Scan For Malware Indicators", Nothing, AddressOf SharedMenu_ScanForMalware)
                menu.Items.Add(New ToolStripSeparator())
                menu.Items.Add("Diff Against Microsoft Symbol Server", Nothing, AddressOf PeInfoMenu_DiffAgainstMsSymbolServer)
                menu.Items.Add("View Code-Signing Chain", Nothing, AddressOf SharedMenu_ViewCertChain)
                menu.Items.Add(New ToolStripSeparator())
                menu.Items.Add("Open a PE File...", Nothing, AddressOf PeInfoMenu_OpenPeFile)

            Case "Handle"
                menu.Items.Add("Decode Access Flags", Nothing, AddressOf HandleMenu_DecodeAccessFlags)
                Dim hRow = Dgv2.CurrentRow
                If hRow IsNot Nothing Then
                    Dim hType = If(hRow.Cells(1)?.Value?.ToString(), "")
                    Dim hName = If(hRow.Cells(3)?.Value?.ToString(), "")
                    If hType = "File" AndAlso Not String.IsNullOrWhiteSpace(hName) Then
                        menu.Items.Add(New ToolStripSeparator())
                        menu.Items.Add("Open In Explorer", Nothing, AddressOf HandleMenu_OpenInExplorer)
                        Dim ext = IO.Path.GetExtension(hName).ToLowerInvariant()
                        If ext = ".exe" OrElse ext = ".dll" OrElse ext = ".sys" OrElse ext = ".ocx" OrElse ext = ".drv" Then
                            menu.Items.Add("View PE Info", Nothing, AddressOf HandleMenu_ViewPeInfo)
                        End If
                    End If
                End If
                menu.Items.Add(New ToolStripSeparator())
                menu.Items.Add("Duplicate Handle (source keeps handle)", Nothing, AddressOf HandleMenu_Duplicate)
                menu.Items.Add("Duplicate Handle With Custom Access…", Nothing, AddressOf HandleMenu_DuplicateWithCustomAccess)
                menu.Items.Add("Steal Handle (close in source)", Nothing, AddressOf HandleMenu_Steal)
                menu.Items.Add("Show Handle Graph (all processes referencing this object)", Nothing, AddressOf HandleMenu_ShowGraph)
                menu.Items.Add("Close Handle", Nothing, AddressOf HandleMenu_Close)

            Case "MemRegion"
                menu.Items.Add("Highlight Anomalous RX Regions", Nothing, AddressOf MemRegMenu_HighlightAnomalousRx)
                menu.Items.Add("Open Region In Hex Editor", Nothing, AddressOf MemRegMenu_OpenInHexEditor)
                menu.Items.Add("Dump Region To File", Nothing, AddressOf MemRegMenu_DumpToFile)
                menu.Items.Add("Scan Region For Pattern…", Nothing, AddressOf MemRegMenu_ScanRegionForPattern)
                menu.Items.Add("Scan All Executable Regions For Shellcode Prologues", Nothing, AddressOf MemRegMenu_ScanAllExecForShellcode)
                Dim memRow = Dgv2.CurrentRow
                If memRow IsNot Nothing Then
                    Dim prot = If(memRow.Cells("colProt").Value?.ToString(), "")
                    If prot.Contains("EXECUTE") Then
                        menu.Items.Add("Disassemble Region", Nothing, AddressOf MemRegMenu_Disassemble)
                    End If
                End If
                menu.Items.Add(New ToolStripSeparator())
                Dim changeProt As New ToolStripMenuItem("Change Protection")
                For Each preset In New(String, UInteger)() {
                        ("No Access (PAGE_NOACCESS)", &H1UI),
                        ("Read Only (PAGE_READONLY)", &H2UI),
                        ("Read/Write (PAGE_READWRITE)", &H4UI),
                        ("Execute (PAGE_EXECUTE)", &H10UI),
                        ("Execute/Read (PAGE_EXECUTE_READ)", &H20UI),
                        ("Execute/Read/Write (PAGE_EXECUTE_READWRITE)", &H40UI)}
                    Dim pName = preset.Item1
                    Dim pFlag = preset.Item2
                    Dim sub_ As New ToolStripMenuItem(pName)
                    AddHandler sub_.Click, Sub(s As Object, ea As EventArgs) MemRegMenu_SetProtection(pFlag)
                    changeProt.DropDownItems.Add(sub_)
                Next
                menu.Items.Add(changeProt)

            Case "Heap"
                menu.Items.Add("Open Block In Hex Editor", Nothing, AddressOf HeapMenu_OpenBlockInHexEditor)
                menu.Items.Add("Show Heap Summary", Nothing, AddressOf HeapMenu_ShowHeapSummary)

            Case "Thread"
                menu.Items.Add("View Registers", Nothing, AddressOf ThreadMenu_ViewRegisters)
                menu.Items.Add("Resolve Start Address", Nothing, AddressOf ThreadMenu_ResolveStartAddr)
                menu.Items.Add("Show Wait Chain", Nothing, AddressOf ThreadMenu_ShowWaitChain)
                menu.Items.Add("Show SEH Chain", Nothing, AddressOf ThreadMenu_ShowSehChain)
                menu.Items.Add("Dump Stack (Unwind)", Nothing, AddressOf ThreadMenu_DumpStack)
                menu.Items.Add("Show TLS Slot Values", Nothing, AddressOf ThreadMenu_ShowTlsSlots)
                menu.Items.Add(New ToolStripSeparator())
                Dim priMenu As New ToolStripMenuItem("Set Priority")
                For Each choice In ThreadContextFeatures.PriorityChoices
                    Dim label = choice.Name
                    Dim value = choice.Value
                    Dim mi As New ToolStripMenuItem(label)
                    AddHandler mi.Click, Sub(s, ea) ThreadMenu_SetPriorityValue(value)
                    priMenu.DropDownItems.Add(mi)
                Next
                menu.Items.Add(priMenu)
                menu.Items.Add("Set Affinity…", Nothing, AddressOf ThreadMenu_SetAffinity)
                menu.Items.Add("Set Description…", Nothing, AddressOf ThreadMenu_SetDescription)
                menu.Items.Add(New ToolStripSeparator())
                menu.Items.Add("Suspend Thread", Nothing, AddressOf ThreadMenu_Suspend)
                menu.Items.Add("Resume Thread", Nothing, AddressOf ThreadMenu_Resume)
                menu.Items.Add("Terminate Thread", Nothing, AddressOf ThreadMenu_Terminate)

            Case "Network"
                Dim netRow = Dgv2.CurrentRow
                If netRow IsNot Nothing Then
                    Dim remoteIp = If(netRow.Cells("colRemoteAddr").Value?.ToString(), "")
                    Dim remotePort = If(netRow.Cells("colRemotePort").Value?.ToString(), "")
                    If Not String.IsNullOrWhiteSpace(remoteIp) AndAlso remoteIp <> "—" AndAlso remoteIp <> "*" Then
                        menu.Items.Add("Copy Remote IP", Nothing, AddressOf NetworkMenu_CopyRemoteIp)
                        menu.Items.Add("Block With Windows Firewall", Nothing, AddressOf NetworkMenu_BlockFirewall)
                        menu.Items.Add("Whois Lookup", Nothing, AddressOf NetworkMenu_Whois)
                        If Not String.IsNullOrWhiteSpace(remotePort) AndAlso remotePort <> "*" Then
                            menu.Items.Add("Fetch TLS Certificate Chain", Nothing, AddressOf NetworkMenu_FetchTlsCert)
                        End If
                        menu.Items.Add(New ToolStripSeparator())
                    End If
                End If
                menu.Items.Add("Reverse DNS Lookup", Nothing, AddressOf NetworkMenu_ReverseDns)
                menu.Items.Add("Lookup ISP / Location (ip-api.com)", Nothing, AddressOf NetworkMenu_LookupIpInfo)
                menu.Items.Add("Trace Route (tracert)", Nothing, AddressOf NetworkMenu_TraceRoute)
                menu.Items.Add(New ToolStripSeparator())
                menu.Items.Add("Block Local Port (firewall)", Nothing, AddressOf NetworkMenu_BlockLocalPort)
                menu.Items.Add("Unblock Local Port (remove rule)", Nothing, AddressOf NetworkMenu_UnblockLocalPort)
                menu.Items.Add(New ToolStripSeparator())
                menu.Items.Add("Close Connection", Nothing, AddressOf NetworkMenu_CloseConnection)

            Case "SystemPipes"
                ' Row-specific actions first — only when the right-clicked
                ' row carries its NamedPipeServerInfo tag (set in
                ' ViewSystemNamedPipes).
                Dim pipeInfo As PipeAlpcEnumerator.NamedPipeServerInfo = Nothing
                If Dgv2.CurrentRow IsNot Nothing Then
                    pipeInfo = TryCast(Dgv2.CurrentRow.Tag, PipeAlpcEnumerator.NamedPipeServerInfo)
                End If
                If pipeInfo IsNot Nothing Then
                    menu.Items.Add("View Pipe Security (DACL)", Nothing, AddressOf SystemPipesMenu_ViewSecurity)
                    ' Peek is the only intrusive probe (opens a client
                    ' handle) — expose it as a submenu so the operator
                    ' picks a preview size explicitly. Each size item
                    ' carries its byte count in Tag; the handler reads it
                    ' back rather than parsing the label.
                    Dim peekItem As New ToolStripMenuItem("Peek Pipe Contents (connects to pipe)")
                    peekItem.DropDownItems.Add(New ToolStripMenuItem("Preview 512 B…", Nothing, AddressOf SystemPipesMenu_Peek) With {.Tag = 512})
                    peekItem.DropDownItems.Add(New ToolStripMenuItem("Preview 4 KB…", Nothing, AddressOf SystemPipesMenu_Peek) With {.Tag = 4096})
                    peekItem.DropDownItems.Add(New ToolStripMenuItem("Preview 32 KB…", Nothing, AddressOf SystemPipesMenu_Peek) With {.Tag = 32768})
                    menu.Items.Add(peekItem)
                    If pipeInfo.OwnerPid > 0 Then
                        menu.Items.Add($"Open Owner Process Handles (PID {pipeInfo.OwnerPid})", Nothing, AddressOf SystemPipesMenu_OpenOwnerHandles)
                    End If
                    menu.Items.Add(New ToolStripSeparator())
                End If

                menu.Items.Add("Highlight Suspicious Pipes", Nothing, AddressOf SystemPipesMenu_HighlightSuspicious)

                ' Two-way toggle scoped to CurrentProcessId: the operator
                ' opens the "all system pipes" view but usually only wants
                ' to see the ones belonging to the process they right-clicked
                ' on to get here.  Only offer the item when a PID is set
                ' (CurrentProcessId can legitimately be 0 in some launch
                ' paths) — otherwise the "filter to PID 0" text would be
                ' misleading.
                If CurrentProcessId > 0 Then
                    Dim anyPipeHidden As Boolean = False
                    For Each rr As DataGridViewRow In Dgv2.Rows
                        If Not rr.Visible Then anyPipeHidden = True : Exit For
                    Next
                    menu.Items.Add(
                        If(anyPipeHidden,
                           "Show All Pipes",
                           $"Show Only Pipes Owned By PID {CurrentProcessId}"),
                        Nothing, AddressOf SystemPipesMenu_ToggleFilterToCurrentPid)
                End If

            Case "Windows"
                Dim winRow = Dgv2.CurrentRow
                If winRow IsNot Nothing Then
                    Dim isVisible = If(winRow.Cells("colVisible").Value?.ToString(), "") = "Yes"
                    menu.Items.Add(If(isVisible, "Hide Window", "Show Window"), Nothing, AddressOf WindowsMenu_ToggleVisible)
                    menu.Items.Add("Bring To Front", Nothing, AddressOf WindowsMenu_BringToFront)
                    menu.Items.Add("Toggle Topmost", Nothing, AddressOf WindowsMenu_ToggleTopmost)
                    menu.Items.Add("Set Opacity…", Nothing, AddressOf WindowsMenu_SetOpacity)
                    menu.Items.Add("Rename Window Title…", Nothing, AddressOf WindowsMenu_RenameTitle)
                    menu.Items.Add("Send WM_CLOSE", Nothing, AddressOf WindowsMenu_SendClose)
                    menu.Items.Add("Screenshot Window", Nothing, AddressOf WindowsMenu_Screenshot)
                    menu.Items.Add(New ToolStripSeparator())
                    menu.Items.Add("Enumerate Child Controls", Nothing, AddressOf WindowsMenu_EnumerateChildren)
                    menu.Items.Add(New ToolStripSeparator())
                End If
                menu.Items.Add("Decode Style Flags", Nothing, AddressOf WindowsMenu_DecodeStyle)

            Case "HookScan"
                menu.Items.Add("Disassemble at VA", Nothing, AddressOf HookScanMenu_Disassemble)

            Case "Veh"
                menu.Items.Add("Disassemble at Decoded Handler", Nothing, AddressOf VehMenu_Disassemble)
                menu.Items.Add("Open Region In Hex Editor", Nothing, AddressOf VehMenu_HexEditor)

            Case "SehTable"
                menu.Items.Add("Disassemble at MinAddress", Nothing, AddressOf SehMenu_Disassemble)
                ' Only RF_CALLBACK rows have a real Callback pointer.  For
                ' any other type the field is either absent (RF_SORTED /
                ' RF_UNSORTED) or a garbage union slot (RF_KERNEL_DYNAMIC),
                ' so we only surface the "disassemble at callback" action
                ' when the row can actually deliver.
                Dim sehRow = Dgv2.CurrentRow
                If sehRow IsNot Nothing Then
                    Dim tCode = If(sehRow.Cells("colType").Value?.ToString(), "")
                    If tCode = "RF_CALLBACK" Then
                        menu.Items.Add("Disassemble at Callback", Nothing, AddressOf SehMenu_DisassembleCallback)
                    End If
                End If
                menu.Items.Add("Open Region In Hex Editor", Nothing, AddressOf SehMenu_HexEditor)
                menu.Items.Add(New ToolStripSeparator())
                Dim anyJitStubHidden As Boolean = False
                Dim anyJitHeapHidden As Boolean = False
                For Each rr As DataGridViewRow In Dgv2.Rows
                    If Not rr.Visible Then
                        If IsCoreClrJitRow(rr) Then anyJitStubHidden = True
                        If IsCoreClrJitHeapRow(rr) Then anyJitHeapHidden = True
                        If anyJitStubHidden AndAlso anyJitHeapHidden Then Exit For
                    End If
                Next
                menu.Items.Add(
                    If(anyJitStubHidden, "Show CoreCLR JIT Stubs", "Hide CoreCLR JIT Stubs"),
                    Nothing, AddressOf SehMenu_ToggleJitStubs)
                menu.Items.Add(
                    If(anyJitHeapHidden, "Show CoreCLR JIT Code Heaps", "Hide CoreCLR JIT Code Heaps"),
                    Nothing, AddressOf SehMenu_ToggleJitCodeHeaps)

            Case "ModuleIntegrity"
                menu.Items.Add("View PE Info", Nothing, AddressOf ModuleIntMenu_ViewPeInfo)
                Dim intRow = Dgv2.CurrentRow
                If intRow IsNot Nothing Then
                    Dim intStatus = If(intRow.Cells("colStatus").Value?.ToString(), "")
                    If intStatus = "TAMPERED" Then
                        menu.Items.Add("Show Tampered Bytes", Nothing, AddressOf ModuleIntMenu_ShowTamperedBytes)
                    End If
                End If

            Case "Authenticode"
                ' Offline check is what ViewAuthenticode already ran; the
                ' online CRL/OCSP pass costs a network round-trip and is
                ' opt-in per the same policy the Malware Scanner uses.
                menu.Items.Add("Check Revocation (Online)", Nothing, AddressOf AuthenticodeMenu_CheckRevocation)

            Case "Environment"
                menu.Items.Add("Copy All to Clipboard", Nothing, AddressOf EnvironmentMenu_CopyAll)

            Case "Token"
                Dim tokenRow = Dgv2.CurrentRow
                If tokenRow IsNot Nothing Then
                    Dim tokenField = If(tokenRow.Cells("colField").Value?.ToString(), "")
                    Dim tokenValue = If(tokenRow.Cells("colValue").Value?.ToString(), "")
                    If tokenField.StartsWith("  ") AndAlso tokenField.Trim().Length > 0 Then
                        If tokenValue = "Disabled" OrElse tokenValue = "Default-Enabled" Then
                            menu.Items.Add("Enable Privilege", Nothing, AddressOf TokenMenu_EnablePrivilege)
                        End If
                        If tokenValue = "Enabled" OrElse tokenValue = "Default-Enabled" Then
                            menu.Items.Add("Disable Privilege", Nothing, AddressOf TokenMenu_DisablePrivilege)
                        End If
                        menu.Items.Add(New ToolStripSeparator())
                    End If
                End If
                menu.Items.Add("Show Linked Token", Nothing, AddressOf TokenMenu_ShowLinkedToken)
                menu.Items.Add("Impersonate & Spawn Child…", Nothing, AddressOf TokenMenu_ImpersonateAndSpawn)

            Case "ManagedRuntime"
                ' CLR row — split by whether the selected module is a
                ' dynamic Reflection.Emit assembly (no on-disk file) or a
                ' PE-backed .NET assembly.  Both share the type / instance
                ' / heap / stacks tools; only the metadata-dump actions
                ' are gated to dynamic rows (for PE modules the metadata
                ' is already accessible from the file via the Modules view).
                Dim clrRow = Dgv2.CurrentRow
                Dim clrAsm As ClrRuntimeScanner.AssemblyRow = Nothing
                If clrRow IsNot Nothing Then
                    clrAsm = TryCast(clrRow.Tag, ClrRuntimeScanner.AssemblyRow)
                End If

                If clrAsm IsNot Nothing AndAlso clrAsm.IsDynamic Then
                    ' Dynamic-only actions — only path that gives operator
                    ' access to Reflection.Emit output.  Gate on the DAC
                    ' actually exposing a metadata blob: most dynamic
                    ' modules (DynamicMethod scratch assembly, RefEmit
                    ' with AssemblyBuilderAccess.Run) carry no readable
                    ' blob — the metadata lives in Reflection.Emit's
                    ' growable writer, not a stable VA region.  Hiding
                    ' the items beats offering an action that always
                    ' returns the same "length is zero" message.  "List
                    ' Types in Module" below works for those cases.
                    If clrAsm.MetadataAddress <> 0UL AndAlso clrAsm.MetadataLength <> 0UL Then
                        menu.Items.Add("Dump Metadata Blob to File…", Nothing, AddressOf ClrMenu_DumpMetadataToFile)
                        menu.Items.Add("View Metadata Blob in Hex Editor", Nothing, AddressOf ClrMenu_ViewMetadataInHex)
                        menu.Items.Add(New ToolStripSeparator())
                    End If
                End If

                ' PE-backed .NET actions — identical to the Modules view
                ' entries, but reached from the Managed Runtime grid where
                ' the module path lives on the AssemblyRow tag (column 1
                ' is Flavor here, not Path, so the shared handlers that
                ' read Cells(1) can't be reused directly).  Gated on
                ' having a real on-disk file; dynamic modules fail that
                ' test naturally.
                If clrAsm IsNot Nothing AndAlso clrAsm.IsPEFile _
                    AndAlso Not String.IsNullOrWhiteSpace(clrAsm.ModulePath) _
                    AndAlso IO.File.Exists(clrAsm.ModulePath) Then
                    menu.Items.Add("Decompile (.NET)", Nothing, AddressOf ClrMenu_DecompileNet)
                    menu.Items.Add("View .NET Metadata", Nothing, AddressOf ClrMenu_ViewDotNetMetadata)
                    menu.Items.Add("Disassemble .text Section", Nothing, AddressOf ClrMenu_DisassembleDotText)
                    menu.Items.Add(New ToolStripSeparator())
                End If

                ' Per-module CLR tools — work for any row.
                menu.Items.Add("List Types in Module", Nothing, AddressOf ClrMenu_ListTypes)
                menu.Items.Add("GC Heap Instances of This Module's Types", Nothing, AddressOf ClrMenu_EnumerateInstances)
                menu.Items.Add(New ToolStripSeparator())

                ' Process-wide CLR tools — row-independent.
                menu.Items.Add("CLR Heap Summary (process-wide)", Nothing, AddressOf ClrMenu_HeapSummary)
                menu.Items.Add("Enumerate Pinned Objects (process-wide)", Nothing, AddressOf ClrMenu_EnumeratePinned)
                menu.Items.Add("Managed Call Stacks (all threads)", Nothing, AddressOf ClrMenu_ManagedCallStacks)

        End Select

        If menu.Items.Count = 0 Then
            e.Cancel = True
        End If

    End Sub

    Private Sub SharedMenu_ViewFileAccessInfo(sender As Object, e As EventArgs)

        Dim path = ResolveTargetPath()
        If String.IsNullOrWhiteSpace(path) OrElse Not File.Exists(path) Then
            AppUtils.Log("PE", "No valid PE file currently loaded.")
            Return
        End If
        Dim fileInfo = HandleEnumerator.GetFileAccessInfo(path)

        If fileInfo.Success Then
            Dim faResults As String = ""
            faResults &= $"File: {fileInfo.FilePath}" & vbCrLf
            faResults &= $"Owner: {fileInfo.OwnerAccountName}" & vbCrLf
            For Each rule In fileInfo.Rules
                faResults &= $"{rule.AceType,-6} {rule.AccountName,-30} {rule.FriendlySummary} ({rule.AccessMaskHex})" & vbCrLf
            Next
            ShowValuePreviewPopup($"File Access Info — {fileInfo.FilePath}", faResults)
        Else
            AppUtils.Log("AccessInfo", $"GetFileAccessInfo failed: {fileInfo.ErrorMessage}")
        End If
    End Sub

    Private Sub PeInfoMenu_OpenPeFile(sender As Object, e As EventArgs)
        ' Force the file picker regardless of which process is currently loaded.
        OpenOrViewPEInfo(-1)
    End Sub

    Private Sub SharedMenu_ViewStrings(sender As Object, e As EventArgs)
        Dim path = ResolveTargetPath()
        If String.IsNullOrWhiteSpace(path) OrElse Not IO.File.Exists(path) Then
            AppUtils.Log("Strings", "No valid PE file available for string extraction.")
            Return
        End If
        Me.Cursor = Cursors.WaitCursor
        Dim pe As PeInspector.PeFileInfo
        Try
            pe = GetOrParsePe(path)
        Finally
            Me.Cursor = Cursors.Default
        End Try
        If pe Is Nothing OrElse Not pe.IsValidPe Then
            AppUtils.Log("Strings", "Could not parse PE file for string extraction.")
            Return
        End If
        Dim result = PeInspector.ExtractStrings(pe:=pe, minLength:=4, debugAction:=AddressOf AppUtils.Log)

        If Not result.Success Then
            AppUtils.Log("Strings", "Failed to extract: " & result.ErrorMessage)
            Return
        End If

        If result.Truncated Then
            AppUtils.Log("Strings", $"SharedMenu_ViewStrings: stopped at {result.Strings.Count} string(s) — the file contains more than that; results are partial.")
        End If

        Dim dpiScale As Single = Me.DeviceDpi / 96.0!
        Dim dlgW As Integer = CInt(Math.Round(600 * dpiScale))
        Dim dlgH As Integer = CInt(Math.Round(620 * dpiScale))

        Dim dlg As New Form() With {
        .Text = $"Strings — {System.IO.Path.GetFileName(result.FilePath)} ({result.Strings.Count}{If(result.Truncated, "+", "")} found)",
        .Size = New Drawing.Size(dlgW, dlgH),
        .MinimumSize = New Drawing.Size(dlgW, dlgH),
        .StartPosition = FormStartPosition.CenterParent,
        .FormBorderStyle = FormBorderStyle.Sizable,
        .MaximizeBox = True,
        .MinimizeBox = False,
        .AutoScaleMode = AutoScaleMode.Dpi,
        .AutoScaleDimensions = New Drawing.SizeF(96.0!, 96.0!)
    }

        ' ── Outer layout: search bar, grid, status/close ────────────────────────
        '   Row 0: filter TextBox   (AutoSize)
        '   Row 1: DataGridView     (*)
        '   Row 2: status label + Close button (AutoSize)
        Dim tbl As New TableLayoutPanel() With {
        .Dock = DockStyle.Fill,
        .ColumnCount = 1,
        .RowCount = 3,
        .Padding = New Padding(8)
    }
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))          ' filter
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))   ' grid
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))          ' bottom bar
        dlg.Controls.Add(tbl)

        ' ── Filter row: TextBox + Search button ─────────────────────────────────
        Dim filterRow As New TableLayoutPanel() With {
        .Dock = DockStyle.Fill,
        .ColumnCount = 2,
        .RowCount = 1,
        .AutoSize = True,
        .Margin = New Padding(0, 0, 0, 6)
    }
        filterRow.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        filterRow.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        filterRow.RowStyles.Add(New RowStyle(SizeType.AutoSize))

        Dim txtFilter As New TextBox() With {
        .Dock = DockStyle.Fill,
        .PlaceholderText = "Filter strings…"
    }
        Dim btnSearch As New Button() With {
        .Text = "Search",
        .Size = New Drawing.Size(CInt(Math.Round(75 * dpiScale)), CInt(Math.Round(24 * dpiScale))),
        .Margin = New Padding(6, 0, 0, 0)
    }
        filterRow.Controls.Add(txtFilter, 0, 0)
        filterRow.Controls.Add(btnSearch, 1, 0)
        tbl.Controls.Add(filterRow, 0, 0)

        ' ── DataGridView ────────────────────────────────────────────────────────
        ' DisableResizing avoids re-measuring header text on every layout pass.
        ' The headers are fixed strings so AutoSize is pure waste here.
        Dim dgv As New DataGridView() With {
        .Dock = DockStyle.Fill,
        .ReadOnly = True,
        .VirtualMode = True,
        .AllowUserToAddRows = False,
        .AllowUserToDeleteRows = False,
        .AllowUserToResizeRows = False,
        .MultiSelect = False,
        .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
        .RowHeadersVisible = False,
        .AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.None,
        .ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing,
        .ColumnHeadersHeight = CInt(Math.Round(24 * dpiScale)),
        .Font = New Drawing.Font("Courier New", 9.0!),
        .Margin = New Padding(0, 0, 0, 6),
        .ClipboardCopyMode = DataGridViewClipboardCopyMode.EnableWithoutHeaderText
    }

        ' Enable double-buffering to eliminate flicker on large result sets,
        ' consistent with every other DGV in the project.
        AppUtils.EnableDoubleBuffering(dgv)

        dgv.Columns.Add(New DataGridViewTextBoxColumn() With {
        .Name = "colOffset",
        .HeaderText = "Offset",
        .Width = CInt(Math.Round(90 * dpiScale)),
        .SortMode = DataGridViewColumnSortMode.Programmatic,
        .DefaultCellStyle = New DataGridViewCellStyle() With {.Alignment = DataGridViewContentAlignment.MiddleRight}
    })
        dgv.Columns.Add(New DataGridViewTextBoxColumn() With {
        .Name = "colEncoding",
        .HeaderText = "Enc",
        .Width = CInt(Math.Round(58 * dpiScale)),
        .SortMode = DataGridViewColumnSortMode.Programmatic
    })
        dgv.Columns.Add(New DataGridViewTextBoxColumn() With {
        .Name = "colSection",
        .HeaderText = "Section",
        .Width = CInt(Math.Round(80 * dpiScale)),
        .SortMode = DataGridViewColumnSortMode.Programmatic
    })
        dgv.Columns.Add(New DataGridViewTextBoxColumn() With {
        .Name = "colValue",
        .HeaderText = "String",
        .Width = 500,
        .SortMode = DataGridViewColumnSortMode.Programmatic
    })
        tbl.Controls.Add(dgv, 0, 1)

        ' ── Virtual mode data source ────────────────────────────────────────────
        ' currentRows always points at whichever list (full or filtered) is
        ' currently being displayed. The grid never materializes a
        ' DataGridViewRow per entry — it asks for cell values only for the
        ' rows actually scrolled into view, so the row count here can be in
        ' the hundreds of thousands without the UI thread stalling.
        Dim currentRows As List(Of PeInspector.StringEntry) = result.Strings

        AddHandler dgv.CellValueNeeded, Sub(vs As Object, ve As DataGridViewCellValueEventArgs)
                                            If ve.RowIndex < 0 OrElse ve.RowIndex >= currentRows.Count Then Return
                                            Dim entry = currentRows(ve.RowIndex)
                                            Select Case ve.ColumnIndex
                                                Case 0 : ve.Value = $"0x{entry.Offset:X8}"
                                                Case 1 : ve.Value = entry.Encoding
                                                Case 2 : ve.Value = entry.Section
                                                Case 3 : ve.Value = entry.Value
                                            End Select
                                        End Sub

        ' ── Bottom bar: status label + Export/Close buttons ──────────────────────
        Dim bottomPanel As New TableLayoutPanel() With {
        .Dock = DockStyle.Fill,
        .ColumnCount = 3,
        .RowCount = 1,
        .AutoSize = True,
        .Margin = New Padding(0)
    }
        bottomPanel.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        bottomPanel.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        bottomPanel.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        bottomPanel.RowStyles.Add(New RowStyle(SizeType.AutoSize))

        Dim lblStatus As New Label() With {
        .Dock = DockStyle.Fill,
        .TextAlign = Drawing.ContentAlignment.MiddleLeft,
        .Text = $"{result.Strings.Count} String(s)",
        .AutoSize = False
    }
        bottomPanel.Controls.Add(lblStatus, 0, 0)

        Dim btnW As Integer = CInt(Math.Round(88 * dpiScale))
        Dim btnH As Integer = CInt(Math.Round(30 * dpiScale))

        Dim btnExport As New Button() With {
        .Text = "Export…",
        .Size = New Drawing.Size(btnW, btnH),
        .Margin = New Padding(0, 0, 6, 0)
    }
        bottomPanel.Controls.Add(btnExport, 1, 0)

        Dim btnClose As New Button() With {
        .Text = "Close",
        .Size = New Drawing.Size(btnW, btnH),
        .Margin = New Padding(0, 0, 0, 0),
        .DialogResult = DialogResult.Cancel
    }
        bottomPanel.Controls.Add(btnClose, 2, 0)
        tbl.Controls.Add(bottomPanel, 0, 2)

        dlg.CancelButton = btnClose

        ' Exports whatever is currently in the grid (i.e. the active filter,
        ' if any) — clear the filter first to export everything. Reuses the
        ' same JSON exporter used elsewhere in the app; it walks dgv.Rows and
        ' reads FormattedValue per cell, which works fine against a
        ' virtual-mode grid since that still raises CellValueNeeded per cell.
        AddHandler btnExport.Click, Sub(xs As Object, xe As EventArgs)
                                        Dim filepicker As New SaveFileDialog() With {
                                            .Title = "Export Strings to JSON File",
                                            .Filter = "JSON Files (*.json)|*.json|All Files (*.*)|*.*",
                                            .DefaultExt = "json",
                                            .FileName = "strings.json",
                                            .OverwritePrompt = True,
                                            .AddExtension = True
                                        }
                                        If filepicker.ShowDialog(dlg) = DialogResult.OK Then
                                            dlg.Cursor = Cursors.WaitCursor
                                            Dim bRet = AppUtils.ExportDgvToJsonFile(filepicker.FileName, dgv, Me.Text)
                                            dlg.Cursor = Cursors.Default
                                            If bRet Then
                                                AppUtils.Log("Strings", $"Exported {dgv.RowCount} string(s) to {filepicker.FileName}")
                                            Else
                                                AppUtils.Log("Strings", $"Failed to export to {filepicker.FileName}")
                                                MessageBox.Show(dlg, "Failed to export strings — see the log for details.",
                                                                 "Export Failed", MessageBoxButtons.OK, MessageBoxIcon.Error)
                                            End If
                                        End If
                                    End Sub

        ' ── Populate helpers ────────────────────────────────────────────────────
        Dim allStrings = result.Strings

        Dim PopulateGrid As Action(Of String) =
        Sub(filter As String)
            currentRows = If(String.IsNullOrWhiteSpace(filter),
                             allStrings,
                             allStrings.Where(Function(s) s.Value.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0).ToList())

            ' In virtual mode, changing RowCount is all that's needed — the
            ' grid re-queries CellValueNeeded for whatever rows are visible,
            ' so there's no per-row work to do here regardless of how many
            ' entries currentRows holds.
            dgv.RowCount = 0
            dgv.RowCount = currentRows.Count

            lblStatus.Text = If(String.IsNullOrWhiteSpace(filter),
                                $"{currentRows.Count} string(s)" & If(result.Truncated, " — capped, more exist in the file", ""),
                                $"{currentRows.Count} of {allStrings.Count} string(s)")
        End Sub

        ' Initial fill (no filter)
        PopulateGrid(String.Empty)

        ' Search fires on button click or Enter in the textbox — never automatically.
        AddHandler btnSearch.Click, Sub(bs As Object, be As EventArgs)
                                        PopulateGrid(txtFilter.Text)
                                    End Sub
        AddHandler txtFilter.KeyDown, Sub(ks As Object, ke As KeyEventArgs)
                                          If ke.KeyCode = Keys.Enter Then
                                              ke.SuppressKeyPress = True
                                              PopulateGrid(txtFilter.Text)
                                          End If
                                      End Sub

        dlg.AcceptButton = btnSearch
        dlg.ShowDialog(Me)
    End Sub

    ' Shared malware scan for Module and PEInfo views. CurrentProcessId is
    ' passed either way so the scanner's process-context pass can walk the
    ' hosting process's ancestor chain (may be 0 when a PE was opened from
    ' disk without a running process behind it).
    Private Async Sub SharedMenu_ScanForMalware(sender As Object, e As EventArgs)
        Dim path = ResolveTargetPath()
        If String.IsNullOrWhiteSpace(path) OrElse Not IO.File.Exists(path) Then
            AppUtils.Log("MalwareScanner", "No valid file path for malware scan.")
            Return
        End If
        Await ProcessActions.ScanMalwareAtPath(path, Me, _log, CurrentProcessId)
    End Sub

    ' Opens the API hash resolver with this DLL preselected as the scope.
    ' The user pastes the hash they saw in disassembly / shellcode; the
    ' resolver walks this module's exports through the variant matrix.
    Private Sub ModuleMenu_ResolveApiHash(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim modulePath = Dgv2.CurrentRow.Cells(1).Value?.ToString()
        If String.IsNullOrWhiteSpace(modulePath) OrElse Not IO.File.Exists(modulePath) Then
            AppUtils.Log("Display", "No valid module path in selected row.")
            Return
        End If
        ProcessActions.ShowApiHashResolver(Me, modulePath, "", CurrentProcessId)
    End Sub

    ' Invoked from Module and PEInfo context menus for "View Entropy /
    ' Sections Chart...". When called from PEInfo, GetOrParsePe returns the
    ' cached parse populated by ViewPeInfo — the chart opens without
    ' re-reading the file. From Module, it parses the module on disk.
    Private Async Sub SharedMenu_ViewPeCharts(sender As Object, e As EventArgs)
        Dim path = ResolveTargetPath()
        If String.IsNullOrWhiteSpace(path) OrElse Not IO.File.Exists(path) Then
            AppUtils.Log("PE", "Invalid PE file.")
            Return
        End If

        Me.Cursor = Cursors.WaitCursor
        Dim pe As PeInspector.PeFileInfo = Nothing

        Try
            Await Task.Run(Sub() pe = GetOrParsePe(path))
        Catch ex As Exception
            AppUtils.Log("PeCharts", $"Failed to parse PE: {ex.Message}")
            Return
        Finally
            Me.Cursor = Cursors.Default
        End Try

        If pe Is Nothing OrElse Not pe.IsValidPe Then
            AppUtils.Log("PeCharts", "Could not parse PE file.")
            Return
        End If

        Try
            Dim chartsForm As New PeChartsForm(pe) With {
                .StartPosition = FormStartPosition.Manual,
                .Location = New Point(Me.Left + 60, Me.Top - 100)
            }
            chartsForm.Show()
        Catch ex As Exception
            AppUtils.Log("PeCharts", $"Failed to open the charts window: {ex.Message}")
        End Try
    End Sub

    Private Sub ModuleMenu_EjectDll(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return

        ' Manual-mapped rows carry no on-disk FileName — the eject path is
        ' completely different (no PEB.Ldr entry to FreeLibrary), so branch
        ' before VerifyIsDll (which reads Path.GetExtension on an empty string).
        Dim mi = TryCast(Dgv2.CurrentRow.Tag, ProcessModuleSnapshot.ModuleRecord)
        If mi IsNot Nothing AndAlso mi.IsManualMapped Then
            EjectManualMappedFromDgv(mi)
            Return
        End If

        Dim modulePath = Dgv2.CurrentRow.Cells(1).Value?.ToString()

        If Not VerifyIsDll(modulePath) Then Return

        Dim msgresult = MessageBox.Show(Me, $"Are you sure you want to eject {modulePath} from PID {CurrentProcessId}?",
                                    "Confirm DLL Ejection", MessageBoxButtons.YesNo, MessageBoxIcon.Warning)
        Select Case msgresult
            Case DialogResult.Yes
                Dim result = XExeAndXDll.EjectDll(CurrentProcessId, modulePath, debugAction:=_log)

                If result.Succeeded Then
                    AppUtils.Log("Eject", $"Successfully ejected {modulePath} from PID {CurrentProcessId}.")
                    Dgv2.Rows.Remove(Dgv2.CurrentRow)
                Else
                    AppUtils.Log("Eject", $"Failed to eject {modulePath} from PID {CurrentProcessId}. {result.Message}")
                End If

            Case DialogResult.No
                AppUtils.Log("Eject", "DLL ejection cancelled by user.")
                Return

        End Select
    End Sub

    Private Sub EjectManualMappedFromDgv(mi As ProcessModuleSnapshot.ModuleRecord)
        Dim baseVal As Long = mi.BaseAddress.ToInt64()
        If baseVal = 0 Then
            AppUtils.Log("Eject", "Manual-map eject: row has no BaseAddress.")
            Return
        End If

        Dim displayName As String = If(String.IsNullOrEmpty(mi.Name), "<manual-mapped>", mi.Name)
        Dim prompt As String =
            $"Eject manually mapped DLL '{displayName}' at 0x{baseVal:X} from PID {CurrentProcessId}?" &
            Environment.NewLine & Environment.NewLine &
            "This will call DllMain(DLL_PROCESS_DETACH), unregister exception data, " &
            "and free the image. Any thread still running inside the DLL will crash."

        If MessageBox.Show(Me, prompt, "Confirm Manual-Map Ejection",
                           MessageBoxButtons.YesNo, MessageBoxIcon.Warning) <> DialogResult.Yes Then
            AppUtils.Log("Eject", "Manual-map ejection cancelled by user.")
            Return
        End If

        Dim result = XExeAndXDll.EjectDllManualMap(CurrentProcessId, New IntPtr(baseVal),
                                                    debugAction:=_log)
        If result.Succeeded Then
            AppUtils.Log("Eject", $"Successfully ejected manual-mapped '{displayName}' at 0x{baseVal:X} " &
                         $"from PID {CurrentProcessId}.")
            Dgv2.Rows.Remove(Dgv2.CurrentRow)
        Else
            AppUtils.Log("Eject", $"Failed to eject manual-mapped '{displayName}' at 0x{baseVal:X} " &
                         $"from PID {CurrentProcessId}. {result.Message}")
        End If
    End Sub

    ' Pops the standard Windows Explorer "Properties" dialog for the current
    ' row's on-disk file.  Works from any view ResolveTargetPath handles
    ' (currently Module and PEInfo).
    Public Sub SharedMenu_ShowFileProperties(sender As Object, e As EventArgs)
        Dim path = ResolveTargetPath()
        If String.IsNullOrWhiteSpace(path) Then
            AppUtils.Log("FileInfo", "No file path available for the selected row.")
            Return
        End If
        ProcessActions.ShowFileProperties(path, Me)
    End Sub

    ' Shared hex-view for Module and PEInfo views.
    Public Sub SharedMenu_OpenInHexEditor(sender As Object, e As EventArgs)
        ' Manual-mapped modules have no on-disk file — read the mapped image
        ' from the target's address space and hand bytes to the memory-mode
        ' hex editor instead.  Writeback via WriteProcessMemory still works
        ' because we pass CurrentProcessId, so the operator can patch bytes
        ' live, same as on an in-process memory region.
        If CurrentViewMode = "Module" AndAlso Dgv2.CurrentRow IsNot Nothing Then
            Dim mi = TryCast(Dgv2.CurrentRow.Tag, ProcessModuleSnapshot.ModuleRecord)
            If mi IsNot Nothing AndAlso mi.IsManualMapped Then
                Dim baseVa As Long = mi.BaseAddress.ToInt64()
                Me.Cursor = Cursors.WaitCursor
                Dim bytes As Byte() = Nothing
                Try
                    bytes = HandleEnumerator.ReadMappedImage(CurrentProcessId, baseVa, mi.Size, _log)
                Finally
                    Me.Cursor = Cursors.Default
                End Try
                If bytes Is Nothing Then
                    AppUtils.Log("HexEditor", "Could not read manual-mapped image bytes.")
                    Return
                End If
                Dim f As New HexEditorForm With {
                    .StartPosition = FormStartPosition.Manual,
                    .Location = New Point(Me.Left + 60, Me.Top - 100)
                }
                f.Show()
                f.LoadBytes(bytes,
                            $"{mi.Name} [manual-mapped @ 0x{baseVa:X}]",
                            baseVa,
                            CurrentProcessId)
                Return
            End If
        End If

        Dim path = ResolveTargetPath()
        If String.IsNullOrWhiteSpace(path) Then
            AppUtils.Log("HexEditor", "No file path available for hex view.")
            Return
        End If
        Dim fFile As New HexEditorForm With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Me.Left + 60, Me.Top - 100)
        }
        fFile.Show()
        fFile.LoadFile(path)
    End Sub

    ' Writes pe.FileBytes[Overlay.OverlayOffset .. end] to a user-picked file.
    ' Works from Module and PEInfo views: resolves the target path, parses
    ' (or re-uses the cached parse), and only proceeds when an overlay is
    ' actually present.
    Private Sub SharedMenu_ExtractOverlay(sender As Object, e As EventArgs)
        Dim path = ResolveTargetPath()
        If String.IsNullOrWhiteSpace(path) OrElse Not IO.File.Exists(path) Then
            AppUtils.Log("PE", "Extract Overlay: no valid PE file selected.")
            Return
        End If

        Me.Cursor = Cursors.WaitCursor
        Dim pe As PeInspector.PeFileInfo
        Try
            pe = GetOrParsePe(path)
        Finally
            Me.Cursor = Cursors.Default
        End Try

        If pe Is Nothing OrElse Not pe.IsValidPe OrElse
           pe.Overlay Is Nothing OrElse Not pe.Overlay.HasOverlay Then
            AppUtils.Log("PE", "Extract Overlay: selected PE has no overlay.")
            Return
        End If

        Dim srcName As String = IO.Path.GetFileNameWithoutExtension(path)
        Using sfd As New SaveFileDialog() With {
            .Title = "Extract Overlay",
            .Filter = "Binary (*.bin)|*.bin|All Files (*.*)|*.*",
            .DefaultExt = "bin",
            .FileName = $"{srcName}.overlay.bin",
            .OverwritePrompt = True,
            .AddExtension = True
        }
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return
            Me.Cursor = Cursors.WaitCursor
            Dim res = PeInspector.ExtractOverlayToFile(pe, sfd.FileName, AddressOf AppUtils.Log)
            Me.Cursor = Cursors.Default
            If res.Success Then
                AppUtils.Log("PE", $"Extracted {res.BytesWritten} overlay byte(s) from {path} → {sfd.FileName}")
            Else
                AppUtils.Log("PE", $"Overlay extraction failed for {sfd.FileName} — see prior log entry for cause.")
            End If
        End Using
    End Sub

    ' Context-menu handler for MemRegion view.
    ' Reads the full selected memory region live from the target process,
    ' then hands the raw bytes to Form4's LoadBytes entry-point.
    Private Async Sub MemRegMenu_OpenInHexEditor(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return

        ' Col 0 = "0x<hex address>", Col 1 = "0x<size> (N KB)" or "0x<size> (N B)"
        Dim baseStr As String = If(Dgv2.CurrentRow.Cells(0).Value?.ToString(), "").Trim()
        Dim sizeStr As String = If(Dgv2.CurrentRow.Cells(1).Value?.ToString(), "").Trim()

        ' ── Parse base address ────────────────────────────────────────────────
        If baseStr.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then
            baseStr = baseStr.Substring(2)
        End If

        Dim baseAddr As Long
        If Not Long.TryParse(baseStr, NumberStyles.HexNumber,
                             CultureInfo.InvariantCulture, baseAddr) Then
            AppUtils.Log("Memory", $"Could not parse base address: {Dgv2.CurrentRow.Cells(0).Value}")
            Return
        End If

        ' ── Parse region size: take the hex token before the first space ─────
        Dim sizeHex As String = sizeStr
        Dim spaceIdx As Integer = sizeStr.IndexOf(" "c)
        If spaceIdx > 0 Then sizeHex = sizeStr.Substring(0, spaceIdx).Trim()
        If sizeHex.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then
            sizeHex = sizeHex.Substring(2)
        End If

        Dim regionSize As Long
        If Not Long.TryParse(sizeHex, NumberStyles.HexNumber,
                             CultureInfo.InvariantCulture, regionSize) OrElse
           regionSize <= 0 Then
            AppUtils.Log("Memory", $"Could not parse region size: {Dgv2.CurrentRow.Cells(1).Value}")
            Return
        End If

        ' ── Safety cap: refuse to read more than 256 MB at once ──────────────
        Const MaxReadBytes As Long = 256 * 1024 * 1024L
        Dim readLen As Long = Math.Min(regionSize, MaxReadBytes)
        If regionSize > MaxReadBytes Then
            AppUtils.Log("Memory", $"Region is {regionSize \ (1024 * 1024)} MB — capping read to 256 MB.")
        End If

        AppUtils.Log("Memory", $"Reading {readLen} bytes from 0x{baseAddr:X16} in PID {CurrentProcessId}…")
        Me.Cursor = Cursors.WaitCursor

        Dim bytes As Byte() = Nothing
        Try
            bytes = Await Task.Run(Function()
                                       Return XExeAndXDll.ReadProcessBytes(
                                           CurrentProcessId, New IntPtr(baseAddr), CInt(readLen))
                                   End Function)
        Catch ex As Exception
            AppUtils.Log("Memory", $"Failed to read memory region: {ex.Message}")
            Return
        Finally
            Me.Cursor = Cursors.Default
        End Try

        If bytes Is Nothing OrElse bytes.Length = 0 Then
            AppUtils.Log("Memory", "No bytes returned — region may no longer be readable.")
            Return
        End If

        AppUtils.Log("Memory", $"Read {bytes.Length} bytes. Opening hex editor…")

        ' ── Open (or reuse) Form4, load raw bytes ────────────────────────────
        Dim title As String = $"PID {CurrentProcessId}  @  0x{baseAddr:X16}"
        Dim f As New HexEditorForm With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Me.Left + 60, Me.Top - 100)
        }
        f.Show()
        f.LoadBytes(bytes, title, baseAddr, CurrentProcessId)
    End Sub

    ' Opens the per-heap summary window (base / committed / block counts /
    ' Heap Flags). Populated from the same _heapSummaries built during
    ' EnumerateHeap so it never runs a second heap walk.
    Private Sub HeapMenu_ShowHeapSummary(sender As Object, e As EventArgs)
        If _heapSummaries Is Nothing OrElse _heapSummaries.Count = 0 Then
            AppUtils.Log("Heap", "No heap summaries available — enumeration may have been skipped or blocked.")
            Return
        End If
        Dim f As New HeapSummaryForm(CurrentProcessId, _heapSummaries) With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Me.Left + 40, Me.Top + 40)
        }
        f.Show(Me)
    End Sub

    ' Context-menu handler for Heap view.
    ' Col 1 = "0x<hex address>", Col 2 = decimal block size.
    Private Async Sub HeapMenu_OpenBlockInHexEditor(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return

        Dim addrStr As String = If(Dgv2.CurrentRow.Cells(1).Value?.ToString(), "").Trim()
        Dim sizeStr As String = If(Dgv2.CurrentRow.Cells(2).Value?.ToString(), "").Trim()

        If addrStr.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then
            addrStr = addrStr.Substring(2)
        End If

        Dim blockAddr As Long
        If Not Long.TryParse(addrStr, NumberStyles.HexNumber,
                             CultureInfo.InvariantCulture, blockAddr) Then
            AppUtils.Log("Heap", $"Could not parse heap block address: {Dgv2.CurrentRow.Cells(1).Value}")
            Return
        End If

        Dim blockSize As Long
        If Not Long.TryParse(sizeStr, NumberStyles.None,
                             CultureInfo.InvariantCulture, blockSize) OrElse blockSize <= 0 Then
            AppUtils.Log("Heap", $"Could not parse heap block size: {Dgv2.CurrentRow.Cells(2).Value}")
            Return
        End If

        Const MaxReadBytes As Long = 256 * 1024 * 1024L
        Dim readLen As Long = Math.Min(blockSize, MaxReadBytes)
        If blockSize > MaxReadBytes Then
            AppUtils.Log("Heap", $"Block is {blockSize \ (1024 * 1024)} MB — capping read to 256 MB.")
        End If

        AppUtils.Log("Heap", $"Reading {readLen} bytes from heap block 0x{blockAddr:X16} in PID {CurrentProcessId}…")
        Me.Cursor = Cursors.WaitCursor

        Dim bytes As Byte() = Nothing
        Try
            bytes = Await Task.Run(Function()
                                       Return XExeAndXDll.ReadProcessBytes(
                                           CurrentProcessId, New IntPtr(blockAddr), CInt(readLen))
                                   End Function)
        Catch ex As Exception
            AppUtils.Log("Heap", $"Failed to read heap block: {ex.Message}")
            Return
        Finally
            Me.Cursor = Cursors.Default
        End Try

        If bytes Is Nothing OrElse bytes.Length = 0 Then
            AppUtils.Log("Heap", "No bytes returned — block may have been freed.")
            Return
        End If

        AppUtils.Log("Memory", $"Read {bytes.Length} bytes. Opening hex editor…")

        Dim title As String = $"PID {CurrentProcessId}  heap  @  0x{blockAddr:X16}"
        Dim f As New HexEditorForm With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Me.Left + 60, Me.Top - 100)
        }
        f.Show()
        f.LoadBytes(bytes, title, blockAddr, CurrentProcessId)
    End Sub

    Public Async Function ShowProcModules(pid As Integer) As Task
        If Not VerifyProcExists(pid) Then Return

        Me.Text = $"Modules For PID: {pid}"
        Me.CurrentProcessId = pid
        Me.CurrentViewMode = "Module"

        Me.Cursor = Cursors.WaitCursor

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()

        Me.Dgv2.Columns.AddRange(New DataGridViewColumn() {
            New DataGridViewTextBoxColumn With {.HeaderText = "Name", .ReadOnly = True, .MinimumWidth = 8, .Width = 250},
            New DataGridViewTextBoxColumn With {.HeaderText = "Filename", .ReadOnly = True, .MinimumWidth = 8, .Width = 450},
            New DataGridViewTextBoxColumn With {.HeaderText = "BaseAddress", .ReadOnly = True, .MinimumWidth = 8, .Width = 175},
            New DataGridViewTextBoxColumn With {.HeaderText = "ModuleMemorySize(bytes)", .ReadOnly = True, .MinimumWidth = 8, .Width = 175}
        })

        Try
            ' Enumerate modules off the UI thread — CreateToolhelp32Snapshot can block briefly.
            Dim modules = Await Task.Run(Function()
                                             Return ProcessModuleSnapshot.Enumerate(pid, IntPtr.Zero, True, _log)
                                         End Function)

            Dim rowList As New List(Of DataGridViewRow)(modules.Count)
            For Each m In modules
                Dim row As New DataGridViewRow()
                Dim baseHex = "0x" & m.BaseAddress.ToInt64().ToString("X")
                row.CreateCells(Me.Dgv2, m.Name, m.FullPath, baseHex, m.Size)
                row.Tag = m
                If m.IsManualMapped Then
                    row.DefaultCellStyle.ForeColor = Drawing.Color.Firebrick
                    row.DefaultCellStyle.SelectionForeColor = Drawing.Color.Firebrick
                End If
                rowList.Add(row)
            Next

            Me.Dgv2.SuspendLayout()
            Try
                If rowList.Count > 0 Then Me.Dgv2.Rows.AddRange(rowList.ToArray())
            Finally
                Me.Dgv2.ResumeLayout()
            End Try

            Me.Cursor = Cursors.Default
            AppUtils.Log("Modules", $"Found {modules.Count} modules for PID {pid}")

        Catch ex As ArgumentException
            Me.Cursor = Cursors.Default
            AppUtils.Log("Display", $"Process {pid} no longer exists.")

        Catch ex As Exception
            Me.Cursor = Cursors.Default
            AppUtils.Log("Modules", $"ERROR in ShowProcModules for PID {pid}: {ex.GetType.Name}: {ex.Message}")

        Finally
            Me.Cursor = Cursors.Default
        End Try
    End Function

    Public Async Function ShowProcHandles(pid As Integer) As Task
        If Not VerifyProcExists(pid) Then
            Return
        End If

        Dim bShowAll As Boolean
        Dim msgRet As DialogResult = MessageBox.Show(Me, "Include handles with no name?", "ShowProcHandles", MessageBoxButtons.YesNoCancel)
        Select Case msgRet
            Case DialogResult.Yes
                bShowAll = True
            Case DialogResult.No
                bShowAll = False
            Case DialogResult.Cancel
                Return
        End Select

        Me.Text = "Handles for PID: " & pid.ToString
        Me.CurrentProcessId = pid
        Me.CurrentViewMode = "Handle"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()

        Dim colHandle As New DataGridViewTextBoxColumn With {.HeaderText = "Handle", .ReadOnly = True, .Width = 125}
        Dim colType As New DataGridViewTextBoxColumn With {.HeaderText = "Type", .ReadOnly = True, .Width = 175}
        Dim colAccess As New DataGridViewTextBoxColumn With {.HeaderText = "Access", .ReadOnly = True, .Width = 100}
        Dim colName As New DataGridViewTextBoxColumn With {.HeaderText = "Name", .ReadOnly = True, .Width = 500}

        Me.Dgv2.Columns.AddRange(New DataGridViewColumn() {colHandle, colType, colAccess, colName})

        Me.Cursor = Cursors.WaitCursor
        Try
            ' EnumerateHandlesForProcess(includeNames:=True) walks
            ' NtQueryInformationProcess(ProcessHandleInformation) rather than
            ' the system-wide handle table, and drives the name-query pass
            ' through the shared worker pool with a wall-clock cap.  Can still
            ' take seconds on wide targets — off the UI thread.
            Dim handleList As List(Of HandleInfo) = Await Task.Run(Function()
                                                                       Return HandleEnumerator.EnumerateHandlesForProcess(pid, includeNames:=True, debugAction:=_log)
                                                                   End Function)

            If handleList.Count = 0 Then
                AppUtils.Log("Handles", $"No handles found for PID {pid}. Try running as Administrator.")
            Else
                Dim rowList As New List(Of DataGridViewRow)

                For Each h As HandleInfo In handleList
                    ' Use IsNullOrEmpty — vbNullString only catches Nothing, not ""
                    If bShowAll OrElse Not String.IsNullOrEmpty(h.Name) Then

                        Dim row As New DataGridViewRow()
                        row.CreateCells(Me.Dgv2,
                                        h.HandleValue,
                                        h.ObjectType,
                                        h.AccessMaskHex,
                                        h.Name)

                        rowList.Add(row)
                    End If
                Next

                If rowList.Count > 0 Then
                    Me.Dgv2.SuspendLayout()
                    Try
                        Me.Dgv2.Rows.AddRange(rowList.ToArray())
                    Finally
                        Me.Dgv2.ResumeLayout()
                    End Try
                End If

                AppUtils.Log("Handles", $"Found {handleList.Count} handles for PID {pid}")
            End If

        Catch ex As Exception
            AppUtils.Log("Handles", $"Error enumerating handles for PID {pid}: {ex.GetType.Name}: {ex.Message}")

        Finally
            Me.Cursor = Cursors.Default
        End Try

    End Function

    Private Async Sub SharedMenu_DisassembleDotText(sender As Object, e As EventArgs)
        ' Manual-mapped modules have no on-disk file, so the normal
        ' PeInspector.ParsePe path can't run.  Read the mapped image's
        ' code section bytes directly and feed them to DisassembleBytes;
        ' no call graph (that requires full-image parsing we deliberately
        ' skipped), but the instruction stream itself is enough for
        ' triage of a reflectively-loaded payload.
        If CurrentViewMode = "Module" AndAlso Dgv2.CurrentRow IsNot Nothing Then
            Dim mi = TryCast(Dgv2.CurrentRow.Tag, ProcessModuleSnapshot.ModuleRecord)
            If mi IsNot Nothing AndAlso mi.IsManualMapped Then
                Await DisassembleDotTextManualMapped(mi)
                Return
            End If
        End If

        Dim path = ResolveTargetPath()
        If String.IsNullOrWhiteSpace(path) Then
            AppUtils.Log("Disassemble", "No file path available to disassemble.")
            Return
        End If
        Await DisassembleDotText(path)
    End Sub

    Private Async Function DisassembleDotText(modulePath As String) As Task
        ' Warm the DisplayForm-scoped PE cache so subsequent tabs/actions
        ' on the same module (PE Info, strings, overlay extract, function
        ' disassembly) reuse this parse instead of hitting disk again.
        ' Then hand the parsed PE to the shared ProcessActions helper for
        ' the disassemble / build-graph / title-composition pipeline.
        Dim pe As PeInspector.PeFileInfo = Nothing
        Await Task.Run(Sub() pe = GetOrParsePe(modulePath))

        Dim res = Await ProcessActions.DisassembleDotTextAsync(modulePath, Me, preparsedPe:=pe)
        If res Is Nothing Then Return

        ShowDisassemblyForm(res.Instrs, res.Title, res.Graph, res.FileBytes)
    End Function

    Private Async Function DisassembleDotTextManualMapped(mi As ProcessModuleSnapshot.ModuleRecord) As Task
        Dim pid As Integer = CurrentProcessId
        Dim baseVa As Long = mi.BaseAddress.ToInt64()
        Dim moduleName As String = mi.Name

        Me.Cursor = Cursors.WaitCursor
        Dim sec As HandleEnumerator.MappedCodeSection = Nothing
        Dim instrs As List(Of PeInspector.DisassembledInstruction) = Nothing
        Try
            Await Task.Run(Sub()
                               sec = HandleEnumerator.ReadMappedCodeSection(pid, baseVa, _log)
                               If sec Is Nothing OrElse sec.SectionBytes Is Nothing Then Return
                               instrs = PeInspector.DisassembleBytes(
                                             code:=sec.SectionBytes,
                                             startRva:=CULng(sec.SectionRva),
                                             bitness:=sec.Bitness,
                                             fileOffset:=0,
                                             maxInstructions:=-1,
                                             debugAction:=AddressOf AppUtils.Log)
                           End Sub)
        Finally
            Me.Cursor = Cursors.Default
        End Try

        If sec Is Nothing OrElse sec.SectionBytes Is Nothing Then
            AppUtils.Log("Disassemble", "Could not read code section from manual-mapped image.")
            Return
        End If
        If instrs Is Nothing OrElse instrs.Count = 0 Then
            AppUtils.Log("Disassemble",
                $"No instructions disassembled from {sec.SectionName} of {moduleName}.")
            Return
        End If

        Dim title As String = $"{moduleName} — {sec.SectionName}  (manual-mapped, {instrs.Count:N0} instructions)"
        ' graph = Nothing: a module-wide call graph requires the full PE
        ' parse we skipped; DisassemblerForm renders a flat instruction
        ' stream fine without one.  FileBytes = the section bytes so the
        ' viewer can materialize .Bytes on demand for the big-sweep path.
        ShowDisassemblyForm(instrs, title, graph:=Nothing, fileBytes:=sec.SectionBytes)
    End Function

    Private Async Sub FunctionMenu_Disassemble(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then
            AppUtils.Log("Disassemble", "No function row is selected.")
            Return
        End If

        Dim cellText As String = If(Dgv2.CurrentRow.Cells(0).Value?.ToString(), "")
        Dim rvaStr As String = If(Dgv2.CurrentRow.Cells(1).Value?.ToString(), "")

        Dim colonPos As Integer = cellText.IndexOf(":"c)
        Dim functionName As String = If(colonPos > 0,
                                   cellText.Substring(0, colonPos).Trim(),
                                   cellText.Trim())

        Dim modulePath As String = CurrentModulePath
        If String.IsNullOrWhiteSpace(modulePath) OrElse Not IO.File.Exists(modulePath) Then
            AppUtils.Log("Disassemble", "No valid module path set.")
            Return
        End If

        Me.Cursor = Cursors.WaitCursor

        Dim instrs As List(Of PeInspector.DisassembledInstruction) = Nothing
        Dim graph As PeInspector.ModuleCallGraph = Nothing
        Dim funcRva As ULong = 0UL

        Try
            ' Parse rvaStr on the UI thread before going async (cheap string op)
            Dim rvaClean = If(rvaStr.StartsWith("0x", StringComparison.OrdinalIgnoreCase),
                              rvaStr.Substring(2), rvaStr)
            If Not ULong.TryParse(rvaClean,
                                  Globalization.NumberStyles.HexNumber,
                                  Globalization.CultureInfo.InvariantCulture,
                                  funcRva) Then
                AppUtils.Log("Disassemble", $"Could not parse RVA: {rvaStr}")
                Return
            End If

            Await Task.Run(Sub()
                               ' Reuse cached PE — avoids re-parsing on every function click
                               Dim pe = GetOrParsePe(modulePath)
                               If pe Is Nothing OrElse Not pe.IsValidPe Then
                                   Throw New Exception("Could not parse PE.")
                               End If

                               ' Unlimited instructions — boundary detection stops at ret/int3
                               instrs = PeInspector.DisassembleFunctionAtRva(
                                   pe, funcRva, -1, _log, True)

                               If instrs Is Nothing OrElse instrs.Count = 0 Then
                                   Throw New Exception("No instructions disassembled.")
                               End If

                               graph = PeInspector.BuildModuleCallGraph(
                                   pe,
                                   _log,
                                   startRva:=funcRva,
                                   maxPerFunctionInstructions:=-1, maxNodes:=-1,
                                   scanTextForSeeds:=False)
                           End Sub)

        Catch ex As Exception
            AppUtils.Log("Disassemble", $"FunctionMenu_Disassemble: {ex.Message}")
            Return

        Finally
            Me.Cursor = Cursors.Default
        End Try

        Dim title As String = $"{functionName} @ {rvaStr}"
        ShowDisassemblyForm(instrs, title, graph)
    End Sub

    Private Sub ShowDisassemblyForm(instrs As List(Of PeInspector.DisassembledInstruction),
                                title As String,
                                graph As PeInspector.ModuleCallGraph,
                                Optional fileBytes As Byte() = Nothing)

        If _disasmForm Is Nothing OrElse _disasmForm.IsDisposed Then
            _disasmForm = New DisassemblerForm With {
                .StartPosition = FormStartPosition.Manual,
                .Location = New Point(Me.Left + 60, Me.Top - 100)
            }

            ' Without this, _disasmForm keeps pointing at the closed form
            ' until the NEXT disassemble call overwrites it — which means
            ' the multi-gigabyte instruction list, RVA index, call graph and
            ' retained PE file buffer that form was holding stay reachable
            ' (and therefore un-collectible) for as long as the app keeps
            ' running, not just until the window closes. DisassemblerForm
            ' clears its own big fields in OnFormClosed; this is what lets
            ' the form itself, and through it those now-emptied fields,
            ' actually become garbage right when the user closes the window.
            AddHandler _disasmForm.FormClosed, Sub(s, args) _disasmForm = Nothing
        End If

        _disasmForm.LoadData(instrs, title, graph, fileBytes)

        If Not _disasmForm.Visible Then
            _disasmForm.Show()
        Else
            If _disasmForm.WindowState = FormWindowState.Minimized Then
                _disasmForm.WindowState = FormWindowState.Normal
            End If
            _disasmForm.BringToFront()
        End If
    End Sub

    Private Async Sub SharedMenu_ExtractResources(sender As Object, e As EventArgs)
        Dim path = ResolveTargetPath()
        If String.IsNullOrWhiteSpace(path) OrElse Not IO.File.Exists(path) Then
            AppUtils.Log("PE", "Invalid PE file.")
            Return
        End If

        Using fbd As New FolderBrowserDialog()
            fbd.Description = "Select a folder To export resources To"
            fbd.ShowNewFolderButton = True

            If fbd.ShowDialog(Me) <> DialogResult.OK Then Return

            Dim selectedPath As String = fbd.SelectedPath
            Me.Cursor = Cursors.WaitCursor

            Dim fileCount As Integer = 0

            Try
                Await Task.Run(Sub()
                                   Dim pe = GetOrParsePe(path)
                                   If pe Is Nothing OrElse Not pe.IsValidPe Then Return
                                   fileCount = PeInspector.ExtractResourcesAdvanced(pe, selectedPath, _log)
                               End Sub)
            Catch ex As Exception
                AppUtils.Log("Resources", $"extraction failed: {ex.Message}")
                Return
            Finally
                Me.Cursor = Cursors.Default
            End Try

            If fileCount = 0 Then
                AppUtils.Log("Resources", "No resources found to extract.")
            Else
                AppUtils.Log("Resources", $"Exported {fileCount} file(s) to {selectedPath}")
            End If
        End Using
    End Sub

    Private Async Sub ModuleMenu_ViewPeInfo(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return

        Dim filePath As String = Dgv2.CurrentRow.Cells(1).Value?.ToString()

        If String.IsNullOrWhiteSpace(filePath) Then
            AppUtils.Log("Display", "No file path in selected row.")
            Return
        End If

        Await ViewPeInfo(filePath)
    End Sub

    Public Async Function ViewPeInfo(filePath As String, Optional procId As Integer = 0) As Task

        If Not File.Exists(filePath) Then
            AppUtils.Log("Display", $"File not found: {filePath}")
            Return
        End If

        Me.Cursor = Cursors.WaitCursor

        If procId > 0 Then
            Me.Text = $"PE Info - {Path.GetFileName(filePath)} (PID {procId})"
        Else
            Me.Text = $"PE Info - {Path.GetFileName(filePath)}"
        End If

        Me.CurrentViewMode = "PEInfo"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()

        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colField",
            .HeaderText = "Field",
            .Width = 400,
            .ReadOnly = True
        })
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colValue",
            .HeaderText = "Value",
            .Width = 500,
            .ReadOnly = True
        })

        Dim pe As PeInspector.PeFileInfo = Nothing
        Dim rows As List(Of Object()) = Nothing

        Try
            Await Task.Run(Sub()
                               ' ParsePe + compiler/packer detection are CPU-heavy — run off UI thread
                               pe = GetOrParsePe(filePath)
                               If pe Is Nothing Then Return

                               Dim compiler = PeInspector.DetectCompiler(pe)
                               Dim packer = PeInspector.DetectPacker(pe)

                               rows = New List(Of Object())()
                               compiler.AppendRows(rows, "CompilerDetectionResult")
                               packer.AppendRows(rows, "PackerDetectionResult")
                               pe.AppendRows(rows, "PE")
                           End Sub)
        Catch ex As Exception
            AppUtils.Log("PE", $"Error occurred while viewing PE info: {ex.Message}")
            Return
        Finally
            Me.Cursor = Cursors.Default
        End Try

        If pe Is Nothing Then
            Me.Dgv2.Rows.Add("Parse failed", "ParsePe returned Nothing")
            Return
        End If

        If Not pe.IsValidPe Then
            Me.Dgv2.Rows.Add("Parse error", If(Not String.IsNullOrWhiteSpace(pe.ParseError), pe.ParseError, "Not a valid PE file."))
            ' Do not set CurrentViewMode or _peInfoPath — the file isn't usable
            Return
        End If

        If rows IsNot Nothing AndAlso rows.Count > 0 Then
            Me.Dgv2.Rows.AddRange(BuildRows(rows))
        End If

        _peInfoPath = filePath

    End Function

    Private Function VerifyProcExists(pid As Integer) As Boolean
        If pid <= 0 Then
            AppUtils.Log("Display", "No process selected.")
            Return False
        End If
        Try
            Using testProc As Process = Process.GetProcessById(pid)
                Return True
            End Using
        Catch
            AppUtils.Log("Display", $"Process {pid} no longer exists")
            Return False
        End Try
    End Function

    Public Async Function MemRegionsToDgv3(procId As Integer) As Task
        If Not VerifyProcExists(procId) Then Return

        Me.Cursor = Cursors.WaitCursor

        Me.Text = $"Mem Regions for PID: {procId}"
        Me.CurrentProcessId = procId
        Me.CurrentViewMode = "MemRegion"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()

        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colBase",
            .HeaderText = "Base Address",
            .Width = 175,
            .ReadOnly = True
        })
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colSize",
            .HeaderText = "Region Size",
            .Width = 130,
            .ReadOnly = True
        })
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colType",
            .HeaderText = "Type",
            .Width = 65,
            .ReadOnly = True
        })
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colProt",
            .HeaderText = "Protection",
            .Width = 100,
            .ReadOnly = True
        })
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colRead",
            .HeaderText = "Read",
            .Width = 65,
            .ReadOnly = True
        })
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colData",
            .HeaderText = $"Data ({memPrevDataType})",
            .Width = 500,
            .ReadOnly = True
        })

        ' ── Read regions on background thread ─────────────────────────────────
        Dim regions As List(Of XExeAndXDll.MemoryRegionResult) = Nothing

        Try
            Await Task.Run(Sub()
                               regions = XExeAndXDll.GetReadableMemoryRegions(
                                   procId,
                                   _log,
                                   maxBytesPerRegion:=Math.Max(memPrevSize, 64))
                           End Sub)
        Catch ex As Exception
            AppUtils.Log("Memory", $"Error reading memory regions for PID {procId}: {ex.Message}")
            Return
        Finally
            Me.Cursor = Cursors.Default
        End Try

        If regions Is Nothing OrElse regions.Count = 0 Then
            AppUtils.Log("Memory", $"No readable memory regions found for PID {procId}.")
            Return
        End If

        ' ── Build rows on UI thread ───────────────────────────────────────────
        ' Snapshot display settings so they can't change mid-loop
        Dim snapSize As Integer = memPrevSize
        Dim snapType As String = memPrevDataType

        Dim rowList As New List(Of DataGridViewRow)(regions.Count)

        For Each item In regions
            Dim mbi = item.Region
            Dim data = item.Data        ' already capped to maxBytesPerRegion

            ' Slice preview without an extra array allocation
            Dim previewLen As Integer = Math.Min(snapSize, If(data IsNot Nothing, data.Length, 0))

            Dim previewText As String = ""
            If previewLen > 0 Then
                Dim preview As Byte() = data
                If previewLen < data.Length Then
                    preview = New Byte(previewLen - 1) {}
                    Buffer.BlockCopy(data, 0, preview, 0, previewLen)
                End If

                Select Case snapType
                    Case "Hex"
                        previewText = AppUtils.BytesToHex(preview)
                    Case "Hex+ASCII"
                        previewText = $"{AppUtils.BytesToHex(preview)}    {AppUtils.BytesToAscii(preview)}"
                    Case Else
                        previewText = AppUtils.BytesToAscii(preview)
                End Select
            End If

            Dim regionSizeBytes As Long = mbi.RegionSize.ToInt64()
            Dim sizeStr As String = If(regionSizeBytes >= 1024,
                                       $"0x{regionSizeBytes:X} ({regionSizeBytes \ 1024} KB)",
                                       $"0x{regionSizeBytes:X} ({regionSizeBytes} B)")

            Dim row As New DataGridViewRow()
            row.CreateCells(Me.Dgv2,
                $"0x{mbi.BaseAddress.ToInt64():X16}",
                sizeStr,
                XExeAndXDll.DecodeMemType(mbi.Type),
                XExeAndXDll.DecodeProtection(mbi.Protect),
                If(data IsNot Nothing, data.Length.ToString(), "0"),
                previewText)

            rowList.Add(row)
        Next

        Me.Dgv2.SuspendLayout()
        Try
            If rowList.Count > 0 Then
                Me.Dgv2.Rows.AddRange(rowList.ToArray())
            End If
        Finally
            Me.Dgv2.ResumeLayout()
        End Try

        AppUtils.Log("Memory", $"Loaded {rowList.Count} readable memory regions for PID {procId}.")
    End Function

    Private Sub SummarizeResourceNode(node As Object,
                                 nodeName As String,
                                 rows As List(Of Object()),
                                 depth As Integer,
                                 maxItems As Integer)

        Const MAX_RESOURCE_DEPTH As Integer = 6

        If node Is Nothing Then
            rows.Add(New Object() {nodeName, "Nothing"})
            Return
        End If

        If depth > MAX_RESOURCE_DEPTH Then
            rows.Add(New Object() {nodeName, "<max depth reached>"})
            Return
        End If

        Dim t = node.GetType()

        Dim name = GetProp(node, "Name")
        Dim idStr = GetProp(node, "Id")

        ' ===== Resolve Type =====
        Dim typeText As String = ""
        Dim idValue As UInteger

        If UInteger.TryParse(idStr, idValue) Then

            Select Case depth
                Case 0
                    ' Level 1 → TYPE
                    Dim known = PeInspector.GetResourceTypeName(idValue)
                    If Not String.IsNullOrEmpty(known) Then
                        typeText = $"{known} ({idValue})"
                    Else
                        typeText = $"UNKNOWN TYPE ({idValue})"
                    End If

                Case 1
                    ' Level 2 → RESOURCE ID
                    typeText = $"ID {idValue}"

                Case 2
                    ' Level 3 → LANGUAGE
                    typeText = $"Lang {PeInspector.GetLangName(idValue)} ({idValue})"

                Case Else
                    typeText = idValue.ToString()
            End Select

        ElseIf Not String.IsNullOrWhiteSpace(name) Then
            typeText = name
        End If

        ' Optional fields (only meaningful in some nodes)
        Dim dataRva = GetHexProp(node, "DataRva")
        Dim dataSize = GetProp(node, "DataSize")
        Dim codePage = GetProp(node, "CodePage")

        ' Count children
        Dim childrenProp = t.GetProperty("Children")
        Dim childCount As Integer = 0
        Dim childrenObj As Object = Nothing

        If childrenProp IsNot Nothing Then
            childrenObj = childrenProp.GetValue(node)

            If TypeOf childrenObj Is ICollection Then
                childCount = DirectCast(childrenObj, ICollection).Count
            ElseIf TypeOf childrenObj Is IEnumerable Then
                For Each dummy In DirectCast(childrenObj, IEnumerable)
                    childCount += 1
                Next
            End If
        End If

        Dim parts As New List(Of String)

        ' Always show Type (clean + unified)
        If Not String.IsNullOrWhiteSpace(typeText) Then
            parts.Add($"Type={typeText}")
        End If

        ' Only show data for leaf nodes
        If childCount = 0 Then
            If Not String.IsNullOrWhiteSpace(dataRva) Then
                parts.Add($"Data={dataRva}")
            End If

            If Not String.IsNullOrWhiteSpace(dataSize) Then
                parts.Add($"Size={dataSize}")
            End If

            If Not String.IsNullOrWhiteSpace(codePage) Then
                parts.Add($"CodePage={codePage}")
            End If
        End If

        parts.Add($"Children={childCount}")

        rows.Add(New Object() {
        nodeName,
        String.Join(", ", parts)
    })

        ' Recurse into children (controlled)
        If childrenObj IsNot Nothing AndAlso TypeOf childrenObj Is IEnumerable Then
            Dim i As Integer = 0

            For Each child In DirectCast(childrenObj, IEnumerable)
                If i >= maxItems Then
                    rows.Add(New Object() {
                    $"{nodeName}.Children",
                    $"<truncated, showing {maxItems} children>"
                })
                    Exit For
                End If

                SummarizeResourceNode(child, $"{nodeName}.Children[{i}]", rows, depth + 1, maxItems)
                i += 1
            Next
        End If
    End Sub

    Private Function GetProp(obj As Object, name As String) As String
        Dim p = obj.GetType().GetProperty(name)
        If p Is Nothing Then Return ""
        Dim v = p.GetValue(obj)
        If v Is Nothing Then Return ""
        Return v.ToString()
    End Function

    Private Function GetHexProp(obj As Object, name As String) As String
        Dim p = obj.GetType().GetProperty(name)
        If p Is Nothing Then Return ""
        Dim v = p.GetValue(obj)
        If v Is Nothing Then Return ""
        Return $"0x{Convert.ToUInt32(v):X8}"
    End Function

    Private Function BuildRows(rows As List(Of Object())) As DataGridViewRow()
        Dim result As New List(Of DataGridViewRow)()

        For Each r In rows
            Dim row As New DataGridViewRow()
            row.CreateCells(Dgv2, r(0), r(1))
            result.Add(row)
        Next

        Return result.ToArray()
    End Function

    ' "Duplicate Handle" — DuplicateHandle from the source into our analyzer
    ' process, then park the resulting local handle in
    ' HandleEnumerator._stolenHandles for the rest of the session.  Nothing
    ' is written to any other target process by this action — planting is
    ' the separate "Stolen Handles..." dialog.  Non-destructive: source
    ' keeps its own handle.  Parses the same Handle-column value HandleMenu_Close
    ' does; delegates the actual DuplicateHandle to DuplicateHandleFromProc.
    Private Sub HandleMenu_Duplicate(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return

        Try
            Dim s = Dgv2.CurrentRow?.Cells(0)?.Value?.ToString()
            If String.IsNullOrWhiteSpace(s) Then
                AppUtils.Log("Handles", "No handle value selected.")
                Return
            End If

            s = s.Trim()
            If s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then s = s.Substring(2)

            Dim hVal As Long
            If Not Long.TryParse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture, hVal) Then
                AppUtils.Log("Handles", $"Not valid hex: {s}")
                Return
            End If

            Dim typeName As String = If(Dgv2.CurrentRow?.Cells(1)?.Value?.ToString(), "Unknown")
            Dim handleName As String = If(Dgv2.CurrentRow?.Cells(3)?.Value?.ToString(), "")

            Dim r = HandleEnumerator.DuplicateHandleFromProc(CUInt(CurrentProcessId), hVal,
                                                              typeName, handleName, _log)
            If r.Succeeded Then
                Dim nameSuffix As String = If(String.IsNullOrEmpty(handleName), "", $" [{handleName}]")
                AppUtils.Log("Duplicate",
                    $"Duplicated PID {CurrentProcessId} handle 0x{hVal:X} " &
                    $"(Type={typeName}{nameSuffix}) → local handle 0x{r.LocalHandle.ToInt64():X}. " &
                    "Held for this session (HandleEnumerator._stolenHandles).")
            Else
                AppUtils.Log("Duplicate", $"Handle duplicate failed: {r.Message}")
            End If

        Catch ex As Exception
            AppUtils.Log("Duplicate", $"Unexpected error in HandleMenu_Duplicate: {ex.Message}")
        End Try
    End Sub

    ' "Steal Handle" — destructive counterpart to HandleMenu_Duplicate.
    ' Uses DuplicateHandle with DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE,
    ' so the source's handle is closed atomically as part of the same call.
    ' We keep the resulting local duplicate in the stolen-handles registry
    ' exactly like Duplicate does.  Confirmation dialog first — this is
    ' destructive to the source process's handle table.
    Private Sub HandleMenu_Steal(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return

        Try
            Dim s = Dgv2.CurrentRow?.Cells(0)?.Value?.ToString()
            If String.IsNullOrWhiteSpace(s) Then
                AppUtils.Log("Handles", "No handle value selected.")
                Return
            End If

            s = s.Trim()
            If s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then s = s.Substring(2)

            Dim hVal As Long
            If Not Long.TryParse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture, hVal) Then
                AppUtils.Log("Handles", $"Not valid hex: {s}")
                Return
            End If

            If hVal = 0 OrElse hVal = -1 Then
                AppUtils.Log("Steal", $"Refusing to steal pseudo/invalid handle: 0x{hVal:X}")
                Return
            End If

            Dim typeName As String = If(Dgv2.CurrentRow?.Cells(1)?.Value?.ToString(), "Unknown")
            Dim handleName As String = If(Dgv2.CurrentRow?.Cells(3)?.Value?.ToString(), "")

            Dim confirmMsg As String =
                $"Steal handle 0x{hVal:X} from PID {CurrentProcessId}?" & vbCrLf & vbCrLf &
                $"Type: {typeName}"
            If Not String.IsNullOrEmpty(handleName) Then
                confirmMsg &= vbCrLf & $"Name: {handleName}"
            End If
            confirmMsg &= vbCrLf & vbCrLf &
                "The source process will LOSE this handle — any code there still using it " &
                "will see STATUS_INVALID_HANDLE on next use.  We keep a duplicate for " &
                "the session.  This cannot be undone."

            Dim confirm As DialogResult = MessageBox.Show(Me, confirmMsg, "Confirm Steal Handle",
                                                          MessageBoxButtons.YesNo, MessageBoxIcon.Warning)
            If confirm <> DialogResult.Yes Then Return

            Dim r = HandleEnumerator.StealHandleFromProc(CUInt(CurrentProcessId), hVal,
                                                          typeName, handleName, _log)
            If r.Succeeded Then
                Dim nameSuffix As String = If(String.IsNullOrEmpty(handleName), "", $" [{handleName}]")
                AppUtils.Log("Steal",
                    $"Stole PID {CurrentProcessId} handle 0x{hVal:X} " &
                    $"(Type={typeName}{nameSuffix}) → local handle 0x{r.LocalHandle.ToInt64():X}. " &
                    "Source no longer holds this handle.")
                ' Drop the row from the grid — the source no longer has it,
                ' so leaving it here would misrepresent live state.
                If Dgv2.CurrentRow IsNot Nothing Then Dgv2.Rows.Remove(Dgv2.CurrentRow)
            Else
                AppUtils.Log("Steal", $"failed: {r.Message}")
            End If

        Catch ex As Exception
            AppUtils.Log("Steal", $"Unexpected error in HandleMenu_Steal: {ex.Message}")
        End Try
    End Sub

    Private Sub HandleMenu_Close(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return

        Try
            Dim s = Dgv2.CurrentRow?.Cells(0)?.Value?.ToString()

            If String.IsNullOrWhiteSpace(s) Then
                AppUtils.Log("Handles", "No handle value selected.")
                Return
            End If

            s = s.Trim()
            If s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then s = s.Substring(2)

            Dim hVal As Long
            If Not Long.TryParse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture, hVal) Then
                AppUtils.Log("Handles", $"Not valid hex: {s}")
                Return
            End If

            ' 0 is always invalid; -1 (0xFFFFFFFFFFFFFFFF) matches Windows pseudo-handle
            ' INVALID_HANDLE_VALUE as a signed 64-bit value, so reject it too.
            If hVal = 0 OrElse hVal = -1 Then
                AppUtils.Log("Handles", $"Refusing to close pseudo/invalid handle: 0x{hVal:X}")
                Return
            End If

            ' Destructive action — confirm before closing the handle in the remote process.
            ' Column order for the Handle view is Handle(0), Type(1), Access(2), Name(3) — see
            ' ShowProcHandles. Cells(1)=Type is unaffected by the Access column's insertion,
            ' but Name shifted from 2 to 3.
            Dim typeName As String = If(Dgv2.CurrentRow?.Cells(1)?.Value?.ToString(), "Unknown")
            Dim handleName As String = If(Dgv2.CurrentRow?.Cells(3)?.Value?.ToString(), "")
            Dim confirmMsg As String = $"Close handle 0x{hVal:X} in PID {CurrentProcessId}?" &
                                       $"{vbCrLf}{vbCrLf}Type: {typeName}"
            If Not String.IsNullOrEmpty(handleName) Then
                confirmMsg &= $"{vbCrLf}Name: {handleName}"
            End If
            confirmMsg &= $"{vbCrLf}{vbCrLf}This cannot be undone."

            Dim confirm As DialogResult = MessageBox.Show(Me, confirmMsg, "Confirm Close Handle",
                                                          MessageBoxButtons.YesNo, MessageBoxIcon.Warning)
            If confirm <> DialogResult.Yes Then Return

            Dim bResult As Boolean = HandleEnumerator.CloseProcHandle(CUInt(CurrentProcessId), hVal, _log)
            If bResult AndAlso Dgv2.CurrentRow IsNot Nothing Then
                Dgv2.Rows.Remove(Dgv2.CurrentRow)
            End If

        Catch ex As Exception
            AppUtils.Log("Handles", $"Unexpected error in HandleMenu_Close: {ex.Message}")
        End Try
    End Sub

    Private Sub HandleMenu_DecodeAccessFlags(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return

        Try
            ' Column order for the Handle view: Handle(0), Type(1), Access(2), Name(3) — see ShowProcHandles.
            Dim handleText As String = If(Dgv2.CurrentRow?.Cells(0)?.Value?.ToString(), "")
            Dim typeName As String = If(Dgv2.CurrentRow?.Cells(1)?.Value?.ToString(), "Unknown")
            Dim accessText As String = If(Dgv2.CurrentRow?.Cells(2)?.Value?.ToString(), "")
            Dim handleName As String = If(Dgv2.CurrentRow?.Cells(3)?.Value?.ToString(), "")

            Dim hexDigits As String = accessText.Trim()
            If hexDigits.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then hexDigits = hexDigits.Substring(2)

            Dim mask As UInteger
            If Not UInteger.TryParse(hexDigits, NumberStyles.HexNumber, CultureInfo.InvariantCulture, mask) Then
                AppUtils.Log("Handles", $"Could not parse access mask: '{accessText}'")
                Return
            End If

            Dim rights As List(Of String) = HandleEnumerator.DecodeAccessMaskDetailed(mask, typeName)

            Dim sb As New Text.StringBuilder()
            sb.AppendLine($"Handle : {handleText}")
            sb.AppendLine($"Type   : {typeName}")
            If Not String.IsNullOrEmpty(handleName) Then sb.AppendLine($"Name   : {handleName}")
            sb.AppendLine($"Access : 0x{mask:X8}  ({mask})")
            sb.AppendLine()
            sb.AppendLine("Decoded rights:")
            If rights.Count = 0 Then
                sb.AppendLine("  (none — empty access mask)")
            Else
                For Each r In rights
                    sb.AppendLine($"  {r}")
                Next
            End If

            If Not HandleEnumerator.IsAccessMaskFullyDecodable(typeName) Then
                sb.AppendLine()
                sb.AppendLine($"Note: only the standard/generic rights (the ones shared by every kernel")
                sb.AppendLine($"object type) are named above for type '{typeName}'. Any line marked")
                sb.AppendLine($"'object-type-specific bits — not decoded' is still a real, set bit —")
                sb.AppendLine($"just one this tool doesn't have a per-type name table for yet.")
            End If

            ShowValuePreviewPopup($"Access Flags — {handleText}", sb.ToString())

        Catch ex As Exception
            AppUtils.Log("Handles", $"Unexpected error in HandleMenu_DecodeAccessFlags: {ex.Message}")
        End Try
    End Sub

    Private Sub NetworkMenu_CloseConnection(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return

        Try
            ' Columns: 0=Protocol, 1=Local Address, 2=Local Port, 3=Remote Address, 4=Remote Port, 5=State, 6=PID
            Dim protocol As String = If(Dgv2.CurrentRow?.Cells(0)?.Value?.ToString(), "")
            Dim localAddr As String = If(Dgv2.CurrentRow?.Cells(1)?.Value?.ToString(), "")
            Dim localPortText As String = If(Dgv2.CurrentRow?.Cells(2)?.Value?.ToString(), "")
            Dim remoteAddr As String = If(Dgv2.CurrentRow?.Cells(3)?.Value?.ToString(), "")
            Dim remotePortText As String = If(Dgv2.CurrentRow?.Cells(4)?.Value?.ToString(), "")

            If Not protocol.Equals("TCP", StringComparison.OrdinalIgnoreCase) Then
                AppUtils.Log("Network", "Only TCP connections can be closed (UDP is connectionless).")
                Return
            End If

            Dim localPort, remotePort As Integer
            If Not Integer.TryParse(localPortText, localPort) OrElse Not Integer.TryParse(remotePortText, remotePort) Then
                AppUtils.Log("Network", $"Could not parse port numbers for this row (local='{localPortText}', remote='{remotePortText}').")
                Return
            End If

            ' Destructive action — confirm before forcing the connection closed.
            Dim confirmMsg As String = $"Close TCP connection in PID {CurrentProcessId}?" &
                                       $"{vbCrLf}{vbCrLf}{localAddr}:{localPort} -> {remoteAddr}:{remotePort}" &
                                       $"{vbCrLf}{vbCrLf}This cannot be undone."

            Dim confirm As DialogResult = MessageBox.Show(Me, confirmMsg, "Confirm Close Connection",
                                                          MessageBoxButtons.YesNo, MessageBoxIcon.Warning)
            If confirm <> DialogResult.Yes Then Return

            Dim bResult As Boolean = HandleEnumerator.CloseTcpConnection(localAddr, localPort, remoteAddr, remotePort, _log)
            If bResult AndAlso Dgv2.CurrentRow IsNot Nothing Then
                Dgv2.Rows.Remove(Dgv2.CurrentRow)
            End If

        Catch ex As Exception
            AppUtils.Log("Network", $"Unexpected error in NetworkMenu_CloseConnection: {ex.Message}")
        End Try
    End Sub

    Private Async Sub NetworkMenu_LookupIpInfo(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return

        Try
            ' Columns: 0=Protocol, 1=Local Address, 2=Local Port, 3=Remote Address, 4=Remote Port, 5=State, 6=PID
            Dim remoteAddr As String = If(Dgv2.CurrentRow?.Cells(3)?.Value?.ToString(), "").Trim()

            If String.IsNullOrEmpty(remoteAddr) OrElse remoteAddr = "*" OrElse
               remoteAddr = "0.0.0.0" OrElse remoteAddr = "::" Then
                AppUtils.Log("IPLookup", "No remote address to look up for this row.")
                Return
            End If

            AppUtils.Log("IPLookup", $"Looking up {remoteAddr} via ip-api.com...")

            Dim info = Await HandleEnumerator.LookupIpInfoAsync(remoteAddr, _log)

            If Not info.Success Then
                MessageBox.Show(Me, $"Lookup failed for {remoteAddr}:{vbCrLf}{info.ErrorMessage}", "IP Lookup",
                                MessageBoxButtons.OK, MessageBoxIcon.Information)
                Return
            End If

            Dim msg As String =
                $"IP: {remoteAddr}{vbCrLf}" &
                $"City: {If(String.IsNullOrEmpty(info.City), "(unknown)", info.City)}{vbCrLf}" &
                $"Region: {If(String.IsNullOrEmpty(info.RegionName), "(unknown)", info.RegionName)}{vbCrLf}" &
                $"Country: {If(String.IsNullOrEmpty(info.Country), "(unknown)", info.Country)}{vbCrLf}" &
                $"ISP: {If(String.IsNullOrEmpty(info.Isp), "(unknown)", info.Isp)}{vbCrLf}" &
                $"Org: {If(String.IsNullOrEmpty(info.Org), "(unknown)", info.Org)}{vbCrLf}" &
                $"ASN: {If(String.IsNullOrEmpty(info.Asn), "(unknown)", info.Asn)}"

            MessageBox.Show(Me, msg, "IP Lookup (ip-api.com)", MessageBoxButtons.OK, MessageBoxIcon.Information)

        Catch ex As Exception
            AppUtils.Log("IPLookup", $"Unexpected error in NetworkMenu_LookupIpInfo: {ex.Message}")
        End Try
    End Sub

    Public Async Function ViewThreads(pid As Integer) As Task
        If Not VerifyProcExists(pid) Then Return

        Me.Text = $"Threads for PID: {pid}"
        Me.CurrentProcessId = pid
        Me.CurrentViewMode = "Thread"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()

        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colTID", .HeaderText = "TID", .Width = 75})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colPID", .HeaderText = "PID", .Width = 75})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colStart", .HeaderText = "Start", .Width = 150})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colPriority", .HeaderText = "Priority", .Width = 80})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colBasePriority", .HeaderText = "Base Priority", .Width = 80})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colPriorityName", .HeaderText = "Priority Name", .Width = 150})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colCS", .HeaderText = "CS", .Width = 80})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colState", .HeaderText = "State", .Width = 150})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colWait", .HeaderText = "Wait", .Width = 150})

        Me.Cursor = Cursors.WaitCursor

        Try

            Dim debugAction As Action(Of String) = _log

            ' Run native enumeration off the UI thread
            Dim threads = Await Task.Run(Function()
                                             Return HandleEnumerator.EnumerateThreadsNative(pid, debugAction)
                                         End Function)

            Dim rowList As New List(Of DataGridViewRow)

            For Each t In threads
                Dim row As New DataGridViewRow()
                row.CreateCells(Dgv2,
                t.ThreadId.ToString(),
                t.OwnerProcessId.ToString(),
                t.StartAddress,
                t.Priority.ToString(),
                t.BasePriority.ToString(),
                t.PriorityName,
                t.ContextSwitches.ToString(),
                t.ThreadStateName,
                t.WaitReasonName)

                rowList.Add(row)
            Next

            Me.Dgv2.SuspendLayout()
            Try
                If rowList.Count > 0 Then Me.Dgv2.Rows.AddRange(rowList.ToArray())
            Finally
                Me.Dgv2.ResumeLayout()
            End Try

            Me.Cursor = Cursors.Default

        Catch ex As Exception
            Me.Cursor = Cursors.Default
            AppUtils.Log("Threads", $"Error occurred while enumerating threads for PID {pid}: {ex.Message}")
        End Try
    End Function

    Public Async Function ViewNetworkConnections(pid As Integer) As Task
        If Not VerifyProcExists(pid) Then Return

        Me.Text = $"Network Connections for PID: {pid}"
        Me.CurrentProcessId = pid
        Me.CurrentViewMode = "Network"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()

        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colProtocol", .HeaderText = "Protocol", .Width = 80})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colLocalAddr", .HeaderText = "Local Address", .Width = 175})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colLocalPort", .HeaderText = "Local Port", .Width = 90})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colRemoteAddr", .HeaderText = "Remote Address", .Width = 175})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colRemotePort", .HeaderText = "Remote Port", .Width = 90})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colState", .HeaderText = "State", .Width = 120})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colPID", .HeaderText = "PID", .Width = 80})

        Me.Cursor = Cursors.WaitCursor

        Try

            Dim debugAction As Action(Of String) = _log

            ' Run native enumeration off the UI thread
            Dim connections = Await Task.Run(Function()
                                                 Return HandleEnumerator.EnumerateNetworkConnections(pid, debugAction)
                                             End Function)

            Dim rowList As New List(Of DataGridViewRow)

            For Each c In connections
                Dim row As New DataGridViewRow()
                row.CreateCells(Dgv2,
                c.Protocol,
                c.LocalAddress,
                c.LocalPort.ToString(),
                If(String.IsNullOrEmpty(c.RemoteAddress), "*", c.RemoteAddress),
                If(c.RemotePort = 0, "*", c.RemotePort.ToString()),
                If(String.IsNullOrEmpty(c.State), "-", c.State),
                c.OwningPid.ToString())

                rowList.Add(row)
            Next

            Me.Dgv2.SuspendLayout()
            Try
                If rowList.Count > 0 Then Me.Dgv2.Rows.AddRange(rowList.ToArray())
            Finally
                Me.Dgv2.ResumeLayout()
            End Try

            Me.Cursor = Cursors.Default

            AppUtils.Log("Network", $"Found {connections.Count} network connection(s)/endpoint(s) for PID {pid}")

        Catch ex As Exception
            Me.Cursor = Cursors.Default
            AppUtils.Log("Network", $"Error occurred while enumerating network connections for PID {pid}: {ex.Message}")
        End Try
    End Function

    ' System-wide view: every named pipe server visible in \\.\pipe\.
    Public Async Function ViewSystemNamedPipes(pid As Integer) As Task
        Me.Text = "System Named Pipes (\\.\pipe\)  [enumerating...]"
        Me.CurrentProcessId = pid
        Me.CurrentViewMode = "SystemPipes"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()

        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colName", .HeaderText = "Pipe Name", .Width = 280})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colPid", .HeaderText = "Owner PID", .Width = 90})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colProc", .HeaderText = "Owner Process", .Width = 180})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colInst", .HeaderText = "Instances", .Width = 80})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colMax", .HeaderText = "Max", .Width = 80})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colIn", .HeaderText = "In Buf", .Width = 80})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colOut", .HeaderText = "Out Buf", .Width = 80})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colType", .HeaderText = "Type", .Width = 80})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colNote", .HeaderText = "Note", .Width = 120})

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim debugAction As Action(Of String) = _log
            Dim pipes = Await Task.Run(Function()
                                           Return PipeAlpcEnumerator.EnumerateSystemNamedPipes(debugAction)
                                       End Function)

            ' System-wide enum touches every pipe on the machine; on a busy
            ' host that's seconds of work.  Bail cleanly if we lost the
            ' race to a form close.
            If Me.IsDisposed Then Return

            Dim rows As New List(Of DataGridViewRow)
            Dim busyCount As Integer = 0
            For Each p In pipes
                If Not String.IsNullOrEmpty(p.Note) AndAlso
                   p.Note.StartsWith("busy pipe", StringComparison.Ordinal) Then
                    busyCount += 1
                End If
                Dim row As New DataGridViewRow()
                row.CreateCells(Dgv2,
                                p.Name,
                                If(p.OwnerPid = 0, "?", p.OwnerPid.ToString()),
                                p.OwnerProcess,
                                If(p.CurrentInstances < 0, "?", p.CurrentInstances.ToString()),
                                PipeAlpcEnumerator.FormatMaxInstances(p.MaxInstances),
                                If(p.InBufferSize < 0, "?", p.InBufferSize.ToString()),
                                If(p.OutBufferSize < 0, "?", p.OutBufferSize.ToString()),
                                PipeAlpcEnumerator.PipeDataTypeLabel(p.RawInfoFlags),
                                p.Note)
                row.Tag = p
                rows.Add(row)
            Next

            Me.Dgv2.SuspendLayout()
            Try
                If rows.Count > 0 Then Me.Dgv2.Rows.AddRange(rows.ToArray())
            Finally
                Me.Dgv2.ResumeLayout()
            End Try

            Dim busyNote As String = If(busyCount > 0, $" ({busyCount} busy)", "")
            Me.Text = $"System Named Pipes (\\.\pipe\)  |  {pipes.Count} pipe(s){busyNote}"
            AppUtils.Log("PipeAlpc", $"Found {pipes.Count} named pipe(s) in \\.\pipe\.")
        Catch ex As Exception
            AppUtils.Log("PipeAlpc", $"Error enumerating system named pipes: {ex.Message}")
            If Not Me.IsDisposed Then
                Me.Text = "System Named Pipes (\\.\pipe\)  |  enumeration failed (see log)"
            End If
        Finally
            If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
        End Try
    End Function

    Private Function VerifyIsDll(filePath As String) As Boolean
        If Not String.Equals(Path.GetExtension(filePath), ".dll", StringComparison.OrdinalIgnoreCase) Then
            AppUtils.Log("Modules", $"File is not a DLL: {filePath}")
            Return False
        End If
        Return True
    End Function

    Private Async Function ViewExportedFunctions(modulePath As String) As Task
        If Not VerifyIsDll(modulePath) Then Return

        If Not File.Exists(modulePath) Then
            AppUtils.Log("Modules", $"Module file not found: {modulePath}")
            Return
        End If

        Dim moduleName = Path.GetFileName(modulePath)

        Me.Text = $"Exported Functions - {moduleName}"
        Me.CurrentModulePath = modulePath
        Me.CurrentViewMode = "Function"
        Me._manualMapBase = 0UL
        Me._manualMapName = ""

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()

        Dim colFunc = New DataGridViewTextBoxColumn With {
                .HeaderText = "Function Name",
                .ReadOnly = True,
                .Width = 500
            }

        Dim colRVA = New DataGridViewTextBoxColumn With {
                .HeaderText = "RVA",
                .ReadOnly = True,
                .Width = 175
            }

        Me.Dgv2.Columns.AddRange(colFunc, colRVA)

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim functions As String() = Nothing

            Await Task.Run(Sub()
                               functions = XExeAndXDll.GetDllExportedFunctionsFormatted(modulePath, _log)
                           End Sub)

            If functions Is Nothing OrElse functions.Length = 0 OrElse
       (functions.Length = 1 AndAlso functions(0).StartsWith("Error:")) Then
                AppUtils.Log("Modules", $"No exported functions found in {moduleName}.")
                Return
            End If

            Dim validCount As Integer = 0

            For Each func As String In functions
                If Not func.StartsWith("Error:") AndAlso func.Contains(":") Then
                    Dim parts = func.Split(":"c)
                    If parts.Length = 2 Then
                        Dim rawName = parts(0)
                        Dim displayName = DemangleMsvc(rawName)
                        Dim rowIdx = Me.Dgv2.Rows.Add(displayName, parts(1))
                        Dim rvaText = parts(1).TrimStart("0"c).TrimStart("x"c, "X"c)
                        Dim rva As UInteger
                        UInteger.TryParse(rvaText, Globalization.NumberStyles.HexNumber, Nothing, rva)
                        Me.Dgv2.Rows(rowIdx).Tag = New ExportedFunctionRow With {
                            .RawName = rawName,
                            .Rva = rva
                        }
                        validCount += 1
                    End If
                End If
            Next

            If validCount = 0 Then
                AppUtils.Log("Modules", $"No valid exported functions found in {moduleName}.")
            End If

        Catch ex As Exception
            ' Include ex.Message so failures are actually diagnosable
            AppUtils.Log("Modules", $"Error populating functions for {moduleName}: {ex.GetType.Name}: {ex.Message}")

        Finally
            Me.Cursor = Cursors.Default
        End Try
    End Function

    Private Async Sub ModuleMenu_ViewExportedFunctions(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return

        ' Manual-mapped DLLs have no on-disk path — route them through the
        ' remote-memory export walker instead of the file-based one.
        Dim mi = TryCast(Dgv2.CurrentRow.Tag, ProcessModuleSnapshot.ModuleRecord)
        If mi IsNot Nothing AndAlso mi.IsManualMapped Then
            Dim baseAddr As Long = mi.BaseAddress.ToInt64()
            If baseAddr = 0 Then
                AppUtils.Log("MMExports", $"Manual-mapped row has no BaseAddress.")
                Return
            End If
            Await ViewManualMappedExportedFunctions(CurrentProcessId, baseAddr, mi.Name)
            Return
        End If

        Dim modulePath As String = Dgv2.CurrentRow.Cells(1).Value?.ToString()

        Await ViewExportedFunctions(modulePath)
    End Sub

    ' Manual-mapped counterpart to ViewExportedFunctions.  Same grid layout,
    ' but the export table comes from process memory instead of disk — there
    ' is no on-disk anchor for a manual map, so file-based parsing is not an
    ' option.  CurrentModulePath is cleared so FunctionMenu_BuildCallSnippet refuses gracefully
    ' with its existing "No module path set." message rather than attempting
    ' to compile a snippet against a path that doesn't exist.
    Private Async Function ViewManualMappedExportedFunctions(pid As Integer,
                                                              remoteBase As Long,
                                                              displayName As String) As Task
        Dim label As String = $"{displayName} (manual-mapped @ 0x{remoteBase:X})"

        Me.Text = $"Exported Functions - {label}"
        Me.CurrentModulePath = ""
        Me.CurrentViewMode = "Function"
        Me._manualMapBase = CULng(remoteBase)
        Me._manualMapName = displayName

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()

        Dim colFunc = New DataGridViewTextBoxColumn With {
                .HeaderText = "Function Name",
                .ReadOnly = True,
                .Width = 500
            }
        Dim colRVA = New DataGridViewTextBoxColumn With {
                .HeaderText = "RVA",
                .ReadOnly = True,
                .Width = 175
            }
        Me.Dgv2.Columns.AddRange(colFunc, colRVA)

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim functions As String() = Nothing

            Await Task.Run(Sub()
                               functions = HandleEnumerator.GetManualMappedExports(pid, remoteBase, _log)
                           End Sub)

            If functions Is Nothing OrElse functions.Length = 0 Then
                AppUtils.Log("MMExports", $"No exported functions found in manual-mapped image at 0x{remoteBase:X}.")
                Return
            End If

            Dim validCount As Integer = 0
            For Each func As String In functions
                If func.Contains(":") Then
                    Dim parts = func.Split(":"c)
                    If parts.Length = 2 Then
                        Dim rawName = parts(0)
                        Dim demangled = DemangleMsvc(rawName)
                        Dim rowIdx = Me.Dgv2.Rows.Add(demangled, parts(1))
                        Dim rvaText = parts(1).TrimStart("0"c).TrimStart("x"c, "X"c)
                        Dim rva As UInteger
                        UInteger.TryParse(rvaText, Globalization.NumberStyles.HexNumber, Nothing, rva)
                        ' Stash the raw (still-mangled) name + parsed RVA on the row —
                        ' the reverser needs both to demangle or to read prologue bytes,
                        ' and the display name in cell 0 gets mutated in place by later
                        ' Resolve/Reverse calls so it can't be recovered from there.
                        Me.Dgv2.Rows(rowIdx).Tag = New ExportedFunctionRow With {
                            .RawName = rawName,
                            .Rva = rva
                        }
                        validCount += 1
                    End If
                End If
            Next

            If validCount = 0 Then
                AppUtils.Log("MMExports", $"No valid exported functions parsed from manual-mapped image at 0x{remoteBase:X}.")
            End If

        Catch ex As Exception
            AppUtils.Log("MMExports", $"Error populating manual-mapped exports for 0x{remoteBase:X}: {ex.GetType.Name}: {ex.Message}")

        Finally
            Me.Cursor = Cursors.Default
        End Try
    End Function

    Private Sub FunctionMenu_BuildCallSnippet(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return

        ' Two modes: manual-mapped (no on-disk path, target resolved via
        ' remoteBase + rva at inject-time) and the classic file-based mode.
        ' Manual-mapped rows carry no CurrentModulePath — _manualMapBase
        ' stands in for it and switches the snippet pipeline to the
        ' RunTargetPtr export path.
        Dim isManualMapped As Boolean = _manualMapBase <> 0UL
        If Not isManualMapped AndAlso String.IsNullOrEmpty(CurrentModulePath) Then
            AppUtils.Log("Display", "No module path set.")
            Return
        End If

        Try
            Dim row = Dgv2.CurrentRow

            ' Canonical function name comes from the row's tag (set at
            ' population time and never mutated), with a regex/verbatim
            ' fallback for rows that somehow arrived without one.  Sourcing
            ' the name from tag instead of cell 0 means FunctionMenu_BuildCallSnippet keeps
            ' working after Resolve or Reverse has rewritten cell 0 into a
            ' formatted signature.
            Dim functionName As String = ResolveRowFunctionName(row)
            If String.IsNullOrEmpty(functionName) Then
                AppUtils.Log("CallFunc", "Invalid function information.")
                Return
            End If

            Dim resolvedSig As String = Nothing
            Dim resolvedParams As List(Of SymbolResolver.ResolvedParameter) = Nothing

            ' Cache-first: the ResolvedFunction stored by Resolve/Reverse
            ' has structured type info (TypeTree, ordinals) that beats
            ' re-parsing cell 0 as a text string.  Both resolvers now key
            ' the cache by whatever ResolveRowFunctionName returns, so the
            ' lookup hits on the same name we just extracted.
            Dim cachedFunc As SymbolResolver.ResolvedFunction = Nothing
            If _resolvedFuncCache.TryGetValue(functionName, cachedFunc) AndAlso cachedFunc IsNot Nothing Then
                resolvedSig = FormatResolvedSignature(cachedFunc, functionName)
                resolvedParams = cachedFunc.Parameters
            Else
                ' No cached ResolvedFunction — if cell 0 has already been
                ' rewritten into a formatted signature ("TYPE __cc name(args)"),
                ' fall back to parsing it as text.  Textual params lack the
                ' full type tree the cache would have, but they're still
                ' enough for the template builder's placeholder generation.
                Dim cellText As String = If(row.Cells(0).Value?.ToString(), "")
                If cellText.Contains("(") Then
                    resolvedSig = cellText
                    resolvedParams = ParseSignatureParameters(cellText)
                End If
                ' Still unresolved (bare export name, cache miss)? The form
                ' opens immediately and the async resolve below fills it in
                ' when symbols land.  NEVER resolve synchronously here:
                ' SymbolResolver may pull a PDB over the network on a cold
                ' cache and would block the UI 30-60s.
            End If

            ' Manual-mapped rows only need to tell the snippet form THAT they're
            ' manual-mapped; the emitted template resolves the export at runtime
            ' from process memory via SnippetResolveManualExport(dll, fn), so no
            ' pre-baked address needs to travel with the selection.
            Dim dllLabel As String =
                If(isManualMapped,
                   If(String.IsNullOrEmpty(_manualMapName), "<manual-mapped>", _manualMapName),
                   Path.GetFileName(CurrentModulePath))

            Dim form3 = New SnippetCallForm With {
                .ProcessId = CurrentProcessId,
                .DllName = dllLabel,
                .FunctionName = functionName,
                .ResolvedParameters = resolvedParams,
                .ResolvedSignature = resolvedSig,
                .IsManualMapped = isManualMapped
            }
            form3.Show()

            ' If we opened with no resolved params, ask SymbolResolver to work
            ' on it in the background and push results back into the open form.
            ' This preserves both invariants: the form is on-screen immediately,
            ' AND when a slow PDB fetch finishes, the user gets the pre-filled
            ' template without having to close and reopen.
            ' Skip in manual-mapped mode: there is no on-disk module for
            ' SymbolResolver to open, and the target's own PDB (if it exists)
            ' can't be located from just a remote base.
            If resolvedParams Is Nothing AndAlso Not isManualMapped Then
                ResolveParametersForFunction(functionName, CurrentModulePath, Dgv2.CurrentRow.Index, form3)
            End If

        Catch ex As Exception
            AppUtils.Log("CallFunc", $"Error calling function: {ex.Message}")
        End Try
    End Sub

    ' Parses a resolved C-style signature string into a flat list of
    ' ResolvedParameter objects that Form3 uses to build dynamic input rows.
    ' Handles signatures in the format produced by SymbolResolver / header parser:
    '   BOOL __stdcall MessageBoxW(HWND hWnd, LPCWSTR lpText, LPCWSTR lpCaption, UINT uType)
    Friend Shared Function ParseSignatureParameters(signature As String) As List(Of SymbolResolver.ResolvedParameter)
        Dim result As New List(Of SymbolResolver.ResolvedParameter)

        ' Extract the content inside the outermost parentheses
        Dim parenOpen As Integer = signature.IndexOf("("c)
        Dim parenClose As Integer = signature.LastIndexOf(")"c)
        If parenOpen < 0 OrElse parenClose <= parenOpen Then Return result

        Dim paramBlock As String = signature.Substring(parenOpen + 1, parenClose - parenOpen - 1).Trim()
        If String.IsNullOrWhiteSpace(paramBlock) OrElse
       paramBlock.Equals("void", StringComparison.OrdinalIgnoreCase) OrElse
       paramBlock.Equals("VOID", StringComparison.OrdinalIgnoreCase) Then
            Return result
        End If

        ' Split on commas, respecting nested parentheses (function pointer params)
        Dim parts As New List(Of String)
        Dim depth As Integer = 0
        Dim cur As New System.Text.StringBuilder()
        For Each ch As Char In paramBlock
            Select Case ch
                Case "("c : depth += 1 : cur.Append(ch)
                Case ")"c : depth -= 1 : cur.Append(ch)
                Case ","c
                    If depth = 0 Then
                        parts.Add(cur.ToString().Trim())
                        cur.Clear()
                    Else
                        cur.Append(ch)
                    End If
                Case Else : cur.Append(ch)
            End Select
        Next
        If cur.Length > 0 Then parts.Add(cur.ToString().Trim())

        ' SAL annotation prefixes to strip (common ones from Windows SDK / phnt).
        ' IMPORTANT: patterns are anchored with \b word boundaries on both sides so that
        ' substrings like "IN" inside "LARGE_INTEGER" or "OUT" inside "ROUTINE" are never
        ' matched.  Underscore is a word character in .NET regex, so "_In_" already has
        ' natural word boundaries when it appears as a standalone token before a type name.
        Dim salPrefixes() As String = {
        "_In_reads_bytes_opt_", "_Out_writes_bytes_to_opt_", "_Out_writes_bytes_to_",
        "_Out_writes_bytes_all_opt_", "_Out_writes_bytes_all_", "_Out_writes_bytes_opt_",
        "_Out_writes_bytes_", "_In_reads_bytes_",
        "_Out_writes_to_opt_", "_Out_writes_to_", "_Out_writes_all_opt_", "_Out_writes_all_",
        "_In_reads_", "_Out_writes_",
        "_Inout_updates_bytes_all_opt_", "_Inout_updates_bytes_all_",
        "_Inout_updates_bytes_opt_", "_Inout_updates_bytes_",
        "_Inout_updates_all_opt_", "_Inout_updates_all_", "_Inout_updates_opt_", "_Inout_updates_",
        "_Out_updates_bytes_all_opt_", "_Out_updates_bytes_all_",
        "_Out_updates_bytes_opt_", "_Out_updates_bytes_",
        "_Out_updates_all_opt_", "_Out_updates_all_", "_Out_updates_opt_", "_Out_updates_",
        "_In_updates_bytes_opt_", "_In_updates_bytes_",
        "_In_opt_", "_Out_opt_", "_Inout_opt_",
        "_In_", "_Out_", "_Inout_", "_In_z_", "_Out_z_",
        "OPTIONAL", "IN", "OUT", "__in", "__out", "__inout"
    }

        For ordinal As Integer = 0 To parts.Count - 1
            Dim part As String = parts(ordinal).Trim()
            If String.IsNullOrWhiteSpace(part) OrElse part = "..." Then Continue For

            ' Strip SAL annotations — word boundaries prevent matching inside type names.
            For Each sal In salPrefixes
                Dim pattern As String = "\b" & System.Text.RegularExpressions.Regex.Escape(sal) & "\b(\([^)]*\))?\s*"
                part = System.Text.RegularExpressions.Regex.Replace(part, pattern, "").Trim()
            Next
            If String.IsNullOrWhiteSpace(part) Then Continue For

            Dim param As New SymbolResolver.ResolvedParameter()
            param.Ordinal = ordinal

            Dim tokens() As String = part.Split(New Char() {" "c}, StringSplitOptions.RemoveEmptyEntries)
            If tokens.Length = 0 Then Continue For

            If tokens.Length = 1 Then
                param.TypeName = tokens(0)
                param.Name = $"param{ordinal}"
            Else
                ' Last token is the parameter name (possibly prefixed with *)
                Dim lastName As String = tokens(tokens.Length - 1)
                Dim stars As Integer = lastName.Length - lastName.TrimStart("*"c).Length
                Dim cleanName As String = lastName.TrimStart("*"c)
                param.Name = If(cleanName.Length > 0 AndAlso
                            (Char.IsLetter(cleanName(0)) OrElse cleanName(0) = "_"c),
                            cleanName, $"param{ordinal}")
                param.TypeName = (String.Join(" ", tokens.Take(tokens.Length - 1)) &
                              New String("*"c, stars)).Trim()
            End If

            If String.IsNullOrWhiteSpace(param.TypeName) Then param.TypeName = "?"
            result.Add(param)
        Next

        Return result
    End Function

    ' Resolves parameters for a single function row using DbgHelp and updates the grid.
    ' Formats a ResolvedFunction into the grid cell string used by both resolve helpers.
    Private Shared Function FormatResolvedSignature(func As SymbolResolver.ResolvedFunction,
                                                    fallbackName As String) As String
        Dim name = If(Not String.IsNullOrWhiteSpace(func?.Name), func.Name, fallbackName)
        Dim retPart = If(String.IsNullOrWhiteSpace(func?.ReturnType), "", func.ReturnType.Trim() & " ")
        Dim ccPart = If(String.IsNullOrWhiteSpace(func?.CallingConvention), "", func.CallingConvention.Trim() & " ")
        If func Is Nothing OrElse func.Parameters.Count = 0 Then Return $"{retPart}{ccPart}{name}()"
        Dim paramList = String.Join(", ", func.Parameters.Select(Function(p) $"{p.TypeName} {p.Name}"))
        Return $"{retPart}{ccPart}{name}({paramList})"
    End Function

    ' targetForm is optional: when provided, the resolved signature/params
    ' are pushed into it via SetResolvedSignature so an already-open Call Form
    ' can refresh its template as soon as symbols arrive.  Resolve failures
    ' are also forwarded so the user sees the error in the form's own log
    ' instead of only in the main app log.
    Private Sub ResolveParametersForFunction(functionName As String,
                                              modulePath As String,
                                              rowIndex As Integer,
                                              Optional targetForm As SnippetCallForm = Nothing)
        AppUtils.Log("Symbols", $"Resolving parameters for {functionName} via symbol server...")
        Dim debugAction As Action(Of String) = _log

        Task.Run(Sub()
                     Try
                         Dim resolved = SymbolResolver.ResolveFunctionParameters(
                             modulePath,
                             New String() {functionName},
                             Nothing,
                             debugAction)

                         Dim resolvedFunc As SymbolResolver.ResolvedFunction =
                             If(resolved.Count > 0, resolved(0), Nothing)

                         Dim paramStr As String = If(resolvedFunc IsNot Nothing,
                             FormatResolvedSignature(resolvedFunc, functionName),
                             functionName)

                         Me.BeginInvoke(Sub()
                                            Try
                                                ' Cache the full ResolvedFunction so FunctionMenu_BuildCallSnippet can pass
                                                ' pre-computed out-buf sizes to Form3 without re-running DbgHelp.
                                                If resolvedFunc IsNot Nothing Then
                                                    _resolvedFuncCache(functionName) = resolvedFunc
                                                End If
                                                If Dgv2.Rows.Count > rowIndex Then
                                                    Dgv2.Rows(rowIndex).Cells(0).Value = paramStr
                                                    AppUtils.Log("Symbols", $"Resolved: {paramStr}")
                                                End If
                                            Catch ex As Exception
                                                AppUtils.Log("Symbols", $"ERROR updating grid: {ex.Message}")
                                            End Try
                                        End Sub)

                         ' Push into an open Call Form if one asked for it.
                         ' SetResolvedSignature marshals to the form's UI thread
                         ' internally, so calling it from the background is safe.
                         If targetForm IsNot Nothing AndAlso Not targetForm.IsDisposed Then
                             Try
                                 If resolvedFunc IsNot Nothing Then
                                     targetForm.SetResolvedSignature(paramStr, resolvedFunc.Parameters)
                                 Else
                                     targetForm.SetResolvedSignature(Nothing, Nothing,
                                         $"No symbols found for {functionName}.")
                                 End If
                             Catch
                                 ' Form was closed between the IsDisposed check
                                 ' and the invoke — ignore.
                             End Try
                         End If
                     Catch ex As Exception
                         debugAction($"ERROR resolving {functionName}: {ex.Message}")
                         If targetForm IsNot Nothing AndAlso Not targetForm.IsDisposed Then
                             Try
                                 targetForm.SetResolvedSignature(Nothing, Nothing, ex.Message)
                             Catch
                             End Try
                         End If
                     End Try
                 End Sub)
    End Sub

    ' Resolves parameters for ALL functions in the current module.
    ' Results are batched and pushed to the UI in one BeginInvoke per chunk
    ' rather than one per row, to avoid flooding the message queue.
    Private Sub ResolveAllParameters(modulePath As String)
        AppUtils.Log("Symbols", $"Resolving ALL parameters for {IO.Path.GetFileName(modulePath)} — this may take a while...")
        Dim debugAction As Action(Of String) = _log

        ' Snapshot grid state on the UI thread before going async.  Use the
        ' row's canonical name (tag → cell-0 regex → verbatim) so rows whose
        ' cell was rewritten by a prior Reverse Params run — now holding a
        ' formatted signature — still resolve against their real export name.
        Dim rowData As New List(Of (Index As Integer, Name As String))
        For i As Integer = 0 To Dgv2.Rows.Count - 1
            Dim resolvedName As String = ResolveRowFunctionName(Dgv2.Rows(i))
            If Not String.IsNullOrEmpty(resolvedName) Then rowData.Add((i, resolvedName))
        Next

        Const ChunkSize As Integer = 50   ' rows updated per BeginInvoke

        Task.Run(Sub()
                     Try
                         Dim allNames = rowData.Select(Function(r) r.Name)
                         Dim resolved = SymbolResolver.ResolveFunctionParameters(
                             modulePath, allNames, Nothing, debugAction)

                         ' Build name → first result lookup; GroupBy handles duplicate exports
                         Dim lookup = resolved _
                             .GroupBy(Function(f) f.Name, StringComparer.Ordinal) _
                             .ToDictionary(Function(g) g.Key, Function(g) g.First(), StringComparer.Ordinal)

                         ' Build all formatted strings on the background thread, then push
                         ' to UI in chunks so the grid stays responsive during large resolves.
                         ' Also carry the resolved func objects so we can cache them on the UI thread.
                         Dim updates As New List(Of (Index As Integer, Text As String, Func As SymbolResolver.ResolvedFunction))(rowData.Count)
                         For Each row In rowData
                             Dim func As SymbolResolver.ResolvedFunction = Nothing
                             Dim paramStr As String = If(lookup.TryGetValue(row.Name, func),
                                                         FormatResolvedSignature(func, row.Name),
                                                         row.Name)
                             updates.Add((row.Index, paramStr, func))
                         Next

                         Dim i As Integer = 0
                         While i < updates.Count
                             Dim chunk = updates.Skip(i).Take(ChunkSize).ToList()
                             i += ChunkSize
                             Me.BeginInvoke(Sub()
                                                For Each upd In chunk
                                                    Try
                                                        ' Cache the ResolvedFunction so Form3 gets pre-computed out-buf sizes.
                                                        If upd.Func IsNot Nothing Then
                                                            _resolvedFuncCache(upd.Func.Name) = upd.Func
                                                        End If
                                                        If Dgv2.Rows.Count > upd.Index Then
                                                            Dgv2.Rows(upd.Index).Cells(0).Value = upd.Text
                                                        End If
                                                    Catch
                                                    End Try
                                                Next
                                            End Sub)
                         End While

                         debugAction($"Finished resolving all parameters for {IO.Path.GetFileName(modulePath)}")
                     Catch ex As Exception
                         debugAction($"ERROR in ResolveAllParameters: {ex.Message}")
                     End Try
                 End Sub)
    End Sub

    Private Sub FunctionMenu_ResolveParams(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return

        Dim row = Dgv2.CurrentRow
        ' Prefer the row's tag over cell 0 — the cell may have been rewritten
        ' by a prior Reverse Params run into a formatted signature ("LONG
        ' __cdecl Foo(void* param0)"), which SymbolResolver can't look up.
        ' The tag's RawName is the original export string from the DLL and
        ' is what phnt/PDB/SDK actually key on.
        Dim funcName As String = ResolveRowFunctionName(row)
        If String.IsNullOrEmpty(funcName) OrElse String.IsNullOrEmpty(CurrentModulePath) Then Return
        ResolveParametersForFunction(funcName, CurrentModulePath, row.Index)
    End Sub

    ' Extracts the canonical function name for a row, tolerating whatever the
    ' cell has been rewritten to.  Priority:
    '   1. row.Tag.RawName (set at population time in both view modes; never
    '      mutated by Reverse/Resolve).
    '   2. Cell 0 text after stripping a resolved-signature wrapper —
    '      "TYPE __cc name(args)" → "name" via the same regex FunctionMenu_BuildCallSnippet
    '      uses.
    '   3. Cell 0 verbatim as a last resort.
    Private Shared Function ResolveRowFunctionName(row As DataGridViewRow) As String
        Dim tag = TryCast(row.Tag, ExportedFunctionRow)
        If tag IsNot Nothing AndAlso Not String.IsNullOrEmpty(tag.RawName) Then
            Return tag.RawName
        End If

        Dim cellText As String = If(row.Cells(0).Value?.ToString(), "")
        If cellText.Contains("(") Then
            Dim m = System.Text.RegularExpressions.Regex.Match(cellText, "\b(\w+)\s*\(")
            If m.Success Then Return m.Groups(1).Value
        End If

        Dim colonPos As Integer = cellText.IndexOf(":"c)
        Return If(colonPos > 0, cellText.Substring(0, colonPos).Trim(), cellText.Trim())
    End Function

    ' Handler for the manual-mapped "Reverse Params" context menu item.
    ' Tries Tier 1 (demangle) first — it costs almost nothing and yields
    ' precise types — then falls back to Tier 2 (prologue analysis in the
    ' target's own memory) for extern "C" exports where demangling has no
    ' signal.  The recovered ResolvedFunction is cached and folded into
    ' the row's display cell so a subsequent Build Call Snippet picks it
    ' up like any other resolved row.
    Private Sub FunctionMenu_ReverseParamsManualMapped(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        If _manualMapBase = 0UL Then
            AppUtils.Log("ExportReverser", "current view is not showing a manually-mapped image.")
            Return
        End If

        Dim row = Dgv2.CurrentRow
        Dim tag = TryCast(row.Tag, ExportedFunctionRow)
        If tag Is Nothing OrElse String.IsNullOrEmpty(tag.RawName) Then
            AppUtils.Log("ExportReverser", "row is missing its manual-mapped metadata.")
            Return
        End If

        Dim rowIndex As Integer = row.Index
        Dim rawName As String = tag.RawName
        Dim rva As UInteger = tag.Rva
        Dim pid As Integer = CurrentProcessId
        Dim baseAddr As ULong = _manualMapBase
        Dim debugAction As Action(Of String) = _log

        AppUtils.Log("ExportReverser", $"Reversing parameters for {rawName} at RVA 0x{rva:X}...")

        ' The reversers are pure/CPU-bound (demangle is a dbghelp call,
        ' prologue is a single ReadProcessMemory + Iced decode of ~256 bytes)
        ' but running them on a background thread keeps the UI responsive
        ' if the process is paged out and the RPM stalls for a moment.
        Task.Run(Sub()
                     Try
                         Dim result = ExportReverser.TryReverseByDemangling(
                             rawName, rva,
                             AddressOf DisplayForm.ParseSignatureParameters,
                             debugAction)
                         If result Is Nothing Then
                             result = ExportReverser.TryReverseByPrologue(
                                 pid, baseAddr, rva,
                                 If(String.IsNullOrEmpty(rawName), $"sub_{rva:X}", rawName),
                                 debugAction)
                         End If

                         If result Is Nothing OrElse result.Function Is Nothing Then
                             AppUtils.Log("ExportReverser", $"could not recover a signature for {rawName}.")
                             Return
                         End If

                         Dim displayName As String = If(rawName.StartsWith("?"),
                                                        SymbolResolver.DemangleMsvc(rawName),
                                                        result.Function.Name)
                         Dim paramStr As String = FormatResolvedSignature(result.Function, displayName)

                         Me.BeginInvoke(Sub()
                                            Try
                                                _resolvedFuncCache(rawName) = result.Function
                                                ' Also cache under the demangled/display name so FunctionMenu_BuildCallSnippet's
                                                ' cache lookup (which uses whatever ends up in cell 0) hits.
                                                If displayName IsNot Nothing AndAlso displayName <> rawName Then
                                                    _resolvedFuncCache(displayName) = result.Function
                                                End If
                                                If Dgv2.Rows.Count > rowIndex Then
                                                    Dgv2.Rows(rowIndex).Cells(0).Value = paramStr
                                                End If
                                                Dim methodLabel = If(result.Method = ExportReverser.ReverseMethod.Demangle,
                                                                     "demangle", "prologue analysis")
                                                AppUtils.Log("ExportReverser", $"({methodLabel}): {paramStr}")
                                                If Not String.IsNullOrEmpty(result.Notes) Then
                                                    AppUtils.Log("ExportReverser", $"    Note: {result.Notes}")
                                                End If
                                            Catch ex As Exception
                                                AppUtils.Log("ExportReverser", $"ERROR updating grid after reverse: {ex.Message}")
                                            End Try
                                        End Sub)
                     Catch ex As Exception
                         AppUtils.Log("ExportReverser", $"ERROR for {rawName}: {ex.GetType.Name}: {ex.Message}")
                     End Try
                 End Sub)
    End Sub

    ' Disk-based counterpart to the manual-mapped reverser.  For DLLs that
    ' have no PDB and aren't in phnt/SDK headers — third-party runtimes,
    ' game DLLs, adware, custom drivers' companion DLLs — this offers a
    ' best-effort signature without a network round-trip: demangle the
    ' export name when possible, otherwise walk the prologue bytes read
    ' from the FILE on disk (not the loaded module in memory — disk gives
    ' original, unhooked bytes).
    Private Sub FunctionMenu_ReverseParamsBestEffort(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        If String.IsNullOrEmpty(CurrentModulePath) Then
            AppUtils.Log("ExportReverser", "no module path — use Resolve on a manual-mapped view.")
            Return
        End If

        Dim row = Dgv2.CurrentRow
        Dim tag = TryCast(row.Tag, ExportedFunctionRow)
        If tag Is Nothing OrElse String.IsNullOrEmpty(tag.RawName) Then
            AppUtils.Log("ExportReverser", "row is missing its export metadata.")
            Return
        End If

        Dim rowIndex As Integer = row.Index
        Dim rawName As String = tag.RawName
        Dim rva As UInteger = tag.Rva
        Dim dllPath As String = CurrentModulePath
        Dim debugAction As Action(Of String) = _log

        AppUtils.Log("ExportReverser", $"Reversing parameters for {rawName} at RVA 0x{rva:X} ({IO.Path.GetFileName(dllPath)})...")

        Task.Run(Sub()
                     Try
                         Dim result = ExportReverser.TryReverseByDemangling(
                             rawName, rva,
                             AddressOf DisplayForm.ParseSignatureParameters,
                             debugAction)
                         If result Is Nothing Then
                             result = ExportReverser.TryReverseByPrologueFromFile(
                                 dllPath, rva,
                                 If(String.IsNullOrEmpty(rawName), $"sub_{rva:X}", rawName),
                                 debugAction)
                         End If

                         If result Is Nothing OrElse result.Function Is Nothing Then
                             AppUtils.Log("ExportReverser", $"could not recover a signature for {rawName}.")
                             Return
                         End If

                         Dim displayName As String = If(rawName.StartsWith("?"),
                                                        SymbolResolver.DemangleMsvc(rawName),
                                                        result.Function.Name)
                         Dim paramStr As String = FormatResolvedSignature(result.Function, displayName)

                         Me.BeginInvoke(Sub()
                                            Try
                                                _resolvedFuncCache(rawName) = result.Function
                                                If displayName IsNot Nothing AndAlso displayName <> rawName Then
                                                    _resolvedFuncCache(displayName) = result.Function
                                                End If
                                                If Dgv2.Rows.Count > rowIndex Then
                                                    Dgv2.Rows(rowIndex).Cells(0).Value = paramStr
                                                End If
                                                Dim methodLabel = If(result.Method = ExportReverser.ReverseMethod.Demangle,
                                                                     "demangle", "prologue analysis")
                                                AppUtils.Log("ExportReverser", $"({methodLabel}): {paramStr}")
                                                If Not String.IsNullOrEmpty(result.Notes) Then
                                                    AppUtils.Log("ExportReverser", $"    Note: {result.Notes}")
                                                End If
                                            Catch ex As Exception
                                                AppUtils.Log("ExportReverser", $"ERROR updating grid after reverse: {ex.Message}")
                                            End Try
                                        End Sub)
                     Catch ex As Exception
                         AppUtils.Log("ExportReverser", $"ERROR for {rawName}: {ex.GetType.Name}: {ex.Message}")
                     End Try
                 End Sub)
    End Sub

    ' Resolve parameters for every function in the grid
    Private Sub FunctionMenu_ResolveAllParams(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return

        Dim confirm = MessageBox.Show(
            Me,
            $"This will download/load the PDB for {IO.Path.GetFileName(CurrentModulePath)} and resolve all function signatures." &
            vbCrLf & vbCrLf &
            "First run may take around 30-60 seconds while symbols download. Continue?",
            "Resolve All Parameters",
            MessageBoxButtons.YesNo, MessageBoxIcon.Question)
        If confirm = DialogResult.Yes Then
            ResolveAllParameters(CurrentModulePath)
        End If
    End Sub

    Private Async Sub ToolStripButtonHandles_Click(sender As Object, e As EventArgs) Handles ToolStripButtonHandles.Click
        Await ShowProcHandles(CurrentProcessId)
    End Sub

    Private Async Sub ToolStripButtonModules_Click(sender As Object, e As EventArgs) Handles ToolStripButtonModules.Click
        Await ShowProcModules(CurrentProcessId)
    End Sub

    Private Sub ToolStripButtonExportDgv2_Click(sender As Object, e As EventArgs) Handles ToolStripButtonExportDgv2.Click
        Dim filepicker As New SaveFileDialog() With {
            .Title = "Export Grid to JSON File",
            .Filter = "JSON Files (*.json)|*.json|All Files (*.*)|*.*",
            .DefaultExt = "json",
            .FileName = "grid.json",
            .OverwritePrompt = True,
            .AddExtension = True
        }
        If filepicker.ShowDialog(Me) = DialogResult.OK Then
            Me.Cursor = Cursors.WaitCursor
            Dim bRet = AppUtils.ExportDgvToJsonFile(filepicker.FileName, Dgv2, Me.Text)
            Me.Cursor = Cursors.Default
            If bRet = True Then
                AppUtils.Log("Display", $"Exported grid to {filepicker.FileName}")
            Else
                AppUtils.Log("Display", $"Failed to export grid to {filepicker.FileName}")
            End If
        End If
    End Sub

    Private Sub Form2_FormClosed(sender As Object, e As EventArgs) Handles Me.FormClosed
        _peInfoPath = ""
        _cachedPe = Nothing
        _cachedPePath = ""
    End Sub

    Private Async Sub ToolStripButtonThreads_Click(sender As Object, e As EventArgs) Handles ToolStripButtonThreads.Click
        Await ViewThreads(CurrentProcessId)
    End Sub

    Private Async Sub ToolStripButtonNetwork_Click(sender As Object, e As EventArgs) Handles ToolStripButtonNetwork.Click
        Await ViewNetworkConnections(CurrentProcessId)
    End Sub

    ' Persistent search state for Dgv2 — chameleon grid that swaps between
    ' many views (modules, handles, memory regions, heap, integrity, etc.).
    ' Some of those views switch to VirtualMode; without a per-view getter
    ' the DGV-cell fallback is used, which is fine for the typical row counts
    ' (thousands, not millions).  The getter infrastructure is in place via
    ' FindInGridAsync if a specific view ever needs it.
    Private _dgv2SearchState As New AppUtils.GridSearchState()

    Private Async Sub ToolStripButtonSearch_Click(sender As Object, e As EventArgs) Handles ToolStripButtonSearch.Click
        Await AppUtils.FindInGridAsync(
            Dgv2, _dgv2SearchState, AppUtils.GridSearchStep.NewSearch,
            sourceName:="Search")
    End Sub

    ' F3 / Shift+F3 navigate the cached match set from the last search.
    Protected Overrides Function ProcessCmdKey(ByRef msg As Message, keyData As Keys) As Boolean
        If keyData = Keys.F3 Then
            AppUtils.FindInGridAsync(
                Dgv2, _dgv2SearchState, AppUtils.GridSearchStep.Next,
                sourceName:="Search").FireAndForget()
            Return True
        ElseIf keyData = (Keys.Shift Or Keys.F3) Then
            AppUtils.FindInGridAsync(
                Dgv2, _dgv2SearchState, AppUtils.GridSearchStep.Previous,
                sourceName:="Search").FireAndForget()
            Return True
        End If
        Return MyBase.ProcessCmdKey(msg, keyData)
    End Function

    Public Sub OpenOrViewPEInfo(procId As Integer)
        If procId > 0 Then
            ' Prefer QueryFullProcessImageName (needs only PROCESS_QUERY_
            ' LIMITED_INFORMATION) so Session 0 SYSTEM processes like
            ' wininit / csrss / lsass / services still resolve when we're
            ' elevated + SeDebug.  Falling back to Process.MainModule —
            ' which needs PROCESS_VM_READ | PROCESS_QUERY_INFORMATION —
            ' would fail with "Access is denied" on those targets even
            ' though the on-disk EXE is world-readable.
            Dim exePath As String = HandleEnumerator.TryGetImagePath(procId)
            If Not String.IsNullOrWhiteSpace(exePath) Then
                Me.CurrentProcessId = procId
                ViewPeInfo(exePath, procId).FireAndForget()
                Return
            End If

            ' Fallback for the pathological case where even
            ' PROCESS_QUERY_LIMITED_INFORMATION was denied (PPL, System,
            ' fully-mitigated target).  Try MainModule so we surface a
            ' real error if the process is genuinely unreachable.
            Try
                Using proc As Process = Process.GetProcessById(procId)
                    Dim mainModPath As String = proc.MainModule?.FileName
                    If Not String.IsNullOrWhiteSpace(mainModPath) Then
                        Me.CurrentProcessId = procId
                        ViewPeInfo(mainModPath, procId).FireAndForget()
                        Return
                    End If
                End Using
            Catch ex As Exception
                AppUtils.Log("Display",
                    $"Could not get path for PID {procId} ({ex.Message}). " &
                    "Target is likely protected (PPL) or in a session we can't reach; " &
                    "use the file picker to open the on-disk copy directly.")
                Return
            End Try
        End If

        ' No valid/selected process — open file picker
        Using ofd As New OpenFileDialog()
            ofd.Title = "Open PE File"
            ofd.Filter = "PE Files (*.exe;*.dll;*.sys)|*.exe;*.dll;*.sys|All Files (*.*)|*.*"
            Select Case ofd.ShowDialog(Me)
                Case DialogResult.OK
                    ViewPeInfo(ofd.FileName).FireAndForget()
                Case DialogResult.Cancel
                    AppUtils.Log("Display", "Open PE File canceled by user.")
                Case Else
                    AppUtils.Log("Display", "Unexpected dialog result when opening PE file.")
            End Select
        End Using
    End Sub

    Private Sub ToolStripButtonPEInfo_Click(sender As Object, e As EventArgs) Handles ToolStripButtonPEInfo.Click
        OpenOrViewPEInfo(CurrentProcessId)
    End Sub

    Private Async Sub ToolStripButtonMemRegions_Click(sender As Object, e As EventArgs) Handles ToolStripButtonMemRegions.Click
        Await MemRegionsToDgv3(CurrentProcessId)
    End Sub

    ' =========================================================================
    ' Thread register popup — reads TID from selected Thread-view row (#8)
    ' =========================================================================
    Private Sub ThreadMenu_ViewRegisters(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim tidStr = Dgv2.CurrentRow.Cells("colTID").Value?.ToString()
        Dim tid As UInteger
        If Not UInteger.TryParse(tidStr, tid) Then
            AppUtils.Log("Threads", "Could not parse thread ID from selected row.")
            Return
        End If

        Dim regs = XExeAndXDll.GetThreadRegisters(tid, CurrentProcessId, _log)
        If Not regs.Success Then
            AppUtils.Log("Threads", $"GetThreadRegisters failed: {regs.ErrorMessage}")
            Return
        End If

        Dim txt As New System.Text.StringBuilder()
        txt.AppendLine($"Thread {tid}  —  PID {CurrentProcessId}")
        txt.AppendLine()
        txt.AppendLine($"  RIP = 0x{regs.Rip:X16}    RSP = 0x{regs.Rsp:X16}")
        txt.AppendLine($"  RAX = 0x{regs.Rax:X16}    RBX = 0x{regs.Rbx:X16}")
        txt.AppendLine($"  RCX = 0x{regs.Rcx:X16}    RDX = 0x{regs.Rdx:X16}")
        txt.AppendLine($"  RBP = 0x{regs.Rbp:X16}    RSI = 0x{regs.Rsi:X16}")
        txt.AppendLine($"  RDI = 0x{regs.Rdi:X16}    EFL = 0x{regs.EFlags:X8}")
        txt.AppendLine($"  R8  = 0x{regs.R8:X16}    R9  = 0x{regs.R9:X16}")
        txt.AppendLine($"  R10 = 0x{regs.R10:X16}    R11 = 0x{regs.R11:X16}")
        txt.AppendLine($"  R12 = 0x{regs.R12:X16}    R13 = 0x{regs.R13:X16}")
        txt.AppendLine($"  R14 = 0x{regs.R14:X16}    R15 = 0x{regs.R15:X16}")
        txt.AppendLine()
        txt.AppendLine($"  CS = 0x{regs.SegCs:X4}   DS = 0x{regs.SegDs:X4}   ES = 0x{regs.SegEs:X4}")
        txt.AppendLine($"  FS = 0x{regs.SegFs:X4}   GS = 0x{regs.SegGs:X4}   SS = 0x{regs.SegSs:X4}")
        txt.AppendLine()
        txt.AppendLine($"  DR0 = 0x{regs.Dr0:X16}    DR1 = 0x{regs.Dr1:X16}")
        txt.AppendLine($"  DR2 = 0x{regs.Dr2:X16}    DR3 = 0x{regs.Dr3:X16}")
        txt.AppendLine($"  DR6 = 0x{regs.Dr6:X16}    DR7 = 0x{regs.Dr7:X16}")
        ShowValuePreviewPopup($"Registers — TID {tid}", txt.ToString())
    End Sub

    Private Function GetSelectedTid() As UInteger
        If Dgv2.CurrentRow Is Nothing Then Return 0UI
        Dim tidStr = Dgv2.CurrentRow.Cells("colTID").Value?.ToString()
        Dim tid As UInteger
        Return If(UInteger.TryParse(tidStr, tid), tid, 0UI)
    End Function

    ' Opens the target thread's SEH chain in its own SehChainForm window
    ' — same pattern ThreadMenu_ShowWaitChain uses for WaitChainForm.
    ' Runs the walk inside the child form so the Threads grid the user
    ' right-clicked from stays intact.  The per-row context-menu actions
    ' (Disassemble at Handler, Open Handler In Hex Editor) live on the
    ' new form's grid, not on this DisplayForm's Dgv2.
    Private Sub ThreadMenu_ShowSehChain(sender As Object, e As EventArgs)
        Dim tid = GetSelectedTid()
        If tid = 0UI Then
            AppUtils.Log("Threads", "No thread selected.")
            Return
        End If
        Dim f As New SehChainForm(CurrentProcessId, tid) With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Me.Left + 60, Me.Top - 60)
        }
        f.Show()
    End Sub

    Private Sub ThreadMenu_ShowWaitChain(sender As Object, e As EventArgs)
        Dim tid = GetSelectedTid()
        If tid = 0UI Then
            AppUtils.Log("Threads", "No thread selected.")
            Return
        End If
        Dim f As New WaitChainForm(tid) With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Me.Left + 60, Me.Top - 60)
        }
        f.Show()
    End Sub

    Private Sub ThreadMenu_ResolveStartAddr(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim addrStr = If(Dgv2.CurrentRow.Cells("colStart").Value?.ToString(), "")
        If String.IsNullOrWhiteSpace(addrStr) Then Return

        Me.Cursor = Cursors.WaitCursor
        Dim pid = CurrentProcessId
        Task.Run(Function() HandleEnumerator.ResolveThreadStartAddress(pid, addrStr)) _
            .ContinueWith(Sub(t)
                              Me.Cursor = Cursors.Default
                              Dim result = If(t.Exception IsNot Nothing, $"Error: {t.Exception.InnerException?.Message}", t.Result)
                              AppUtils.Log("Resolve", $"{addrStr} → {result}")
                              ShowValuePreviewPopup($"Start Address — {addrStr}", result)
                          End Sub, TaskScheduler.FromCurrentSynchronizationContext())
    End Sub

    Private Sub ThreadMenu_Suspend(sender As Object, e As EventArgs)
        Dim tid = GetSelectedTid()
        If tid = 0UI Then Return
        Dim err = XExeAndXDll.SuspendThreadById(tid)
        If String.IsNullOrEmpty(err) Then
            AppUtils.Log("Threads", $"Suspended TID {tid}")
            ViewThreads(CurrentProcessId).FireAndForget()
        Else
            AppUtils.Log("Threads", $"SuspendThread TID {tid} failed: {err}")
            MessageBox.Show(err, "Suspend Failed", MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End If
    End Sub

    Private Sub ThreadMenu_Resume(sender As Object, e As EventArgs)
        Dim tid = GetSelectedTid()
        If tid = 0UI Then Return
        Dim err = XExeAndXDll.ResumeThreadById(tid)
        If String.IsNullOrEmpty(err) Then
            AppUtils.Log("Threads", $"Resumed TID {tid}")
            ViewThreads(CurrentProcessId).FireAndForget()
        Else
            AppUtils.Log("Threads", $"ResumeThread TID {tid} failed: {err}")
            MessageBox.Show(err, "Resume Failed", MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End If
    End Sub

    Private Sub ThreadMenu_Terminate(sender As Object, e As EventArgs)
        Dim tid = GetSelectedTid()
        If tid = 0UI Then Return
        Dim confirm = MessageBox.Show(
            $"Terminate thread TID {tid}? This may crash or destabilize the process.",
            "Confirm Terminate Thread",
            MessageBoxButtons.YesNo, MessageBoxIcon.Warning)
        If confirm <> DialogResult.Yes Then Return
        Dim err = XExeAndXDll.TerminateThreadById(tid)
        If String.IsNullOrEmpty(err) Then
            AppUtils.Log("Threads", $"Terminated TID {tid}")
            ViewThreads(CurrentProcessId).FireAndForget()
        Else
            AppUtils.Log("Threads", $"TerminateThread TID {tid} failed: {err}")
            MessageBox.Show(err, "Terminate Failed", MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End If
    End Sub

    ' =========================================================================
    ' Token info view (#6)
    ' =========================================================================
    Public Async Function ViewTokenInfo(pid As Integer) As Task
        If Not VerifyProcExists(pid) Then Return

        Me.Text = $"Token Info — PID {pid}  [reading...]"
        Me.CurrentProcessId = pid
        Me.CurrentViewMode = "Token"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colField", .HeaderText = "Field", .Width = 180})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colValue", .HeaderText = "Value", .Width = 450})

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim info = Await Task.Run(Function() HandleEnumerator.GetProcessTokenInfo(pid, _log))

            ' Form may have closed under us during a slow PPL-target probe.
            If Me.IsDisposed Then Return

            Dim rowList As New List(Of DataGridViewRow)

            Dim addRow As Action(Of String, String) = Sub(field As String, value As String)
                                                          Dim r As New DataGridViewRow()
                                                          r.CreateCells(Dgv2, field, value)
                                                          rowList.Add(r)
                                                      End Sub

            If Not info.Success Then
                addRow("Error", info.ErrorMessage)
            Else
                addRow("User", $"{info.Domain}\{info.UserName}")
                addRow("SID", info.Sid)
                addRow("Integrity Level", info.IntegrityLevel)
                addRow("Session ID", info.SessionId.ToString())
                addRow("Token Type", info.TokenTypeName)
                addRow("", "")
                addRow("─── Privileges ───", $"({info.Privileges.Count} total)")
                For Each priv In info.Privileges.OrderBy(Function(p) p.Name)
                    Dim state As String = If(priv.Enabled, "Enabled", If(priv.EnabledDefault, "Default-Enabled", "Disabled"))
                    addRow($"  {priv.Name}", state)
                Next
            End If

            Me.Dgv2.SuspendLayout()
            Try
                If rowList.Count > 0 Then Me.Dgv2.Rows.AddRange(rowList.ToArray())
            Finally
                Me.Dgv2.ResumeLayout()
            End Try

            If info.Success Then
                Dim enabledCount = info.Privileges.Where(Function(p) p.Enabled).Count()
                Me.Text = $"Token Info — PID {pid}  |  {info.Domain}\{info.UserName}  |  {info.IntegrityLevel}  |  {enabledCount} / {info.Privileges.Count} privilege(s) enabled"
                AppUtils.DebugLog("Token",
                    $"complete [PID {pid}]: {info.Domain}\{info.UserName} ({info.IntegrityLevel}), " &
                    $"{info.Privileges.Count} privilege(s), {enabledCount} enabled",
                    _log)
            Else
                Me.Text = $"Token Info — PID {pid}  |  {info.ErrorMessage}"
            End If
        Catch ex As Exception
            AppUtils.Log("Token", $"ViewTokenInfo error: {ex.Message}")
            If Not Me.IsDisposed Then
                Me.Text = $"Token Info — PID {pid}  |  read failed (see log)"
            End If
        Finally
            If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
        End Try
    End Function

    ' =========================================================================
    ' Hook scan view (#2 / #3)
    ' =========================================================================
    Public Async Function ViewHookScan(pid As Integer) As Task
        If Not VerifyProcExists(pid) Then Return

        Me.Text = $"Hook Scan for PID: {pid}  [scanning...]"
        Me.CurrentProcessId = pid
        Me.CurrentViewMode = "HookScan"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colModule", .HeaderText = "Module", .Width = 160})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colFunction", .HeaderText = "Function", .Width = 220})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colVA", .HeaderText = "VA", .Width = 140})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colType", .HeaderText = "Hook Type", .Width = 140})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colTarget", .HeaderText = "Target", .Width = 200})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colBytes", .HeaderText = "First Bytes", .Width = 310})

        ' Per-scan cancellation: closing the form while a hook scan is in
        ' flight signals the token so the inner module loop exits early
        ' instead of running to completion and then trying to render on a
        ' disposed form. Handler is removed in Finally so repeated scans
        ' don't accumulate subscriptions.
        Dim cts As New Threading.CancellationTokenSource()
        Dim onClosing As FormClosingEventHandler = Sub(s, e) cts.Cancel()
        AddHandler Me.FormClosing, onClosing

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim token = cts.Token
            Dim results = Await Task.Run(
                Function() XExeAndXDll.ScanForHooks(pid, _log, includeClean:=False, ct:=token))

            ' If the user closed (or started another view on) the form while
            ' the scan was running, bail without touching Dgv2 — otherwise
            ' the next lines throw ObjectDisposedException on a dead form.
            If Me.IsDisposed OrElse token.IsCancellationRequested Then Return

            Dim sorted = results.OrderByDescending(Function(r) r.IsHooked) _
                                .ThenBy(Function(r) r.ModuleName) _
                                .ThenBy(Function(r) r.FunctionName).ToList()

            Dim rowList As New List(Of DataGridViewRow)
            For Each h In sorted
                Dim r As New DataGridViewRow()
                Dim tgtLabel As String = ""
                If h.IsHooked AndAlso h.TargetVa <> 0UL Then
                    tgtLabel = $"0x{h.TargetVa:X}"
                    If Not String.IsNullOrEmpty(h.TargetModule) Then
                        tgtLabel &= $"  ({h.TargetModule})"
                    End If
                End If
                r.CreateCells(Dgv2, h.ModuleName, h.FunctionName, $"0x{h.ExpectedVa:X}", h.HookType, tgtLabel, h.FirstBytes)
                If h.IsHooked Then
                    r.DefaultCellStyle.ForeColor = Drawing.Color.Firebrick
                    r.DefaultCellStyle.Font = FlaggedRowBoldFont
                End If
                rowList.Add(r)
            Next

            Me.Dgv2.SuspendLayout()
            Try
                If rowList.Count > 0 Then Me.Dgv2.Rows.AddRange(rowList.ToArray())
            Finally
                Me.Dgv2.ResumeLayout()
            End Try

            Dim hookCount = results.Where(Function(r) r.IsHooked).Count()
            Me.Text = $"Hook Scan — PID {pid}  |  {hookCount} hooked / {results.Count} exports scanned"
        Catch ex As Exception
            AppUtils.Log("HookScan", $"ViewHookScan error: {ex.Message}")
            ' Replace the "[scanning...]" header so the window doesn't
            ' permanently claim it is still working. Guard against the
            ' form having been disposed under us.
            If Not Me.IsDisposed Then
                Me.Text = $"Hook Scan — PID {pid}  |  scan failed (see log)"
            End If
        Finally
            RemoveHandler Me.FormClosing, onClosing
            cts.Dispose()
            If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
        End Try
    End Function

    ' =========================================================================
    ' Process mitigations view — host-side probe of GetProcessMitigationPolicy
    ' =========================================================================
    ' No injection involved: MitigationsProbe.ProbeMitigations opens the
    ' target with PROCESS_QUERY_INFORMATION and calls kernel32's
    ' GetProcessMitigationPolicy directly.  Answers "why did LoadLibraryW
    ' return NULL?" without needing to run any code inside the target — a
    ' snippet-based diagnostic couldn't, since the same mitigations that
    ' block injection block the snippet.  Rows whose decoded flags include a
    ' known injection-blocker (CIG.MicrosoftSignedOnly, ACG.ProhibitDynamicCode,
    ' ImageLoad.NoRemoteImages/NoLowMandatoryLabelImages, etc.) render
    ' Firebrick + bold, same convention as ScanForHooks.
    ' Cached Authenticode / signer-details result so the "Check
    ' Revocation (Online)" context-menu item can re-verify without
    ' re-running the full signer parse.  Cleared whenever the view mode
    ' changes away from "Authenticode".
    Private _authenticodeResult As MalwareScanner.ScanResult = Nothing

    ' Cached Environment Block entries so the "Copy All to Clipboard"
    ' context-menu item can dump the full env even after the user has
    ' typed in the toolbar's grid filter (which only hides rows, it
    ' doesn't drop them from the data source).
    Private _environmentEntries As List(Of ProcessEnvironmentReader.EnvironmentEntry) = Nothing

    ' Populate Dgv2 with the target process's environment block.
    ' Reads PEB → ProcessParameters → Environment via
    ' ProcessEnvironmentReader (x64 native only — WOW64 targets get an
    ' actionable "not supported" title).  Filtering is via the toolbar
    ' grid-search button; the copy-all shortcut lives on the Dgv2
    ' context menu.
    Public Async Function ViewEnvironmentBlock(pid As Integer, procName As String) As Task
        If Not VerifyProcExists(pid) Then Return

        Me.Text = $"Environment Block — PID {pid}  [reading...]"
        Me.CurrentProcessId = pid
        Me.CurrentViewMode = "Environment"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colName", .HeaderText = "Name", .Width = 260})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colValue", .HeaderText = "Value", .Width = 500})

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim r = Await Task.Run(Function() ProcessEnvironmentReader.Read(pid))

            ' Form may have closed under us during a slow PPL-target read.
            If Me.IsDisposed Then Return

            If Not r.Succeeded Then
                Me.Text = $"Environment Block — PID {pid} ({procName})  |  {r.Message}"
                _environmentEntries = Nothing
                AppUtils.Log("Environment", $"PID {pid}: {r.Message}")
                Return
            End If

            _environmentEntries = r.Entries
            Dim rows As New List(Of DataGridViewRow)
            For Each e In r.Entries.OrderBy(Function(x) x.Name, StringComparer.OrdinalIgnoreCase)
                Dim row As New DataGridViewRow()
                row.CreateCells(Dgv2, e.Name, e.Value)
                rows.Add(row)
            Next

            Me.Dgv2.SuspendLayout()
            Try
                If rows.Count > 0 Then Me.Dgv2.Rows.AddRange(rows.ToArray())
            Finally
                Me.Dgv2.ResumeLayout()
            End Try

            Me.Text = $"Environment Block — PID {pid} ({procName})  |  {r.Entries.Count} variables"
        Catch ex As Exception
            AppUtils.Log("Environment", $"ViewEnvironmentBlock error: {ex.Message}")
            If Not Me.IsDisposed Then
                Me.Text = $"Environment Block — PID {pid} ({procName})  |  read failed (see log)"
            End If
        Finally
            If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
        End Try
    End Function

    ' Runs the offline WinVerifyTrust + certificate parse on a PE file
    ' and displays the results as a Dgv2 key/value grid.  Follows the
    ' same shape as ViewSecurityInfo — the on-demand online revocation
    ' check is exposed via the Dgv2 right-click menu when this view
    ' mode is active, not as a form button.
    '
    ' pid is optional so callers that only have a file path (a standalone
    ' PE open, a file-handle "View PE Info" path) can leave it at 0.
    ' When pid > 0, CurrentProcessId is set so the DisplayForm's More…
    ' menu can drive process-scoped actions afterward — matches every
    ' other View* function's contract.  Without this, a fresh DisplayForm
    ' spawned by OnVerifySignature had CurrentProcessId = 0 and every
    ' subsequent More… item logged "No process selected".
    Public Async Function ViewAuthenticode(path As String, procName As String,
                                           Optional pid As Integer = 0) As Task
        If String.IsNullOrWhiteSpace(path) OrElse Not IO.File.Exists(path) Then
            AppUtils.Log("Authenticode", "Verify Signature: no executable path available.")
            Return
        End If

        Me.Text = $"Authenticode — {IO.Path.GetFileName(path)}  [checking...]"
        If pid > 0 Then Me.CurrentProcessId = pid
        Me.CurrentViewMode = "Authenticode"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colField", .HeaderText = "Field", .Width = 200})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colValue", .HeaderText = "Value", .Width = 500})

        Dim cts As New Threading.CancellationTokenSource()
        Dim onClosing As FormClosingEventHandler = Sub(s, e) cts.Cancel()
        AddHandler Me.FormClosing, onClosing

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim token = cts.Token
            _authenticodeResult = Await Task.Run(Function() MalwareScanner.CheckAuthenticode(path, _log))

            If Me.IsDisposed OrElse token.IsCancellationRequested Then Return

            PopulateAuthenticodeGrid(_authenticodeResult, procName)
            AppUtils.DebugLog("Authenticode",
                $"complete [{IO.Path.GetFileName(path)}]: status={_authenticodeResult.SignatureStatus}",
                _log)
        Catch ex As Exception
            AppUtils.Log("Authenticode", $"ViewAuthenticode error: {ex.Message}")
            If Not Me.IsDisposed Then
                Me.Text = $"Authenticode — {IO.Path.GetFileName(path)}  |  check failed (see log)"
            End If
        Finally
            RemoveHandler Me.FormClosing, onClosing
            cts.Dispose()
            If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
        End Try
    End Function

    ' Rebuilds Dgv2 from the current ScanResult.  Called from
    ' ViewAuthenticode after the initial check and from
    ' AuthenticodeMenu_CheckRevocation after the on-demand online pass.
    ' Bolded / Firebrick'd rows: any signature status that isn't a clean
    ' Valid; anything explicitly "Revoked".
    Private Sub PopulateAuthenticodeGrid(r As MalwareScanner.ScanResult, procName As String)
        If r Is Nothing Then Return

        Me.Dgv2.Rows.Clear()

        Dim rows As New List(Of DataGridViewRow)
        Dim add As Action(Of String, String) =
            Sub(f, v)
                Dim row As New DataGridViewRow()
                row.CreateCells(Dgv2, f, v)
                rows.Add(row)
            End Sub

        add("File", r.FilePath)
        If Not String.IsNullOrEmpty(procName) Then add("Process", procName)
        add("Status", r.SignatureStatus)
        add("Signer Subject", If(String.IsNullOrEmpty(r.SignerSubject), "—", r.SignerSubject))
        add("Signer Issuer", If(String.IsNullOrEmpty(r.SignerIssuer), "—", r.SignerIssuer))
        add("Thumbprint (SHA-1)", If(String.IsNullOrEmpty(r.SignerThumbprint), "—", r.SignerThumbprint))
        If r.SignerNotBefore <> Nothing Then add("Cert Valid From", r.SignerNotBefore.ToString("yyyy-MM-dd HH:mm:ss"))
        If r.SignerNotAfter <> Nothing Then add("Cert Valid To", r.SignerNotAfter.ToString("yyyy-MM-dd HH:mm:ss"))
        add("Countersign Time", If(String.IsNullOrEmpty(r.SignerCounterSignerTime), "—", r.SignerCounterSignerTime))
        add("Self-Signed", If(r.SignerIsSelfSigned, "Yes", "No"))

        Dim explanation As New Text.StringBuilder()
        For Each f In r.Findings
            If f.Category = "Signature" OrElse f.Category = "Revocation" Then
                If explanation.Length > 0 Then explanation.AppendLine()
                explanation.Append("• ").Append(f.Description)
            End If
        Next
        If explanation.Length > 0 Then add("Notes", explanation.ToString())

        ' Use the ScanResult.IsSignatureTrusted predicate instead of a raw
        ' "val <> 'Valid'" check — the catalog path emits "Valid (catalog)"
        ' for in-box Microsoft binaries and used to light up as risky here,
        ' which was backwards.
        Dim statusIsRisky As Boolean = Not r.IsSignatureTrusted
        For Each row In rows
            Dim field = row.Cells(0).Value?.ToString()
            Dim val = If(row.Cells(1).Value?.ToString(), "")
            Dim risky = (field = "Status" AndAlso statusIsRisky) OrElse
                        (field = "Self-Signed" AndAlso val = "Yes")
            If risky Then
                ' Reuse the cached bold font (same convention as the other
                ' Threat Scans views).
                row.DefaultCellStyle.Font = FlaggedRowBoldFont
                row.DefaultCellStyle.ForeColor = Drawing.Color.Firebrick
            End If
        Next

        Me.Dgv2.SuspendLayout()
        Try
            Me.Dgv2.Rows.AddRange(rows.ToArray())
        Finally
            Me.Dgv2.ResumeLayout()
        End Try

        Me.Text = $"Authenticode — {IO.Path.GetFileName(r.FilePath)}  |  {r.SignatureStatus}"
    End Sub

    ' Same shape as ViewMitigations — populate Dgv2 with the target's
    ' security-relevant properties (PPL / job membership / UWP package /
    ' critical-process flag) instead of popping a modal.  Reuses
    ' ProcessSecurityInfo.Query for the actual native probes.
    Public Async Function ViewSecurityInfo(pid As Integer) As Task
        If Not VerifyProcExists(pid) Then Return

        Me.Text = $"Security / Containment — PID {pid}  [querying...]"
        Me.CurrentProcessId = pid
        Me.CurrentViewMode = "SecurityInfo"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colField", .HeaderText = "Field", .Width = 240})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colValue", .HeaderText = "Value", .Width = 500})

        ' Snapshot the view mode before the await so a mid-flight view
        ' switch (operator clicks another view item while Query is still
        ' running) doesn't dump SecurityInfo rows into a grid that's
        ' since been reformatted for something else.
        Dim viewToken = Me.CurrentViewMode

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim r = Await Task.Run(Function() ProcessSecurityInfo.Query(pid))

            ' Guard against both the form being disposed AND the user
            ' switching to a different view mode mid-flight.
            If Me.IsDisposed Then Return
            If Me.CurrentViewMode <> viewToken Then Return

            If Not r.Succeeded Then
                Me.Text = $"Security / Containment — PID {pid}  |  query failed: {r.Message}"
                Return
            End If

            Dim rows As New List(Of DataGridViewRow)
            ' Highlight the fields that are almost always noteworthy for
            ' a hunter: active PPL and the critical-process flag.  Decide
            ' at add time rather than looping back over the created rows
            ' and re-reading cell values we just set.
            Dim add As Action(Of String, String) =
                Sub(f, v)
                    Dim row As New DataGridViewRow()
                    row.CreateCells(Dgv2, f, v)
                    Dim highlight = (f = "Protection Type" AndAlso v <> "None") OrElse
                                    (f = "Critical (bugcheck on terminate)" AndAlso v = "Yes")
                    If highlight Then
                        ' Reuse the cached bold font (same convention as the
                        ' other State / Threat Scans views).
                        row.DefaultCellStyle.Font = FlaggedRowBoldFont
                        row.DefaultCellStyle.ForeColor = Drawing.Color.Firebrick
                    End If
                    rows.Add(row)
                End Sub

            add("Protection Type", r.ProtectionTypeName)
            add("Protection Signer", If(String.IsNullOrEmpty(r.ProtectionSignerName), "—", r.ProtectionSignerName))
            ' Always emit the audit-bit row so operators can distinguish
            ' "audit bit present and clear" from "field never queried" —
            ' the previous conditional add made the field vanish on False.
            add("Protection Audit Bit", If(r.ProtectionAudit, "Yes", "No"))
            add("Critical (bugcheck on terminate)", If(r.IsCritical, "Yes", "No"))
            add("In Job Object", If(r.IsInJob, "Yes (limits not queryable from outside)", "No"))
            add("Package Full Name", If(String.IsNullOrEmpty(r.PackageFullName), "—", r.PackageFullName))
            add("Package Family Name", If(String.IsNullOrEmpty(r.PackageFamilyName), "—", r.PackageFamilyName))
            add("AppUserModel ID", If(String.IsNullOrEmpty(r.AppUserModelId), "—", r.AppUserModelId))

            Me.Dgv2.SuspendLayout()
            Try
                Me.Dgv2.Rows.AddRange(rows.ToArray())
            Finally
                Me.Dgv2.ResumeLayout()
            End Try

            ' Build the title suffix.  Guard the signer separately so a
            ' future Query() that returns a non-"None" type with an empty
            ' signer doesn't produce a stray trailing slash.
            Dim protSuffix As String
            If r.ProtectionTypeName = "None" Then
                protSuffix = ""
            ElseIf String.IsNullOrEmpty(r.ProtectionSignerName) Then
                protSuffix = $"  |  {r.ProtectionTypeName}"
            Else
                protSuffix = $"  |  {r.ProtectionTypeName}/{r.ProtectionSignerName}"
            End If
            Dim critSuffix = If(r.IsCritical, "  |  CRITICAL", "")
            Dim pkgSuffix = If(String.IsNullOrEmpty(r.PackageFullName), "", "  |  packaged")
            Me.Text = $"Security / Containment — PID {pid}{protSuffix}{critSuffix}{pkgSuffix}"
        Catch ex As Exception
            AppUtils.Log("SecurityInfo", $"ViewSecurityInfo error: {ex.Message}")
            ' Always surface the failure in the title too — otherwise the
            ' "[querying...]" placeholder sticks around and the operator
            ' has no visible signal that the probe died.
            If Not Me.IsDisposed Then
                Me.Text = $"Security / Containment — PID {pid}  |  query failed (see log)"
            End If
        Finally
            If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
        End Try
    End Function

    Public Async Function ViewMitigations(pid As Integer) As Task
        If Not VerifyProcExists(pid) Then Return

        Me.Text = $"Process Mitigations — PID {pid}  [querying...]"
        Me.CurrentProcessId = pid
        Me.CurrentViewMode = "Mitigations"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colPolicy", .HeaderText = "Policy", .Width = 220})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colRaw", .HeaderText = "Raw Flags", .Width = 100})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colDecoded", .HeaderText = "Decoded", .Width = 320})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colNotes", .HeaderText = "Notes", .Width = 500})

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim results = Await Task.Run(Function() MitigationsProbe.ProbeMitigations(pid, _log))

            If Me.IsDisposed Then Return

            If results.Count = 0 Then
                Me.Text = $"Process Mitigations — PID {pid}  |  could not open process (protected? insufficient privileges?)"
                Return
            End If

            Dim rowList As New List(Of DataGridViewRow)()
            Dim concernCount As Integer = 0
            For Each m In results
                Dim r As New DataGridViewRow()
                If m.QueryOk Then
                    r.CreateCells(Dgv2, m.PolicyName, $"0x{m.RawFlags:X8}", m.Decoded, m.Notes)
                Else
                    r.CreateCells(Dgv2, m.PolicyName, "-", $"(query failed, err=0x{m.LastError:X})", m.Notes)
                End If
                If m.InjectionConcern Then
                    r.DefaultCellStyle.ForeColor = Drawing.Color.Firebrick
                    ' Reuse the cached bold font — the previous code allocated
                    ' a new GDI Font per concerning row, which was the biggest
                    ' handle-leak offender in the State menu's views.
                    r.DefaultCellStyle.Font = FlaggedRowBoldFont
                    concernCount += 1
                End If
                rowList.Add(r)
            Next

            Me.Dgv2.SuspendLayout()
            Try
                Me.Dgv2.Rows.AddRange(rowList.ToArray())
            Finally
                Me.Dgv2.ResumeLayout()
            End Try

            If concernCount > 0 Then
                Me.Text = $"Process Mitigations — PID {pid}  |  {concernCount} injection-affecting mitigation(s) active"
            Else
                Me.Text = $"Process Mitigations — PID {pid}  |  no injection-affecting mitigations detected"
            End If
        Catch ex As Exception
            AppUtils.Log("Mitigations", $"ViewMitigations error: {ex.Message}")
            If Not Me.IsDisposed Then
                Me.Text = $"Process Mitigations — PID {pid}  |  query failed (see log)"
            End If
        Finally
            If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
        End Try
    End Function

    ' =========================================================================
    ' PEB LDR walk — cross-checks the three in-loader lists against Toolhelp
    ' =========================================================================
    ' Any module missing from at least one source but present in another
    ' means somebody unlinked it — the classic rootkit / DLL-hide trick.
    ' Fully consistent rows aren't hidden; they render normal so the
    ' operator can eyeball the full module set.
    Public Async Function ViewPebLdrWalk(pid As Integer) As Task
        If Not VerifyProcExists(pid) Then Return

        Me.Text = $"PEB LDR Walk — PID {pid}  [walking...]"
        Me.CurrentProcessId = pid
        Me.CurrentViewMode = "PebLdr"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colBase", .HeaderText = "Base", .Width = 160})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSize", .HeaderText = "Size", .Width = 100})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colName", .HeaderText = "Name", .Width = 200})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colLoad", .HeaderText = "InLoadOrder", .Width = 100})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colMem", .HeaderText = "InMemoryOrder", .Width = 110})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colInit", .HeaderText = "InInitOrder", .Width = 100})
        ' "External" rather than "Toolhelp": the underlying source is
        ' Toolhelp with a psapi (EnumProcessModulesEx) fallback for
        ' packaged / AppContainer targets where Toolhelp refuses. The
        ' column reflects whichever one answered.
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colTh", .HeaderText = "External", .Width = 90})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colPath", .HeaderText = "Path", .Width = 500})

        Dim cts As New Threading.CancellationTokenSource()
        Dim onClosing As FormClosingEventHandler = Sub(s, e) cts.Cancel()
        AddHandler Me.FormClosing, onClosing

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim token = cts.Token
            Dim r = Await Task.Run(Function() PebLdrWalker.Walk(pid, _log, token))

            If Me.IsDisposed OrElse token.IsCancellationRequested Then Return

            If Not String.IsNullOrEmpty(r.ErrorMessage) Then
                AppUtils.Log("PebLdrWalk", $"{r.ErrorMessage}")
                Me.Text = $"PEB LDR Walk — PID {pid}  |  {r.ErrorMessage}"
                Return
            End If

            ' Unavailable sources show "n/a" instead of "—" so the operator
            ' can tell "wasn't in this list" from "we couldn't query this
            ' list" — the former is a real signal, the latter is a
            ' privilege / target-protection story.
            Dim naOrTick = Function(available As Boolean, present As Boolean) _
                If(Not available, "n/a", If(present, "✓", "—"))

            Dim rowList As New List(Of DataGridViewRow)
            Dim suspiciousCount = 0
            For Each ent In r.Entries
                Dim row As New DataGridViewRow()
                row.CreateCells(Dgv2,
                                $"0x{ent.BaseAddress:X}",
                                $"0x{ent.Size:X}",
                                If(String.IsNullOrEmpty(ent.BaseName), "(unnamed)", ent.BaseName),
                                naOrTick(r.LoadOrderAvailable, ent.InLoadOrder),
                                naOrTick(r.MemoryOrderAvailable, ent.InMemoryOrder),
                                naOrTick(r.InitOrderAvailable, ent.InInitOrder),
                                naOrTick(r.ToolhelpAvailable, ent.InToolhelp),
                                ent.FullName)
                If r.IsSuspicious(ent) Then
                    row.DefaultCellStyle.ForeColor = Drawing.Color.Firebrick
                    ' Reuse the cached bold font (same convention as the
                    ' other Threat Scans / Runtime Internals views).
                    row.DefaultCellStyle.Font = FlaggedRowBoldFont
                    suspiciousCount += 1
                End If
                rowList.Add(row)
            Next

            Me.Dgv2.SuspendLayout()
            Try
                If rowList.Count > 0 Then Me.Dgv2.Rows.AddRange(rowList.ToArray())
            Finally
                Me.Dgv2.ResumeLayout()
            End Try

            Dim unavailable As New List(Of String)
            If Not r.LoadOrderAvailable Then unavailable.Add("InLoadOrder")
            If Not r.MemoryOrderAvailable Then unavailable.Add("InMemoryOrder")
            If Not r.InitOrderAvailable Then unavailable.Add("InInitOrder")
            If Not r.ToolhelpAvailable Then unavailable.Add("External")
            Dim unavailNote = If(unavailable.Count > 0,
                                 $"  |  unavailable: {String.Join(", ", unavailable)} (elevate to enable)",
                                 "")
            Me.Text = $"PEB LDR Walk — PID {pid}  |  {r.Entries.Count} module(s)  |  {suspiciousCount} list-inconsistency{unavailNote}"
        Catch ex As Exception
            AppUtils.Log("PebLdrWalk", $"error: {ex.Message}")
            If Not Me.IsDisposed Then
                Me.Text = $"PEB LDR Walk — PID {pid}  |  walk failed (see log)"
            End If
        Finally
            RemoveHandler Me.FormClosing, onClosing
            cts.Dispose()
            If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
        End Try
    End Function

    ' =========================================================================
    ' AMSI / ETW-TI patch scan — bytes-vs-disk diff on well-known choke
    ' points.  Patched rows render Firebrick + bold like ScanForHooks.
    Public Async Function ViewAmsiEtwPatchScan(pid As Integer) As Task
        If Not VerifyProcExists(pid) Then Return

        Me.Text = $"AMSI / ETW-TI Patch Scan — PID {pid}  [scanning...]"
        Me.CurrentProcessId = pid
        Me.CurrentViewMode = "AmsiEtwPatch"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colModule", .HeaderText = "Module", .Width = 100})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colFunction", .HeaderText = "Function", .Width = 200})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colVA", .HeaderText = "VA", .Width = 150})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colStatus", .HeaderText = "Status", .Width = 100})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colPatch", .HeaderText = "Patch Pattern", .Width = 240})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colTarget", .HeaderText = "Target", .Width = 200})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colLive", .HeaderText = "Live Bytes", .Width = 320})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colDisk", .HeaderText = "Disk Bytes", .Width = 320})

        ' Per-scan cancellation + disposed-form guard — same pattern as
        ' ViewHookScan. The scan itself is fast, but closing the form
        ' mid-scan used to leave the Dgv2 render running against a
        ' dead control.
        Dim cts As New Threading.CancellationTokenSource()
        Dim onClosing As FormClosingEventHandler = Sub(s, e) cts.Cancel()
        AddHandler Me.FormClosing, onClosing

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim token = cts.Token
            Dim r = Await Task.Run(Function() AmsiEtwPatchScanner.Scan(pid, _log, token))

            If Me.IsDisposed OrElse token.IsCancellationRequested Then Return

            If Not String.IsNullOrEmpty(r.ErrorMessage) Then
                AppUtils.Log("AmsiEtwPatch", $"{r.ErrorMessage}")
                Me.Text = $"AMSI / ETW-TI Patch Scan — PID {pid}  |  {r.ErrorMessage}"
                Return
            End If

            Dim rowList As New List(Of DataGridViewRow)
            Dim patchedCount = 0
            For Each f In r.Findings
                Dim row As New DataGridViewRow()
                Dim tgtLabel As String = ""
                If f.TargetVa <> 0UL Then
                    tgtLabel = $"0x{f.TargetVa:X}"
                    If Not String.IsNullOrEmpty(f.TargetModule) Then
                        tgtLabel &= $"  ({f.TargetModule})"
                    End If
                End If
                row.CreateCells(Dgv2,
                                f.ModuleName,
                                f.FunctionName,
                                If(f.VA = 0UL, "-", $"0x{f.VA:X}"),
                                f.Status,
                                f.PatchType,
                                tgtLabel,
                                f.LiveBytes,
                                f.DiskBytes)
                If f.IsPatched Then
                    row.DefaultCellStyle.ForeColor = Drawing.Color.Firebrick
                    ' Reuse the cached bold font instead of allocating a
                    ' new GDI font every scan (same convention as the
                    ' Hook Scan view).
                    row.DefaultCellStyle.Font = FlaggedRowBoldFont
                    patchedCount += 1
                End If
                rowList.Add(row)
            Next
            Me.Dgv2.SuspendLayout()
            Try
                If rowList.Count > 0 Then Me.Dgv2.Rows.AddRange(rowList.ToArray())
            Finally
                Me.Dgv2.ResumeLayout()
            End Try

            Me.Text = $"AMSI / ETW-TI Patch Scan — PID {pid}  |  {patchedCount} patched / {r.Findings.Count} checked"
        Catch ex As Exception
            AppUtils.Log("AmsiEtwPatch", $"error: {ex.Message}")
            ' Replace the "[scanning...]" header so the window doesn't
            ' permanently claim it is still working.
            If Not Me.IsDisposed Then
                Me.Text = $"AMSI / ETW-TI Patch Scan — PID {pid}  |  scan failed (see log)"
            End If
        Finally
            RemoveHandler Me.FormClosing, onClosing
            cts.Dispose()
            If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
        End Try
    End Function

    ' =========================================================================
    ' Anti-debug scan — PEB live state + IAT / delay-import watch list.
    ' High rows are red+bold; Medium is amber; Low is default.
    Public Async Function ViewAntiDebugScan(pid As Integer) As Task
        If Not VerifyProcExists(pid) Then Return

        Me.Text = $"Anti-Debug Scan — PID {pid}  [scanning...]"
        Me.CurrentProcessId = pid
        Me.CurrentViewMode = "AntiDebug"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSev", .HeaderText = "Severity", .Width = 80})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colCat", .HeaderText = "Category", .Width = 110})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colMod", .HeaderText = "Module", .Width = 200})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSys", .HeaderText = "System?", .Width = 70})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colDetail", .HeaderText = "Detail", .Width = 300})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colNote", .HeaderText = "Note", .Width = 500})

        Dim cts As New Threading.CancellationTokenSource()
        Dim onClosing As FormClosingEventHandler = Sub(s, e) cts.Cancel()
        AddHandler Me.FormClosing, onClosing

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim token = cts.Token
            Dim r = Await Task.Run(
                Function() AntiDebugScanner.Scan(pid, includeSystemImports:=False,
                                                 debugAction:=_log, ct:=token))

            If Me.IsDisposed OrElse token.IsCancellationRequested Then Return

            If Not String.IsNullOrEmpty(r.ErrorMessage) Then
                AppUtils.Log("AntiDebug", $"{r.ErrorMessage}")
                Me.Text = $"Anti-Debug Scan — PID {pid}  |  {r.ErrorMessage}"
                Return
            End If

            ' Order: PEB rows first (state matters most), then High → Medium
            ' → Low imports, non-system modules first inside each severity.
            ' TryGetValue defensively — if the scanner ever emits a severity
            ' outside the hard-coded set, the row ends up at the bottom
            ' instead of crashing the render.
            Dim sev = New Dictionary(Of String, Integer)(StringComparer.OrdinalIgnoreCase) From
                {{"High", 0}, {"Medium", 1}, {"Low", 2}}
            Dim sevRank = Function(sv As String) As Integer
                              Dim rank As Integer
                              If sev.TryGetValue(If(sv, ""), rank) Then Return rank
                              Return Integer.MaxValue
                          End Function
            Dim ordered = r.Findings.OrderBy(Function(f) If(f.Category = "PEB State", 0, 1)) _
                                    .ThenBy(Function(f) sevRank(f.Severity)) _
                                    .ThenBy(Function(f) f.IsSystemModule) _
                                    .ThenBy(Function(f) f.ModuleName, StringComparer.OrdinalIgnoreCase) _
                                    .ThenBy(Function(f) f.Detail, StringComparer.OrdinalIgnoreCase) _
                                    .ToList()

            Dim rowList As New List(Of DataGridViewRow)
            Dim highCount = 0, medCount = 0
            For Each f In ordered
                Dim row As New DataGridViewRow()
                row.CreateCells(Dgv2,
                                f.Severity,
                                f.Category,
                                f.ModuleName,
                                If(f.Category = "PEB State", "-", If(f.IsSystemModule, "yes", "no")),
                                f.Detail,
                                f.Note)
                Select Case f.Severity
                    Case "High"
                        row.DefaultCellStyle.ForeColor = Drawing.Color.Firebrick
                        ' Reuse the cached bold font (same convention as the
                        ' Hook Scan + AMSI/ETW views).
                        row.DefaultCellStyle.Font = FlaggedRowBoldFont
                        highCount += 1
                    Case "Medium"
                        row.DefaultCellStyle.ForeColor = Drawing.Color.DarkGoldenrod
                        medCount += 1
                End Select
                rowList.Add(row)
            Next
            Me.Dgv2.SuspendLayout()
            Try
                If rowList.Count > 0 Then Me.Dgv2.Rows.AddRange(rowList.ToArray())
            Finally
                Me.Dgv2.ResumeLayout()
            End Try

            Me.Text = $"Anti-Debug Scan — PID {pid}  |  {highCount} high  |  {medCount} medium  |  {r.Findings.Count} total findings"
        Catch ex As Exception
            AppUtils.Log("AntiDebug", $"error: {ex.Message}")
            If Not Me.IsDisposed Then
                Me.Text = $"Anti-Debug Scan — PID {pid}  |  scan failed (see log)"
            End If
        Finally
            RemoveHandler Me.FormClosing, onClosing
            cts.Dispose()
            If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
        End Try
    End Function

    ' =========================================================================
    ' Managed-runtime view — CLR runtimes, AppDomains, and loaded
    ' assemblies via ClrMD.  Zero rows on a native-only target
    ' (message in the title bar).  Dynamic (Reflection.Emit) modules
    ' get a distinct label so the operator can eyeball them.
    Public Async Function ViewManagedRuntime(pid As Integer) As Task
        If Not VerifyProcExists(pid) Then Return

        Me.Text = $"Managed Runtime — PID {pid}  [attaching...]"
        Me.CurrentProcessId = pid
        Me.CurrentViewMode = "ManagedRuntime"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colRt", .HeaderText = "Runtime", .Width = 110})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colFlav", .HeaderText = "Flavor", .Width = 70})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colDom", .HeaderText = "Domain", .Width = 200})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colAsm", .HeaderText = "Assembly", .Width = 260})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colBase", .HeaderText = "Image Base", .Width = 150})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSize", .HeaderText = "Size", .Width = 90})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colType", .HeaderText = "Type", .Width = 80})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colPath", .HeaderText = "Path", .Width = 500})

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim r = Await Task.Run(Function() ClrRuntimeScanner.Scan(pid))

            ' ClrMD attach + DAC load + PSS snapshot can take seconds on
            ' a managed-heavy process; the form may have closed under us.
            If Me.IsDisposed Then Return

            If Not String.IsNullOrEmpty(r.ErrorMessage) Then
                AppUtils.Log("CLR", $"{r.ErrorMessage}")
                Me.Text = $"Managed Runtime — PID {pid}  |  {r.ErrorMessage}"
                Return
            End If
            For Each errMsg In r.Errors
                AppUtils.Log("CLR", errMsg)
            Next

            ' Dedupe (domain-id, image-base) so an assembly that ClrMD
            ' happens to expose in both AppDomains and SharedDomain
            ' doesn't render twice.  ImageBase=0 is a dynamic module —
            ' those legitimately don't collide.
            Dim seen As New HashSet(Of String)()
            Dim rowList As New List(Of DataGridViewRow)
            Dim dynamicCount = 0
            For Each a In r.Rows
                Dim dedupKey = $"{a.DomainId}:{a.ImageBase:X}:{a.ModulePath}"
                If a.ImageBase <> 0UL AndAlso Not seen.Add(dedupKey) Then Continue For

                ' Dynamic modules frequently come with AssemblyName="" —
                ' Reflection.Emit's "Anonymously Hosted DynamicMethods
                ' Assembly" and the RefEmit_* in-memory manifests often
                ' present no name at all.  Fall back to the module's DAC
                ' address so operators can at least tell two unnamed
                ' dynamics apart in the grid.
                Dim asmLabel As String
                If Not String.IsNullOrEmpty(a.AssemblyName) Then
                    asmLabel = a.AssemblyName
                ElseIf a.IsDynamic Then
                    asmLabel = $"(dynamic @ 0x{a.Address:X})"
                Else
                    asmLabel = "(unnamed)"
                End If

                Dim row As New DataGridViewRow()
                row.CreateCells(Dgv2,
                                a.RuntimeVersion,
                                a.RuntimeFlavor,
                                If(a.DomainId = 0, a.DomainName, $"[{a.DomainId}] {a.DomainName}"),
                                asmLabel,
                                If(a.ImageBase = 0UL, "—", $"0x{a.ImageBase:X}"),
                                If(a.Size = 0UL, "—", $"0x{a.Size:X}"),
                                If(a.IsDynamic, "Dynamic", If(a.IsPEFile, "PE", "?")),
                                a.ModulePath)
                row.Tag = a
                If a.IsDynamic Then
                    row.DefaultCellStyle.ForeColor = Drawing.Color.DarkGoldenrod
                    ' Reuse the cached italic font (same convention as the
                    ' other State / Threat Scans views use for Bold).
                    row.DefaultCellStyle.Font = DynamicRowItalicFont
                    dynamicCount += 1
                End If
                rowList.Add(row)
            Next

            Me.Dgv2.SuspendLayout()
            Try
                If rowList.Count > 0 Then Me.Dgv2.Rows.AddRange(rowList.ToArray())
            Finally
                Me.Dgv2.ResumeLayout()
            End Try

            Me.Text = $"Managed Runtime — PID {pid}  |  {r.RuntimeCount} runtime(s)  |  {r.DomainCount} domain(s)  |  {rowList.Count} assemblies  |  {dynamicCount} dynamic"
        Catch ex As Exception
            AppUtils.Log("CLR", $"error: {ex.Message}")
            If Not Me.IsDisposed Then
                Me.Text = $"Managed Runtime — PID {pid}  |  attach failed (see log)"
            End If
        Finally
            If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
        End Try
    End Function

    ' Helpers for the ManagedRuntime context menu.
    Private Function GetSelectedClrRow() As ClrRuntimeScanner.AssemblyRow
        If Dgv2.CurrentRow Is Nothing Then Return Nothing
        Return TryCast(Dgv2.CurrentRow.Tag, ClrRuntimeScanner.AssemblyRow)
    End Function

    ' Result bundle for a ClrMD query — bundling text + err so handlers
    ' can pass a plain Func across the Task.Run boundary (VB can't close
    ' a lambda over a ByRef out-parameter the scanner uses).
    Private Structure ClrQueryResult
        Public Text As String
        Public [Error] As String
    End Structure

    ' Run a ClrMD query off the UI thread and open the result in the
    ' Scintilla-based text viewer.  Any error from the scanner goes to
    ' the log so the operator sees why they got an empty page.
    Private Async Function RunClrTextQueryAsync(title As String,
                                                query As Func(Of ClrQueryResult)) As Task
        If Not VerifyProcExists(CurrentProcessId) Then Return
        Me.Cursor = Cursors.WaitCursor
        Try
            Dim res As ClrQueryResult = Await Task.Run(query)
            If Not String.IsNullOrEmpty(res.Error) Then
                AppUtils.Log("CLR", $"{title}: {res.Error}")
            End If
            If String.IsNullOrEmpty(res.Text) Then
                MessageBox.Show(Me, If(String.IsNullOrEmpty(res.Error), "No results.", res.Error),
                                title, MessageBoxButtons.OK, MessageBoxIcon.Information)
                Return
            End If
            Dim tmp = IO.Path.Combine(IO.Path.GetTempPath(),
                                      $"procAnalyzer-clr-{DateTime.Now:yyyyMMdd-HHmmss}.txt")
            IO.File.WriteAllText(tmp, res.Text)
            Dim f As New TextFileEditorForm(tmp, title:=$"{title} — PID {CurrentProcessId}")
            f.StartPosition = FormStartPosition.Manual
            f.Location = New Point(Me.Left + 60, Me.Top - 60)
            f.Show()
        Catch ex As Exception
            AppUtils.Log("CLR", $"{title}: {ex.GetType().Name}: {ex.Message}")
        Finally
            Me.Cursor = Cursors.Default
        End Try
    End Function

    Private Sub ClrMenu_DumpMetadataToFile(sender As Object, e As EventArgs)
        Dim a = GetSelectedClrRow()
        If a Is Nothing Then Return
        Dim defName As String = If(String.IsNullOrEmpty(a.AssemblyName),
                                   $"dynamic-{a.Address:X}.metadata.bin",
                                   IO.Path.GetFileNameWithoutExtension(a.AssemblyName) & ".metadata.bin")
        Using sfd As New SaveFileDialog()
            sfd.FileName = defName
            sfd.Filter = "Metadata blob (*.bin)|*.bin|All files (*.*)|*.*"
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return

            Dim savePath As String = sfd.FileName
            Dim pid As Integer = CurrentProcessId
            Dim addr As ULong = a.Address
            Me.Cursor = Cursors.WaitCursor
            Try
                Dim errMsg As String = ""
                Dim bytes As Byte() = ClrRuntimeScanner.DumpMetadata(pid, addr, errMsg)
                If bytes Is Nothing OrElse bytes.Length = 0 Then
                    AppUtils.Log("CLR", $"Dump metadata: {If(errMsg, "no bytes")}")
                    Return
                End If
                IO.File.WriteAllBytes(savePath, bytes)
                AppUtils.Log("CLR", $"Wrote {bytes.Length} bytes of metadata to {savePath}")
            Catch ex As Exception
                AppUtils.Log("CLR", $"Dump metadata: {ex.GetType().Name}: {ex.Message}")
            Finally
                Me.Cursor = Cursors.Default
            End Try
        End Using
    End Sub

    Private Sub ClrMenu_ViewMetadataInHex(sender As Object, e As EventArgs)
        Dim a = GetSelectedClrRow()
        If a Is Nothing Then Return
        Dim pid As Integer = CurrentProcessId
        Dim addr As ULong = a.Address
        Me.Cursor = Cursors.WaitCursor
        Try
            Dim errMsg As String = ""
            Dim bytes As Byte() = ClrRuntimeScanner.DumpMetadata(pid, addr, errMsg)
            If bytes Is Nothing OrElse bytes.Length = 0 Then
                AppUtils.Log("CLR", $"View metadata: {If(errMsg, "no bytes")}")
                Return
            End If
            Dim label As String = If(String.IsNullOrEmpty(a.AssemblyName),
                                     $"dynamic metadata @ 0x{a.MetadataAddress:X}",
                                     $"{a.AssemblyName} metadata @ 0x{a.MetadataAddress:X}")
            Dim f As New HexEditorForm With {
                .StartPosition = FormStartPosition.Manual,
                .Location = New Point(Me.Left + 60, Me.Top - 100)
            }
            f.Show()
            f.LoadBytes(bytes, label, CLng(a.MetadataAddress), pid)
        Catch ex As Exception
            AppUtils.Log("CLR", $"View metadata: {ex.GetType().Name}: {ex.Message}")
        Finally
            Me.Cursor = Cursors.Default
        End Try
    End Sub

    Private Async Sub ClrMenu_ListTypes(sender As Object, e As EventArgs)
        Dim a = GetSelectedClrRow()
        If a Is Nothing Then Return
        Dim pid As Integer = CurrentProcessId
        Dim addr As ULong = a.Address
        Dim title As String = $"CLR Types — {If(String.IsNullOrEmpty(a.AssemblyName), $"dynamic @ 0x{addr:X}", a.AssemblyName)}"
        Await RunClrTextQueryAsync(title,
            Function()
                Dim err As String = ""
                Dim t = ClrRuntimeScanner.ListTypes(pid, addr, err)
                Return New ClrQueryResult With {.Text = t, .Error = err}
            End Function)
    End Sub

    Private Async Sub ClrMenu_EnumerateInstances(sender As Object, e As EventArgs)
        Dim a = GetSelectedClrRow()
        If a Is Nothing Then Return
        Dim pid As Integer = CurrentProcessId
        Dim addr As ULong = a.Address
        Dim title As String = $"CLR Instances — {If(String.IsNullOrEmpty(a.AssemblyName), $"dynamic @ 0x{addr:X}", a.AssemblyName)}"
        Await RunClrTextQueryAsync(title,
            Function()
                Dim err As String = ""
                Dim t = ClrRuntimeScanner.EnumerateInstances(pid, addr, err)
                Return New ClrQueryResult With {.Text = t, .Error = err}
            End Function)
    End Sub

    Private Async Sub ClrMenu_HeapSummary(sender As Object, e As EventArgs)
        Dim pid As Integer = CurrentProcessId
        Await RunClrTextQueryAsync("CLR Heap Summary",
            Function()
                Dim err As String = ""
                Dim t = ClrRuntimeScanner.GetHeapSummary(pid, err)
                Return New ClrQueryResult With {.Text = t, .Error = err}
            End Function)
    End Sub

    Private Async Sub ClrMenu_EnumeratePinned(sender As Object, e As EventArgs)
        Dim pid As Integer = CurrentProcessId
        Await RunClrTextQueryAsync("CLR Pinned Roots",
            Function()
                Dim err As String = ""
                Dim t = ClrRuntimeScanner.EnumeratePinned(pid, err)
                Return New ClrQueryResult With {.Text = t, .Error = err}
            End Function)
    End Sub

    Private Async Sub ClrMenu_ManagedCallStacks(sender As Object, e As EventArgs)
        Dim pid As Integer = CurrentProcessId
        Await RunClrTextQueryAsync("CLR Managed Call Stacks",
            Function()
                Dim err As String = ""
                Dim t = ClrRuntimeScanner.GetManagedCallStacks(pid, err)
                Return New ClrQueryResult With {.Text = t, .Error = err}
            End Function)
    End Sub

    ' --- PE-backed CLR row: Decompile / View Metadata / Disassemble ---
    ' Mirror ModuleMenu_DecompileNet / _ViewDotNetMetadata and
    ' SharedMenu_DisassembleDotText but read the path from the
    ' AssemblyRow tag rather than Cells(1), since this grid's column
    ' layout is different.  Core work still goes through the same
    ' ReadDotNetMetadata / DecompilerForm / DisassembleDotText helpers
    ' so behavior stays identical to the Modules-view entry points.
    Private Async Sub ClrMenu_DecompileNet(sender As Object, e As EventArgs)
        Dim a = GetSelectedClrRow()
        If a Is Nothing OrElse String.IsNullOrWhiteSpace(a.ModulePath) OrElse Not IO.File.Exists(a.ModulePath) Then
            AppUtils.Log("Display", "Module path unavailable or file missing.")
            Return
        End If
        Dim path = a.ModulePath
        Me.Cursor = Cursors.WaitCursor
        Dim meta As ModuleContextFeatures.DotNetMetadata = Nothing
        Try
            meta = Await Task.Run(Function() ModuleContextFeatures.ReadDotNetMetadata(path))
        Finally
            Me.Cursor = Cursors.Default
        End Try
        If meta Is Nothing OrElse Not meta.IsManaged Then
            MessageBox.Show(Me,
                $"{IO.Path.GetFileName(path)} is not a managed .NET assembly.",
                "Decompiler", MessageBoxButtons.OK, MessageBoxIcon.Information)
            Return
        End If
        Dim f As New DecompilerForm() With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Me.Left + 60, Me.Top - 100)
        }
        f.Show()
        f.LoadAssembly(path)
    End Sub

    Private Async Sub ClrMenu_ViewDotNetMetadata(sender As Object, e As EventArgs)
        Dim a = GetSelectedClrRow()
        If a Is Nothing OrElse String.IsNullOrWhiteSpace(a.ModulePath) OrElse Not IO.File.Exists(a.ModulePath) Then
            AppUtils.Log("Display", "Module path unavailable or file missing.")
            Return
        End If
        Dim path = a.ModulePath
        Me.Cursor = Cursors.WaitCursor
        Dim m As ModuleContextFeatures.DotNetMetadata = Nothing
        Try
            m = Await Task.Run(Function() ModuleContextFeatures.ReadDotNetMetadata(path))
        Finally
            Me.Cursor = Cursors.Default
        End Try

        Dim sb As New Text.StringBuilder()
        sb.AppendLine($"File : {path}")
        sb.AppendLine()
        If Not String.IsNullOrEmpty(m.ErrorMessage) Then
            sb.AppendLine($"(Error: {m.ErrorMessage})")
        Else
            sb.AppendLine($"Assembly        : {m.AssemblyName} v{m.AssemblyVersion}")
            sb.AppendLine($"Runtime version : {m.RuntimeVersion}")
            sb.AppendLine($"Types           : {m.TypeCount}")
            sb.AppendLine($"Methods         : {m.MethodCount}")
            sb.AppendLine($"Fields          : {m.FieldCount}")
            sb.AppendLine()
            For Each t In m.Types.OrderBy(Function(x) x.FullName)
                sb.AppendLine($"── {t.FullName}  ({t.Attributes})   methods={t.MethodCount} fields={t.FieldCount}")
                For Each mn In t.Methods
                    sb.AppendLine($"     {mn}")
                Next
            Next
        End If
        ShowValuePreviewPopup($".NET Metadata — {IO.Path.GetFileName(path)}", sb.ToString())
    End Sub

    Private Async Sub ClrMenu_DisassembleDotText(sender As Object, e As EventArgs)
        Dim a = GetSelectedClrRow()
        If a Is Nothing OrElse String.IsNullOrWhiteSpace(a.ModulePath) OrElse Not IO.File.Exists(a.ModulePath) Then
            AppUtils.Log("Disassemble", "No file path available to disassemble.")
            Return
        End If
        Await DisassembleDotText(a.ModulePath)
    End Sub

    ' =========================================================================
    ' Suspicious executable memory — unified in-memory threat scan.
    ' Combines PE-in-memory detection (reflective/manual-map/sRDI),
    ' named loader prologues, thread starts in unbacked memory, and
    ' Ekko/Foliage sleep-obfuscation import combos.  Signal column
    ' tells the operator which pattern hit; Address correlates rows
    ' across signal types.  Managed targets get JIT-noise downgraded.
    Public Async Function ViewSuspiciousMemoryScan(pid As Integer) As Task
        If Not VerifyProcExists(pid) Then Return

        Me.Text = $"Suspicious Executable Memory — PID {pid}  [scanning...]"
        Me.CurrentProcessId = pid
        Me.CurrentViewMode = "SuspiciousMem"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSev", .HeaderText = "Severity", .Width = 80})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSig", .HeaderText = "Signal", .Width = 110})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colAddr", .HeaderText = "Address", .Width = 160})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colProt", .HeaderText = "Protection", .Width = 180})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colMod", .HeaderText = "Module / Thread", .Width = 160})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colDetail", .HeaderText = "Detail", .Width = 320})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colNote", .HeaderText = "Note", .Width = 500})

        Dim cts As New Threading.CancellationTokenSource()
        Dim onClosing As FormClosingEventHandler = Sub(s, e) cts.Cancel()
        AddHandler Me.FormClosing, onClosing

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim token = cts.Token
            Dim r = Await Task.Run(Function() SuspiciousMemoryScanner.Scan(pid, _log, token))

            If Me.IsDisposed OrElse token.IsCancellationRequested Then Return

            If Not String.IsNullOrEmpty(r.ErrorMessage) Then
                AppUtils.Log("SuspMem", $"{r.ErrorMessage}")
                Me.Text = $"Suspicious Executable Memory — PID {pid}  |  {r.ErrorMessage}"
                Return
            End If

            ' Defensive severity sort: unknown severities drop to the bottom
            ' via Integer.MaxValue instead of throwing KeyNotFoundException
            ' and killing the entire render (same pattern as ViewAntiDebugScan).
            Dim sev = New Dictionary(Of String, Integer)(StringComparer.OrdinalIgnoreCase) From
                {{"High", 0}, {"Medium", 1}, {"Low", 2}}
            Dim sevRank = Function(sv As String) As Integer
                              Dim rank As Integer
                              If sev.TryGetValue(If(sv, ""), rank) Then Return rank
                              Return Integer.MaxValue
                          End Function
            Dim ordered = r.Findings.OrderBy(Function(f) sevRank(f.Severity)) _
                                    .ThenBy(Function(f) f.Address) _
                                    .ToList()

            Dim rowList As New List(Of DataGridViewRow)
            Dim highCount = 0, medCount = 0
            For Each f In ordered
                Dim row As New DataGridViewRow()
                row.CreateCells(Dgv2,
                                f.Severity,
                                f.SignalName,
                                $"0x{f.Address:X}",
                                f.Protect,
                                f.ModuleOrThread,
                                f.Detail,
                                f.Note)
                Select Case f.Severity
                    Case "High"
                        row.DefaultCellStyle.ForeColor = Drawing.Color.Firebrick
                        ' Reuse the cached bold font (same convention as
                        ' the other Threat Scans views).
                        row.DefaultCellStyle.Font = FlaggedRowBoldFont
                        highCount += 1
                    Case "Medium"
                        row.DefaultCellStyle.ForeColor = Drawing.Color.DarkGoldenrod
                        medCount += 1
                End Select
                rowList.Add(row)
            Next
            Me.Dgv2.SuspendLayout()
            Try
                If rowList.Count > 0 Then Me.Dgv2.Rows.AddRange(rowList.ToArray())
            Finally
                Me.Dgv2.ResumeLayout()
            End Try

            Dim managedNote = If(r.TargetIsManaged, "  |  managed target (JIT noise downgraded)", "")
            Me.Text = $"Suspicious Executable Memory — PID {pid}  |  {highCount} high  |  {medCount} medium  |  {r.RegionsScanned} unbacked RX region(s) scanned{managedNote}"
        Catch ex As Exception
            AppUtils.Log("SuspMem", $"error: {ex.Message}")
            If Not Me.IsDisposed Then
                Me.Text = $"Suspicious Executable Memory — PID {pid}  |  scan failed (see log)"
            End If
        Finally
            RemoveHandler Me.FormClosing, onClosing
            cts.Dispose()
            If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
        End Try
    End Function

    ' =========================================================================
    ' VEH view — target's vectored exception / continue handlers
    ' =========================================================================
    ' Backing enumeration is VehViewer.EnumerateVeh; this function only owns
    ' the UI switching and address→module resolution.  Entries whose decoded
    ' handler lands OUTSIDE any loaded module (JIT, manual map, shellcode)
    ' get Firebrick + bold, matching the Scan-for-Hooks style.
    Public Async Function VectoredHandlersToDgv3(pid As Integer) As Task
        If Not VerifyProcExists(pid) Then Return

        Me.Text = $"Vectored Exception Handlers — PID {pid}  [enumerating...]"
        Me.CurrentProcessId = pid
        Me.CurrentViewMode = "Veh"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colIdx", .HeaderText = "#", .Width = 40})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colKind", .HeaderText = "List", .Width = 90})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colRefs", .HeaderText = "Refs", .Width = 55})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colNode", .HeaderText = "Node VA", .Width = 150})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colEnc", .HeaderText = "Encoded", .Width = 150})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colDec", .HeaderText = "Decoded Handler", .Width = 150})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colWhere", .HeaderText = "Location", .Width = 500})

        Dim cts As New Threading.CancellationTokenSource()
        Dim onClosing As FormClosingEventHandler = Sub(s, e) cts.Cancel()
        AddHandler Me.FormClosing, onClosing

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim token = cts.Token
            ' Enumeration AND the module-range snapshot both go off-thread —
            ' SnapshotTargetModules iterates Process.Modules, which can
            ' block for ~100ms on a Chromium-scale target.
            Dim r As VehViewer.VehResult = Nothing
            Dim mods As List(Of ModuleRange) = Nothing
            Await Task.Run(
                Sub()
                    r = VehViewer.EnumerateVeh(pid, _log, token)
                    mods = SnapshotTargetModules(pid)
                End Sub)

            If Me.IsDisposed OrElse token.IsCancellationRequested Then Return

            If Not String.IsNullOrEmpty(r.ErrorMessage) Then
                AppUtils.Log("VEH", $"{r.ErrorMessage}")
                Me.Text = $"Vectored Exception Handlers — PID {pid}  |  {r.ErrorMessage}"
                Return
            End If

            Dim rowList As New List(Of DataGridViewRow)
            Dim flagged As Integer = 0
            Dim loaderExtCount As Integer = 0

            For Each h In r.Handlers
                Dim location = LocateAddressInModules(h.DecodedHandler, mods)
                Dim locText As String = location.Text
                Dim outsideModules As Boolean = location.OutsideModules

                ' Same loader-pdata-extension classifier the SEH view uses —
                ' VEH handlers legitimately land in these pages too (CFG
                ' dispatchers, retpoline trampolines, delay-import thunks).
                ' Without this check, every one of them lit up as a Firebrick
                ' "non-image" false positive on healthy GUARD_CF processes.
                If outsideModules Then
                    Dim owner = ClassifyLoaderPdataExtension(h.DecodedHandler,
                                                              h.DecodedHandler + 1UL, mods)
                    If Not String.IsNullOrEmpty(owner) Then
                        locText = $"(loader .pdata ext of {owner})"
                        outsideModules = False
                        loaderExtCount += 1
                    End If
                End If

                Dim row As New DataGridViewRow()
                row.CreateCells(Dgv2,
                                h.Index.ToString(),
                                h.Kind,
                                h.RefCount.ToString(),
                                $"0x{h.NodeAddress:X}",
                                $"0x{h.EncodedHandler:X}",
                                $"0x{h.DecodedHandler:X}",
                                locText)
                If outsideModules Then
                    row.DefaultCellStyle.ForeColor = Drawing.Color.Firebrick
                    ' Reuse the cached bold font (same convention as the
                    ' other Runtime Internals / Threat Scans views).
                    row.DefaultCellStyle.Font = FlaggedRowBoldFont
                    flagged += 1
                End If
                rowList.Add(row)
            Next

            Me.Dgv2.SuspendLayout()
            Try
                If rowList.Count > 0 Then Me.Dgv2.Rows.AddRange(rowList.ToArray())
            Finally
                Me.Dgv2.ResumeLayout()
            End Try

            Dim extNote As String = If(loaderExtCount > 0, $" ({loaderExtCount} loader-ext)", "")
            Me.Text = $"Vectored Exception Handlers — PID {pid}  |  {r.Handlers.Count} handler(s)  |  {flagged} non-image{extNote}  |  Cookie=0x{r.ProcessCookie:X}  |  VehHead=0x{r.VehListEntryVa:X}  |  VchHead=0x{r.VchListEntryVa:X}"
        Catch ex As Exception
            AppUtils.Log("VEH", $"error: {ex.Message}")
            If Not Me.IsDisposed Then
                Me.Text = $"Vectored Exception Handlers — PID {pid}  |  enumeration failed (see log)"
            End If
        Finally
            RemoveHandler Me.FormClosing, onClosing
            cts.Dispose()
            If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
        End Try
    End Function

    ' =========================================================================
    ' SEH view — target's dynamic function tables (RtlpDynamicFunctionTable)
    ' =========================================================================
    ' Complements the VEH view: shows every RtlAddFunctionTable /
    ' RtlInstallFunctionTableCallback registration in the target.  Rows
    ' whose [MinAddress, MaxAddress] range is not backed by any loaded
    ' module get Firebrick — that's the manual-map / JIT signature.
    Public Async Function SehTablesToDgv3(pid As Integer) As Task
        If Not VerifyProcExists(pid) Then Return

        Me.Text = $"SEH Function Tables — PID {pid}  [enumerating...]"
        Me.CurrentProcessId = pid
        Me.CurrentViewMode = "SehTable"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colIdx", .HeaderText = "#", .Width = 40})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colType", .HeaderText = "Type", .Width = 130})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colMin", .HeaderText = "MinAddress", .Width = 130})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colMax", .HeaderText = "MaxAddress", .Width = 130})
        ' Size column — surfaces the pattern distinguisher (4 KB
        ' precode vs. 63 KB HeapList block vs. 512 MB code-heap
        ' reservation) that would otherwise require the operator to
        ' subtract hex addresses by eye.  Formatted in bytes, KB, MB
        ' or GB (nearest binary unit; kept short so the column stays
        ' narrow).  The raw byte count is not shown — that's already
        ' derivable from MinAddress/MaxAddress if anyone wants it.
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSize", .HeaderText = "Size", .Width = 80})
        ' HMODULE for image-registered tables (RF_SORTED / RF_UNSORTED loaded
        ' from a DLL's .pdata section); 0 for dynamic ones (RF_CALLBACK /
        ' RF_KERNEL_DYNAMIC).  Making it explicit turns "is this legit image
        ' code or a runtime-installed handler?" into a glance rather than an
        ' inference from Type + FunctionTable overlap.
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colBase", .HeaderText = "Base HMODULE", .Width = 170})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colCount", .HeaderText = "Entries", .Width = 60})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colTable", .HeaderText = "Function Table", .Width = 130})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colCallback", .HeaderText = "Callback", .Width = 120})
        ' Symbolic resolution of the Callback address against the target's
        ' loaded modules.  Empty for RF_SORTED/RF_UNSORTED entries (they have
        ' no callback); "coreclr.dll+0x1CF00" or similar for RF_CALLBACK
        ' entries — that's how the operator identifies the CLR-owned rows at
        ' a glance without having to memorize the raw runtime address.
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colCallbackBacking",
            .HeaderText = "Callback Backing",
            .Width = 220
        })
        ' MinimumWidth guarantees Backing stays readable even when Fill's remaining-space
        ' calculation gets squeezed (DPI scaling / scrollbars / toolstrip padding).
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {
            .Name = "colWhere",
            .HeaderText = "Backing",
            .MinimumWidth = 320,
            .Width = 500
        })

        Dim cts As New Threading.CancellationTokenSource()
        Dim onClosing As FormClosingEventHandler = Sub(s, e) cts.Cancel()
        AddHandler Me.FormClosing, onClosing

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim token = cts.Token
            ' Enumeration AND the module-range snapshot both go off-thread —
            ' same pattern we standardized for the VEH view.
            Dim r As SehViewer.SehTableResult = Nothing
            Dim mods As List(Of ModuleRange) = Nothing
            Await Task.Run(
                Sub()
                    r = SehViewer.EnumerateDynamicFunctionTables(pid, _log, token)
                    mods = SnapshotTargetModules(pid)
                End Sub)

            If Me.IsDisposed OrElse token.IsCancellationRequested Then Return

            If Not String.IsNullOrEmpty(r.ErrorMessage) Then
                AppUtils.Log("SEH", $"tables: {r.ErrorMessage}")
                Me.Text = $"SEH Function Tables — PID {pid}  |  {r.ErrorMessage}"
                Return
            End If

            _sehModulesSnapshot = mods
            Dim rowList As New List(Of DataGridViewRow)
            Dim flaggedCount As Integer = 0

            For Each t In r.Tables
                Dim location = LocateAddressInModules(t.MinimumAddress, mods)
                ' The range covers [MinAddress, MaxAddress).  Suspect if the
                ' start isn't inside any module — a JIT-registered table
                ' points at private RX pages, exactly what a manual mapper
                ' produces.

                ' Exception: RF_KERNEL_DYNAMIC entries whose MinAddress sits
                ' immediately adjacent to a loaded module's image are the
                ' Windows loader's own out-of-image RUNTIME_FUNCTION extension
                ' pages — one per module, allocated at (or one page past) the
                ' image end to hold unwind info for stubs the loader/module
                ' JIT-generates outside its .pdata (CFG dispatchers, retpoline
                ' trampolines, etc.).  Every single one would otherwise trip
                ' the "non-image" flag on a healthy process.  Label them as
                ' the loader extension they are and skip the red-flag styling.
                If location.OutsideModules AndAlso t.TypeCode = 3UI Then
                    Dim extName = ClassifyLoaderPdataExtension(t.MinimumAddress, t.MaximumAddress, mods)
                    If Not String.IsNullOrEmpty(extName) Then
                        location = ($"(loader dynamic .pdata ext of {extName})", False)
                    End If
                End If
                ' The Callback field is only meaningful for RF_CALLBACK entries.
                ' RF_SORTED / RF_UNSORTED tables don't have a callback at all,
                ' and RF_KERNEL_DYNAMIC entries share the union slot with
                ' unrelated data — the enumerator can hand back garbage that
                ' happens to resolve to a real module or look like a UTF-16
                ' string ("wtrew…"), both of which mislead at a glance.  For
                ' anything that isn't RF_CALLBACK, blank both columns so only
                ' authentic runtime-owned callbacks light up.
                Dim isCallbackKind As Boolean = (t.TypeCode = 2UI)  ' 2 = RF_CALLBACK
                Dim callbackStr As String = ""
                Dim callbackBacking As String = ""
                Dim callbackOutsideModules As Boolean = False
                If isCallbackKind Then
                    callbackStr = If(t.Callback = 0UL, "—", $"0x{t.Callback:X}")
                    If t.Callback <> 0UL Then
                        Dim cbLoc = LocateAddressInModules(t.Callback, mods)
                        callbackBacking = cbLoc.Text
                        callbackOutsideModules = cbLoc.OutsideModules
                    End If
                End If

                ' Second row-build classification pass: after the loader-
                ' extension check has run, promote any remaining non-image
                ' entry that matches the CoreCLR JIT code-heap shape to a
                ' specific "(CoreCLR JIT code heap: <size>)" label and
                ' clear OutsideModules so it doesn't render as an
                ' unknown-non-image red flag.  Same reasoning as the
                ' loader-extension downgrade: red is more useful when it
                ' means "code we cannot account for" — a .NET or CEF
                ' process shouldn't paint the whole grid red just because
                ' its JIT is doing what it's supposed to.
                If location.OutsideModules Then
                    Dim jitLabel = ClassifyCoreClrJitCodeHeap(
                        t.TypeCode, t.EntryCount,
                        t.MinimumAddress, t.MaximumAddress, t.FunctionTable,
                        callbackBacking)
                    If Not String.IsNullOrEmpty(jitLabel) Then
                        location = (jitLabel, False)
                    End If
                End If

                Dim sizeStr As String = FormatSehRangeSize(t.MinimumAddress, t.MaximumAddress)

                Dim row As New DataGridViewRow()
                row.CreateCells(Dgv2,
                                t.Index.ToString(),
                                SehViewer.TypeCodeName(t.TypeCode),
                                $"0x{t.MinimumAddress:X}",
                                $"0x{t.MaximumAddress:X}",
                                sizeStr,
                                FormatBaseAddress(t.BaseAddress, mods),
                                t.EntryCount.ToString(),
                                $"0x{t.FunctionTable:X}",
                                callbackStr,
                                callbackBacking,
                                location.Text)
                ' Two independent red-flag signals:
                '   1. The covered code range (MinAddress) doesn't live in
                '      any loaded module — private RX pages / JIT / manual map.
                '   2. The callback itself doesn't live in any loaded module
                '      — someone called RtlInstallFunctionTableCallback with
                '      a callback pointer in unbacked memory.  That is real
                '      IOC territory (only real runtimes install into their
                '      own DLL's code).
                If location.OutsideModules OrElse callbackOutsideModules Then
                    row.DefaultCellStyle.ForeColor = Drawing.Color.Firebrick
                    ' Reuse the cached bold font (same convention as the
                    ' other Runtime Internals / Threat Scans views).
                    row.DefaultCellStyle.Font = FlaggedRowBoldFont
                    flaggedCount += 1
                End If
                rowList.Add(row)
            Next

            Me.Dgv2.SuspendLayout()
            Try
                If rowList.Count > 0 Then Me.Dgv2.Rows.AddRange(rowList.ToArray())
            Finally
                Me.Dgv2.ResumeLayout()
            End Try

            ' ListHead lives in the pre-suffix portion so the JIT filter's
            ' RefreshSehTitleFromVisibility (which strips everything after the
            ' first " | ") preserves it across toggles.  Otherwise the head
            ' VA would vanish on the first filter click.
            Me.Text = $"SEH Function Tables — PID {pid} (ListHead=0x{r.TableHeadVa:X})  |  {r.Tables.Count} table(s)  |  {flaggedCount} non-image"
        Catch ex As Exception
            AppUtils.Log("SEH", $"tables error: {ex.Message}")
            If Not Me.IsDisposed Then
                Me.Text = $"SEH Function Tables — PID {pid}  |  enumeration failed (see log)"
            End If
        Finally
            RemoveHandler Me.FormClosing, onClosing
            cts.Dispose()
            If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
        End Try
    End Function

    ' Shared helper: snapshot the target's loaded modules as [base, end) ranges
    ' sorted by base, so LocateAddressInModules can do a linear or bisected
    ' lookup without re-enumerating for every row.
    Private Structure ModuleRange
        Public Base As ULong
        Public [End] As ULong
        Public Name As String
    End Structure

    Private Function SnapshotTargetModules(pid As Integer) As List(Of ModuleRange)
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
            ' Access denied on modules (protected / PPL target) — grid falls
            ' back to raw addresses.  Nothing is flagged "non-image" in that
            ' case, which is the safe default.
        End Try
        ranges.Sort(Function(a, b) a.Base.CompareTo(b.Base))
        Return ranges
    End Function

    Private Function LocateAddressInModules(addr As ULong, mods As List(Of ModuleRange)) _
                                          As (Text As String, OutsideModules As Boolean)
        If addr = 0UL Then Return ("(null)", False)
        If mods Is Nothing OrElse mods.Count = 0 Then Return ($"0x{addr:X}", False)
        For Each m In mods
            If addr >= m.Base AndAlso addr < m.End Then
                Return ($"{m.Name}+0x{addr - m.Base:X}", False)
            End If
        Next
        Return ("(non-image — JIT / manual map / shellcode)", True)
    End Function

    ' Classify an out-of-image RUNTIME_FUNCTION range as a loader dynamic
    ' .pdata extension for a specific module.  The loader allocates a small
    ' page — typically a single 4 KiB block, sometimes butted right against
    ' the image's memory end — to hold unwind info for stubs the module
    ' produces outside its own .pdata (CFG dispatch, retpoline trampolines,
    ' delay-import thunks, etc.).  These ALL show up as RF_KERNEL_DYNAMIC
    ' entries adjacent to a loaded module and are what would otherwise
    ' produce a flood of "non-image" false positives on any healthy
    ' Windows process.  Returns the matched module or Nothing.
    ' Human-readable size for a [Min, Max) range.  Nearest binary unit
    ' (KB / MB / GB), integer for units ≥ 1 KB, whole bytes for the
    ' rare sub-1KB range.  Kept short so the Size column stays narrow.
    Private Shared Function FormatSehRangeSize(minAddr As ULong, maxAddr As ULong) As String
        If maxAddr <= minAddr Then Return "0 B"
        Dim n As ULong = maxAddr - minAddr
        If n < 1024UL Then Return $"{n} B"
        If n < 1024UL * 1024UL Then Return $"{n \ 1024UL} KB"
        If n < 1024UL * 1024UL * 1024UL Then Return $"{n \ (1024UL * 1024UL)} MB"
        Return $"{n \ (1024UL * 1024UL * 1024UL)} GB"
    End Function

    ' Classify an out-of-image RUNTIME_FUNCTION entry as a CoreCLR JIT
    ' code heap.  Returns a specific "(CoreCLR JIT code heap ...)"
    ' label when the shape matches, empty string otherwise.  Called at
    ' row-build time (paired with ClassifyLoaderPdataExtension above)
    ' so the Backing column reflects what we know and the red-flag
    ' logic can drop OutsideModules on positively-classified rows.
    Private Shared Function ClassifyCoreClrJitCodeHeap(typeCode As UInteger,
                                                        entryCount As UInteger,
                                                        minAddr As ULong,
                                                        maxAddr As ULong,
                                                        tableAddr As ULong,
                                                        callbackBacking As String) As String
        ' Arm 1 — RF_CALLBACK code heap, callback backing resolves into
        ' coreclr.dll / clr.dll.  Classic .NET Framework and older
        ' CoreCLR path.  Range size can vary; the callback is the
        ' authoritative signal.
        If typeCode = 2UI Then    ' 2 = RF_CALLBACK
            If Not String.IsNullOrEmpty(callbackBacking) AndAlso
               (callbackBacking.StartsWith("coreclr.dll", StringComparison.OrdinalIgnoreCase) OrElse
                callbackBacking.StartsWith("clr.dll", StringComparison.OrdinalIgnoreCase)) Then
                Return "(CoreCLR JIT code heap via callback)"
            End If
            Return ""
        End If

        ' Arm 2 — RF_KERNEL_DYNAMIC code heap with a pre-materialized
        ' single-entry RUNTIME_FUNCTION table.  Two shapes seen in the
        ' wild:
        '   (a) table inside [Min, Max) at a small offset, range > 4 KiB
        '       — reserved code-heap segment (64 KB to 512+ MB).
        '   (b) table sits within one page past Max — the classic
        '       "HeapList" layout where the function-table array is
        '       pinned immediately after the code region.
        If typeCode <> 3UI OrElse entryCount <> 1UI Then Return ""  ' 3 = RF_KERNEL_DYNAMIC

        Dim rangeSize As ULong = If(maxAddr > minAddr, maxAddr - minAddr, 0UL)

        If rangeSize > &H1000UL AndAlso tableAddr >= minAddr AndAlso tableAddr < maxAddr Then
            Return $"(CoreCLR JIT code heap: {FormatSehRangeSize(minAddr, maxAddr)})"
        End If

        If rangeSize >= &H1000UL AndAlso tableAddr >= maxAddr AndAlso tableAddr - maxAddr < &H1000UL Then
            Return $"(CoreCLR JIT code heap block: {FormatSehRangeSize(minAddr, maxAddr)})"
        End If

        Return ""
    End Function

    Private Function ClassifyLoaderPdataExtension(minAddr As ULong,
                                                   maxAddr As ULong,
                                                   mods As List(Of ModuleRange)) As String
        ' 2 pages of tolerance either side — observed data has the extension
        ' starting at the exact byte after the module's memory range, but
        ' loader versions occasionally leave a small gap.
        Const AdjacencyBytes As ULong = &H2000UL
        Dim rangeSize As ULong = If(maxAddr > minAddr, maxAddr - minAddr, 0UL)
        ' Guard against oddly-large ranges being mis-classified — real loader
        ' extension pages are one page, occasionally two.  Anything bigger
        ' probably isn't the loader.
        If rangeSize = 0UL OrElse rangeSize > &H4000UL Then Return Nothing

        For Each m In mods
            ' Adjacent-after-end: min sits within a couple pages of the image end.
            If minAddr >= m.End AndAlso minAddr - m.End < AdjacencyBytes Then
                Return m.Name
            End If
            ' Adjacent-before-base: max sits within a couple pages of the image start.
            If maxAddr <= m.Base AndAlso m.Base - maxAddr < AdjacencyBytes Then
                Return m.Name
            End If
        Next
        Return Nothing
    End Function

    ' Formats a BaseAddress / HMODULE for the SEH grid.  0 (the RF_CALLBACK
    ' and RF_KERNEL_DYNAMIC case) becomes "—".  An exact base match against
    ' a loaded module drops the "+0x0" suffix so the cell reads "ntdll.dll"
    ' rather than "ntdll.dll+0x0".  Anything else falls back to whatever
    ' LocateAddressInModules produces.
    Private Function FormatBaseAddress(baseAddr As ULong, mods As List(Of ModuleRange)) As String
        If baseAddr = 0UL Then Return "—"
        Dim loc = LocateAddressInModules(baseAddr, mods)
        If loc.Text.EndsWith("+0x0") Then Return loc.Text.Substring(0, loc.Text.Length - 4)
        Return loc.Text
    End Function

    ' ── VEH / SEH context-menu handlers ──────────────────────────────────────
    ' Both views share a "read live memory, disassemble or hex-edit it" pattern
    ' because the target address may be inside a module (disk-file disasm
    ' would also work) or in private RX pages (only live read works).  Using
    ' the memory path for both keeps them consistent and correct.

    Private Async Sub VehMenu_Disassemble(sender As Object, e As EventArgs)
        Await DisassembleTargetAddress(GetCellHex("colDec"), "VEH decoded handler")
    End Sub

    Private Async Sub VehMenu_HexEditor(sender As Object, e As EventArgs)
        Await OpenTargetAddressInHex(GetCellHex("colDec"), "VEH decoded handler")
    End Sub

    Private Async Sub SehMenu_Disassemble(sender As Object, e As EventArgs)
        Await DisassembleTargetAddress(GetCellHex("colMin"), "SEH dynamic table")
    End Sub

    ' Reads colCallback (the RF_CALLBACK entry's callback pointer, which for
    ' healthy managed processes lands inside coreclr.dll / clr.dll and for
    ' non-image rows is exactly the "who installed this?" question the
    ' operator wants to answer next) and disassembles at that VA.  The menu
    ' item is only offered on RF_CALLBACK rows, so parsing should always
    ' succeed; if it fails, DisassembleTargetAddress logs a clean error.
    Private Async Sub SehMenu_DisassembleCallback(sender As Object, e As EventArgs)
        Await DisassembleTargetAddress(GetCellHex("colCallback"), "SEH RF_CALLBACK handler")
    End Sub

    Private Async Sub SehMenu_HexEditor(sender As Object, e As EventArgs)
        Await OpenTargetAddressInHex(GetCellHex("colMin"), "SEH dynamic table")
    End Sub

    ' Fingerprints a row as a CoreCLR JIT stub registration.  Every JIT stub
    ' registers a single RUNTIME_FUNCTION for a single code page and embeds
    ' the RUNTIME_FUNCTION table INSIDE that code page — so FunctionTable
    ' lands between MinAddress and MaxAddress.  Combined with Type=
    ' RF_KERNEL_DYNAMIC and Entries=1, this catches the CoreCLR pattern
    ' cleanly without false-positiving on real single-entry registrations
    ' (those keep their FunctionTable in a separate .pdata region).
    Private Function IsCoreClrJitRow(row As DataGridViewRow) As Boolean
        If row Is Nothing Then Return False
        Dim tType = If(row.Cells("colType").Value?.ToString(), "")
        Dim entries = If(row.Cells("colCount").Value?.ToString(), "")
        If tType <> "RF_KERNEL_DYNAMIC" OrElse entries <> "1" Then Return False

        ' Loader dynamic .pdata extension pages share this exact
        ' fingerprint with CoreCLR per-method precode stubs:
        ' RF_KERNEL_DYNAMIC, Entries=1, RUNTIME_FUNCTION embedded at
        ' +0x2A4 inside the same 4 KiB page (so table is between Min
        ' and Max).  The SEH view already labels those in the Backing
        ' column via ClassifyLoaderPdataExtension — reuse that label so
        ' the "Hide CoreCLR JIT stubs" filter doesn't sweep up 50-odd
        ' rows that belong to ntdll / KERNEL32 / ADVAPI32 / etc.
        Dim backing = If(row.Cells("colWhere").Value?.ToString(), "")
        If backing.StartsWith("(loader dynamic .pdata ext", StringComparison.Ordinal) Then Return False

        Dim minStr = If(row.Cells("colMin").Value?.ToString(), "")
        Dim maxStr = If(row.Cells("colMax").Value?.ToString(), "")
        Dim tblStr = If(row.Cells("colTable").Value?.ToString(), "")
        Dim minV As ULong = 0UL, maxV As ULong = 0UL, tblV As ULong = 0UL
        If Not TryParseHexUL(minStr, minV) Then Return False
        If Not TryParseHexUL(maxStr, maxV) Then Return False
        If Not TryParseHexUL(tblStr, tblV) Then Return False

        ' Per-method precodes cover exactly one 4 KiB page.  Larger
        ' ranges (64 KB HeapList blocks, 512 MB code-heap reservations)
        ' are CoreCLR *code heaps*, not per-method stubs — those get
        ' picked up by IsCoreClrJitHeapRow below.  Splitting them here
        ' keeps the two filters mutually exclusive and correctly
        ' scoped: hiding "stubs" hides only the fine-grained precode
        ' rows, and hiding "code heaps" hides the big allocation blocks.
        Dim rangeSize As ULong = If(maxV > minV, maxV - minV, 0UL)
        If rangeSize <> &H1000UL Then Return False

        Return tblV >= minV AndAlso tblV < maxV
    End Function

    ' Filters the System Named Pipes grid to rows whose Owner PID matches
    ' CurrentProcessId (the process the user right-clicked on before opening
    ' the "All Named Pipes" view).  Toggles: if any row is currently hidden,
    ' shows everything again; otherwise hides every row that isn't owned by
    ' the current PID.  Title bar reflects the filter state so the user
    ' knows they're looking at a subset.
    Private Sub SystemPipesMenu_ToggleFilterToCurrentPid(sender As Object, e As EventArgs)
        If CurrentProcessId <= 0 Then Return

        Dim currentlyFiltered As Boolean = False
        For Each rr As DataGridViewRow In Dgv2.Rows
            If Not rr.Visible Then
                currentlyFiltered = True
                Exit For
            End If
        Next

        Dim pidStr As String = CurrentProcessId.ToString()
        Dim shown As Integer = 0
        Dim hidden As Integer = 0

        Dgv2.SuspendLayout()
        Try
            If currentlyFiltered Then
                For Each rr As DataGridViewRow In Dgv2.Rows
                    rr.Visible = True
                    shown += 1
                Next
            Else
                For Each rr As DataGridViewRow In Dgv2.Rows
                    Dim owner = If(rr.Cells("colPid").Value?.ToString(), "")
                    If owner = pidStr Then
                        rr.Visible = True
                        shown += 1
                    Else
                        rr.Visible = False
                        hidden += 1
                    End If
                Next
            End If
        Finally
            Dgv2.ResumeLayout()
        End Try

        ' Rebuild title suffix in the same shape the SEH view uses so the
        ' pattern is consistent across grids with filter state.
        Dim baseTitle As String = Me.Text
        Dim bar As Integer = baseTitle.IndexOf(" | ")
        If bar > 0 Then baseTitle = baseTitle.Substring(0, bar)
        If currentlyFiltered Then
            Me.Text = $"{baseTitle}  |  {shown} pipe(s)"
        Else
            Me.Text = $"{baseTitle}  |  {shown} shown  |  {hidden} hidden (not owned by PID {pidStr})"
        End If
        AppUtils.Log("PipeAlpc",
            If(currentlyFiltered,
               $"System pipes view: filter cleared, showing all {shown} pipe(s).",
               $"System pipes view: filtered to PID {pidStr} — {shown} shown, {hidden} hidden."))
        ' A zero-match filter is almost always misread as "we couldn't
        ' find the pipes for this PID".  Explain the ownership semantic
        ' explicitly: the filter matches on named-pipe SERVERS (the
        ' process that called CreateNamedPipe), not clients.  A process
        ' that only reads/writes pipes owned by another service will
        ' legitimately have zero server rows here.
        If Not currentlyFiltered AndAlso shown = 0 Then
            AppUtils.Log("PipeAlpc",
                $"System pipes view: PID {pidStr} owns no named-pipe servers. " &
                "This filter matches processes that CALLED CreateNamedPipe; " &
                "processes that are only pipe clients (e.g. talking to lsass, " &
                "docker, or the CEF crashpad handler) won't appear.")
        End If
    End Sub

    Private Function CurrentPipeInfo() As PipeAlpcEnumerator.NamedPipeServerInfo
        If Dgv2.CurrentRow Is Nothing Then Return Nothing
        Return TryCast(Dgv2.CurrentRow.Tag, PipeAlpcEnumerator.NamedPipeServerInfo)
    End Function

    Private Sub SystemPipesMenu_ViewSecurity(sender As Object, e As EventArgs)
        Dim info = CurrentPipeInfo()
        If info Is Nothing Then Return

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim sec = PipeAlpcEnumerator.QueryPipeSecurity(info.Name)
            Dim sb As New Text.StringBuilder()
            sb.AppendLine($"Pipe : \\.\pipe\{info.Name}")
            sb.AppendLine()

            If Not sec.Success Then
                sb.AppendLine($"Could not read security descriptor: {sec.Error}")
            Else
                sb.AppendLine($"Owner : {sec.Owner}")
                sb.AppendLine($"Group : {sec.Group}")
                sb.AppendLine()
                If sec.IsNullDacl Then
                    sb.AppendLine("DACL  : NULL (no DACL present) — grants EVERYONE full control.")
                    sb.AppendLine("        Classic weak-pipe / privilege-escalation red flag.")
                ElseIf sec.Aces.Count = 0 Then
                    sb.AppendLine("DACL  : empty (present, zero ACEs) — denies all access.")
                Else
                    sb.AppendLine($"DACL  : {sec.Aces.Count} ACE(s)")
                    For Each a In sec.Aces
                        sb.AppendLine($"  {If(a.Allowed, "ALLOW", "DENY ")}  {a.Account}")
                        sb.AppendLine($"          {a.Rights}  (0x{a.Mask:X8})")
                    Next
                End If

                If sec.WorldAccess OrElse sec.AnonymousAccess Then
                    sb.AppendLine()
                    If sec.WorldAccess Then sb.AppendLine("[!] Grants access to Everyone (S-1-1-0).")
                    If sec.AnonymousAccess Then sb.AppendLine("[!] Grants access to Anonymous Logon (S-1-5-7).")
                End If
            End If

            ShowValuePreviewPopup($"Pipe Security — {info.Name}", sb.ToString())
        Finally
            Me.Cursor = Cursors.Default
        End Try
    End Sub

    Private Async Sub SystemPipesMenu_Peek(sender As Object, e As EventArgs)
        Dim info = CurrentPipeInfo()
        If info Is Nothing Then Return

        If _pipePeekInProgress Then
            MessageBox.Show(Me,
                "A peek is already in progress — wait for it to finish before starting another.",
                "Peek Named Pipe", MessageBoxButtons.OK, MessageBoxIcon.Information)
            Return
        End If

        ' Preview size comes from the clicked size-item's Tag (512 / 4 KB /
        ' 32 KB). Fall back to 4 KB if the handler was somehow invoked
        ' without one — matches the middle-of-the-road default.
        Dim maxPreview As Integer = 4096
        Dim mi = TryCast(sender, ToolStripMenuItem)
        If mi IsNot Nothing AndAlso TypeOf mi.Tag Is Integer Then
            maxPreview = CInt(mi.Tag)
        End If

        ' Short-circuit when the enumeration already told us every instance
        ' is claimed — CreateFileW would fail with ERROR_PIPE_BUSY, and even
        ' if it didn't we'd be stealing an accept from the intended client.
        ' Only trust the numbers when both were queried (they're -1 when
        ' unknown, e.g. NPFS directory walk failed for this row).
        If info.MaxInstances > 0 AndAlso info.CurrentInstances > 0 AndAlso
           info.CurrentInstances >= info.MaxInstances Then
            MessageBox.Show(Me,
                $"All {info.MaxInstances} instance(s) of \\.\pipe\{info.Name} are in use." & vbCrLf & vbCrLf &
                "Opening a peek handle would fail (ERROR_PIPE_BUSY) or displace the " &
                "intended client. Peek aborted.",
                "Peek Named Pipe", MessageBoxButtons.OK, MessageBoxIcon.Warning)
            Return
        End If

        ' Extra-strong warning for single-instance pipes: our peek WILL be
        ' the next accept, so the intended client can fail to attach. Common
        ' with dotnet-diagnostic, custom RPC endpoints, some crashpad handlers.
        Dim extraLine As String = ""
        If info.MaxInstances = 1 Then
            extraLine = vbCrLf & vbCrLf &
                "This pipe accepts a single client at a time. Your peek will consume " &
                "the next available slot and the intended client may fail to connect."
        End If

        Dim resp = MessageBox.Show(Me,
            $"Peeking opens a client connection to \\.\pipe\{info.Name}." & vbCrLf & vbCrLf &
            "This consumes a pipe instance and the server may observe the " &
            "connection. Buffered data is previewed only, not removed. Continue?" & extraLine,
            "Peek Named Pipe", MessageBoxButtons.YesNo, MessageBoxIcon.Warning)
        If resp <> DialogResult.Yes Then Return

        _pipePeekInProgress = True
        Dim previousTitle = Me.Text
        Me.Text = $"{previousTitle}  [peeking \\.\pipe\{info.Name}…]"
        Me.Cursor = Cursors.WaitCursor
        Try
            ' Capture into locals so the background lambda doesn't touch
            ' shared UI state, and offload the whole open/peek/close so
            ' filter drivers or a slow NPFS lookup can't freeze the pump.
            Dim pipeName = info.Name
            Dim size = maxPreview
            Dim res = Await Task.Run(Function() PipeAlpcEnumerator.PeekPipe(pipeName, size))

            Dim sb As New Text.StringBuilder()
            sb.AppendLine($"Pipe : \\.\pipe\{info.Name}")
            Dim isMessagePipe As Boolean = (info.RawInfoFlags <> -1) AndAlso
                                            ((info.RawInfoFlags And 4) <> 0)
            sb.AppendLine($"Type : {If(isMessagePipe, "Message", "Byte-stream")}")
            sb.AppendLine()

            If Not res.Success Then
                sb.AppendLine($"Peek failed: {res.Error}")
            Else
                sb.AppendLine($"Bytes available in pipe : {res.TotalBytesAvailable}")
                If isMessagePipe Then
                    sb.AppendLine($"Left in current message : {res.BytesLeftThisMessage}")
                End If
                Dim shownLen = If(res.Preview Is Nothing, 0, res.Preview.Length)
                sb.AppendLine($"Previewed               : {shownLen} bytes")
                sb.AppendLine()
                If shownLen > 0 Then
                    Dim decoded = TryDecodeAsText(res.Preview)
                    If decoded IsNot Nothing Then
                        sb.AppendLine("Decoded text:")
                        sb.AppendLine(decoded)
                        sb.AppendLine()
                    End If
                    sb.Append(FormatHexDump(res.Preview))
                ElseIf res.TotalBytesAvailable > 0 Then
                    ' Message-mode pipes can honestly report avail > 0 but hand back
                    ' zero bytes when the peek buffer straddles a message boundary
                    ' the kernel won't split. Say so explicitly rather than lying
                    ' with "(pipe empty)".
                    sb.AppendLine("(pipe has " & res.TotalBytesAvailable &
                                  " byte(s) buffered but the peek returned nothing — " &
                                  "message-mode boundary or transient state)")
                Else
                    sb.AppendLine("(pipe empty — no buffered data to preview)")
                End If
            End If

            ShowValuePreviewPopup($"Peek — {info.Name}", sb.ToString())
        Finally
            Me.Cursor = Cursors.Default
            Me.Text = previousTitle
            _pipePeekInProgress = False
        End Try
    End Sub

    ' Cheap heuristic used by SystemPipesMenu_Peek to add a decoded-text
    ' section above the hex dump when the preview obviously isn't binary.
    ' UTF-16 BOM decides first; otherwise if ≥ 90% of bytes are printable
    ' ASCII / common whitespace, treat as UTF-8 (which handles plain ASCII
    ' too). Anything else returns Nothing and the caller falls back to the
    ' hex dump alone.
    Private Function TryDecodeAsText(bytes As Byte()) As String
        If bytes Is Nothing OrElse bytes.Length = 0 Then Return Nothing
        Try
            If bytes.Length >= 2 AndAlso bytes(0) = &HFF AndAlso bytes(1) = &HFE Then
                Return System.Text.Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2)
            End If
            If bytes.Length >= 2 AndAlso bytes(0) = &HFE AndAlso bytes(1) = &HFF Then
                Return System.Text.Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2)
            End If
            Dim printable As Integer = 0
            For Each b In bytes
                If b = 9 OrElse b = 10 OrElse b = 13 OrElse (b >= 32 AndAlso b <= 126) Then
                    printable += 1
                End If
            Next
            If printable * 10 >= bytes.Length * 9 Then
                Return System.Text.Encoding.UTF8.GetString(bytes)
            End If
        Catch
            ' Decoding failure — fall through, caller shows hex only.
        End Try
        Return Nothing
    End Function

    ' Canonical 16-bytes-per-line hex + ASCII dump, built on the shared
    ' AppUtils byte formatters.
    Private Function FormatHexDump(data As Byte()) As String
        If data Is Nothing OrElse data.Length = 0 Then Return String.Empty
        Dim sb As New Text.StringBuilder()
        Dim offset As Integer = 0
        While offset < data.Length
            Dim take = Math.Min(16, data.Length - offset)
            Dim chunk(take - 1) As Byte
            Array.Copy(data, offset, chunk, 0, take)
            Dim hex = AppUtils.BytesToHex(chunk).PadRight(16 * 3 - 1)
            Dim ascii = AppUtils.BytesToAscii(chunk)
            sb.AppendLine($"{offset:X4}  {hex}  {ascii}")
            offset += take
        End While
        Return sb.ToString()
    End Function

    Private Sub SystemPipesMenu_OpenOwnerHandles(sender As Object, e As EventArgs)
        Dim info = CurrentPipeInfo()
        If info Is Nothing OrElse info.OwnerPid <= 0 Then Return

        ' Open the owner's handle list in a fresh window rather than
        ' replacing the pipes grid the operator is working in.
        Dim nf As New DisplayForm() With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Drawing.Point(Me.Left + 40, Me.Top + 40)
        }
        nf.Show()
        nf.ShowProcHandles(info.OwnerPid).FireAndForget()
    End Sub

    Private Sub SystemPipesMenu_HighlightSuspicious(sender As Object, e As EventArgs)
        Dim flagged As Integer = 0
        Dim boldFont As New Drawing.Font(Dgv2.Font, Drawing.FontStyle.Bold)
        For Each row As DataGridViewRow In Dgv2.Rows
            Dim info = TryCast(row.Tag, PipeAlpcEnumerator.NamedPipeServerInfo)
            Dim name = If(info IsNot Nothing, info.Name, If(row.Cells("colName").Value?.ToString(), ""))
            Dim reason = PipeAlpcEnumerator.ClassifySuspiciousPipe(name)
            If Not String.IsNullOrEmpty(reason) Then
                row.DefaultCellStyle.ForeColor = Drawing.Color.Firebrick
                row.DefaultCellStyle.Font = boldFont
                row.Cells("colNote").Value = reason
                flagged += 1
            End If
        Next
        AppUtils.Log("PipeAlpc",
            $"Highlighted {flagged} pipe(s) matching known offensive-tool name patterns " &
            "(Cobalt Strike, PsExec, Covenant, etc.). Pattern-based: a hit warrants a look, " &
            "and absence of a hit is not proof of safety.")
    End Sub

    Private Function TryParseHexUL(s As String, ByRef value As ULong) As Boolean
        value = 0UL
        If String.IsNullOrEmpty(s) Then Return False
        If s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then s = s.Substring(2)
        Return ULong.TryParse(s, Globalization.NumberStyles.HexNumber,
                              Globalization.CultureInfo.InvariantCulture, value)
    End Function

    ' Fingerprints a row as a CoreCLR *JIT code heap* — the larger, callback-
    ' driven kind that actually holds JIT-compiled method bodies (as opposed
    ' to the per-method precode stubs matched by IsCoreClrJitRow above).
    ' Every such registration:
    '   * uses RF_CALLBACK (the OS asks the CLR "what's the unwind info for
    '     this RIP?" via a static callback rather than a pre-materialized
    '     RUNTIME_FUNCTION table),
    '   * has that callback pointing at a well-known function inside the
    '     .NET runtime module — coreclr.dll on modern .NET, clr.dll on
    '     .NET Framework.
    ' Resolving the callback address to a module is done via the snapshot
    ' cached in _sehModulesSnapshot when the grid was populated; if that
    ' snapshot is unavailable (target died / access denied), the classifier
    ' returns False and no rows get hidden.
    Private Function IsCoreClrJitHeapRow(row As DataGridViewRow) As Boolean
        If row Is Nothing Then Return False
        ' Row-build time (SehTablesToDgv3) has already run the full
        ' classifier — RF_CALLBACK-into-coreclr, RF_KERNEL_DYNAMIC
        ' segment, RF_KERNEL_DYNAMIC HeapList block — and stamped
        ' the Backing column with a "(CoreCLR JIT code heap ...)"
        ' label.  Reuse it here so the classifier lives in exactly
        ' one place and the filter always agrees with what the
        ' operator sees on screen.
        Dim backing = If(row.Cells("colWhere").Value?.ToString(), "")
        Return backing.StartsWith("(CoreCLR JIT code heap", StringComparison.Ordinal)
    End Function

    ' Toggles visibility of every CoreCLR-JIT-stub-looking row and refreshes
    ' the title bar.  The two JIT filters (stubs + code heaps) are independent
    ' — either or both can be active — and the title-update helper reflects
    ' whatever the current visibility state is, so the two toggles compose
    ' cleanly without stomping each other's suffix.
    Private Sub SehMenu_ToggleJitStubs(sender As Object, e As EventArgs)
        Dim currentlyHidden As Boolean = False
        For Each rr As DataGridViewRow In Dgv2.Rows
            If Not rr.Visible AndAlso IsCoreClrJitRow(rr) Then
                currentlyHidden = True
                Exit For
            End If
        Next
        Dim hide As Boolean = Not currentlyHidden

        Dim jitCount As Integer = 0
        Dgv2.SuspendLayout()
        Try
            For Each rr As DataGridViewRow In Dgv2.Rows
                If IsCoreClrJitRow(rr) Then
                    rr.Visible = Not hide
                    jitCount += 1
                End If
            Next
        Finally
            Dgv2.ResumeLayout()
        End Try

        RefreshSehTitleFromVisibility()
        AppUtils.Log("SEH", $"view: {If(hide, "hidden", "shown")} {jitCount} CoreCLR JIT stub(s).")
    End Sub

    Private Sub SehMenu_ToggleJitCodeHeaps(sender As Object, e As EventArgs)
        ' Note: no snapshot guard here.  Arm 1 of IsCoreClrJitHeapRow
        ' (RF_CALLBACK backing == coreclr/clr) reads the pre-resolved
        ' Callback Backing cell, and Arm 2 (RF_KERNEL_DYNAMIC layout)
        ' doesn't need the snapshot at all.  When the snapshot was
        ' empty at scan time the callback-backing cell will just be
        ' empty and Arm 1 falls through — the KERNEL_DYNAMIC arm still
        ' works, so the toggle stays useful on protected targets.
        Dim currentlyHidden As Boolean = False
        For Each rr As DataGridViewRow In Dgv2.Rows
            If Not rr.Visible AndAlso IsCoreClrJitHeapRow(rr) Then
                currentlyHidden = True
                Exit For
            End If
        Next
        Dim hide As Boolean = Not currentlyHidden

        Dim heapCount As Integer = 0
        Dgv2.SuspendLayout()
        Try
            For Each rr As DataGridViewRow In Dgv2.Rows
                If IsCoreClrJitHeapRow(rr) Then
                    rr.Visible = Not hide
                    heapCount += 1
                End If
            Next
        Finally
            Dgv2.ResumeLayout()
        End Try

        RefreshSehTitleFromVisibility()
        AppUtils.Log("SEH", $"view: {If(hide, "hidden", "shown")} {heapCount} CoreCLR JIT code heap(s).")
    End Sub

    ' Rebuilds the SEH-view title suffix from the current row-visibility
    ' state.  Called by both JIT toggles so their tallies compose — a user
    ' can hide both filters and see e.g. "20 shown | 72 stub(s) hidden | 15
    ' heap(s) hidden".  The stub and heap classifiers are mutually exclusive
    ' by construction (one requires RF_KERNEL_DYNAMIC, the other RF_CALLBACK)
    ' so the same row is never double-counted.
    Private Sub RefreshSehTitleFromVisibility()
        Dim shown As Integer = 0
        Dim stubsHidden As Integer = 0
        Dim heapsHidden As Integer = 0
        For Each rr As DataGridViewRow In Dgv2.Rows
            If rr.Visible Then
                shown += 1
            Else
                If IsCoreClrJitRow(rr) Then
                    stubsHidden += 1
                ElseIf IsCoreClrJitHeapRow(rr) Then
                    heapsHidden += 1
                End If
            End If
        Next

        Dim baseTitle As String = Me.Text
        Dim bar As Integer = baseTitle.IndexOf(" | ")
        If bar > 0 Then baseTitle = baseTitle.Substring(0, bar)

        Dim sb As New System.Text.StringBuilder(baseTitle)
        sb.Append($"  |  {shown} shown")
        If stubsHidden > 0 Then sb.Append($"  |  {stubsHidden} CoreCLR JIT stub(s) hidden")
        If heapsHidden > 0 Then sb.Append($"  |  {heapsHidden} CoreCLR JIT code heap(s) hidden")
        Me.Text = sb.ToString()
    End Sub

    Private Function GetCellHex(colName As String) As ULong
        If Dgv2.CurrentRow Is Nothing Then Return 0UL
        Dim s = If(Dgv2.CurrentRow.Cells(colName).Value?.ToString(), "")
        If s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then s = s.Substring(2)
        Dim v As ULong = 0UL
        ULong.TryParse(s, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, v)
        Return v
    End Function

    ' Rules out values that showed up in cells but can't possibly be live VAs:
    '   • zero / null
    '   • below the first 64 KB (Windows reserves [0, 0x10000) — nothing user-code lives there)
    '   • above the x64 user-mode canonical ceiling 0x7FFF_FFFF_FFFF
    ' A JIT/SEH table cookie, an encoded pointer, or a struct-field integer that
    ' happens to format as hex will trip the upper bound; a formatting glitch
    ' that prepends/doubles digits trips it too.  Guards both the disassemble
    ' and hex-editor target-address paths so a non-VA produces a one-line log
    ' instead of a thrown VirtualQueryEx error.
    Private Const UserVaCeilingX64 As ULong = &H7FFFFFFFFFFFUL
    Private Shared Function IsPlausibleUserVa(addr As ULong) As Boolean
        If addr < &H10000UL Then Return False
        If addr > UserVaCeilingX64 Then Return False
        Return True
    End Function

    Private Async Function DisassembleTargetAddress(addr As ULong, label As String) As Task
        If addr = 0UL Then
            AppUtils.Log("Display", $"{label}: address is 0.")
            Return
        End If
        If Not IsPlausibleUserVa(addr) Then
            AppUtils.Log("Disassemble", $"{label}: 0x{addr:X} is not a plausible user-mode VA (outside [0x10000, 0x7FFFFFFFFFFF]) — the cell likely holds an encoded cookie or table-field value, not a code address.")
            Return
        End If
        Const ReadBytes As Integer = 256
        Me.Cursor = Cursors.WaitCursor
        Dim pid = CurrentProcessId
        Dim instrs As List(Of PeInspector.DisassembledInstruction) = Nothing
        Try
            Await Task.Run(Sub()
                               Dim baseHex = $"0x{addr:X}"
                               Dim res = XExeAndXDll.ReadMemoryRegion(pid, baseHex, ReadBytes)
                               If res.Data Is Nothing Then Throw New Exception(res.ErrorMessage)
                               instrs = PeInspector.DisassembleBytes(res.Data, addr, 64, 0, -1, _log)
                               If instrs Is Nothing OrElse instrs.Count = 0 Then
                                   Throw New Exception("No instructions decoded.")
                               End If
                           End Sub)
        Catch ex As Exception
            AppUtils.Log("Disassemble", $"{label}: {ex.Message}")
            Return
        Finally
            Me.Cursor = Cursors.Default
        End Try
        ShowDisassemblyForm(instrs, $"{label} @ 0x{addr:X}", Nothing)
    End Function

    Private Async Function OpenTargetAddressInHex(addr As ULong, label As String) As Task
        If addr = 0UL Then
            AppUtils.Log("Display", $"{label}: address is 0.")
            Return
        End If
        If Not IsPlausibleUserVa(addr) Then
            AppUtils.Log("HexEditor", $"{label}: 0x{addr:X} is not a plausible user-mode VA (outside [0x10000, 0x7FFFFFFFFFFF]) — the cell likely holds an encoded cookie or table-field value, not a code address.")
            Return
        End If
        Const ReadBytes As Integer = 4096
        Me.Cursor = Cursors.WaitCursor
        Dim pid = CurrentProcessId
        Dim bytes As Byte() = Nothing
        Try
            Await Task.Run(Sub()
                               Dim baseHex = $"0x{addr:X}"
                               Dim res = XExeAndXDll.ReadMemoryRegion(pid, baseHex, ReadBytes)
                               If res.Data Is Nothing Then Throw New Exception(res.ErrorMessage)
                               bytes = res.Data
                           End Sub)
        Catch ex As Exception
            AppUtils.Log("HexEditor", $"{label}: {ex.Message}")
            Return
        Finally
            Me.Cursor = Cursors.Default
        End Try
        Dim title As String = $"{label} — PID {pid}  @  0x{addr:X16}"
        Dim f As New HexEditorForm With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Me.Left + 60, Me.Top - 100)
        }
        f.Show()
        f.LoadBytes(bytes, title, CLng(addr), pid)
    End Function

    ' =========================================================================
    ' Window enumeration view (#10)
    ' =========================================================================
    Public Async Function ViewWindowList(pid As Integer) As Task
        If Not VerifyProcExists(pid) Then Return

        Me.Text = $"Windows — PID {pid}  [enumerating...]"
        Me.CurrentProcessId = pid
        Me.CurrentViewMode = "Windows"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colHwnd", .HeaderText = "HWND", .Width = 120})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colKind", .HeaderText = "Kind", .Width = 90})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colTitle", .HeaderText = "Title", .Width = 220})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colClass", .HeaderText = "Class", .Width = 180})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colVisible", .HeaderText = "Visible", .Width = 70})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSize", .HeaderText = "Size", .Width = 110})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colPos", .HeaderText = "Position", .Width = 110})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colStyle", .HeaderText = "Style", .Width = 120})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colExStyle", .HeaderText = "ExStyle", .Width = 120})

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim windows = Await Task.Run(Function() HandleEnumerator.EnumerateProcessWindows(pid, _log))

            ' Enumeration touches EnumWindows + a bounded message-only
            ' walk; cheap, but non-zero on busy desktops. Guard against a
            ' close-race if the user already dismissed this view.
            If Me.IsDisposed Then Return

            Dim rowList As New List(Of DataGridViewRow)
            For Each w In windows
                Dim r As New DataGridViewRow()
                r.CreateCells(Dgv2,
                    w.Handle,
                    If(w.IsMessageOnly, "msg-only", "top-level"),
                    w.Title,
                    w.ClassName,
                    If(w.IsVisible, "Yes", "No"),
                    $"{w.Width}x{w.Height}",
                    $"({w.X}, {w.Y})",
                    w.Style,
                    w.ExStyle)
                ' Dim the message-only rows a shade so the visible /
                ' interactable top-level windows still lead the eye —
                ' operators picking a target for MsgCapture usually want
                ' one of the top-level rows, and only fall back to the
                ' message-only list when nothing there is pumping.
                If w.IsMessageOnly Then
                    r.DefaultCellStyle.ForeColor = Drawing.Color.DimGray
                End If
                rowList.Add(r)
            Next

            Me.Dgv2.SuspendLayout()
            Try
                If rowList.Count > 0 Then Me.Dgv2.Rows.AddRange(rowList.ToArray())
            Finally
                Me.Dgv2.ResumeLayout()
            End Try
            Dim topLevel = windows.Where(Function(w) Not w.IsMessageOnly).Count()
            Dim msgOnly = windows.Count - topLevel
            Me.Text = $"Windows — PID {pid}  |  {windows.Count} window(s)  ({topLevel} top-level, {msgOnly} message-only)"
        Catch ex As Exception
            AppUtils.Log("Windows", $"ViewWindowList error: {ex.Message}")
            If Not Me.IsDisposed Then
                Me.Text = $"Windows — PID {pid}  |  enumeration failed (see log)"
            End If
        Finally
            If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
        End Try
    End Function

    ' =========================================================================
    ' Heap block view (#15)
    ' =========================================================================
    Public Async Function ViewHeap(pid As Integer) As Task
        If Not VerifyProcExists(pid) Then Return

        Me.Text = $"Heap Blocks for PID: {pid}  [enumerating...]"
        Me.CurrentProcessId = pid
        ' A Heap→Heap re-entry doesn't fire the leave hook (the setter only
        ' reacts to a mode change), so reset explicitly.
        LeaveAnyVirtualMode()
        Me.CurrentViewMode = "Heap"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colHeapId", .HeaderText = "Heap ID", .Width = 130})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colAddress", .HeaderText = "Address", .Width = 150})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSize", .HeaderText = "Size (bytes)", .Width = 120})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colFlags", .HeaderText = "Flags", .Width = 120})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colProtection", .HeaderText = "Protection", .Width = 130})

        Me.Cursor = Cursors.WaitCursor
        Try
            ' Heap32Next can be slow enough on a heap-heavy process that the scan
            ' looks hung with no feedback — this nudges the title bar every couple
            ' thousand blocks so it's visibly still moving. BeginInvoke (not Invoke)
            ' because the background thread doesn't need to wait for it, and a
            ' disposed-form race just means the update is silently dropped.
            Dim onProgress As Action(Of Integer) =
                Sub(count As Integer)
                    If Me.IsDisposed OrElse Not Me.IsHandleCreated Then Return
                    Try
                        Me.BeginInvoke(Sub() Me.Text = $"Heap Blocks for PID: {pid}  [enumerating... {count:N0} so far]")
                    Catch
                        ' Form closed between the check above and the call — nothing to update.
                    End Try
                End Sub

            ' EnumerateHeap handles the pre-flight (skips if target is
            ' PPL/Protected — the OS blocks both heap APIs there) and the
            ' fast → slow fallback, and returns a reason string when it
            ' can't produce data.  We surface that reason in the title
            ' bar so the operator doesn't see "0 blocks" with no context.
            Dim heapResult = Await Task.Run(
                Function()
                    Dim r = HandleEnumerator.EnumerateHeap(
                        pid, maxBlocks:=500000, debugAction:=_log, onProgress:=onProgress)
                    ' Annotate on the worker thread so the UI stays responsive.
                    ' Cached by AllocationBase, so 500k blocks are a few dozen VirtualQueryEx calls.
                    HandleEnumerator.AnnotateHeapBlockProtection(r.Blocks, pid, _log)
                    Return r
                End Function)

            ' A full Heap32 walk can run for tens of seconds on a browser-
            ' scale target; the form may have closed in the meantime.
            ' Without this guard the AddHandler / VirtualMode / RowCount
            ' lines below throw ObjectDisposedException on a dead Dgv2.
            If Me.IsDisposed Then Return

            Dim blocks = heapResult.Blocks

            ' VirtualMode: no per-row CreateCells, no 50k DataGridViewRow allocations.
            ' The grid asks us for values only for cells it actually paints — a few
            ' dozen at any time — via Dgv2_HeapCellValueNeeded, backed by _heapBlocks.
            _heapBlocks = blocks
            _heapSummaries = heapResult.Summaries
            _heapIdStringCache.Clear()
            AddHandler Me.Dgv2.CellValueNeeded, AddressOf Dgv2_HeapCellValueNeeded
            AddHandler Me.Dgv2.CellFormatting, AddressOf Dgv2_HeapCellFormatting
            Me.Dgv2.VirtualMode = True
            Me.Dgv2.RowCount = blocks.Count

            If Not String.IsNullOrEmpty(heapResult.ErrorMessage) AndAlso blocks.Count = 0 Then
                Me.Text = $"Heap Blocks — PID {pid}  |  {heapResult.ErrorMessage}"
            Else
                Dim methodTag = If(String.IsNullOrEmpty(heapResult.Method), "", $" [{heapResult.Method}]")
                Me.Text = $"Heap Blocks — PID {pid}  |  {blocks.Count:N0} blocks{If(blocks.Count >= 500000, " (capped at 500k)", "")}{methodTag}"
            End If
        Catch ex As Exception
            AppUtils.Log("Heap", $"ViewHeap error: {ex.Message}")
            If Not Me.IsDisposed Then
                Me.Text = $"Heap Blocks — PID {pid}  |  enumeration failed (see log)"
            End If
        Finally
            If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
        End Try
    End Function

    Private Sub Dgv2_HeapCellValueNeeded(sender As Object, e As DataGridViewCellValueEventArgs)
        If _heapBlocks Is Nothing Then Return
        If e.RowIndex < 0 OrElse e.RowIndex >= _heapBlocks.Count Then Return
        Dim b = _heapBlocks(e.RowIndex)
        Select Case e.ColumnIndex
            Case 0
                Dim s As String = Nothing
                If Not _heapIdStringCache.TryGetValue(b.HeapId, s) Then
                    s = $"0x{b.HeapId:X}"
                    _heapIdStringCache(b.HeapId) = s
                End If
                e.Value = s
            Case 1
                e.Value = $"0x{b.Address:X}"
            Case 2
                e.Value = b.BlockSize.ToString()
            Case 3
                e.Value = b.FlagsText
            Case 4
                e.Value = b.ProtectionText
        End Select
    End Sub

    ' Highlight RWX heap blocks — classic shellcode / beacon staging shape.
    ' Same red-bold treatment ModuleIntegrity uses for tampered rows so the
    ' analyst pattern-matches the visual weight across views.
    Private Sub Dgv2_HeapCellFormatting(sender As Object, e As DataGridViewCellFormattingEventArgs)
        If _heapBlocks Is Nothing Then Return
        If e.RowIndex < 0 OrElse e.RowIndex >= _heapBlocks.Count Then Return
        Dim b = _heapBlocks(e.RowIndex)
        If b.IsExecutable AndAlso b.IsWritable Then
            e.CellStyle.ForeColor = Drawing.Color.Firebrick
            If _heapExecuteFont Is Nothing Then
                _heapExecuteFont = New Drawing.Font(Dgv2.Font, Drawing.FontStyle.Bold)
            End If
            e.CellStyle.Font = _heapExecuteFont
        ElseIf b.IsExecutable Then
            e.CellStyle.ForeColor = Drawing.Color.DarkOrange
        End If
    End Sub

    Private Sub LeaveAnyVirtualMode()
        If Dgv2.VirtualMode Then
            RemoveHandler Dgv2.CellValueNeeded, AddressOf Dgv2_HeapCellValueNeeded
            RemoveHandler Dgv2.CellFormatting, AddressOf Dgv2_HeapCellFormatting
            RemoveHandler Dgv2.CellValueNeeded, AddressOf Dgv2_IntegrityCellValueNeeded
            RemoveHandler Dgv2.CellFormatting, AddressOf Dgv2_IntegrityCellFormatting
            Dgv2.VirtualMode = False
            Dgv2.RowCount = 0
        End If
        _heapBlocks = Nothing
        _heapSummaries = Nothing
        _heapIdStringCache.Clear()
        ' _integrityResults intentionally kept — context-menu handlers still
        ' look up ModulePath by name after the user drills into a row.
    End Sub

    Private Sub Dgv2_IntegrityCellValueNeeded(sender As Object, e As DataGridViewCellValueEventArgs)
        If _integrityResults Is Nothing Then Return
        If e.RowIndex < 0 OrElse e.RowIndex >= _integrityResults.Count Then Return
        Dim m = _integrityResults(e.RowIndex)
        Select Case e.ColumnIndex
            Case 0 : e.Value = m.ModuleName
            Case 1 : e.Value = m.BaseAddress
            Case 2
                e.Value = If(m.IsTampered, "TAMPERED",
                             If(m.LoaderPatchedBytes > 0, "Loader-Patched", "Clean"))
            Case 3 : e.Value = If(m.BytesChecked > 0, m.BytesChecked.ToString(), "—")
            Case 4 : e.Value = If(m.BytesMismatch > 0, m.BytesMismatch.ToString(), "0")
            Case 5 : e.Value = If(m.LoaderPatchedBytes > 0, m.LoaderPatchedBytes.ToString(), "0")
            Case 6 : e.Value = m.Note
        End Select
    End Sub

    Private Sub Dgv2_IntegrityCellFormatting(sender As Object, e As DataGridViewCellFormattingEventArgs)
        If _integrityResults Is Nothing Then Return
        If e.RowIndex < 0 OrElse e.RowIndex >= _integrityResults.Count Then Return
        Dim m = _integrityResults(e.RowIndex)
        If m.IsTampered Then
            e.CellStyle.ForeColor = Drawing.Color.Firebrick
            If _integrityBoldFont Is Nothing Then
                _integrityBoldFont = New Drawing.Font(Dgv2.Font, Drawing.FontStyle.Bold)
            End If
            e.CellStyle.Font = _integrityBoldFont
        ElseIf m.LoaderPatchedBytes > 0 Then
            e.CellStyle.ForeColor = Drawing.Color.DimGray
        End If
    End Sub

    ' =========================================================================
    ' Module integrity check view (#13)
    ' =========================================================================
    Public Async Function ViewModuleIntegrity(pid As Integer) As Task
        If Not VerifyProcExists(pid) Then Return

        Me.Text = $"Module Integrity — PID {pid}  [checking...]"
        Me.CurrentProcessId = pid
        ' A ModuleIntegrity→ModuleIntegrity re-entry doesn't fire the leave hook
        ' (the setter only reacts to a mode change), so reset explicitly.
        LeaveAnyVirtualMode()
        Me.CurrentViewMode = "ModuleIntegrity"

        Me.Dgv2.Columns.Clear()
        Me.Dgv2.Rows.Clear()
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colModule", .HeaderText = "Module", .Width = 160})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colBase", .HeaderText = "Base", .Width = 140})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colStatus", .HeaderText = "Status", .Width = 110})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colChecked", .HeaderText = "Bytes Checked", .Width = 120})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colMismatch", .HeaderText = "Mismatches", .Width = 100})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colLoader", .HeaderText = "Loader-Patched", .Width = 110})
        Me.Dgv2.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colNote", .HeaderText = "Note", .Width = 320})

        Dim cts As New Threading.CancellationTokenSource()
        Dim onClosing As FormClosingEventHandler = Sub(s, e) cts.Cancel()
        AddHandler Me.FormClosing, onClosing

        Me.Cursor = Cursors.WaitCursor
        Try
            Dim token = cts.Token
            Dim results = Await Task.Run(
                Function() HandleEnumerator.CheckModuleIntegrity(pid, _log, token))

            If Me.IsDisposed OrElse token.IsCancellationRequested Then Return

            ' Store the sorted list — context-menu handlers look up by
            ' ModuleName so order doesn't matter for them.
            _integrityResults = results.
                OrderByDescending(Function(r) r.IsTampered).
                ThenByDescending(Function(r) r.LoaderPatchedBytes > 0).
                ThenBy(Function(r) r.ModuleName).
                ToList()

            AddHandler Me.Dgv2.CellValueNeeded, AddressOf Dgv2_IntegrityCellValueNeeded
            AddHandler Me.Dgv2.CellFormatting, AddressOf Dgv2_IntegrityCellFormatting
            Me.Dgv2.VirtualMode = True
            Me.Dgv2.RowCount = _integrityResults.Count

            Dim tampered = _integrityResults.Where(Function(r) r.IsTampered).Count()
            Me.Text = $"Module Integrity — PID {pid}  |  {tampered} tampered / {_integrityResults.Count} modules"
        Catch ex As Exception
            AppUtils.Log("ModIntegrity", $"error: {ex.Message}")
            If Not Me.IsDisposed Then
                Me.Text = $"Module Integrity — PID {pid}  |  scan failed (see log)"
            End If
        Finally
            RemoveHandler Me.FormClosing, onClosing
            cts.Dispose()
            If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
        End Try
    End Function

    ' =========================================================================
    ' "Process ▾" dropdown handlers — mirror the MainAppForm context menu
    ' items but operate on the currently loaded process (CurrentProcessId).
    ' =========================================================================

    Private Function GetCurrentProcName() As String
        If CurrentProcessId <= 0 Then Return "Unknown"
        Try
            Using proc = Process.GetProcessById(CurrentProcessId)
                Return proc.ProcessName
            End Using
        Catch
            Return "Unknown"
        End Try
    End Function

    ' =========================================================================
    ' Handle view handlers
    ' =========================================================================
    Private Sub HandleMenu_OpenInExplorer(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim name = If(Dgv2.CurrentRow.Cells(3)?.Value?.ToString(), "")
        If String.IsNullOrWhiteSpace(name) Then Return
        Try
            Process.Start(New ProcessStartInfo("explorer.exe", $"/select,""{name}""") With {.UseShellExecute = True})
        Catch ex As Exception
            AppUtils.Log("Display", $"Open in Explorer failed: {ex.Message}")
        End Try
    End Sub

    Private Sub HandleMenu_ViewPeInfo(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim name = If(Dgv2.CurrentRow.Cells(3)?.Value?.ToString(), "")
        If String.IsNullOrWhiteSpace(name) OrElse Not IO.File.Exists(name) Then
            AppUtils.Log("Display", $"File not found: {name}")
            Return
        End If
        ViewPeInfo(name).FireAndForget()
    End Sub

    ' =========================================================================
    ' MemRegion view handlers
    ' =========================================================================

    ' Recolors any row where Type == "PRV" AND Protection contains "EXECUTE" in
    ' Firebrick + bold — matching the style Scan for Hooks uses for hooked
    ' entries.  MEM_PRIVATE with executable protection is the canonical
    ' fingerprint of a manually mapped image (reflective loader, packed
    ' stage, shellcode allocation); every legitimately loaded module is
    ' MEM_IMAGE.  Not a definitive verdict — JITs (CLR, V8, Java) also
    ' produce private RX pages — but a strong first-pass filter for
    ' anomalous executable memory.
    Private Sub MemRegMenu_HighlightAnomalousRx(sender As Object, e As EventArgs)
        Dim flagged As Integer = 0
        Dim boldFont As New Drawing.Font(Dgv2.Font, Drawing.FontStyle.Bold)

        ' Use the shared engine's module-coverage view so "anomalous"
        ' means "PRV + EXECUTE AND not backed by any loaded module".
        ' The prior version trusted only the PRV token, which sometimes
        ' lit up on regions that are actually image-backed views (rare
        ' but possible for section-mapped code).  If the engine can't
        ' open the process we fall back to the token-only heuristic so
        ' the button still works at reduced fidelity.
        Dim backedBases As New HashSet(Of ULong)()
        Dim engineOk As Boolean = False
        Try
            Dim regions = SuspiciousMemoryEngine.EnumerateExecRegions(CurrentProcessId, headReadBytes:=64)
            For Each rg In regions
                If rg.IsBackedByModule Then backedBases.Add(rg.BaseAddress)
            Next
            engineOk = True
        Catch
        End Try

        For Each row As DataGridViewRow In Dgv2.Rows
            Dim tType As String = If(row.Cells("colType").Value?.ToString(), "")
            Dim tProt As String = If(row.Cells("colProt").Value?.ToString(), "")
            If tType <> "PRV" OrElse Not tProt.Contains("EXECUTE") Then Continue For

            If engineOk Then
                Dim baseText = If(row.Cells("colBase").Value?.ToString(), "").Trim().TrimStart("0"c).TrimStart("x"c, "X"c)
                Dim baseAddr As ULong
                If ULong.TryParse(baseText, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, baseAddr) Then
                    ' Backed regions can't be anomalous even if the
                    ' PRV token disagrees — skip.
                    If backedBases.Contains(baseAddr) Then Continue For
                End If
            End If

            row.DefaultCellStyle.ForeColor = Drawing.Color.Firebrick
            row.DefaultCellStyle.Font = boldFont
            flagged += 1
        Next
        AppUtils.Log("Memory",
            $"Flagged {flagged} MEM_PRIVATE region(s) with executable protection — " &
            "the canonical manual-map / reflective-loader signature. " &
            "JIT allocations (CLR, V8, Java) can look similar; check the region data.")
    End Sub

    Private Function GetMemRegionBase() As String
        If Dgv2.CurrentRow Is Nothing Then Return ""
        Return If(Dgv2.CurrentRow.Cells("colBase").Value?.ToString(), "")
    End Function

    Private Function GetMemRegionSizeBytes() As Long
        If Dgv2.CurrentRow Is Nothing Then Return 0
        Dim sizeStr = If(Dgv2.CurrentRow.Cells("colSize").Value?.ToString(), "")
        ' Format is "0x1000 (4 KB)" — take the hex part before the space
        Dim hexPart = sizeStr.Split(" "c)(0).TrimStart("0"c).TrimStart("x"c, "X"c)
        Dim v As Long = 0
        Long.TryParse(hexPart, Globalization.NumberStyles.HexNumber, Nothing, v)
        Return v
    End Function

    Private Sub MemRegMenu_SetProtection(newProtect As UInteger)
        Dim baseHex = GetMemRegionBase()
        Dim sizeBytes = GetMemRegionSizeBytes()
        If String.IsNullOrEmpty(baseHex) OrElse sizeBytes = 0 Then Return
        Dim err = XExeAndXDll.ChangeMemoryProtection(CurrentProcessId, baseHex, sizeBytes, newProtect)
        If String.IsNullOrEmpty(err) Then
            AppUtils.Log("MemProtect", $"Changed protection of {baseHex} (0x{sizeBytes:X} bytes) to 0x{newProtect:X}")
            MemRegionsToDgv3(CurrentProcessId).FireAndForget()
        Else
            AppUtils.Log("MemProtect", $"ChangeMemoryProtection failed: {err}")
            MessageBox.Show(err, "Protection Change Failed", MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End If
    End Sub

    Private Sub MemRegMenu_DumpToFile(sender As Object, e As EventArgs)
        Dim baseHex = GetMemRegionBase()
        Dim sizeBytes = GetMemRegionSizeBytes()
        If String.IsNullOrEmpty(baseHex) OrElse sizeBytes = 0 Then Return

        Using sfd As New SaveFileDialog()
            sfd.Title = "Dump Memory Region"
            sfd.Filter = "Binary Files (*.bin)|*.bin|All Files (*.*)|*.*"
            sfd.FileName = $"region_{baseHex.TrimStart("0"c, "x"c, "X"c)}.bin"
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return
            Dim savePath = sfd.FileName

            Me.Cursor = Cursors.WaitCursor
            Dim pid = CurrentProcessId
            Task.Run(Function() XExeAndXDll.ReadMemoryRegion(pid, baseHex, sizeBytes)) _
                .ContinueWith(Sub(t)
                                  Me.Cursor = Cursors.Default
                                  If t.Exception IsNot Nothing Then
                                      AppUtils.Log("MemDump", $"DumpToFile error: {t.Exception.InnerException?.Message}")
                                      Return
                                  End If
                                  Dim result = t.Result
                                  If result.Data Is Nothing Then
                                      AppUtils.Log("MemDump", $"failed: {result.ErrorMessage}")
                                      MessageBox.Show(result.ErrorMessage, "Dump Failed", MessageBoxButtons.OK, MessageBoxIcon.Warning)
                                      Return
                                  End If
                                  IO.File.WriteAllBytes(savePath, result.Data)
                                  AppUtils.Log("MemDump", $"Dumped {result.Data.Length:N0} bytes from {baseHex} to {savePath}")
                              End Sub, TaskScheduler.FromCurrentSynchronizationContext())
        End Using
    End Sub

    Private Async Sub MemRegMenu_Disassemble(sender As Object, e As EventArgs)
        Dim baseHex = GetMemRegionBase()
        Dim sizeBytes = GetMemRegionSizeBytes()
        If String.IsNullOrEmpty(baseHex) OrElse sizeBytes = 0 Then Return

        Me.Cursor = Cursors.WaitCursor
        Dim pid = CurrentProcessId
        Dim instrs As List(Of PeInspector.DisassembledInstruction) = Nothing

        Try
            Await Task.Run(Sub()
                               Dim result = XExeAndXDll.ReadMemoryRegion(pid, baseHex, sizeBytes)
                               If result.Data Is Nothing Then Throw New Exception(result.ErrorMessage)

                               Dim va As Long = 0
                               Long.TryParse(baseHex.TrimStart("0"c).TrimStart("x"c, "X"c),
                                             Globalization.NumberStyles.HexNumber, Nothing, va)

                               instrs = PeInspector.DisassembleBytes(
                                   result.Data, CULng(va), 64, 0, -1, _log)

                               If instrs Is Nothing OrElse instrs.Count = 0 Then
                                   Throw New Exception("No instructions decoded.")
                               End If
                           End Sub)
        Catch ex As Exception
            AppUtils.Log("Disassemble", $"MemRegion disassemble: {ex.Message}")
            Return
        Finally
            Me.Cursor = Cursors.Default
        End Try

        ShowDisassemblyForm(instrs, $"Memory Region @ {baseHex}", Nothing)
    End Sub

    ' =========================================================================
    ' Windows view handlers
    ' =========================================================================
    Private Sub WindowsMenu_ToggleVisible(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim hwnd = If(Dgv2.CurrentRow.Cells("colHwnd").Value?.ToString(), "")
        Dim isVisible = If(Dgv2.CurrentRow.Cells("colVisible").Value?.ToString(), "") = "Yes"
        Dim err = HandleEnumerator.SetWindowVisibility(hwnd, Not isVisible)
        If String.IsNullOrEmpty(err) Then
            AppUtils.Log("Windows", $"{If(isVisible, "Hidden", "Shown")} window {hwnd}")
            ViewWindowList(CurrentProcessId).FireAndForget()
        Else
            AppUtils.Log("Windows", $"SetWindowVisibility failed: {err}")
        End If
    End Sub

    Private Sub WindowsMenu_BringToFront(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim hwnd = If(Dgv2.CurrentRow.Cells("colHwnd").Value?.ToString(), "")
        HandleEnumerator.BringWindowToFront(hwnd)
        AppUtils.Log("Windows", $"Brought window {hwnd} to front")
    End Sub

    Private Sub WindowsMenu_RenameTitle(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim hwnd = If(Dgv2.CurrentRow.Cells("colHwnd").Value?.ToString(), "")
        Dim oldTitle = If(Dgv2.CurrentRow.Cells("colTitle").Value?.ToString(), "")

        Dim newTitle = Microsoft.VisualBasic.Interaction.InputBox(
            "New window title (blank to clear):",
            $"Rename Window {hwnd}",
            oldTitle)
        ' InputBox returns "" for both Cancel and an explicitly cleared field.
        ' Treat the two the same: bail unless the value actually changed.
        If newTitle = oldTitle Then Return

        Dim err = HandleEnumerator.SetWindowTitle(hwnd, newTitle)
        If String.IsNullOrEmpty(err) Then
            AppUtils.Log("Windows", $"Renamed window {hwnd}: ""{oldTitle}"" → ""{newTitle}""")
            ViewWindowList(CurrentProcessId).FireAndForget()
        Else
            AppUtils.Log("Windows", $"Rename window {hwnd} failed: {err}")
            MessageBox.Show(err, "Rename Window Failed", MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End If
    End Sub

    Private Sub WindowsMenu_SendClose(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim hwnd = If(Dgv2.CurrentRow.Cells("colHwnd").Value?.ToString(), "")
        Dim title = If(Dgv2.CurrentRow.Cells("colTitle").Value?.ToString(), "")
        Dim confirm = MessageBox.Show(
            $"Send WM_CLOSE to window {hwnd}{If(String.IsNullOrEmpty(title), "", $" (""{title}"")")}?",
            "Confirm WM_CLOSE", MessageBoxButtons.YesNo, MessageBoxIcon.Warning)
        If confirm <> DialogResult.Yes Then Return
        Dim err = HandleEnumerator.SendWindowClose(hwnd)
        If String.IsNullOrEmpty(err) Then
            AppUtils.Log("Windows", $"WM_CLOSE sent to {hwnd}")
            ViewWindowList(CurrentProcessId).FireAndForget()
        Else
            AppUtils.Log("Windows", $"SendWindowClose failed: {err}")
            MessageBox.Show(err, "Send WM_CLOSE Failed", MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End If
    End Sub

    Private Async Sub WindowsMenu_Screenshot(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim hwnd = If(Dgv2.CurrentRow.Cells("colHwnd").Value?.ToString(), "")
        Dim title = If(Dgv2.CurrentRow.Cells("colTitle").Value?.ToString(), "")

        Me.Cursor = Cursors.WaitCursor
        Dim result = Await Task.Run(Function() HandleEnumerator.CaptureWindow(hwnd))
        Me.Cursor = Cursors.Default

        If result.Image Is Nothing Then
            AppUtils.Log("Screenshot", $"failed: {result.ErrorMessage}")
            MessageBox.Show(result.ErrorMessage, "Screenshot Failed", MessageBoxButtons.OK, MessageBoxIcon.Warning)
            Return
        End If

        Dim bmp = result.Image
        Dim dpiScale As Single = Me.DeviceDpi / 96.0!
        Dim maxW = SystemInformation.WorkingArea.Width - CInt(120 * dpiScale)
        Dim maxH = SystemInformation.WorkingArea.Height - CInt(120 * dpiScale)
        Dim dlgW = Math.Max(CInt(400 * dpiScale), Math.Min(bmp.Width + CInt(40 * dpiScale), maxW))
        Dim dlgH = Math.Max(CInt(300 * dpiScale), Math.Min(bmp.Height + CInt(80 * dpiScale), maxH))

        Dim dlg As New Form() With {
            .Text = $"Screenshot — {If(String.IsNullOrEmpty(title), hwnd, title)} ({bmp.Width}×{bmp.Height})",
            .Size = New Drawing.Size(dlgW, dlgH),
            .MinimumSize = New Drawing.Size(CInt(300 * dpiScale), CInt(200 * dpiScale)),
            .StartPosition = FormStartPosition.CenterParent,
            .FormBorderStyle = FormBorderStyle.Sizable,
            .MaximizeBox = True,
            .MinimizeBox = False
        }

        Dim tbl As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 1,
            .RowCount = 2,
            .Padding = New Padding(8)
        }
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        dlg.Controls.Add(tbl)

        Dim pic As New PictureBox() With {
            .Dock = DockStyle.Fill,
            .Image = bmp,
            .SizeMode = PictureBoxSizeMode.Zoom,
            .BackColor = Drawing.Color.Black,
            .Margin = New Padding(0, 0, 0, 6)
        }
        tbl.Controls.Add(pic, 0, 0)

        Dim btnBar As New FlowLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .FlowDirection = FlowDirection.RightToLeft,
            .AutoSize = True,
            .Margin = New Padding(0)
        }
        Dim btnClose As New Button() With {.Text = "Close", .Width = CInt(88 * dpiScale), .Height = CInt(28 * dpiScale), .DialogResult = DialogResult.Cancel}
        Dim btnCopy As New Button() With {.Text = "Copy", .Width = CInt(88 * dpiScale), .Height = CInt(28 * dpiScale)}
        Dim btnSave As New Button() With {.Text = "Save As...", .Width = CInt(88 * dpiScale), .Height = CInt(28 * dpiScale)}
        btnBar.Controls.AddRange({btnClose, btnCopy, btnSave})
        tbl.Controls.Add(btnBar, 0, 1)
        dlg.CancelButton = btnClose

        AddHandler btnCopy.Click, Sub(s As Object, ce As EventArgs)
                                      Clipboard.SetImage(bmp)
                                      AppUtils.Log("Screenshot", $"of {hwnd} copied to clipboard")
                                  End Sub

        AddHandler btnSave.Click, Sub(s As Object, se As EventArgs)
                                      Using sfd As New SaveFileDialog()
                                          sfd.Title = "Save Screenshot"
                                          sfd.Filter = "PNG Image (*.png)|*.png|JPEG Image (*.jpg)|*.jpg|Bitmap (*.bmp)|*.bmp"
                                          sfd.FileName = $"screenshot_{hwnd.TrimStart("0"c, "x"c, "X"c)}.png"
                                          If sfd.ShowDialog(dlg) = DialogResult.OK Then
                                              Dim fmt = If(sfd.FileName.EndsWith(".jpg", StringComparison.OrdinalIgnoreCase),
                                                           Drawing.Imaging.ImageFormat.Jpeg,
                                                           If(sfd.FileName.EndsWith(".bmp", StringComparison.OrdinalIgnoreCase),
                                                              Drawing.Imaging.ImageFormat.Bmp,
                                                              Drawing.Imaging.ImageFormat.Png))
                                              bmp.Save(sfd.FileName, fmt)
                                              AppUtils.Log("Screenshot", $"saved to {sfd.FileName}")
                                          End If
                                      End Using
                                  End Sub

        AddHandler dlg.FormClosed, Sub(s As Object, fe As FormClosedEventArgs) bmp.Dispose()

        dlg.ShowDialog(Me)
    End Sub

    ' =========================================================================
    ' Network view handlers
    ' =========================================================================
    Private Sub NetworkMenu_CopyRemoteIp(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim ip = If(Dgv2.CurrentRow.Cells("colRemoteAddr").Value?.ToString(), "")
        If Not String.IsNullOrEmpty(ip) Then Clipboard.SetText(ip)
    End Sub

    Private Sub NetworkMenu_BlockFirewall(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim ip = If(Dgv2.CurrentRow.Cells("colRemoteAddr").Value?.ToString(), "")
        If String.IsNullOrWhiteSpace(ip) Then Return

        Dim confirm = MessageBox.Show(
            $"Add a Windows Firewall outbound block rule for {ip}?",
            "Block with Firewall", MessageBoxButtons.YesNo, MessageBoxIcon.Question)
        If confirm <> DialogResult.Yes Then Return

        Dim ruleName = $"ProcAnalyzer_Block_{ip}_{DateTime.Now:yyyyMMdd_HHmmss}"
        Dim args = $"advfirewall firewall add rule name=""{ruleName}"" dir=out action=block remoteip={ip}"
        Try
            Dim psi As New ProcessStartInfo("netsh.exe", args) With {
                .UseShellExecute = True,
                .Verb = "runas",
                .WindowStyle = ProcessWindowStyle.Hidden,
                .CreateNoWindow = True
            }
            Dim proc = Process.Start(psi)
            proc?.WaitForExit(5000)
            AppUtils.Log("Firewall", $"rule added: block outbound to {ip}  (rule: {ruleName})")
        Catch ex As Exception
            AppUtils.Log("Firewall", $"block failed: {ex.Message}")
            MessageBox.Show($"Failed to add firewall rule: {ex.Message}",
                            "Firewall Block Failed", MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End Try
    End Sub

    ' =========================================================================
    ' Windows view — Decode Style Flags
    ' =========================================================================
    Private Sub WindowsMenu_DecodeStyle(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim hwnd = If(Dgv2.CurrentRow.Cells("colHwnd").Value?.ToString(), "")
        Dim styleStr = If(Dgv2.CurrentRow.Cells("colStyle").Value?.ToString(), "0x0")
        Dim exStyleStr = If(Dgv2.CurrentRow.Cells("colExStyle").Value?.ToString(), "0x0")

        Dim styleMask As Long = 0
        Dim exStyleMask As Long = 0
        Long.TryParse(styleStr.TrimStart("0"c).TrimStart("x"c, "X"c), Globalization.NumberStyles.HexNumber, Nothing, styleMask)
        Long.TryParse(exStyleStr.TrimStart("0"c).TrimStart("x"c, "X"c), Globalization.NumberStyles.HexNumber, Nothing, exStyleMask)

        Dim groups = WinApiFlags.GetAllGroups()
        Dim wsGroup = groups.FirstOrDefault(Function(g) g.Name.StartsWith("Window Styles"))
        Dim wsExGroup = groups.FirstOrDefault(Function(g) g.Name.StartsWith("Extended Window Styles"))

        Dim sb As New Text.StringBuilder()
        sb.AppendLine($"HWND    : {hwnd}")
        sb.AppendLine($"Style   : {styleStr}")
        sb.AppendLine($"ExStyle : {exStyleStr}")
        sb.AppendLine()
        sb.AppendLine("─── Style (WS_*) ───")
        If wsGroup IsNot Nothing Then
            Dim any = False
            For Each entry In wsGroup.Entries
                If entry.Value > 0 AndAlso (styleMask And entry.Value) = entry.Value Then
                    sb.AppendLine($"  {entry.Label}")
                    any = True
                End If
            Next
            If Not any Then sb.AppendLine("  (none)")
        End If
        sb.AppendLine()
        sb.AppendLine("─── Extended Style (WS_EX_*) ───")
        If wsExGroup IsNot Nothing Then
            Dim any = False
            For Each entry In wsExGroup.Entries
                If entry.Value > 0 AndAlso (exStyleMask And entry.Value) = entry.Value Then
                    sb.AppendLine($"  {entry.Label}")
                    any = True
                End If
            Next
            If Not any Then sb.AppendLine("  (none)")
        End If

        ShowValuePreviewPopup($"Window Styles — {hwnd}", sb.ToString())
    End Sub

    ' =========================================================================
    ' HookScan view — Disassemble at VA
    ' =========================================================================
    Private Async Sub HookScanMenu_Disassemble(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim modName = If(Dgv2.CurrentRow.Cells("colModule").Value?.ToString(), "")
        Dim funcName = If(Dgv2.CurrentRow.Cells("colFunction").Value?.ToString(), "")
        Dim vaStr = If(Dgv2.CurrentRow.Cells("colVA").Value?.ToString(), "")

        Dim va As Long = 0
        If Not Long.TryParse(vaStr.TrimStart("0"c).TrimStart("x"c, "X"c),
                             Globalization.NumberStyles.HexNumber, Nothing, va) Then
            AppUtils.Log("HookScan", $"Could not parse VA: {vaStr}")
            Return
        End If

        Me.Cursor = Cursors.WaitCursor
        Dim pid = CurrentProcessId
        Dim instrs As List(Of PeInspector.DisassembledInstruction) = Nothing
        Dim graph As PeInspector.ModuleCallGraph = Nothing
        Dim liveUsed As Boolean = False

        Try
            Await Task.Run(Sub()
                               Dim mods = ProcessModuleSnapshot.Enumerate(pid)
                               Dim m = mods.FirstOrDefault(Function(x) x.Name.Equals(modName, StringComparison.OrdinalIgnoreCase))
                               If m Is Nothing Then Throw New Exception($"Module '{modName}' not found in PID {pid}")

                               Dim modBase As Long = m.BaseAddress.ToInt64()

                               Dim rva = CULng(va - modBase)
                               Dim pe = GetOrParsePe(m.FullPath)
                               If pe Is Nothing OrElse Not pe.IsValidPe Then Throw New Exception($"Could not parse PE: {m.FullPath}")

                               ' The call graph is built from the on-disk image — it describes
                               ' the pristine function body, which is still the useful reference
                               ' for "what does this export normally call".
                               graph = PeInspector.BuildModuleCallGraph(pe, _log, startRva:=rva,
                                   maxPerFunctionInstructions:=-1, maxNodes:=-1, scanTextForSeeds:=False)

                               ' Disassemble the LIVE bytes at the VA, not the on-disk image.
                               ' An inline hook (e.g. the MOVABS-JMP the hook scan flags) only
                               ' exists in process memory; the file on disk still holds the clean
                               ' syscall stub, so reading from disk would hide the very patch the
                               ' user clicked in to see. We snapshot a short window at the VA and
                               ' decode it linearly — stopAtFunctionBoundary stops the sweep at the
                               ' hook's terminal jmp (or the clean stub's ret), so the patch shows
                               ' clearly without trailing garbage.
                               Const LiveReadLen As UInteger = 128UI
                               Dim liveBytes = HandleEnumerator.ReadModuleImage(CUInt(pid), CULng(va), LiveReadLen)
                               If liveBytes IsNot Nothing AndAlso liveBytes.Length > 0 Then
                                   Dim bitness As Integer = If(pe.IsPe32Plus, 64, 32)
                                   Dim body = PeInspector.DisassembleBytes(
                                       code:=liveBytes,
                                       startRva:=rva,
                                       bitness:=bitness,
                                       fileOffset:=0,
                                       maxInstructions:=-1,
                                       debugAction:=_log,
                                       pe:=pe,
                                       stopAtFunctionBoundary:=True,
                                       currentSection:=Nothing)
                                   If body IsNot Nothing AndAlso body.Count > 0 Then
                                       instrs = New List(Of PeInspector.DisassembledInstruction)()
                                       instrs.Add(PeInspector.CreateDisassemblySeparator(
                                           "---- live process memory (reflects inline hooks) ----"))
                                       instrs.AddRange(body)
                                       liveUsed = True
                                   End If
                               End If

                               ' Fall back to the on-disk image only if live memory was unreadable
                               ' (e.g. process exited, or insufficient rights to open it for read).
                               If Not liveUsed Then
                                   instrs = PeInspector.DisassembleFunctionAtRva(pe, rva, -1, _log, True)
                               End If

                               If instrs Is Nothing OrElse instrs.Count = 0 Then Throw New Exception("No instructions disassembled.")
                           End Sub)
        Catch ex As Exception
            AppUtils.Log("HookScan", $"disassemble: {ex.Message}")
            Return
        Finally
            Me.Cursor = Cursors.Default
        End Try

        Dim srcTag As String = If(liveUsed, " (live memory)", " (on-disk — live read failed)")
        ShowDisassemblyForm(instrs, $"{modName}!{funcName} @ {vaStr}{srcTag}", graph)
    End Sub

    ' =========================================================================
    ' ModuleIntegrity view — View PE Info / Show Tampered Bytes
    ' =========================================================================
    Private Sub ModuleIntMenu_ViewPeInfo(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing OrElse _integrityResults Is Nothing Then Return
        Dim modName = If(Dgv2.CurrentRow.Cells("colModule").Value?.ToString(), "")
        Dim res = _integrityResults.FirstOrDefault(Function(r) r.ModuleName = modName)
        If res Is Nothing OrElse Not IO.File.Exists(res.ModulePath) Then
            AppUtils.Log("Modules", $"Module file not found for '{modName}'")
            Return
        End If
        ViewPeInfo(res.ModulePath).FireAndForget()
    End Sub

    Private Sub ModuleIntMenu_ShowTamperedBytes(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing OrElse _integrityResults Is Nothing Then Return
        Dim modName = If(Dgv2.CurrentRow.Cells("colModule").Value?.ToString(), "")
        Dim res = _integrityResults.FirstOrDefault(Function(r) r.ModuleName = modName)
        If res Is Nothing Then Return

        Me.Cursor = Cursors.WaitCursor
        Dim pid = CurrentProcessId
        Task.Run(Function() HandleEnumerator.GetModuleTamperedDiff(pid, res.ModulePath, res.BaseAddress)) _
            .ContinueWith(Sub(t)
                              Me.Cursor = Cursors.Default
                              If t.Exception IsNot Nothing Then
                                  AppUtils.Log("ModDiff", $"GetModuleTamperedDiff error: {t.Exception.InnerException?.Message}")
                                  Return
                              End If
                              Dim diff = t.Result
                              If Not diff.Success Then
                                  AppUtils.Log("ModDiff", $"{diff.ErrorMessage}")
                                  Return
                              End If
                              Dim sb As New Text.StringBuilder()
                              sb.AppendLine($"Module  : {diff.ModuleName}")
                              sb.AppendLine($"Section : {diff.SectionName}")
                              sb.AppendLine($"Checked : {diff.TotalChecked:N0} bytes  |  Mismatches: {diff.TotalDiffs}")
                              If diff.TotalDiffs = 0 Then
                                  sb.AppendLine("(no differences found on re-scan)")
                              Else
                                  sb.AppendLine()
                                  ' Group consecutive offsets into runs for readability
                                  Dim runs As New List(Of List(Of HandleEnumerator.ByteDiff))
                                  Dim curRun As List(Of HandleEnumerator.ByteDiff) = Nothing
                                  For Each d In diff.Diffs
                                      If curRun Is Nothing OrElse d.Offset <> curRun(curRun.Count - 1).Offset + 1 Then
                                          curRun = New List(Of HandleEnumerator.ByteDiff)
                                          runs.Add(curRun)
                                      End If
                                      curRun.Add(d)
                                  Next
                                  sb.AppendLine($"  {"Offset",-12}  {"Disk",-24}  Live")
                                  sb.AppendLine($"  {"──────────────────────────────────────────────────────"}")
                                  For Each run In runs
                                      If run.Count = 1 Then
                                          Dim d = run(0)
                                          sb.AppendLine($"  0x{d.Offset:X8}    {d.DiskByte:X2}                        {d.LiveByte:X2}")
                                      Else
                                          Dim diskHex = String.Join(" ", run.Select(Function(d) d.DiskByte.ToString("X2")))
                                          Dim liveHex = String.Join(" ", run.Select(Function(d) d.LiveByte.ToString("X2")))
                                          sb.AppendLine($"  0x{run(0).Offset:X8}    [{diskHex}]")
                                          sb.AppendLine($"  {"",-12}    [{liveHex}]   ({run.Count} bytes)")
                                      End If
                                  Next
                                  If diff.TotalDiffs > diff.Diffs.Count Then
                                      sb.AppendLine()
                                      sb.AppendLine($"  ... and {diff.TotalDiffs - diff.Diffs.Count} more mismatch(es) not shown.")
                                  End If
                              End If
                              ShowValuePreviewPopup($"Tampered Bytes — {diff.ModuleName}", sb.ToString())
                          End Sub, TaskScheduler.FromCurrentSynchronizationContext())
    End Sub

    Private Sub ProcMenu_ViewProcessTree(sender As Object, e As EventArgs)
        If CurrentProcessId <= 0 Then AppUtils.Log("Display", "No process loaded.") : Return
        ProcessActions.ShowProcessTree(CurrentProcessId, Me)
    End Sub

    Private Sub TokenMenu_EnablePrivilege(sender As Object, e As EventArgs)
        TokenAdjustPrivilege(True)
    End Sub

    Private Sub TokenMenu_DisablePrivilege(sender As Object, e As EventArgs)
        TokenAdjustPrivilege(False)
    End Sub

    Private Sub TokenAdjustPrivilege(enable As Boolean)
        Dim row = Dgv2.CurrentRow
        If row Is Nothing Then Return
        Dim privName = If(row.Cells("colField").Value?.ToString(), "").Trim()
        If String.IsNullOrWhiteSpace(privName) Then Return

        Dim err = HandleEnumerator.SetPrivilegeState(CurrentProcessId, privName, enable)
        If String.IsNullOrEmpty(err) Then
            AppUtils.Log("Privilege", $"{If(enable, "Enabled", "Disabled")} privilege '{privName}' on PID {CurrentProcessId}")
            ViewTokenInfo(CurrentProcessId).FireAndForget()
        Else
            AppUtils.Log("Privilege", $"Failed to {If(enable, "enable", "disable")} privilege '{privName}': {err}")
            MessageBox.Show(err, "Privilege Edit Failed", MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End If
    End Sub

    ' =========================================================================
    ' Phase-8 view-specific handlers
    ' =========================================================================

    ' Module view: shows TLS directory callback RVAs (relative to module
    ' base) plus enough classification to answer "is this a real init
    ' hook or a malware hiding-place?" without a second tool.  For each
    ' RVA we resolve:
    '   • The section it lands in (.text = code; .data / other = suspicious)
    '   • The section's execute bit (X = executable, - = data page)
    '   • The live VA in the target process (base + RVA), when the module
    '     is loaded (base column comes from the Dgv2 row)
    '   • The PDB symbol covering the RVA, if a PDB is available (uses
    '     SymbolResolver.LookupSymbolAtRva → "module!Symbol+0x1234")
    ' A non-empty TLS callback list warrants attention regardless, but
    ' the section + symbol tags separate benign init routines from the
    ' packer/loader stubs that plant callbacks in .data with junk names.
    Private Sub ModuleMenu_ShowTlsCallbacks(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim modulePath = If(Dgv2.CurrentRow.Cells(1)?.Value?.ToString(), "")
        Dim baseText = If(Dgv2.CurrentRow.Cells(2)?.Value?.ToString(), "")
        If String.IsNullOrWhiteSpace(modulePath) OrElse Not IO.File.Exists(modulePath) Then
            AppUtils.Log("TLS", "Callbacks: module path unavailable.")
            Return
        End If

        ' Optional live base — used to render the runtime VA when the
        ' module is actually loaded in the currently-selected process.
        ' A missing / unparseable base just leaves the VA column blank.
        Dim baseAddr As ULong = 0UL
        Dim baseClean = baseText.Trim()
        If baseClean.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then baseClean = baseClean.Substring(2)
        ULong.TryParse(baseClean, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, baseAddr)

        Me.Cursor = Cursors.WaitCursor
        Dim pe As PeInspector.PeFileInfo = Nothing
        Try
            pe = PeInspector.ParsePe(modulePath)
        Finally
            Me.Cursor = Cursors.Default
        End Try

        Dim sb As New Text.StringBuilder()
        Dim moduleFileName = IO.Path.GetFileName(modulePath)
        sb.AppendLine($"Module: {modulePath}")
        If baseAddr <> 0UL Then sb.AppendLine($"Live base: 0x{baseAddr:X16}")
        sb.AppendLine()

        If pe Is Nothing OrElse Not pe.IsValidPe Then
            sb.AppendLine("(Not a valid PE — nothing to report.)")
        ElseIf pe.TlsDirectory Is Nothing Then
            sb.AppendLine("(No TLS directory present.)")
        ElseIf pe.TlsDirectory.CallbackRvas Is Nothing OrElse pe.TlsDirectory.CallbackRvas.Count = 0 Then
            sb.AppendLine("(TLS directory present but no callback RVAs listed.)")
        Else
            sb.AppendLine($"TLS callback count: {pe.TlsDirectory.CallbackRvas.Count}")
            sb.AppendLine()

            ' PDB resolution is a one-shot DbgHelp session per RVA under
            ' the hood — cheap for the typical 1-3 callback count.  Cursor
            ' stays a wait cursor while the batch runs so the operator
            ' doesn't queue clicks during a cold PDB download.
            Me.Cursor = Cursors.WaitCursor
            Try
                sb.AppendLine("RVA         Live VA              Section  Prot  Symbol")
                Dim suspiciousCount = 0
                For Each rva In pe.TlsDirectory.CallbackRvas
                    Dim sec = FindSectionForRva(pe.Sections, rva)
                    Dim secName = If(sec IsNot Nothing, sec.Name, "?")
                    Dim isExecutable = sec IsNot Nothing AndAlso (sec.Characteristics And &H20000000UI) <> 0UI
                    Dim prot = If(isExecutable, "X", "-")
                    Dim liveVa = If(baseAddr <> 0UL, $"0x{baseAddr + rva:X16}", "")

                    Dim symText As String = ""
                    Dim symName As String = Nothing
                    Dim disp As ULong = 0UL
                    Try
                        If SymbolResolver.LookupSymbolAtRva(modulePath, rva, symName, disp) AndAlso Not String.IsNullOrEmpty(symName) Then
                            symText = If(disp = 0UL,
                                         $"{moduleFileName}!{symName}",
                                         $"{moduleFileName}!{symName}+0x{disp:X}")
                        End If
                    Catch
                        ' Symbol lookup is best-effort — leave the column blank on failure.
                    End Try

                    sb.AppendLine($"0x{rva:X8}  {liveVa,-20}  {secName,-7}  {prot,-4}  {symText}")

                    ' Suspicious pattern: TLS callback pointing outside a
                    ' typical code section (.text / .textbss / CODE) is
                    ' the classic packer / loader hiding-place — legitimate
                    ' compilers plant their _tls_callback in .text.
                    If sec Is Nothing OrElse Not isExecutable OrElse
                       Not (secName.Equals(".text", StringComparison.OrdinalIgnoreCase) OrElse
                            secName.StartsWith("CODE", StringComparison.OrdinalIgnoreCase) OrElse
                            secName.StartsWith(".textbss", StringComparison.OrdinalIgnoreCase)) Then
                        suspiciousCount += 1
                    End If
                Next
                sb.AppendLine()
                sb.AppendLine("Section legend: .text / CODE = normal init code; .data / .rdata / other")
                sb.AppendLine("                = suspicious (packer / loader stub hiding place).")
                sb.AppendLine("Prot legend:    X = executable page, - = non-executable (definitely")
                sb.AppendLine("                should not be a callback).")
                sb.AppendLine("Symbol column:  blank = PDB not available, callback is an unnamed local")
                sb.AppendLine("                (e.g. compiler-generated __dyn_tls_init), or symbol has")
                sb.AppendLine("                been stripped.  A stripped/unnamed callback in a")
                sb.AppendLine("                Microsoft DLL is normal; in a third-party or unsigned")
                sb.AppendLine("                DLL it's worth looking at the code bytes.")

                If suspiciousCount > 0 Then
                    sb.AppendLine()
                    sb.AppendLine($"⚠ {suspiciousCount} callback(s) live outside a normal code section.")
                    sb.AppendLine("  Compilers plant _tls_callback in .text; a callback in .data / .rdata")
                    sb.AppendLine("  or a non-executable section is a classic packer / loader marker.")
                End If
            Finally
                Me.Cursor = Cursors.Default
            End Try
        End If

        ShowValuePreviewPopup($"TLS Callbacks — {moduleFileName}", sb.ToString())
    End Sub

    ' Linear scan for the SectionHeader whose [VirtualAddress .. +VirtualSize)
    ' range contains `rva`.  Returns Nothing when no section owns the RVA,
    ' which either means the callback list is corrupt or points into
    ' loader-appended (post-image) memory — both worth flagging as suspicious.
    Private Shared Function FindSectionForRva(sections As List(Of PeInspector.SectionHeader), rva As ULong) As PeInspector.SectionHeader
        If sections Is Nothing Then Return Nothing
        For Each s In sections
            Dim startRva As ULong = s.VirtualAddress
            Dim virtualLen As ULong = If(s.VirtualSize <> 0UI, CULng(s.VirtualSize), CULng(s.SizeOfRawData))
            If rva >= startRva AndAlso rva < startRva + virtualLen Then Return s
        Next
        Return Nothing
    End Function

    ' Module view: dumps the module's live image bytes to a temp file
    ' and opens both sides in HexDiffViewerForm.  Highlights inline
    ' hooks and image-relocation drift.  The live read uses
    ' PROCESS_VM_READ; unreadable pages inside the image produce a
    ' shorter live snapshot but the diff still runs against what
    ' landed.
    Private Sub ModuleMenu_DiffLiveVsDisk(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim modulePath = If(Dgv2.CurrentRow.Cells(1)?.Value?.ToString(), "")
        Dim baseText = If(Dgv2.CurrentRow.Cells(2)?.Value?.ToString(), "")
        Dim sizeText = If(Dgv2.CurrentRow.Cells(3)?.Value?.ToString(), "")

        If String.IsNullOrWhiteSpace(modulePath) OrElse Not IO.File.Exists(modulePath) Then
            AppUtils.Log("ModDiff", "Diff Live vs Disk: on-disk module path unavailable.")
            Return
        End If

        Dim baseAddr As ULong = 0UL
        Dim size As UInteger = 0UI
        Dim baseClean = baseText.Trim()
        If baseClean.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then baseClean = baseClean.Substring(2)
        If Not ULong.TryParse(baseClean, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, baseAddr) Then
            AppUtils.Log("ModDiff", $"Diff Live vs Disk: could not parse base address '{baseText}'.")
            Return
        End If
        If Not UInteger.TryParse(sizeText, size) Then
            AppUtils.Log("ModDiff", $"Diff Live vs Disk: could not parse module size '{sizeText}'.")
            Return
        End If
        If CurrentProcessId <= 0 Then Return

        Me.Cursor = Cursors.WaitCursor
        Dim bytes As Byte()
        Try
            bytes = HandleEnumerator.ReadModuleImage(CUInt(CurrentProcessId), baseAddr, size)
        Finally
            Me.Cursor = Cursors.Default
        End Try
        If bytes Is Nothing OrElse bytes.Length = 0 Then
            AppUtils.Log("ModDiff", $"Diff Live vs Disk: could not read module image at 0x{baseAddr:X} for PID {CurrentProcessId}.")
            Return
        End If

        Dim tempPath = IO.Path.Combine(IO.Path.GetTempPath(),
            $"{IO.Path.GetFileNameWithoutExtension(modulePath)}.live.{CurrentProcessId}.{DateTime.Now:HHmmss}.bin")
        Try
            IO.File.WriteAllBytes(tempPath, bytes)
        Catch ex As Exception
            AppUtils.Log("ModDiff", $"Diff Live vs Disk: failed to write temp snapshot: {ex.Message}")
            Return
        End Try

        Dim f As New HexDiffViewerForm() With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Me.Left + 60, Me.Top - 100)
        }
        f.Show()
        f.LoadFiles(modulePath, tempPath)
        AppUtils.Log("ModDiff", $"Diff Live vs Disk: comparing {modulePath} against live snapshot ({bytes.Length:N0} bytes).")
    End Sub

    ' Environment view: dumps every parsed NAME=VALUE pair to the
    ' clipboard.  Uses the cached _environmentEntries snapshot rather
    ' than reading rows out of Dgv2 so a currently-typed grid filter
    ' doesn't silently drop entries from the copy.
    Private Sub EnvironmentMenu_CopyAll(sender As Object, e As EventArgs)
        If _environmentEntries Is Nothing OrElse _environmentEntries.Count = 0 Then
            AppUtils.Log("Environment", "Nothing to copy.")
            Return
        End If
        Dim sb As New Text.StringBuilder()
        For Each entry In _environmentEntries.OrderBy(Function(x) x.Name, StringComparer.OrdinalIgnoreCase)
            sb.Append(entry.Name).Append("="c).AppendLine(entry.Value)
        Next
        Try
            Clipboard.SetText(sb.ToString())
            AppUtils.Log("Environment", $"Copied {_environmentEntries.Count} entries to clipboard.")
        Catch ex As Exception
            AppUtils.Log("Environment", $"Clipboard set failed: {ex.Message}")
        End Try
    End Sub

    ' Authenticode view: runs an online CRL/OCSP revocation check on
    ' the cached ScanResult from the initial offline pass, then
    ' repopulates the grid so the caller sees the new Status + a fresh
    ' "Revocation" note among the findings.
    ' In-flight guard so a second click of the context-menu item (which
    ' rebuilds between opens) can't start a second CRL/OCSP round-trip
    ' before the first one returns. The scanner's RemoveAll(Revocation)
    ' already keeps findings from stacking, but we still don't want two
    ' live network calls fighting over the cached ScanResult.
    Private _revocationCheckInFlight As Boolean = False

    Private Async Sub AuthenticodeMenu_CheckRevocation(sender As Object, e As EventArgs)
        If _authenticodeResult Is Nothing Then
            AppUtils.Log("Revocation", "Check: no Authenticode result loaded.")
            Return
        End If
        If _revocationCheckInFlight Then
            AppUtils.Log("Revocation", "Check already in progress — ignoring second request.")
            Return
        End If

        ' Snapshot the Process cell up front — the earlier version read
        ' it AFTER the (synchronous) network call. Doing it before the
        ' await means the grid rebuild has a stable procName even if the
        ' user drives the Dgv2 elsewhere during the wait.
        Dim procName As String = ""
        For Each row As DataGridViewRow In Dgv2.Rows
            If String.Equals(TryCast(row.Cells(0).Value, String), "Process", StringComparison.Ordinal) Then
                procName = If(row.Cells(1).Value?.ToString(), "")
                Exit For
            End If
        Next

        _revocationCheckInFlight = True
        Me.Cursor = Cursors.WaitCursor
        Try
            ' CRL/OCSP is a live network round-trip and can block for
            ' seconds. Running synchronously on the UI thread used to
            ' freeze the whole app; move it off-thread. The scanner's
            ' internal exception handling converts failures into a
            ' Revocation finding, so Task.Run itself doesn't throw.
            Await Task.Run(
                Sub() MalwareScanner.CheckCertificateRevocationForResult(_authenticodeResult, AddressOf AppUtils.Log))

            If Me.IsDisposed Then Return
            PopulateAuthenticodeGrid(_authenticodeResult, procName)
            AppUtils.DebugLog("Revocation",
                $"complete [{IO.Path.GetFileName(_authenticodeResult.FilePath)}]: status={_authenticodeResult.SignatureStatus}",
                _log)
        Catch ex As Exception
            AppUtils.Log("Revocation", $"check failed: {ex.Message}")
        Finally
            _revocationCheckInFlight = False
            If Not Me.IsDisposed Then Me.Cursor = Cursors.Default
        End Try
    End Sub

    ' MemRegion view: reads the selected region and scans for a user-
    ' entered pattern (hex bytes with optional '??' wildcards, or ASCII
    ' when quoted).  Matches are shown with their absolute VA.
    Private Sub MemRegMenu_ScanRegionForPattern(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing OrElse CurrentProcessId <= 0 Then Return
        Dim baseText = If(Dgv2.CurrentRow.Cells("colBase").Value?.ToString(), "").Trim()
        Dim rawSize = If(Dgv2.CurrentRow.Cells("colSize").Value?.ToString(), "").Trim()
        If baseText.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then baseText = baseText.Substring(2)

        Dim baseAddr As ULong = 0UL
        If Not ULong.TryParse(baseText, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, baseAddr) Then
            AppUtils.Log("MemScan", $"Scan Region: could not parse base '{baseText}'.")
            Return
        End If
        ' colSize is formatted "0x1000 (4 KB)" — GetMemRegionSizeBytes
        ' already parses that exact shape (takes the hex token before
        ' the first space).
        Dim sizeLong = GetMemRegionSizeBytes()
        If sizeLong <= 0L OrElse sizeLong > Integer.MaxValue Then
            AppUtils.Log("MemScan", $"Scan Region: could not parse size '{rawSize}'.")
            Return
        End If
        Dim size As Integer = CInt(sizeLong)

        Dim pattern = Microsoft.VisualBasic.Interaction.InputBox(
            "Pattern to scan for." & vbCrLf & vbCrLf &
            "  • Hex bytes: 48 8B ?? 24  (?? = wildcard)" & vbCrLf &
            "  • ASCII: enclose in double quotes:  ""kernel32""" & vbCrLf &
            "  • UTF-16LE (wide): prefix with L or W:  L""Program""",
            "Scan Region For Pattern", "")
        If String.IsNullOrWhiteSpace(pattern) Then Return

        Dim needle As Byte() = Nothing
        Dim mask As Boolean() = Nothing
        If Not ParseScanPattern(pattern, needle, mask) Then
            AppUtils.Log("MemScan", "Scan Region: pattern parse failed.")
            Return
        End If

        Me.Cursor = Cursors.WaitCursor
        Dim regionBytes = HandleEnumerator.ReadModuleImage(CUInt(CurrentProcessId), baseAddr, CUInt(size))
        Me.Cursor = Cursors.Default
        If regionBytes Is Nothing OrElse regionBytes.Length = 0 Then
            AppUtils.Log("MemScan", $"Scan Region: could not read {size:N0} bytes at 0x{baseAddr:X}.")
            Return
        End If

        Dim matches As New List(Of Integer)
        For i As Integer = 0 To regionBytes.Length - needle.Length
            Dim ok = True
            For j As Integer = 0 To needle.Length - 1
                If mask(j) AndAlso regionBytes(i + j) <> needle(j) Then
                    ok = False
                    Exit For
                End If
            Next
            If ok Then matches.Add(i)
        Next

        Dim sb As New Text.StringBuilder()
        sb.AppendLine($"Region base : 0x{baseAddr:X}")
        sb.AppendLine($"Region size : {regionBytes.Length:N0} bytes")
        sb.AppendLine($"Pattern     : {pattern}")
        sb.AppendLine($"Matches     : {matches.Count}")
        sb.AppendLine()
        For Each off In matches.Take(500)
            sb.AppendLine($"  VA 0x{baseAddr + CULng(off):X}   (offset +0x{off:X})")
        Next
        If matches.Count > 500 Then sb.AppendLine($"  ... and {matches.Count - 500} more.")
        ShowValuePreviewPopup("Scan Region — Matches", sb.ToString())
    End Sub

    Private Function ParseScanPattern(pattern As String, ByRef bytes As Byte(), ByRef mask As Boolean()) As Boolean
        pattern = pattern.Trim()
        ' L"…" / W"…" — UTF-16LE (wide) literal, so a C#/Win32-style
        ' wide string in the target lays down as the alternating
        ' XX 00 XX 00 pattern you see in the hex dump of Unicode
        ' strings.  Must be checked before the plain ASCII form.
        If pattern.Length >= 3 AndAlso (pattern(0) = "L"c OrElse pattern(0) = "l"c OrElse pattern(0) = "W"c OrElse pattern(0) = "w"c) _
           AndAlso pattern(1) = """"c AndAlso pattern.EndsWith("""") Then
            Dim s = pattern.Substring(2, pattern.Length - 3)
            bytes = System.Text.Encoding.Unicode.GetBytes(s)
            mask = Enumerable.Repeat(True, bytes.Length).ToArray()
            Return bytes.Length > 0
        End If
        If pattern.StartsWith("""") AndAlso pattern.EndsWith("""") AndAlso pattern.Length >= 2 Then
            Dim s = pattern.Substring(1, pattern.Length - 2)
            bytes = System.Text.Encoding.ASCII.GetBytes(s)
            mask = Enumerable.Repeat(True, bytes.Length).ToArray()
            Return bytes.Length > 0
        End If
        Dim toks = pattern.Split(New Char() {" "c, ","c, "-"c}, StringSplitOptions.RemoveEmptyEntries)
        If toks.Length = 0 Then Return False
        Dim bl As New List(Of Byte)
        Dim ml As New List(Of Boolean)
        For Each t In toks
            If t = "??" OrElse t = "?" Then
                bl.Add(0)
                ml.Add(False)
            Else
                Dim b As Byte
                If Not Byte.TryParse(t, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, b) Then
                    Return False
                End If
                bl.Add(b)
                ml.Add(True)
            End If
        Next
        bytes = bl.ToArray()
        mask = ml.ToArray()
        Return True
    End Function

    ' MemRegion view: scans every currently-listed EXECUTE region for a
    ' small library of well-known shellcode prologues.  Not exhaustive —
    ' the goal is a low-false-positive hint at where handcrafted stubs
    ' live, not a full YARA pass (which the Malware Scanner covers).
    Private Sub MemRegMenu_ScanAllExecForShellcode(sender As Object, e As EventArgs)
        If CurrentProcessId <= 0 Then Return

        ' Routes through SuspiciousMemoryEngine.Classify so the pattern
        ' table lives in exactly one place — additions there automatically
        ' flow into the process-wide "Suspicious Executable Memory" scan
        ' and this per-row scan.  Prior version had its own hard-coded
        ' signature list that drifted from the scanner's over time.
        Dim hits As New List(Of String)
        Me.Cursor = Cursors.WaitCursor
        Try
            For Each row As DataGridViewRow In Dgv2.Rows
                Dim prot = If(row.Cells("colProt").Value?.ToString(), "")
                If Not prot.Contains("EXECUTE") Then Continue For

                Dim baseText = If(row.Cells("colBase").Value?.ToString(), "").Trim()
                If baseText.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then baseText = baseText.Substring(2)
                Dim baseAddr As ULong
                If Not ULong.TryParse(baseText, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, baseAddr) Then Continue For

                Dim sizeRaw = If(row.Cells("colSize").Value?.ToString(), "").Trim()
                Dim sizeHex = sizeRaw.Split(" "c)(0).TrimStart("0"c).TrimStart("x"c, "X"c)
                Dim sizeLong As Long = 0
                If Not Long.TryParse(sizeHex, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, sizeLong) Then Continue For
                If sizeLong <= 0L OrElse sizeLong > Integer.MaxValue Then Continue For

                ' Head-only read matches the engine's default: enough
                ' to catch every real prologue + embedded PE header
                ' without paying to slurp multi-MB code sections.
                Dim readLen = CInt(Math.Min(CLng(SuspiciousMemoryEngine.DefaultHeadReadBytes), sizeLong))
                Dim bytes = HandleEnumerator.ReadModuleImage(CUInt(CurrentProcessId), baseAddr, CUInt(readLen))
                If bytes Is Nothing OrElse bytes.Length = 0 Then Continue For

                For Each s In SuspiciousMemoryEngine.Classify(bytes)
                    hits.Add($"  VA 0x{baseAddr + CULng(s.Offset):X}  ({s.Label})")
                Next
            Next
        Finally
            Me.Cursor = Cursors.Default
        End Try

        Dim sb As New Text.StringBuilder()
        sb.AppendLine($"Scanned executable regions via SuspiciousMemoryEngine.")
        sb.AppendLine($"Hits: {hits.Count}")
        sb.AppendLine()
        For Each h In hits.Take(500)
            sb.AppendLine(h)
        Next
        If hits.Count > 500 Then sb.AppendLine($"  ... and {hits.Count - 500} more.")
        ShowValuePreviewPopup("Shellcode / Loader Prologue Scan", sb.ToString())
    End Sub

    ' Network view: reverse DNS resolves an IP → hostname via the OS
    ' resolver.  Runs async so the UI doesn't stall on unreachable DNS.
    Private Sub NetworkMenu_ReverseDns(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim ip = If(Dgv2.CurrentRow.Cells("colRemoteAddr")?.Value?.ToString(), "").Trim()
        If String.IsNullOrWhiteSpace(ip) OrElse ip = "—" Then
            AppUtils.Log("DNS", "Reverse DNS: no remote address.")
            Return
        End If
        Dim ipOnly = ip
        Dim colonIdx = ipOnly.LastIndexOf(":"c)
        If colonIdx > 0 AndAlso ipOnly.IndexOf(":"c) = colonIdx Then
            ipOnly = ipOnly.Substring(0, colonIdx)
        End If

        AppUtils.Log("DNS", $"Reverse-resolving {ipOnly}…")
        Task.Run(Async Function()
                     Try
                         Dim entry = Await System.Net.Dns.GetHostEntryAsync(ipOnly)
                         AppUtils.Log("DNS", $"{ipOnly} → {entry.HostName}")
                     Catch ex As Exception
                         AppUtils.Log("DNS", $"{ipOnly} → resolution failed ({ex.Message})")
                     End Try
                 End Function).FireAndForget()
    End Sub

    ' Network view: spawns tracert.exe against the remote IP and streams
    ' its stdout to the log window.  Capped at -h 20 hops.
    Private Sub NetworkMenu_TraceRoute(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim ip = If(Dgv2.CurrentRow.Cells("colRemoteAddr")?.Value?.ToString(), "").Trim()
        If String.IsNullOrWhiteSpace(ip) OrElse ip = "—" Then
            AppUtils.Log("TraceRoute", "no remote address.")
            Return
        End If
        Dim ipOnly = ip
        Dim colonIdx = ipOnly.LastIndexOf(":"c)
        If colonIdx > 0 AndAlso ipOnly.IndexOf(":"c) = colonIdx Then
            ipOnly = ipOnly.Substring(0, colonIdx)
        End If

        AppUtils.Log("TraceRoute", $"tracert -d -h 20 {ipOnly}")
        Task.Run(Sub()
                     Try
                         Dim psi As New ProcessStartInfo("tracert.exe", $"-d -h 20 {ipOnly}") With {
                             .UseShellExecute = False,
                             .RedirectStandardOutput = True,
                             .RedirectStandardError = True,
                             .CreateNoWindow = True
                         }
                         Using p = Process.Start(psi)
                             While Not p.StandardOutput.EndOfStream
                                 Dim line = p.StandardOutput.ReadLine()
                                 If Not String.IsNullOrEmpty(line) Then AppUtils.Log("TraceRoute", $"{line}")
                             End While
                             p.WaitForExit()
                         End Using
                     Catch ex As Exception
                         AppUtils.Log("TraceRoute", $"failed: {ex.Message}")
                     End Try
                 End Sub).FireAndForget()
    End Sub

    ' Thread view: unwinds a target thread's stack via DbgHelp.
    ' Opens a symbol session against the parent process, registers all
    ' modules, and walks the thread's call stack.  Cleaner than the
    ' debugger's Call Stack pane for a not-attached PID — pop it open,
    ' see what a thread is doing, close it.
    Private Sub ThreadMenu_DumpStack(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing OrElse CurrentProcessId <= 0 Then Return
        Dim tidText = If(Dgv2.CurrentRow.Cells("colTID")?.Value?.ToString(), "").Trim()
        Dim tid As UInteger
        If Not UInteger.TryParse(tidText, tid) Then
            AppUtils.Log("StackDump", $"bad TID '{tidText}'.")
            Return
        End If

        Me.Cursor = Cursors.WaitCursor
        Dim frames As List(Of SymbolResolver.StackFrameInfo) = Nothing
        Dim errMsg As String = ""
        Try
            Dim hProc As IntPtr = StackDump_OpenProcess(CurrentProcessId)
            If hProc = IntPtr.Zero Then
                errMsg = $"OpenProcess failed (Win32 err {Runtime.InteropServices.Marshal.GetLastWin32Error()})."
            Else
                Try
                    Dim hSym = SymbolResolver.OpenSymbolSessionAndRegisterAll(hProc, CurrentProcessId, AddressOf AppUtils.Log)
                    If hSym = IntPtr.Zero Then
                        errMsg = "OpenSymbolSessionAndRegisterAll failed."
                    Else
                        Try
                            Dim is32 As Boolean = StackDump_IsWow64(hProc)
                            frames = SymbolResolver.WalkThreadStack(hSym, hProc, tid,
                                                                    debugAction:=AddressOf AppUtils.Log,
                                                                    is32:=is32)
                        Finally
                            SymbolResolver.CloseSymbolSession(hSym)
                        End Try
                    End If
                Finally
                    StackDump_CloseHandle(hProc)
                End Try
            End If
        Finally
            Me.Cursor = Cursors.Default
        End Try

        Dim sb As New Text.StringBuilder()
        sb.AppendLine($"Thread {tid} in PID {CurrentProcessId}")
        sb.AppendLine()
        If Not String.IsNullOrEmpty(errMsg) Then
            sb.AppendLine($"(Walk failed: {errMsg})")
        ElseIf frames Is Nothing OrElse frames.Count = 0 Then
            sb.AppendLine("(No frames returned — thread may have unwound off the stack, or debug symbols were unavailable.)")
        Else
            For Each f In frames
                Dim symText As String
                If Not String.IsNullOrEmpty(f.SymbolName) Then
                    symText = $"{f.SymbolName}+0x{f.SymbolDisplacement:X}"
                ElseIf Not String.IsNullOrEmpty(f.ModuleShortName) Then
                    symText = $"{f.ModuleShortName}+0x{(f.AddrPc - f.ModuleBase):X}"
                Else
                    symText = "?"
                End If
                sb.AppendLine($"  #{f.FrameIndex,2}  0x{f.AddrPc:X16}  {symText}")
            Next
        End If

        ShowValuePreviewPopup($"Call Stack — TID {tid} (PID {CurrentProcessId})", sb.ToString())
    End Sub

    Private Shared Function StackDump_OpenProcess(pid As Integer) As IntPtr
        ' SymbolResolver's walker needs PROCESS_VM_READ (SymFunctionTableAccess64
        ' reads unwind data from module .pdata) plus QUERY_INFORMATION for
        ' module enumeration.  SUSPEND_RESUME isn't required — WalkThreadStack
        ' calls OpenThread/SuspendThread separately.
        Const PROCESS_QUERY_INFORMATION As UInteger = &H400UI
        Const PROCESS_VM_READ_C As UInteger = &H10UI
        Return StackDump_OpenProcessNative(PROCESS_QUERY_INFORMATION Or PROCESS_VM_READ_C, False, CUInt(pid))
    End Function

    Private Shared Function StackDump_IsWow64(hProc As IntPtr) As Boolean
        Dim w As Boolean = False
        StackDump_IsWow64Native(hProc, w)
        Return w
    End Function

    Private Shared Sub StackDump_CloseHandle(h As IntPtr)
        If h <> IntPtr.Zero Then StackDump_CloseHandleNative(h)
    End Sub

    <Runtime.InteropServices.DllImport("kernel32.dll", EntryPoint:="OpenProcess", SetLastError:=True)>
    Private Shared Function StackDump_OpenProcessNative(access As UInteger, inherit As Boolean, pid As UInteger) As IntPtr
    End Function

    <Runtime.InteropServices.DllImport("kernel32.dll", EntryPoint:="CloseHandle")>
    Private Shared Function StackDump_CloseHandleNative(h As IntPtr) As Boolean
    End Function

    <Runtime.InteropServices.DllImport("kernel32.dll", EntryPoint:="IsWow64Process", SetLastError:=True)>
    Private Shared Function StackDump_IsWow64Native(hProc As IntPtr, ByRef isWow As Boolean) As Boolean
    End Function

    ' =========================================================================
    ' Thread view — Set Priority / Affinity / Description, Show TLS slots
    ' =========================================================================
    Private Sub ThreadMenu_SetPriorityValue(priority As Integer)
        Dim tid = GetSelectedTid()
        If tid = 0UI Then Return
        Dim err = ThreadContextFeatures.SetPriority(tid, priority)
        If String.IsNullOrEmpty(err) Then
            AppUtils.Log("Threads", $"Set priority of TID {tid} to {priority}.")
            ViewThreads(CurrentProcessId).FireAndForget()
        Else
            AppUtils.Log("Threads", $"Set priority TID {tid}: {err}")
            MessageBox.Show(err, "Set Thread Priority Failed", MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End If
    End Sub

    Private Sub ThreadMenu_SetAffinity(sender As Object, e As EventArgs)
        Dim tid = GetSelectedTid()
        If tid = 0UI OrElse CurrentProcessId <= 0 Then Return
        ProcessActions.ShowThreadAffinityDialog(CurrentProcessId, tid, Me)
        ViewThreads(CurrentProcessId).FireAndForget()
    End Sub

    Private Sub ThreadMenu_SetDescription(sender As Object, e As EventArgs)
        Dim tid = GetSelectedTid()
        If tid = 0UI Then Return
        Dim desc = Microsoft.VisualBasic.Interaction.InputBox(
            $"Set description for TID {tid} (SetThreadDescription).  Leave blank to clear.",
            "Set Thread Description", "")
        If desc Is Nothing Then Return   ' user hit Cancel
        Dim err = ThreadContextFeatures.SetDescription(tid, desc)
        If String.IsNullOrEmpty(err) Then
            AppUtils.Log("Threads", $"TID {tid} description set to ""{desc}"".")
        Else
            AppUtils.Log("Threads", $"Set description TID {tid}: {err}")
            MessageBox.Show(err, "Set Thread Description Failed", MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End If
    End Sub

    Private Sub ThreadMenu_ShowTlsSlots(sender As Object, e As EventArgs)
        Dim tid = GetSelectedTid()
        If tid = 0UI OrElse CurrentProcessId <= 0 Then Return

        Me.Cursor = Cursors.WaitCursor
        Dim snap As ThreadContextFeatures.TlsSnapshot = Nothing
        Try
            snap = ThreadContextFeatures.ReadTlsSlots(CurrentProcessId, tid)
        Finally
            Me.Cursor = Cursors.Default
        End Try

        Dim sb As New Text.StringBuilder()
        sb.AppendLine($"Thread {tid}  (PID {CurrentProcessId})")
        sb.AppendLine($"TEB base : 0x{snap.TebAddress:X}  ({If(snap.Is64, "x64", "x86")} layout)")
        sb.AppendLine()
        If Not String.IsNullOrEmpty(snap.ErrorMessage) Then
            sb.AppendLine($"(Read failed: {snap.ErrorMessage})")
        Else
            Dim nonZero = snap.Slots.Where(Function(s) s.Value <> 0UL).ToList()
            sb.AppendLine($"Slots read : {snap.Slots.Count}    Non-zero: {nonZero.Count}")
            sb.AppendLine()
            If nonZero.Count = 0 Then
                sb.AppendLine("(All TLS slots are zero — no TlsSetValue has run on this thread, or all values are null.)")
            Else
                ' Two rendered columns per slot: WHERE the pointer lives
                ' (image/mapped/private/free plus RWX protection bits) and,
                ' when in a loaded module, WHICH module + offset.  A blank
                ' Module column means the value falls in heap / mapped file
                ' / free — definitely a data pointer, not code.
                sb.AppendLine("Idx    Storage     Value                  Region        Prot  Module")
                For Each s In nonZero
                    Dim storage = If(s.IsExpansion, "expansion", "inline")
                    Dim region = If(String.IsNullOrEmpty(s.Region), "?", s.Region)
                    Dim prot = If(String.IsNullOrEmpty(s.Protect), "-", s.Protect)
                    Dim modTag = If(String.IsNullOrEmpty(s.ModuleTag), "", s.ModuleTag)
                    sb.AppendLine($"{s.Index,4}   {storage,-9}   0x{s.Value:X16}     {region,-12}  {prot,-4}  {modTag}")
                Next
                sb.AppendLine()
                sb.AppendLine("Region legend: image=inside a loaded module, private=heap/VirtualAlloc,")
                sb.AppendLine("               mapped=file mapping, free/reserved=not committed,")
                sb.AppendLine("               scalar=above user-space boundary (not a VA at all).")
                sb.AppendLine("Prot legend:   R/W/X per bit, '-' when unset; 'g' guard, 'n' NOACCESS.")
                sb.AppendLine("A value in an 'image' region with X in Prot is a real code pointer;")
                sb.AppendLine("anything else is a data pointer.")

                ' Opaque-handle / scalar hint.  When two or more non-zero
                ' slots classify as either "free" or "scalar", the values
                ' are almost certainly small numeric IDs / packed tokens
                ' that the owning library uses as indices into its own
                ' table (WinRT / GDI+ / RuntimeBroker etc. all do this).
                ' Flagging it up-front saves the operator squinting at bit
                ' patterns for the common case.
                Dim opaqueCount = nonZero.Where(
                    Function(s) s.Region = "free" OrElse s.Region = "scalar").Count()
                If opaqueCount >= 2 Then
                    sb.AppendLine()
                    sb.AppendLine($"Hint: {opaqueCount} slot(s) classify as free/scalar — these look like opaque")
                    sb.AppendLine("      handles or packed tokens the owning library uses as indices")
                    sb.AppendLine("      into its own table, not memory pointers.  Common in WinRT,")
                    sb.AppendLine("      GDI+, RuntimeBroker and similar object-table runtimes.")
                End If
            End If
        End If
        ShowValuePreviewPopup($"TLS Slots — TID {tid}", sb.ToString())
    End Sub

    ' =========================================================================
    ' Handle view — Handle Graph, Duplicate With Custom Access
    ' =========================================================================
    Private Sub HandleMenu_ShowGraph(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing OrElse CurrentProcessId <= 0 Then Return
        Dim handleText = If(Dgv2.CurrentRow.Cells(0).Value?.ToString(), "").Trim()
        If handleText.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then handleText = handleText.Substring(2)
        Dim hVal As Long
        If Not Long.TryParse(handleText, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, hVal) Then
            AppUtils.Log("Handles", $"Handle graph: could not parse handle '{handleText}'.")
            Return
        End If

        Me.Cursor = Cursors.WaitCursor
        Dim g As HandleContextFeatures.HandleGraph = Nothing
        Try
            g = HandleContextFeatures.BuildGraph(CurrentProcessId, hVal)
        Finally
            Me.Cursor = Cursors.Default
        End Try

        Dim sb As New Text.StringBuilder()
        sb.AppendLine($"Source     : PID {CurrentProcessId} handle 0x{hVal:X}")
        If Not String.IsNullOrEmpty(g.ErrorMessage) Then
            sb.AppendLine($"(Error: {g.ErrorMessage})")
        Else
            sb.AppendLine($"Object     : 0x{g.ObjectAddress:X}   (type index {g.TypeIndex})")
            sb.AppendLine($"References : {g.Refs.Count}")
            sb.AppendLine()
            sb.AppendLine("     PID  Process                            Handle       Access")
            For Each ref_ In g.Refs.OrderBy(Function(r) r.Pid)
                sb.AppendLine($"  {ref_.Pid,6}  {ref_.ProcessName,-32}   0x{ref_.Handle,-10:X}   0x{ref_.GrantedAccess:X8}")
            Next
        End If
        ShowValuePreviewPopup($"Handle Graph — 0x{g.ObjectAddress:X}", sb.ToString())
    End Sub

    Private Sub HandleMenu_DuplicateWithCustomAccess(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing OrElse CurrentProcessId <= 0 Then Return
        Dim handleText = If(Dgv2.CurrentRow.Cells(0).Value?.ToString(), "").Trim()
        Dim typeName = If(Dgv2.CurrentRow.Cells(1).Value?.ToString(), "Unknown")
        Dim currentAccessText = If(Dgv2.CurrentRow.Cells(2).Value?.ToString(), "0x0")

        Dim handleClean = handleText
        If handleClean.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then handleClean = handleClean.Substring(2)
        Dim hVal As Long
        If Not Long.TryParse(handleClean, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, hVal) Then
            AppUtils.Log("Handles", $"Bad handle '{handleText}'.")
            Return
        End If
        Dim currentMaskClean = currentAccessText.Trim()
        If currentMaskClean.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then currentMaskClean = currentMaskClean.Substring(2)
        Dim currentMask As UInteger = 0UI
        UInteger.TryParse(currentMaskClean, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, currentMask)

        Dim picked = ProcessActions.ShowAccessMaskPickerDialog(Me, handleText, typeName, currentMask)
        If Not picked.HasValue Then Return
        Dim mask = picked.Value

        Dim r = HandleContextFeatures.DuplicateWithAccess(CUInt(CurrentProcessId), hVal, mask)
        If r.Ok Then
            AppUtils.Log("Duplicate",
                $"Duplicated PID {CurrentProcessId} handle 0x{hVal:X} → local 0x{r.Local.ToInt64():X} " &
                $"with access 0x{mask:X8}. (Not tracked in the stolen-handles registry — this is a raw dup.)")
        Else
            AppUtils.Log("Duplicate", $"Custom-access duplicate failed: {r.Err}")
            MessageBox.Show(r.Err, "Duplicate Handle Failed", MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End If
    End Sub

    ' =========================================================================
    ' Network view — Whois, TLS certificate fetch, block/unblock local port
    ' =========================================================================
    Private Async Sub NetworkMenu_Whois(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim ip = If(Dgv2.CurrentRow.Cells("colRemoteAddr").Value?.ToString(), "").Trim()
        If String.IsNullOrWhiteSpace(ip) OrElse ip = "—" OrElse ip = "*" Then Return

        AppUtils.Log("Whois", $"Querying {ip}…")
        Me.Cursor = Cursors.WaitCursor
        Dim text As String
        Try
            text = Await NetworkContextFeatures.WhoisAsync(ip)
        Catch ex As Exception
            text = $"(whois failed: {ex.Message})"
        Finally
            Me.Cursor = Cursors.Default
        End Try
        ShowValuePreviewPopup($"Whois — {ip}", text)
    End Sub

    Private Async Sub NetworkMenu_FetchTlsCert(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim ip = If(Dgv2.CurrentRow.Cells("colRemoteAddr").Value?.ToString(), "").Trim()
        Dim portText = If(Dgv2.CurrentRow.Cells("colRemotePort").Value?.ToString(), "").Trim()
        If String.IsNullOrWhiteSpace(ip) OrElse ip = "—" OrElse ip = "*" Then Return
        Dim port As Integer
        If Not Integer.TryParse(portText, port) OrElse port <= 0 Then
            AppUtils.Log("TLS", $"Bad remote port '{portText}'.")
            Return
        End If

        Dim sni = Microsoft.VisualBasic.Interaction.InputBox(
            $"SNI hostname for the TLS handshake to {ip}:{port}." & vbCrLf &
            "Leave the IP if the server doesn't need SNI.",
            "TLS Certificate Fetch", ip)
        If sni Is Nothing Then Return
        If String.IsNullOrWhiteSpace(sni) Then sni = ip

        AppUtils.Log("TLS", $"Handshaking with {ip}:{port} (SNI={sni})…")
        Me.Cursor = Cursors.WaitCursor
        Dim r As NetworkContextFeatures.TlsCertResult
        Try
            r = Await NetworkContextFeatures.FetchTlsCertChainAsync(ip, port, sni)
        Finally
            Me.Cursor = Cursors.Default
        End Try

        Dim sb As New Text.StringBuilder()
        sb.AppendLine($"Target   : {ip}:{port}")
        sb.AppendLine($"SNI      : {r.SniHost}")
        If Not String.IsNullOrEmpty(r.NegotiatedProtocol) Then
            sb.AppendLine($"Protocol : {r.NegotiatedProtocol}")
        End If
        If Not String.IsNullOrEmpty(r.ErrorMessage) Then
            sb.AppendLine($"(Error: {r.ErrorMessage})")
        End If
        sb.AppendLine($"Certs    : {r.Certificates.Count}")
        sb.AppendLine()
        For i As Integer = 0 To r.Certificates.Count - 1
            Dim c = r.Certificates(i)
            sb.AppendLine($"─── [{i}] ───")
            sb.AppendLine($"Subject      : {c.Subject}")
            sb.AppendLine($"Issuer       : {c.Issuer}")
            sb.AppendLine($"Thumbprint   : {c.Thumbprint}")
            sb.AppendLine($"Serial       : {c.SerialNumber}")
            sb.AppendLine($"NotBefore    : {c.NotBefore:u}")
            sb.AppendLine($"NotAfter     : {c.NotAfter:u}")
            sb.AppendLine($"SigAlgorithm : {c.SignatureAlgorithm.FriendlyName}")
            sb.AppendLine()
        Next
        ShowValuePreviewPopup($"TLS Certificate Chain — {ip}:{port}", sb.ToString())
    End Sub

    Private Sub NetworkMenu_BlockLocalPort(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim protocol = If(Dgv2.CurrentRow.Cells("colProtocol").Value?.ToString(), "TCP")
        Dim portText = If(Dgv2.CurrentRow.Cells("colLocalPort").Value?.ToString(), "").Trim()
        Dim port As Integer
        If Not Integer.TryParse(portText, port) OrElse port <= 0 Then
            AppUtils.Log("Firewall", $"Bad local port '{portText}'.")
            Return
        End If
        Dim confirm = MessageBox.Show(
            $"Add a Windows Firewall inbound block rule for {protocol} local port {port}?",
            "Block Local Port", MessageBoxButtons.YesNo, MessageBoxIcon.Question)
        If confirm <> DialogResult.Yes Then Return

        Dim ruleName = $"ProcAnalyzer_Port_{protocol}_{port}"
        Dim err = NetworkContextFeatures.BlockPort(port, protocol, "in", ruleName)
        If String.IsNullOrEmpty(err) Then
            AppUtils.Log("Firewall", $"rule '{ruleName}' added.")
        Else
            AppUtils.Log("Firewall", $"netsh block failed: {err}")
            MessageBox.Show(err, "Block Port Failed", MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End If
    End Sub

    Private Sub NetworkMenu_UnblockLocalPort(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim protocol = If(Dgv2.CurrentRow.Cells("colProtocol").Value?.ToString(), "TCP")
        Dim portText = If(Dgv2.CurrentRow.Cells("colLocalPort").Value?.ToString(), "").Trim()
        Dim port As Integer
        If Not Integer.TryParse(portText, port) OrElse port <= 0 Then Return
        Dim ruleName = $"ProcAnalyzer_Port_{protocol}_{port}"
        Dim err = NetworkContextFeatures.UnblockPort(ruleName)
        If String.IsNullOrEmpty(err) Then
            AppUtils.Log("Firewall", $"rule '{ruleName}' removed (if it existed).")
        Else
            AppUtils.Log("Firewall", $"netsh delete failed: {err}")
            MessageBox.Show(err, "Unblock Port Failed", MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End If
    End Sub

    ' =========================================================================
    ' Windows view — Topmost / Opacity / Child enumeration / Message snapshot
    ' =========================================================================
    Private Function GetSelectedHwnd() As IntPtr
        If Dgv2.CurrentRow Is Nothing Then Return IntPtr.Zero
        Dim s = If(Dgv2.CurrentRow.Cells("colHwnd").Value?.ToString(), "").Trim()
        If s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then s = s.Substring(2)
        Dim v As Long
        If Long.TryParse(s, Globalization.NumberStyles.HexNumber, Globalization.CultureInfo.InvariantCulture, v) Then
            Return New IntPtr(v)
        End If
        Return IntPtr.Zero
    End Function

    Private Sub WindowsMenu_ToggleTopmost(sender As Object, e As EventArgs)
        Dim hwnd = GetSelectedHwnd()
        If hwnd = IntPtr.Zero Then Return
        Dim exStr = If(Dgv2.CurrentRow.Cells("colExStyle").Value?.ToString(), "0x0").Trim()
        If exStr.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then exStr = exStr.Substring(2)
        Dim exVal As Long : Long.TryParse(exStr, Globalization.NumberStyles.HexNumber, Nothing, exVal)
        Dim wasTopmost = (exVal And &H8L) <> 0    ' WS_EX_TOPMOST = 0x8
        Dim err = WindowsContextFeatures.SetTopmost(hwnd, Not wasTopmost)
        If String.IsNullOrEmpty(err) Then
            AppUtils.Log("Windows", $"Window 0x{hwnd.ToInt64():X} topmost -> {Not wasTopmost}.")
            ViewWindowList(CurrentProcessId).FireAndForget()
        Else
            AppUtils.Log("Windows", $"Topmost toggle failed: {err}")
        End If
    End Sub

    Private Sub WindowsMenu_SetOpacity(sender As Object, e As EventArgs)
        Dim hwnd = GetSelectedHwnd()
        If hwnd = IntPtr.Zero Then Return
        Dim input = Microsoft.VisualBasic.Interaction.InputBox(
            "Opacity (0-255).  255 = fully opaque.",
            $"Set Window Opacity — 0x{hwnd.ToInt64():X}", "255")
        If String.IsNullOrWhiteSpace(input) Then Return
        Dim alpha As Integer
        If Not Integer.TryParse(input, alpha) OrElse alpha < 0 OrElse alpha > 255 Then
            AppUtils.Log("Windows", $"Bad alpha '{input}'.")
            Return
        End If
        Dim err = WindowsContextFeatures.SetOpacity(hwnd, CByte(alpha))
        If String.IsNullOrEmpty(err) Then
            AppUtils.Log("Windows", $"Window 0x{hwnd.ToInt64():X} opacity set to {alpha}/255.")
        Else
            AppUtils.Log("Windows", $"Set opacity failed: {err}")
        End If
    End Sub

    Private Sub WindowsMenu_EnumerateChildren(sender As Object, e As EventArgs)
        Dim hwnd = GetSelectedHwnd()
        If hwnd = IntPtr.Zero Then Return
        Me.Cursor = Cursors.WaitCursor
        Dim kids As List(Of WindowsContextFeatures.ChildWindowInfo) = Nothing
        Try
            kids = WindowsContextFeatures.EnumerateChildren(hwnd)
        Finally
            Me.Cursor = Cursors.Default
        End Try

        Dim sb As New Text.StringBuilder()
        sb.AppendLine($"Parent   : 0x{hwnd.ToInt64():X}")
        sb.AppendLine($"Children : {kids.Count}")
        sb.AppendLine()
        For Each c In kids.OrderBy(Function(k) k.Depth).ThenBy(Function(k) k.Handle.ToInt64())
            Dim indent = New String(" "c, c.Depth * 2)
            Dim txt = If(String.IsNullOrEmpty(c.Text), "", $"  ""{c.Text}""")
            sb.AppendLine($"{indent}0x{c.Handle.ToInt64():X}  [{c.ClassName}]{txt}")
        Next
        ShowValuePreviewPopup($"Child Controls — 0x{hwnd.ToInt64():X}", sb.ToString())
    End Sub

    ' =========================================================================
    ' Module view — Show Hashes, .NET Metadata
    ' =========================================================================
    Private Async Sub ModuleMenu_ShowHashes(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return

        Dim mi = TryCast(Dgv2.CurrentRow.Tag, ProcessModuleSnapshot.ModuleRecord)
        Dim r As ModuleContextFeatures.HashResult = Nothing
        Dim titleName As String
        Dim fileLineLabel As String
        Dim mmNote As String = ""

        If mi IsNot Nothing AndAlso mi.IsManualMapped Then
            ' Manual-mapped image: no on-disk file to hash, so hash the
            ' in-memory image.  The result is useful for change-detection
            ' and comparing two live samples of the same injector, but it
            ' is NOT comparable to a VT / on-disk hash because relocations
            ' and IAT patches have already been applied to the bytes.
            Dim baseVa As Long = mi.BaseAddress.ToInt64()
            Dim pid As Integer = CurrentProcessId
            Dim size As UInteger = mi.Size
            Dim name As String = mi.Name
            titleName = name
            fileLineLabel = $"Image  : {name}  (manual-mapped @ 0x{baseVa:X})"
            mmNote = "NOTE: Hashes computed over the mapped image in the target " &
                     "process — relocations applied, IAT fixed up, headers may be " &
                     "scrubbed.  These values WILL NOT match an on-disk hash of the " &
                     "same DLL." & vbCrLf
            Me.Cursor = Cursors.WaitCursor
            Try
                r = Await Task.Run(Function()
                                       Dim bytes = HandleEnumerator.ReadMappedImage(pid, baseVa, size, _log)
                                       If bytes Is Nothing Then
                                           Return New ModuleContextFeatures.HashResult() With {
                                               .FilePath = name,
                                               .ErrorMessage = "Could not read mapped image bytes."
                                           }
                                       End If
                                       Return ModuleContextFeatures.HashBytes(bytes, name)
                                   End Function)
            Finally
                Me.Cursor = Cursors.Default
            End Try
        Else
            Dim path = If(Dgv2.CurrentRow.Cells(1).Value?.ToString(), "")
            If String.IsNullOrWhiteSpace(path) OrElse Not IO.File.Exists(path) Then
                AppUtils.Log("Display", "Module path unavailable or file missing.")
                Return
            End If
            titleName = IO.Path.GetFileName(path)
            fileLineLabel = $"File   : {path}"
            Me.Cursor = Cursors.WaitCursor
            Try
                r = Await Task.Run(Function() ModuleContextFeatures.HashFile(path))
            Finally
                Me.Cursor = Cursors.Default
            End Try
        End If

        Dim sb As New Text.StringBuilder()
        If mmNote.Length > 0 Then sb.AppendLine(mmNote)
        sb.AppendLine(fileLineLabel)
        sb.AppendLine($"Size   : {r.FileSize:N0} bytes")
        sb.AppendLine()
        If Not String.IsNullOrEmpty(r.ErrorMessage) Then
            sb.AppendLine($"(Error: {r.ErrorMessage})")
        Else
            sb.AppendLine($"MD5    : {r.Md5}")
            sb.AppendLine($"SHA1   : {r.Sha1}")
            sb.AppendLine($"SHA256 : {r.Sha256}")
            sb.AppendLine($"SHA512 : {r.Sha512}")
            If Not String.IsNullOrEmpty(r.Ssdeep) Then sb.AppendLine($"ssdeep : {r.Ssdeep}")
        End If
        ShowValuePreviewPopup($"Hashes — {titleName}", sb.ToString())
    End Sub

    Private Async Sub ModuleMenu_ViewDotNetMetadata(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim path = If(Dgv2.CurrentRow.Cells(1).Value?.ToString(), "")
        If String.IsNullOrWhiteSpace(path) OrElse Not IO.File.Exists(path) Then
            AppUtils.Log("Display", "Module path unavailable or file missing.")
            Return
        End If
        Me.Cursor = Cursors.WaitCursor
        Dim m As ModuleContextFeatures.DotNetMetadata = Nothing
        Try
            m = Await Task.Run(Function() ModuleContextFeatures.ReadDotNetMetadata(path))
        Finally
            Me.Cursor = Cursors.Default
        End Try

        Dim sb As New Text.StringBuilder()
        sb.AppendLine($"File : {path}")
        sb.AppendLine()
        If Not String.IsNullOrEmpty(m.ErrorMessage) Then
            sb.AppendLine($"(Error: {m.ErrorMessage})")
        Else
            sb.AppendLine($"Assembly        : {m.AssemblyName} v{m.AssemblyVersion}")
            sb.AppendLine($"Runtime version : {m.RuntimeVersion}")
            sb.AppendLine($"Types           : {m.TypeCount}")
            sb.AppendLine($"Methods         : {m.MethodCount}")
            sb.AppendLine($"Fields          : {m.FieldCount}")
            sb.AppendLine()
            For Each t In m.Types.OrderBy(Function(x) x.FullName)
                sb.AppendLine($"── {t.FullName}  ({t.Attributes})   methods={t.MethodCount} fields={t.FieldCount}")
                For Each mn In t.Methods
                    sb.AppendLine($"     {mn}")
                Next
            Next
        End If
        ShowValuePreviewPopup($".NET Metadata — {IO.Path.GetFileName(path)}", sb.ToString())
    End Sub

    ' Opens the .NET Decompiler on the currently-selected module.  Uses
    ' ReadDotNetMetadata as a cheap "is this even a CLR image?" gate so
    ' we don't spin up ICSharpCode.Decompiler against pure-native DLLs
    ' (which would surface an unhelpful "no metadata" error deep in the
    ' load path).
    Private Async Sub ModuleMenu_DecompileNet(sender As Object, e As EventArgs)
        If Dgv2.CurrentRow Is Nothing Then Return
        Dim path = If(Dgv2.CurrentRow.Cells(1).Value?.ToString(), "")
        If String.IsNullOrWhiteSpace(path) OrElse Not IO.File.Exists(path) Then
            AppUtils.Log("Display", "Module path unavailable or file missing.")
            Return
        End If

        Me.Cursor = Cursors.WaitCursor
        Dim meta As ModuleContextFeatures.DotNetMetadata = Nothing
        Try
            meta = Await Task.Run(Function() ModuleContextFeatures.ReadDotNetMetadata(path))
        Finally
            Me.Cursor = Cursors.Default
        End Try

        If meta Is Nothing OrElse Not meta.IsManaged Then
            MessageBox.Show(Me,
                $"{IO.Path.GetFileName(path)} is not a managed .NET assembly.",
                "Decompiler", MessageBoxButtons.OK, MessageBoxIcon.Information)
            Return
        End If

        Dim f As New DecompilerForm() With {
            .StartPosition = FormStartPosition.Manual,
            .Location = New Point(Me.Left + 60, Me.Top - 100)
        }
        f.Show()
        f.LoadAssembly(path)
    End Sub

    ' =========================================================================
    ' PEInfo view — MS symbol server diff, cert chain graph
    ' =========================================================================
    Private Async Sub PeInfoMenu_DiffAgainstMsSymbolServer(sender As Object, e As EventArgs)
        If String.IsNullOrWhiteSpace(_peInfoPath) OrElse Not IO.File.Exists(_peInfoPath) Then
            AppUtils.Log("PE", "No PE currently loaded.")
            Return
        End If
        Me.Cursor = Cursors.WaitCursor
        Dim pe As PeInspector.PeFileInfo = Nothing
        Dim d As PeInfoContextFeatures.SymbolServerDiff = Nothing
        Try
            pe = GetOrParsePe(_peInfoPath)
            d = Await PeInfoContextFeatures.DiffAgainstMsSymbolServer(pe)
        Finally
            Me.Cursor = Cursors.Default
        End Try

        Dim sb As New Text.StringBuilder()
        sb.AppendLine($"File : {_peInfoPath}")
        sb.AppendLine($"URL  : {d.Url}")
        sb.AppendLine()
        If Not String.IsNullOrEmpty(d.ErrorMessage) Then
            sb.AppendLine($"(Error: {d.ErrorMessage})")
        Else
            sb.AppendLine($"Local  size : {d.LocalSize:N0}   SHA256 : {d.LocalSha256}")
            sb.AppendLine($"Remote size : {d.RemoteSize:N0}   SHA256 : {d.RemoteSha256}")
            sb.AppendLine()
            sb.AppendLine(If(d.Match,
                             "MATCH — local file is byte-for-byte identical to Microsoft's copy.",
                             "MISMATCH — local file differs from the copy Microsoft's symbol server serves."))
        End If
        ShowValuePreviewPopup($"MS Symbol Server Diff — {IO.Path.GetFileName(_peInfoPath)}", sb.ToString())
    End Sub

    Private Sub SharedMenu_ViewCertChain(sender As Object, e As EventArgs)
        ShowCertChainForPath(ResolveTargetPath())
    End Sub

    ' Shared cert-chain display path for both the PEInfo and Module views.
    ' Same X509Chain output either way — the only difference is which PE
    ' path the caller pulled from their current view.
    Private Sub ShowCertChainForPath(pePath As String)
        If String.IsNullOrWhiteSpace(pePath) OrElse Not IO.File.Exists(pePath) Then
            AppUtils.Log("PE", "No PE path available or file missing.")
            Return
        End If
        Me.Cursor = Cursors.WaitCursor
        Dim r As PeInfoContextFeatures.CertChainResult = Nothing
        Try
            r = PeInfoContextFeatures.BuildCertChain(pePath, revocationOnline:=False)
        Finally
            Me.Cursor = Cursors.Default
        End Try

        Dim sb As New Text.StringBuilder()
        sb.AppendLine($"File   : {pePath}")
        If Not String.IsNullOrEmpty(r.ErrorMessage) Then
            sb.AppendLine($"(Error: {r.ErrorMessage})")
        Else
            sb.AppendLine($"Chain overall status : {r.OverallStatus}")
            sb.AppendLine($"Chain length         : {r.Nodes.Count}")
            sb.AppendLine()
            For i As Integer = 0 To r.Nodes.Count - 1
                Dim n = r.Nodes(i)
                Dim connector = If(i = 0, "ROOT",
                                    If(i = r.Nodes.Count - 1, "LEAF ", $"MID{i,2}"))
                sb.AppendLine($"── [{connector}] {n.Subject}")
                sb.AppendLine($"     Issuer     : {n.Issuer}")
                sb.AppendLine($"     Thumbprint : {n.Thumbprint}")
                sb.AppendLine($"     Serial     : {n.SerialNumber}")
                sb.AppendLine($"     Validity   : {n.NotBefore:u} → {n.NotAfter:u}")
                sb.AppendLine($"     SigAlg     : {n.SignatureAlgorithm}")
                sb.AppendLine($"     Status     : {n.StatusFlags}")
                sb.AppendLine($"     SelfSigned : {n.IsSelfSigned}")
                sb.AppendLine()
            Next
        End If
        ShowValuePreviewPopup($"Code-Signing Chain — {IO.Path.GetFileName(pePath)}", sb.ToString())
    End Sub

    ' =========================================================================
    ' Token view — Linked Token, Impersonate & Spawn
    ' =========================================================================
    Private Sub TokenMenu_ShowLinkedToken(sender As Object, e As EventArgs)
        If CurrentProcessId <= 0 Then Return
        Me.Cursor = Cursors.WaitCursor
        Dim r As TokenContextFeatures.LinkedTokenInfo = Nothing
        Try
            r = TokenContextFeatures.ReadLinkedToken(CurrentProcessId)
        Finally
            Me.Cursor = Cursors.Default
        End Try

        Dim sb As New Text.StringBuilder()
        sb.AppendLine($"PID              : {CurrentProcessId}")
        sb.AppendLine($"Elevation Type   : {r.ElevationType}")
        If Not String.IsNullOrEmpty(r.ErrorMessage) Then
            sb.AppendLine($"(Error: {r.ErrorMessage})")
        ElseIf Not r.HasLinkedToken Then
            sb.AppendLine()
            sb.AppendLine("(No linked token — this process is not part of a UAC-split token pair,")
            sb.AppendLine(" or the query returned NULL / access denied.)")
        Else
            sb.AppendLine()
            sb.AppendLine("─── Linked Token ───")
            sb.AppendLine($"User        : {r.LinkedUser}")
            sb.AppendLine($"SID         : {r.LinkedSid}")
            sb.AppendLine($"Integrity   : {r.LinkedIntegrity}")
            sb.AppendLine($"Token Type  : {r.LinkedTokenType}")
            sb.AppendLine($"IsElevated  : {r.LinkedIsElevated}")
        End If
        ShowValuePreviewPopup($"Linked Token — PID {CurrentProcessId}", sb.ToString())
    End Sub

    Private Sub TokenMenu_ImpersonateAndSpawn(sender As Object, e As EventArgs)
        If CurrentProcessId <= 0 Then Return
        Dim exePath As String = ""
        Using ofd As New OpenFileDialog()
            ofd.Title = "Executable to run under target's token"
            ofd.Filter = "Executables (*.exe)|*.exe|All files (*.*)|*.*"
            ofd.CheckFileExists = True
            If ofd.ShowDialog(Me) <> DialogResult.OK Then Return
            exePath = ofd.FileName
        End Using
        Dim args = Microsoft.VisualBasic.Interaction.InputBox(
            "Additional command line (optional).  The executable path is prepended automatically.",
            "Impersonate & Spawn", "")

        Dim cmd As String = ""
        If Not String.IsNullOrWhiteSpace(args) Then
            cmd = $"""{exePath}"" {args}"
        End If
        Dim confirm = MessageBox.Show(
            $"Spawn ""{exePath}"" impersonating PID {CurrentProcessId}'s token?" & vbCrLf & vbCrLf &
            "Requires SeImpersonatePrivilege (typically an elevated ProcAnalyzer).  The new" & vbCrLf &
            "process runs on the current interactive desktop with the target's primary token.",
            "Confirm Impersonate & Spawn", MessageBoxButtons.YesNo, MessageBoxIcon.Warning)
        If confirm <> DialogResult.Yes Then Return

        Me.Cursor = Cursors.WaitCursor
        Dim err As String
        Try
            err = TokenContextFeatures.ImpersonateAndSpawn(CurrentProcessId, exePath, cmd, _log)
        Finally
            Me.Cursor = Cursors.Default
        End Try
        If String.IsNullOrEmpty(err) Then
            AppUtils.Log("Impersonate", $"Spawned {exePath} with PID {CurrentProcessId}'s token.")
        Else
            AppUtils.Log("Impersonate", $"spawn failed: {err}")
            MessageBox.Show(err, "Impersonate & Spawn Failed", MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End If
    End Sub

    ' Heap-breakdown participation (see HeapReporter.vb).  DisplayForm
    ' is the per-process pane and holds several view-specific lists: the
    ' Heap view's block list dominates on native-heap-heavy targets
    ' (Chrome, JVMs) and is the usual candidate for "why is this window
    ' so large?".
    Private Sub HeapRegister(sender As Object, e As EventArgs) Handles MyBase.Load
        HeapReporter.Register(Me)
    End Sub

    Private Sub HeapUnregister(sender As Object, e As FormClosedEventArgs) Handles MyBase.FormClosed
        HeapReporter.Unregister(Me)
    End Sub

    Public Sub LogHeapBreakdown() Implements IHeapReportable.LogHeapBreakdown
        Try
            AppUtils.Log("Heap", $"DisplayForm (pid {CurrentProcessId}, view {CurrentViewMode}) field sizes:")
            AppUtils.Log("Heap", $"  _heapBlocks: {If(_heapBlocks IsNot Nothing, _heapBlocks.Count, 0):N0} entries")
            AppUtils.Log("Heap", $"  _heapSummaries: {If(_heapSummaries IsNot Nothing, _heapSummaries.Count, 0):N0} entries")
            AppUtils.Log("Heap", $"  _integrityResults: {If(_integrityResults IsNot Nothing, _integrityResults.Count, 0):N0} entries")
            AppUtils.Log("Heap", $"  _environmentEntries: {If(_environmentEntries IsNot Nothing, _environmentEntries.Count, 0):N0} entries")
            AppUtils.Log("Heap", $"  _sehModulesSnapshot: {If(_sehModulesSnapshot IsNot Nothing, _sehModulesSnapshot.Count, 0):N0} entries")
        Catch ex As Exception
            AppUtils.Log("Heap", $"LogHeapBreakdown error: {ex.Message}")
        End Try
    End Sub

End Class