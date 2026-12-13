Imports System.Text
Imports System.Threading
Imports System.Threading.Tasks

' Interactive syscall-table browser: enumerates Nt*/Zw* exports out of ntdll
' (or win32u), extracts the SSN from each stub, and — when a target PID is
' attached — compares the live stub against the on-disk one to surface EDR /
' user-mode hooks.  Standalone form (not a DisplayForm view mode) because it
' owns interactive controls that Dgv2 can't cleanly host: filter box, module
' selector, source-mode selector, hook-only filter, per-row disassemble.
Public Class SyscallViewerForm
    Inherits Form

    ' ── State ─────────────────────────────────────────────────────────────────

    Private ReadOnly _targetPid As Integer     ' 0 = disk-only session (no process attached)
    Private ReadOnly _targetIsWow64 As Boolean ' true → the Module combo carries both (x64) and (x86) ntdll entries
    Private _fullTable As List(Of XExeAndXDll.SyscallEntry) = New List(Of XExeAndXDll.SyscallEntry)()
    Private _rescanCts As CancellationTokenSource = Nothing
    Private _disasmForm As DisassemblerForm = Nothing

    ' Cached bold font for hooked-row styling. ApplyFilterAndBind runs on
    ' every keystroke in the filter box, every source toggle, every
    ' hooked-only click — allocating a new GDI Font per hooked row per
    ' refresh was leaking handles. Instantiated lazily so the DGV font is
    ' fully initialized by the time we clone it, and disposed in OnFormClosed.
    Private _hookedRowFont As Drawing.Font = Nothing

    Private Function GetHookedRowFont() As Drawing.Font
        If _hookedRowFont Is Nothing Then
            _hookedRowFont = New Drawing.Font(DgvSyscalls.Font, Drawing.FontStyle.Bold)
        End If
        Return _hookedRowFont
    End Function

    ' WithEvents wires handlers up the moment a field is assigned, so setting
    ' ComboBox.SelectedIndex during InitForm fires SelectedIndexChanged before
    ' LblStatus / DgvSyscalls exist. This flag suppresses those early fires.
    Private _initializing As Boolean = True

    ' ── Controls ──────────────────────────────────────────────────────────────

    Private WithEvents CmbModule As ComboBox
    Private WithEvents CmbSource As ComboBox
    Private WithEvents TxtFilter As TextBox
    Private WithEvents ChkHookedOnly As CheckBox
    Private WithEvents BtnRescan As Button
    Private WithEvents BtnExport As Button
    Private LblStatus As Label
    Private WithEvents DgvSyscalls As DataGridView
    Private WithEvents DgvContextMenu As ContextMenuStrip

    Public Sub New(Optional targetPid As Integer = 0)
        _targetPid = If(targetPid > 0, targetPid, 0)
        ' A WoW64 target has TWO ntdll.dll modules loaded — the SysWOW64 x86
        ' copy that its own code hits on normal syscalls, and the System32 x64
        ' copy that Heaven's Gate reaches through.  Detecting that here lets
        ' the Module combo offer both variants explicitly instead of leaving
        ' the choice to Toolhelp32's undocumented iteration order.
        _targetIsWow64 = _targetPid > 0 AndAlso XExeAndXDll.IsRemoteProcess32Bit(_targetPid)
        InitForm()
    End Sub

    Private Sub InitForm()
        Me.Text = If(_targetPid > 0,
                     $"Syscall Viewer — PID {_targetPid}",
                     "Syscall Viewer — Disk only")
        Me.Size = New Drawing.Size(1000, 640)
        Me.MinimumSize = New Drawing.Size(720, 360)
        Me.StartPosition = FormStartPosition.CenterScreen
        Me.AutoScaleMode = AutoScaleMode.Dpi
        Me.AutoScaleDimensions = New Drawing.SizeF(96.0!, 96.0!)

        ' Two-row toolbar: controls up top, status label on its own line below
        ' so it can grow as wide as the form without stealing horizontal space
        ' from the buttons.
        Dim topPanel As New Panel() With {.Dock = DockStyle.Top, .Height = 66}

        Dim lblModule As New Label() With {
            .Text = "Module:", .Left = 6, .Top = 13, .Width = 55, .AutoSize = True
        }
        CmbModule = New ComboBox() With {
            .Left = 62, .Top = 9, .Width = 140, .DropDownStyle = ComboBoxStyle.DropDownList
        }
        If _targetIsWow64 Then
            ' Split the two ntdll copies explicitly so the analyst chooses
            ' rather than getting whichever one Toolhelp32 hands over first.
            ' The (x64) row is Heaven's Gate territory — SSNs the target's own
            ' 32-bit code never uses; the (x86) row is what the target hits on
            ' a normal syscall.  win32u only has a 64-bit copy loaded in a
            ' WoW64 process (SysWOW64\win32u.dll isn't mapped unless the
            ' process actually calls into win32u from x86, which is rare).
            CmbModule.Items.AddRange(New Object() {"ntdll.dll (x64)", "ntdll.dll (x86)", "win32u.dll"})
        Else
            CmbModule.Items.AddRange(New Object() {"ntdll.dll", "win32u.dll"})
        End If
        CmbModule.SelectedIndex = 0

        ' Downstream controls start at x=214 to clear CmbModule (Left=62 + Width=140 = 202)
        ' with a small gutter — original layout had lblSource at 184, which overlapped
        ' the module dropdown by 18 px and only got worse under DPI scaling.
        Dim lblSource As New Label() With {
            .Text = "Source:", .Left = 214, .Top = 13, .Width = 50, .AutoSize = True
        }
        CmbSource = New ComboBox() With {
            .Left = 266, .Top = 9, .Width = 120, .DropDownStyle = ComboBoxStyle.DropDownList
        }
        CmbSource.Items.Add("Disk only")
        If _targetPid > 0 Then
            CmbSource.Items.Add("Live (PID)")
            CmbSource.Items.Add("Diff (hooks)")
            CmbSource.SelectedIndex = 1
        Else
            CmbSource.SelectedIndex = 0
        End If

        Dim lblFilter As New Label() With {
            .Text = "Filter:", .Left = 398, .Top = 13, .Width = 42, .AutoSize = True
        }
        TxtFilter = New TextBox() With {
            .Left = 440, .Top = 9, .Width = 160, .PlaceholderText = "Nt*Query*"
        }

        ChkHookedOnly = New CheckBox() With {
            .Text = "Hooked only", .Left = 610, .Top = 12, .Width = 100, .AutoSize = True,
            .Enabled = _targetPid > 0
        }

        BtnRescan = New Button() With {
            .Text = "Rescan", .Left = 718, .Top = 7, .Width = 80, .Height = 28
        }

        ' Export lives on the toolbar (previously on the grid context menu)
        ' — the two-step "right-click, pick Export" was easy to miss and the
        ' feature deserves top-level visibility next to Rescan.
        BtnExport = New Button() With {
            .Text = "Export JSON...", .Left = 804, .Top = 7, .Width = 110, .Height = 28
        }

        ' Status label lives on a second row so long messages (e.g. hook counts
        ' + PID) aren't truncated when the window is narrow.
        LblStatus = New Label() With {
            .Text = "Ready.", .Left = 6, .Top = 44, .AutoSize = False,
            .Height = 18, .Anchor = AnchorStyles.Left Or AnchorStyles.Right Or AnchorStyles.Top,
            .Width = 984,
            .ForeColor = Drawing.Color.DimGray,
            .TextAlign = Drawing.ContentAlignment.MiddleLeft
        }

        topPanel.Controls.AddRange({lblModule, CmbModule, lblSource, CmbSource, lblFilter,
                                    TxtFilter, ChkHookedOnly, BtnRescan, BtnExport, LblStatus})

        ' ── Grid ──────────────────────────────────────────────────────────────
        DgvSyscalls = New DataGridView() With {
            .Dock = DockStyle.Fill,
            .AllowUserToAddRows = False,
            .AllowUserToDeleteRows = False,
            .AllowUserToResizeRows = False,
            .AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None,
            .ReadOnly = True,
            .RowHeadersVisible = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            .MultiSelect = False,
            .ClipboardCopyMode = DataGridViewClipboardCopyMode.EnableWithoutHeaderText,
            .BackgroundColor = Drawing.SystemColors.Window
        }
        AppUtils.EnableDoubleBuffering(DgvSyscalls)

        DgvSyscalls.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colName", .HeaderText = "Function", .Width = 240})
        DgvSyscalls.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSsnDec", .HeaderText = "SSN", .Width = 60})
        DgvSyscalls.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSsnHex", .HeaderText = "SSN (hex)", .Width = 150})
        DgvSyscalls.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colRva", .HeaderText = "RVA", .Width = 100})
        DgvSyscalls.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colVa", .HeaderText = "Remote VA", .Width = 150})
        DgvSyscalls.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colStatus", .HeaderText = "Status", .Width = 100})
        DgvSyscalls.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colDiskBytes", .HeaderText = "Disk Bytes", .Width = 240})
        DgvSyscalls.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colLiveBytes", .HeaderText = "Live Bytes", .Width = 240})

        Dim monoFont As New Drawing.Font("Consolas", 9.0F)
        For Each c As DataGridViewColumn In DgvSyscalls.Columns
            c.SortMode = DataGridViewColumnSortMode.Automatic
            If c.Name = "colDiskBytes" OrElse c.Name = "colLiveBytes" OrElse
               c.Name = "colRva" OrElse c.Name = "colVa" OrElse c.Name = "colSsnHex" Then
                c.DefaultCellStyle.Font = monoFont
            End If
        Next

        ' ── Context menu ──────────────────────────────────────────────────────
        DgvContextMenu = New ContextMenuStrip()
        DgvSyscalls.ContextMenuStrip = DgvContextMenu

        Me.Controls.Add(DgvSyscalls)
        Me.Controls.Add(topPanel)

        _initializing = False
    End Sub

    Protected Overrides Async Sub OnShown(e As EventArgs)
        MyBase.OnShown(e)
        Await RescanAsync()
    End Sub

    Protected Overrides Sub OnFormClosing(e As FormClosingEventArgs)
        _rescanCts?.Cancel()
        MyBase.OnFormClosing(e)
    End Sub

    Protected Overrides Sub OnFormClosed(e As FormClosedEventArgs)
        ' Release the final CTS + cached font. A long-running viewer that
        ' triggered many rescans used to leak the CTS until GC caught up
        ' and the bold Font held a GDI handle until finalization.
        Try
            _rescanCts?.Dispose()
        Catch
        End Try
        _rescanCts = Nothing
        Try
            _hookedRowFont?.Dispose()
        Catch
        End Try
        _hookedRowFont = Nothing
        MyBase.OnFormClosed(e)
    End Sub

    ' ── Toolbar handlers ──────────────────────────────────────────────────────

    Private Async Sub BtnRescan_Click(sender As Object, e As EventArgs) Handles BtnRescan.Click
        Await RescanAsync()
    End Sub

    Private Sub CmbModule_SelectedIndexChanged(sender As Object, e As EventArgs) Handles CmbModule.SelectedIndexChanged
        If _initializing Then Return
        ' New module = new scan.  Fire-and-forget — the async void wrapper is safe here
        ' because RescanAsync catches its own exceptions and only touches the UI thread.
        RescanAsync().FireAndForget()
    End Sub

    Private Sub CmbSource_SelectedIndexChanged(sender As Object, e As EventArgs) Handles CmbSource.SelectedIndexChanged
        If _initializing Then Return
        ' Source toggle only changes how the already-loaded rows are presented,
        ' so no rescan needed — just re-filter.
        ApplyFilterAndBind()
    End Sub

    Private Sub TxtFilter_TextChanged(sender As Object, e As EventArgs) Handles TxtFilter.TextChanged
        If _initializing Then Return
        ApplyFilterAndBind()
    End Sub

    Private Sub ChkHookedOnly_CheckedChanged(sender As Object, e As EventArgs) Handles ChkHookedOnly.CheckedChanged
        If _initializing Then Return
        ApplyFilterAndBind()
    End Sub

    ' ── Scan pipeline ─────────────────────────────────────────────────────────

    Private Async Function RescanAsync() As Task
        ' Cancel + dispose the previous CTS before replacing. The previous
        ' code only called .Cancel() and let the stale CTS get collected —
        ' a form that did many filter-driven rescans leaked one CTS per
        ' rescan until GC caught up.
        Dim previousCts = _rescanCts
        _rescanCts = New CancellationTokenSource()
        If previousCts IsNot Nothing Then
            Try
                previousCts.Cancel()
            Catch
            End Try
            previousCts.Dispose()
        End If
        Dim token = _rescanCts.Token

        Dim moduleLabel As String = CStr(CmbModule.SelectedItem)
        If String.IsNullOrEmpty(moduleLabel) Then Return

        ' Combo entries on WoW64 targets carry an "(x64)" / "(x86)" suffix so
        ' the analyst picks between the two ntdll copies deterministically.
        ' Strip the suffix to get the module short name, and translate it into
        ' the preferFullPath filter that ReadModuleExportPrologues uses to
        ' disambiguate.  System32\ is where the 64-bit copy lives, SysWOW64\
        ' is where the 32-bit copy lives — even on 64-bit Windows, both dirs
        ' show up in a WoW64 process's module list.
        Dim resolvedModule As String = moduleLabel
        Dim preferPath As String = Nothing
        Dim windowsDir As String = Environment.GetFolderPath(Environment.SpecialFolder.Windows)
        If moduleLabel.EndsWith(" (x64)", StringComparison.Ordinal) Then
            resolvedModule = moduleLabel.Substring(0, moduleLabel.Length - 6)
            preferPath = IO.Path.Combine(windowsDir, "System32") & IO.Path.DirectorySeparatorChar
        ElseIf moduleLabel.EndsWith(" (x86)", StringComparison.Ordinal) Then
            resolvedModule = moduleLabel.Substring(0, moduleLabel.Length - 6)
            preferPath = IO.Path.Combine(windowsDir, "SysWOW64") & IO.Path.DirectorySeparatorChar
        End If

        SetStatus($"Scanning {moduleLabel}...", Drawing.Color.DimGray)
        BtnRescan.Enabled = False
        Me.Cursor = Cursors.WaitCursor

        Try
            Dim pid As Integer = _targetPid
            Dim table As List(Of XExeAndXDll.SyscallEntry) = Nothing
            Await Task.Run(Sub()
                               table = XExeAndXDll.BuildSyscallTable(pid, resolvedModule, AddressOf AppUtils.Log, preferPath)
                           End Sub)

            ' BuildSyscallTable has no cancellation of its own, so the
            ' Task.Run runs to completion even when the user closed the
            ' form or kicked off a newer rescan. Bail without touching
            ' any Dgv / control state if we lost the race.
            If Me.IsDisposed OrElse token.IsCancellationRequested Then Return
            _fullTable = If(table, New List(Of XExeAndXDll.SyscallEntry)())
            ApplyFilterAndBind()

            Dim hookCount = _fullTable.Where(Function(r) r.IsHooked).Count()
            If _targetPid > 0 Then
                SetStatus($"{_fullTable.Count} syscall(s); {hookCount} hooked in PID {_targetPid}.",
                          If(hookCount > 0, Drawing.Color.Firebrick, Drawing.Color.ForestGreen))
            Else
                SetStatus($"{_fullTable.Count} syscall(s) parsed from disk.", Drawing.Color.ForestGreen)
            End If
        Catch ex As Exception
            If Not Me.IsDisposed Then
                SetStatus($"Scan failed: {ex.Message}", Drawing.Color.Firebrick)
            End If
            AppUtils.Log("Syscall", $"scan error: {ex}")
        Finally
            If Not Me.IsDisposed Then
                BtnRescan.Enabled = True
                Me.Cursor = Cursors.Default
            End If
        End Try
    End Function

    Private Sub ApplyFilterAndBind()
        If _fullTable Is Nothing Then Return

        Dim mode As String = If(CStr(CmbSource.SelectedItem), "Disk only")
        Dim showLive As Boolean = _targetPid > 0 AndAlso mode <> "Disk only"
        Dim onlyDiff As Boolean = mode = "Diff (hooks)"
        Dim onlyHooked As Boolean = ChkHookedOnly.Checked
        Dim filterText As String = TxtFilter.Text.Trim()

        ' Hide live-only columns in disk mode so the grid isn't padded with blanks.
        DgvSyscalls.Columns("colVa").Visible = showLive
        DgvSyscalls.Columns("colLiveBytes").Visible = showLive
        DgvSyscalls.Columns("colStatus").Visible = showLive OrElse Not (_targetPid > 0)

        Dim view = _fullTable.AsEnumerable()
        If onlyDiff Then view = view.Where(Function(r) r.IsHooked)
        If onlyHooked Then view = view.Where(Function(r) r.IsHooked)
        If Not String.IsNullOrEmpty(filterText) Then
            view = view.Where(Function(r) MatchesFilter(r.Name, filterText))
        End If

        DgvSyscalls.SuspendLayout()
        Try
            DgvSyscalls.Rows.Clear()
            Dim newRows As New List(Of DataGridViewRow)()
            For Each r In view
                Dim row As New DataGridViewRow()
                row.CreateCells(DgvSyscalls,
                                r.Name,
                                If(r.Ssn = -1, "?", r.Ssn.ToString()),
                                FormatSsnHex(r.Ssn),
                                $"0x{r.Rva:X8}",
                                If(r.RemoteVa = 0UL, "", $"0x{r.RemoteVa:X}"),
                                r.Status,
                                FormatBytes(r.DiskBytes),
                                If(showLive, FormatBytes(r.LiveBytes), ""))
                row.Tag = r
                If r.IsHooked Then
                    row.DefaultCellStyle.ForeColor = Drawing.Color.Firebrick
                    row.DefaultCellStyle.Font = GetHookedRowFont()
                End If
                newRows.Add(row)
            Next
            If newRows.Count > 0 Then DgvSyscalls.Rows.AddRange(newRows.ToArray())
        Finally
            DgvSyscalls.ResumeLayout()
        End Try
    End Sub

    ' Simple glob-style filter: '*' means any characters. Case-insensitive.
    ' Used verbatim as a plain substring when no '*' is present.
    Private Function MatchesFilter(name As String, pattern As String) As Boolean
        If String.IsNullOrEmpty(pattern) Then Return True
        If pattern.IndexOf("*"c) < 0 Then
            Return name.IndexOf(pattern, StringComparison.OrdinalIgnoreCase) >= 0
        End If
        Dim rx As String = "^" & System.Text.RegularExpressions.Regex.Escape(pattern).Replace("\*", ".*") & "$"
        Try
            Return System.Text.RegularExpressions.Regex.IsMatch(name, rx, RegularExpressions.RegexOptions.IgnoreCase)
        Catch
            Return False
        End Try
    End Function

    ' Modern Win11 WOW64 ntdll packs upper metadata bits above the kernel service
    ' index in `mov eax, imm32` (e.g. NtSaveKeyEx = 0x000E0193, where the low 16 bits
    ' 0x0193 are the actual SSN). Direct-syscall snippets still need the raw imm32
    ' (that's what goes in eax), but the grid showing 917907 next to NtAccessCheck=0
    ' is confusing. For values that fit in 16 bits, display as before; otherwise
    ' show the masked SSN with the raw imm32 in parens for reference.
    Private Shared Function FormatSsnHex(ssn As Integer) As String
        If ssn = -1 Then Return "?"
        If (ssn And Not &HFFFF) = 0 Then Return $"0x{ssn:X4}"
        Return $"0x{ssn And &HFFFF:X4} (raw 0x{ssn:X})"
    End Function

    Private Shared Function FormatBytes(b As Byte()) As String
        If b Is Nothing OrElse b.Length = 0 Then Return ""
        Dim n = Math.Min(b.Length, 16)  ' 16 bytes is enough to eyeball a stub prologue
        Dim sb As New StringBuilder(n * 3)
        For i As Integer = 0 To n - 1
            If i > 0 Then sb.Append(" "c)
            sb.Append(b(i).ToString("X2"))
        Next
        Return sb.ToString()
    End Function

    ' ── Context menu ──────────────────────────────────────────────────────────

    Private Sub DgvContextMenu_Opening(sender As Object, e As System.ComponentModel.CancelEventArgs) _
                                       Handles DgvContextMenu.Opening
        DgvContextMenu.Items.Clear()

        Dim row = GetSelectedRow()
        Dim entry As XExeAndXDll.SyscallEntry = Nothing
        Dim hasDisk As Boolean = False
        Dim hasLive As Boolean = False
        If row IsNot Nothing Then
            entry = TryCast(row.Tag, XExeAndXDll.SyscallEntry)
            If entry IsNot Nothing Then
                hasDisk = entry.DiskBytes IsNot Nothing AndAlso entry.DiskBytes.Length > 0
                hasLive = entry.LiveBytes IsNot Nothing AndAlso entry.LiveBytes.Length > 0
            End If
        End If

        Dim mDisasmDisk = DgvContextMenu.Items.Add("Disassemble stub (disk)", Nothing, AddressOf CtxDisasmDisk)
        mDisasmDisk.Enabled = hasDisk
        Dim mDisasmLive = DgvContextMenu.Items.Add("Disassemble stub (live)", Nothing, AddressOf CtxDisasmLive)
        mDisasmLive.Enabled = hasLive

        DgvContextMenu.Items.Add(New ToolStripSeparator())

        ' Feeds the snippet pipeline: pastes the disk copy (unhooked) of the
        ' stub as a C array so a snippet can direct-syscall the bytes or pull
        ' the SSN out of byte 4 for an indirect-syscall bypass.
        Dim mCopyC = DgvContextMenu.Items.Add("Copy stub as C bytes", Nothing, AddressOf CtxCopyAsCBytes)
        mCopyC.Enabled = hasDisk OrElse hasLive

        ' Ready-to-paste for the snippet's DirectSyscall() macro — the header
        ' block below drives real, type-safe direct syscalls from C++ snippets.
        Dim mCopyDef = DgvContextMenu.Items.Add("Copy SSN as C #define", Nothing, AddressOf CtxCopySsnDefine)
        mCopyDef.Enabled = entry IsNot Nothing AndAlso entry.Ssn >= 0

        ' Indirect syscall path: any clean stub in ntdll contains a "0F 05 C3"
        ' triplet at a fixed offset within the stub.  Row RVA + that offset =
        ' the RVA of a reusable gadget for IndirectSyscall().  Only offered on
        ' clean rows because a hooked stub's live bytes won't have 0F 05 in the
        ' expected position (though the disk copy still would — we scan disk).
        Dim gadgetOffset As Integer = -1
        If entry IsNot Nothing AndAlso entry.DiskBytes IsNot Nothing Then
            gadgetOffset = FindSyscallGadgetOffset(entry.DiskBytes)
        End If
        Dim mCopyGadget = DgvContextMenu.Items.Add("Copy gadget RVA as C #define", Nothing, AddressOf CtxCopyGadgetRva)
        mCopyGadget.Enabled = gadgetOffset >= 0

        DgvContextMenu.Items.Add("Export all SSNs as C header...", Nothing, AddressOf CtxExportSsnHeader)

        DgvContextMenu.Items.Add(New ToolStripSeparator())

        ' Push a syscall row straight into SnippetCallForm with the matching
        ' direct/indirect-syscall snippet template preloaded — the SSN name
        ' substituted in, so the user only needs to fill in the real arg shape
        ' for that syscall.  Requires an attached PID (the snippet has to be
        ' injected somewhere) and a known SSN.  Indirect additionally requires
        ' a clean gadget in the disk stub.
        Dim mOpenDirect = DgvContextMenu.Items.Add("Open in Call Form (direct syscall)", Nothing, AddressOf CtxOpenInCallFormDirect)
        mOpenDirect.Enabled = _targetPid > 0 AndAlso entry IsNot Nothing AndAlso entry.Ssn >= 0
        Dim mOpenIndirect = DgvContextMenu.Items.Add("Open in Call Form (indirect syscall)", Nothing, AddressOf CtxOpenInCallFormIndirect)
        mOpenIndirect.Enabled = _targetPid > 0 AndAlso entry IsNot Nothing AndAlso entry.Ssn >= 0 AndAlso gadgetOffset >= 0

        ' Grid-wide "Search" was removed — the Filter box at the top of the
        ' form does the same job in place, without a second modal dialog.
        ' "Export to JSON" moved to the toolbar (BtnExport) for visibility.
    End Sub

    Private Function GetSelectedRow() As DataGridViewRow
        If DgvSyscalls.CurrentRow IsNot Nothing AndAlso DgvSyscalls.CurrentRow.Index >= 0 Then
            Return DgvSyscalls.CurrentRow
        End If
        Return Nothing
    End Function

    Private Function SelectedEntry() As XExeAndXDll.SyscallEntry
        Dim row = GetSelectedRow()
        If row Is Nothing Then Return Nothing
        Return TryCast(row.Tag, XExeAndXDll.SyscallEntry)
    End Function

    Private Sub CtxDisasmDisk(sender As Object, e As EventArgs)
        Dim entry = SelectedEntry()
        If entry Is Nothing OrElse entry.DiskBytes Is Nothing Then Return
        ShowStubDisassembly(entry, entry.DiskBytes, "disk")
    End Sub

    Private Sub CtxDisasmLive(sender As Object, e As EventArgs)
        Dim entry = SelectedEntry()
        If entry Is Nothing OrElse entry.LiveBytes Is Nothing Then Return
        ShowStubDisassembly(entry, entry.LiveBytes, "live")
    End Sub

    Private Sub ShowStubDisassembly(entry As XExeAndXDll.SyscallEntry, bytes As Byte(), source As String)
        ' Bitness heuristic: canonical x64 stub starts with 4C 8B D1.  Anything
        ' else (bare mov eax, imm32) is a Wow64 or x86 stub — decode as 32-bit
        ' since a bare "mov eax; call edx" pattern decodes correctly in both
        ' modes but the operand widths only look right at 32-bit.
        Dim bitness As Integer = 64
        If bytes.Length < 3 OrElse Not (bytes(0) = &H4C AndAlso bytes(1) = &H8B AndAlso bytes(2) = &HD1) Then
            If _targetPid > 0 AndAlso XExeAndXDll.IsRemoteProcess32Bit(_targetPid) Then bitness = 32
        End If

        Try
            Dim startVa As ULong = If(source = "live" AndAlso entry.RemoteVa <> 0UL, entry.RemoteVa, CULng(entry.Rva))
            Dim instrs = PeInspector.DisassembleBytes(bytes, startVa, bitness, 0, 32)
            If instrs Is Nothing OrElse instrs.Count = 0 Then
                AppUtils.Log("Syscall", $"no instructions decoded for {entry.Name}.")
                Return
            End If

            If _disasmForm Is Nothing OrElse _disasmForm.IsDisposed Then
                _disasmForm = New DisassemblerForm() With {
                    .StartPosition = FormStartPosition.Manual,
                    .Location = New Drawing.Point(Me.Left + 60, Me.Top - 100)
                }
                AddHandler _disasmForm.FormClosed, Sub(s, args) _disasmForm = Nothing
            End If

            Dim title = $"{entry.Name} — {source} stub"
            _disasmForm.LoadData(instrs, title, Nothing)

            If Not _disasmForm.Visible Then
                _disasmForm.Show()
            Else
                If _disasmForm.WindowState = FormWindowState.Minimized Then
                    _disasmForm.WindowState = FormWindowState.Normal
                End If
                _disasmForm.BringToFront()
            End If
        Catch ex As Exception
            AppUtils.Log("Syscall", $"disassemble error: {ex.Message}")
        End Try
    End Sub

    Private Sub CtxCopyAsCBytes(sender As Object, e As EventArgs)
        Dim entry = SelectedEntry()
        If entry Is Nothing Then Return
        ' Prefer disk over live so the pasted bytes are the unhooked canonical
        ' prologue even when the row itself is flagged as hooked.
        Dim bytes = If(entry.DiskBytes, entry.LiveBytes)
        If bytes Is Nothing OrElse bytes.Length = 0 Then Return

        Dim sb As New StringBuilder()
        sb.Append($"// {entry.Name} — SSN 0x{Math.Max(entry.Ssn, 0):X4}").AppendLine()
        sb.Append($"unsigned char {entry.Name}_stub[{bytes.Length}] = {{").AppendLine()
        For i As Integer = 0 To bytes.Length - 1
            If i Mod 12 = 0 Then sb.Append("    ")
            sb.Append($"0x{bytes(i):X2}")
            If i < bytes.Length - 1 Then sb.Append(", ")
            If i Mod 12 = 11 Then sb.AppendLine()
        Next
        If bytes.Length Mod 12 <> 0 Then sb.AppendLine()
        sb.Append("};").AppendLine()

        Try
            Clipboard.SetText(sb.ToString())
            SetStatus($"Copied stub bytes for {entry.Name}.", Drawing.Color.ForestGreen)
        Catch ex As Exception
            SetStatus($"Clipboard error: {ex.Message}", Drawing.Color.Firebrick)
        End Try
    End Sub

    ' Returns the offset within the given stub bytes where "0F 05 C3" (syscall;
    ' ret) appears, or -1 if not found.  Any canonical Nt* stub has this
    ' triplet at a fixed offset relative to its start, but the offset varies
    ' by Windows build: 0x08 on old Windows (mov r10,rcx + mov eax,ssn),
    ' 0x12 on Win10+ with the hypervisor guard (adds test + jne 8 bytes).
    ' We scan the whole buffer instead of hardcoding so this works everywhere.
    Private Shared Function FindSyscallGadgetOffset(bytes As Byte()) As Integer
        If bytes Is Nothing OrElse bytes.Length < 3 Then Return -1
        For i As Integer = 0 To bytes.Length - 3
            If bytes(i) = &HF AndAlso bytes(i + 1) = &H5 AndAlso bytes(i + 2) = &HC3 Then
                Return i
            End If
        Next
        Return -1
    End Function

    Private Sub CtxCopyGadgetRva(sender As Object, e As EventArgs)
        Dim entry = SelectedEntry()
        If entry Is Nothing OrElse entry.DiskBytes Is Nothing Then Return
        Dim offset = FindSyscallGadgetOffset(entry.DiskBytes)
        If offset < 0 Then
            SetStatus("No 0F 05 C3 gadget found in the selected stub.", Drawing.Color.Firebrick)
            Return
        End If
        Dim gadgetRva As UInteger = entry.Rva + CUInt(offset)
        Dim line As String = $"#define NTDLL_SYSCALL_GADGET_RVA 0x{gadgetRva:X8}   // via {entry.Name} + 0x{offset:X}"
        Try
            Clipboard.SetText(line)
            SetStatus($"Copied: {line}", Drawing.Color.ForestGreen)
        Catch ex As Exception
            SetStatus($"Clipboard error: {ex.Message}", Drawing.Color.Firebrick)
        End Try
    End Sub

    ' The Nt/Zw dedupe merges display names as "NtFoo / ZwFoo" so the grid
    ' shows both aliases in one row.  That form is fine for the UI but not
    ' for C code: `#define NtFoo / ZwFoo_SSN 0x5` gets parsed as a
    ' macro whose replacement text is `/ ZwFoo_SSN 0x5`, then any later
    ' use of `NtFoo` in the compilation unit expands to that gibberish —
    ' which is exactly why every phnt Nt* function declaration blew up
    ' with `syntax error: '/'`.  SplitNames returns the individual
    ' identifiers so #define emission can produce one valid line per alias
    ' (both point at the same SSN in ntdll's table).
    Private Shared Function SplitNames(mergedName As String) As String()
        If String.IsNullOrEmpty(mergedName) Then Return New String() {}
        Return mergedName.Split({" / "}, StringSplitOptions.RemoveEmptyEntries)
    End Function

    ' Primary identifier from a merged display name — the Nt* alias when
    ' present (that's the phnt-canonical spelling), otherwise the first
    ' identifier in the list.
    Private Shared Function PrimaryName(mergedName As String) As String
        Dim parts = SplitNames(mergedName)
        If parts.Length = 0 Then Return mergedName
        For Each p In parts
            If p.StartsWith("Nt", StringComparison.Ordinal) Then Return p
        Next
        Return parts(0)
    End Function

    Private Sub CtxCopySsnDefine(sender As Object, e As EventArgs)
        Dim entry = SelectedEntry()
        If entry Is Nothing OrElse entry.Ssn < 0 Then Return
        ' Emit one #define per alias so both NtFoo_SSN and ZwFoo_SSN are
        ' usable; the clipboard status shows the primary for brevity.
        Dim sb As New System.Text.StringBuilder()
        For Each n In SplitNames(entry.Name)
            sb.AppendLine($"#define {n}_SSN 0x{entry.Ssn:X4}")
        Next
        If sb.Length = 0 Then sb.AppendLine($"#define {entry.Name}_SSN 0x{entry.Ssn:X4}")
        Try
            Clipboard.SetText(sb.ToString().TrimEnd())
            SetStatus($"Copied: #define {PrimaryName(entry.Name)}_SSN 0x{entry.Ssn:X4}", Drawing.Color.ForestGreen)
        Catch ex As Exception
            SetStatus($"Clipboard error: {ex.Message}", Drawing.Color.Firebrick)
        End Try
    End Sub

    ' Loads the direct- or indirect-syscall snippet template, substitutes the
    ' NtOpenProcess_SSN placeholder for the row's actual SSN name, and hands
    ' the result to a new SnippetCallForm. The args in the template body still
    ' reflect NtOpenProcess's signature — the user has to adapt those to the
    ' syscall they picked — so we prepend a one-line comment flagging that.
    Private Sub CtxOpenInCallFormDirect(sender As Object, e As EventArgs)
        OpenInCallFormWithTemplate("direct_syscall.cpp", "direct syscall")
    End Sub

    Private Sub CtxOpenInCallFormIndirect(sender As Object, e As EventArgs)
        OpenInCallFormWithTemplate("indirect_syscall.cpp", "indirect syscall")
    End Sub

    Private Sub OpenInCallFormWithTemplate(templateFileName As String, kindLabel As String)
        Dim entry = SelectedEntry()
        If entry Is Nothing OrElse entry.Ssn < 0 Then
            SetStatus($"No SSN on the selected row — can't build {kindLabel} template.", Drawing.Color.Firebrick)
            Return
        End If
        If _targetPid <= 0 Then
            SetStatus($"No attached PID — {kindLabel} snippets need a target process to inject into.", Drawing.Color.Firebrick)
            Return
        End If

        ' The Module combo may carry a "(x64)" / "(x86)" suffix on WoW64
        ' targets — strip it, SnippetCallForm wants the bare filename.
        Dim moduleLabel As String = If(CStr(CmbModule.SelectedItem), "ntdll.dll")
        If moduleLabel.EndsWith(" (x64)", StringComparison.Ordinal) OrElse
           moduleLabel.EndsWith(" (x86)", StringComparison.Ordinal) Then
            moduleLabel = moduleLabel.Substring(0, moduleLabel.Length - 6)
        End If

        Dim templatePath As String = IO.Path.Combine(Application.StartupPath, "Includes", "snippets", templateFileName)
        Dim templateText As String
        Try
            templateText = IO.File.ReadAllText(templatePath)
        Catch ex As Exception
            SetStatus($"Could not read {templateFileName}: {ex.Message}", Drawing.Color.Firebrick)
            Return
        End Try

        ' The template is written around NtOpenProcess as the example call.
        ' Swap the _SSN name and prepend a note so the user knows the arg
        ' shape below still needs to be adapted for their chosen syscall.
        ' Use PrimaryName so the emitted symbol is a single identifier —
        ' a merged "NtFoo / ZwFoo" display name would otherwise produce
        ' "NtFoo / ZwFoo_SSN", which isn't a valid C identifier.
        ' Local is deliberately NOT called "primaryName" — VB is case-
        ' insensitive, so shadowing the Shared function of the same name
        ' inside its own initializer trips BC42108.
        Dim primary As String = PrimaryName(entry.Name)
        Dim ssnName As String = $"{primary}_SSN"
        Dim rewritten As String = templateText.Replace("NtOpenProcess_SSN", ssnName)
        Dim header As String =
            $"// {kindLabel} template preloaded for {entry.Name} (SSN 0x{entry.Ssn:X4}) via the syscall viewer." & vbCrLf &
            $"// The arg list below reflects NtOpenProcess's signature — adapt it for {primary}." & vbCrLf & vbCrLf
        rewritten = header & rewritten

        Dim form = New SnippetCallForm With {
            .ProcessId = _targetPid,
            .DllName = moduleLabel,
            .FunctionName = entry.Name
        }
        form.Show()
        form.PreloadSnippet(rewritten, $"{kindLabel}: {entry.Name}", ".cpp")
    End Sub

    Private Sub CtxExportSsnHeader(sender As Object, e As EventArgs)
        If _fullTable Is Nothing OrElse _fullTable.Count = 0 Then
            SetStatus("Nothing to export — table is empty.", Drawing.Color.Firebrick)
            Return
        End If

        Dim moduleName As String = If(CStr(CmbModule.SelectedItem), "ntdll.dll")
        Dim defaultName As String = $"ssn_{IO.Path.GetFileNameWithoutExtension(moduleName)}.h"
        Using dlg As New SaveFileDialog() With {
            .Title = "Export SSN header for direct-syscall snippets",
            .Filter = "C header (*.h)|*.h|All Files (*.*)|*.*",
            .DefaultExt = "h",
            .FileName = defaultName,
            .OverwritePrompt = True,
            .AddExtension = True
        }
            If dlg.ShowDialog(Me) <> DialogResult.OK Then Return

            Try
                Using w As New IO.StreamWriter(dlg.FileName, False, System.Text.Encoding.ASCII)
                    w.WriteLine("// Auto-generated by ProcAnalyzer syscall viewer.")
                    w.WriteLine($"// Source module: {moduleName}")
                    w.WriteLine($"// Windows: {Environment.OSVersion.VersionString}")
                    w.WriteLine($"// Captured: {DateTime.Now:yyyy-MM-dd HH:mm:ss zzz}")
                    w.WriteLine("//")
                    w.WriteLine("// SSNs vary per Windows build.  Regenerate this header on the target")
                    w.WriteLine("// machine (or from the exact ntdll.dll copy you're targeting) before")
                    w.WriteLine("// shipping a snippet that hardcodes any of these values.")
                    w.WriteLine()
                    w.WriteLine("#pragma once")
                    w.WriteLine()

                    ' Look for a clean row whose disk stub contains a "0F 05 C3" triplet
                    ' and emit its RVA + offset as NTDLL_SYSCALL_GADGET_RVA so this one
                    ' header serves both DirectSyscall (needs SSNs) and IndirectSyscall
                    ' (needs SSNs + gadget RVA).  On x86 stubs the triplet won't be
                    ' present (SysWOW64\ntdll.dll uses `call fs:[0xC0]` instead of a
                    ' native `syscall` opcode), so the search returns -1 for every
                    ' row.  Emit the define anyway with value 0 in that case — the
                    ' x86 IndirectSyscallInit ignores the RVA and snapshots the
                    ' Wow64Transition thunk from the TEB instead — but the C
                    ' identifier must exist or snippets fail C2065 at compile time.
                    Dim gadgetRva As Integer = -1
                    Dim gadgetSource As String = ""
                    For Each r In _fullTable
                        Dim off = FindSyscallGadgetOffset(r.DiskBytes)
                        If off >= 0 Then
                            gadgetRva = CInt(r.Rva) + off
                            gadgetSource = $"{r.Name} + 0x{off:X}"
                            Exit For
                        End If
                    Next
                    If gadgetRva >= 0 Then
                        w.WriteLine($"#define NTDLL_SYSCALL_GADGET_RVA 0x{gadgetRva:X8}   // via {gadgetSource}")
                    Else
                        w.WriteLine("#define NTDLL_SYSCALL_GADGET_RVA 0   // no `syscall; ret` gadget in this module — expected on WoW64 (x86) ntdll; the x86 IndirectSyscallInit reads the transition thunk from TEB.WOW64_TIB[0xC0] and ignores this value")
                    End If
                    w.WriteLine()

                    ' Merged "NtFoo / ZwFoo" display names must be split into
                    ' one #define per alias — a single "#define NtFoo / ZwFoo_SSN"
                    ' would parse as a macro whose body starts with `/`, and
                    ' every subsequent NtFoo reference in phnt would expand
                    ' to garbage.  Emitting both aliases pointing at the same
                    ' SSN matches how they alias in ntdll's export table.
                    Dim written As Integer = 0
                    For Each r In _fullTable
                        If r.Ssn < 0 Then Continue For
                        Dim aliases = SplitNames(r.Name)
                        If aliases.Length = 0 Then
                            w.WriteLine($"#define {r.Name}_SSN 0x{r.Ssn:X4}")
                            written += 1
                        Else
                            For Each n In aliases
                                w.WriteLine($"#define {n}_SSN 0x{r.Ssn:X4}")
                                written += 1
                            Next
                        End If
                    Next
                    Dim gadgetNote = If(gadgetRva >= 0, $"; NTDLL_SYSCALL_GADGET_RVA=0x{gadgetRva:X8}", "; no gadget found")
                    SetStatus($"Wrote {written} SSN #define(s) to {IO.Path.GetFileName(dlg.FileName)}{gadgetNote}", Drawing.Color.ForestGreen)
                    AppUtils.Log("Syscall", $"Exported SSN header: {dlg.FileName} ({written} defines{gadgetNote})")
                End Using
            Catch ex As Exception
                SetStatus($"Export failed: {ex.Message}", Drawing.Color.Firebrick)
                AppUtils.Log("Syscall", $"SSN header export error: {ex}")
            End Try
        End Using
    End Sub

    Private Sub BtnExport_Click(sender As Object, e As EventArgs) Handles BtnExport.Click
        Dim filepicker As New SaveFileDialog() With {
            .Title = "Export Syscall Grid to JSON File",
            .Filter = "JSON Files (*.json)|*.json|All Files (*.*)|*.*",
            .DefaultExt = "json",
            .FileName = "syscalls.json",
            .OverwritePrompt = True,
            .AddExtension = True
        }
        If filepicker.ShowDialog(Me) <> DialogResult.OK Then Return

        Dim ok = AppUtils.ExportDgvToJsonFile(filepicker.FileName, DgvSyscalls, Me.Text)
        If ok Then
            AppUtils.Log("Syscall", $"Exported syscall grid to {filepicker.FileName}")
        Else
            AppUtils.Log("Syscall", $"Failed to export syscall grid to {filepicker.FileName}")
        End If
    End Sub

    ' ── Status helper (safe to call from any thread) ──────────────────────────

    Private Sub SetStatus(msg As String, color As Drawing.Color)
        If InvokeRequired Then
            Invoke(Sub() SetStatus(msg, color))
            Return
        End If
        LblStatus.Text = msg
        LblStatus.ForeColor = color
    End Sub
End Class
