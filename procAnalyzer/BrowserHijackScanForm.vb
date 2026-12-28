Option Strict Off
Option Infer On

Imports System.IO
Imports System.Text
Imports System.Threading.Tasks

' =============================================================================
' BrowserHijackScanForm — the UI over BrowserHijackScanner.
'
' Modelled on AutorunsForm (single filtered grid) rather than
' MalwareScanReportForm (which is PE-shaped with many structural tabs). The
' scanner runs off-thread; when it returns, the grid is populated with one row
' per Finding, coloured by severity. Bottom panel shows the currently selected
' finding's Detail + Remediation in full.
' =============================================================================
Public Class BrowserHijackScanForm
    Inherits Form

    Private ReadOnly _dgv As DataGridView
    Private ReadOnly _lblStatus As Label
    Private ReadOnly _lblManaged As Label
    Private ReadOnly _cboSev As ComboBox
    Private ReadOnly _cboCat As ComboBox
    Private ReadOnly _txtFilter As TextBox
    Private ReadOnly _btnScan As Button
    Private ReadOnly _btnExport As Button
    Private ReadOnly _btnCopy As Button
    Private ReadOnly _btnOpen As Button
    Private ReadOnly _btnFix As Button
    Private ReadOnly _btnLookupChrome As Button
    Private ReadOnly _btnLookupEdge As Button
    Private ReadOnly _gridMenu As ContextMenuStrip
    Private ReadOnly _miFix As ToolStripMenuItem
    Private ReadOnly _miOpenLoc As ToolStripMenuItem
    Private ReadOnly _miCopyRow As ToolStripMenuItem
    Private ReadOnly _txtDetail As TextBox
    Private ReadOnly _txtRemed As TextBox
    Private ReadOnly _tip As New ToolTip() With {.AutoPopDelay = 30000, .InitialDelay = 400, .ReshowDelay = 200}

    Private Const BaseTitle As String = "Browser Hijack Scanner"

    Private _result As BrowserHijackScanner.ScanResult

    Private ReadOnly _sevThresholds As BrowserHijackScanner.Severity() = {
        BrowserHijackScanner.Severity.Info, BrowserHijackScanner.Severity.Low,
        BrowserHijackScanner.Severity.Medium, BrowserHijackScanner.Severity.High,
        BrowserHijackScanner.Severity.Critical
    }

    Private Const AllCategories As String = "All categories"

    Public Sub New()
        Me.Text = BaseTitle
        Me.Size = New Drawing.Size(1200, 780)
        Me.MinimumSize = New Drawing.Size(900, 500)
        Me.StartPosition = FormStartPosition.CenterParent
        Me.Font = New Font("Segoe UI", 9.0!)

        Dim root As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill, .ColumnCount = 1, .RowCount = 5, .Padding = New Padding(6)
        }
        root.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        root.RowStyles.Add(New RowStyle(SizeType.AutoSize))     ' status
        root.RowStyles.Add(New RowStyle(SizeType.AutoSize))     ' filters
        root.RowStyles.Add(New RowStyle(SizeType.Percent, 60.0!))
        root.RowStyles.Add(New RowStyle(SizeType.Percent, 40.0!))
        root.RowStyles.Add(New RowStyle(SizeType.AutoSize))     ' buttons
        Me.Controls.Add(root)

        ' Row 0 — status line above, managed-device banner below (each full-width).
        ' The managed banner stays hidden (Visible=False) until a scan actually
        ' finds a managed device, so it doesn't claim any vertical space
        ' otherwise.
        Dim topPanel As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill, .ColumnCount = 1, .RowCount = 2, .AutoSize = True,
            .Margin = New Padding(0, 0, 0, 4)
        }
        topPanel.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        topPanel.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        topPanel.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        _lblStatus = New Label() With {.Dock = DockStyle.Fill, .AutoEllipsis = True,
                                       .Text = "Ready. Click 'Scan now' to begin."}
        _lblManaged = New Label() With {.Dock = DockStyle.Fill, .AutoEllipsis = True,
                                        .ForeColor = Color.DarkOrange, .Text = "",
                                        .Visible = False, .Margin = New Padding(0, 2, 0, 0)}
        topPanel.Controls.Add(_lblStatus, 0, 0)
        topPanel.Controls.Add(_lblManaged, 0, 1)
        root.Controls.Add(topPanel, 0, 0)

        ' Row 1 — filters
        Dim filterPanel As New FlowLayoutPanel() With {
            .Dock = DockStyle.Fill, .AutoSize = True, .WrapContents = False,
            .Margin = New Padding(0, 0, 0, 4)
        }
        filterPanel.Controls.Add(New Label() With {.Text = "Severity:", .Anchor = AnchorStyles.Left,
                                                    .TextAlign = ContentAlignment.MiddleLeft, .AutoSize = True,
                                                    .Margin = New Padding(0, 6, 4, 0)})
        _cboSev = New ComboBox() With {.DropDownStyle = ComboBoxStyle.DropDownList, .Width = 140,
                                        .Margin = New Padding(0, 3, 12, 0)}
        _cboSev.Items.AddRange(New Object() {"All (incl. Info)", "Low & above", "Medium & above",
                                             "High & above", "Critical only"})
        _cboSev.SelectedIndex = 1
        AddHandler _cboSev.SelectedIndexChanged, Sub() Repopulate()
        filterPanel.Controls.Add(_cboSev)

        filterPanel.Controls.Add(New Label() With {.Text = "Category:", .AutoSize = True,
                                                    .Margin = New Padding(0, 6, 4, 0)})
        _cboCat = New ComboBox() With {.DropDownStyle = ComboBoxStyle.DropDownList, .Width = 170,
                                        .Margin = New Padding(0, 3, 12, 0)}
        _cboCat.Items.Add(AllCategories)
        _cboCat.SelectedIndex = 0
        AddHandler _cboCat.SelectedIndexChanged, Sub() Repopulate()
        filterPanel.Controls.Add(_cboCat)

        _txtFilter = New TextBox() With {.Width = 300, .PlaceholderText = "Contains… (title, location, detail)",
                                          .Margin = New Padding(0, 3, 0, 0)}
        AddHandler _txtFilter.TextChanged, Sub() Repopulate()
        filterPanel.Controls.Add(_txtFilter)

        root.Controls.Add(filterPanel, 0, 1)

        ' Row 2 — findings grid
        _dgv = New DataGridView() With {
            .Dock = DockStyle.Fill, .ReadOnly = True,
            .AllowUserToAddRows = False, .AllowUserToDeleteRows = False,
            .AllowUserToResizeRows = False, .MultiSelect = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            .RowHeadersVisible = False,
            .AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None,
            .ClipboardCopyMode = DataGridViewClipboardCopyMode.EnableWithoutHeaderText
        }
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSev", .HeaderText = "Severity", .Width = 80})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colCat", .HeaderText = "Category", .Width = 100})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colTitle", .HeaderText = "Title", .Width = 380})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colLoc", .HeaderText = "Location", .Width = 550})
        AppUtils.EnableDoubleBuffering(_dgv)
        AddHandler _dgv.SelectionChanged, AddressOf Dgv_SelectionChanged
        AddHandler _dgv.CellDoubleClick, AddressOf Dgv_CellDoubleClick
        AddHandler _dgv.CellMouseDown, AddressOf Dgv_CellMouseDown

        ' Right-click menu on the grid. The items shadow their toolbar
        ' counterparts; right-clicking is generally quicker than reaching for
        ' the bottom button row, and the Fix item is the only entry-point that
        ' prompts before destroying anything.
        _gridMenu = New ContextMenuStrip()
        _miFix = New ToolStripMenuItem("Fix selected item…")
        _miOpenLoc = New ToolStripMenuItem("Open location")
        _miCopyRow = New ToolStripMenuItem("Copy row")
        AddHandler _miFix.Click, Sub() FixSelected()
        AddHandler _miOpenLoc.Click, Sub() OpenLocation(CurrentFinding())
        AddHandler _miCopyRow.Click, AddressOf OnCopy
        ' Enable/disable the items based on the current selection every time
        ' the menu opens — selection may have changed since the last paint.
        AddHandler _gridMenu.Opening, AddressOf GridMenu_Opening
        _gridMenu.Items.AddRange(New ToolStripItem() {
            _miFix, _miOpenLoc, New ToolStripSeparator(), _miCopyRow
        })
        _dgv.ContextMenuStrip = _gridMenu
        root.Controls.Add(_dgv, 0, 2)

        ' Row 3 — detail split (Detail | Remediation)
        Dim split As New SplitContainer() With {
            .Dock = DockStyle.Fill, .Orientation = Orientation.Vertical, .SplitterDistance = 700
        }
        _txtDetail = New TextBox() With {
            .Dock = DockStyle.Fill, .Multiline = True, .ReadOnly = True,
            .ScrollBars = ScrollBars.Both, .WordWrap = False,
            .Font = New Font("Consolas", 9.0!)
        }
        Dim leftPanel As New TableLayoutPanel() With {.Dock = DockStyle.Fill, .ColumnCount = 1, .RowCount = 2}
        leftPanel.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        leftPanel.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))
        leftPanel.Controls.Add(New Label() With {.Dock = DockStyle.Fill, .Text = "Detail",
                                                  .Font = New Font("Segoe UI", 9.0!, FontStyle.Bold)}, 0, 0)
        leftPanel.Controls.Add(_txtDetail, 0, 1)
        split.Panel1.Controls.Add(leftPanel)

        _txtRemed = New TextBox() With {
            .Dock = DockStyle.Fill, .Multiline = True, .ReadOnly = True,
            .ScrollBars = ScrollBars.Vertical, .WordWrap = True
        }
        Dim rightPanel As New TableLayoutPanel() With {.Dock = DockStyle.Fill, .ColumnCount = 1, .RowCount = 2}
        rightPanel.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        rightPanel.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))
        rightPanel.Controls.Add(New Label() With {.Dock = DockStyle.Fill, .Text = "How to fix",
                                                   .Font = New Font("Segoe UI", 9.0!, FontStyle.Bold)}, 0, 0)
        rightPanel.Controls.Add(_txtRemed, 0, 1)
        split.Panel2.Controls.Add(rightPanel)
        root.Controls.Add(split, 0, 3)

        ' Row 4 — buttons
        Dim btnRow As New FlowLayoutPanel() With {.Dock = DockStyle.Fill, .FlowDirection = FlowDirection.RightToLeft,
                                                   .AutoSize = True}
        _btnScan = New Button() With {.Text = "Scan now", .AutoSize = True}
        AddHandler _btnScan.Click, Sub() ScanAsync().FireAndForget()
        _btnExport = New Button() With {.Text = "Export…", .AutoSize = True, .Enabled = False}
        AddHandler _btnExport.Click, AddressOf OnExport
        _btnCopy = New Button() With {.Text = "Copy row", .AutoSize = True, .Enabled = False}
        AddHandler _btnCopy.Click, AddressOf OnCopy
        _btnOpen = New Button() With {.Text = "Open location", .AutoSize = True, .Enabled = False}
        AddHandler _btnOpen.Click, Sub() OpenLocation(CurrentFinding())
        _btnFix = New Button() With {.Text = "Fix…", .AutoSize = True, .Enabled = False}
        AddHandler _btnFix.Click, Sub() FixSelected()
        _btnLookupChrome = New Button() With {.Text = "Chrome Web Store…", .AutoSize = True, .Enabled = False}
        AddHandler _btnLookupChrome.Click, Sub() OpenExtensionStore(CurrentFinding(), ExtensionStore.ChromeWebStore)
        _btnLookupEdge = New Button() With {.Text = "Edge Add-ons…", .AutoSize = True, .Enabled = False}
        AddHandler _btnLookupEdge.Click, Sub() OpenExtensionStore(CurrentFinding(), ExtensionStore.EdgeAddOns)
        btnRow.Controls.Add(_btnScan)
        btnRow.Controls.Add(_btnExport)
        btnRow.Controls.Add(_btnCopy)
        btnRow.Controls.Add(_btnOpen)
        btnRow.Controls.Add(_btnFix)
        btnRow.Controls.Add(_btnLookupChrome)
        btnRow.Controls.Add(_btnLookupEdge)
        root.Controls.Add(btnRow, 0, 4)

        AddHandler Me.Shown, Sub() ScanAsync().FireAndForget()
    End Sub

    ' ── Scanning ───────────────────────────────────────────────────────────

    Private Async Function ScanAsync() As Task
        _btnScan.Enabled = False
        _btnExport.Enabled = False
        Me.Text = BaseTitle & " — Scanning…"
        SetStatus("Scanning…")
        _lblManaged.Text = ""
        _dgv.Rows.Clear()
        _txtDetail.Text = ""
        _txtRemed.Text = ""

        Dim r As BrowserHijackScanner.ScanResult = Nothing
        Try
            r = Await Task.Run(Function() BrowserHijackScanner.Scan(AddressOf StatusLog))
        Catch ex As Exception
            Me.Text = BaseTitle & " — scan failed"
            SetStatus($"Scan failed: {ex.Message}")
            _btnScan.Enabled = True
            Return
        End Try

        _result = r
        RefreshCategoryFilter()
        ' When the scan turned up nothing above Info level, drop the default
        ' Low-and-above filter so the scan-summary row is visible immediately.
        ' Otherwise a clean-machine scan shows an empty grid and looks broken.
        Dim actionableCount = r.Findings.Where(Function(f) f.Severity > BrowserHijackScanner.Severity.Info).Count()
        If actionableCount = 0 AndAlso _cboSev.SelectedIndex > 0 Then
            _cboSev.SelectedIndex = 0    ' triggers Repopulate via SelectedIndexChanged
        Else
            Repopulate()
        End If

        Dim crit = r.CountBySeverity(BrowserHijackScanner.Severity.Critical)
        Dim high = r.CountBySeverity(BrowserHijackScanner.Severity.High)
        Dim med = r.CountBySeverity(BrowserHijackScanner.Severity.Medium)
        Dim low = r.CountBySeverity(BrowserHijackScanner.Severity.Low)
        Dim info = r.CountBySeverity(BrowserHijackScanner.Severity.Info)
        Dim actionable = crit + high + med + low
        Dim summarySuffix = If(info > 0 AndAlso _cboSev.SelectedIndex > 0,
            $"   ({info} info row(s) — pick 'All (incl. Info)' to see the scan summary)", "")
        SetStatus($"Scan complete — {actionable} actionable finding(s):  " &
                  $"{crit} critical, {high} high, {med} medium, {low} low.  " &
                  $"({r.InspectedProfiles.Count} browser profile(s) inspected, " &
                  $"{r.Errors.Count} probe error(s)).  " &
                  $"Elapsed {(r.CompletedUtc - r.StartedUtc).TotalSeconds:F1}s" & summarySuffix)
        Me.Text = $"{BaseTitle} — {crit}C / {high}H / {med}M / {low}L"
        If r.IsManagedDevice Then
            _lblManaged.Text = $"⚠ Managed device: {r.ManagedReason} — policy/CA findings downgraded."
            _lblManaged.Visible = True
        Else
            _lblManaged.Visible = False
        End If
        _btnScan.Enabled = True
        _btnExport.Enabled = r.Findings.Count > 0
    End Function

    Private Sub StatusLog(msg As String)
        If Me.InvokeRequired Then
            Me.BeginInvoke(Sub() SetStatus(msg))
        Else
            SetStatus(msg)
        End If
        AppUtils.Log("BrowserHijack", msg)
    End Sub

    ' The status label uses AutoEllipsis, so its full text is invisible once the
    ' form is narrow enough to clip it. Mirror every write into a ToolTip so
    ' hovering the label always shows the whole line.
    Private Sub SetStatus(text As String)
        _lblStatus.Text = text
        _tip.SetToolTip(_lblStatus, text)
    End Sub

    ' ── Grid population ────────────────────────────────────────────────────

    Private Sub RefreshCategoryFilter()
        Dim prev = If(_cboCat.SelectedItem?.ToString(), AllCategories)
        _cboCat.Items.Clear()
        _cboCat.Items.Add(AllCategories)
        If _result IsNot Nothing Then
            For Each c In _result.Findings.Select(Function(f) f.Category).Distinct().OrderBy(Function(x) x)
                _cboCat.Items.Add(c)
            Next
        End If
        Dim idx = _cboCat.Items.IndexOf(prev)
        _cboCat.SelectedIndex = If(idx < 0, 0, idx)
    End Sub

    Private Sub Repopulate()
        _dgv.Rows.Clear()
        If _result Is Nothing Then Return

        Dim minSev = _sevThresholds(Math.Max(0, _cboSev.SelectedIndex))
        Dim cat = If(_cboCat.SelectedItem?.ToString(), AllCategories)
        Dim needle = _txtFilter.Text.Trim()

        Dim rows = _result.Findings.
            Where(Function(f) f.Severity >= minSev).
            Where(Function(f) cat = AllCategories OrElse f.Category = cat).
            Where(Function(f) String.IsNullOrEmpty(needle) OrElse
                              f.Title.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0 OrElse
                              f.Location.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0 OrElse
                              f.Detail.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0).
            OrderByDescending(Function(f) f.Severity).
            ThenBy(Function(f) f.Category).ToList()

        For Each f In rows
            Dim idx = _dgv.Rows.Add(f.Severity.ToString(), f.Category, f.Title, f.Location)
            _dgv.Rows(idx).Tag = f
            _dgv.Rows(idx).DefaultCellStyle.BackColor = ColorForSeverity(f.Severity)
            If f.Severity >= BrowserHijackScanner.Severity.High Then
                _dgv.Rows(idx).DefaultCellStyle.ForeColor = Color.White
            End If
        Next

        ' WinForms auto-selects the first row as it's added, so SelectionChanged
        ' already fired ONCE — but that was before the loop above set the row's
        ' .Tag. The handler read Nothing and blanked the detail panes. Kick it
        ' once now that every row has its Tag populated.
        Dgv_SelectionChanged(_dgv, EventArgs.Empty)
    End Sub

    Private Function ColorForSeverity(sev As BrowserHijackScanner.Severity) As Color
        Select Case sev
            Case BrowserHijackScanner.Severity.Critical : Return Color.FromArgb(140, 20, 20)
            Case BrowserHijackScanner.Severity.High : Return Color.FromArgb(180, 90, 20)
            Case BrowserHijackScanner.Severity.Medium : Return Color.FromArgb(150, 130, 20)
            Case BrowserHijackScanner.Severity.Low : Return Color.FromArgb(40, 93, 120)
            Case Else : Return SystemColors.Window
        End Select
    End Function

    ' ── Selection & actions ────────────────────────────────────────────────

    Private Function CurrentFinding() As BrowserHijackScanner.Finding
        If _dgv.CurrentRow Is Nothing Then Return Nothing
        Return TryCast(_dgv.CurrentRow.Tag, BrowserHijackScanner.Finding)
    End Function

    Private Sub Dgv_SelectionChanged(sender As Object, e As EventArgs)
        Dim f = CurrentFinding()
        If f Is Nothing Then
            _txtDetail.Text = ""
            _txtRemed.Text = ""
            _btnCopy.Enabled = False
            _btnOpen.Enabled = False
            _btnFix.Enabled = False
            _btnLookupChrome.Enabled = False
            _btnLookupEdge.Enabled = False
            Return
        End If
        _txtDetail.Text = $"[{f.Severity}]  {f.Category}: {f.Title}" & vbCrLf &
                          $"Location: {f.Location}" & vbCrLf & vbCrLf & f.Detail
        _txtRemed.Text = f.Remediation
        _btnCopy.Enabled = True
        _btnOpen.Enabled = LooksLikePath(f.Location) OrElse LooksLikeRegPath(f.Location)
        _btnFix.Enabled = f.FixAction <> BrowserHijackScanner.FixKind.None
        Dim hasId = Not String.IsNullOrEmpty(TryExtractExtensionId(f))
        _btnLookupChrome.Enabled = hasId
        _btnLookupEdge.Enabled = hasId
    End Sub

    ' Right-click should put focus on the row under the cursor BEFORE the
    ' context menu opens — otherwise the menu operates on whatever row was
    ' selected before, which is almost never what the analyst meant.
    Private Sub Dgv_CellMouseDown(sender As Object, e As DataGridViewCellMouseEventArgs)
        If e.Button <> MouseButtons.Right OrElse e.RowIndex < 0 Then Return
        _dgv.ClearSelection()
        _dgv.Rows(e.RowIndex).Selected = True
        _dgv.CurrentCell = _dgv.Rows(e.RowIndex).Cells(e.ColumnIndex)
    End Sub

    Private Sub GridMenu_Opening(sender As Object, e As ComponentModel.CancelEventArgs)
        Dim f = CurrentFinding()
        If f Is Nothing Then
            e.Cancel = True
            Return
        End If
        Dim fixable = f.FixAction <> BrowserHijackScanner.FixKind.None
        _miFix.Enabled = fixable
        _miFix.Text = If(fixable, "Fix selected item…", "Fix selected item  (not auto-fixable)")
        _miOpenLoc.Enabled = LooksLikePath(f.Location) OrElse LooksLikeRegPath(f.Location)
    End Sub

    ' Core fix flow. Describes exactly what will be touched, prompts for
    ' confirmation, runs TryFix off the UI thread (registry and schtasks calls
    ' can occasionally stall), reports the outcome, and on success removes
    ' the row from both the grid and the backing ScanResult so filters stay
    ' consistent.
    Private Async Sub FixSelected()
        Dim f = CurrentFinding()
        If f Is Nothing Then Return
        If f.FixAction = BrowserHijackScanner.FixKind.None Then
            MessageBox.Show(Me, "This finding has no automatic fix. Use 'Open location' to fix it manually.",
                            "Fix selected item", MessageBoxButtons.OK, MessageBoxIcon.Information)
            Return
        End If

        Dim preview = BrowserHijackScanner.DescribeFix(f)
        Dim previewText = If(preview.Count = 0, "(no steps described)",
                             String.Join(vbCrLf, preview.Select(Function(s) "  • " & s)))
        Dim prompt = $"About to apply the auto-fix for:" & vbCrLf & vbCrLf &
                     $"[{f.Severity}] {f.Category}: {f.Title}" & vbCrLf & vbCrLf &
                     $"The following step(s) will run:" & vbCrLf & previewText & vbCrLf & vbCrLf &
                     "Proceed?  (This cannot be undone from this app.)"
        Dim answer = MessageBox.Show(Me, prompt, "Confirm fix",
                                      MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                                      MessageBoxDefaultButton.Button2)
        If answer <> DialogResult.Yes Then Return

        _btnFix.Enabled = False
        Dim outcome As BrowserHijackScanner.FixOutcome = Nothing
        Try
            outcome = Await Task.Run(Function() BrowserHijackScanner.TryFix(f))
        Catch ex As Exception
            outcome = New BrowserHijackScanner.FixOutcome With {.Success = False, .Message = ex.Message}
        End Try

        If outcome.Success Then
            AppUtils.Log("BrowserHijack", $"Fix applied: {f.Category}/{f.Title} — {outcome.Message.Replace(vbCrLf, " | ")}")
            MessageBox.Show(Me, outcome.Message, "Fix applied",
                            MessageBoxButtons.OK, MessageBoxIcon.Information)
            ' Drop the fixed finding from the result + grid; a re-scan would
            ' do the same, but immediate removal gives the user feedback and
            ' prevents accidentally re-fixing the same thing.
            If _result IsNot Nothing Then _result.Findings.Remove(f)
            Dim row = _dgv.CurrentRow
            If row IsNot Nothing Then _dgv.Rows.Remove(row)
            SetStatus($"Fixed: {f.Title}")
        Else
            Dim header = If(outcome.RequiresAdmin,
                            "Fix needs administrator rights. Re-launch procAnalyzer as admin and retry." & vbCrLf & vbCrLf,
                            "")
            MessageBox.Show(Me, header & outcome.Message, "Fix failed",
                            MessageBoxButtons.OK, MessageBoxIcon.Warning)
            SetStatus($"Fix failed: {f.Title}")
        End If
        _btnFix.Enabled = CurrentFinding() IsNot Nothing AndAlso
                          CurrentFinding().FixAction <> BrowserHijackScanner.FixKind.None
    End Sub

    ' Extracts a 32-char lowercase extension ID from the selected finding, if
    ' one is present. We check Detail first (the enriched text has 'ID:' or
    ' 'ID / name:' lines), then Location (sideload findings carry the ID in
    ' the registry path and settings findings in '(extensions.settings.<id>)').
    Private Shared ReadOnly _extIdRe As New System.Text.RegularExpressions.Regex(
        "\b[a-p]{32}\b", System.Text.RegularExpressions.RegexOptions.Compiled)

    Private Function TryExtractExtensionId(f As BrowserHijackScanner.Finding) As String
        If f Is Nothing Then Return Nothing
        If f.Category <> "Extension" Then Return Nothing
        For Each src In {f.Detail, f.Location, f.Title}
            If String.IsNullOrEmpty(src) Then Continue For
            Dim m = _extIdRe.Match(src)
            If m.Success Then Return m.Value.ToLowerInvariant()
        Next
        Return Nothing
    End Function

    Private Enum ExtensionStore
        ChromeWebStore
        EdgeAddOns
    End Enum

    Private Sub OpenExtensionStore(f As BrowserHijackScanner.Finding, store As ExtensionStore)
        Dim id = TryExtractExtensionId(f)
        If String.IsNullOrEmpty(id) Then Return
        Dim url As String
        Select Case store
            Case ExtensionStore.ChromeWebStore
                url = $"https://chromewebstore.google.com/detail/{id}"
            Case Else
                ' Edge Add-ons uses its own ID namespace, so this will often 404
                ' for a Chrome-only ID. We still open it because the user asked
                ' "what is this ID?" and either store might know.
                url = $"https://microsoftedge.microsoft.com/addons/detail/{id}"
        End Select
        Try
            Process.Start(New ProcessStartInfo(url) With {.UseShellExecute = True})
        Catch ex As Exception
            MessageBox.Show(Me, $"Failed to open browser: {ex.Message}", "Online lookup",
                            MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End Try
    End Sub

    Private Sub Dgv_CellDoubleClick(sender As Object, e As DataGridViewCellEventArgs)
        If e.RowIndex < 0 Then Return
        OpenLocation(CurrentFinding())
    End Sub

    Private Function LooksLikePath(s As String) As Boolean
        If String.IsNullOrEmpty(s) Then Return False
        Return s.Length > 3 AndAlso (s(1) = ":"c OrElse s.StartsWith("\\"))
    End Function

    Private Function LooksLikeRegPath(s As String) As Boolean
        If String.IsNullOrEmpty(s) Then Return False
        Return s.StartsWith("HKLM\", StringComparison.OrdinalIgnoreCase) OrElse
               s.StartsWith("HKCU\", StringComparison.OrdinalIgnoreCase) OrElse
               s.StartsWith("LocalMachine\", StringComparison.OrdinalIgnoreCase) OrElse
               s.StartsWith("CurrentUser\", StringComparison.OrdinalIgnoreCase)
    End Function

    Private Sub OpenLocation(f As BrowserHijackScanner.Finding)
        If f Is Nothing Then Return
        Dim loc = f.Location
        Try
            ' Trim any "  (something)" annotation the scanner appended.
            Dim parenIx = loc.IndexOf("  (")
            If parenIx > 0 Then loc = loc.Substring(0, parenIx)

            If LooksLikePath(loc) Then
                Dim toShow = loc
                Dim isDir = Directory.Exists(loc)
                If Not isDir AndAlso File.Exists(loc) Then
                    Process.Start("explorer.exe", $"/select,""{loc}""")
                    Return
                End If
                If isDir Then
                    Process.Start("explorer.exe", $"""{loc}""")
                    Return
                End If
                ' File missing — open the parent folder if it exists.
                Dim parent = Path.GetDirectoryName(loc)
                If Not String.IsNullOrEmpty(parent) AndAlso Directory.Exists(parent) Then
                    Process.Start("explorer.exe", $"""{parent}""")
                    Return
                End If
            ElseIf LooksLikeRegPath(loc) Then
                OpenRegedit(loc)
            End If
        Catch ex As Exception
            MessageBox.Show(Me, $"Failed to open '{loc}': {ex.Message}", "Open location",
                            MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End Try
    End Sub

    ' regedit remembers its last-viewed key in HKCU\...\Regedit\LastKey; setting
    ' that value then launching regedit is the standard "jump to this key" trick.
    Private Sub OpenRegedit(regPath As String)
        Try
            Dim expanded = regPath
            expanded = expanded.Replace("HKLM\", "HKEY_LOCAL_MACHINE\")
            expanded = expanded.Replace("HKCU\", "HKEY_CURRENT_USER\")
            expanded = expanded.Replace("LocalMachine\", "HKEY_LOCAL_MACHINE\")
            expanded = expanded.Replace("CurrentUser\", "HKEY_CURRENT_USER\")
            ' Drop trailing "\value" annotations the scanner sometimes includes.
            Dim slashIx = expanded.LastIndexOf("\"c)
            Using k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(
                "Software\Microsoft\Windows\CurrentVersion\Applets\Regedit")
                k.SetValue("LastKey", "Computer\" & expanded)
            End Using
            Process.Start("regedit.exe")
        Catch ex As Exception
            MessageBox.Show(Me, $"regedit jump failed: {ex.Message}", "Open in regedit",
                            MessageBoxButtons.OK, MessageBoxIcon.Warning)
        End Try
    End Sub

    Private Sub OnCopy(sender As Object, e As EventArgs)
        Dim f = CurrentFinding()
        If f Is Nothing Then Return
        Try
            Clipboard.SetText(
                $"[{f.Severity}] {f.Category}: {f.Title}" & vbCrLf &
                $"Location: {f.Location}" & vbCrLf & vbCrLf &
                f.Detail & vbCrLf & vbCrLf &
                $"How to fix: {f.Remediation}")
        Catch ex As Exception
            ' Match every other Try/Catch in this file — a silent swallow
            ' hid clipboard failures (STA shutdown, locked clipboard,
            ' remote-session restrictions) from the analyst.
            AppUtils.Log("BrowserHijack", $"Clipboard copy failed: {ex.Message}")
        End Try
    End Sub

    Private Sub OnExport(sender As Object, e As EventArgs)
        If _result Is Nothing Then Return
        Using dlg As New SaveFileDialog() With {
            .Filter = "Text report (*.txt)|*.txt|CSV (*.csv)|*.csv|JSON (*.json)|*.json",
            .FileName = $"browser_hijack_scan_{DateTime.Now:yyyyMMdd_HHmmss}.txt"
        }
            If dlg.ShowDialog(Me) <> DialogResult.OK Then Return
            Try
                Select Case Path.GetExtension(dlg.FileName).ToLowerInvariant()
                    Case ".csv" : File.WriteAllText(dlg.FileName, BuildCsv())
                    Case ".json" : File.WriteAllText(dlg.FileName, BuildJson())
                    Case Else : File.WriteAllText(dlg.FileName, BuildTextReport())
                End Select
            Catch ex As Exception
                MessageBox.Show(Me, $"Export failed: {ex.Message}", "Export",
                                MessageBoxButtons.OK, MessageBoxIcon.Warning)
            End Try
        End Using
    End Sub

    Private Function BuildTextReport() As String
        Dim sb As New StringBuilder()
        sb.AppendLine("Browser Hijack Scan Report")
        sb.AppendLine($"Started:   {_result.StartedUtc:u}")
        sb.AppendLine($"Completed: {_result.CompletedUtc:u}")
        sb.AppendLine($"Managed:   {_result.IsManagedDevice}  {_result.ManagedReason}")
        sb.AppendLine($"Findings:  {_result.Findings.Count}   (Critical={_result.CountBySeverity(BrowserHijackScanner.Severity.Critical)}, " &
                      $"High={_result.CountBySeverity(BrowserHijackScanner.Severity.High)}, " &
                      $"Medium={_result.CountBySeverity(BrowserHijackScanner.Severity.Medium)}, " &
                      $"Low={_result.CountBySeverity(BrowserHijackScanner.Severity.Low)}, " &
                      $"Info={_result.CountBySeverity(BrowserHijackScanner.Severity.Info)})")
        sb.AppendLine()
        sb.AppendLine("Inspected browser profiles:")
        For Each p In _result.InspectedProfiles
            sb.AppendLine($"  {p}")
        Next
        sb.AppendLine()
        For Each f In _result.Findings.OrderByDescending(Function(x) x.Severity).ThenBy(Function(x) x.Category)
            sb.AppendLine("──────────────────────────────────────────────────────────────")
            sb.AppendLine($"[{f.Severity}] {f.Category}: {f.Title}")
            sb.AppendLine($"Location: {f.Location}")
            If Not String.IsNullOrEmpty(f.Detail) Then
                sb.AppendLine("Detail:")
                For Each ln In f.Detail.Split({vbCrLf, vbLf}, StringSplitOptions.None)
                    sb.AppendLine($"  {ln}")
                Next
            End If
            If Not String.IsNullOrEmpty(f.Remediation) Then
                sb.AppendLine($"Fix: {f.Remediation}")
            End If
        Next
        If _result.Errors.Count > 0 Then
            sb.AppendLine()
            sb.AppendLine("Probe errors:")
            For Each e In _result.Errors : sb.AppendLine($"  {e}") : Next
        End If
        Return sb.ToString()
    End Function

    Private Function BuildCsv() As String
        Dim sb As New StringBuilder()
        sb.AppendLine("Severity,Category,Title,Location,Detail,Remediation")
        For Each f In _result.Findings
            sb.AppendLine(String.Join(",", {
                CsvCell(f.Severity.ToString()),
                CsvCell(f.Category), CsvCell(f.Title),
                CsvCell(f.Location), CsvCell(f.Detail), CsvCell(f.Remediation)}))
        Next
        Return sb.ToString()
    End Function

    Private Function CsvCell(s As String) As String
        If s Is Nothing Then Return """"""
        Return """" & s.Replace("""", """""").Replace(vbCr, " ").Replace(vbLf, " ") & """"
    End Function

    Private Function BuildJson() As String
        Dim opts As New System.Text.Json.JsonSerializerOptions With {.WriteIndented = True}
        Return System.Text.Json.JsonSerializer.Serialize(_result, opts)
    End Function

End Class
