Imports System.Globalization
Imports System.IO
Imports System.Threading.Tasks

' Modeless resolver form for reversing API hashes stored in shellcode/loaders.
' Two-column form: input on the left, matches DGV on the right.
'
' Scope options (top row):
'   - System DLLs   — the DefaultSystemDllPaths set from ApiHashResolver
'   - This module   — the DLL path passed to the constructor (from a right-click)
'   - Loaded (PID)  — every module currently mapped into the given process
'   - Add DLL...    — user picks a file to append to the set
'
' Algorithm dropdown lists the built-in shapes plus "All algorithms" for the
' "I don't know" case, plus "Custom..." which pops open the custom-spec panel.
Public Class ApiHashResolverForm
    Inherits Form

    ' ── State ─────────────────────────────────────────────────────────────────

    Private ReadOnly _initialModulePath As String
    Private ReadOnly _initialHashText As String
    Private ReadOnly _initialPid As Integer          ' -1 = no live-process scope
    Private ReadOnly _extraDlls As New List(Of String)()
    Private _customSpec As ApiHashResolver.CustomHashSpec = Nothing
    Private _busy As Boolean = False

    ' ── Controls ──────────────────────────────────────────────────────────────

    Private TxtHash As TextBox
    Private CmbBase As ComboBox
    Private CmbAlgo As ComboBox
    Private CmbScope As ComboBox
    Private ChkAsIs As CheckBox
    Private ChkUpper As CheckBox
    Private ChkLower As CheckBox
    Private ChkNull As CheckBox
    Private ChkUtf16 As CheckBox
    Private BtnResolve As Button
    Private BtnAddDll As Button
    Private BtnCustom As Button
    Private BtnCopy As Button
    Private BtnClearCache As Button
    Private LblStatus As Label
    Private LstDlls As ListBox
    Private DgvHits As DataGridView

    ' ── Constructor ───────────────────────────────────────────────────────────

    ' modulePath:  optional preset DLL to scope against (from Modules-grid launch).
    '              When set, the scope defaults to "This module".
    ' hashText:    optional preset hash string (from a right-click on a
    '              disassembly operand or a hex selection).
    ' pid:         optional live process; when >0 the "Loaded (PID)" scope is
    '              wired up to walk that process's currently-mapped modules.
    Public Sub New(Optional modulePath As String = "",
                    Optional hashText As String = "",
                    Optional pid As Integer = -1)
        _initialModulePath = If(modulePath, "")
        _initialHashText = If(hashText, "")
        _initialPid = pid
        InitForm()
    End Sub

    Private Sub InitForm()
        Me.Text = "API Hash Resolver"
        Me.Size = New Drawing.Size(1080, 620)
        Me.MinimumSize = New Drawing.Size(820, 460)
        Me.StartPosition = FormStartPosition.CenterParent
        Me.AutoScaleMode = AutoScaleMode.Dpi
        Me.AutoScaleDimensions = New Drawing.SizeF(96.0!, 96.0!)

        ' ── Panels ────────────────────────────────────────────────────────────
        ' WinForms dock priority: the LAST-added dock control docks FIRST and
        ' takes the full ClientRectangle before earlier controls claim their
        ' edges.  So the Fill panel has to be added *before* the Left panel,
        ' otherwise Fill spans the whole 1080px and the Left panel then
        ' overlaps its first 380px — hiding the leftmost DGV columns.
        Dim right As New Panel() With {
            .Dock = DockStyle.Fill,
            .Padding = New Padding(0, 10, 10, 10)
        }
        Me.Controls.Add(right)

        Dim left As New Panel() With {
            .Dock = DockStyle.Left,
            .Width = 380,
            .Padding = New Padding(10)
        }
        Me.Controls.Add(left)

        Dim y As Integer = 8

        Dim lblHash As New Label() With {
            .Text = "Target hash:", .Left = 8, .Top = y, .AutoSize = True
        }
        left.Controls.Add(lblHash)
        y += 22

        TxtHash = New TextBox() With {
            .Left = 8, .Top = y, .Width = 240, .Font = New Font("Consolas", 10.0!)
        }
        CmbBase = New ComboBox() With {
            .Left = 254, .Top = y, .Width = 100,
            .DropDownStyle = ComboBoxStyle.DropDownList
        }
        CmbBase.Items.AddRange({"hex (0x)", "decimal"})
        CmbBase.SelectedIndex = 0
        left.Controls.Add(TxtHash)
        left.Controls.Add(CmbBase)
        y += 34

        Dim lblAlgo As New Label() With {
            .Text = "Algorithm:", .Left = 8, .Top = y, .AutoSize = True
        }
        left.Controls.Add(lblAlgo)
        y += 22

        CmbAlgo = New ComboBox() With {
            .Left = 8, .Top = y, .Width = 260,
            .DropDownStyle = ComboBoxStyle.DropDownList
        }
        CmbAlgo.Items.Add("All algorithms")
        For Each a In New ApiHashResolver.HashAlgo() {
                ApiHashResolver.HashAlgo.Djb2Shift,
                ApiHashResolver.HashAlgo.Djb2Xor,
                ApiHashResolver.HashAlgo.Ror13Add,
                ApiHashResolver.HashAlgo.Crc32Bzip,
                ApiHashResolver.HashAlgo.Fnv1a32,
                ApiHashResolver.HashAlgo.Adler32}
            CmbAlgo.Items.Add(ApiHashResolver.AlgorithmDisplayName(a))
        Next
        CmbAlgo.Items.Add("Custom...")
        CmbAlgo.SelectedIndex = 0
        AddHandler CmbAlgo.SelectedIndexChanged, AddressOf CmbAlgo_Changed
        left.Controls.Add(CmbAlgo)

        BtnCustom = New Button() With {
            .Text = "Configure…", .Left = 274, .Top = y - 1, .Width = 90, .Height = 25,
            .Enabled = False
        }
        AddHandler BtnCustom.Click, AddressOf BtnCustom_Click
        left.Controls.Add(BtnCustom)
        y += 34

        Dim lblVariants As New Label() With {
            .Text = "Name variants to try:", .Left = 8, .Top = y, .AutoSize = True
        }
        left.Controls.Add(lblVariants)
        y += 22

        ChkAsIs = New CheckBox() With {.Text = "as-is", .Left = 8, .Top = y, .AutoSize = True, .Checked = True}
        ChkUpper = New CheckBox() With {.Text = "UPPER", .Left = 80, .Top = y, .AutoSize = True, .Checked = True}
        ChkLower = New CheckBox() With {.Text = "lower", .Left = 158, .Top = y, .AutoSize = True, .Checked = True}
        left.Controls.Add(ChkAsIs) : left.Controls.Add(ChkUpper) : left.Controls.Add(ChkLower)
        y += 24

        ChkNull = New CheckBox() With {
            .Text = "+ null terminator", .Left = 8, .Top = y, .AutoSize = True, .Checked = True
        }
        ChkUtf16 = New CheckBox() With {
            .Text = "UTF-16LE encoding", .Left = 160, .Top = y, .AutoSize = True, .Checked = False
        }
        left.Controls.Add(ChkNull) : left.Controls.Add(ChkUtf16)
        y += 32

        ' Scope block
        Dim lblScope As New Label() With {
            .Text = "Search scope:", .Left = 8, .Top = y, .AutoSize = True
        }
        left.Controls.Add(lblScope)
        y += 22

        CmbScope = New ComboBox() With {
            .Left = 8, .Top = y, .Width = 260,
            .DropDownStyle = ComboBoxStyle.DropDownList
        }
        CmbScope.Items.Add("Default system DLLs (System32 — 64-bit)")
        ' Only offer SysWOW64 as a distinct choice on 64-bit Windows; on
        ' 32-bit Windows SysWOW64 doesn't exist and would duplicate the
        ' System32 scope.
        If ApiHashResolver.HasDistinctSysWow64() Then
            CmbScope.Items.Add("SysWOW64 DLLs (32-bit)")
        End If
        If Not String.IsNullOrWhiteSpace(_initialModulePath) AndAlso File.Exists(_initialModulePath) Then
            CmbScope.Items.Add($"This module ({Path.GetFileName(_initialModulePath)})")
        End If
        If _initialPid > 0 Then
            CmbScope.Items.Add($"Loaded modules (PID {_initialPid})")
        End If
        CmbScope.SelectedIndex = If(CmbScope.Items.Count > 1 AndAlso
                                     Not String.IsNullOrWhiteSpace(_initialModulePath), 1, 0)
        AddHandler CmbScope.SelectedIndexChanged, AddressOf CmbScope_Changed
        left.Controls.Add(CmbScope)

        BtnAddDll = New Button() With {
            .Text = "Add DLL…", .Left = 274, .Top = y - 1, .Width = 90, .Height = 25
        }
        AddHandler BtnAddDll.Click, AddressOf BtnAddDll_Click
        left.Controls.Add(BtnAddDll)
        y += 34

        Dim lblDlls As New Label() With {
            .Text = "Universe (resolved after Resolve):", .Left = 8, .Top = y, .AutoSize = True
        }
        left.Controls.Add(lblDlls)
        y += 22

        LstDlls = New ListBox() With {
            .Left = 8, .Top = y, .Width = 356, .Height = 160,
            .Font = New Font("Consolas", 9.0!)
        }
        left.Controls.Add(LstDlls)
        y += 168

        BtnResolve = New Button() With {
            .Text = "Resolve", .Left = 8, .Top = y, .Width = 120, .Height = 30,
            .BackColor = Drawing.Color.LightSteelBlue
        }
        AddHandler BtnResolve.Click, AddressOf BtnResolve_Click
        left.Controls.Add(BtnResolve)

        BtnClearCache = New Button() With {
            .Text = "Clear export cache", .Left = 134, .Top = y, .Width = 140, .Height = 30
        }
        AddHandler BtnClearCache.Click, AddressOf BtnClearCache_Click
        left.Controls.Add(BtnClearCache)
        y += 36

        LblStatus = New Label() With {
            .Left = 8, .Top = y, .AutoSize = False, .Width = 356, .Height = 40,
            .Text = "Enter a hash and press Resolve."
        }
        left.Controls.Add(LblStatus)

        ' ── Right panel contents ──────────────────────────────────────────────
        ' Same docking rule as the outer panels: add the Fill child (DGV)
        ' first so it docks last and takes whatever's left after topBar
        ' claims its 32-pixel Top strip.
        DgvHits = New DataGridView() With {
            .Dock = DockStyle.Fill,
            .AllowUserToAddRows = False,
            .AllowUserToDeleteRows = False,
            .ReadOnly = True,
            .RowHeadersVisible = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            .MultiSelect = True,
            .AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            .Font = New Font("Consolas", 9.5!)
        }
        DgvHits.Columns.Add("Dll", "Module")
        DgvHits.Columns.Add("Fn", "Function")
        DgvHits.Columns.Add("Algo", "Algorithm")
        DgvHits.Columns.Add("Variant", "Variant")
        DgvHits.Columns.Add("Hash", "Hash")
        DgvHits.Columns("Dll").FillWeight = 22
        DgvHits.Columns("Fn").FillWeight = 32
        DgvHits.Columns("Algo").FillWeight = 20
        DgvHits.Columns("Variant").FillWeight = 18
        DgvHits.Columns("Hash").FillWeight = 12
        right.Controls.Add(DgvHits)

        Dim topBar As New Panel() With {.Dock = DockStyle.Top, .Height = 32}
        BtnCopy = New Button() With {
            .Text = "Copy selected", .Left = 4, .Top = 3, .Width = 120, .Height = 26
        }
        AddHandler BtnCopy.Click, AddressOf BtnCopy_Click
        topBar.Controls.Add(BtnCopy)
        right.Controls.Add(topBar)

        ' Apply presets
        If Not String.IsNullOrWhiteSpace(_initialHashText) Then
            TxtHash.Text = _initialHashText
        End If
    End Sub

    ' ── Handlers ──────────────────────────────────────────────────────────────

    Private Sub CmbAlgo_Changed(sender As Object, e As EventArgs)
        BtnCustom.Enabled = (CmbAlgo.SelectedItem?.ToString() = "Custom...")
        If BtnCustom.Enabled AndAlso _customSpec Is Nothing Then
            _customSpec = New ApiHashResolver.CustomHashSpec()
        End If
    End Sub

    Private Sub CmbScope_Changed(sender As Object, e As EventArgs)
        ' No auto-resolve on scope change — the "Universe" list is only
        ' populated when the user actually presses Resolve, both because
        ' walking a PID's modules can block briefly and because it keeps
        ' the "here's what I searched" list stable across scope tweaks.
    End Sub

    Private Sub BtnCustom_Click(sender As Object, e As EventArgs)
        If _customSpec Is Nothing Then _customSpec = New ApiHashResolver.CustomHashSpec()
        Using dlg As New CustomHashDialog(_customSpec)
            If dlg.ShowDialog(Me) = DialogResult.OK Then
                _customSpec = dlg.Spec
            End If
        End Using
    End Sub

    Private Sub BtnAddDll_Click(sender As Object, e As EventArgs)
        Using ofd As New OpenFileDialog()
            ofd.Filter = "DLL/EXE (*.dll;*.exe;*.sys;*.ocx)|*.dll;*.exe;*.sys;*.ocx|All files (*.*)|*.*"
            ofd.Multiselect = True
            If ofd.ShowDialog(Me) = DialogResult.OK Then
                For Each f In ofd.FileNames
                    If Not _extraDlls.Contains(f, StringComparer.OrdinalIgnoreCase) Then
                        _extraDlls.Add(f)
                    End If
                Next
                LblStatus.Text = $"{_extraDlls.Count} extra DLL(s) queued. Press Resolve."
            End If
        End Using
    End Sub

    Private Sub BtnClearCache_Click(sender As Object, e As EventArgs)
        ApiHashResolver.ClearCache()
        LblStatus.Text = "Export cache cleared."
    End Sub

    Private Sub BtnCopy_Click(sender As Object, e As EventArgs)
        If DgvHits.SelectedRows.Count = 0 Then Return
        Dim sb As New System.Text.StringBuilder()
        For Each row As DataGridViewRow In DgvHits.SelectedRows
            sb.AppendLine($"{row.Cells("Dll").Value}!{row.Cells("Fn").Value}" &
                          $"  [{row.Cells("Algo").Value}, {row.Cells("Variant").Value}, {row.Cells("Hash").Value}]")
        Next
        Try
            Clipboard.SetText(sb.ToString())
            LblStatus.Text = $"Copied {DgvHits.SelectedRows.Count} row(s) to clipboard."
        Catch ex As Exception
            AppUtils.Log("ApiHashResolver", $"Clipboard write failed: {ex.Message}")
        End Try
    End Sub

    Private Async Sub BtnResolve_Click(sender As Object, e As EventArgs)
        If _busy Then Return

        Dim target As UInteger
        If Not TryParseHash(TxtHash.Text, CmbBase.SelectedIndex = 0, target) Then
            LblStatus.Text = "Could not parse hash. Try 0xDEADBEEF or a decimal number."
            Return
        End If

        Dim variants As ApiHashResolver.NameVariant = ApiHashResolver.NameVariant.None
        If ChkAsIs.Checked Then variants = variants Or ApiHashResolver.NameVariant.AsIs
        If ChkUpper.Checked Then variants = variants Or ApiHashResolver.NameVariant.UpperCase
        If ChkLower.Checked Then variants = variants Or ApiHashResolver.NameVariant.LowerCase
        If ChkNull.Checked Then variants = variants Or ApiHashResolver.NameVariant.WithNullTerminator
        If ChkUtf16.Checked Then variants = variants Or ApiHashResolver.NameVariant.AsUtf16Le
        If variants = ApiHashResolver.NameVariant.None Then
            variants = ApiHashResolver.NameVariant.AsIs
        End If

        Dim dllPaths As List(Of String) = BuildDllUniverse()
        If dllPaths.Count = 0 Then
            LblStatus.Text = "No DLLs to search — pick a scope or add one."
            Return
        End If

        LstDlls.Items.Clear()
        For Each p In dllPaths
            LstDlls.Items.Add(Path.GetFileName(p))
        Next

        Dim algoText As String = CmbAlgo.SelectedItem?.ToString()
        Dim runAll As Boolean = (algoText = "All algorithms")
        Dim runCustom As Boolean = (algoText = "Custom...")
        Dim chosen As ApiHashResolver.HashAlgo = ApiHashResolver.HashAlgo.Djb2Shift
        If Not runAll AndAlso Not runCustom Then
            For Each a In New ApiHashResolver.HashAlgo() {
                    ApiHashResolver.HashAlgo.Djb2Shift,
                    ApiHashResolver.HashAlgo.Djb2Xor,
                    ApiHashResolver.HashAlgo.Ror13Add,
                    ApiHashResolver.HashAlgo.Crc32Bzip,
                    ApiHashResolver.HashAlgo.Fnv1a32,
                    ApiHashResolver.HashAlgo.Adler32}
                If ApiHashResolver.AlgorithmDisplayName(a) = algoText Then
                    chosen = a
                    Exit For
                End If
            Next
        ElseIf runCustom Then
            chosen = ApiHashResolver.HashAlgo.Custom
        End If

        _busy = True
        BtnResolve.Enabled = False
        Me.Cursor = Cursors.WaitCursor
        LblStatus.Text = $"Hashing {dllPaths.Count} DLL(s)…"
        DgvHits.Rows.Clear()

        Try
            Dim spec = _customSpec
            Dim capturedTarget = target
            Dim capturedVariants = variants
            Dim capturedPaths = dllPaths
            Dim capturedChosen = chosen
            Dim results As List(Of ApiHashResolver.Match) = Await Task.Run(
                Function() As List(Of ApiHashResolver.Match)
                    If runAll Then
                        Return ApiHashResolver.ResolveAllAlgorithms(
                            capturedTarget, capturedVariants, capturedPaths, spec)
                    Else
                        Return ApiHashResolver.Resolve(
                            capturedTarget, capturedChosen, capturedVariants, capturedPaths, spec)
                    End If
                End Function)

            For Each m In results
                DgvHits.Rows.Add(m.Dll, m.FunctionName,
                                 ApiHashResolver.AlgorithmDisplayName(m.Algorithm),
                                 m.VariantLabel, $"0x{m.Hash:X8}")
            Next

            LblStatus.Text = $"{results.Count} match(es) against 0x{target:X8} in {dllPaths.Count} DLL(s)."
            AppUtils.Log("ApiHashResolver", LblStatus.Text)
        Catch ex As Exception
            LblStatus.Text = $"Resolve failed: {ex.Message}"
            AppUtils.Log("ApiHashResolver", $"{ex}")
        Finally
            _busy = False
            BtnResolve.Enabled = True
            Me.Cursor = Cursors.Default
        End Try
    End Sub

    ' Build the concrete DLL path list from the current scope + any user
    ' additions.  Order matters only for display: results are sorted by
    ' module name in ApiHashResolver.Resolve.
    Private Function BuildDllUniverse() As List(Of String)
        Dim paths As New List(Of String)()
        Dim scope As String = If(CmbScope.SelectedItem?.ToString(), "")

        If scope.StartsWith("Default system DLLs") Then
            paths.AddRange(ApiHashResolver.GetDefaultSystemDllPaths())
        ElseIf scope.StartsWith("SysWOW64 DLLs") Then
            paths.AddRange(ApiHashResolver.GetSysWow64DllPaths())
        ElseIf scope.StartsWith("This module") AndAlso File.Exists(_initialModulePath) Then
            paths.Add(_initialModulePath)
        ElseIf scope.StartsWith("Loaded modules") AndAlso _initialPid > 0 Then
            Try
                For Each m In HandleEnumerator.EnumerateModules(_initialPid)
                    If Not String.IsNullOrWhiteSpace(m.FileName) AndAlso File.Exists(m.FileName) Then
                        If Not paths.Contains(m.FileName, StringComparer.OrdinalIgnoreCase) Then
                            paths.Add(m.FileName)
                        End If
                    End If
                Next
            Catch ex As Exception
                AppUtils.Log("ApiHashResolver", $"enumerating modules for PID {_initialPid} failed: {ex.Message}")
            End Try
        End If

        For Each extra In _extraDlls
            If Not paths.Contains(extra, StringComparer.OrdinalIgnoreCase) Then
                paths.Add(extra)
            End If
        Next

        Return paths
    End Function

    Private Shared Function TryParseHash(text As String, preferHex As Boolean, ByRef value As UInteger) As Boolean
        If String.IsNullOrWhiteSpace(text) Then Return False
        Dim trimmed = text.Trim()

        ' Accept both explicit "0x..." and bare hex when the base combobox
        ' says "hex".  Also strip a trailing "h" (assembly convention) and
        ' underscores/commas (human-copy garbage).
        trimmed = trimmed.Replace("_", "").Replace(",", "")
        If trimmed.EndsWith("h", StringComparison.OrdinalIgnoreCase) Then
            trimmed = trimmed.Substring(0, trimmed.Length - 1)
        End If
        Dim explicitHex As Boolean = trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
        If explicitHex Then trimmed = trimmed.Substring(2)

        If preferHex OrElse explicitHex Then
            Return UInteger.TryParse(trimmed, NumberStyles.HexNumber, CultureInfo.InvariantCulture, value)
        End If
        Return UInteger.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, value)
    End Function

End Class

' ── Custom-spec editor dialog ────────────────────────────────────────────────
'
' Small modal for shaping the Custom hash: seed, rotate amount, per-byte op.
' Kept in-file to avoid a whole extra designer for a two-panel form.
Friend Class CustomHashDialog
    Inherits Form

    <System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)>
    Public Property Spec As ApiHashResolver.CustomHashSpec

    Private TxtSeed As TextBox
    Private NumRot As NumericUpDown
    Private CmbDir As ComboBox
    Private CmbMix As ComboBox
    Private CmbCombine As ComboBox
    Private BtnOk As Button
    Private BtnCancel As Button

    Public Sub New(spec As ApiHashResolver.CustomHashSpec)
        Me.Spec = If(spec, New ApiHashResolver.CustomHashSpec())
        InitForm()
    End Sub

    Private Sub InitForm()
        Me.Text = "Custom hash shape"
        Me.FormBorderStyle = FormBorderStyle.FixedDialog
        Me.MaximizeBox = False
        Me.MinimizeBox = False
        Me.StartPosition = FormStartPosition.CenterParent
        Me.Size = New Drawing.Size(420, 260)

        Dim y = 12

        Dim lblSeed As New Label() With {
            .Text = "Seed (hex):", .Left = 12, .Top = y + 3, .AutoSize = True}
        TxtSeed = New TextBox() With {
            .Left = 130, .Top = y, .Width = 250,
            .Text = $"0x{Spec.Seed:X8}", .Font = New Font("Consolas", 10.0!)}
        Me.Controls.Add(lblSeed) : Me.Controls.Add(TxtSeed)
        y += 34

        Dim lblRot As New Label() With {
            .Text = "Rotate bits:", .Left = 12, .Top = y + 3, .AutoSize = True}
        NumRot = New NumericUpDown() With {
            .Left = 130, .Top = y, .Width = 60,
            .Minimum = 0, .Maximum = 31, .Value = Math.Min(31, Math.Max(0, Spec.RotateBits))}
        CmbDir = New ComboBox() With {
            .Left = 200, .Top = y, .Width = 100,
            .DropDownStyle = ComboBoxStyle.DropDownList}
        CmbDir.Items.AddRange({"ROR (right)", "ROL (left)"})
        CmbDir.SelectedIndex = If(Spec.RotateLeft, 1, 0)
        Me.Controls.Add(lblRot) : Me.Controls.Add(NumRot) : Me.Controls.Add(CmbDir)
        y += 34

        Dim lblMix As New Label() With {
            .Text = "Mix order:", .Left = 12, .Top = y + 3, .AutoSize = True}
        CmbMix = New ComboBox() With {
            .Left = 130, .Top = y, .Width = 250,
            .DropDownStyle = ComboBoxStyle.DropDownList}
        CmbMix.Items.AddRange({"rotate(h), then combine byte",
                              "combine byte, then rotate(h)",
                              "rotate(h), then XOR byte"})
        Select Case Spec.MixOp
            Case ApiHashResolver.CustomHashSpec.MixOperation.RotateThenAdd : CmbMix.SelectedIndex = 0
            Case ApiHashResolver.CustomHashSpec.MixOperation.AddThenRotate : CmbMix.SelectedIndex = 1
            Case ApiHashResolver.CustomHashSpec.MixOperation.RotateThenXor : CmbMix.SelectedIndex = 2
        End Select
        Me.Controls.Add(lblMix) : Me.Controls.Add(CmbMix)
        y += 34

        Dim lblCombine As New Label() With {
            .Text = "Combine op:", .Left = 12, .Top = y + 3, .AutoSize = True}
        CmbCombine = New ComboBox() With {
            .Left = 130, .Top = y, .Width = 250,
            .DropDownStyle = ComboBoxStyle.DropDownList}
        CmbCombine.Items.AddRange({"ADD", "XOR"})
        CmbCombine.SelectedIndex = If(Spec.CombineOp = ApiHashResolver.CustomHashSpec.Combine.Xor_, 1, 0)
        Me.Controls.Add(lblCombine) : Me.Controls.Add(CmbCombine)
        y += 42

        BtnOk = New Button() With {
            .Text = "OK", .DialogResult = DialogResult.OK, .Left = 200, .Top = y, .Width = 85}
        BtnCancel = New Button() With {
            .Text = "Cancel", .DialogResult = DialogResult.Cancel, .Left = 295, .Top = y, .Width = 85}
        AddHandler BtnOk.Click, AddressOf BtnOk_Click
        Me.Controls.Add(BtnOk) : Me.Controls.Add(BtnCancel)
        Me.AcceptButton = BtnOk
        Me.CancelButton = BtnCancel
    End Sub

    Private Sub BtnOk_Click(sender As Object, e As EventArgs)
        Dim seed As UInteger = 0UI
        Dim s = TxtSeed.Text.Trim().Replace("_", "")
        If s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) Then s = s.Substring(2)
        UInteger.TryParse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture, seed)
        Spec.Seed = seed
        Spec.RotateBits = CInt(NumRot.Value)
        Spec.RotateLeft = (CmbDir.SelectedIndex = 1)
        Select Case CmbMix.SelectedIndex
            Case 0 : Spec.MixOp = ApiHashResolver.CustomHashSpec.MixOperation.RotateThenAdd
            Case 1 : Spec.MixOp = ApiHashResolver.CustomHashSpec.MixOperation.AddThenRotate
            Case 2 : Spec.MixOp = ApiHashResolver.CustomHashSpec.MixOperation.RotateThenXor
        End Select
        Spec.CombineOp = If(CmbCombine.SelectedIndex = 1,
                            ApiHashResolver.CustomHashSpec.Combine.Xor_,
                            ApiHashResolver.CustomHashSpec.Combine.Add)
    End Sub
End Class
