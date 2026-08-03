Option Strict Off
Option Infer On

Imports System.IO
Imports System.Linq
Imports System.Text
Imports System.Threading.Tasks

' DLL search-order hijack scanner.  Given a picked EXE, replays the
' LoadLibrary search order Windows would use for each of its imported
' DLLs, and flags any directory in the search path that is writable
' by the current user AND doesn't already contain the resolved DLL.
' Those are the slots where a malicious file dropped in ahead of the
' real DLL would be loaded first.
'
' Simulates SafeDllSearchMode = 1 (the default on all supported
' Windows versions): application dir → system dir → 16-bit system dir
' → Windows dir → current dir → PATH.  Doesn't (yet) simulate:
'   • Activation contexts / SxS redirects
'   • Api-set schema (api-ms-win-*.dll → real host)
'   • KnownDlls redirect (which pre-empts search order entirely — we
'     mark KnownDlls hits explicitly so the user knows they're not
'     hijackable via search-order alone)
Public Class DllHijackScannerForm
    Inherits Form

    Private ReadOnly _txtExe As TextBox
    Private ReadOnly _btnBrowse As Button
    Private ReadOnly _btnScan As Button
    Private ReadOnly _dgv As DataGridView
    Private ReadOnly _lblStatus As Label

    Private Shared ReadOnly _knownDlls As HashSet(Of String) = LoadKnownDlls()

    Public Sub New()
        Me.Text = "DLL Hijack Scanner"
        Me.Size = New Drawing.Size(1100, 620)
        Me.MinimumSize = New Drawing.Size(700, 400)

        Dim tbl As New TableLayoutPanel() With {.Dock = DockStyle.Fill, .ColumnCount = 1, .RowCount = 3, .Padding = New Padding(6)}
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        Me.Controls.Add(tbl)

        Dim top As New TableLayoutPanel() With {.Dock = DockStyle.Fill, .ColumnCount = 3, .RowCount = 1, .AutoSize = True, .Margin = New Padding(0, 0, 0, 6)}
        top.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        top.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        top.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        top.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        _txtExe = New TextBox() With {.Dock = DockStyle.Fill, .PlaceholderText = "Pick an EXE to analyse…"}
        _btnBrowse = New Button() With {.Text = "Browse…", .AutoSize = True, .Margin = New Padding(6, 0, 0, 0)}
        _btnScan = New Button() With {.Text = "Scan", .AutoSize = True, .Margin = New Padding(6, 0, 0, 0)}
        AddHandler _btnBrowse.Click, AddressOf OnBrowse
        AddHandler _btnScan.Click, Sub() ScanAsync().FireAndForget()
        top.Controls.Add(_txtExe, 0, 0)
        top.Controls.Add(_btnBrowse, 1, 0)
        top.Controls.Add(_btnScan, 2, 0)
        tbl.Controls.Add(top, 0, 0)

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
            .Font = New Drawing.Font("Consolas", 9.0!),
            .ClipboardCopyMode = DataGridViewClipboardCopyMode.EnableWithoutHeaderText
        }
        AppUtils.EnableDoubleBuffering(_dgv)
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colDll", .HeaderText = "DLL", .Width = 200})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colVerdict", .HeaderText = "Verdict", .Width = 220})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colHijackDir", .HeaderText = "Hijack Directory", .Width = 320})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colResolved", .HeaderText = "Actually Loaded From", .AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill})
        tbl.Controls.Add(_dgv, 0, 1)

        _lblStatus = New Label() With {.Dock = DockStyle.Fill, .AutoEllipsis = True, .Text = "Pick an EXE to begin."}
        tbl.Controls.Add(_lblStatus, 0, 2)
    End Sub

    Private Sub OnBrowse(sender As Object, e As EventArgs)
        Using ofd As New OpenFileDialog() With {
            .Title = "Pick an EXE (or DLL) to scan",
            .Filter = "Executable / DLL (*.exe;*.dll)|*.exe;*.dll|All Files (*.*)|*.*"
        }
            If ofd.ShowDialog(Me) = DialogResult.OK Then _txtExe.Text = ofd.FileName
        End Using
    End Sub

    Private Async Function ScanAsync() As Task
        Dim exe = _txtExe.Text.Trim()
        If String.IsNullOrEmpty(exe) OrElse Not File.Exists(exe) Then
            _lblStatus.Text = "Pick an existing file first."
            Return
        End If

        _btnScan.Enabled = False
        Me.Cursor = Cursors.WaitCursor
        _dgv.Rows.Clear()
        _lblStatus.Text = "Parsing imports…"

        Dim rows As List(Of (Dll As String, Verdict As String, HijackDir As String, Resolved As String)) = Nothing
        Try
            rows = Await Task.Run(Function() Analyse(exe))
        Catch ex As Exception
            _lblStatus.Text = $"Failed: {ex.Message}"
            Me.Cursor = Cursors.Default
            _btnScan.Enabled = True
            Return
        End Try

        For Each r In rows
            Dim idx = _dgv.Rows.Add(r.Dll, r.Verdict, r.HijackDir, r.Resolved)
            If r.Verdict.StartsWith("HIJACKABLE", StringComparison.Ordinal) Then
                _dgv.Rows(idx).DefaultCellStyle.BackColor = Drawing.Color.FromArgb(255, 220, 220)
            ElseIf r.Verdict.StartsWith("MISSING", StringComparison.Ordinal) Then
                _dgv.Rows(idx).DefaultCellStyle.BackColor = Drawing.Color.FromArgb(255, 240, 200)
            End If
        Next

        Dim hijackables = Enumerable.Count(rows, Function(r) r.Verdict.StartsWith("HIJACKABLE", StringComparison.Ordinal))
        Dim missing = Enumerable.Count(rows, Function(r) r.Verdict.StartsWith("MISSING", StringComparison.Ordinal))
        _lblStatus.Text = $"{rows.Count} imported DLLs analysed.  Hijackable: {hijackables}   Missing: {missing}   Green rows are safe."

        Me.Cursor = Cursors.Default
        _btnScan.Enabled = True
    End Function

    Private Function Analyse(exe As String) As List(Of (String, String, String, String))
        Dim rows As New List(Of (String, String, String, String))

        Dim pe = PeInspector.ParsePe(exe)
        If pe Is Nothing OrElse Not pe.IsValidPe Then
            rows.Add((Path.GetFileName(exe), "PARSE ERROR", "", pe?.ParseError))
            Return rows
        End If

        Dim importNames As New List(Of String)
        If pe.ImportDescriptors IsNot Nothing Then
            For Each imp In pe.ImportDescriptors
                If Not String.IsNullOrWhiteSpace(imp.DllName) Then importNames.Add(imp.DllName)
            Next
        End If
        If pe.DelayImportDescriptors IsNot Nothing Then
            For Each imp In pe.DelayImportDescriptors
                If Not String.IsNullOrWhiteSpace(imp.DllName) Then importNames.Add(imp.DllName)
            Next
        End If
        If importNames.Count = 0 Then
            rows.Add(("(no imports)", "OK", "", ""))
            Return rows
        End If

        Dim searchPath = BuildSearchPath(exe)

        For Each dll In importNames.Distinct(StringComparer.OrdinalIgnoreCase).
                                     OrderBy(Function(s) s, StringComparer.OrdinalIgnoreCase)
            Dim verdict As String
            Dim hijackDir As String = ""
            Dim resolved As String = ""

            ' KnownDlls short-circuits search order entirely for the
            ' handful of Windows-critical DLLs.  Not hijackable.
            If _knownDlls.Contains(Path.GetFileNameWithoutExtension(dll).ToLowerInvariant()) Then
                verdict = "OK (KnownDlls)"
                resolved = $"KnownDlls\{dll}"
            Else
                Dim firstHit As String = ""
                Dim writableEarlier As String = ""
                For Each dir_ In searchPath
                    Dim candidate = Path.Combine(dir_, dll)
                    If File.Exists(candidate) Then
                        firstHit = candidate
                        Exit For
                    ElseIf String.IsNullOrEmpty(writableEarlier) AndAlso IsDirWritable(dir_) Then
                        ' First writable directory *before* the DLL is
                        ' found is the actionable hijack slot.
                        writableEarlier = dir_
                    End If
                Next

                If String.IsNullOrEmpty(firstHit) Then
                    ' Import that doesn't resolve on-disk is either an
                    ' api-set (api-ms-win-* → forwarded host) or a
                    ' delay-loaded / genuine miss.  We don't currently
                    ' resolve api-sets — flag as UNRESOLVED and let the
                    ' user judge.
                    If dll.StartsWith("api-ms-win-", StringComparison.OrdinalIgnoreCase) OrElse
                       dll.StartsWith("ext-ms-", StringComparison.OrdinalIgnoreCase) Then
                        verdict = "OK (api-set forward)"
                    Else
                        verdict = "MISSING (not on search path)"
                    End If
                Else
                    resolved = firstHit
                    If Not String.IsNullOrEmpty(writableEarlier) Then
                        verdict = "HIJACKABLE"
                        hijackDir = writableEarlier
                    Else
                        verdict = "OK"
                    End If
                End If
            End If

            rows.Add((dll, verdict, hijackDir, resolved))
        Next

        Return rows
    End Function

    ' SafeDllSearchMode default order.  Doesn't attempt to simulate
    ' UserDllPath restrictions or LOAD_LIBRARY_SEARCH_* flags — those
    ' only matter when the loading process opts in via SetDefaultDllDirectories,
    ' which is uncommon in the EXEs typical operators are analysing.
    Private Shared Function BuildSearchPath(exePath As String) As List(Of String)
        Dim list As New List(Of String)
        list.Add(Path.GetDirectoryName(exePath))                                              ' 1. app dir
        list.Add(Environment.GetFolderPath(Environment.SpecialFolder.SystemX86))              ' (32-bit) system dir — harmless overlap on x64
        list.Add(Environment.GetFolderPath(Environment.SpecialFolder.System))                 ' 2. system dir
        Dim windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows)
        list.Add(Path.Combine(windir, "System"))                                              ' 3. 16-bit system dir
        list.Add(windir)                                                                       ' 4. Windows dir
        list.Add(Environment.CurrentDirectory)                                                ' 5. cwd
        For Each p In (Environment.GetEnvironmentVariable("PATH")?.Split(";"c)?.
                       Where(Function(s) Not String.IsNullOrWhiteSpace(s))) ' 6. PATH
            If p IsNot Nothing Then list.Add(p)
        Next
        ' Deduplicate case-insensitively while preserving order.
        Dim seen As New HashSet(Of String)(StringComparer.OrdinalIgnoreCase)
        Return list.Where(Function(d) Not String.IsNullOrWhiteSpace(d) AndAlso seen.Add(d)).ToList()
    End Function

    ' Writability probe: create-and-delete a randomly named temp file
    ' in the directory.  Cheaper than reading the DACL and doesn't
    ' require SeSecurityPrivilege for locked-down dirs.  Cached per
    ' directory so repeated imports don't re-probe the same slot.
    Private Shared ReadOnly _writeCache As New Dictionary(Of String, Boolean)(StringComparer.OrdinalIgnoreCase)

    Private Shared Function IsDirWritable(dir_ As String) As Boolean
        If String.IsNullOrWhiteSpace(dir_) OrElse Not Directory.Exists(dir_) Then Return False
        Dim ok As Boolean
        If _writeCache.TryGetValue(dir_, ok) Then Return ok
        Try
            Dim probe = Path.Combine(dir_, "$hijackprobe_" & Guid.NewGuid().ToString("N") & ".tmp")
            Using File.Create(probe, 8, FileOptions.DeleteOnClose)
            End Using
            ok = True
        Catch
            ok = False
        End Try
        _writeCache(dir_) = ok
        Return ok
    End Function

    ' KnownDlls list — read once at type load.  Bail silently if the
    ' registry key isn't present (very old Windows or a locked-down
    ' machine); the worst-case fallout is a couple of false HIJACKABLE
    ' verdicts on ntdll/kernel32 that the operator would recognise.
    Private Shared Function LoadKnownDlls() As HashSet(Of String)
        Dim set_ As New HashSet(Of String)(StringComparer.OrdinalIgnoreCase)
        Try
            Using k = Microsoft.Win32.RegistryKey.OpenBaseKey(
                       Microsoft.Win32.RegistryHive.LocalMachine,
                       Microsoft.Win32.RegistryView.Registry64).
                       OpenSubKey("SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs", writable:=False)
                If k IsNot Nothing Then
                    For Each n In k.GetValueNames()
                        Dim v = TryCast(k.GetValue(n, ""), String)
                        If Not String.IsNullOrEmpty(v) Then
                            set_.Add(Path.GetFileNameWithoutExtension(v).ToLowerInvariant())
                        End If
                    Next
                End If
            End Using
        Catch
        End Try
        Return set_
    End Function

End Class
