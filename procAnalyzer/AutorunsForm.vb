Option Strict Off
Option Infer On

Imports System.IO
Imports System.Runtime.InteropServices
Imports System.ServiceProcess
Imports System.Text
Imports System.Threading.Tasks
Imports System.Xml.Linq
Imports Microsoft.Win32

' Autoruns-lite — surfaces the standard persistence surfaces Sysinternals
' Autoruns covers, minus the ones that require kernel-mode or Explorer
' shell-extension interop.  Grouped by category in a single flat grid so
' Ctrl-F can hunt across everything at once.  Each row: category, source,
' name, command, signer (best-effort on the command's on-disk EXE).
'
' Sources covered:
'   Registry Run/RunOnce (HKLM + HKCU, both 32- and 64-bit views)
'   Winlogon\Shell + Userinit
'   AppInit_DLLs (HKLM)
'   IFEO\Debugger (per-exe hijacks)
'   Services (auto-start only, via System.ServiceProcess)
'   Scheduled Tasks (via %WINDIR%\System32\Tasks XML — resolves both
'                    Exec and ComHandler action types)
'   Startup Folders (common + per-user)
'
' Not covered (would need shell-extension COM interop or kernel probes):
'   Explorer shell extensions, browser BHOs / extensions, print monitors,
'   WMI subscriptions, kernel callback tables.
Public Class AutorunsForm
    Inherits Form

    Private ReadOnly _dgv As DataGridView
    Private ReadOnly _lblStatus As Label
    Private ReadOnly _btnRefresh As Button
    Private ReadOnly _btnExport As Button
    Private ReadOnly _txtFilter As TextBox
    Private _rows As New List(Of AutorunRow)

    Private Class AutorunRow
        Public Property Category As String = ""
        Public Property Source As String = ""
        Public Property Name As String = ""
        Public Property Command As String = ""
        Public Property Signer As String = ""
    End Class

    Public Sub New()
        Me.Text = "Autoruns"
        Me.Size = New Drawing.Size(1200, 700)
        Me.MinimumSize = New Drawing.Size(800, 450)

        Dim tbl As New TableLayoutPanel() With {.Dock = DockStyle.Fill, .ColumnCount = 1, .RowCount = 4, .Padding = New Padding(6)}
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        Me.Controls.Add(tbl)

        _lblStatus = New Label() With {.Dock = DockStyle.Fill, .AutoEllipsis = True, .Text = "Idle."}
        tbl.Controls.Add(_lblStatus, 0, 0)

        _txtFilter = New TextBox() With {.Dock = DockStyle.Fill, .PlaceholderText = "Filter (any column contains…)", .Margin = New Padding(0, 0, 0, 6)}
        AddHandler _txtFilter.TextChanged, Sub() Repopulate()
        tbl.Controls.Add(_txtFilter, 0, 1)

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
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colCat", .HeaderText = "Category", .Width = 140})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSrc", .HeaderText = "Source", .Width = 240})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colName", .HeaderText = "Name", .Width = 200})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colCmd", .HeaderText = "Command", .Width = 500})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSig", .HeaderText = "Signer", .Width = 240})
        tbl.Controls.Add(_dgv, 0, 2)

        ' Context menu — opens the selected entry in its native Windows viewer.
        Dim cms As New ContextMenuStrip()
        Dim miRegedit As New ToolStripMenuItem("Open in Regedit")
        Dim miServices As New ToolStripMenuItem("Open in Services")
        Dim miTaskSchedApp As New ToolStripMenuItem("Open Task Scheduler (in app)")
        Dim miOpenFolder As New ToolStripMenuItem("Open Folder in Explorer")
        Dim sep As New ToolStripSeparator()
        Dim miFileLocation As New ToolStripMenuItem("Open File Location")
        AddHandler miRegedit.Click, AddressOf OnOpenRegedit
        AddHandler miServices.Click, AddressOf OnOpenServices
        AddHandler miTaskSchedApp.Click, AddressOf OnOpenTaskSchedulerInApp
        AddHandler miOpenFolder.Click, AddressOf OnOpenFolder
        AddHandler miFileLocation.Click, AddressOf OnOpenFileLocation
        cms.Items.AddRange(New ToolStripItem() {miRegedit, miServices, miTaskSchedApp, miOpenFolder, sep, miFileLocation})
        AddHandler cms.Opening, Sub(s2, ev)
            If _dgv.CurrentRow Is Nothing Then ev.Cancel = True : Return
            Dim cat = CStr(_dgv.CurrentRow.Cells("colCat").Value)
            miRegedit.Visible = IsRegistryCategory(cat)
            miServices.Visible = (cat = "Service (auto)")
            miTaskSchedApp.Visible = (cat = "Scheduled Task")
            miOpenFolder.Visible = cat.StartsWith("Startup", StringComparison.OrdinalIgnoreCase)
            sep.Visible = miFileLocation.Visible AndAlso
                          (miRegedit.Visible OrElse miServices.Visible OrElse
                           miTaskSchedApp.Visible OrElse miOpenFolder.Visible)
        End Sub
        AddHandler _dgv.CellMouseDown, Sub(s2, ev)
            If ev.Button = MouseButtons.Right AndAlso ev.RowIndex >= 0 Then
                _dgv.ClearSelection()
                _dgv.Rows(ev.RowIndex).Selected = True
                _dgv.CurrentCell = _dgv.Rows(ev.RowIndex).Cells(0)
            End If
        End Sub
        _dgv.ContextMenuStrip = cms

        Dim btnRow As New FlowLayoutPanel() With {.Dock = DockStyle.Fill, .FlowDirection = FlowDirection.RightToLeft, .AutoSize = True}
        _btnRefresh = New Button() With {.Text = "Refresh", .AutoSize = True}
        AddHandler _btnRefresh.Click, Sub() LoadAsync().FireAndForget()
        btnRow.Controls.Add(_btnRefresh)
        _btnExport = New Button() With {.Text = "Export…", .AutoSize = True}
        AddHandler _btnExport.Click, AddressOf OnExport
        btnRow.Controls.Add(_btnExport)
        tbl.Controls.Add(btnRow, 0, 3)

        AddHandler Me.Shown, Sub(s, e) LoadAsync().FireAndForget()
    End Sub

    Private Async Function LoadAsync() As Task
        _btnRefresh.Enabled = False
        _btnExport.Enabled = False
        Me.Cursor = Cursors.WaitCursor
        _dgv.Rows.Clear()
        _rows.Clear()
        _lblStatus.Text = "Enumerating…"

        Try
            _rows = Await Task.Run(AddressOf CollectAll)
        Catch ex As Exception
            _lblStatus.Text = $"Failed: {ex.Message}"
            Me.Cursor = Cursors.Default
            _btnRefresh.Enabled = True
            _btnExport.Enabled = True
            Return
        End Try

        Repopulate()
        _lblStatus.Text = $"{_rows.Count} autorun entries.  Non-standard signers or missing files warrant attention."

        Me.Cursor = Cursors.Default
        _btnRefresh.Enabled = True
        _btnExport.Enabled = True
    End Function

    Private Sub OnExport(sender As Object, e As EventArgs)
        If _dgv.RowCount = 0 Then
            AppUtils.Log("Autoruns", "nothing to export.")
            Return
        End If
        Using sfd As New SaveFileDialog() With {
            .Title = "Export Autoruns",
            .Filter = "JSON Files (*.json)|*.json|All Files (*.*)|*.*",
            .DefaultExt = "json",
            .FileName = $"autoruns_{DateTime.Now:yyyyMMdd_HHmmss}.json",
            .OverwritePrompt = True,
            .AddExtension = True
        }
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return
            Me.Cursor = Cursors.WaitCursor
            Dim ok = AppUtils.ExportDgvToJsonFile(sfd.FileName, _dgv, Me.Text)
            Me.Cursor = Cursors.Default
            AppUtils.Log("Autoruns", If(ok,
                $"Exported {_dgv.RowCount} row(s) to {sfd.FileName}",
                $"Export failed writing {sfd.FileName}"))
        End Using
    End Sub

    Private Shared Function IsRegistryCategory(cat As String) As Boolean
        Return cat.StartsWith("Run", StringComparison.OrdinalIgnoreCase) OrElse
               cat = "Winlogon" OrElse cat = "AppInit_DLLs" OrElse cat = "IFEO" OrElse
               cat = "Service (auto)" OrElse cat = "Driver"
    End Function

    Private Sub OnOpenRegedit(sender As Object, e As EventArgs)
        If _dgv.CurrentRow Is Nothing Then Return
        Dim cat = CStr(_dgv.CurrentRow.Cells("colCat").Value)
        Dim src = CStr(_dgv.CurrentRow.Cells("colSrc").Value)
        Dim regPath = GetRegeditPath(cat, src)
        If String.IsNullOrEmpty(regPath) Then Return
        Try
            Using rk = Registry.CurrentUser.CreateSubKey("Software\Microsoft\Windows\CurrentVersion\Applets\Regedit")
                rk.SetValue("LastKey", regPath)
            End Using
            Process.Start(New ProcessStartInfo("regedit.exe") With {.UseShellExecute = True})
        Catch ex As Exception
            MessageBox.Show($"Could not open Regedit: {ex.Message}", "Error", MessageBoxButtons.OK, MessageBoxIcon.Error)
        End Try
    End Sub

    Private Sub OnOpenServices(sender As Object, e As EventArgs)
        Try
            Process.Start(New ProcessStartInfo("services.msc") With {.UseShellExecute = True})
        Catch ex As Exception
            MessageBox.Show($"Could not open Services: {ex.Message}", "Error", MessageBoxButtons.OK, MessageBoxIcon.Error)
        End Try
    End Sub

    ' In-app Task Scheduler: no deep-link exists for taskschd.msc, so when the
    ' user wants to inspect a specific task we open our own browser pre-selected
    ' to that task's node. The full path is Source + Name — Source already ends
    ' in a trailing "\" when it's a folder, so simple concatenation is correct.
    Private Sub OnOpenTaskSchedulerInApp(sender As Object, e As EventArgs)
        If _dgv.CurrentRow Is Nothing Then Return
        Dim src = CStr(_dgv.CurrentRow.Cells("colSrc").Value)
        Dim name = CStr(_dgv.CurrentRow.Cells("colName").Value)
        Dim fullPath = If(String.IsNullOrEmpty(src), "", src) & If(String.IsNullOrEmpty(name), "", name)
        Try
            Dim f As New TaskSchedulerForm(fullPath)
            f.Show(Me)
        Catch ex As Exception
            MessageBox.Show($"Could not open the in-app Task Scheduler: {ex.Message}",
                            "Error", MessageBoxButtons.OK, MessageBoxIcon.Error)
        End Try
    End Sub

    Private Sub OnOpenFolder(sender As Object, e As EventArgs)
        If _dgv.CurrentRow Is Nothing Then Return
        Dim src = CStr(_dgv.CurrentRow.Cells("colSrc").Value)
        If String.IsNullOrEmpty(src) OrElse Not Directory.Exists(src) Then Return
        Try
            Process.Start(New ProcessStartInfo("explorer.exe", $"""{src}""") With {.UseShellExecute = True})
        Catch
        End Try
    End Sub

    Private Sub OnOpenFileLocation(sender As Object, e As EventArgs)
        If _dgv.CurrentRow Is Nothing Then Return
        Dim cmd = CStr(_dgv.CurrentRow.Cells("colCmd").Value)
        If String.IsNullOrWhiteSpace(cmd) Then Return
        Dim exePath = ExtractExeFromCommand(cmd)
        exePath = ResolvePathForCheck(exePath)
        If String.IsNullOrEmpty(exePath) OrElse Not File.Exists(exePath) Then Return
        Try
            Process.Start(New ProcessStartInfo("explorer.exe", $"/select,""{exePath}""") With {.UseShellExecute = True})
        Catch
        End Try
    End Sub

    Private Shared Function GetRegeditPath(category As String, source As String) As String
        Select Case True
            Case category.StartsWith("Run", StringComparison.OrdinalIgnoreCase)
                Dim p = source
                If p.StartsWith("HKLM (Wow6432)\") Then
                    ' Wow6432Node redirection sits BETWEEN Software\ and the
                    ' rest, so a bare HKLM\Software\... swap lands regedit in
                    ' the 64-bit view (where the row doesn't exist). Splice
                    ' WOW6432Node\ in after Software\ so Open-in-Regedit jumps
                    ' to the actual 32-bit key that was scanned.
                    Dim remainder = p.Substring("HKLM (Wow6432)\".Length)
                    If remainder.StartsWith("Software\", StringComparison.OrdinalIgnoreCase) Then
                        remainder = "SOFTWARE\WOW6432Node\" & remainder.Substring("Software\".Length)
                    End If
                    p = "HKEY_LOCAL_MACHINE\" & remainder
                ElseIf p.StartsWith("HKLM\") Then
                    p = "HKEY_LOCAL_MACHINE\" & p.Substring("HKLM\".Length)
                ElseIf p.StartsWith("HKCU\") Then
                    p = "HKEY_CURRENT_USER\" & p.Substring("HKCU\".Length)
                End If
                Return "Computer\" & p
            Case category = "Winlogon"
                Return "Computer\HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
            Case category = "AppInit_DLLs"
                Return "Computer\HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"
            Case category = "IFEO"
                Dim exeName = If(source.StartsWith("IFEO\"), source.Substring(5), source)
                Return "Computer\HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\" & exeName
            Case category = "Service (auto)" OrElse category = "Driver"
                Return "Computer\HKEY_LOCAL_MACHINE\" & source
            Case Else
                Return ""
        End Select
    End Function

    Private Sub Repopulate()
        _dgv.Rows.Clear()
        Dim filter = _txtFilter.Text
        Dim src = If(String.IsNullOrWhiteSpace(filter),
                     _rows.AsEnumerable(),
                     _rows.Where(Function(r)
                                     Return r.Category.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0 OrElse
                                            r.Source.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0 OrElse
                                            r.Name.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0 OrElse
                                            r.Command.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0 OrElse
                                            r.Signer.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0
                                 End Function))
        For Each r In src
            _dgv.Rows.Add(r.Category, r.Source, r.Name, r.Command, r.Signer)
        Next
    End Sub

    ' Runs on a background thread — none of these calls touch UI state.
    ' Sig lookups (WinVerifyTrust) dominate wall time on cold caches;
    ' they are done inline per row so results appear even if the whole
    ' pass takes a couple of seconds.  A per-path cache avoids re-signing
    ' the same host EXE (e.g. rundll32.exe) dozens of times.
    Private Function CollectAll() As List(Of AutorunRow)
        Dim rows As New List(Of AutorunRow)
        Dim sigCache As New Dictionary(Of String, String)(StringComparer.OrdinalIgnoreCase)

        ' Registry Run/RunOnce — both 64-bit view and Wow6432Node view.
        For Each hive In New(RegistryHive, String, RegistryView)() {
            (RegistryHive.LocalMachine, "HKLM", RegistryView.Registry64),
            (RegistryHive.LocalMachine, "HKLM (Wow6432)", RegistryView.Registry32),
            (RegistryHive.CurrentUser, "HKCU", RegistryView.Registry64)
        }
            For Each sub_ In New String() {
                "Software\Microsoft\Windows\CurrentVersion\Run",
                "Software\Microsoft\Windows\CurrentVersion\RunOnce"
            }
                CollectRegistryValues(rows, sigCache, hive.Item1, hive.Item3, sub_,
                                       $"Run - {hive.Item2}", $"{hive.Item2}\{sub_}")
            Next
        Next

        ' Winlogon Shell + Userinit (per-machine only; per-user Winlogon
        ' keys exist but writes there are rare and often malware-driven).
        Try
            Using rk = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).
                        OpenSubKey("SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", writable:=False)
                If rk IsNot Nothing Then
                    For Each valName In New String() {"Shell", "Userinit", "Taskman", "System", "AppSetup", "GinaDLL"}
                        Dim v = TryCast(rk.GetValue(valName, ""), String)
                        If Not String.IsNullOrEmpty(v) Then
                            rows.Add(New AutorunRow With {
                                .Category = "Winlogon",
                                .Source = "HKLM\...\Winlogon",
                                .Name = valName,
                                .Command = v,
                                .Signer = SigFor(sigCache, ExtractExeFromCommand(v))
                            })
                        End If
                    Next
                End If
            End Using
        Catch
        End Try

        ' AppInit_DLLs — long-deprecated but still respected on
        ' unelevated Windows; a non-empty value is a giant red flag.
        Try
            Using rk = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).
                        OpenSubKey("SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", writable:=False)
                If rk IsNot Nothing Then
                    Dim v = TryCast(rk.GetValue("AppInit_DLLs", ""), String)
                    If Not String.IsNullOrEmpty(v) Then
                        ' Value data is a space/comma/semicolon delimited list of DLLs.
                        ' Emit one row per DLL so each gets its own signature check —
                        ' the whole point of surfacing AppInit_DLLs is spotting an
                        ' unsigned or unexpected loader in the list.
                        For Each dll In v.Split({" "c, ","c, ";"c}, StringSplitOptions.RemoveEmptyEntries)
                            Dim d = dll.Trim().Trim(""""c)
                            If String.IsNullOrEmpty(d) Then Continue For
                            rows.Add(New AutorunRow With {
                                .Category = "AppInit_DLLs",
                                .Source = "HKLM\...\Windows",
                                .Name = "AppInit_DLLs",
                                .Command = d,
                                .Signer = SigFor(sigCache, d)
                            })
                        Next
                    End If
                    Dim loadOn = CInt(rk.GetValue("LoadAppInit_DLLs", 0))
                    If loadOn <> 0 Then
                        rows.Add(New AutorunRow With {
                            .Category = "AppInit_DLLs",
                            .Source = "HKLM\...\Windows",
                            .Name = "LoadAppInit_DLLs",
                            .Command = loadOn.ToString() & " (enabled)",
                            .Signer = ""
                        })
                    End If
                End If
            End Using
        Catch
        End Try

        ' IFEO Debugger hijacks — <exe>\Debugger, per-exe.
        Try
            Using rk = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).
                        OpenSubKey("SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", writable:=False)
                If rk IsNot Nothing Then
                    For Each subName In rk.GetSubKeyNames()
                        Try
                            Using sk = rk.OpenSubKey(subName, writable:=False)
                                If sk Is Nothing Then Continue For
                                Dim dbg = TryCast(sk.GetValue("Debugger", ""), String)
                                If Not String.IsNullOrEmpty(dbg) Then
                                    rows.Add(New AutorunRow With {
                                        .Category = "IFEO",
                                        .Source = $"IFEO\{subName}",
                                        .Name = "Debugger",
                                        .Command = dbg,
                                        .Signer = SigFor(sigCache, ExtractExeFromCommand(dbg))
                                    })
                                End If
                            End Using
                        Catch
                        End Try
                    Next
                End If
            End Using
        Catch
        End Try

        ' Services — auto-start only (matches Autoruns default filter).
        Try
            For Each svc In ServiceController.GetServices()
                Try
                    Dim regPath = $"SYSTEM\CurrentControlSet\Services\{svc.ServiceName}"
                    Using sk = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).
                                OpenSubKey(regPath, writable:=False)
                        If sk Is Nothing Then Continue For
                        Dim startType = CInt(sk.GetValue("Start", 4))
                        ' 2 = SERVICE_AUTO_START, 0/1 = kernel/boot drivers;
                        ' skip demand-start (3) and disabled (4).
                        If startType <> 0 AndAlso startType <> 1 AndAlso startType <> 2 Then Continue For
                        Dim imagePath = TryCast(sk.GetValue("ImagePath", ""), String)
                        rows.Add(New AutorunRow With {
                            .Category = If(startType = 2, "Service (auto)", "Driver"),
                            .Source = regPath,
                            .Name = svc.ServiceName,
                            .Command = imagePath,
                            .Signer = SigFor(sigCache, ExtractExeFromCommand(imagePath))
                        })
                    End Using
                Catch
                End Try
            Next
        Catch
        End Try

        ' Scheduled Tasks — read %WINDIR%\System32\Tasks XML directly.
        ' schtasks.exe /query flattens IComHandlerAction tasks to the
        ' literal string "COM handler" with no CLSID, losing the only
        ' useful field.  The on-disk XML has the ClassId which we can
        ' resolve through HKCR\CLSID\{...}\InprocServer32 to a real
        ' DLL/EXE path and then hand to Authenticode.
        Try
            CollectScheduledTasks(rows, sigCache)
        Catch
        End Try

        ' Startup folders — one common (all users) and one per-user.
        For Each folder In New(String, String)() {
            ("Startup (All Users)", Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)),
            ("Startup (Per-User)", Environment.GetFolderPath(Environment.SpecialFolder.Startup))
        }
            If String.IsNullOrEmpty(folder.Item2) OrElse Not Directory.Exists(folder.Item2) Then Continue For
            Try
                For Each f In Directory.EnumerateFiles(folder.Item2, "*", SearchOption.TopDirectoryOnly)
                    Dim fileName = Path.GetFileName(f)
                    ' desktop.ini is folder-view metadata Explorer drops in any
                    ' folder with a custom icon/view — not a startup entry.
                    ' Hidden files land here for similar reasons.
                    If String.Equals(fileName, "desktop.ini", StringComparison.OrdinalIgnoreCase) Then Continue For
                    Try
                        If (File.GetAttributes(f) And FileAttributes.Hidden) <> 0 Then Continue For
                    Catch
                    End Try

                    Dim isLnk = f.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase)
                    Dim target = ResolveShortcutTarget(f)
                    Dim commandStr As String
                    Dim signerStr As String
                    If isLnk AndAlso String.IsNullOrEmpty(target) Then
                        ' Signing the .lnk itself just yields 0x800B0003
                        ' (TRUST_E_SUBJECT_FORM_UNKNOWN) — Authenticode doesn't
                        ' cover shortcut files.  Say so directly instead.
                        commandStr = f
                        signerStr = "<shortcut target unresolved>"
                    Else
                        commandStr = If(String.IsNullOrEmpty(target), f, target)
                        signerStr = SigFor(sigCache, commandStr)
                    End If
                    rows.Add(New AutorunRow With {
                        .Category = folder.Item1,
                        .Source = folder.Item2,
                        .Name = fileName,
                        .Command = commandStr,
                        .Signer = signerStr
                    })
                Next
            Catch
            End Try
        Next

        rows.Sort(Function(a, b) StringComparer.OrdinalIgnoreCase.Compare(a.Category & "|" & a.Name, b.Category & "|" & b.Name))
        Return rows
    End Function

    Private Shared Sub CollectRegistryValues(rows As List(Of AutorunRow),
                                             sigCache As Dictionary(Of String, String),
                                             hive As RegistryHive, view As RegistryView, subPath As String,
                                             category As String, sourceLabel As String)
        Try
            Using rk = RegistryKey.OpenBaseKey(hive, view).OpenSubKey(subPath, writable:=False)
                If rk Is Nothing Then Return
                For Each valName In rk.GetValueNames()
                    Dim v = TryCast(rk.GetValue(valName, ""), String)
                    If String.IsNullOrEmpty(v) Then Continue For
                    rows.Add(New AutorunRow With {
                        .Category = category,
                        .Source = sourceLabel,
                        .Name = valName,
                        .Command = v,
                        .Signer = SigFor(sigCache, ExtractExeFromCommand(v))
                    })
                Next
            End Using
        Catch
        End Try
    End Sub

    ' Attempt to peel the executable out of a Run-value / Debugger /
    ' ImagePath command string.  Command lines here are frequently
    ' quoted-with-args ("C:\foo\bar.exe" /S), unquoted-with-args
    ' (C:\foo\bar.exe /S), or just the path.  We only need "enough" of
    ' the path to hand to WinVerifyTrust.
    Private Shared Function ExtractExeFromCommand(cmd As String) As String
        If String.IsNullOrWhiteSpace(cmd) Then Return ""
        cmd = cmd.Trim()

        If cmd.StartsWith("""") Then
            Dim endQuote = cmd.IndexOf(""""c, 1)
            If endQuote > 1 Then Return cmd.Substring(1, endQuote - 1)
            Return ""
        End If

        ' Common service pattern: rundll32 host.dll,EntryPoint …
        Dim comma = cmd.IndexOf(","c)
        If comma > 0 Then cmd = cmd.Substring(0, comma).Trim()

        Dim expanded = ExpandEnvVars(cmd)

        ' Unquoted paths with spaces are ambiguous: "C:\Program Files\App.exe /flag"
        ' could be split at any space.  CreateProcess resolves the ambiguity by
        ' trying progressively longer prefixes and taking the longest one that
        ' resolves to a real file — mirror that here so we don't return
        ' "C:\Program" and get a bogus <file missing>.
        Dim best As String = ""
        Dim search As Integer = 0
        While True
            Dim spaceIdx = expanded.IndexOf(" "c, search)
            Dim candidate = If(spaceIdx > 0, expanded.Substring(0, spaceIdx), expanded)
            Try
                If File.Exists(candidate) Then
                    best = candidate
                ElseIf Not Path.HasExtension(candidate) AndAlso File.Exists(candidate & ".exe") Then
                    best = candidate & ".exe"
                End If
            Catch
            End Try
            If spaceIdx < 0 Then Exit While
            search = spaceIdx + 1
        End While

        If Not String.IsNullOrEmpty(best) Then Return best

        ' Nothing on disk matched — fall back to first-token so ResolvePathForCheck
        ' in SigFor still gets a shot at \??\, \SystemRoot\, drive-less relative,
        ' and bare-name search-path resolution.
        Dim firstSpace = expanded.IndexOf(" "c)
        Return If(firstSpace > 0, expanded.Substring(0, firstSpace), expanded)
    End Function

    Private Shared Function ExpandEnvVars(s As String) As String
        If String.IsNullOrEmpty(s) Then Return s
        Try
            Return Environment.ExpandEnvironmentVariables(s)
        Catch
            Return s
        End Try
    End Function

    Private Shared Function SigFor(cache As Dictionary(Of String, String), path As String) As String
        If String.IsNullOrWhiteSpace(path) Then Return ""
        Dim key = path
        Dim val As String = Nothing
        If cache.TryGetValue(key, val) Then Return val
        Dim sig As String = ""
        Try
            Dim resolved = ResolvePathForCheck(path)
            If Not String.IsNullOrEmpty(resolved) AndAlso File.Exists(resolved) Then
                Dim r = MalwareScanner.CheckAuthenticode(resolved)
                sig = r.SignatureStatus
                If Not String.IsNullOrEmpty(r.SignerSubject) Then
                    sig &= $" — {r.SignerSubject}"
                End If
            Else
                sig = "<file missing>"
            End If
        Catch ex As Exception
            sig = $"<err: {ex.Message}>"
        End Try
        cache(key) = sig
        Return sig
    End Function

    ' Turn a registry-flavoured path into something File.Exists can answer.
    ' Handles four shapes that .NET's Path APIs choke on:
    '   \??\C:\...           — object-manager prefix used in ImagePath / native
    '   \SystemRoot\...      — kernel-loader shorthand for %SystemRoot%
    '   system32\foo.sys     — drive-less relative, historically resolved to %WINDIR%
    '   explorer.exe         — bare filename, resolved via System32 / SysWOW64 /
    '                          Windows / PATH the same way LoadLibrary would
    Private Shared Function ResolvePathForCheck(raw As String) As String
        If String.IsNullOrWhiteSpace(raw) Then Return ""
        Dim p = raw.Trim()

        If p.StartsWith("\??\") Then p = p.Substring(4)

        If p.StartsWith("\SystemRoot\", StringComparison.OrdinalIgnoreCase) Then
            p = "%SystemRoot%\" & p.Substring("\SystemRoot\".Length)
        ElseIf p.StartsWith("SystemRoot\", StringComparison.OrdinalIgnoreCase) Then
            p = "%SystemRoot%\" & p.Substring("SystemRoot\".Length)
        End If

        p = ExpandEnvVars(p)

        ' Drive-less relative like "system32\svchost.exe" — services registry
        ' commonly stores ImagePath that way for in-box binaries.
        If Not Path.IsPathRooted(p) AndAlso p.IndexOf("\"c) >= 0 Then
            Dim winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows)
            If Not String.IsNullOrEmpty(winDir) Then p = Path.Combine(winDir, p)
        End If

        If File.Exists(p) Then Return p

        ' Bare filename fallback — mimics KnownDLLs / LoadLibrary lookup order
        ' well enough for Winlogon\Shell = "explorer.exe" and similar.
        If p.IndexOf("\"c) < 0 AndAlso p.IndexOf("/"c) < 0 Then
            Dim onPath = ResolveOnSearchPath(p)
            If Not String.IsNullOrEmpty(onPath) Then Return onPath
        End If

        Return p
    End Function

    Private Shared Function ResolveOnSearchPath(name As String) As String
        Dim withExt As Boolean = Path.HasExtension(name)
        Dim dirs As New List(Of String) From {
            Environment.GetFolderPath(Environment.SpecialFolder.System),
            Environment.GetFolderPath(Environment.SpecialFolder.SystemX86),
            Environment.GetFolderPath(Environment.SpecialFolder.Windows)
        }
        Dim pathEnv = Environment.GetEnvironmentVariable("PATH")
        If Not String.IsNullOrEmpty(pathEnv) Then
            For Each d In pathEnv.Split(";"c)
                Dim t = d.Trim()
                If Not String.IsNullOrEmpty(t) Then dirs.Add(t)
            Next
        End If

        For Each folder In dirs
            If String.IsNullOrEmpty(folder) Then Continue For
            Try
                If withExt Then
                    Dim c = Path.Combine(folder, name)
                    If File.Exists(c) Then Return c
                Else
                    For Each ext In New String() {".exe", ".dll"}
                        Dim c = Path.Combine(folder, name & ext)
                        If File.Exists(c) Then Return c
                    Next
                End If
            Catch
            End Try
        Next
        Return ""
    End Function

    ' Walk %WINDIR%\System32\Tasks, parse each task's XML, and emit one
    ' row per Action.  Some subfolders (or individual task files) are
    ' ACL'd against non-elevated readers; enumeration and load errors
    ' are swallowed per-item so one unreadable task can't wipe the pass.
    Private Shared Sub CollectScheduledTasks(rows As List(Of AutorunRow),
                                              sigCache As Dictionary(Of String, String))
        Dim tasksRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32\Tasks")
        If Not Directory.Exists(tasksRoot) Then Return
        For Each file In EnumerateFilesSafe(tasksRoot)
            Try
                ProcessTaskFile(rows, sigCache, tasksRoot, file)
            Catch
            End Try
        Next
    End Sub

    ' Manual recursive walk — Directory.EnumerateFiles(..., AllDirectories)
    ' aborts the whole iterator on the first UnauthorizedAccessException.
    Private Shared Iterator Function EnumerateFilesSafe(root As String) As IEnumerable(Of String)
        Dim stack As New Stack(Of String)()
        stack.Push(root)
        While stack.Count > 0
            Dim dir = stack.Pop()
            Try
                For Each s In Directory.EnumerateDirectories(dir)
                    stack.Push(s)
                Next
            Catch
            End Try
            Dim files As String() = Nothing
            Try
                files = Directory.GetFiles(dir)
            Catch
            End Try
            If files IsNot Nothing Then
                For Each f In files
                    Yield f
                Next
            End If
        End While
    End Function

    Private Shared Sub ProcessTaskFile(rows As List(Of AutorunRow),
                                        sigCache As Dictionary(Of String, String),
                                        tasksRoot As String, file As String)
        Dim xdoc As XDocument
        Try
            xdoc = XDocument.Load(file)
        Catch
            Return
        End Try
        ' Match by LocalName so we don't have to pin the schema
        ' namespace (task XML has shipped as 1.0, 1.1, and 1.2 variants).
        Dim actionsEl = xdoc.Descendants().FirstOrDefault(Function(e) e.Name.LocalName = "Actions")
        If actionsEl Is Nothing Then Return

        Dim rel = file.Substring(tasksRoot.Length)
        Dim slash = rel.LastIndexOf("\"c)
        Dim taskPath = If(slash > 0, rel.Substring(0, slash + 1), "\")
        Dim taskName = If(slash >= 0, rel.Substring(slash + 1), rel)

        For Each action In actionsEl.Elements()
            Dim cmd As String = ""
            Dim exeForSig As String = ""
            Select Case action.Name.LocalName
                Case "Exec"
                    Dim command = ChildValue(action, "Command")
                    If String.IsNullOrWhiteSpace(command) Then Continue For
                    Dim args = ChildValue(action, "Arguments")
                    exeForSig = ExpandEnvVars(StripQuotes(command))
                    cmd = If(String.IsNullOrEmpty(args), command, command & " " & args)
                Case "ComHandler"
                    Dim clsid = ChildValue(action, "ClassId")
                    If String.IsNullOrWhiteSpace(clsid) Then Continue For
                    exeForSig = ResolveComClsid(clsid)
                    cmd = If(String.IsNullOrEmpty(exeForSig),
                              $"COM {clsid} (unregistered)",
                              $"COM {clsid} → {exeForSig}")
                Case Else
                    ' SendEmail / ShowMessage — deprecated since Win8 but
                    ' still legal in the schema.  Surface the type so it's
                    ' visible; there's no exe to sign-check.
                    cmd = $"[{action.Name.LocalName}]"
            End Select
            rows.Add(New AutorunRow With {
                .Category = "Scheduled Task",
                .Source = taskPath,
                .Name = taskName,
                .Command = cmd,
                .Signer = If(String.IsNullOrEmpty(exeForSig), "", SigFor(sigCache, exeForSig))
            })
        Next
    End Sub

    Private Shared Function ChildValue(el As XElement, localName As String) As String
        Dim c = el.Elements().FirstOrDefault(Function(e) e.Name.LocalName = localName)
        Return If(c Is Nothing, "", c.Value)
    End Function

    Private Shared Function StripQuotes(s As String) As String
        If String.IsNullOrEmpty(s) Then Return s
        s = s.Trim()
        If s.Length >= 2 AndAlso s(0) = """"c AndAlso s(s.Length - 1) = """"c Then
            Return s.Substring(1, s.Length - 2)
        End If
        Return s
    End Function

    ' HKCR\CLSID\{guid} merges HKLM\Software\Classes\CLSID for the current
    ' bitness view; a 32-bit COM server registered under Wow6432Node is
    ' invisible from the 64-bit view, so we probe both.  InprocServer32
    ' wins over LocalServer32 when both exist (matches how COM itself
    ' picks between them for an in-proc-preferred activation).
    Private Shared Function ResolveComClsid(clsid As String) As String
        If String.IsNullOrWhiteSpace(clsid) Then Return ""
        Dim g = clsid.Trim()
        If Not g.StartsWith("{") Then g = "{" & g
        If Not g.EndsWith("}") Then g = g & "}"
        For Each view In New RegistryView() {RegistryView.Registry64, RegistryView.Registry32}
            Try
                Using rk = RegistryKey.OpenBaseKey(RegistryHive.ClassesRoot, view).
                            OpenSubKey($"CLSID\{g}", writable:=False)
                    If rk Is Nothing Then Continue For
                    For Each server In New String() {"InprocServer32", "LocalServer32"}
                        Try
                            Using sk = rk.OpenSubKey(server, writable:=False)
                                If sk Is Nothing Then Continue For
                                Dim v = TryCast(sk.GetValue(""), String)
                                If Not String.IsNullOrEmpty(v) Then
                                    Return ExpandEnvVars(StripQuotes(v))
                                End If
                            End Using
                        Catch
                        End Try
                    Next
                End Using
            Catch
            End Try
        Next
        Return ""
    End Function

    ' .lnk target resolution via IShellLinkW.  Direct COM interop (rather
    ' than Shell.Application late-binding) works from any COM apartment
    ' and doesn't depend on Explorer being sane — the earlier Shell.Application
    ' path returned empty for some perfectly valid shortcuts, forcing the
    ' caller to sign-check the .lnk itself (0x800B0003).
    Private Shared Function ResolveShortcutTarget(lnkPath As String) As String
        If Not lnkPath.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) Then Return ""
        Dim link As Object = Nothing
        Try
            link = New ShellLink()
            CType(link, IPersistFile).Load(lnkPath, 0)
            Dim sb As New StringBuilder(260)
            Dim wfd As New WIN32_FIND_DATAW()
            ' SLGP_UNCPRIORITY = 2 — prefer the resolved UNC path over the
            ' original local drive path (matches Explorer's own behavior).
            CType(link, IShellLinkW).GetPath(sb, sb.Capacity, wfd, 2)
            Return sb.ToString()
        Catch
            Return ""
        Finally
            If link IsNot Nothing Then
                Try
                    Marshal.ReleaseComObject(link)
                Catch
                End Try
            End If
        End Try
    End Function

    <ComImport, Guid("00021401-0000-0000-C000-000000000046")>
    Private Class ShellLink
    End Class

    <ComImport, Guid("000214F9-0000-0000-C000-000000000046"),
     InterfaceType(ComInterfaceType.InterfaceIsIUnknown)>
    Private Interface IShellLinkW
        Sub GetPath(<Out, MarshalAs(UnmanagedType.LPWStr)> pszFile As StringBuilder,
                    cch As Integer,
                    <Out> ByRef pfd As WIN32_FIND_DATAW,
                    fFlags As UInteger)
        Sub GetIDList(<Out> ByRef ppidl As IntPtr)
        Sub SetIDList(pidl As IntPtr)
        Sub GetDescription(<Out, MarshalAs(UnmanagedType.LPWStr)> pszName As StringBuilder, cch As Integer)
        Sub SetDescription(<MarshalAs(UnmanagedType.LPWStr)> pszName As String)
        Sub GetWorkingDirectory(<Out, MarshalAs(UnmanagedType.LPWStr)> pszDir As StringBuilder, cch As Integer)
        Sub SetWorkingDirectory(<MarshalAs(UnmanagedType.LPWStr)> pszDir As String)
        Sub GetArguments(<Out, MarshalAs(UnmanagedType.LPWStr)> pszArgs As StringBuilder, cch As Integer)
        Sub SetArguments(<MarshalAs(UnmanagedType.LPWStr)> pszArgs As String)
        Sub GetHotkey(<Out> ByRef pwHotkey As Short)
        Sub SetHotkey(wHotkey As Short)
        Sub GetShowCmd(<Out> ByRef piShowCmd As Integer)
        Sub SetShowCmd(iShowCmd As Integer)
        Sub GetIconLocation(<Out, MarshalAs(UnmanagedType.LPWStr)> pszIconPath As StringBuilder,
                            cch As Integer, <Out> ByRef piIcon As Integer)
        Sub SetIconLocation(<MarshalAs(UnmanagedType.LPWStr)> pszIconPath As String, iIcon As Integer)
        Sub SetRelativePath(<MarshalAs(UnmanagedType.LPWStr)> pszPathRel As String, dwReserved As UInteger)
        Sub Resolve(hwnd As IntPtr, fFlags As UInteger)
        Sub SetPath(<MarshalAs(UnmanagedType.LPWStr)> pszFile As String)
    End Interface

    <ComImport, Guid("0000010B-0000-0000-C000-000000000046"),
     InterfaceType(ComInterfaceType.InterfaceIsIUnknown)>
    Private Interface IPersistFile
        Sub GetClassID(<Out> ByRef pClassID As Guid)
        <PreserveSig> Function IsDirty() As Integer
        Sub Load(<MarshalAs(UnmanagedType.LPWStr)> pszFileName As String, dwMode As UInteger)
        Sub Save(<MarshalAs(UnmanagedType.LPWStr)> pszFileName As String, fRemember As Boolean)
        Sub SaveCompleted(<MarshalAs(UnmanagedType.LPWStr)> pszFileName As String)
        Sub GetCurFile(<Out, MarshalAs(UnmanagedType.LPWStr)> ByRef ppszFileName As String)
    End Interface

    <StructLayout(LayoutKind.Sequential, CharSet:=CharSet.Unicode)>
    Private Structure WIN32_FIND_DATAW
        Public dwFileAttributes As UInteger
        Public ftCreationTime As Long
        Public ftLastAccessTime As Long
        Public ftLastWriteTime As Long
        Public nFileSizeHigh As UInteger
        Public nFileSizeLow As UInteger
        Public dwReserved0 As UInteger
        Public dwReserved1 As UInteger
        <MarshalAs(UnmanagedType.ByValTStr, SizeConst:=260)>
        Public cFileName As String
        <MarshalAs(UnmanagedType.ByValTStr, SizeConst:=14)>
        Public cAlternateFileName As String
    End Structure

End Class
