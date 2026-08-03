Option Strict Off
Option Infer On

Imports System.Diagnostics
Imports System.IO
Imports System.ServiceProcess
Imports System.Text
Imports System.Threading.Tasks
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
'   Scheduled Tasks (via `schtasks /query /fo csv /nh /v`)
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
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colCmd", .HeaderText = "Command", .AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSig", .HeaderText = "Signer", .Width = 240})
        tbl.Controls.Add(_dgv, 0, 2)

        Dim btnRow As New FlowLayoutPanel() With {.Dock = DockStyle.Fill, .FlowDirection = FlowDirection.RightToLeft, .AutoSize = True}
        _btnRefresh = New Button() With {.Text = "Refresh", .AutoSize = True}
        AddHandler _btnRefresh.Click, Sub() LoadAsync().FireAndForget()
        btnRow.Controls.Add(_btnRefresh)
        tbl.Controls.Add(btnRow, 0, 3)

        AddHandler Me.Shown, Sub(s, e) LoadAsync().FireAndForget()
    End Sub

    Private Async Function LoadAsync() As Task
        _btnRefresh.Enabled = False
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
            Return
        End Try

        Repopulate()
        _lblStatus.Text = $"{_rows.Count} autorun entries.  Non-standard signers or missing files warrant attention."

        Me.Cursor = Cursors.Default
        _btnRefresh.Enabled = True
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
                        rows.Add(New AutorunRow With {
                            .Category = "AppInit_DLLs",
                            .Source = "HKLM\...\Windows",
                            .Name = "AppInit_DLLs",
                            .Command = v,
                            .Signer = ""
                        })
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

        ' Scheduled Tasks — schtasks CSV output.  Verbose (/v) so we get
        ' Author, LastRunTime, task-to-run all in one pass.  We surface
        ' the Task Name (col 1) and Task To Run (col ~8 depending on
        ' locale).  Non-English Windows shifts column headers by name;
        ' we pin by column INDEX after splitting the header line.
        Try
            Dim taskRows = RunSchtasks()
            rows.AddRange(taskRows.Select(Function(t) New AutorunRow With {
                .Category = "Scheduled Task",
                .Source = t.Path,
                .Name = t.Name,
                .Command = t.Action,
                .Signer = SigFor(sigCache, ExtractExeFromCommand(t.Action))
            }))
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
                    Dim target = ResolveShortcutTarget(f)
                    rows.Add(New AutorunRow With {
                        .Category = folder.Item1,
                        .Source = folder.Item2,
                        .Name = Path.GetFileName(f),
                        .Command = If(String.IsNullOrEmpty(target), f, target),
                        .Signer = SigFor(sigCache, If(String.IsNullOrEmpty(target), f, target))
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

        Dim spaceIdx = cmd.IndexOf(" "c)
        Dim candidate = If(spaceIdx > 0, cmd.Substring(0, spaceIdx), cmd)
        candidate = ExpandEnvVars(candidate)
        Return candidate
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
            If File.Exists(path) Then
                Dim r = MalwareScanner.CheckAuthenticode(path)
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

    ' schtasks /query CSV parse.  Returns (task path, name, action).
    Private Shared Function RunSchtasks() As List(Of (Path As String, Name As String, Action As String))
        Dim list As New List(Of (String, String, String))
        Try
            Dim psi As New ProcessStartInfo("schtasks.exe", "/query /fo csv /v /nh") With {
                .UseShellExecute = False,
                .RedirectStandardOutput = True,
                .RedirectStandardError = True,
                .CreateNoWindow = True
            }
            Using p = Process.Start(psi)
                Dim stdout = p.StandardOutput.ReadToEnd()
                p.WaitForExit(30000)
                ' Each line is a CSV row.  Columns per Microsoft's
                ' documented order include "TaskName" (0) and "Task To Run" (8).
                For Each line In stdout.Split({vbCrLf, vbLf}, StringSplitOptions.RemoveEmptyEntries)
                    Dim cols = ParseCsvLine(line)
                    If cols.Count < 9 Then Continue For
                    Dim name = cols(0)
                    Dim action = cols(8)
                    If String.IsNullOrWhiteSpace(name) OrElse name.StartsWith("TaskName", StringComparison.OrdinalIgnoreCase) Then Continue For
                    ' Split "\Path\Name" for a cleaner display.
                    Dim taskPath = name
                    Dim taskName = name
                    Dim slash = name.LastIndexOf("\"c)
                    If slash >= 0 Then
                        taskPath = name.Substring(0, slash + 1)
                        taskName = name.Substring(slash + 1)
                    End If
                    list.Add((taskPath, taskName, action))
                Next
            End Using
        Catch
        End Try
        Return list
    End Function

    Private Shared Function ParseCsvLine(line As String) As List(Of String)
        Dim result As New List(Of String)
        Dim sb As New StringBuilder()
        Dim inQuote As Boolean = False
        Dim i As Integer = 0
        While i < line.Length
            Dim c = line(i)
            If inQuote Then
                If c = """"c Then
                    If i + 1 < line.Length AndAlso line(i + 1) = """"c Then
                        sb.Append(""""c)
                        i += 1
                    Else
                        inQuote = False
                    End If
                Else
                    sb.Append(c)
                End If
            Else
                If c = ","c Then
                    result.Add(sb.ToString())
                    sb.Clear()
                ElseIf c = """"c AndAlso sb.Length = 0 Then
                    inQuote = True
                Else
                    sb.Append(c)
                End If
            End If
            i += 1
        End While
        result.Add(sb.ToString())
        Return result
    End Function

    ' .lnk (shortcut) target resolution via Shell32 IShellLinkW.  Falls
    ' back to the raw .lnk path when the COM cast fails (returns empty
    ' string so the caller substitutes the .lnk itself).
    Private Shared Function ResolveShortcutTarget(lnkPath As String) As String
        If Not lnkPath.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) Then Return ""
        Try
            Dim shellType = Type.GetTypeFromProgID("Shell.Application")
            If shellType Is Nothing Then Return ""
            Dim shell = Activator.CreateInstance(shellType)
            Dim folder = shellType.InvokeMember("Namespace",
                Reflection.BindingFlags.InvokeMethod, Nothing, shell,
                {Path.GetDirectoryName(lnkPath)})
            If folder Is Nothing Then Return ""
            Dim item = folder.GetType().InvokeMember("ParseName",
                Reflection.BindingFlags.InvokeMethod, Nothing, folder,
                {Path.GetFileName(lnkPath)})
            If item Is Nothing Then Return ""
            Dim link = item.GetType().InvokeMember("GetLink",
                Reflection.BindingFlags.GetProperty, Nothing, item, Nothing)
            If link Is Nothing Then Return ""
            Dim target = link.GetType().InvokeMember("Target",
                Reflection.BindingFlags.GetProperty, Nothing, link, Nothing)
            If target Is Nothing Then Return ""
            Return CStr(target.GetType().InvokeMember("Path",
                Reflection.BindingFlags.GetProperty, Nothing, target, Nothing))
        Catch
            Return ""
        End Try
    End Function

End Class
