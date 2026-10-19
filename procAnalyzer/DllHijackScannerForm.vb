Option Strict On
Option Infer On

Imports System.IO
Imports System.Linq
Imports System.Security.AccessControl
Imports System.Security.Principal
Imports System.Text
Imports System.Threading.Tasks

' DLL search-order hijack scanner.  Given a picked EXE, replays the
' LoadLibrary search order Windows would use for each of its imported
' DLLs, and flags any directory in the search path that is writable
' AND doesn't already contain the resolved DLL.  Those are the slots
' where a malicious file dropped in ahead of the real DLL would be
' loaded first.
'
' Simulates SafeDllSearchMode = 1 (the default on all supported
' Windows versions): application dir → system dir → 16-bit system dir
' → Windows dir → current dir → PATH.
'
' Loader shortcuts we DO simulate:
'   • Api-set schema: any api-ms-win-* / ext-ms-* import is resolved
'     via the schema to a real host DLL (ucrtbase, kernelbase, …)
'     BEFORE any filesystem search.  A file with the api-set name
'     sitting somewhere on PATH is never touched.
'   • KnownDlls: a small set of Windows-critical DLLs (ntdll, kernel32,
'     …) are pre-mapped from \KnownDlls at process start; search order
'     never runs for them.
'   • Target bitness (from the PE Machine field): a 64-bit target
'     ignores SysWOW64, a 32-bit target's "System dir" IS SysWOW64
'     (the loader redirects there for WOW64 processes).
'
' Not simulated:
'   • Activation contexts / SxS redirects (WinSxS DLL redirection)
'   • DLL redirection via .local files or manifests
'   • SetDefaultDllDirectories / LOAD_LIBRARY_SEARCH_* flags — those
'     only matter when the loading process opts in explicitly.
Public Class DllHijackScannerForm
    Inherits Form

    Private ReadOnly _txtExe As TextBox
    Private ReadOnly _btnBrowse As Button
    Private ReadOnly _btnScan As Button
    Private ReadOnly _chkNonAdminOnly As CheckBox
    Private ReadOnly _dgv As DataGridView
    Private ReadOnly _lblStatus As Label

    Private Shared ReadOnly _knownDlls As HashSet(Of String) = LoadKnownDlls()

    ' Machine values from IMAGE_FILE_HEADER — same constants
    ' PeInspector decodes into .CoffHeader.Machine.
    Private Const IMAGE_FILE_MACHINE_I386 As UShort = &H14C
    Private Const IMAGE_FILE_MACHINE_AMD64 As UShort = &H8664
    Private Const IMAGE_FILE_MACHINE_ARM64 As UShort = &HAA64

    Public Sub New()
        Me.Text = "DLL Hijack Scanner"
        Me.Size = New Drawing.Size(1100, 620)
        Me.MinimumSize = New Drawing.Size(700, 400)

        Dim tbl As New TableLayoutPanel() With {.Dock = DockStyle.Fill, .ColumnCount = 1, .RowCount = 4, .Padding = New Padding(6)}
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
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

        ' Non-admin-writable toggle: default on because for auditing
        ' installers / services / Program Files apps it's the only
        ' answer that matters.  Off = probe with the current token
        ' (which for a per-user install of a user-owned app produces
        ' the noisy "everything is hijackable" report we saw before).
        _chkNonAdminOnly = New CheckBox() With {
            .Text = "Only flag directories writable by a non-admin (Users / Everyone / Authenticated Users)",
            .AutoSize = True,
            .Checked = True,
            .Margin = New Padding(0, 0, 0, 6)
        }
        tbl.Controls.Add(_chkNonAdminOnly, 0, 1)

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
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colResolved", .HeaderText = "Actually Loaded From", .Width = 500})
        tbl.Controls.Add(_dgv, 0, 2)

        _lblStatus = New Label() With {.Dock = DockStyle.Fill, .AutoEllipsis = True, .Text = "Pick an EXE to begin."}
        tbl.Controls.Add(_lblStatus, 0, 3)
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

        ' Snapshot the checkbox on the UI thread — the analysis runs
        ' on a Task pool thread that must not touch controls.
        Dim nonAdminOnly = _chkNonAdminOnly.Checked

        ' The writability cache is keyed off (dir, mode) so we can
        ' switch back and forth between probe and DACL modes in the
        ' same session without stale cache poisoning results.  A fresh
        ' scan gets a fresh cache.
        Dim writeCache As New Dictionary(Of String, Boolean)(StringComparer.OrdinalIgnoreCase)

        Try
            Dim rows As List(Of (Dll As String, Verdict As String, HijackDir As String, Resolved As String)) = Nothing
            Try
                rows = Await Task.Run(Function() Analyse(exe, nonAdminOnly, writeCache))
            Catch ex As Exception
                If Not Me.IsDisposed Then _lblStatus.Text = $"Failed: {ex.Message}"
                Return
            End Try

            ' Form could have been closed while Analyse was running on
            ' the task-pool thread — touching controls after that point
            ' throws ObjectDisposedException.
            If Me.IsDisposed Then Return

            ' Suppress per-row repaints while filling the grid; for a
            ' Chrome-sized EXE with hundreds of imports the one-at-a-time
            ' Rows.Add path visibly flickers.
            _dgv.SuspendLayout()
            Try
                For Each r In rows
                    Dim idx = _dgv.Rows.Add(r.Dll, r.Verdict, r.HijackDir, r.Resolved)
                    If r.Verdict.StartsWith("HIJACKABLE", StringComparison.Ordinal) Then
                        _dgv.Rows(idx).DefaultCellStyle.BackColor = Drawing.Color.FromArgb(255, 220, 220)
                    ElseIf r.Verdict.StartsWith("MISSING", StringComparison.Ordinal) Then
                        _dgv.Rows(idx).DefaultCellStyle.BackColor = Drawing.Color.FromArgb(255, 240, 200)
                    End If
                Next
            Finally
                _dgv.ResumeLayout()
            End Try

            Dim hijackables = Enumerable.Count(rows, Function(r) r.Verdict.StartsWith("HIJACKABLE", StringComparison.Ordinal))
            Dim missing = Enumerable.Count(rows, Function(r) r.Verdict.StartsWith("MISSING", StringComparison.Ordinal))
            Dim modeSuffix = If(nonAdminOnly, "non-admin-writable only", "any writable dir (current-user probe)")
            _lblStatus.Text = $"{rows.Count} imported DLLs analysed.  Hijackable: {hijackables}   Missing: {missing}   Mode: {modeSuffix}"
        Finally
            ' Restore UI state unconditionally — any throw past the Await
            ' (DGV error, status-format error) would otherwise leave the
            ' form stuck on WaitCursor with the Scan button disabled.
            If Not Me.IsDisposed Then
                Me.Cursor = Cursors.Default
                _btnScan.Enabled = True
            End If
        End Try
    End Function

    Private Function Analyse(exe As String, nonAdminOnly As Boolean,
                              writeCache As Dictionary(Of String, Boolean)) As List(Of (String, String, String, String))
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

        Dim machine = pe.CoffHeader.Machine
        Dim searchPath = BuildSearchPath(exe, machine)

        For Each dll In importNames.Distinct(StringComparer.OrdinalIgnoreCase).
                                     OrderBy(Function(s) s, StringComparer.OrdinalIgnoreCase)
            Dim verdict As String
            Dim hijackDir As String = ""
            Dim resolved As String = ""

            ' Loader-level shortcuts run BEFORE any filesystem search:
            '
            ' 1. Api-set schema — any api-ms-win-* / ext-ms-* import
            '    is redirected via HKLM\SYSTEM\CurrentControlSet\Control\
            '    Session Manager\ApiSet to a real host DLL.  We do not
            '    even look at disk for these — a physical stub sitting
            '    somewhere on PATH is a red herring.
            ' 2. KnownDlls — a small set of Windows-critical DLLs is
            '    pre-mapped from \KnownDlls\ into every process at
            '    creation; search order never runs.
            If dll.StartsWith("api-ms-win-", StringComparison.OrdinalIgnoreCase) OrElse
               dll.StartsWith("ext-ms-", StringComparison.OrdinalIgnoreCase) Then
                verdict = "OK (api-set forward)"
                resolved = $"(loader-resolved via api-set schema)"
            ElseIf _knownDlls.Contains(Path.GetFileNameWithoutExtension(dll)) Then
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
                    ElseIf String.IsNullOrEmpty(writableEarlier) AndAlso IsDirWritable(dir_, nonAdminOnly, writeCache) Then
                        ' First writable directory *before* the DLL is
                        ' found is the actionable hijack slot.
                        writableEarlier = dir_
                    End If
                Next

                If String.IsNullOrEmpty(firstHit) Then
                    verdict = "MISSING (not on search path)"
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

    ' SafeDllSearchMode default order, adjusted for target bitness.
    '
    ' Windows loader redirects "System32" to "SysWOW64" for a 32-bit
    ' process — that IS its system dir; the native System32 is
    ' invisible.  Conversely, a 64-bit process never sees SysWOW64
    ' as part of the loader search.  We omit the non-applicable dir
    ' entirely rather than leaving it in and hoping the file-exists
    ' check does the right thing (which it wouldn't for 64-bit
    ' targets — some DLLs exist in both dirs and we'd pick the wrong
    ' one).
    Private Shared Function BuildSearchPath(exePath As String, machine As UShort) As List(Of String)
        Dim list As New List(Of String)
        Dim windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows)

        ' The paths returned by Environment.GetFolderPath are always
        ' from the *host* process's perspective (this app is x64, so
        ' SpecialFolder.System = C:\Windows\System32).  We don't call
        ' the alias — we build the two candidates explicitly and pick
        ' based on the TARGET's Machine field.
        Dim sysNative = Path.Combine(windir, "System32")
        Dim sysWow64 = Path.Combine(windir, "SysWOW64")

        list.Add(Path.GetDirectoryName(exePath))                                 ' 1. app dir
        If machine = IMAGE_FILE_MACHINE_I386 Then
            list.Add(sysWow64)                                                    ' 2. system dir (32-bit)
        Else
            ' AMD64 / ARM64 / anything else — use the native System32
            list.Add(sysNative)                                                   ' 2. system dir (native)
        End If
        list.Add(Path.Combine(windir, "System"))                                 ' 3. 16-bit system dir
        list.Add(windir)                                                          ' 4. Windows dir
        ' 5. cwd — intentionally omitted.  The loader uses the TARGET
        ' process's current working directory, which depends on how the
        ' target was launched (Explorer uses the EXE's dir, which is
        ' already item 1; cmd/scripts can set anything).  Using the
        ' SCANNER's Environment.CurrentDirectory would simulate neither
        ' and only add noise, so we drop it rather than lie about it.
        '
        ' 6. PATH — note this is the SCANNER's effective PATH.  If the
        ' target would run under a different user context (service
        ' account, another user's session) with a different PATH, the
        ' attacker-reachable entries can differ.  Static-analysis
        ' limitation; worth re-running under that account to confirm.
        Dim envPath = Environment.GetEnvironmentVariable("PATH")
        If Not String.IsNullOrEmpty(envPath) Then
            For Each rawP In envPath.Split(";"c)
                Dim p = rawP.Trim()
                ' PATH entries with embedded spaces are legitimately
                ' double-quoted on Windows ("C:\Program Files\Thing").
                ' Strip surrounding quotes so Directory.Exists sees a
                ' real path instead of silently skipping the entry.
                If p.Length >= 2 AndAlso p.StartsWith("""") AndAlso p.EndsWith("""") Then
                    p = p.Substring(1, p.Length - 2)
                End If
                If Not String.IsNullOrWhiteSpace(p) Then list.Add(p)
            Next
        End If

        Dim seen As New HashSet(Of String)(StringComparer.OrdinalIgnoreCase)
        Return list.Where(Function(d) Not String.IsNullOrWhiteSpace(d) AndAlso seen.Add(d)).ToList()
    End Function

    ' Two writability modes:
    '
    ' nonAdminOnly = True (default): read the directory's DACL and
    ' check whether any well-known low-privilege identity — BUILTIN\
    ' Users, Everyone, Authenticated Users, or INTERACTIVE — has a
    ' filesystem write right (WriteData / AppendData / Modify /
    ' CreateFiles / GenericWrite).  This is what "attacker-writable"
    ' actually means: a normal user can drop a file here.  It is NOT
    ' the same as "the current process can write" — an admin-run
    ' scanner would trivially over-report the second, and a
    ' non-admin scanner would under-report against admin-restricted
    ' dirs.
    '
    ' nonAdminOnly = False: create-and-delete a temp file.  Answers
    ' "can the current token write" — noisy for per-user installs
    ' (everything is writable to their owner), but useful when
    ' running as SYSTEM or an admin service account to see what THAT
    ' principal could plant.
    Private Shared Function IsDirWritable(dir_ As String, nonAdminOnly As Boolean,
                                          cache As Dictionary(Of String, Boolean)) As Boolean
        If String.IsNullOrWhiteSpace(dir_) OrElse Not Directory.Exists(dir_) Then Return False
        Dim ok As Boolean
        If cache.TryGetValue(dir_, ok) Then Return ok

        Try
            If nonAdminOnly Then
                ok = IsDirNonAdminWritable(dir_)
            Else
                Dim probe = Path.Combine(dir_, "$hijackprobe_" & Guid.NewGuid().ToString("N") & ".tmp")
                Using File.Create(probe, 8, FileOptions.DeleteOnClose)
                End Using
                ok = True
            End If
        Catch
            ok = False
        End Try
        cache(dir_) = ok
        Return ok
    End Function

    ' Well-known non-admin SIDs the DACL check looks for.
    Private Shared ReadOnly _lowPrivSids As SecurityIdentifier() = {
        New SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, Nothing),          ' S-1-5-32-545
        New SecurityIdentifier(WellKnownSidType.WorldSid, Nothing),                 ' S-1-1-0   (Everyone)
        New SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, Nothing),     ' S-1-5-11
        New SecurityIdentifier(WellKnownSidType.InteractiveSid, Nothing)            ' S-1-5-4
    }

    ' Any filesystem right that would let an attacker plant a fake
    ' DLL: literal write rights, or the composite "Modify".
    Private Const WritingRightsMask As FileSystemRights =
        FileSystemRights.Write Or
        FileSystemRights.WriteData Or
        FileSystemRights.AppendData Or
        FileSystemRights.Modify Or
        FileSystemRights.CreateFiles Or
        FileSystemRights.FullControl

    Private Shared Function IsDirNonAdminWritable(dir_ As String) As Boolean
        Try
            Dim sec = New DirectoryInfo(dir_).GetAccessControl(AccessControlSections.Access)
            Dim rules = sec.GetAccessRules(includeExplicit:=True, includeInherited:=True,
                                            targetType:=GetType(SecurityIdentifier))

            ' Walk allow-rules for any low-privilege SID with a write
            ' right.  Deny rules are not checked here — an explicit
            ' deny for one low-priv SID doesn't nullify write for
            ' another (say, Deny Users but Allow Everyone Write).
            For Each rule As FileSystemAccessRule In rules
                If rule.AccessControlType <> AccessControlType.Allow Then Continue For
                If (rule.FileSystemRights And WritingRightsMask) = 0 Then Continue For

                Dim sid = TryCast(rule.IdentityReference, SecurityIdentifier)
                If sid Is Nothing Then Continue For
                For Each lp In _lowPrivSids
                    If sid.Equals(lp) Then Return True
                Next
            Next
            Return False
        Catch
            ' UnauthorizedAccessException on a system dir whose ACL we
            ' can't even read → treat as not-writable (conservative).
            Return False
        End Try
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
                            ' HashSet already uses OrdinalIgnoreCase — no need to lowercase.
                            set_.Add(Path.GetFileNameWithoutExtension(v))
                        End If
                    Next
                End If
            End Using
        Catch
        End Try
        Return set_
    End Function

End Class
