Option Strict Off
Option Infer On

Imports System.IO
Imports System.Runtime.InteropServices
Imports System.Text
Imports Microsoft.Win32

' "Delete on Reboot" tool.  Lets the user queue troublesome files/folders
' for deletion by the Session Manager at the next boot, and shows the
' current contents of HKLM\SYSTEM\CurrentControlSet\Control\Session
' Manager\PendingFileRenameOperations so entries already queued (by this
' tool, by installers, by Windows Update, …) are visible and removable.
'
' Session Manager (smss.exe) processes PendingFileRenameOperations very
' early in boot — before most services start — which is why this is the
' right mechanism for files held open by a running driver, service, or
' AV product.  The registry value is REG_MULTI_SZ, laid out as source\0
' destination\0 pairs; a pair whose destination is the empty string
' means "delete source".  Source paths are usually in NT namespace form
' (\??\C:\foo), which we strip for display.
'
' Code-only form — no .Designer.vb, matches PortScannerForm / DirBusterForm.
Public Class DeleteOnRebootForm
    Inherits Form

    Private Const PendingKeyPath As String = "SYSTEM\CurrentControlSet\Control\Session Manager"
    Private Const PendingValueName As String = "PendingFileRenameOperations"
    Private Const PendingValueName2 As String = "PendingFileRenameOperations2"

    Private Const MOVEFILE_REPLACE_EXISTING As UInteger = &H1UI
    Private Const MOVEFILE_COPY_ALLOWED As UInteger = &H2UI
    Private Const MOVEFILE_DELAY_UNTIL_REBOOT As UInteger = &H4UI

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Unicode, EntryPoint:="MoveFileExW")>
    Private Shared Function MoveFileEx(lpExistingFileName As String,
                                       lpNewFileName As String,
                                       dwFlags As UInteger) As Boolean
    End Function

    Private ReadOnly _txtPath As TextBox
    Private ReadOnly _btnBrowseFile As Button
    Private ReadOnly _btnBrowseFolder As Button
    Private ReadOnly _btnQueue As Button
    Private ReadOnly _chkOverwriteExisting As CheckBox
    Private ReadOnly _lstPending As ListView
    Private ReadOnly _lblStatus As ToolStripStatusLabel
    Private ReadOnly _statusStrip As StatusStrip
    Private ReadOnly _toolStrip As ToolStrip
    Private ReadOnly _btnRefresh As ToolStripButton
    Private ReadOnly _btnRemove As ToolStripButton
    Private ReadOnly _btnExport As ToolStripButton

    Public Sub New()
        Me.Text = "Delete on Reboot"
        Me.Size = New Size(920, 600)
        Me.StartPosition = FormStartPosition.Manual
        Me.MinimumSize = New Size(640, 420)

        ' ── Top: path picker + queue row + options ───────────────────────
        Dim top As New TableLayoutPanel() With {
            .Dock = DockStyle.Top,
            .ColumnCount = 5,
            .RowCount = 3,
            .AutoSize = True,
            .AutoSizeMode = AutoSizeMode.GrowAndShrink,
            .Padding = New Padding(8, 8, 8, 4)
        }
        top.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100))
        top.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        top.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        top.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        top.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        top.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        top.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        top.RowStyles.Add(New RowStyle(SizeType.AutoSize))

        Dim lblPath As New Label() With {
            .Text = "File or folder:",
            .AutoSize = True,
            .Anchor = AnchorStyles.Left,
            .Margin = New Padding(0, 6, 0, 2)
        }

        _txtPath = New TextBox() With {
            .Dock = DockStyle.Fill,
            .Margin = New Padding(0, 4, 6, 4)
        }
        _txtPath.AllowDrop = True
        AddHandler _txtPath.DragEnter, AddressOf Path_DragEnter
        AddHandler _txtPath.DragDrop, AddressOf Path_DragDrop
        AddHandler _txtPath.KeyDown, AddressOf TxtPath_KeyDown

        _btnBrowseFile = New Button() With {.Text = "Browse File…", .AutoSize = True, .Margin = New Padding(0, 2, 4, 2)}
        AddHandler _btnBrowseFile.Click, AddressOf OnBrowseFile

        _btnBrowseFolder = New Button() With {.Text = "Browse Folder…", .AutoSize = True, .Margin = New Padding(0, 2, 4, 2)}
        AddHandler _btnBrowseFolder.Click, AddressOf OnBrowseFolder

        _btnQueue = New Button() With {.Text = "Queue for Delete on Reboot", .AutoSize = True, .Margin = New Padding(0, 2, 0, 2)}
        AddHandler _btnQueue.Click, AddressOf OnQueueClicked

        _chkOverwriteExisting = New CheckBox() With {
            .Text = "Replace existing pending entry for same path",
            .AutoSize = True,
            .Checked = True,
            .Margin = New Padding(0, 4, 0, 2)
        }

        top.Controls.Add(lblPath, 0, 0)
        top.SetColumnSpan(lblPath, 5)

        top.Controls.Add(_txtPath, 0, 1)
        top.Controls.Add(_btnBrowseFile, 1, 1)
        top.Controls.Add(_btnBrowseFolder, 2, 1)
        top.Controls.Add(_btnQueue, 3, 1)

        top.Controls.Add(_chkOverwriteExisting, 0, 2)
        top.SetColumnSpan(_chkOverwriteExisting, 5)

        ' ── Toolbar for the pending-list ─────────────────────────────────
        _toolStrip = New ToolStrip() With {
            .Dock = DockStyle.Top,
            .GripStyle = ToolStripGripStyle.Hidden,
            .RenderMode = ToolStripRenderMode.System
        }
        _btnRefresh = New ToolStripButton("Refresh")
        AddHandler _btnRefresh.Click, AddressOf OnRefreshClicked
        _btnRemove = New ToolStripButton("Remove Selected from Queue")
        AddHandler _btnRemove.Click, AddressOf OnRemoveClicked
        _btnExport = New ToolStripButton("Copy to Clipboard")
        AddHandler _btnExport.Click, AddressOf OnCopyClicked
        _toolStrip.Items.Add(_btnRefresh)
        _toolStrip.Items.Add(New ToolStripSeparator())
        _toolStrip.Items.Add(_btnRemove)
        _toolStrip.Items.Add(New ToolStripSeparator())
        _toolStrip.Items.Add(_btnExport)

        ' ── Main: pending-ops list ───────────────────────────────────────
        _lstPending = New ListView() With {
            .Dock = DockStyle.Fill,
            .View = View.Details,
            .FullRowSelect = True,
            .GridLines = True,
            .MultiSelect = True,
            .HideSelection = False
        }
        _lstPending.Columns.Add("#", 44, HorizontalAlignment.Right)
        _lstPending.Columns.Add("Action", 90, HorizontalAlignment.Left)
        _lstPending.Columns.Add("Src Prefix", 70, HorizontalAlignment.Left)
        _lstPending.Columns.Add("Source Path", 380, HorizontalAlignment.Left)
        _lstPending.Columns.Add("Dst Prefix", 70, HorizontalAlignment.Left)
        _lstPending.Columns.Add("Destination", 220, HorizontalAlignment.Left)
        _lstPending.Columns.Add("Reg Value", 90, HorizontalAlignment.Left)

        ' ── Status strip ─────────────────────────────────────────────────
        _statusStrip = New StatusStrip()
        _lblStatus = New ToolStripStatusLabel() With {.Text = "Idle."}
        _statusStrip.Items.Add(_lblStatus)

        ' ── Compose ──────────────────────────────────────────────────────
        ' Add Fill first, then Top-docked controls in inner→outer order
        ' (toolbar before `top` so `top` claims the outer top edge),
        ' then Bottom.  Same ordering idiom the other code-only forms
        ' in this project use.
        Me.Controls.Add(_lstPending)
        Me.Controls.Add(_toolStrip)
        Me.Controls.Add(top)
        Me.Controls.Add(_statusStrip)

        AddHandler Me.Shown, Sub(s, e) RefreshPending()
    End Sub

    ' ── Drag/drop & path entry ───────────────────────────────────────────

    Private Sub Path_DragEnter(sender As Object, e As DragEventArgs)
        If e.Data.GetDataPresent(DataFormats.FileDrop) Then
            e.Effect = DragDropEffects.Copy
        End If
    End Sub

    Private Sub Path_DragDrop(sender As Object, e As DragEventArgs)
        Dim items = CType(e.Data.GetData(DataFormats.FileDrop), String())
        If items Is Nothing OrElse items.Length = 0 Then Return

        _txtPath.Text = items(0)
        If items.Length = 1 Then Return

        ' Multi-item drop (any mix of files and folders).  Confirm, ask
        ' once about recursion if any of them are folders, then queue
        ' them all in one pass.
        Dim anyDirs = items.Any(AddressOf Directory.Exists)
        Dim recursive As Object = False
        If anyDirs Then
            recursive = AskRecursive($"Queue {items.Length} dropped item(s) for delete-on-reboot?")
            If recursive Is Nothing Then
                SetStatus("Cancelled.")
                Return
            End If
        Else
            Dim rsp = MessageBox.Show(Me,
                $"Queue {items.Length} dropped files for delete-on-reboot?",
                "Confirm bulk queue", MessageBoxButtons.OKCancel, MessageBoxIcon.Question)
            If rsp <> DialogResult.OK Then
                SetStatus("Cancelled.")
                Return
            End If
        End If

        Dim flags = ComputeFlags()
        Dim queued As Integer = 0, failed As Integer = 0
        Dim firstError As String = Nothing
        For Each path In items
            Dim isDir = Directory.Exists(path)
            If isDir AndAlso CBool(recursive) Then
                QueueDirectoryTree(path, flags, queued, failed, firstError)
            Else
                If TryQueueOne(path, flags, firstError) Then queued += 1 Else failed += 1
            End If
        Next
        ReportQueueResult(queued, failed, firstError)
        RefreshPending()
    End Sub

    Private Sub TxtPath_KeyDown(sender As Object, e As KeyEventArgs)
        If e.KeyCode = Keys.Enter Then
            e.SuppressKeyPress = True
            OnQueueClicked(sender, EventArgs.Empty)
        End If
    End Sub

    ' ── Browse buttons ───────────────────────────────────────────────────

    Private Sub OnBrowseFile(sender As Object, e As EventArgs)
        Using ofd As New OpenFileDialog() With {
            .Title = "Pick file(s) to delete on next reboot",
            .Filter = "All files (*.*)|*.*",
            .CheckFileExists = True,
            .Multiselect = True
        }
            If Not String.IsNullOrWhiteSpace(_txtPath.Text) Then
                Try
                    ofd.InitialDirectory = Path.GetDirectoryName(_txtPath.Text)
                Catch
                End Try
            End If
            If ofd.ShowDialog(Me) <> DialogResult.OK Then Return

            If ofd.FileNames.Length = 1 Then
                ' Single pick: let the user review it in the textbox and
                ' click Queue themselves, same as before.
                _txtPath.Text = ofd.FileNames(0)
                Return
            End If

            ' Multi-pick: skip the textbox round-trip and queue them
            ' straight through after one confirmation prompt.
            _txtPath.Text = ofd.FileNames(0)
            Dim rsp = MessageBox.Show(Me,
                $"Queue {ofd.FileNames.Length} files for delete-on-reboot?",
                "Confirm bulk queue", MessageBoxButtons.OKCancel, MessageBoxIcon.Question)
            If rsp <> DialogResult.OK Then
                SetStatus("Cancelled.")
                Return
            End If

            Dim flags = ComputeFlags()
            Dim queued As Integer = 0, failed As Integer = 0
            Dim firstError As String = Nothing
            For Each f In ofd.FileNames
                If TryQueueOne(f, flags, firstError) Then queued += 1 Else failed += 1
            Next
            ReportQueueResult(queued, failed, firstError)
            RefreshPending()
        End Using
    End Sub

    Private Sub OnBrowseFolder(sender As Object, e As EventArgs)
        ' FolderBrowserDialog can only pick one folder at a time.  For
        ' multi-folder batches, drag several folders from Explorer onto
        ' the path box instead — the drop handler takes any mix of files
        ' and folders.
        Using fbd As New FolderBrowserDialog() With {
            .Description = "Pick a folder to delete on next reboot (drag multiple folders from Explorer for a batch)",
            .UseDescriptionForTitle = True,
            .ShowNewFolderButton = False
        }
            If Not String.IsNullOrWhiteSpace(_txtPath.Text) Then
                Try
                    If Directory.Exists(_txtPath.Text) Then
                        fbd.SelectedPath = _txtPath.Text
                    Else
                        fbd.SelectedPath = Path.GetDirectoryName(_txtPath.Text)
                    End If
                Catch
                End Try
            End If
            If fbd.ShowDialog(Me) = DialogResult.OK Then
                _txtPath.Text = fbd.SelectedPath
            End If
        End Using
    End Sub

    ' Yes = queue recursively (every file, then every subdir deepest-first,
    ' then the root).  No = queue only the folder itself (will be a no-op
    ' at boot if it isn't actually empty by then).  Cancel = bail.  Returns
    ' Nothing on cancel so callers can distinguish it from "No".
    Private Function AskRecursive(headline As String) As Object
        Dim rsp = MessageBox.Show(Me,
            headline & Environment.NewLine & Environment.NewLine &
            "Session Manager only removes empty directories at boot, so folders with contents are normally silently skipped." & Environment.NewLine & Environment.NewLine &
            "Yes = also queue every file and subdirectory inside (recursive wipe)." & Environment.NewLine &
            "No  = queue just the folder entry itself.",
            "Delete on Reboot — recursive?",
            MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question)
        Select Case rsp
            Case DialogResult.Yes : Return True
            Case DialogResult.No : Return False
            Case Else : Return Nothing
        End Select
    End Function

    ' ── Queue a path for delete-on-reboot ───────────────────────────────

    Private Sub OnQueueClicked(sender As Object, e As EventArgs)
        Dim target = _txtPath.Text.Trim().Trim(""""c)
        If target.Length = 0 Then
            SetStatus("No path entered.")
            Return
        End If

        Dim isDir As Boolean = Directory.Exists(target)
        Dim isFile As Boolean = File.Exists(target)
        If Not (isDir Or isFile) Then
            Dim rsp = MessageBox.Show(Me,
                $"'{target}' does not exist right now.{Environment.NewLine}{Environment.NewLine}" &
                "Queue it anyway?  The Session Manager will silently skip entries that are gone by the time it processes them at next boot.",
                "Path not found", MessageBoxButtons.YesNo, MessageBoxIcon.Question)
            If rsp <> DialogResult.Yes Then
                SetStatus("Cancelled.")
                Return
            End If
        End If

        Dim flags = ComputeFlags()
        Dim queued As Integer = 0, failed As Integer = 0
        Dim firstError As String = Nothing

        If isDir Then
            Dim nonEmpty As Boolean = False
            Try
                nonEmpty = Directory.EnumerateFileSystemEntries(target).Any()
            Catch
                ' Access denied / unreadable — treat as non-empty so we
                ' prompt about recursion anyway.
                nonEmpty = True
            End Try

            If nonEmpty Then
                Dim recursive = AskRecursive($"'{target}' is a non-empty folder.")
                If recursive Is Nothing Then
                    SetStatus("Cancelled.")
                    Return
                End If
                If CBool(recursive) Then
                    QueueDirectoryTree(target, flags, queued, failed, firstError)
                Else
                    If TryQueueOne(target, flags, firstError) Then queued += 1 Else failed += 1
                End If
            Else
                If TryQueueOne(target, flags, firstError) Then queued += 1 Else failed += 1
            End If
        Else
            If TryQueueOne(target, flags, firstError) Then queued += 1 Else failed += 1
        End If

        ReportQueueResult(queued, failed, firstError)
        RefreshPending()
    End Sub

    Private Function ComputeFlags() As UInteger
        Dim flags As UInteger = MOVEFILE_DELAY_UNTIL_REBOOT
        If _chkOverwriteExisting.Checked Then
            flags = flags Or MOVEFILE_REPLACE_EXISTING
        End If
        Return flags
    End Function

    ' Queue one path.  Returns True on success; on failure stores the first
    ' error message we see so the batch summary can show something useful.
    Private Function TryQueueOne(path As String, flags As UInteger, ByRef firstError As String) As Boolean
        If MoveFileEx(path, Nothing, flags) Then
            AppUtils.Log("DelOnReboot", $"Queued: {path}")
            Return True
        End If
        Dim err = Marshal.GetLastWin32Error()
        Dim msg = New System.ComponentModel.Win32Exception(err).Message
        AppUtils.Log("DelOnReboot", $"MoveFileEx failed for '{path}': {msg} (err={err})")
        If firstError Is Nothing Then
            firstError = $"{msg} (error {err}) — e.g. '{path}'"
        End If
        Return False
    End Function

    ' Queue every file + every subdirectory + the root itself for the given
    ' directory tree.  Order matters: Session Manager removes a directory
    ' at boot only when it's empty by that point, so we queue files first,
    ' then subdirectories deepest-first (via descending path-length sort —
    ' not perfect but monotonic for a single tree), then the root last.
    Private Sub QueueDirectoryTree(root As String,
                                   flags As UInteger,
                                   ByRef queued As Integer,
                                   ByRef failed As Integer,
                                   ByRef firstError As String)
        Dim opts As New EnumerationOptions() With {
            .RecurseSubdirectories = True,
            .IgnoreInaccessible = True,
            .ReturnSpecialDirectories = False,
            .AttributesToSkip = FileAttributes.ReparsePoint
        }

        Dim files As New List(Of String)()
        Dim dirs As New List(Of String)()
        Try
            files.AddRange(Directory.EnumerateFiles(root, "*", opts))
            dirs.AddRange(Directory.EnumerateDirectories(root, "*", opts))
        Catch ex As Exception
            AppUtils.Log("DelOnReboot", $"Enumeration failed for '{root}': {ex.Message}")
            If firstError Is Nothing Then firstError = ex.Message
        End Try

        For Each f In files
            If TryQueueOne(f, flags, firstError) Then queued += 1 Else failed += 1
        Next

        ' Deepest first via longest-path first.  Good enough for a single
        ' tree: a child path is always longer than any of its ancestors.
        dirs.Sort(Function(a, b) b.Length.CompareTo(a.Length))
        For Each d In dirs
            If TryQueueOne(d, flags, firstError) Then queued += 1 Else failed += 1
        Next

        If TryQueueOne(root, flags, firstError) Then queued += 1 Else failed += 1
    End Sub

    Private Sub ReportQueueResult(queued As Integer, failed As Integer, firstError As String)
        If failed = 0 Then
            SetStatus($"Queued {queued} entr{If(queued = 1, "y", "ies")}.")
            Return
        End If

        ' Fast path for the "nothing worked and probably because of admin"
        ' case, so the user gets an actionable popup rather than a dry
        ' status line they might miss.
        If queued = 0 AndAlso firstError IsNot Nothing AndAlso
           firstError.StartsWith("Access is denied", StringComparison.OrdinalIgnoreCase) AndAlso
           Not XExeAndXDll.IsRunningAsAdmin() Then
            MessageBox.Show(Me,
                "Access denied.  This tool needs to be running with administrative privileges to queue files for delete-on-reboot." &
                Environment.NewLine & Environment.NewLine &
                "Use More… → App Settings → Run as Admin, then try again.",
                "Access Denied", MessageBoxButtons.OK, MessageBoxIcon.Warning)
            SetStatus("Failed: access denied.")
            Return
        End If

        SetStatus($"Queued {queued}, {failed} failed.  First error: {firstError}")
    End Sub

    ' ── Pending-list enumeration ────────────────────────────────────────

    Private Structure PendingOp
        Public SourcePrefix As String
        Public Source As String
        Public RawSource As String
        Public DestinationPrefix As String
        Public Destination As String
        Public RawDestination As String
        Public ValueName As String
    End Structure

    Private Function ReadPending() As List(Of PendingOp)
        Dim result As New List(Of PendingOp)()
        Try
            Using k = Registry.LocalMachine.OpenSubKey(PendingKeyPath, writable:=False)
                If k Is Nothing Then Return result
                AppendPending(result, k, PendingValueName)
                AppendPending(result, k, PendingValueName2)
            End Using
        Catch ex As Exception
            AppUtils.Log("DelOnReboot", $"ReadPending failed: {ex.Message}")
        End Try
        Return result
    End Function

    Private Sub AppendPending(sink As List(Of PendingOp), key As RegistryKey, valueName As String)
        Dim raw = TryCast(key.GetValue(valueName, Nothing, RegistryValueOptions.DoNotExpandEnvironmentNames), String())
        If raw Is Nothing OrElse raw.Length = 0 Then Return

        ' The REG_MULTI_SZ is flat (source, dest, source, dest, …).  Entries
        ' are source\0dest\0 pairs; dest = "" means delete.
        Dim i As Integer = 0
        While i < raw.Length
            Dim src As String = raw(i) : i += 1
            Dim dst As String = If(i < raw.Length, raw(i), "")
            i += 1
            Dim srcPrefix As String = Nothing, srcPath As String = Nothing
            Dim dstPrefix As String = Nothing, dstPath As String = Nothing
            SplitNtPrefix(src, srcPrefix, srcPath)
            SplitNtPrefix(dst, dstPrefix, dstPath)
            Dim op As New PendingOp() With {
                .RawSource = src,
                .RawDestination = dst,
                .SourcePrefix = srcPrefix,
                .Source = srcPath,
                .DestinationPrefix = dstPrefix,
                .Destination = dstPath,
                .ValueName = valueName
            }
            sink.Add(op)
        End While
    End Sub

    ' Session Manager stores paths in NT namespace form.  Standard paths
    ' are "\??\C:\foo"; a leading "!" means MOVEFILE_REPLACE_EXISTING was
    ' set.  Installers (notably msiexec and Edge's updater) sometimes
    ' write other short prefixes before "\??\" too.  Split the string
    ' into "prefix" (everything up to and including "\??\", or just a
    ' lone leading "!" when there is no "\??\") and "clean path" so
    ' callers can display both — the stripped path for readability and
    ' the raw prefix so nothing unusual is hidden from the user.
    Private Shared Sub SplitNtPrefix(s As String, ByRef prefix As String, ByRef path As String)
        If String.IsNullOrEmpty(s) Then
            prefix = ""
            path = ""
            Return
        End If
        Dim idx = s.IndexOf("\??\", StringComparison.Ordinal)
        If idx >= 0 Then
            prefix = s.Substring(0, idx + 4)
            path = s.Substring(idx + 4)
            Return
        End If
        If s.StartsWith("!") Then
            prefix = "!"
            path = s.Substring(1)
            Return
        End If
        prefix = ""
        path = s
    End Sub

    Private Sub RefreshPending()
        Dim ops = ReadPending()

        _lstPending.BeginUpdate()
        Try
            _lstPending.Items.Clear()
            For idx = 0 To ops.Count - 1
                Dim op = ops(idx)
                Dim isDelete = String.IsNullOrEmpty(op.RawDestination)
                Dim action = If(isDelete, "DELETE", "RENAME")
                Dim dstPrefixCol = If(isDelete, "", op.DestinationPrefix)
                Dim dstPathCol = If(isDelete, "", op.Destination)
                Dim lvi As New ListViewItem(New String() {
                    (idx + 1).ToString(),
                    action,
                    op.SourcePrefix,
                    op.Source,
                    dstPrefixCol,
                    dstPathCol,
                    op.ValueName
                })
                lvi.Tag = op
                If isDelete Then
                    lvi.ForeColor = Color.Firebrick
                End If
                _lstPending.Items.Add(lvi)
            Next
            For Each col As ColumnHeader In _lstPending.Columns
                ' Autosize-content, but keep header width as a floor so
                ' empty columns don't collapse to an unreadable sliver.
                col.Width = -2
            Next
        Finally
            _lstPending.EndUpdate()
        End Try

        SetStatus($"{ops.Count} pending entr{If(ops.Count = 1, "y", "ies")}.")
    End Sub

    Private Sub OnRefreshClicked(sender As Object, e As EventArgs)
        RefreshPending()
    End Sub

    ' ── Remove entries from PendingFileRenameOperations ─────────────────

    Private Sub OnRemoveClicked(sender As Object, e As EventArgs)
        If _lstPending.SelectedItems.Count = 0 Then
            SetStatus("Nothing selected.")
            Return
        End If

        Dim rsp = MessageBox.Show(Me,
            $"Remove {_lstPending.SelectedItems.Count} entr{If(_lstPending.SelectedItems.Count = 1, "y", "ies")} from the pending queue?" &
            Environment.NewLine & Environment.NewLine &
            "This cancels the pending delete/rename — it does NOT delete anything now.",
            "Confirm Remove", MessageBoxButtons.YesNo, MessageBoxIcon.Question)
        If rsp <> DialogResult.Yes Then Return

        ' Build a map ValueName → set of per-value pair-indices to drop.
        ' We walk every list row in order (not just the selected ones) so
        ' the per-value cursor stays aligned with the registry value's
        ' pair ordering — rows for value V have indices 0,1,2,… inside V.
        Dim dropByValue As New Dictionary(Of String, HashSet(Of Integer))()
        Dim perValueCursor As New Dictionary(Of String, Integer)()
        For Each lvi As ListViewItem In _lstPending.Items
            Dim op = CType(lvi.Tag, PendingOp)
            Dim localIdx As Integer = 0
            perValueCursor.TryGetValue(op.ValueName, localIdx)
            If lvi.Selected Then
                Dim set_ As HashSet(Of Integer) = Nothing
                If Not dropByValue.TryGetValue(op.ValueName, set_) Then
                    set_ = New HashSet(Of Integer)()
                    dropByValue(op.ValueName) = set_
                End If
                set_.Add(localIdx)
            End If
            perValueCursor(op.ValueName) = localIdx + 1
        Next

        Dim ok As Boolean = True
        Try
            Using k = Registry.LocalMachine.OpenSubKey(PendingKeyPath, writable:=True)
                If k Is Nothing Then
                    MessageBox.Show(Me, "Session Manager key not found.", "Delete on Reboot", MessageBoxButtons.OK, MessageBoxIcon.Error)
                    Return
                End If

                For Each kvp In dropByValue
                    Dim valueName = kvp.Key
                    Dim dropIdx = kvp.Value
                    Dim raw = TryCast(k.GetValue(valueName, Nothing, RegistryValueOptions.DoNotExpandEnvironmentNames), String())
                    If raw Is Nothing Then Continue For

                    Dim kept As New List(Of String)()
                    Dim i As Integer = 0
                    Dim pairIdx As Integer = 0
                    While i < raw.Length
                        Dim src As String = raw(i) : i += 1
                        Dim dst As String = If(i < raw.Length, raw(i), "")
                        i += 1
                        If Not dropIdx.Contains(pairIdx) Then
                            kept.Add(src)
                            kept.Add(dst)
                        End If
                        pairIdx += 1
                    End While

                    If kept.Count = 0 Then
                        k.DeleteValue(valueName, throwOnMissingValue:=False)
                    Else
                        k.SetValue(valueName, kept.ToArray(), RegistryValueKind.MultiString)
                    End If
                Next
            End Using
        Catch ex As UnauthorizedAccessException
            ok = False
            AppUtils.Log("DelOnReboot", $"Remove failed: {ex.Message}")
            If Not XExeAndXDll.IsRunningAsAdmin() Then
                MessageBox.Show(Me,
                    "Access denied.  Removing pending entries requires administrative privileges." &
                    Environment.NewLine & Environment.NewLine &
                    "Use More… → App Settings → Run as Admin, then try again.",
                    "Access Denied", MessageBoxButtons.OK, MessageBoxIcon.Warning)
            Else
                MessageBox.Show(Me, ex.Message, "Access Denied", MessageBoxButtons.OK, MessageBoxIcon.Warning)
            End If
        Catch ex As Exception
            ok = False
            AppUtils.Log("DelOnReboot", $"Remove failed: {ex.Message}")
            MessageBox.Show(Me, ex.Message, "Delete on Reboot", MessageBoxButtons.OK, MessageBoxIcon.Error)
        End Try

        RefreshPending()
        If ok Then
            SetStatus($"Removed selected entr{If(dropByValue.Count = 1, "y", "ies")}.")
            AppUtils.Log("DelOnReboot", "Pending queue updated.")
        End If
    End Sub

    ' ── Copy pending list to clipboard ─────────────────────────────────

    Private Sub OnCopyClicked(sender As Object, e As EventArgs)
        If _lstPending.Items.Count = 0 Then
            SetStatus("Nothing to copy.")
            Return
        End If

        Dim sb As New StringBuilder()
        sb.AppendLine("Action" & vbTab & "SrcPrefix" & vbTab & "Source" & vbTab & "DstPrefix" & vbTab & "Destination" & vbTab & "RegValue")
        For Each lvi As ListViewItem In _lstPending.Items
            sb.Append(lvi.SubItems(1).Text) : sb.Append(vbTab)
            sb.Append(lvi.SubItems(2).Text) : sb.Append(vbTab)
            sb.Append(lvi.SubItems(3).Text) : sb.Append(vbTab)
            sb.Append(lvi.SubItems(4).Text) : sb.Append(vbTab)
            sb.Append(lvi.SubItems(5).Text) : sb.Append(vbTab)
            sb.AppendLine(lvi.SubItems(6).Text)
        Next

        Try
            Clipboard.SetText(sb.ToString())
            SetStatus($"Copied {_lstPending.Items.Count} row(s) to clipboard.")
        Catch ex As Exception
            SetStatus($"Clipboard copy failed: {ex.Message}")
        End Try
    End Sub

    Private Sub SetStatus(text As String)
        _lblStatus.Text = text
    End Sub

End Class
