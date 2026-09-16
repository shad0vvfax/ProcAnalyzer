Option Strict Off
Option Infer On

Imports System.Diagnostics
Imports System.IO
Imports System.Runtime.InteropServices
Imports System.Security.Cryptography
Imports System.Text
Imports System.Threading.Tasks
Imports Microsoft.Win32

' Loaded kernel drivers list, styled after the process grid.  Columns:
' Base address, name, on-disk path, signature status.  Signature is
' resolved offline via WinVerifyTrust (same primitive MalwareScanner
' uses) so a heavily-loaded system won't hang the enumeration on
' network revocation lookups.
'
' Non-admin runs still get a list — psapi doesn't need SeDebugPrivilege
' — but a few tiny drivers may report "<path unavailable>" if the
' image mapping can't be walked from an unelevated caller.
Public Class LoadedDriversForm
    Inherits Form

    Private ReadOnly _dgv As DataGridView
    Private ReadOnly _lblStatus As Label
    Private ReadOnly _btnRefresh As Button
    Private ReadOnly _btnExport As Button
    Private ReadOnly _btnDetails As Button

    Public Sub New()
        Me.Text = "Loaded Drivers"
        Me.Size = New Drawing.Size(1000, 600)
        Me.MinimumSize = New Drawing.Size(700, 400)

        Dim tbl As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 1,
            .RowCount = 3,
            .Padding = New Padding(6)
        }
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
        Me.Controls.Add(tbl)

        _lblStatus = New Label() With {.Dock = DockStyle.Fill, .AutoEllipsis = True, .Text = "Loading..."}
        tbl.Controls.Add(_lblStatus, 0, 0)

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
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colBase", .HeaderText = "Base Address", .Width = 160})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colName", .HeaderText = "Name", .Width = 200})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colPath", .HeaderText = "Path", .Width = 500})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSig", .HeaderText = "Signature", .Width = 150})
        tbl.Controls.Add(_dgv, 0, 1)

        Dim btnRow As New FlowLayoutPanel() With {.Dock = DockStyle.Fill, .FlowDirection = FlowDirection.RightToLeft, .AutoSize = True}
        _btnRefresh = New Button() With {.Text = "Refresh", .AutoSize = True}
        AddHandler _btnRefresh.Click, Sub() LoadAsync().FireAndForget()
        btnRow.Controls.Add(_btnRefresh)
        _btnExport = New Button() With {.Text = "Export…", .AutoSize = True}
        AddHandler _btnExport.Click, AddressOf OnExport
        btnRow.Controls.Add(_btnExport)
        _btnDetails = New Button() With {.Text = "Details…", .AutoSize = True, .Enabled = False}
        AddHandler _btnDetails.Click, Sub(s, e) OpenDetailsForSelected()
        btnRow.Controls.Add(_btnDetails)
        tbl.Controls.Add(btnRow, 0, 2)

        AddHandler _dgv.SelectionChanged, Sub(s, e) _btnDetails.Enabled = (_dgv.SelectedRows.Count > 0)
        AddHandler _dgv.CellDoubleClick, Sub(s As Object, e As DataGridViewCellEventArgs)
                                             If e.RowIndex >= 0 Then OpenDetailsForSelected()
                                         End Sub
        AddHandler _dgv.KeyDown, Sub(s As Object, e As KeyEventArgs)
                                     If e.KeyCode = Keys.Enter AndAlso _dgv.SelectedRows.Count > 0 Then
                                         OpenDetailsForSelected()
                                         e.Handled = True
                                     End If
                                 End Sub

        AddHandler Me.Shown, Sub(s, e) LoadAsync().FireAndForget()
    End Sub

    Private Sub OpenDetailsForSelected()
        If _dgv.SelectedRows.Count = 0 Then Return
        Dim row = _dgv.SelectedRows(0)
        Dim baseStr = TryCast(row.Cells("colBase").Value, String)
        Dim name = TryCast(row.Cells("colName").Value, String)
        Dim path = TryCast(row.Cells("colPath").Value, String)
        Dim sig = TryCast(row.Cells("colSig").Value, String)
        Using dlg As New DriverDetailsForm(baseStr, name, path, sig)
            dlg.ShowDialog(Me)
        End Using
    End Sub

    ' EnumDeviceDrivers is a psapi call returning kernel-space base
    ' addresses for every loaded driver.  Sizes returned by the API are
    ' pointer counts (not bytes), so multiply on the receive side.
    <DllImport("psapi.dll", SetLastError:=True)>
    Private Shared Function EnumDeviceDrivers(ByVal lpImageBase As IntPtr(), ByVal cb As UInteger, ByRef lpcbNeeded As UInteger) As Boolean
    End Function

    <DllImport("psapi.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Shared Function GetDeviceDriverBaseNameW(ByVal ImageBase As IntPtr, ByVal lpBaseName As StringBuilder, ByVal nSize As UInteger) As UInteger
    End Function

    <DllImport("psapi.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Shared Function GetDeviceDriverFileNameW(ByVal ImageBase As IntPtr, ByVal lpFilename As StringBuilder, ByVal nSize As UInteger) As UInteger
    End Function

    Private Async Function LoadAsync() As Task
        _btnRefresh.Enabled = False
        _btnExport.Enabled = False
        Me.Cursor = Cursors.WaitCursor
        _dgv.Rows.Clear()
        _lblStatus.Text = "Enumerating drivers…"

        Dim rows As List(Of (Base As IntPtr, Name As String, Path As String, Sig As String)) = Nothing
        Try
            rows = Await Task.Run(AddressOf CollectDrivers)
        Catch ex As Exception
            _lblStatus.Text = $"Failed: {ex.Message}"
            Me.Cursor = Cursors.Default
            _btnRefresh.Enabled = True
            _btnExport.Enabled = True
            Return
        End Try

        For Each r In rows
            _dgv.Rows.Add($"0x{r.Base.ToInt64():X16}", r.Name, r.Path, r.Sig)
        Next
        _lblStatus.Text = $"{rows.Count} loaded drivers.  Signature = offline WinVerifyTrust check."

        Me.Cursor = Cursors.Default
        _btnRefresh.Enabled = True
        _btnExport.Enabled = True
    End Function

    Private Sub OnExport(sender As Object, e As EventArgs)
        If _dgv.RowCount = 0 Then
            AppUtils.Log("Drivers", "nothing to export.")
            Return
        End If
        Using sfd As New SaveFileDialog() With {
            .Title = "Export Loaded Drivers",
            .Filter = "JSON Files (*.json)|*.json|All Files (*.*)|*.*",
            .DefaultExt = "json",
            .FileName = $"loaded_drivers_{DateTime.Now:yyyyMMdd_HHmmss}.json",
            .OverwritePrompt = True,
            .AddExtension = True
        }
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return
            Me.Cursor = Cursors.WaitCursor
            Dim ok = AppUtils.ExportDgvToJsonFile(sfd.FileName, _dgv, Me.Text)
            Me.Cursor = Cursors.Default
            AppUtils.Log("Drivers", If(ok,
                $"Exported {_dgv.RowCount} row(s) to {sfd.FileName}",
                $"Export failed writing {sfd.FileName}"))
        End Using
    End Sub

    Private Function CollectDrivers() As List(Of (Base As IntPtr, Name As String, Path As String, Sig As String))
        Dim result As New List(Of (IntPtr, String, String, String))

        ' Probe for buffer size — pass NULL first to learn needed.
        Dim needed As UInteger = 0UI
        Dim tmp(0) As IntPtr
        EnumDeviceDrivers(tmp, 0UI, needed)
        If needed = 0UI Then Return result
        Dim count = CInt(needed \ CUInt(IntPtr.Size))
        Dim arr(count - 1) As IntPtr
        If Not EnumDeviceDrivers(arr, CUInt(count * IntPtr.Size), needed) Then Return result

        For Each drvBase In arr
            If drvBase = IntPtr.Zero Then Continue For
            Dim nameSb As New StringBuilder(260)
            GetDeviceDriverBaseNameW(drvBase, nameSb, CUInt(nameSb.Capacity))
            Dim pathSb As New StringBuilder(520)
            GetDeviceDriverFileNameW(drvBase, pathSb, CUInt(pathSb.Capacity))

            Dim name = nameSb.ToString()
            Dim path = pathSb.ToString()

            ' GetDeviceDriverFileName returns \SystemRoot\... or
            ' \??\C:\... — normalise for WinVerifyTrust.  Fallback to
            ' the raw string on failure.
            Dim normalised = NormaliseDriverPath(path)
            Dim sig As String = "?"
            Try
                If Not String.IsNullOrEmpty(normalised) AndAlso File.Exists(normalised) Then
                    Dim r = MalwareScanner.CheckAuthenticode(normalised)
                    sig = r.SignatureStatus
                    If Not String.IsNullOrEmpty(r.SignerSubject) Then
                        sig &= $" — {r.SignerSubject}"
                    End If
                Else
                    sig = "<path unavailable>"
                End If
            Catch ex As Exception
                sig = $"<err: {ex.Message}>"
            End Try

            result.Add((drvBase, name, If(String.IsNullOrEmpty(normalised), path, normalised), sig))
        Next

        result.Sort(Function(a, b) StringComparer.OrdinalIgnoreCase.Compare(a.Item2, b.Item2))
        Return result
    End Function

    ' Modal per-driver detail sheet.  Given the four grid cells the caller
    ' clicked, this pulls together everything reachable from user mode:
    ' PE header (compile time, machine, subsystem), file version info,
    ' SHA-256, full signer chain from CheckAuthenticode, the service
    ' registry key (Start / ImagePath / DependOnService / Description),
    ' a summary of notable imports (WDM/WDF, filter manager), and a
    ' plain-English note for the dump_* crash-dump shadow drivers.
    '
    ' All disk / registry / crypto work happens on a background thread so
    ' opening the dialog for a slow-to-hash driver doesn't freeze the UI.
    Public Class DriverDetailsForm
        Inherits Form

        Private ReadOnly _baseStr As String
        Private ReadOnly _name As String
        Private ReadOnly _path As String
        Private ReadOnly _sig As String
        Private ReadOnly _txt As TextBox
        Private ReadOnly _lblHeader As Label
        Private ReadOnly _btnOpenFolder As Button
        Private ReadOnly _btnCopyPath As Button
        Private ReadOnly _btnCopySha As Button
        Private ReadOnly _btnVirusTotal As Button
        Private ReadOnly _btnClose As Button
        Private _sha256 As String = ""

        Public Sub New(baseStr As String, name As String, path As String, sig As String)
            _baseStr = If(baseStr, "")
            _name = If(name, "")
            _path = If(path, "")
            _sig = If(sig, "")

            Me.Text = $"Driver Details — {_name}"
            Me.Size = New Drawing.Size(820, 620)
            Me.MinimumSize = New Drawing.Size(600, 400)
            Me.StartPosition = FormStartPosition.CenterParent

            Dim tbl As New TableLayoutPanel() With {
                .Dock = DockStyle.Fill,
                .ColumnCount = 1,
                .RowCount = 3,
                .Padding = New Padding(6)
            }
            tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
            tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
            tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))
            tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))
            Me.Controls.Add(tbl)

            _lblHeader = New Label() With {
                .Dock = DockStyle.Fill,
                .AutoEllipsis = True,
                .Text = $"{_name}    {_baseStr}",
                .Font = New Drawing.Font("Segoe UI", 10.0!, Drawing.FontStyle.Bold),
                .Padding = New Padding(2, 0, 2, 4)
            }
            tbl.Controls.Add(_lblHeader, 0, 0)

            _txt = New TextBox() With {
                .Dock = DockStyle.Fill,
                .Multiline = True,
                .ReadOnly = True,
                .ScrollBars = ScrollBars.Both,
                .WordWrap = False,
                .Font = New Drawing.Font("Consolas", 9.0!),
                .Text = "Collecting details…"
            }
            tbl.Controls.Add(_txt, 0, 1)

            Dim btnRow As New FlowLayoutPanel() With {.Dock = DockStyle.Fill, .FlowDirection = FlowDirection.RightToLeft, .AutoSize = True}
            _btnClose = New Button() With {.Text = "Close", .AutoSize = True}
            AddHandler _btnClose.Click, Sub() Me.Close()
            btnRow.Controls.Add(_btnClose)

            _btnVirusTotal = New Button() With {.Text = "Lookup SHA-256 on VirusTotal", .AutoSize = True, .Enabled = False}
            AddHandler _btnVirusTotal.Click, Sub() OpenVirusTotal()
            btnRow.Controls.Add(_btnVirusTotal)

            _btnCopySha = New Button() With {.Text = "Copy SHA-256", .AutoSize = True, .Enabled = False}
            AddHandler _btnCopySha.Click, Sub() CopyToClipboardSafe(_sha256)
            btnRow.Controls.Add(_btnCopySha)

            _btnCopyPath = New Button() With {.Text = "Copy Path", .AutoSize = True, .Enabled = File.Exists(_path)}
            AddHandler _btnCopyPath.Click, Sub() CopyToClipboardSafe(_path)
            btnRow.Controls.Add(_btnCopyPath)

            _btnOpenFolder = New Button() With {.Text = "Open Containing Folder", .AutoSize = True, .Enabled = File.Exists(_path)}
            AddHandler _btnOpenFolder.Click, Sub() OpenContainingFolder()
            btnRow.Controls.Add(_btnOpenFolder)

            tbl.Controls.Add(btnRow, 0, 2)

            AddHandler Me.Shown, Sub(s, e) LoadDetailsAsync().FireAndForget()
        End Sub

        Private Async Function LoadDetailsAsync() As Task
            Dim body As String = ""
            Try
                body = Await Task.Run(Function() BuildDetailsText())
            Catch ex As Exception
                body = $"Failed to gather details: {ex.Message}"
            End Try
            _txt.Text = body
            _txt.SelectionStart = 0
            _txt.SelectionLength = 0
            _btnCopySha.Enabled = Not String.IsNullOrEmpty(_sha256)
            _btnVirusTotal.Enabled = Not String.IsNullOrEmpty(_sha256)
        End Function

        Private Function BuildDetailsText() As String
            Dim sb As New StringBuilder()

            sb.AppendLine("[ Basics ]")
            sb.AppendLine($"  Name        : {_name}")
            sb.AppendLine($"  Base        : {_baseStr}")
            sb.AppendLine($"  Path        : {_path}")
            sb.AppendLine($"  Grid sig    : {_sig}")
            sb.AppendLine()

            ' dump_* crash-dump stack shadows: no on-disk file exists.
            ' Explain what they actually are so the user isn't left
            ' guessing why File.Exists returned false.
            If _name.StartsWith("dump_", StringComparison.OrdinalIgnoreCase) Then
                Dim underlying = _name.Substring("dump_".Length)
                Dim note As String
                Select Case underlying.ToLowerInvariant()
                    Case "dumpfve.sys" : note = "BitLocker Full Volume Encryption (fvevol.sys)"
                    Case "dumpstorport.sys" : note = "Storage Port driver (storport.sys)"
                    Case "stornvme.sys" : note = "NVMe Storport miniport (stornvme.sys)"
                    Case Else : note = $"underlying driver: {underlying}"
                End Select
                sb.AppendLine("[ Crash-Dump Stack Image ]")
                sb.AppendLine("  This is a crash-dump stack shadow image, not a real")
                sb.AppendLine("  driver on disk.  Windows re-maps the underlying driver")
                sb.AppendLine($"  ({note}) into a second kernel image at boot so a bugcheck")
                sb.AppendLine("  can still write the dump after the normal storage stack")
                sb.AppendLine("  has been torn down.  GetDeviceDriverFileName returns a")
                sb.AppendLine("  synthetic path that does not resolve on disk — that is")
                sb.AppendLine("  normal and expected.")
                sb.AppendLine()
            End If

            If Not File.Exists(_path) Then
                sb.AppendLine("[ On-disk analysis ]")
                sb.AppendLine("  Skipped — file is not present at the reported path.")
                Return sb.ToString()
            End If

            ' File size + hash (SHA-256 only — MD5/SHA-1 add noise for a
            ' driver-triage view; SHA-256 is what the VT/MB lookups pivot on).
            Try
                Dim fi As New FileInfo(_path)
                sb.AppendLine("[ File ]")
                sb.AppendLine($"  Size        : {fi.Length:N0} bytes")
                sb.AppendLine($"  Modified UTC: {fi.LastWriteTimeUtc:u}")
                sb.AppendLine($"  SHA-256     : {ComputeSha256(_path)}")
                sb.AppendLine()
            Catch ex As Exception
                sb.AppendLine($"  (file metadata failed: {ex.Message})")
                sb.AppendLine()
            End Try

            ' Version info — CompanyName / ProductName / FileVersion.  Cheap
            ' shell call, no PE parse required.  Very useful when a driver
            ' has been renamed but the resource block still identifies it.
            Try
                Dim fvi = FileVersionInfo.GetVersionInfo(_path)
                sb.AppendLine("[ Version Info ]")
                sb.AppendLine($"  Company     : {NullIfEmpty(fvi.CompanyName)}")
                sb.AppendLine($"  Product     : {NullIfEmpty(fvi.ProductName)}")
                sb.AppendLine($"  Description : {NullIfEmpty(fvi.FileDescription)}")
                sb.AppendLine($"  Original    : {NullIfEmpty(fvi.OriginalFilename)}")
                sb.AppendLine($"  Internal    : {NullIfEmpty(fvi.InternalName)}")
                sb.AppendLine($"  FileVersion : {NullIfEmpty(fvi.FileVersion)}")
                sb.AppendLine($"  ProdVersion : {NullIfEmpty(fvi.ProductVersion)}")
                sb.AppendLine()
            Catch ex As Exception
                sb.AppendLine($"  (version info failed: {ex.Message})")
                sb.AppendLine()
            End Try

            ' PE header — TimeDateStamp is the compile time; Machine tells
            ' us x64/ARM64; imports let us classify WDM vs WDF and spot a
            ' minifilter (fltmgr.sys import) at zero extra cost.
            Try
                Dim pe = PeInspector.ParsePe(_path)
                sb.AppendLine("[ PE Header ]")
                sb.AppendLine($"  Machine     : {pe.CoffHeader.MachineDescription} (0x{pe.CoffHeader.Machine:X4})")
                sb.AppendLine($"  Compile time: {pe.CoffHeader.TimeDateStampUtc:u} (0x{pe.CoffHeader.TimeDateStamp:X8})")
                sb.AppendLine($"  Subsystem   : {pe.OptionalHeader.SubsystemDescription} (0x{pe.OptionalHeader.Subsystem:X4})")
                sb.AppendLine($"  ImageBase   : 0x{pe.OptionalHeader.ImageBase:X16}")
                sb.AppendLine($"  SizeOfImage : {pe.OptionalHeader.SizeOfImage:N0} bytes")

                Dim importsList = pe.ImportDescriptors
                If importsList IsNot Nothing AndAlso importsList.Count > 0 Then
                    Dim names = importsList.
                        Select(Function(d) If(d.DllName, "")).
                        Where(Function(s) Not String.IsNullOrEmpty(s)).
                        ToList()
                    Dim hasWdf = names.Any(Function(n) n.Equals("wdfldr.sys", StringComparison.OrdinalIgnoreCase))
                    Dim hasFlt = names.Any(Function(n) n.Equals("fltmgr.sys", StringComparison.OrdinalIgnoreCase))
                    Dim hasNdis = names.Any(Function(n) n.Equals("ndis.sys", StringComparison.OrdinalIgnoreCase))
                    Dim hasHal = names.Any(Function(n) n.Equals("hal.dll", StringComparison.OrdinalIgnoreCase))
                    Dim frameworks As New List(Of String)
                    If hasWdf Then frameworks.Add("WDF (KMDF, imports wdfldr.sys)")
                    If hasFlt Then frameworks.Add("Minifilter (imports fltmgr.sys)")
                    If hasNdis Then frameworks.Add("NDIS network driver (imports ndis.sys)")
                    If hasHal Then frameworks.Add("uses HAL")
                    If frameworks.Count = 0 Then frameworks.Add("plain WDM / no framework markers")
                    sb.AppendLine($"  Kind hints  : {String.Join(", ", frameworks)}")
                    sb.AppendLine($"  Imports {names.Count} DLL(s): {String.Join(", ", names.Take(12))}{If(names.Count > 12, $" … (+{names.Count - 12} more)", "")}")
                End If
                sb.AppendLine()
            Catch ex As Exception
                sb.AppendLine($"  (PE parse failed: {ex.Message})")
                sb.AppendLine()
            End Try

            ' Full signer chain — the grid only shows the leaf subject.
            ' Issuer + thumbprint + validity + countersign timestamp are
            ' what you actually want when triaging an unfamiliar driver.
            Try
                Dim r = MalwareScanner.CheckAuthenticode(_path)
                sb.AppendLine("[ Authenticode ]")
                sb.AppendLine($"  Status      : {r.SignatureStatus}")
                If Not String.IsNullOrEmpty(r.SignerSubject) Then sb.AppendLine($"  Subject     : {r.SignerSubject}")
                If Not String.IsNullOrEmpty(r.SignerIssuer) Then sb.AppendLine($"  Issuer      : {r.SignerIssuer}")
                If Not String.IsNullOrEmpty(r.SignerThumbprint) Then sb.AppendLine($"  Thumbprint  : {r.SignerThumbprint}")
                If r.SignerNotBefore <> Nothing AndAlso r.SignerNotBefore.Year > 1900 Then
                    sb.AppendLine($"  Not before  : {r.SignerNotBefore:u}")
                End If
                If r.SignerNotAfter <> Nothing AndAlso r.SignerNotAfter.Year > 1900 Then
                    sb.AppendLine($"  Not after   : {r.SignerNotAfter:u}")
                End If
                If Not String.IsNullOrEmpty(r.SignerCounterSignerTime) Then
                    sb.AppendLine($"  Timestamped : {r.SignerCounterSignerTime}")
                End If
                sb.AppendLine()
            Catch ex As Exception
                sb.AppendLine($"  (authenticode check failed: {ex.Message})")
                sb.AppendLine()
            End Try

            ' Service registry — every kernel driver Windows loads has an
            ' HKLM\SYSTEM\CurrentControlSet\Services\<key>.  Start type
            ' distinguishes boot-critical drivers from third-party filters;
            ' DependOnService is useful for spotting AV/EDR stacks.
            Try
                Dim svcName = Path.GetFileNameWithoutExtension(_name)
                Using k = Registry.LocalMachine.OpenSubKey($"SYSTEM\CurrentControlSet\Services\{svcName}", writable:=False)
                    If k IsNot Nothing Then
                        sb.AppendLine($"[ Service key: HKLM\SYSTEM\CurrentControlSet\Services\{svcName} ]")
                        Dim startVal = k.GetValue("Start")
                        Dim typeVal = k.GetValue("Type")
                        sb.AppendLine($"  Start       : {FormatStart(startVal)}")
                        sb.AppendLine($"  Type        : {FormatServiceType(typeVal)}")
                        Dim ip = TryCast(k.GetValue("ImagePath"), String)
                        If Not String.IsNullOrEmpty(ip) Then sb.AppendLine($"  ImagePath   : {ip}")
                        Dim grp = TryCast(k.GetValue("Group"), String)
                        If Not String.IsNullOrEmpty(grp) Then sb.AppendLine($"  Group       : {grp}")
                        Dim desc = TryCast(k.GetValue("Description"), String)
                        If Not String.IsNullOrEmpty(desc) Then sb.AppendLine($"  Description : {desc}")
                        Dim disp = TryCast(k.GetValue("DisplayName"), String)
                        If Not String.IsNullOrEmpty(disp) Then sb.AppendLine($"  DisplayName : {disp}")
                        Dim dep = TryCast(k.GetValue("DependOnService"), String())
                        If dep IsNot Nothing AndAlso dep.Length > 0 Then
                            sb.AppendLine($"  DependOnService: {String.Join(", ", dep)}")
                        End If
                        sb.AppendLine()
                    Else
                        sb.AppendLine($"[ Service key ]  (no HKLM\...\Services\{svcName} — driver may be loaded by a different service name)")
                        sb.AppendLine()
                    End If
                End Using
            Catch ex As Exception
                sb.AppendLine($"  (registry lookup failed: {ex.Message})")
                sb.AppendLine()
            End Try

            Return sb.ToString()
        End Function

        Private Function ComputeSha256(path As String) As String
            Try
                Using fs As New FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read Or FileShare.Delete)
                    Using sha = SHA256.Create()
                        Dim h = sha.ComputeHash(fs)
                        _sha256 = BitConverter.ToString(h).Replace("-", "").ToLowerInvariant()
                        Return _sha256
                    End Using
                End Using
            Catch ex As Exception
                Return $"<hash failed: {ex.Message}>"
            End Try
        End Function

        Private Shared Function NullIfEmpty(s As String) As String
            Return If(String.IsNullOrWhiteSpace(s), "(none)", s.Trim())
        End Function

        ' HKLM Start values, per SERVICE_* constants.
        Private Shared Function FormatStart(v As Object) As String
            If v Is Nothing Then Return "(unset)"
            Dim n = Convert.ToInt32(v)
            Select Case n
                Case 0 : Return "0  Boot"
                Case 1 : Return "1  System"
                Case 2 : Return "2  Auto"
                Case 3 : Return "3  Demand"
                Case 4 : Return "4  Disabled"
                Case Else : Return n.ToString()
            End Select
        End Function

        ' HKLM Type values, per SERVICE_* constants — only the kernel /
        ' filesystem entries are relevant here, everything else falls back
        ' to a hex display.
        Private Shared Function FormatServiceType(v As Object) As String
            If v Is Nothing Then Return "(unset)"
            Dim n = Convert.ToInt32(v)
            Select Case n
                Case 1 : Return "1  Kernel driver"
                Case 2 : Return "2  File system driver"
                Case 8 : Return "8  Recognizer driver"
                Case Else : Return $"0x{n:X}"
            End Select
        End Function

        Private Sub OpenContainingFolder()
            Try
                Dim folder = Path.GetDirectoryName(_path)
                If String.IsNullOrEmpty(folder) OrElse Not Directory.Exists(folder) Then Return
                Process.Start(New ProcessStartInfo("explorer.exe", $"/select,""{_path}""") With {.UseShellExecute = True})
            Catch ex As Exception
                AppUtils.Log("Drivers", $"Open folder failed: {ex.Message}")
            End Try
        End Sub

        Private Sub OpenVirusTotal()
            If String.IsNullOrEmpty(_sha256) Then Return
            Dim guiBase As String = AppSettings.VirusTotalGuiBase
            If String.IsNullOrEmpty(guiBase) Then
                AppUtils.Log("Drivers", "VirusTotal browser link is disabled in settings (virustotal_gui_base is empty).")
                Return
            End If
            Try
                Process.Start(New ProcessStartInfo($"{guiBase}{_sha256}") With {.UseShellExecute = True})
            Catch ex As Exception
                AppUtils.Log("Drivers", $"VT open failed: {ex.Message}")
            End Try
        End Sub

        Private Shared Sub CopyToClipboardSafe(s As String)
            If String.IsNullOrEmpty(s) Then Return
            Try
                Clipboard.SetText(s)
            Catch
            End Try
        End Sub
    End Class

    Private Shared Function NormaliseDriverPath(p As String) As String
        If String.IsNullOrEmpty(p) Then Return p
        Dim windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows)
        If p.StartsWith("\SystemRoot\", StringComparison.OrdinalIgnoreCase) Then
            Return Path.Combine(windir, p.Substring("\SystemRoot\".Length))
        End If
        If p.StartsWith("\??\", StringComparison.OrdinalIgnoreCase) Then
            Return p.Substring(4)
        End If
        If p.StartsWith("System32\", StringComparison.OrdinalIgnoreCase) Then
            Return Path.Combine(windir, p)
        End If
        Return p
    End Function

End Class
