Option Strict Off
Option Infer On

Imports System.IO
Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Threading.Tasks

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
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colPath", .HeaderText = "Path", .AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colSig", .HeaderText = "Signature", .Width = 150})
        tbl.Controls.Add(_dgv, 0, 1)

        Dim btnRow As New FlowLayoutPanel() With {.Dock = DockStyle.Fill, .FlowDirection = FlowDirection.RightToLeft, .AutoSize = True}
        _btnRefresh = New Button() With {.Text = "Refresh", .AutoSize = True}
        AddHandler _btnRefresh.Click, Sub() LoadAsync().FireAndForget()
        btnRow.Controls.Add(_btnRefresh)
        _btnExport = New Button() With {.Text = "Export…", .AutoSize = True}
        AddHandler _btnExport.Click, AddressOf OnExport
        btnRow.Controls.Add(_btnExport)
        tbl.Controls.Add(btnRow, 0, 2)

        AddHandler Me.Shown, Sub(s, e)
                                 AppUtils.FreezeFillColumn(_dgv.Columns("colPath"))
                                 LoadAsync().FireAndForget()
                             End Sub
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
            AppUtils.Log("Loaded drivers: nothing to export.")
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
            AppUtils.Log(If(ok,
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
