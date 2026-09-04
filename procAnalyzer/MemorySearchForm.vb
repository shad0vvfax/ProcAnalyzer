Option Strict On
Option Infer On

Imports System.ComponentModel
Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Threading

' ---------------------------------------------------------------------------
' MemorySearchForm — modeless memory-pattern search over a live process.
'
' Walks every readable + committed region via VirtualQueryEx / ReadProcessMemory
' and matches a user-supplied pattern in one of three flavors:
'
'   Hex bytes:  "48 8B ?? 24 08"   ('??' is a single-byte wildcard)
'   ASCII:      "user typed text"
'   UTF-16:     same, but scanned as wide chars (Windows unicode)
'
' Hits are shown in a DGV with (address, region protection, preview).  Double-
' clicking a hit fires JumpRequested — the parent (DebuggerForm) uses that
' to Goto-Address the disassembly pane.
'
' Design notes:
'   - Reads in one-shot per region up to a 4 MB cap.  Anything bigger gets
'     scanned in overlapping chunks so a hit that straddles the boundary is
'     still found.
'   - Search runs on a background Task so the UI stays responsive; a single
'     CTS lets Cancel or a re-Search abort a scan in progress.
'   - No dependency on DebugSession — pure P/Invoke on hProcess — so the
'     dialog stays useful even if the session is briefly detached.
' ---------------------------------------------------------------------------
Public Class MemorySearchForm
    Inherits Form

    Public Event JumpRequested(sender As Object, va As ULong)

    Private ReadOnly _pid As Integer
    Private _cts As CancellationTokenSource

    Private WithEvents _btnSearch As Button
    Private WithEvents _btnCancel As Button
    Private WithEvents _btnClose As Button
    Private WithEvents _txtPattern As TextBox
    Private WithEvents _cboKind As ComboBox
    Private WithEvents _dgv As DataGridView
    Private _lblStatus As Label

    Public Sub New(pid As Integer)
        _pid = pid
        InitDialog()
    End Sub

    Private Sub InitDialog()
        Me.Text = $"Memory Search — PID {_pid}"
        Me.Width = 900
        Me.Height = 560
        Me.MinimumSize = New Size(700, 380)
        Me.StartPosition = FormStartPosition.CenterParent
        Me.Font = New Font("Segoe UI", 9.0!)

        Dim topPanel As New Panel() With {.Dock = DockStyle.Top, .Height = 84, .Padding = New Padding(8)}
        Dim lblPattern As New Label() With {.Text = "Pattern:", .Location = New Point(10, 12), .Width = 60}
        _txtPattern = New TextBox() With {
            .Location = New Point(74, 8), .Width = 620,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Left Or AnchorStyles.Right,
            .Font = New Font("Consolas", 10.0!)
        }
        Dim lblKind As New Label() With {.Text = "Type:", .Location = New Point(10, 44), .Width = 60}
        _cboKind = New ComboBox() With {
            .Location = New Point(74, 40), .Width = 160,
            .DropDownStyle = ComboBoxStyle.DropDownList
        }
        _cboKind.Items.AddRange(New Object() {"Hex bytes  (48 8B ?? 24)", "ASCII string", "UTF-16 string"})
        _cboKind.SelectedIndex = 0

        _btnSearch = New Button() With {
            .Text = "Search", .Location = New Point(700, 6), .Width = 90, .Height = 26,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Right
        }
        _btnCancel = New Button() With {
            .Text = "Cancel", .Location = New Point(700, 38), .Width = 90, .Height = 26,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Right, .Enabled = False
        }
        topPanel.Controls.AddRange({lblPattern, _txtPattern, lblKind, _cboKind, _btnSearch, _btnCancel})

        _dgv = New DataGridView() With {
            .Dock = DockStyle.Fill, .ReadOnly = True,
            .AllowUserToAddRows = False, .AllowUserToDeleteRows = False,
            .AllowUserToResizeRows = False, .RowHeadersVisible = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect, .MultiSelect = False,
            .AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None
        }
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colAddr", .HeaderText = "Address", .Width = 160})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colProt", .HeaderText = "Protection", .Width = 120})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colPreview", .HeaderText = "Preview", .Width = 560})

        Dim bottomPanel As New Panel() With {.Dock = DockStyle.Bottom, .Height = 36}
        _lblStatus = New Label() With {
            .Text = "", .Location = New Point(10, 10), .Width = 700,
            .Anchor = AnchorStyles.Left Or AnchorStyles.Top Or AnchorStyles.Right
        }
        _btnClose = New Button() With {
            .Text = "Close", .Location = New Point(800, 4), .Width = 80, .Height = 26,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Right, .DialogResult = DialogResult.OK
        }
        bottomPanel.Controls.AddRange({_lblStatus, _btnClose})
        Me.CancelButton = _btnClose

        Me.Controls.Add(_dgv)
        Me.Controls.Add(bottomPanel)
        Me.Controls.Add(topPanel)

        AddHandler _dgv.CellDoubleClick, AddressOf Dgv_CellDoubleClick
        AddHandler Me.FormClosing, AddressOf HandleClosing
    End Sub

    Private Sub HandleClosing(sender As Object, e As FormClosingEventArgs)
        _cts?.Cancel()
    End Sub

    Private Async Sub _btnSearch_Click(sender As Object, e As EventArgs) Handles _btnSearch.Click
        Dim pattern As Byte() = Nothing
        Dim mask As Byte() = Nothing
        Dim err = ParsePattern(_txtPattern.Text, _cboKind.SelectedIndex, pattern, mask)
        If err <> "" Then
            _lblStatus.Text = err
            Return
        End If
        _cts?.Cancel()
        _cts = New CancellationTokenSource()
        Dim ct = _cts.Token
        _btnSearch.Enabled = False
        _btnCancel.Enabled = True
        _dgv.Rows.Clear()
        _lblStatus.Text = "Searching..."

        Dim pid = _pid
        Try
            Dim hits = Await Task.Run(Function() DoSearch(pid, pattern, mask, ct), ct)
            If ct.IsCancellationRequested Then
                _lblStatus.Text = $"Cancelled — {hits.Count} hit(s) collected before cancel."
            Else
                _lblStatus.Text = $"{hits.Count} hit(s)."
            End If
            For Each h In hits
                _dgv.Rows.Add($"0x{h.Address:X}", h.Protection, h.Preview)
            Next
        Catch ex As Exception
            _lblStatus.Text = $"Search failed: {ex.Message}"
        Finally
            _btnSearch.Enabled = True
            _btnCancel.Enabled = False
        End Try
    End Sub

    Private Sub _btnCancel_Click(sender As Object, e As EventArgs) Handles _btnCancel.Click
        _cts?.Cancel()
    End Sub

    Private Sub Dgv_CellDoubleClick(sender As Object, e As DataGridViewCellEventArgs)
        If e.RowIndex < 0 Then Return
        Dim s = _dgv.Rows(e.RowIndex).Cells(0).Value?.ToString()
        If String.IsNullOrEmpty(s) Then Return
        Dim raw = s.Trim().TrimStart("0"c).TrimStart("x"c, "X"c)
        Dim v As ULong = 0UL
        If ULong.TryParse(raw, Globalization.NumberStyles.HexNumber,
                          Globalization.CultureInfo.InvariantCulture, v) Then
            RaiseEvent JumpRequested(Me, v)
        End If
    End Sub

    ' ── Pattern parsing ────────────────────────────────────────────────────

    Private Function ParsePattern(input As String, kindIdx As Integer,
                                    ByRef pattern As Byte(), ByRef mask As Byte()) As String
        If String.IsNullOrWhiteSpace(input) Then Return "Empty pattern."
        Select Case kindIdx
            Case 1
                Dim bytes = Encoding.ASCII.GetBytes(input)
                pattern = bytes
                mask = FullMask(bytes.Length)
                Return ""
            Case 2
                Dim bytes = Encoding.Unicode.GetBytes(input)
                pattern = bytes
                mask = FullMask(bytes.Length)
                Return ""
            Case Else
                Dim parts = input.Trim().Split({" "c, ","c, ControlChars.Tab},
                                               StringSplitOptions.RemoveEmptyEntries)
                Dim p As New List(Of Byte)(parts.Length)
                Dim m As New List(Of Byte)(parts.Length)
                For Each tok In parts
                    If tok = "??" OrElse tok = "?" Then
                        p.Add(0)
                        m.Add(0)
                    Else
                        If tok.Length <> 2 Then Return $"Bad hex byte: '{tok}'"
                        Dim b As Byte
                        If Not Byte.TryParse(tok, Globalization.NumberStyles.HexNumber,
                                             Globalization.CultureInfo.InvariantCulture, b) Then
                            Return $"Bad hex byte: '{tok}'"
                        End If
                        p.Add(b)
                        m.Add(&HFF)
                    End If
                Next
                If p.Count = 0 Then Return "Empty pattern."
                pattern = p.ToArray()
                mask = m.ToArray()
                Return ""
        End Select
    End Function

    Private Function FullMask(n As Integer) As Byte()
        Dim m(n - 1) As Byte
        For i = 0 To n - 1 : m(i) = &HFF : Next
        Return m
    End Function

    ' ── Memory walk + match ────────────────────────────────────────────────

    Public Class Hit
        Public Property Address As ULong
        Public Property Protection As String = ""
        Public Property Preview As String = ""
    End Class

    Private Const MEM_COMMIT As UInteger = &H1000UI
    Private Const PAGE_GUARD As UInteger = &H100UI
    Private Const PAGE_NOACCESS As UInteger = &H1UI
    Private Const PROCESS_VM_READ As UInteger = &H10UI
    Private Const PROCESS_QUERY_INFORMATION As UInteger = &H400UI
    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI

    Private Const MaxHits As Integer = 500
    Private Const MaxChunk As Integer = 4 * 1024 * 1024   ' 4 MB per RPM

    <StructLayout(LayoutKind.Sequential)>
    Private Structure MEMORY_BASIC_INFORMATION
        Public BaseAddress As IntPtr
        Public AllocationBase As IntPtr
        Public AllocationProtect As UInteger
        Public PartitionId As UShort
        Public RegionSize As IntPtr
        Public State As UInteger
        Public Protect As UInteger
        Public Type As UInteger
    End Structure

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function OpenProcess(dwDesiredAccess As UInteger, bInheritHandle As Boolean, dwProcessId As UInteger) As IntPtr
    End Function
    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function CloseHandle(h As IntPtr) As Boolean
    End Function
    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function VirtualQueryEx(hProcess As IntPtr, lpAddress As IntPtr,
                                            ByRef lpBuffer As MEMORY_BASIC_INFORMATION,
                                            dwLength As IntPtr) As IntPtr
    End Function
    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Shared Function ReadProcessMemory(hProcess As IntPtr, lpBaseAddress As IntPtr,
                                               lpBuffer As Byte(), nSize As IntPtr,
                                               ByRef lpNumberOfBytesRead As IntPtr) As Boolean
    End Function

    Private Function DoSearch(pid As Integer, pattern As Byte(), mask As Byte(),
                                ct As CancellationToken) As List(Of Hit)
        Dim hits As New List(Of Hit)()
        Dim h = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_LIMITED_INFORMATION, False, CUInt(pid))
        If h = IntPtr.Zero Then
            h = OpenProcess(PROCESS_VM_READ Or PROCESS_QUERY_INFORMATION, False, CUInt(pid))
        End If
        If h = IntPtr.Zero Then Return hits

        Try
            Dim addr As Long = 0
            Dim mbi As MEMORY_BASIC_INFORMATION
            Dim mbiSize As IntPtr = New IntPtr(Marshal.SizeOf(Of MEMORY_BASIC_INFORMATION)())
            Do While addr >= 0
                If ct.IsCancellationRequested Then Exit Do
                If VirtualQueryEx(h, New IntPtr(addr), mbi, mbiSize) = IntPtr.Zero Then Exit Do

                Dim regSize As Long = mbi.RegionSize.ToInt64()
                Dim nextAddr As Long = mbi.BaseAddress.ToInt64() + regSize
                If nextAddr <= addr Then Exit Do

                Dim readable As Boolean = mbi.State = MEM_COMMIT AndAlso
                                          (mbi.Protect And PAGE_GUARD) = 0 AndAlso
                                          (mbi.Protect And PAGE_NOACCESS) = 0
                If readable Then
                    ScanRegion(h, mbi.BaseAddress.ToInt64(), regSize, mbi.Protect,
                               pattern, mask, hits, ct)
                    If hits.Count >= MaxHits Then Exit Do
                End If

                addr = nextAddr
            Loop
        Finally
            CloseHandle(h)
        End Try
        Return hits
    End Function

    ' Reads a region in 4 MB chunks and pattern-matches inside each chunk,
    ' with (pattern.Length - 1) bytes of overlap so a hit that straddles a
    ' chunk boundary is still found.
    Private Sub ScanRegion(h As IntPtr, baseAddr As Long, size As Long, prot As UInteger,
                            pattern As Byte(), mask As Byte(), hits As List(Of Hit),
                            ct As CancellationToken)
        Dim overlap As Integer = pattern.Length - 1
        Dim offset As Long = 0
        Dim buf(MaxChunk - 1) As Byte
        Do While offset < size
            If ct.IsCancellationRequested Then Return
            Dim wanted As Long = Math.Min(CLng(MaxChunk), size - offset)
            Dim bytesRead As IntPtr = IntPtr.Zero
            If Not ReadProcessMemory(h, New IntPtr(baseAddr + offset), buf,
                                     New IntPtr(wanted), bytesRead) Then
                ' Partial region — skip the rest.  VirtualQuery said it was
                ' committed and readable, but a race with the target unmap
                ' can still fail RPM.
                Exit Do
            End If
            Dim got As Integer = CInt(bytesRead.ToInt64())
            If got <= 0 Then Exit Do

            MatchInBuffer(buf, got, baseAddr + offset, prot, pattern, mask, hits)
            If hits.Count >= MaxHits Then Return

            ' Advance by (chunk - overlap) so cross-boundary hits are caught.
            If got < wanted Then Exit Do
            offset += CLng(got - overlap)
            If overlap = 0 Then offset = baseAddr + offset - baseAddr + got   ' just += got
        Loop
    End Sub

    Private Sub MatchInBuffer(buf As Byte(), length As Integer, bufBaseVa As Long,
                                prot As UInteger,
                                pattern As Byte(), mask As Byte(), hits As List(Of Hit))
        Dim n As Integer = length - pattern.Length + 1
        Dim first As Byte = pattern(0)
        Dim firstMask As Byte = mask(0)
        For i As Integer = 0 To n - 1
            If firstMask <> 0 AndAlso (buf(i) And firstMask) <> first Then Continue For
            Dim ok As Boolean = True
            For j As Integer = 1 To pattern.Length - 1
                If mask(j) = 0 Then Continue For
                If (buf(i + j) And mask(j)) <> pattern(j) Then
                    ok = False
                    Exit For
                End If
            Next
            If ok Then
                hits.Add(New Hit() With {
                    .Address = CULng(bufBaseVa + i),
                    .Protection = ProtectionName(prot),
                    .Preview = HexPreview(buf, i, Math.Min(24, length - i))
                })
                If hits.Count >= MaxHits Then Return
            End If
        Next
    End Sub

    Private Shared Function HexPreview(buf As Byte(), offset As Integer, len As Integer) As String
        Dim sb As New StringBuilder(len * 3)
        For i As Integer = 0 To len - 1
            sb.Append(buf(offset + i).ToString("X2"))
            sb.Append(" "c)
        Next
        Return sb.ToString().TrimEnd()
    End Function

    Private Shared Function ProtectionName(p As UInteger) As String
        Select Case p And &HFFUI
            Case &H10UI : Return "PAGE_EXECUTE"
            Case &H20UI : Return "PAGE_EXECUTE_READ"
            Case &H40UI : Return "PAGE_EXECUTE_READWRITE"
            Case &H80UI : Return "PAGE_EXECUTE_WRITECOPY"
            Case &H1UI : Return "PAGE_NOACCESS"
            Case &H2UI : Return "PAGE_READONLY"
            Case &H4UI : Return "PAGE_READWRITE"
            Case &H8UI : Return "PAGE_WRITECOPY"
            Case Else : Return $"0x{p:X}"
        End Select
    End Function

End Class
