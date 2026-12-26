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
    Implements IHeapReportable

    Public Event JumpRequested(sender As Object, va As ULong)

    Private ReadOnly _pid As Integer
    Private _cts As CancellationTokenSource
    ' Backing store for virtual-mode DGV.  Search results land here; the
    ' DGV asks us for cell values via CellValueNeeded rather than us
    ' inserting rows.  Scales cleanly to tens of thousands of hits with
    ' no per-row DataGridViewRow allocation.
    Private _hits As New List(Of Hit)()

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

        ' ── Top panel: [inputs (Fill)] [button-strip (Right)] ──────────────
        ' A previous version anchored the Search/Cancel buttons Top+Right at
        ' fixed X coords.  On any window wider than the initial 900px the
        ' anchor snapshot was wrong and pushed the buttons off-screen (or
        ' under the growing pattern textbox).  Docking sidesteps the whole
        ' anchor-distance-at-set-time trap: the sub-panel takes the right
        ' 200px, the input panel fills what's left, no matter how wide the
        ' form ever gets.
        Dim topPanel As New Panel() With {.Dock = DockStyle.Top, .Height = 84}

        ' Fixed-width button strip; buttons stacked vertically so Search
        ' sits on the same row as the Pattern textbox (Y=8) and Cancel on
        ' the same row as the Type combo (Y=40) — matches the input grid
        ' the eye is already tracking.
        Dim topButtons As New Panel() With {.Dock = DockStyle.Right, .Width = 110}
        _btnSearch = New Button() With {
            .Text = "Search", .Location = New Point(6, 8), .Width = 96, .Height = 26
        }
        _btnCancel = New Button() With {
            .Text = "Cancel", .Location = New Point(6, 40), .Width = 96, .Height = 26, .Enabled = False
        }
        topButtons.Controls.AddRange({_btnSearch, _btnCancel})

        Dim topInputs As New Panel() With {.Dock = DockStyle.Fill, .Padding = New Padding(8, 8, 4, 8)}
        Dim lblPattern As New Label() With {.Text = "Pattern:", .Location = New Point(2, 12), .Width = 60}
        _txtPattern = New TextBox() With {
            .Location = New Point(66, 8), .Width = 400,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Left Or AnchorStyles.Right,
            .Font = New Font("Consolas", 10.0!)
        }
        Dim lblKind As New Label() With {.Text = "Type:", .Location = New Point(2, 44), .Width = 60}
        _cboKind = New ComboBox() With {
            .Location = New Point(66, 40), .Width = 200,
            .DropDownStyle = ComboBoxStyle.DropDownList
        }
        _cboKind.Items.AddRange(New Object() {"Hex bytes  (48 8B ?? 24)", "ASCII string", "UTF-16 string"})
        _cboKind.SelectedIndex = 0
        topInputs.Controls.AddRange({lblPattern, _txtPattern, lblKind, _cboKind})

        ' Fill-child added FIRST so the docked child carves out its edge
        ' from the space the Fill child claimed — same WinForms gotcha the
        ' debugger form's InitDialog documents.
        topPanel.Controls.Add(topInputs)
        topPanel.Controls.Add(topButtons)

        _dgv = New DataGridView() With {
            .Dock = DockStyle.Fill, .ReadOnly = True,
            .AllowUserToAddRows = False, .AllowUserToDeleteRows = False,
            .AllowUserToResizeRows = False, .RowHeadersVisible = False,
            .SelectionMode = DataGridViewSelectionMode.FullRowSelect, .MultiSelect = False,
            .AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None,
            .VirtualMode = True
        }
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colAddr", .HeaderText = "Address", .Width = 160})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colProt", .HeaderText = "Protection", .Width = 120})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colPreview", .HeaderText = "Preview", .Width = 560})
        AppUtils.EnableDoubleBuffering(_dgv)
        AddHandler _dgv.CellValueNeeded, AddressOf Dgv_CellValueNeeded

        ' ── Bottom panel: [status (Fill)] [Close (Right)] ──────────────────
        Dim bottomPanel As New Panel() With {.Dock = DockStyle.Bottom, .Height = 36}
        Dim bottomButtons As New Panel() With {.Dock = DockStyle.Right, .Width = 100}
        _btnClose = New Button() With {
            .Text = "Close", .Location = New Point(6, 4), .Width = 88, .Height = 28,
            .DialogResult = DialogResult.OK
        }
        bottomButtons.Controls.Add(_btnClose)

        _lblStatus = New Label() With {
            .Text = "", .Dock = DockStyle.Fill, .Padding = New Padding(10, 10, 4, 4)
        }
        bottomPanel.Controls.Add(_lblStatus)
        bottomPanel.Controls.Add(bottomButtons)
        Me.CancelButton = _btnClose

        ' Same Fill-first, docked-after pattern here.  Adding DGV before
        ' the top/bottom panels lets them carve out their edges from what
        ' the DGV's Fill would otherwise claim.
        Me.Controls.Add(_dgv)
        Me.Controls.Add(bottomPanel)
        Me.Controls.Add(topPanel)

        AddHandler _dgv.CellDoubleClick, AddressOf Dgv_CellDoubleClick
        AddHandler Me.FormClosing, AddressOf HandleClosing
    End Sub

    Private Sub HandleClosing(sender As Object, e As FormClosingEventArgs)
        _cts?.Cancel()
    End Sub

    Protected Overrides Sub OnFormClosed(e As FormClosedEventArgs)
        ' Drop the virtual-grid row count BEFORE the base dispose cascade.
        ' _hits is capped at MaxHits (50k); same close-lag pattern we fixed
        ' on the hex editor / disassembler / hex-diff forms.
        Try
            _dgv.RowCount = 0
        Catch
        End Try
        MyBase.OnFormClosed(e)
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
        _hits.Clear()
        _dgv.RowCount = 0
        _lblStatus.Text = "Searching..."

        Dim pid = _pid
        Try
            Dim hits = Await Task.Run(Function() DoSearch(pid, pattern, mask, ct), ct)
            If ct.IsCancellationRequested Then
                _lblStatus.Text = $"Cancelled — {hits.Count} hit(s) collected before cancel."
            Else
                _lblStatus.Text = $"{hits.Count} hit(s)."
            End If
            _hits = hits
            _dgv.RowCount = _hits.Count
            _dgv.Invalidate()
        Catch ex As Exception
            _lblStatus.Text = $"Search failed: {ex.Message}"
        Finally
            _btnSearch.Enabled = True
            _btnCancel.Enabled = False
        End Try
    End Sub

    ' Virtual-mode row painter.  Called by the DGV for each cell it needs
    ' to draw; runs once per visible cell per repaint, so it must stay
    ' cheap — no allocations beyond the format strings.
    Private Sub Dgv_CellValueNeeded(sender As Object, e As DataGridViewCellValueEventArgs)
        If e.RowIndex < 0 OrElse e.RowIndex >= _hits.Count Then Return
        Dim h = _hits(e.RowIndex)
        Select Case e.ColumnIndex
            Case 0 : e.Value = $"0x{h.Address:X}"
            Case 1 : e.Value = h.Protection
            Case 2 : e.Value = h.Preview
        End Select
    End Sub

    Private Sub _btnCancel_Click(sender As Object, e As EventArgs) Handles _btnCancel.Click
        _cts?.Cancel()
    End Sub

    Private Sub Dgv_CellDoubleClick(sender As Object, e As DataGridViewCellEventArgs)
        If e.RowIndex < 0 OrElse e.RowIndex >= _hits.Count Then Return
        RaiseEvent JumpRequested(Me, _hits(e.RowIndex).Address)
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

    ' With the DGV in VirtualMode there is no per-row DataGridViewRow
    ' allocation, so we can afford far more hits — the only cost is the
    ' _hits List's memory (~40 bytes per Hit → ~2 MB for 50k).  Practical
    ' searches on a busy target routinely return thousands.
    '
    ' Intentionally does NOT derive from AppUtils.LiveRingBudgetBytes.
    ' This is a correctness guard (defensive stop against a pattern that
    ' matches millions of times), not a sliding scrollback window —
    ' triggering MaxHits means the search is reported as truncated and
    ' the user should refine their pattern.  Different semantics from
    ' the ring-buffer forms, so different policy.
    Private Const MaxHits As Integer = 50000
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

    ' Heap-breakdown participation (see HeapReporter.vb).  _hits is the
    ' only significant buffer — each Hit is ~40 B plus two short strings.
    Private Sub HeapRegister(sender As Object, e As EventArgs) Handles MyBase.Load
        HeapReporter.Register(Me)
    End Sub

    Private Sub HeapUnregister(sender As Object, e As FormClosedEventArgs) Handles MyBase.FormClosed
        HeapReporter.Unregister(Me)
    End Sub

    Public Sub LogHeapBreakdown() Implements IHeapReportable.LogHeapBreakdown
        Try
            AppUtils.Log("Heap", $"MemorySearchForm (pid {_pid}) field sizes:")
            Dim hitsBytes As Long = CLng(_hits.Capacity) * 80L  ' Hit object: header + 2 str refs + ULong + per-hit strings estimated at 2x40 B
            AppUtils.Log("Heap", $"  _hits: {_hits.Count:N0} rows (capacity {_hits.Capacity:N0}) -> approx {HeapFormat.Bytes(hitsBytes)}")
        Catch ex As Exception
            AppUtils.Log("Heap", $"LogHeapBreakdown error: {ex.Message}")
        End Try
    End Sub

End Class
