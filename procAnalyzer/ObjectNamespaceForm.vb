Option Strict Off
Option Infer On

Imports System.Runtime.InteropServices
Imports System.Text

' Browser for the NT object namespace — the kernel-managed tree of named
' objects (Device, GLOBAL??, BaseNamedObjects, KnownDlls, Sessions, RPC
' Control, …).  Roots at "\" and lets the operator drill down.  Each
' directory is enumerated live via NtQueryDirectoryObject; symlink
' targets are resolved on demand so a large namespace doesn't pay for
' unused symlink reads.
'
' Access rights the browser asks for are the minimum needed to READ:
'   DIRECTORY_QUERY     (0x0001) for NtOpenDirectoryObject
'   SYMBOLIC_LINK_QUERY (0x0001) for NtOpenSymbolicLinkObject
' No writes, no traversal-only, no create — the form never modifies the
' namespace.  Some subtrees (\Sessions\<n>\Windows, protected job/pipe
' dirs) still refuse DIRECTORY_QUERY without elevation; those show as
' "(access denied)" instead of erroring the whole view.
Public Class ObjectNamespaceForm
    Inherits Form
    Implements IHeapReportable

    Private ReadOnly _tree As TreeView
    Private ReadOnly _dgv As DataGridView
    Private ReadOnly _txtPath As TextBox
    Private ReadOnly _lblStatus As Label
    Private ReadOnly _btnGo As Button
    Private ReadOnly _btnRefresh As Button
    Private ReadOnly _btnExport As Button

    ' Backing store for the virtual-mode DataGridView.  The grid holds no
    ' row objects of its own; CellValueNeeded pulls from this list on
    ' every visible-cell repaint.  Populated by PopulateGridFor, consumed
    ' by the double-click / export handlers.  Directories like
    ' \BaseNamedObjects on a busy box regularly hit 5000+ entries — going
    ' virtual keeps the ~3× cell allocations off the heap and lets the
    ' grid render as fast as the enumeration completes.
    Private ReadOnly _rows As New List(Of GridRow)()

    Private Class GridRow
        Public Property Name As String = ""
        Public Property TypeName As String = ""
        Public Property Target As String = ""
    End Class

    ' Sentinel used on a lazily-populated node so TreeView shows the
    ' expand chevron before we've actually enumerated the directory.
    Private Const LazyPlaceholderTag As String = "__lazy__"

    Public Sub New()
        Me.Text = "Object Namespace Browser"
        Me.Size = New Size(1100, 680)
        Me.MinimumSize = New Size(700, 400)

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

        ' ── Address bar ────────────────────────────────────────────────
        Dim addrRow As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 4,
            .RowCount = 1,
            .AutoSize = True,
            .Margin = New Padding(0, 0, 0, 4)
        }
        addrRow.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        addrRow.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        addrRow.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        addrRow.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))

        ' Vertically center everything in the row: Anchor with no Top/Bottom
        ' bit tells TableLayoutPanel to center the control in its cell.
        ' Dock=Fill on the TextBox would force the row to the TextBox's
        ' height and pin the AutoSize buttons to the top — hence the earlier
        ' offset — so the TextBox uses Anchor=Left|Right instead.
        Dim lblPath As New Label() With {.Text = "Path:", .AutoSize = True, .Anchor = AnchorStyles.Left, .TextAlign = ContentAlignment.MiddleLeft, .Margin = New Padding(0, 0, 6, 0)}
        _txtPath = New TextBox() With {.Anchor = AnchorStyles.Left Or AnchorStyles.Right, .Text = "\", .Font = New Font("Consolas", 9.0!)}
        _btnGo = New Button() With {.Text = "Go", .AutoSize = True, .Anchor = AnchorStyles.Left, .Margin = New Padding(6, 0, 4, 0)}
        _btnRefresh = New Button() With {.Text = "Refresh", .AutoSize = True, .Anchor = AnchorStyles.Left}
        addrRow.Controls.Add(lblPath, 0, 0)
        addrRow.Controls.Add(_txtPath, 1, 0)
        addrRow.Controls.Add(_btnGo, 2, 0)
        addrRow.Controls.Add(_btnRefresh, 3, 0)
        tbl.Controls.Add(addrRow, 0, 0)

        ' ── Split: tree | grid ─────────────────────────────────────────
        ' FixedPanel=Panel1 keeps the tree at a fixed width when the form
        ' resizes — the grid needs the horizontal room to show its Name /
        ' Type / Target columns without truncation.  SplitterDistance is
        ' applied AFTER add-to-parent and again on Load, because setting
        ' it in the initializer (before the container has a parent, so its
        ' Width is undefined) makes the layout pass clamp it back to a
        ' value like the container's default width — that's what was
        ' letting the tree eat almost the whole form.
        Dim split As New SplitContainer() With {
            .Dock = DockStyle.Fill,
            .Orientation = Orientation.Vertical,
            .FixedPanel = FixedPanel.Panel1,
            .Panel1MinSize = 180
        }
        tbl.Controls.Add(split, 0, 1)
        split.SplitterDistance = 300
        AddHandler Me.Load, Sub(s, e) split.SplitterDistance = 300

        _tree = New TreeView() With {
            .Dock = DockStyle.Fill,
            .HideSelection = False,
            .ShowNodeToolTips = True,
            .Font = New Font("Segoe UI", 9.0!)
        }
        split.Panel1.Controls.Add(_tree)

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
            .Font = New Font("Consolas", 9.0!),
            .ClipboardCopyMode = DataGridViewClipboardCopyMode.EnableWithoutHeaderText,
            .VirtualMode = True
        }
        AppUtils.EnableDoubleBuffering(_dgv)
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colName", .HeaderText = "Name", .Width = 320})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colType", .HeaderText = "Type", .Width = 160})
        _dgv.Columns.Add(New DataGridViewTextBoxColumn() With {.Name = "colTarget", .HeaderText = "Symlink Target / Info", .Width = 500})
        AddHandler _dgv.CellValueNeeded, AddressOf OnGridCellValueNeeded
        split.Panel2.Controls.Add(_dgv)

        ' ── Bottom row: status + export ────────────────────────────────
        Dim bottom As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 2,
            .RowCount = 1,
            .AutoSize = True
        }
        bottom.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        bottom.ColumnStyles.Add(New ColumnStyle(SizeType.AutoSize))
        _lblStatus = New Label() With {.Dock = DockStyle.Fill, .AutoEllipsis = True, .Text = "Ready.", .TextAlign = ContentAlignment.MiddleLeft}
        _btnExport = New Button() With {.Text = "Export…", .AutoSize = True}
        bottom.Controls.Add(_lblStatus, 0, 0)
        bottom.Controls.Add(_btnExport, 1, 0)
        tbl.Controls.Add(bottom, 0, 2)

        ' ── Wiring ─────────────────────────────────────────────────────
        AddHandler _tree.BeforeExpand, AddressOf OnTreeBeforeExpand
        AddHandler _tree.AfterSelect, AddressOf OnTreeAfterSelect
        AddHandler _dgv.CellDoubleClick, AddressOf OnGridDoubleClick
        AddHandler _btnGo.Click, Sub(s, e) NavigateTo(_txtPath.Text)
        AddHandler _btnRefresh.Click, Sub(s, e)
                                          ' If a lazy placeholder is selected
                                          ' ("(access denied)", "(loading…)"),
                                          ' Refresh the placeholder's PARENT —
                                          ' that's the directory the user
                                          ' actually wants to retry (e.g.
                                          ' after elevating).
                                          Dim node = _tree.SelectedNode
                                          If node IsNot Nothing AndAlso
                                             TypeOf node.Tag Is String AndAlso
                                             DirectCast(node.Tag, String) = LazyPlaceholderTag Then
                                              node = node.Parent
                                          End If
                                          Dim cur = If(node?.Tag?.ToString(), "\")
                                          RepopulateNode(node, cur, force:=True)
                                          PopulateGridFor(cur)
                                      End Sub
        AddHandler _btnExport.Click, AddressOf OnExport
        AddHandler _txtPath.KeyDown, Sub(s, e)
                                         If e.KeyCode = Keys.Enter Then
                                             e.SuppressKeyPress = True
                                             NavigateTo(_txtPath.Text)
                                         End If
                                     End Sub

        AddHandler Me.Shown, Sub(s, e) InitializeTree()
    End Sub

    Private Sub InitializeTree()
        _tree.BeginUpdate()
        Try
            _tree.Nodes.Clear()
            Dim root As New TreeNode("\") With {.Tag = "\"}
            root.Nodes.Add(New TreeNode("(loading…)") With {.Tag = LazyPlaceholderTag})
            _tree.Nodes.Add(root)
            root.Expand()
            _tree.SelectedNode = root
        Finally
            _tree.EndUpdate()
        End Try
    End Sub

    Private Sub OnTreeBeforeExpand(sender As Object, e As TreeViewCancelEventArgs)
        If e.Node Is Nothing Then Return
        ' Populate on first expand only — nodes already filled retain their
        ' children, and Refresh is the explicit re-enumerate path.
        If e.Node.Nodes.Count = 1 AndAlso
           TypeOf e.Node.Nodes(0).Tag Is String AndAlso
           DirectCast(e.Node.Nodes(0).Tag, String) = LazyPlaceholderTag Then
            RepopulateNode(e.Node, e.Node.Tag?.ToString(), force:=False)
        End If
    End Sub

    Private Sub OnTreeAfterSelect(sender As Object, e As TreeViewEventArgs)
        If e.Node Is Nothing Then Return
        Dim path = e.Node.Tag?.ToString()
        If String.IsNullOrEmpty(path) Then Return
        ' Placeholder rows ("(loading…)", "(access denied)") carry the
        ' lazy-load sentinel as their Tag — they're not real namespace
        ' paths.  Clicking one used to push "__lazy__" into the address
        ' bar and fire NtOpenDirectoryObject("__lazy__"), which returns
        ' STATUS_OBJECT_PATH_SYNTAX_BAD.  Keep the row visible for
        ' Refresh, but do NOT touch the address bar or the grid.
        If path = LazyPlaceholderTag Then Return
        _txtPath.Text = path
        PopulateGridFor(path)
    End Sub

    ' Double-clicking a Directory row descends into it.  Symlinks whose
    ' target is itself a directory also follow (that's how you traverse
    ' \DosDevices → \GLOBAL?? or \KernelObjects → \).  Anything else is
    ' just a leaf; the row's Symlink Target column already shows all we
    ' can reasonably display without opening the object.
    Private Sub OnGridDoubleClick(sender As Object, e As DataGridViewCellEventArgs)
        If e.RowIndex < 0 OrElse e.RowIndex >= _rows.Count Then Return
        Dim row = _rows(e.RowIndex)
        Dim name = row.Name
        Dim typ = row.TypeName
        Dim target = row.Target

        Dim curPath = If(_tree.SelectedNode?.Tag?.ToString(), "\")

        If String.Equals(typ, "Directory", StringComparison.OrdinalIgnoreCase) Then
            NavigateTo(CombinePath(curPath, name))
        ElseIf String.Equals(typ, "SymbolicLink", StringComparison.OrdinalIgnoreCase) AndAlso
               Not String.IsNullOrWhiteSpace(target) AndAlso
               target.StartsWith("\", StringComparison.Ordinal) Then
            ' Follow only namespace-absolute targets — a \DosDevices\C: →
            ' \??\C:\… style target maps into the filesystem and we don't
            ' browse that here.
            NavigateTo(target)
        End If
    End Sub

    Private Sub OnExport(sender As Object, e As EventArgs)
        Using sfd As New SaveFileDialog()
            sfd.Title = "Export Directory Listing"
            sfd.Filter = "CSV (*.csv)|*.csv|Text (*.txt)|*.txt"
            sfd.FileName = "objnamespace.csv"
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return

            Dim sb As New StringBuilder()
            sb.AppendLine("Name,Type,Target")
            For Each row In _rows
                sb.AppendLine($"{CsvEscape(row.Name)},{CsvEscape(row.TypeName)},{CsvEscape(row.Target)}")
            Next
            IO.File.WriteAllText(sfd.FileName, sb.ToString())
            AppUtils.Log("ObjectNamespace", $"Exported {_rows.Count} entries → {sfd.FileName}")
        End Using
    End Sub

    Private Shared Function CsvEscape(s As String) As String
        If s Is Nothing Then Return ""
        If s.IndexOfAny({","c, """"c, ControlChars.Lf, ControlChars.Cr}) < 0 Then Return s
        Return """" & s.Replace("""", """""") & """"
    End Function

    Private Shared Function CombinePath(basePath As String, name As String) As String
        If String.IsNullOrEmpty(basePath) Then basePath = "\"
        If basePath = "\" Then Return "\" & name
        Return basePath.TrimEnd("\"c) & "\" & name
    End Function

    ' Walks the tree to select the node matching path, lazy-expanding
    ' ancestors as needed.  Falls back to re-populating the grid alone
    ' when the target path can't be located in the tree (typical for
    ' subtrees whose parent refused DIRECTORY_QUERY).
    Private Sub NavigateTo(rawPath As String)
        If String.IsNullOrWhiteSpace(rawPath) Then Return
        Dim path = NormalizePath(rawPath)
        _txtPath.Text = path

        Dim segments = If(path = "\", New String() {}, path.TrimStart("\"c).Split("\"c))
        If _tree.Nodes.Count = 0 Then InitializeTree()
        Dim cursor As TreeNode = _tree.Nodes(0)

        For Each seg In segments
            ' Force-expand the current cursor so its children exist.
            If cursor.Nodes.Count = 1 AndAlso
               TypeOf cursor.Nodes(0).Tag Is String AndAlso
               DirectCast(cursor.Nodes(0).Tag, String) = LazyPlaceholderTag Then
                RepopulateNode(cursor, cursor.Tag?.ToString(), force:=False)
            End If
            cursor.Expand()

            Dim next_ As TreeNode = Nothing
            For Each c As TreeNode In cursor.Nodes
                If String.Equals(c.Text, seg, StringComparison.OrdinalIgnoreCase) Then
                    next_ = c
                    Exit For
                End If
            Next
            If next_ Is Nothing Then
                ' No tree node for this segment — still populate the grid
                ' directly from that path so the user can browse leaves.
                _tree.SelectedNode = cursor
                PopulateGridFor(path)
                Return
            End If
            cursor = next_
        Next

        _tree.SelectedNode = cursor
        cursor.EnsureVisible()
        PopulateGridFor(path)
    End Sub

    ' Trims the detailed FormatNtStatus message down to the leading clause
    ' — everything up to the first " — " separator, or the whole string
    ' when there isn't one.  Used for compact tree-node labels; the full
    ' string lives on the tooltip and in the status bar so the "run as
    ' SYSTEM" hint isn't lost, just moved off the tree.
    Private Shared Function ShortErrorLabel(fullErr As String) As String
        If String.IsNullOrEmpty(fullErr) Then Return "access denied"
        Dim dashIdx = fullErr.IndexOf(" — ", StringComparison.Ordinal)
        If dashIdx > 0 Then Return fullErr.Substring(0, dashIdx)
        Return fullErr
    End Function

    Private Shared Function NormalizePath(p As String) As String
        Dim s = p.Trim()
        If s.Length = 0 Then Return "\"
        If Not s.StartsWith("\"c) Then s = "\" & s
        ' Collapse duplicate separators but keep the leading root "\".
        While s.Contains("\\")
            s = s.Replace("\\", "\")
        End While
        If s.Length > 1 Then s = s.TrimEnd("\"c)
        If s.Length = 0 Then s = "\"
        Return s
    End Function

    ' Re-enumerate a directory and rebuild the tree node's children.
    ' Called on first expand (force=False) and on Refresh (force=True) —
    ' the only difference is whether we treat existing children as
    ' authoritative or blow them away first.
    Private Sub RepopulateNode(node As TreeNode, path As String, force As Boolean)
        If node Is Nothing OrElse String.IsNullOrEmpty(path) Then Return
        If Not force Then
            Dim onlyPlaceholder = node.Nodes.Count = 1 AndAlso
                                  TypeOf node.Nodes(0).Tag Is String AndAlso
                                  DirectCast(node.Nodes(0).Tag, String) = LazyPlaceholderTag
            If Not onlyPlaceholder Then Return
        End If

        Dim entries As List(Of ObjNsEntry) = Nothing
        Dim err As String = Nothing
        Try
            entries = EnumerateDirectory(path, err)
        Catch ex As Exception
            err = ex.Message
        End Try

        _tree.BeginUpdate()
        Try
            node.Nodes.Clear()
            If entries Is Nothing Then
                ' Preserve a placeholder so the user can still click Refresh
                ' after e.g. UAC-elevating, without losing the row entirely.
                ' Keep the tree label short — the detailed reason (which
                ' includes the "run as SYSTEM" hint for DACL-denials) goes
                ' on a tooltip and drives the status bar as well.
                Dim fullErr = If(err, "access denied")
                Dim shortErr = ShortErrorLabel(fullErr)
                Dim placeholder As New TreeNode($"({shortErr})") With {
                    .Tag = LazyPlaceholderTag,
                    .ToolTipText = fullErr
                }
                node.Nodes.Add(placeholder)
                Return
            End If

            For Each ent In entries.Where(Function(x) String.Equals(x.TypeName, "Directory", StringComparison.OrdinalIgnoreCase)) _
                                   .OrderBy(Function(x) x.Name, StringComparer.OrdinalIgnoreCase)
                Dim child As New TreeNode(ent.Name) With {.Tag = CombinePath(path, ent.Name)}
                child.Nodes.Add(New TreeNode("(loading…)") With {.Tag = LazyPlaceholderTag})
                node.Nodes.Add(child)
            Next
        Finally
            _tree.EndUpdate()
        End Try
    End Sub

    Private Sub PopulateGridFor(path As String)
        ' Virtual-mode grid population: fill the backing list first, then
        ' set RowCount in one step so the grid does exactly one layout
        ' invalidation regardless of how many entries there are.  Setting
        ' RowCount to 0 first drops the current display without touching
        ' any per-row state (there is none — that's the point of virtual).
        _dgv.RowCount = 0
        _rows.Clear()

        Dim err As String = Nothing
        Dim entries As List(Of ObjNsEntry) = Nothing
        Try
            entries = EnumerateDirectory(path, err)
        Catch ex As Exception
            err = ex.Message
        End Try

        If entries Is Nothing Then
            _lblStatus.Text = $"{path}   ({If(err, "access denied")})"
            Return
        End If

        For Each ent In entries.OrderBy(Function(x) x.TypeName, StringComparer.OrdinalIgnoreCase) _
                               .ThenBy(Function(x) x.Name, StringComparer.OrdinalIgnoreCase)
            Dim target As String = ""
            If String.Equals(ent.TypeName, "SymbolicLink", StringComparison.OrdinalIgnoreCase) Then
                target = ResolveSymlink(CombinePath(path, ent.Name))
            End If
            _rows.Add(New GridRow With {.Name = ent.Name, .TypeName = ent.TypeName, .Target = target})
        Next

        _dgv.RowCount = _rows.Count
        _dgv.Invalidate()   ' repaint the visible window against the new backing list

        _lblStatus.Text = $"{path}   ({entries.Count:N0} entries)"
    End Sub

    ' CellValueNeeded fires on every visible cell repaint — the grid
    ' asks us for content on demand instead of maintaining its own row
    ' objects.  Column name → backing-list field.  A stale event whose
    ' RowIndex outraces a repopulate (e.g. Refresh while scrolling) just
    ' produces a blank cell instead of throwing.
    Private Sub OnGridCellValueNeeded(sender As Object, e As DataGridViewCellValueEventArgs)
        If e.RowIndex < 0 OrElse e.RowIndex >= _rows.Count Then Return
        Dim row = _rows(e.RowIndex)
        Select Case _dgv.Columns(e.ColumnIndex).Name
            Case "colName" : e.Value = row.Name
            Case "colType" : e.Value = row.TypeName
            Case "colTarget" : e.Value = row.Target
        End Select
    End Sub

    ' ═════════════════════════════════════════════════════════════════════
    ' Native bindings
    ' ═════════════════════════════════════════════════════════════════════

    Private Class ObjNsEntry
        Public Name As String
        Public TypeName As String
    End Class

    Private Const DIRECTORY_QUERY As UInteger = &H1UI
    Private Const SYMBOLIC_LINK_QUERY As UInteger = &H1UI
    Private Const OBJ_CASE_INSENSITIVE As UInteger = &H40UI
    ' MAXIMUM_ALLOWED asks the Object Manager to grant every access right the
    ' caller's token evaluates to on this object's DACL. Some directories deny
    ' a specific right (DIRECTORY_QUERY) while still allowing a broader access
    ' class the caller happens to hold — this fallback catches those without
    ' widening the "normal" request. Won't rescue directories where the ACL
    ' grants NO access to the caller (e.g. \UMDFCommunicationPorts on Win11,
    ' which is SYSTEM-only) — that's a genuine deny.
    Private Const MAXIMUM_ALLOWED As UInteger = &H2000000UI

    Private Const STATUS_SUCCESS As Integer = 0
    Private Const STATUS_NO_MORE_ENTRIES As Integer = &H8000001A
    Private Const STATUS_MORE_ENTRIES As Integer = &H105
    Private Const STATUS_BUFFER_TOO_SMALL As Integer = &HC0000023
    Private Const STATUS_ACCESS_DENIED As Integer = &HC0000022

    <StructLayout(LayoutKind.Sequential)>
    Private Structure UNICODE_STRING
        Public Length As UShort
        Public MaximumLength As UShort
        Public Buffer As IntPtr
    End Structure

    ' x64 layout: 4+4pad+8+8+4+4pad+8+8 = 48 bytes. InitializeObjectAttributes
    ' fills the same fields; we set Length in the ctor helper below.
    <StructLayout(LayoutKind.Sequential)>
    Private Structure OBJECT_ATTRIBUTES
        Public Length As UInteger
        Public RootDirectory As IntPtr
        Public ObjectName As IntPtr
        Public Attributes As UInteger
        Public SecurityDescriptor As IntPtr
        Public SecurityQualityOfService As IntPtr
    End Structure

    ' Matches the OBJECT_DIRECTORY_INFORMATION array element returned by
    ' NtQueryDirectoryObject.  Each entry's Name/TypeName buffers point
    ' back into the same output buffer we passed in.
    <StructLayout(LayoutKind.Sequential)>
    Private Structure OBJECT_DIRECTORY_INFORMATION
        Public Name As UNICODE_STRING
        Public TypeName As UNICODE_STRING
    End Structure

    <DllImport("ntdll.dll")>
    Private Shared Function NtOpenDirectoryObject(ByRef DirectoryHandle As IntPtr, DesiredAccess As UInteger, ByRef ObjectAttributes As OBJECT_ATTRIBUTES) As Integer
    End Function

    <DllImport("ntdll.dll")>
    Private Shared Function NtQueryDirectoryObject(DirectoryHandle As IntPtr, Buffer As IntPtr, Length As UInteger, ReturnSingleEntry As Boolean, RestartScan As Boolean, ByRef Context As UInteger, ByRef ReturnLength As UInteger) As Integer
    End Function

    <DllImport("ntdll.dll")>
    Private Shared Function NtOpenSymbolicLinkObject(ByRef LinkHandle As IntPtr, DesiredAccess As UInteger, ByRef ObjectAttributes As OBJECT_ATTRIBUTES) As Integer
    End Function

    <DllImport("ntdll.dll")>
    Private Shared Function NtQuerySymbolicLinkObject(LinkHandle As IntPtr, ByRef LinkTarget As UNICODE_STRING, ByRef ReturnedLength As UInteger) As Integer
    End Function

    <DllImport("ntdll.dll")>
    Private Shared Function NtClose(Handle As IntPtr) As Integer
    End Function

    ' Builds an OBJECT_ATTRIBUTES that points at the caller-supplied
    ' UNICODE_STRING.  The caller keeps ownership of the UNICODE_STRING
    ' storage (and its Buffer) for the whole lifetime of the Nt* call
    ' — we hand back a GCHandle so the caller can free it after.
    Private Shared Function BuildObjectAttributes(ByRef nameStr As UNICODE_STRING, ByRef pName As IntPtr) As OBJECT_ATTRIBUTES
        pName = Marshal.AllocHGlobal(Marshal.SizeOf(Of UNICODE_STRING)())
        Marshal.StructureToPtr(nameStr, pName, False)
        Dim oa As New OBJECT_ATTRIBUTES With {
            .Length = CUInt(Marshal.SizeOf(Of OBJECT_ATTRIBUTES)()),
            .RootDirectory = IntPtr.Zero,
            .ObjectName = pName,
            .Attributes = OBJ_CASE_INSENSITIVE,
            .SecurityDescriptor = IntPtr.Zero,
            .SecurityQualityOfService = IntPtr.Zero
        }
        Return oa
    End Function

    Private Shared Function MakeUnicodeString(s As String, ByRef pBuffer As IntPtr) As UNICODE_STRING
        Dim bytes = Encoding.Unicode.GetBytes(s)
        pBuffer = Marshal.AllocHGlobal(bytes.Length)
        Marshal.Copy(bytes, 0, pBuffer, bytes.Length)
        Return New UNICODE_STRING With {
            .Length = CUShort(bytes.Length),
            .MaximumLength = CUShort(bytes.Length),
            .Buffer = pBuffer
        }
    End Function

    Private Shared Function EnumerateDirectory(path As String, ByRef err As String) As List(Of ObjNsEntry)
        err = Nothing
        Dim pNameBuf As IntPtr = IntPtr.Zero
        Dim pOa As IntPtr = IntPtr.Zero
        Dim hDir As IntPtr = IntPtr.Zero
        Dim buf As IntPtr = IntPtr.Zero

        Try
            Dim us = MakeUnicodeString(path, pNameBuf)
            Dim oa = BuildObjectAttributes(us, pOa)

            Dim status = NtOpenDirectoryObject(hDir, DIRECTORY_QUERY, oa)
            If status = STATUS_ACCESS_DENIED Then
                ' Retry with MAXIMUM_ALLOWED — see the constant's comment for
                ' why this catches a real class of denials (specific right
                ' refused but a broader access class allowed) without opening
                ' up the tool's normal request path.
                status = NtOpenDirectoryObject(hDir, MAXIMUM_ALLOWED, oa)
            End If
            If status <> STATUS_SUCCESS Then
                err = FormatNtStatus("NtOpenDirectoryObject", status)
                Return Nothing
            End If

            ' 64 KB fits several thousand entries in practice; grow only if
            ' the kernel says BUFFER_TOO_SMALL, which never happens for
            ' NtQueryDirectoryObject when ReturnSingleEntry=FALSE (it just
            ' returns what fits and sets STATUS_MORE_ENTRIES).
            Dim bufSize As UInteger = 65536UI
            buf = Marshal.AllocHGlobal(CInt(bufSize))

            Dim results As New List(Of ObjNsEntry)()
            Dim context As UInteger = 0UI
            Dim firstCall As Boolean = True

            Do
                Dim returned As UInteger = 0UI
                status = NtQueryDirectoryObject(hDir, buf, bufSize, ReturnSingleEntry:=False, RestartScan:=firstCall, Context:=context, ReturnLength:=returned)
                firstCall = False

                If status = STATUS_NO_MORE_ENTRIES Then Exit Do

                If status <> STATUS_SUCCESS AndAlso status <> STATUS_MORE_ENTRIES Then
                    err = FormatNtStatus("NtQueryDirectoryObject", status)
                    Exit Do
                End If

                ' Walk the array until we hit the zero-name sentinel.
                Dim entrySize = Marshal.SizeOf(Of OBJECT_DIRECTORY_INFORMATION)()
                Dim cursor = buf
                Do
                    Dim odi = Marshal.PtrToStructure(Of OBJECT_DIRECTORY_INFORMATION)(cursor)
                    If odi.Name.Length = 0 AndAlso odi.Name.Buffer = IntPtr.Zero Then Exit Do

                    Dim name = If(odi.Name.Buffer <> IntPtr.Zero AndAlso odi.Name.Length > 0,
                                  Marshal.PtrToStringUni(odi.Name.Buffer, odi.Name.Length \ 2),
                                  "")
                    Dim typeName = If(odi.TypeName.Buffer <> IntPtr.Zero AndAlso odi.TypeName.Length > 0,
                                      Marshal.PtrToStringUni(odi.TypeName.Buffer, odi.TypeName.Length \ 2),
                                      "")
                    results.Add(New ObjNsEntry With {.Name = name, .TypeName = typeName})
                    cursor = IntPtr.Add(cursor, entrySize)
                Loop

                If status = STATUS_SUCCESS Then Exit Do
            Loop

            Return results
        Finally
            If hDir <> IntPtr.Zero Then NtClose(hDir)
            If buf <> IntPtr.Zero Then Marshal.FreeHGlobal(buf)
            If pOa <> IntPtr.Zero Then Marshal.FreeHGlobal(pOa)
            If pNameBuf <> IntPtr.Zero Then Marshal.FreeHGlobal(pNameBuf)
        End Try
    End Function

    Private Shared Function ResolveSymlink(fullPath As String) As String
        Dim pNameBuf As IntPtr = IntPtr.Zero
        Dim pOa As IntPtr = IntPtr.Zero
        Dim hLink As IntPtr = IntPtr.Zero
        Dim pTargetBuf As IntPtr = IntPtr.Zero

        Try
            Dim us = MakeUnicodeString(fullPath, pNameBuf)
            Dim oa = BuildObjectAttributes(us, pOa)

            Dim status = NtOpenSymbolicLinkObject(hLink, SYMBOLIC_LINK_QUERY, oa)
            If status <> STATUS_SUCCESS Then Return $"(open err 0x{status:X8})"

            Const targetSize As UShort = 4096
            pTargetBuf = Marshal.AllocHGlobal(targetSize)
            Dim target As New UNICODE_STRING With {
                .Length = 0,
                .MaximumLength = targetSize,
                .Buffer = pTargetBuf
            }
            Dim returned As UInteger = 0UI
            status = NtQuerySymbolicLinkObject(hLink, target, returned)
            If status <> STATUS_SUCCESS Then Return $"(query err 0x{status:X8})"

            If target.Length = 0 OrElse target.Buffer = IntPtr.Zero Then Return ""
            Return Marshal.PtrToStringUni(target.Buffer, target.Length \ 2)
        Finally
            If hLink <> IntPtr.Zero Then NtClose(hLink)
            If pTargetBuf <> IntPtr.Zero Then Marshal.FreeHGlobal(pTargetBuf)
            If pOa <> IntPtr.Zero Then Marshal.FreeHGlobal(pOa)
            If pNameBuf <> IntPtr.Zero Then Marshal.FreeHGlobal(pNameBuf)
        End Try
    End Function

    Private Shared Function FormatNtStatus(fn As String, status As Integer) As String
        Select Case status
            Case STATUS_ACCESS_DENIED
                ' Include the specific right we asked for and a hint about
                ' the fix — several OM subtrees (\UMDFCommunicationPorts,
                ' select \Sessions\<n>\… branches, \Silo\… on server SKUs)
                ' have DACLs that grant DIRECTORY_QUERY only to SYSTEM, so
                ' even an elevated Administrator with SeDebugPrivilege gets
                ' this response.  Saying so up front stops the "am I
                ' supposed to elevate?" question.
                Return "access denied — DIRECTORY_QUERY refused (run as SYSTEM to view)"
            Case Else
                Return $"{fn} → 0x{status:X8}"
        End Select
    End Function

    ' Heap-breakdown participation (see HeapReporter.vb).  _rows is the
    ' only noteworthy buffer; a GridRow is three string refs plus the
    ' strings themselves (~120 B typical).
    Private Sub HeapRegister(sender As Object, e As EventArgs) Handles MyBase.Load
        HeapReporter.Register(Me)
    End Sub

    Private Sub HeapUnregister(sender As Object, e As FormClosedEventArgs) Handles MyBase.FormClosed
        HeapReporter.Unregister(Me)
    End Sub

    Public Sub LogHeapBreakdown() Implements IHeapReportable.LogHeapBreakdown
        Try
            AppUtils.Log("Heap", "ObjectNamespaceForm field sizes:")
            Dim rowsBytes As Long = CLng(_rows.Count) * 120L
            AppUtils.Log("Heap", $"  _rows (virtual-mode backing): {_rows.Count:N0} entries (approx {HeapFormat.Bytes(rowsBytes)})")
            Dim nodeCount As Integer = 0
            Try
                nodeCount = CountTreeNodes(_tree.Nodes)
            Catch
            End Try
            AppUtils.Log("Heap", $"  _tree: {nodeCount:N0} materialised nodes")
        Catch ex As Exception
            AppUtils.Log("Heap", $"LogHeapBreakdown error: {ex.Message}")
        End Try
    End Sub

    Private Shared Function CountTreeNodes(nodes As TreeNodeCollection) As Integer
        Dim n As Integer = 0
        For Each node As TreeNode In nodes
            n += 1
            n += CountTreeNodes(node.Nodes)
        Next
        Return n
    End Function

End Class
