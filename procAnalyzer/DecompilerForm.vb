Option Strict Off
Option Infer On

Imports System.Collections
Imports System.IO
Imports System.Reflection.Metadata
Imports System.Reflection.Metadata.Ecma335
Imports System.Resources
Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Text.RegularExpressions
Imports System.Threading
Imports System.Threading.Tasks
Imports ICSharpCode.Decompiler
Imports ICSharpCode.Decompiler.CSharp
Imports ICSharpCode.Decompiler.Disassembler
Imports ICSharpCode.Decompiler.Metadata
Imports ICSharpCode.Decompiler.TypeSystem

' Managed-code decompiler view — an ILSpy-style tree of the types in a .NET
' assembly, backed by ICSharpCode.Decompiler.  Left pane is a lazy-populated
' TreeView (assembly → namespace → type → nested type); right pane is a
' read-only text box showing either decompiled C# or raw IL for whatever
' type is currently selected.  The whole thing intentionally stays code-only
' (no Designer file) so it slots in the same way ObjectNamespaceForm does.
'
' Decompilation is CPU-bound and can be slow on large types, so every
' decompile call runs on a background Task and gates its result on a
' cancellation token that's cancelled the moment the selection changes.
' Without that, clicking rapidly through types would race stale results
' onto the pane in whatever order they finished.
Public Class DecompilerForm
    Inherits Form

    Private ReadOnly _tree As TreeView
    Private ReadOnly _treeMenu As ContextMenuStrip
    Private ReadOnly _txt As TextBox
    Private ReadOnly _tsOpen As ToolStripButton
    Private ReadOnly _tsWhole As ToolStripButton
    Private ReadOnly _tsSave As ToolStripButton
    Private ReadOnly _tsFindStrings As ToolStripButton
    Private ReadOnly _tsRefs As ToolStripButton
    Private ReadOnly _tsExtractRes As ToolStripButton
    Private ReadOnly _tsMode As ToolStripComboBox
    Private ReadOnly _tsStatus As ToolStripLabel
    Private ReadOnly _tsSplit As SplitContainer

    ' Ctrl+F inline search bar — sits docked at the bottom of the code
    ' pane, hidden until Ctrl+F pops it open.  Kept as its own field set
    ' so Escape can hide it and Enter can drive Find Next/Prev without
    ' hunting through the control tree.
    Private ReadOnly _searchPanel As Panel
    Private ReadOnly _searchBox As TextBox
    Private ReadOnly _searchNext As Button
    Private ReadOnly _searchPrev As Button
    Private ReadOnly _searchClose As Button
    Private ReadOnly _searchStatus As Label

    ' Set to Nothing until an assembly is opened.  Kept alive for the
    ' lifetime of the form because DecompileTypeAsString reuses its
    ' internal type system on every call.
    Private _decompiler As CSharpDecompiler
    Private _peFile As PEFile
    Private _asmPath As String = ""

    ' Cancel-and-replace the previous decompile job whenever the user
    ' picks a different node so slow decompiles don't overwrite fresh
    ' results out of order.
    Private _pending As CancellationTokenSource

    Private Const ModeCSharp As String = "C#"
    Private Const ModeIL As String = "IL"
    Private Const ModeMetadata As String = "Metadata"

    ' Windows TextBox default tab stop is 8 characters, so decompiler
    ' output (which uses real \t) ends up indented halfway across the
    ' pane at three-plus nesting levels.  Normalizing to 4-space soft
    ' tabs matches ~every IDE default and keeps the code readable.
    Private Const IndentSpaces As String = "    "

    ' User32 scroll-reset — Windows TextBox has no managed API for
    ' "scroll to the top-left corner".  SelectionStart = 0 +
    ' ScrollToCaret handles the vertical axis; only WM_HSCROLL/SB_LEFT
    ' pulls the horizontal scrollbar back to zero.  Without this, a
    ' short line at the top of the newly-loaded type stays hidden off
    ' to the left because the horizontal offset was inherited from
    ' whatever the last type looked like.
    Private Const WM_HSCROLL As Integer = &H114
    Private Const WM_VSCROLL As Integer = &H115
    Private Const SB_LEFT As Integer = 6
    Private Const SB_TOP As Integer = 6

    <DllImport("user32.dll", CharSet:=CharSet.Auto)>
    Private Shared Function SendMessage(hWnd As IntPtr, msg As Integer, wParam As IntPtr, lParam As IntPtr) As IntPtr
    End Function

    Public Sub New()
        Me.Text = "Decompiler"
        Me.Size = New Size(1200, 780)
        Me.MinimumSize = New Size(700, 400)

        ' ── Toolbar ────────────────────────────────────────────────────
        Dim ts As New ToolStrip() With {.GripStyle = ToolStripGripStyle.Hidden}
        _tsOpen = New ToolStripButton("Open Assembly...")
        _tsWhole = New ToolStripButton("Decompile Whole Module") With {.Enabled = False}
        _tsSave = New ToolStripButton("Save Output...") With {.Enabled = False}
        _tsFindStrings = New ToolStripButton("Find Strings...") With {.Enabled = False}
        _tsRefs = New ToolStripButton("References") With {.Enabled = False}
        _tsExtractRes = New ToolStripButton("Extract Resources...") With {.Enabled = False}
        _tsMode = New ToolStripComboBox() With {.DropDownStyle = ComboBoxStyle.DropDownList, .Width = 100}
        _tsMode.Items.AddRange(New Object() {ModeCSharp, ModeIL, ModeMetadata})
        _tsMode.SelectedIndex = 0
        _tsStatus = New ToolStripLabel("(no assembly loaded)")
        ts.Items.AddRange(New ToolStripItem() {
            _tsOpen,
            New ToolStripSeparator(),
            _tsWhole,
            _tsSave,
            New ToolStripSeparator(),
            _tsFindStrings,
            _tsRefs,
            _tsExtractRes,
            New ToolStripSeparator(),
            New ToolStripLabel("View:"), _tsMode,
            New ToolStripSeparator(),
            _tsStatus
        })
        Me.Controls.Add(ts)

        ' ── Split ──────────────────────────────────────────────────────
        _tsSplit = New SplitContainer() With {
            .Dock = DockStyle.Fill,
            .Orientation = Orientation.Vertical,
            .SplitterDistance = 340
        }
        Me.Controls.Add(_tsSplit)
        _tsSplit.BringToFront()

        _tree = New TreeView() With {
            .Dock = DockStyle.Fill,
            .HideSelection = False,
            .Font = New Font("Segoe UI", 9.0!)
        }
        _tsSplit.Panel1.Controls.Add(_tree)

        _treeMenu = New ContextMenuStrip()
        _treeMenu.Items.Add("Copy Full Name", Nothing, AddressOf OnTreeCopyName)
        _treeMenu.Items.Add("Save Type As...", Nothing, AddressOf OnTreeSaveType)
        AddHandler _treeMenu.Opening, AddressOf OnTreeMenuOpening
        _tree.ContextMenuStrip = _treeMenu

        ' ── Inline search bar (Ctrl+F) ────────────────────────────────
        ' Docked to the bottom of the code pane so it's always visible
        ' without covering code, and hidden by default so it takes zero
        ' space until the user actually invokes Find.
        _searchPanel = New Panel() With {
            .Dock = DockStyle.Bottom,
            .Height = 30,
            .BackColor = SystemColors.ControlLight,
            .Visible = False
        }
        Dim lbl As New Label() With {
            .Text = "Find:",
            .AutoSize = True,
            .Location = New Point(6, 8)
        }
        _searchBox = New TextBox() With {
            .Location = New Point(46, 4),
            .Width = 320,
            .Font = New Font("Consolas", 9.5!)
        }
        _searchNext = New Button() With {.Text = "Next", .Location = New Point(372, 3), .Width = 60}
        _searchPrev = New Button() With {.Text = "Prev", .Location = New Point(436, 3), .Width = 60}
        _searchStatus = New Label() With {
            .Text = "",
            .AutoSize = False,
            .Location = New Point(504, 8),
            .Size = New Size(300, 20),
            .ForeColor = Color.DimGray
        }
        _searchClose = New Button() With {
            .Text = "✕",
            .Width = 26,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Right
        }
        _searchClose.Location = New Point(_searchPanel.ClientSize.Width - 30, 3)
        _searchPanel.Controls.AddRange(New Control() {lbl, _searchBox, _searchNext, _searchPrev, _searchStatus, _searchClose})
        AddHandler _searchNext.Click, Sub(s, e) FindInPane(True)
        AddHandler _searchPrev.Click, Sub(s, e) FindInPane(False)
        AddHandler _searchClose.Click, Sub(s, e) HideSearchBar()
        AddHandler _searchBox.KeyDown, AddressOf OnSearchKeyDown

        _txt = New TextBox() With {
            .Dock = DockStyle.Fill,
            .Multiline = True,
            .ReadOnly = True,
            .ScrollBars = ScrollBars.Both,
            .WordWrap = False,
            .Font = New Font("Consolas", 9.5!),
            .BackColor = Color.White,
            .HideSelection = False
        }
        _tsSplit.Panel2.Controls.Add(_txt)
        _tsSplit.Panel2.Controls.Add(_searchPanel)

        AddHandler _tsOpen.Click, AddressOf OnOpenClick
        AddHandler _tsWhole.Click, AddressOf OnWholeClick
        AddHandler _tsSave.Click, AddressOf OnSaveClick
        AddHandler _tsFindStrings.Click, AddressOf OnFindStringsClick
        AddHandler _tsRefs.Click, AddressOf OnReferencesClick
        AddHandler _tsExtractRes.Click, AddressOf OnExtractResourcesClick
        AddHandler _tsMode.SelectedIndexChanged, AddressOf OnModeChanged
        AddHandler _tree.AfterSelect, AddressOf OnTreeSelect

        Me.KeyPreview = True
        AddHandler Me.FormClosed, AddressOf OnClosedHandler
    End Sub

    ' Ctrl+F is caught form-wide (KeyPreview=True on the form isn't quite
    ' enough because TextBox eats Ctrl+F itself, so we intercept before
    ' the child controls see it).
    Protected Overrides Function ProcessCmdKey(ByRef msg As Message, keyData As Keys) As Boolean
        If keyData = (Keys.Control Or Keys.F) Then
            ShowSearchBar()
            Return True
        End If
        Return MyBase.ProcessCmdKey(msg, keyData)
    End Function

    Private Sub ShowSearchBar()
        _searchPanel.Visible = True
        _searchBox.Focus()
        _searchBox.SelectAll()
    End Sub

    Private Sub HideSearchBar()
        _searchPanel.Visible = False
        _searchStatus.Text = ""
        _txt.Focus()
    End Sub

    Private Sub OnSearchKeyDown(sender As Object, e As KeyEventArgs)
        Select Case e.KeyCode
            Case Keys.Enter
                FindInPane(Not e.Shift)
                e.SuppressKeyPress = True
                e.Handled = True
            Case Keys.Escape
                HideSearchBar()
                e.SuppressKeyPress = True
                e.Handled = True
        End Select
    End Sub

    ' Simple wrap-around case-insensitive substring search on the code
    ' pane.  Search starts one past the current selection so "Next" on a
    ' just-highlighted match advances instead of re-finding the same hit.
    Private Sub FindInPane(forward As Boolean)
        Dim needle = _searchBox.Text
        If String.IsNullOrEmpty(needle) OrElse _txt.TextLength = 0 Then
            _searchStatus.Text = ""
            Return
        End If
        Dim haystack = _txt.Text
        Dim cmp = StringComparison.OrdinalIgnoreCase
        Dim start As Integer
        Dim idx As Integer

        If forward Then
            start = _txt.SelectionStart + Math.Max(1, _txt.SelectionLength)
            If start >= haystack.Length Then start = 0
            idx = haystack.IndexOf(needle, start, cmp)
            If idx < 0 AndAlso start > 0 Then idx = haystack.IndexOf(needle, 0, cmp)
        Else
            start = _txt.SelectionStart - 1
            If start < 0 Then start = haystack.Length - 1
            idx = haystack.LastIndexOf(needle, start, cmp)
            If idx < 0 AndAlso start < haystack.Length - 1 Then idx = haystack.LastIndexOf(needle, haystack.Length - 1, cmp)
        End If

        If idx < 0 Then
            _searchStatus.Text = "Not found"
            Return
        End If

        _searchStatus.Text = ""
        _txt.SelectionStart = idx
        _txt.SelectionLength = needle.Length
        _txt.ScrollToCaret()
    End Sub

    ' Public entry point so callers elsewhere in the app (e.g. a right-click
    ' "Decompile" item on a managed module in the process/module views) can
    ' open the form pre-loaded on a specific file.
    Public Sub LoadAssembly(path As String)
        If String.IsNullOrWhiteSpace(path) OrElse Not File.Exists(path) Then
            MessageBox.Show(Me, $"File not found:{Environment.NewLine}{path}", "Decompiler",
                            MessageBoxButtons.OK, MessageBoxIcon.Warning)
            Return
        End If

        Try
            DisposeCurrent()

            ' PEFile is what the disassembler needs; CSharpDecompiler builds
            ' its own type system internally from the same path.  Keeping
            ' both around means we can flip between C# and IL views without
            ' re-parsing the file every time the mode toggle changes.
            _peFile = New PEFile(path)
            _decompiler = New CSharpDecompiler(path, New DecompilerSettings() With {
                .ThrowOnAssemblyResolveErrors = False
            })
            _asmPath = path

            PopulateTree()
            _tsWhole.Enabled = True
            _tsSave.Enabled = True
            _tsFindStrings.Enabled = True
            _tsRefs.Enabled = True
            _tsExtractRes.Enabled = True
            _searchBox.Text = ""
            HideSearchBar()
            _tsStatus.Text = IO.Path.GetFileName(path)
            Me.Text = $"Decompiler — {IO.Path.GetFileName(path)}"
            SetPaneText("")
        Catch ex As Exception
            AppUtils.Log($"Decompiler: failed to load {path}: {ex.Message}")
            MessageBox.Show(Me, $"Failed to load assembly:{Environment.NewLine}{ex.Message}",
                            "Decompiler", MessageBoxButtons.OK, MessageBoxIcon.Error)
        End Try
    End Sub

    Private Sub OnOpenClick(sender As Object, e As EventArgs)
        Using ofd As New OpenFileDialog()
            ofd.Title = "Open .NET Assembly"
            ofd.Filter = ".NET Assemblies (*.dll;*.exe;*.winmd)|*.dll;*.exe;*.winmd|All Files (*.*)|*.*"
            If ofd.ShowDialog(Me) <> DialogResult.OK Then Return
            LoadAssembly(ofd.FileName)
        End Using
    End Sub

    Private Sub PopulateTree()
        _tree.BeginUpdate()
        Try
            _tree.Nodes.Clear()
            If _decompiler Is Nothing Then Return

            Dim asmName = _decompiler.TypeSystem.MainModule.AssemblyName
            Dim root As New TreeNode($"{asmName}  ({IO.Path.GetFileName(_asmPath)})") With {
                .Tag = New NodePayload(NodeKind.Assembly, Nothing)
            }
            _tree.Nodes.Add(root)

            ' Group top-level types by namespace so the tree lines up with
            ' how source code is organized rather than the flat metadata
            ' order the module hands us.  Nested types hang under their
            ' declaring type, not their namespace.
            Dim byNs = _decompiler.TypeSystem.MainModule.TypeDefinitions.
                Where(Function(t) t.DeclaringType Is Nothing).
                GroupBy(Function(t) If(String.IsNullOrEmpty(t.Namespace), "<global>", t.Namespace)).
                OrderBy(Function(g) g.Key, StringComparer.Ordinal)

            For Each grp In byNs
                Dim nsNode As New TreeNode(grp.Key) With {
                    .Tag = New NodePayload(NodeKind.Namespace, Nothing)
                }
                For Each t In grp.OrderBy(Function(x) x.Name, StringComparer.Ordinal)
                    nsNode.Nodes.Add(BuildTypeNode(t))
                Next
                root.Nodes.Add(nsNode)
            Next

            root.Expand()
        Finally
            _tree.EndUpdate()
        End Try
    End Sub

    Private Function BuildTypeNode(t As ITypeDefinition) As TreeNode
        Dim label = t.Name & If(t.TypeParameterCount > 0, $"<{t.TypeParameterCount}>", "")
        Dim node As New TreeNode(label) With {
            .Tag = New NodePayload(NodeKind.Type, t.FullTypeName)
        }
        For Each nested In t.NestedTypes.OrderBy(Function(x) x.Name, StringComparer.Ordinal)
            node.Nodes.Add(BuildTypeNode(nested))
        Next
        Return node
    End Function

    Private Sub OnTreeSelect(sender As Object, e As TreeViewEventArgs)
        Dim payload = TryCast(e.Node?.Tag, NodePayload)
        If payload Is Nothing OrElse payload.Kind <> NodeKind.Type Then Return
        ScheduleDecompile(payload.TypeName)
    End Sub

    Private Sub OnModeChanged(sender As Object, e As EventArgs)
        Dim payload = TryCast(_tree.SelectedNode?.Tag, NodePayload)
        If payload IsNot Nothing AndAlso payload.Kind = NodeKind.Type Then
            ScheduleDecompile(payload.TypeName)
        End If
    End Sub

    Private Sub ScheduleDecompile(name As FullTypeName)
        _pending?.Cancel()
        Dim cts As New CancellationTokenSource()
        _pending = cts
        Dim token = cts.Token

        Dim mode = _tsMode.SelectedItem?.ToString()
        _tsStatus.Text = $"Decompiling {name.ReflectionName}..."

        ' Immediate visual feedback: blank the pane the instant a new type
        ' is selected.  Otherwise a slow decompile leaves the previous
        ' type's code on-screen for seconds and the click looks ignored.
        SetPaneText("")

        Task.Run(Function()
                     Try
                         Select Case mode
                             Case ModeIL
                                 Return DecompileIL(name, token)
                             Case ModeMetadata
                                 Return DumpMetadata(name, token)
                             Case Else
                                 Return DecompileCSharp(name, token)
                         End Select
                     Catch ex As OperationCanceledException
                         Return Nothing
                     Catch ex As Exception
                         Return $"// Decompilation failed:{Environment.NewLine}// {ex.GetType().Name}: {ex.Message}"
                     End Try
                 End Function, token).
            ContinueWith(Sub(t)
                             If token.IsCancellationRequested Then Return
                             If t.Result Is Nothing Then Return
                             SetPaneText(t.Result)
                             _tsStatus.Text = $"{IO.Path.GetFileName(_asmPath)}  —  {name.ReflectionName}"
                         End Sub, TaskScheduler.FromCurrentSynchronizationContext())
    End Sub

    ' Write text into the code pane and make sure both scrollbars are
    ' reset to the origin.  Tabs are normalized to 4 spaces because the
    ' TextBox's built-in 8-char tab stops push nested code far off to
    ' the right; every real IDE does the same normalization.
    Private Sub SetPaneText(text As String)
        If text Is Nothing Then text = ""
        _txt.Text = text.Replace(vbTab, IndentSpaces)
        _txt.SelectionStart = 0
        _txt.SelectionLength = 0
        If _txt.IsHandleCreated Then
            SendMessage(_txt.Handle, WM_HSCROLL, New IntPtr(SB_LEFT), IntPtr.Zero)
            SendMessage(_txt.Handle, WM_VSCROLL, New IntPtr(SB_TOP), IntPtr.Zero)
        End If
    End Sub

    Private Function DecompileCSharp(name As FullTypeName, token As CancellationToken) As String
        token.ThrowIfCancellationRequested()
        Return _decompiler.DecompileTypeAsString(name)
    End Function

    ' IL disassembly goes through the same PEFile that backs the
    ' decompiler.  We look the type up by its ReflectionName in the
    ' metadata reader, hand the resulting handle to ReflectionDisassembler,
    ' and buffer the output through PlainTextOutput → StringWriter.
    Private Function DecompileIL(name As FullTypeName, token As CancellationToken) As String
        token.ThrowIfCancellationRequested()
        Dim reader = _peFile.Metadata
        Dim wanted = name.ReflectionName
        For Each h In reader.TypeDefinitions
            Dim td = reader.GetTypeDefinition(h)
            Dim ns = reader.GetString(td.Namespace)
            Dim nm = reader.GetString(td.Name)
            Dim full = If(String.IsNullOrEmpty(ns), nm, ns & "." & nm)
            If full = wanted Then
                Using sw As New StringWriter()
                    Dim output = New PlainTextOutput(sw)
                    Dim disasm As New ReflectionDisassembler(output, token) With {
                        .DetectControlStructure = True,
                        .ShowSequencePoints = False
                    }
                    disasm.DisassembleType(_peFile, h)
                    Return sw.ToString()
                End Using
            End If
        Next
        Return $"// Type not found in metadata: {wanted}"
    End Function

    Private Sub OnWholeClick(sender As Object, e As EventArgs)
        If _decompiler Is Nothing Then Return

        Dim confirm = MessageBox.Show(Me,
            "Decompile the whole module?  For large assemblies this can take a while and use a lot of memory.",
            "Decompiler", MessageBoxButtons.OKCancel, MessageBoxIcon.Information)
        If confirm <> DialogResult.OK Then Return

        _pending?.Cancel()
        Dim cts As New CancellationTokenSource()
        _pending = cts
        Dim token = cts.Token
        _tsStatus.Text = "Decompiling whole module..."

        Task.Run(Function()
                     Try
                         Return _decompiler.DecompileWholeModuleAsString()
                     Catch ex As Exception
                         Return $"// Decompilation failed:{Environment.NewLine}// {ex.Message}"
                     End Try
                 End Function).
            ContinueWith(Sub(t)
                             If token.IsCancellationRequested Then Return
                             SetPaneText(t.Result)
                             _tsStatus.Text = $"{IO.Path.GetFileName(_asmPath)}  —  <whole module>"
                         End Sub, TaskScheduler.FromCurrentSynchronizationContext())
    End Sub

    ' Human-readable dump of a type's metadata: kind, base type,
    ' interfaces, custom attributes, fields, methods, properties,
    ' events, and nested types.  Uses ITypeDefinition so we get the
    ' same view the C# decompiler sees, but without generating any
    ' code — useful for RE work where you just want to know shape
    ' and signatures at a glance.
    Private Function DumpMetadata(name As FullTypeName, token As CancellationToken) As String
        token.ThrowIfCancellationRequested()
        Dim t As ITypeDefinition = _decompiler.TypeSystem.FindType(name).GetDefinition()
        If t Is Nothing Then Return $"// Type not found: {name.ReflectionName}"

        Dim sb As New StringBuilder()
        sb.AppendLine($"{t.Kind.ToString().ToLowerInvariant()}  {t.FullName}")
        sb.AppendLine($"  Token       : 0x{t.MetadataToken.ToString("X8")}")
        sb.AppendLine($"  Accessibility: {t.Accessibility}")
        If t.DirectBaseTypes IsNot Nothing Then
            For Each bt In t.DirectBaseTypes
                sb.AppendLine($"  Base/Iface  : {bt.ReflectionName}")
            Next
        End If

        If t.GetAttributes().Count > 0 Then
            sb.AppendLine()
            sb.AppendLine("Attributes:")
            For Each attr In t.GetAttributes()
                sb.AppendLine($"  [{attr.AttributeType.Name}]")
            Next
        End If

        If t.Fields.Count > 0 Then
            sb.AppendLine()
            sb.AppendLine($"Fields ({t.Fields.Count}):")
            For Each f In t.Fields
                Dim modifiers = New List(Of String)()
                If f.IsStatic Then modifiers.Add("static")
                If f.IsReadOnly Then modifiers.Add("readonly")
                If f.IsConst Then modifiers.Add("const")
                Dim mods = If(modifiers.Count = 0, "", " " & String.Join(" ", modifiers))
                sb.AppendLine($"  {f.Accessibility}{mods} {f.Type.ReflectionName} {f.Name}")
            Next
        End If

        If t.Properties.Count > 0 Then
            sb.AppendLine()
            sb.AppendLine($"Properties ({t.Properties.Count}):")
            For Each p In t.Properties
                Dim accessors = If(p.CanGet AndAlso p.CanSet, "{ get; set; }", If(p.CanGet, "{ get; }", "{ set; }"))
                sb.AppendLine($"  {p.Accessibility} {p.ReturnType.ReflectionName} {p.Name} {accessors}")
            Next
        End If

        If t.Events.Count > 0 Then
            sb.AppendLine()
            sb.AppendLine($"Events ({t.Events.Count}):")
            For Each ev In t.Events
                sb.AppendLine($"  {ev.Accessibility} event {ev.ReturnType.ReflectionName} {ev.Name}")
            Next
        End If

        If t.Methods.Count > 0 Then
            sb.AppendLine()
            sb.AppendLine($"Methods ({t.Methods.Count}):")
            For Each m In t.Methods
                token.ThrowIfCancellationRequested()
                Dim parms = String.Join(", ", m.Parameters.Select(Function(p) $"{p.Type.ReflectionName} {p.Name}"))
                Dim modifiers = New List(Of String)()
                If m.IsStatic Then modifiers.Add("static")
                If m.IsAbstract Then modifiers.Add("abstract")
                If m.IsVirtual Then modifiers.Add("virtual")
                If m.IsOverride Then modifiers.Add("override")
                Dim mods = If(modifiers.Count = 0, "", " " & String.Join(" ", modifiers))
                sb.AppendLine($"  0x{m.MetadataToken.ToString("X8")}  {m.Accessibility}{mods} {m.ReturnType.ReflectionName} {m.Name}({parms})")
            Next
        End If

        If t.NestedTypes.Count > 0 Then
            sb.AppendLine()
            sb.AppendLine($"Nested types ({t.NestedTypes.Count}):")
            For Each nt In t.NestedTypes
                sb.AppendLine($"  {nt.Kind.ToString().ToLowerInvariant()}  {nt.Name}")
            Next
        End If

        Return sb.ToString()
    End Function

    Private Sub OnSaveClick(sender As Object, e As EventArgs)
        If _txt.TextLength = 0 Then Return
        Using sfd As New SaveFileDialog()
            Dim ext = _tsMode.SelectedItem?.ToString()
            sfd.Filter = If(ext = ModeCSharp, "C# Source (*.cs)|*.cs|All Files (*.*)|*.*",
                         If(ext = ModeIL, "IL Text (*.il)|*.il|All Files (*.*)|*.*",
                                          "Text (*.txt)|*.txt|All Files (*.*)|*.*"))
            sfd.FileName = IO.Path.GetFileNameWithoutExtension(_asmPath) &
                           If(ext = ModeCSharp, ".cs", If(ext = ModeIL, ".il", ".txt"))
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return
            Try
                File.WriteAllText(sfd.FileName, _txt.Text)
                AppUtils.Log($"Decompiler: saved {_txt.TextLength} chars to {sfd.FileName}")
            Catch ex As Exception
                MessageBox.Show(Me, $"Save failed:{Environment.NewLine}{ex.Message}",
                                "Decompiler", MessageBoxButtons.OK, MessageBoxIcon.Error)
            End Try
        End Using
    End Sub

    ' ── Tree context menu ──────────────────────────────────────────────

    Private Sub OnTreeMenuOpening(sender As Object, e As ComponentModel.CancelEventArgs)
        Dim payload = TryCast(_tree.SelectedNode?.Tag, NodePayload)
        Dim isType = (payload IsNot Nothing AndAlso payload.Kind = NodeKind.Type)
        _treeMenu.Items(0).Enabled = isType     ' Copy Full Name
        _treeMenu.Items(1).Enabled = isType     ' Save Type As...
    End Sub

    Private Sub OnTreeCopyName(sender As Object, e As EventArgs)
        Dim payload = TryCast(_tree.SelectedNode?.Tag, NodePayload)
        If payload Is Nothing OrElse payload.Kind <> NodeKind.Type Then Return
        Try
            Clipboard.SetText(payload.TypeName.ReflectionName)
            _tsStatus.Text = $"Copied: {payload.TypeName.ReflectionName}"
        Catch ex As Exception
            AppUtils.Log($"Decompiler: clipboard write failed — {ex.Message}")
        End Try
    End Sub

    ' "Save Type As..." decompiles the currently-selected type in the
    ' current view mode and writes it to a file the user picks.  Kept
    ' independent of the pane's current contents so the user doesn't
    ' have to load the type into the pane first.
    Private Async Sub OnTreeSaveType(sender As Object, e As EventArgs)
        Dim payload = TryCast(_tree.SelectedNode?.Tag, NodePayload)
        If payload Is Nothing OrElse payload.Kind <> NodeKind.Type Then Return
        Dim name = payload.TypeName
        Dim mode = _tsMode.SelectedItem?.ToString()

        Using sfd As New SaveFileDialog()
            sfd.Filter = If(mode = ModeCSharp, "C# Source (*.cs)|*.cs|All Files (*.*)|*.*",
                         If(mode = ModeIL, "IL Text (*.il)|*.il|All Files (*.*)|*.*",
                                            "Text (*.txt)|*.txt|All Files (*.*)|*.*"))
            sfd.FileName = SanitizeFileName(name.ReflectionName) &
                           If(mode = ModeCSharp, ".cs", If(mode = ModeIL, ".il", ".txt"))
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return

            _tsStatus.Text = $"Saving {name.ReflectionName}..."
            Try
                Dim text = Await Task.Run(Function()
                                              Select Case mode
                                                  Case ModeIL : Return DecompileIL(name, CancellationToken.None)
                                                  Case ModeMetadata : Return DumpMetadata(name, CancellationToken.None)
                                                  Case Else : Return DecompileCSharp(name, CancellationToken.None)
                                              End Select
                                          End Function)
                File.WriteAllText(sfd.FileName, text.Replace(vbTab, IndentSpaces))
                _tsStatus.Text = $"Saved {name.ReflectionName} → {IO.Path.GetFileName(sfd.FileName)}"
                AppUtils.Log($"Decompiler: saved type {name.ReflectionName} to {sfd.FileName}")
            Catch ex As Exception
                MessageBox.Show(Me, $"Save failed:{Environment.NewLine}{ex.Message}",
                                "Decompiler", MessageBoxButtons.OK, MessageBoxIcon.Error)
            End Try
        End Using
    End Sub

    Private Shared Function SanitizeFileName(name As String) As String
        Dim invalid = IO.Path.GetInvalidFileNameChars()
        Dim sb As New StringBuilder(name.Length)
        For Each c In name
            sb.Append(If(Array.IndexOf(invalid, c) >= 0, "_"c, c))
        Next
        Return sb.ToString()
    End Function

    ' ── References view ────────────────────────────────────────────────

    Private Sub OnReferencesClick(sender As Object, e As EventArgs)
        If _peFile Is Nothing Then Return
        _pending?.Cancel()
        Dim reader = _peFile.Metadata
        Dim sb As New StringBuilder()

        Try
            Dim ad = reader.GetAssemblyDefinition()
            sb.AppendLine("Assembly:")
            sb.AppendLine($"  Name       : {reader.GetString(ad.Name)}")
            sb.AppendLine($"  Version    : {ad.Version}")
            sb.AppendLine($"  Culture    : {If(ad.Culture.IsNil, "neutral", reader.GetString(ad.Culture))}")
            sb.AppendLine($"  HashAlgo   : {ad.HashAlgorithm}")
            sb.AppendLine($"  Flags      : {ad.Flags}")
            sb.AppendLine($"  Runtime    : {reader.MetadataVersion}")
        Catch
            sb.AppendLine("(no assembly definition)")
        End Try

        sb.AppendLine()
        sb.AppendLine($"Assembly References ({reader.AssemblyReferences.Count}):")
        For Each h In reader.AssemblyReferences
            Dim ar = reader.GetAssemblyReference(h)
            Dim token = If(ar.PublicKeyOrToken.IsNil, "",
                           BitConverter.ToString(reader.GetBlobBytes(ar.PublicKeyOrToken)).Replace("-", "").ToLowerInvariant())
            Dim culture = If(ar.Culture.IsNil, "neutral", reader.GetString(ar.Culture))
            sb.AppendLine($"  {reader.GetString(ar.Name)}, Version={ar.Version}, Culture={culture}, PublicKeyToken={If(token = "", "null", token)}")
        Next

        sb.AppendLine()
        sb.AppendLine($"Module References ({reader.GetTableRowCount(TableIndex.ModuleRef)}):")
        For i = 1 To reader.GetTableRowCount(TableIndex.ModuleRef)
            Dim h = MetadataTokens.ModuleReferenceHandle(i)
            Dim mr = reader.GetModuleReference(h)
            sb.AppendLine($"  {reader.GetString(mr.Name)}")
        Next

        sb.AppendLine()
        sb.AppendLine($"Manifest Resources ({reader.ManifestResources.Count}):")
        For Each h In reader.ManifestResources
            Dim mr = reader.GetManifestResource(h)
            Dim location = If(mr.Implementation.IsNil, "embedded", "external")
            sb.AppendLine($"  [{location}] {reader.GetString(mr.Name)}  attrs={mr.Attributes}")
        Next

        SetPaneText(sb.ToString())
        _tsStatus.Text = $"{IO.Path.GetFileName(_asmPath)}  —  <references>"
    End Sub

    ' ── Managed resource extraction ────────────────────────────────────

    ' Managed resources live in the CLR ManifestResources table, NOT in
    ' the Win32 .rsrc directory that PeInspector already handles.  For
    ' each embedded resource:
    '   - dump the raw blob to <outDir>\<name>
    '   - if the name ends in .resources, additionally try to unpack it
    '     with System.Resources.ResourceReader (the format used by resx-
    '     compiled resources); each entry goes to <outDir>\<basename>_entries\
    ' External resources (satellite assemblies, external files) are listed
    ' but not extracted — that would require loading the other assembly.
    Private Async Sub OnExtractResourcesClick(sender As Object, e As EventArgs)
        If _peFile Is Nothing Then Return

        Dim reader = _peFile.Metadata
        If reader.ManifestResources.Count = 0 Then
            MessageBox.Show(Me, "This assembly has no managed resources.",
                            "Extract Resources", MessageBoxButtons.OK, MessageBoxIcon.Information)
            Return
        End If

        Dim outDir As String
        Using fbd As New FolderBrowserDialog()
            fbd.Description = "Choose folder to extract managed resources into"
            fbd.UseDescriptionForTitle = True
            fbd.SelectedPath = IO.Path.GetDirectoryName(_asmPath)
            If fbd.ShowDialog(Me) <> DialogResult.OK Then Return
            outDir = fbd.SelectedPath
        End Using

        Dim asmBaseName = IO.Path.GetFileNameWithoutExtension(_asmPath)
        Dim rootDir = IO.Path.Combine(outDir, asmBaseName & "_resources")
        Directory.CreateDirectory(rootDir)

        _tsStatus.Text = "Extracting resources..."
        Try
            Dim report = Await Task.Run(Function() ExtractManagedResources(rootDir))
            SetPaneText(report)
            _tsStatus.Text = $"{IO.Path.GetFileName(_asmPath)}  —  <extracted to {rootDir}>"
            AppUtils.Log($"Decompiler: extracted managed resources to {rootDir}")
        Catch ex As Exception
            MessageBox.Show(Me, $"Extraction failed:{Environment.NewLine}{ex.Message}",
                            "Extract Resources", MessageBoxButtons.OK, MessageBoxIcon.Error)
        End Try
    End Sub

    Private Function ExtractManagedResources(rootDir As String) As String
        Dim reader = _peFile.Metadata
        Dim peReader = _peFile.Reader
        Dim corHdr = peReader.PEHeaders.CorHeader
        If corHdr Is Nothing Then Return "// This is not a managed PE (no CLR header)."

        Dim resourcesRva = corHdr.ResourcesDirectory.RelativeVirtualAddress
        Dim resourcesSize = corHdr.ResourcesDirectory.Size

        Dim sb As New StringBuilder()
        sb.AppendLine($"// Managed resource extraction — {IO.Path.GetFileName(_asmPath)}")
        sb.AppendLine($"// Output: {rootDir}")
        sb.AppendLine($"// {reader.ManifestResources.Count} manifest resource(s)")
        sb.AppendLine()

        Dim embedded = 0, external = 0, subEntries = 0
        For Each h In reader.ManifestResources
            Dim mr = reader.GetManifestResource(h)
            Dim name = reader.GetString(mr.Name)
            Dim safeName = SanitizeFileName(name)

            If Not mr.Implementation.IsNil Then
                external += 1
                sb.AppendLine($"[external] {name}  (Implementation=0x{MetadataTokens.GetToken(mr.Implementation):X8}) — skipped")
                Continue For
            End If

            If resourcesRva = 0 Then
                sb.AppendLine($"[!] {name}: assembly has no resources directory RVA — skipped")
                Continue For
            End If

            ' Embedded resource layout at (ResourcesRVA + mr.Offset):
            '   int32 size;  byte data[size];
            Dim blob As Byte()
            Try
                Dim block = peReader.GetSectionData(resourcesRva + CInt(mr.Offset))
                Dim br = block.GetReader()
                Dim size = br.ReadInt32()
                If size < 0 OrElse size > resourcesSize Then
                    sb.AppendLine($"[!] {name}: implausible size {size} — skipped")
                    Continue For
                End If
                blob = br.ReadBytes(size)
            Catch ex As Exception
                sb.AppendLine($"[!] {name}: read failed — {ex.Message}")
                Continue For
            End Try

            Dim rawPath = IO.Path.Combine(rootDir, safeName)
            Try
                Directory.CreateDirectory(IO.Path.GetDirectoryName(rawPath))
                File.WriteAllBytes(rawPath, blob)
                embedded += 1
                sb.AppendLine($"[raw]      {name}  →  {rawPath}  ({blob.Length:N0} bytes)")
            Catch ex As Exception
                sb.AppendLine($"[!] {name}: write failed — {ex.Message}")
                Continue For
            End Try

            ' Try to crack .resources streams open into their individual
            ' entries — this is what most managed assemblies actually
            ' ship (compiled ResX).  Failure just means the blob isn't
            ' in ResourceReader format, which is fine.
            If name.EndsWith(".resources", StringComparison.OrdinalIgnoreCase) Then
                Dim entryDir = IO.Path.Combine(rootDir, SanitizeFileName(IO.Path.GetFileNameWithoutExtension(name)) & "_entries")
                Dim n = TryExtractResourceEntries(blob, entryDir, sb, name)
                subEntries += n
            End If
        Next

        sb.AppendLine()
        sb.AppendLine($"// Done — {embedded} embedded, {external} external (skipped), {subEntries} sub-entries")
        Return sb.ToString()
    End Function

    Private Shared Function TryExtractResourceEntries(blob As Byte(), entryDir As String,
                                                       sb As StringBuilder, ownerName As String) As Integer
        Dim written = 0
        Try
            Directory.CreateDirectory(entryDir)
            Using ms As New MemoryStream(blob)
                Using rr As New ResourceReader(ms)
                    Dim it As IDictionaryEnumerator = rr.GetEnumerator()
                    While it.MoveNext()
                        Dim key = TryCast(it.Key, String)
                        If String.IsNullOrEmpty(key) Then key = "entry_" & written
                        Dim safeKey = SanitizeFileName(key)
                        Dim value = it.Value

                        Dim ext = ".bin"
                        Dim bytes As Byte() = Nothing
                        If TypeOf value Is String Then
                            bytes = Encoding.UTF8.GetBytes(DirectCast(value, String))
                            ext = ".txt"
                        ElseIf TypeOf value Is Byte() Then
                            bytes = DirectCast(value, Byte())
                            ext = ".bin"
                        ElseIf TypeOf value Is MemoryStream Then
                            bytes = DirectCast(value, MemoryStream).ToArray()
                            ext = GuessExtension(bytes)
                        ElseIf TypeOf value Is Stream Then
                            Using tmp As New MemoryStream()
                                DirectCast(value, Stream).CopyTo(tmp)
                                bytes = tmp.ToArray()
                            End Using
                            ext = GuessExtension(bytes)
                        Else
                            ' Non-string, non-binary object (Icon, Bitmap, etc.)
                            ' We can't safely serialize arbitrary CLR objects
                            ' without a real deserializer, so just note it.
                            sb.AppendLine($"           [{ownerName}] {key}  ({value?.GetType()?.FullName}) — not serialized")
                            Continue While
                        End If

                        Dim dest = IO.Path.Combine(entryDir, safeKey & ext)
                        File.WriteAllBytes(dest, bytes)
                        written += 1
                        sb.AppendLine($"           [{ownerName}] {key}  →  {dest}  ({bytes.Length:N0} bytes)")
                    End While
                End Using
            End Using
        Catch ex As Exception
            sb.AppendLine($"           [{ownerName}] not a .resources stream ({ex.GetType().Name}) — left as raw blob")
        End Try
        Return written
    End Function

    ' File-signature sniffing.  Just enough to pick a sensible extension
    ' for the common cases — PNG/JPEG/GIF/BMP/ICO/WAV/RIFF; anything
    ' else falls back to .bin so at least the file opens somewhere.
    Private Shared Function GuessExtension(bytes As Byte()) As String
        If bytes Is Nothing OrElse bytes.Length < 4 Then Return ".bin"
        If bytes.Length >= 8 AndAlso bytes(0) = &H89 AndAlso bytes(1) = &H50 AndAlso bytes(2) = &H4E AndAlso bytes(3) = &H47 Then Return ".png"
        If bytes(0) = &HFF AndAlso bytes(1) = &HD8 AndAlso bytes(2) = &HFF Then Return ".jpg"
        If bytes(0) = &H47 AndAlso bytes(1) = &H49 AndAlso bytes(2) = &H46 Then Return ".gif"
        If bytes(0) = &H42 AndAlso bytes(1) = &H4D Then Return ".bmp"
        If bytes(0) = 0 AndAlso bytes(1) = 0 AndAlso bytes(2) = 1 AndAlso bytes(3) = 0 Then Return ".ico"
        If bytes.Length >= 12 AndAlso bytes(0) = &H52 AndAlso bytes(1) = &H49 AndAlso bytes(2) = &H46 AndAlso bytes(3) = &H46 Then Return ".wav"
        Return ".bin"
    End Function

    ' ── String literal search ──────────────────────────────────────────

    ' Scans every method body's IL bytes for the ldstr opcode (0x72)
    ' followed by a UserString metadata token (high byte 0x70).  This is
    ' the classic RE technique for finding string constants in a managed
    ' assembly.  The 0x70 filter on the token type keeps false positives
    ' from unrelated 0x72 bytes inside operands negligible.
    Private Async Sub OnFindStringsClick(sender As Object, e As EventArgs)
        If _peFile Is Nothing Then Return

        Dim needle = Microsoft.VisualBasic.Interaction.InputBox(
            "Enter a substring or /regex/ pattern to match (blank = list all strings):",
            "Find Strings", "").Trim()

        Dim useRegex = needle.Length >= 2 AndAlso needle.StartsWith("/") AndAlso needle.EndsWith("/")
        Dim rx As Regex = Nothing
        If useRegex Then
            Try
                rx = New Regex(needle.Substring(1, needle.Length - 2), RegexOptions.Compiled Or RegexOptions.IgnoreCase)
            Catch ex As Exception
                MessageBox.Show(Me, $"Invalid regex:{Environment.NewLine}{ex.Message}",
                                "Find Strings", MessageBoxButtons.OK, MessageBoxIcon.Warning)
                Return
            End Try
        End If

        _pending?.Cancel()
        Dim cts As New CancellationTokenSource()
        _pending = cts
        Dim token = cts.Token
        _tsStatus.Text = "Scanning strings..."

        Try
            Dim result = Await Task.Run(Function() ScanUserStrings(needle, rx, useRegex, token))
            If token.IsCancellationRequested Then Return
            SetPaneText(result)
            _tsStatus.Text = $"{IO.Path.GetFileName(_asmPath)}  —  <strings>"
        Catch ex As Exception
            MessageBox.Show(Me, $"String scan failed:{Environment.NewLine}{ex.Message}",
                            "Find Strings", MessageBoxButtons.OK, MessageBoxIcon.Error)
        End Try
    End Sub

    Private Function ScanUserStrings(needle As String, rx As Regex, useRegex As Boolean, token As CancellationToken) As String
        Dim reader = _peFile.Metadata
        Dim peReader = _peFile.Reader

        Dim hits As New List(Of (Owner As String, Text As String))()
        Dim seen As New HashSet(Of Long)()  ' method-token << 32 | heap-offset — dedupe

        For Each mh In reader.MethodDefinitions
            token.ThrowIfCancellationRequested()
            Dim md = reader.GetMethodDefinition(mh)
            If md.RelativeVirtualAddress = 0 Then Continue For

            Dim ilBytes As Byte()
            Try
                ilBytes = peReader.GetMethodBody(md.RelativeVirtualAddress).GetILBytes()
            Catch
                Continue For
            End Try
            If ilBytes Is Nothing OrElse ilBytes.Length < 5 Then Continue For

            Dim methodName = reader.GetString(md.Name)
            Dim ownerName = ""
            Try
                Dim tdh = md.GetDeclaringType()
                Dim td = reader.GetTypeDefinition(tdh)
                Dim ns = reader.GetString(td.Namespace)
                Dim nm = reader.GetString(td.Name)
                ownerName = If(String.IsNullOrEmpty(ns), nm, ns & "." & nm) & "." & methodName
            Catch
                ownerName = methodName
            End Try

            ' Byte-scan for ldstr.  Payload token is little-endian, so
            ' the "table id" byte is at offset +4 from the opcode.  A
            ' full IL decoder would be more precise; the 0x72 + 0x70
            ' pair is specific enough in practice that this is fine.
            Dim i = 0
            While i <= ilBytes.Length - 5
                If ilBytes(i) = &H72 AndAlso ilBytes(i + 4) = &H70 Then
                    Dim heapOffset = ilBytes(i + 1) Or (CInt(ilBytes(i + 2)) << 8) Or (CInt(ilBytes(i + 3)) << 16)
                    Dim dedupeKey = (CLng(MetadataTokens.GetToken(mh)) << 32) Or CLng(heapOffset)
                    If seen.Add(dedupeKey) Then
                        Try
                            Dim ush = MetadataTokens.UserStringHandle(heapOffset)
                            Dim s = reader.GetUserString(ush)
                            If MatchesFilter(s, needle, rx, useRegex) Then
                                hits.Add((ownerName, s))
                            End If
                        Catch
                        End Try
                    End If
                    i += 5
                Else
                    i += 1
                End If
            End While
        Next

        Dim sb As New StringBuilder()
        sb.AppendLine($"// String literal scan — {IO.Path.GetFileName(_asmPath)}")
        If Not String.IsNullOrEmpty(needle) Then
            sb.AppendLine($"// Filter: {If(useRegex, $"regex {needle}", $"substring '{needle}'")}")
        End If
        sb.AppendLine($"// {hits.Count} match(es)")
        sb.AppendLine()
        For Each h In hits
            sb.Append(h.Owner).Append("  →  ").Append(ChrW(34)).Append(EscapeForDisplay(h.Text)).Append(ChrW(34)).AppendLine()
        Next
        Return sb.ToString()
    End Function

    Private Shared Function MatchesFilter(s As String, needle As String, rx As Regex, useRegex As Boolean) As Boolean
        If String.IsNullOrEmpty(needle) Then Return True
        If useRegex Then Return rx.IsMatch(s)
        Return s.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0
    End Function

    Private Shared Function EscapeForDisplay(s As String) As String
        Return s.Replace("\", "\\").Replace(ChrW(34), "\""").Replace(vbCr, "\r").Replace(vbLf, "\n").Replace(vbTab, "\t")
    End Function

    Private Sub OnClosedHandler(sender As Object, e As FormClosedEventArgs)
        DisposeCurrent()
    End Sub

    Private Sub DisposeCurrent()
        Try
            _pending?.Cancel()
        Catch
        End Try
        _pending = Nothing

        ' PEFile holds a file handle to the assembly on disk — leaving it
        ' undisposed blocks the user from deleting or rebuilding the file
        ' they just decompiled.
        Try
            _peFile?.Dispose()
        Catch
        End Try
        _peFile = Nothing
        _decompiler = Nothing
    End Sub

    Private Enum NodeKind
        Assembly
        [Namespace]
        Type
    End Enum

    Private NotInheritable Class NodePayload
        Public ReadOnly Kind As NodeKind
        Public ReadOnly TypeName As FullTypeName
        Public Sub New(k As NodeKind, name As FullTypeName)
            Kind = k
            TypeName = name
        End Sub
    End Class

End Class
