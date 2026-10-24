Option Strict On
Option Infer On

Imports System.Collections
Imports System.Collections.Concurrent
Imports System.Drawing
Imports System.Drawing.Imaging
Imports System.IO
Imports System.IO.MemoryMappedFiles
Imports System.Reflection.Metadata
Imports System.Reflection.Metadata.Ecma335
Imports System.Reflection.PortableExecutable
Imports System.Resources
Imports System.Resources.Extensions
Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Text.RegularExpressions
Imports System.Threading
Imports System.Threading.Tasks
Imports ICSharpCode.BamlDecompiler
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
    Private ReadOnly _txt As ScintillaNET.Scintilla

    ' Instance-owned Font resources — WinForms doesn't dispose Control.Font
    ' during the control cascade.  Allocated once in the constructor,
    ' released in OnClosedHandler so a lifetime of open/close cycles
    ' doesn't accumulate GDI font handles.
    Private ReadOnly _treeFont As Font = New Font("Segoe UI", 9.0!)
    Private ReadOnly _searchFont As Font = New Font("Consolas", 9.5!)
    Private ReadOnly _tsOpen As ToolStripButton
    Private ReadOnly _tsWhole As ToolStripButton
    Private ReadOnly _tsSave As ToolStripButton
    Private ReadOnly _tsFindStrings As ToolStripButton
    Private ReadOnly _tsRefs As ToolStripButton
    Private ReadOnly _tsExtractRes As ToolStripButton
    Private ReadOnly _tsMode As ToolStripComboBox
    Private ReadOnly _tsStatus As ToolStripStatusLabel
    Private ReadOnly _tsCancel As ToolStripButton
    Private ReadOnly _statusBar As StatusStrip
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

    ' Lazily-built assembly resolver used by the BAML → XAML decompiler.
    ' Kept as a field so we don't rebuild it per resource entry (which
    ' would re-scan the GAC / probing path every time).
    Private _bamlResolver As UniversalAssemblyResolver

    ' LRU-ish cache of decompiled output keyed by (view mode, full type
    ' name).  Clicking a type, then clicking away, then clicking back
    ' used to re-run the decompiler; with the cache it's instant.  The
    ' Queue tracks insertion order for FIFO eviction — not strict LRU
    ' but close enough and much simpler.  Cap of 64 entries keeps
    ' memory bounded at maybe a few MB of C# text on typical types.
    Private ReadOnly _decompileCache As New Dictionary(Of String, String)()
    Private ReadOnly _cacheOrder As New Queue(Of String)()
    Private Const CacheCap As Integer = 64

    ' Any single decompiled result larger than this is dumped to disk
    ' rather than shoved into the WinForms TextBox — setting .Text on
    ' 5+ MB of text freezes the UI for seconds and there's no
    ' virtualised text control in stock WinForms.
    Private Const WholeDisplayCap As Integer = 2 * 1024 * 1024

    Private Const ModeCSharp As String = "C#"
    Private Const ModeIL As String = "IL"
    Private Const ModeMetadata As String = "Metadata"

    ' Windows TextBox default tab stop is 8 characters, so decompiler
    ' output (which uses real \t) ends up indented halfway across the
    ' pane at three-plus nesting levels.  Normalizing to 4-space soft
    ' tabs matches ~every IDE default and keeps the code readable.
    Private Const IndentSpaces As String = "    "

    ' Scintilla handles both axes cleanly on Text assignment — no need
    ' for the WM_HSCROLL/WM_VSCROLL SB_LEFT/SB_TOP dance the old
    ' Win32 EDIT control required.

    Public Sub New()
        Me.Text = "Decompiler"
        Me.Size = New Size(1200, 780)
        Me.MinimumSize = New Size(920, 600)

        ' ── Toolbar ────────────────────────────────────────────────────
        Dim ts As New ToolStrip() With {.GripStyle = ToolStripGripStyle.Hidden}
        _tsOpen = New ToolStripButton("Open Assembly")
        _tsWhole = New ToolStripButton("Decompile Whole Module") With {.Enabled = False}
        _tsSave = New ToolStripButton("Save Output") With {.Enabled = False}
        _tsFindStrings = New ToolStripButton("Find Strings") With {.Enabled = False}
        _tsRefs = New ToolStripButton("References") With {.Enabled = False}
        _tsExtractRes = New ToolStripButton("Extract Resources") With {.Enabled = False}
        _tsMode = New ToolStripComboBox() With {.DropDownStyle = ComboBoxStyle.DropDownList, .Width = 100}
        _tsMode.Items.AddRange(New Object() {ModeCSharp, ModeIL, ModeMetadata})
        _tsMode.SelectedIndex = 0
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
            New ToolStripLabel("View:"), _tsMode
        })
        Me.Controls.Add(ts)

        ' ── Status bar (bottom) ────────────────────────────────────────
        ' Lives in its own StatusStrip so long paths / long messages get
        ' the full form width and can't be truncated by other toolbar
        ' items competing for space.  Spring = True stretches the label
        ' across every free pixel of the strip.
        _tsStatus = New ToolStripStatusLabel("(no assembly loaded)") With {
            .Spring = True,
            .TextAlign = ContentAlignment.MiddleLeft,
            .AutoToolTip = True
        }
        ' Cancel button on the right side of the status strip — only
        ' enabled while a cancellable background job (_pending) is active.
        ' Previously the only way to abandon a slow decompile was to click
        ' a different type, which was non-obvious and still ran the new
        ' decompile.  Explicit Cancel gives the user a visible out.
        _tsCancel = New ToolStripButton("Cancel") With {
            .Alignment = ToolStripItemAlignment.Right,
            .DisplayStyle = ToolStripItemDisplayStyle.Text,
            .Enabled = False,
            .ToolTipText = "Cancel the current decompile / scan"
        }
        AddHandler _tsCancel.Click, AddressOf OnCancelClick
        _statusBar = New StatusStrip() With {
            .SizingGrip = False
        }
        _statusBar.Items.AddRange(New ToolStripItem() {_tsStatus, _tsCancel})
        Me.Controls.Add(_statusBar)

        ' ── Split ──────────────────────────────────────────────────────
        ' SplitterDistance MUST be set after the container is realized —
        ' setting it in the object initializer runs against the container's
        ' 150-pixel default width, which silently clamps the value; the
        ' real assignment happens in OnLoad below.  FixedPanel = Panel1
        ' keeps the tree at its chosen width as the window resizes so new
        ' horizontal space goes to the code pane, not the tree.
        _tsSplit = New SplitContainer() With {
            .Dock = DockStyle.Fill,
            .Orientation = Orientation.Vertical,
            .FixedPanel = FixedPanel.Panel1,
            .Panel1MinSize = 160
        }
        Me.Controls.Add(_tsSplit)
        _tsSplit.BringToFront()

        _tree = New TreeView() With {
            .Dock = DockStyle.Fill,
            .HideSelection = False,
            .Font = _treeFont
        }
        _tsSplit.Panel1.Controls.Add(_tree)

        _treeMenu = New ContextMenuStrip()
        _treeMenu.Items.Add("Copy Full Name", Nothing, AddressOf OnTreeCopyName)
        _treeMenu.Items.Add("Save Type As", Nothing, AddressOf OnTreeSaveType)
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
            .Font = _searchFont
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

        _txt = CodeEditor.Create()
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

    ' Set the splitter distance here, not in the constructor — the
    ' SplitContainer has real bounds by the time OnLoad fires, so the
    ' value isn't clamped against the 150-pixel construction-time
    ' default.  ~22% of client width gives the tree ~260px on a
    ' 1200-wide window and leaves the code pane the rest.
    Protected Overrides Sub OnLoad(e As EventArgs)
        MyBase.OnLoad(e)
        Try
            ' ~33% tree width keeps generic-arity type names like
            ' "Dictionary<TKey, TValue>" from getting truncated in the
            ' tree without eating too much horizontal space away from
            ' the code pane.
            Dim target = CInt(Math.Max(320, _tsSplit.Width * 0.33))
            _tsSplit.SplitterDistance = target
        Catch
        End Try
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
        If CodeEditor.FindNext(_txt, needle, forward) Then
            _searchStatus.Text = ""
        Else
            _searchStatus.Text = "Not found"
        End If
    End Sub

    ' Public entry point so callers elsewhere in the app (e.g. a right-click
    ' "Decompile" item on a managed module in the process/module views) can
    ' open the form pre-loaded on a specific file.
    '
    ' Load runs off the UI thread — for large assemblies the PEFile parse,
    ' CSharpDecompiler construction, and the type-system enumeration used
    ' to build the tree can each take a couple hundred ms; doing them on
    ' the UI thread freezes the whole app until the tree appears.  We
    ' build a lightweight DTO tree on the background thread and only
    ' touch the actual TreeView (which is UI-thread-only) at the end.
    Public Sub LoadAssembly(path As String)
        If String.IsNullOrWhiteSpace(path) OrElse Not File.Exists(path) Then
            MessageBox.Show(Me, $"File not found:{Environment.NewLine}{path}", "Decompiler",
                            MessageBoxButtons.OK, MessageBoxIcon.Warning)
            Return
        End If

        Try
            DisposeCurrent()
        Catch
        End Try

        _asmPath = path
        ClearCache()
        Me.Text = $"Decompiler — {IO.Path.GetFileName(path)}"
        _tsStatus.Text = $"Loading {IO.Path.GetFileName(path)}..."
        SetPaneText("")

        ' Disable interactive buttons until the load completes; the load
        ' itself replaces _peFile / _decompiler, so any button clicked
        ' mid-load would run against half-built state.
        _tsWhole.Enabled = False
        _tsSave.Enabled = False
        _tsFindStrings.Enabled = False
        _tsRefs.Enabled = False
        _tsExtractRes.Enabled = False
        _tree.Nodes.Clear()

        Task.Run(Function() DoLoad(path)).
            ContinueWith(Sub(t)
                             Dim r = t.Result
                             If r.Error IsNot Nothing Then
                                 AppUtils.Log("Decompiler", $"failed to load {path}: {r.Error.Message}")
                                 _tsStatus.Text = $"Load failed: {r.Error.Message}"
                                 MessageBox.Show(Me,
                                     $"Failed to load assembly:{Environment.NewLine}{r.Error.Message}",
                                     "Decompiler", MessageBoxButtons.OK, MessageBoxIcon.Error)
                                 Return
                             End If

                             _peFile = r.PEFile
                             _decompiler = r.Decompiler
                             ApplyTreeDto(r.Dto)

                             _tsWhole.Enabled = True
                             _tsSave.Enabled = True
                             _tsFindStrings.Enabled = True
                             _tsRefs.Enabled = True
                             _tsExtractRes.Enabled = True
                             _searchBox.Text = ""
                             HideSearchBar()
                             _tsStatus.Text = IO.Path.GetFileName(path)
                         End Sub, TaskScheduler.FromCurrentSynchronizationContext())
    End Sub

    Private Shared Function DoLoad(path As String) As LoadResult
        Dim r As New LoadResult()
        Try
            r.PEFile = New PEFile(path)
            r.Decompiler = New CSharpDecompiler(path, New DecompilerSettings() With {
                .ThrowOnAssemblyResolveErrors = False
            })
            r.Dto = BuildTreeDto(r.Decompiler, path)
        Catch ex As Exception
            r.Error = ex
            Try
                r.PEFile?.Dispose()
            Catch
            End Try
            r.PEFile = Nothing
            r.Decompiler = Nothing
            r.Dto = Nothing
        End Try
        Return r
    End Function

    Private Sub OnOpenClick(sender As Object, e As EventArgs)
        Using ofd As New OpenFileDialog()
            ofd.Title = "Open .NET Assembly"
            ofd.Filter = ".NET Assemblies (*.dll;*.exe;*.winmd)|*.dll;*.exe;*.winmd|All Files (*.*)|*.*"
            If ofd.ShowDialog(Me) <> DialogResult.OK Then Return
            LoadAssembly(ofd.FileName)
        End Using
    End Sub

    ' ── Off-thread tree build ──────────────────────────────────────────
    ' Enumerating TypeSystem.TypeDefinitions, grouping by namespace,
    ' sorting, and recursing into nested types is O(types+nested) and
    ' runs at CLR speed but adds up for large assemblies.  Materialising
    ' into DTOs off the UI thread means the WinForms message pump stays
    ' responsive and only the final TreeNode instantiation happens on-UI.

    Private Shared Function BuildTreeDto(decompiler As CSharpDecompiler, path As String) As TreeDto
        Dim dto As New TreeDto With {
            .AssemblyLabel = $"{decompiler.TypeSystem.MainModule.AssemblyName}  ({IO.Path.GetFileName(path)})",
            .Namespaces = New List(Of NsDto)()
        }

        ' Group top-level types by namespace so the tree lines up with
        ' how source code is organized rather than the flat metadata
        ' order.  Nested types hang under their declaring type, not
        ' their namespace.
        Dim byNs = decompiler.TypeSystem.MainModule.TypeDefinitions.
            Where(Function(t) t.DeclaringType Is Nothing).
            GroupBy(Function(t) If(String.IsNullOrEmpty(t.Namespace), "<global>", t.Namespace)).
            OrderBy(Function(g) g.Key, StringComparer.Ordinal)

        For Each grp In byNs
            Dim ns As New NsDto With {.Name = grp.Key, .Types = New List(Of TypeDto)()}
            For Each t In grp.OrderBy(Function(x) x.Name, StringComparer.Ordinal)
                ns.Types.Add(BuildTypeDto(t))
            Next
            dto.Namespaces.Add(ns)
        Next
        Return dto
    End Function

    Private Shared Function BuildTypeDto(t As ITypeDefinition) As TypeDto
        Dim dto As New TypeDto With {
            .Label = t.Name & If(t.TypeParameterCount > 0, $"<{t.TypeParameterCount}>", ""),
            .FullName = t.FullTypeName,
            .Members = New List(Of MemberDto)(),
            .Nested = New List(Of TypeDto)(),
            .Methods = New List(Of MemberDto)()
        }

        ' Fields — sorted alphabetically to match ILSpy's tree ordering.
        ' Skip compiler-generated auto-property backing fields — C#'s
        ' "<PropName>k__BackingField" and VB's "_PropName" variant.
        ' ILSpy folds both back into the auto-property declaration, so
        ' leaving them visible produced tree nodes whose anchor
        ' ("_PropName") never appears in the decompiled text, making
        ' clicks look inert.  The CompilerGenerated attribute check is
        ' what catches the VB case (the "<" name convention doesn't).
        For Each f In t.Fields.OrderBy(Function(x) x.Name, StringComparer.Ordinal)
            If IsCompilerGeneratedFieldName(f.Name) Then Continue For
            If HasCompilerGeneratedAttribute(f.GetAttributes()) Then Continue For
            dto.Members.Add(New MemberDto With {
                .Kind = NodeKind.Field,
                .Label = $"{f.Name} : {FormatTypeShort(f.Type)}",
                .Token = f.MetadataToken
            })
        Next

        ' Properties
        For Each p In t.Properties.OrderBy(Function(x) x.Name, StringComparer.Ordinal)
            dto.Members.Add(New MemberDto With {
                .Kind = NodeKind.Property,
                .Label = $"{p.Name} : {FormatTypeShort(p.ReturnType)}",
                .Token = p.MetadataToken
            })
        Next

        ' Events
        For Each ev In t.Events.OrderBy(Function(x) x.Name, StringComparer.Ordinal)
            dto.Members.Add(New MemberDto With {
                .Kind = NodeKind.Event,
                .Label = $"{ev.Name} : {FormatTypeShort(ev.ReturnType)}",
                .Token = ev.MetadataToken
            })
        Next

        ' Nested types — ILSpy renders these BETWEEN events and methods,
        ' not at the bottom.  Build their DTOs now (the tree hangs them
        ' at the right spot via BuildNodeFromDto below).
        '
        ' Compiler-generated types (<>c, <>O, <>c__DisplayClass…) are
        ' kept visible on purpose — they're useful for defensive-RE
        ' work (strings embedded in lambda closures, obfuscation that
        ' hides state in generated state-machine classes).  The
        ' IsCompilerGeneratedTypeName helper is parked here for a
        ' future "Hide compiler-generated" toolbar toggle.
        For Each nested In t.NestedTypes.OrderBy(Function(x) x.Name, StringComparer.Ordinal)
            dto.Nested.Add(BuildTypeDto(nested))
        Next

        ' Methods — constructors first (ILSpy convention), then rest
        ' alphabetically, with overload ordering by parameter count.
        ' Compiler-generated methods (<MethodName>b__N_M lambda bodies,
        ' <MethodName>g__Local|N_M local functions, hoisted ctor
        ' bodies) stay visible — same rationale as nested types above:
        ' obfuscated payloads often live in these.  Future toggle will
        ' use IsCompilerGeneratedMethodName to filter.
        Dim sortedMethods = t.Methods.
            OrderBy(Function(m) If(m.IsConstructor, 0, 1)).
            ThenBy(Function(m) m.Name, StringComparer.Ordinal).
            ThenBy(Function(m) m.Parameters.Count)
        For Each m In sortedMethods
            Dim parms As String = String.Join(", ",
                m.Parameters.Select(Function(p) FormatTypeShort(p.Type)))
            ' Constructor renders as "TypeName(args)" with no ": return".
            ' Static constructors (.cctor) also report IsConstructor=true
            ' in ICSharpCode's model, so without the IsStatic branch they
            ' collide with the instance ctor and the tree shows two
            ' identical "TypeName()" rows.  Match ILSpy and label the
            ' static one ".cctor()".
            Dim displayName As String = If(m.IsConstructor, t.Name, m.Name)
            Dim lbl As String
            If m.IsConstructor AndAlso m.IsStatic Then
                lbl = ".cctor()"
            ElseIf m.IsConstructor Then
                lbl = $"{displayName}({parms})"
            Else
                lbl = $"{displayName}({parms}) : {FormatTypeShort(m.ReturnType)}"
            End If
            dto.Methods.Add(New MemberDto With {
                .Kind = NodeKind.Method,
                .Label = lbl,
                .Token = m.MetadataToken
            })
        Next

        Return dto
    End Function

    ' True for compiler-generated storage like "<PropName>k__BackingField",
    ' "<field>e__Field", and similar.  All of them start with "<" because
    ' the C# compiler mangles the name with an unspeakable character to
    ' keep it from colliding with any user identifier.
    Private Shared Function IsCompilerGeneratedFieldName(name As String) As Boolean
        If String.IsNullOrEmpty(name) Then Return False
        Return name.StartsWith("<", StringComparison.Ordinal)
    End Function

    ' Same "<" convention for nested types the C# compiler emits:
    '   <>c                  — closure cache class for lambdas with no captures
    '   <>c__DisplayClass… — closure class with captured variables
    '   <>O                  — dynamic call-site cache (CallSite containers)
    '   <>f__AnonType…     — anonymous type backing
    '   <MethodName>d__N   — async / iterator state machine
    Private Shared Function IsCompilerGeneratedTypeName(name As String) As Boolean
        If String.IsNullOrEmpty(name) Then Return False
        Return name.StartsWith("<", StringComparison.Ordinal)
    End Function

    ' Same convention for methods lifted out of lambdas / local functions:
    '   <.ctor>b__25_0     — lambda body hoisted onto the parent class
    '   <MethodName>b__N_M — lambda body hoisted onto a closure class
    '   <MethodName>g__Local|N_M — local-function body
    Private Shared Function IsCompilerGeneratedMethodName(name As String) As Boolean
        If String.IsNullOrEmpty(name) Then Return False
        Return name.StartsWith("<", StringComparison.Ordinal)
    End Function

    ' VB auto-property backing fields are named "_PropName" (not the
    ' C# "<PropName>k__BackingField" convention), so the name-based
    ' check above can't spot them.  The compiler does stamp them with
    ' [CompilerGenerated], which is reliable across both languages.
    Private Shared Function HasCompilerGeneratedAttribute(attrs As IEnumerable(Of IAttribute)) As Boolean
        If attrs Is Nothing Then Return False
        For Each a In attrs
            If a.AttributeType.Name = "CompilerGeneratedAttribute" Then Return True
        Next
        Return False
    End Function

    ' .NET → C# keyword map for the handful of primitives the compiler
    ' aliases.  ILSpy renders "byte[]" / "bool" / "string" everywhere;
    ' matching that keeps our tree readable to anyone used to C# source.
    Private Shared ReadOnly CSharpKeywords As New Dictionary(Of String, String) From {
        {"Int32", "int"}, {"Int64", "long"}, {"Int16", "short"},
        {"Byte", "byte"}, {"SByte", "sbyte"},
        {"UInt16", "ushort"}, {"UInt32", "uint"}, {"UInt64", "ulong"},
        {"Single", "float"}, {"Double", "double"}, {"Decimal", "decimal"},
        {"Boolean", "bool"}, {"Char", "char"}, {"String", "string"},
        {"Object", "object"}, {"Void", "void"},
        {"IntPtr", "nint"}, {"UIntPtr", "nuint"}
    }

    ' Short type name as it would appear in C# source (e.g. "byte[]"
    ' not "System.Byte[]", "Dictionary<string,object>" not
    ' "System.Collections.Generic.Dictionary`2").  Walks arrays,
    ' by-ref / pointer wrappers, Nullable<T>, and generic arguments
    ' recursively so the output matches what the user sees in ILSpy.
    ' Any throw inside ICSharpCode's type resolution falls back to "?"
    ' rather than failing the whole tree build.
    Private Shared Function FormatTypeShort(t As IType) As String
        If t Is Nothing Then Return "?"
        Try
            ' Array: T[]  (or T[,] for multi-dim)
            Dim arr = TryCast(t, ArrayType)
            If arr IsNot Nothing Then
                Dim commas = If(arr.Dimensions > 1, New String(","c, arr.Dimensions - 1), "")
                Return FormatTypeShort(arr.ElementType) & "[" & commas & "]"
            End If
            ' By-reference: ref T
            Dim byRefType = TryCast(t, ByReferenceType)
            If byRefType IsNot Nothing Then
                Return "ref " & FormatTypeShort(byRefType.ElementType)
            End If
            ' Pointer: T*
            Dim ptr = TryCast(t, PointerType)
            If ptr IsNot Nothing Then
                Return FormatTypeShort(ptr.ElementType) & "*"
            End If

            Dim pt = TryCast(t, ParameterizedType)

            ' Nullable value type: Nullable<T> → T?
            If pt IsNot Nothing AndAlso pt.TypeArguments.Count = 1 AndAlso
               pt.FullName = "System.Nullable" Then
                Return FormatTypeShort(pt.TypeArguments(0)) & "?"
            End If

            ' Base name — map .NET primitive to C# keyword when applicable.
            Dim baseName As String = Nothing
            If (t.DeclaringType Is Nothing) AndAlso t.Namespace = "System" Then
                CSharpKeywords.TryGetValue(t.Name, baseName)
            End If
            If baseName Is Nothing Then baseName = t.Name

            ' Generic arguments
            Dim result As String
            If pt IsNot Nothing AndAlso pt.TypeArguments.Count > 0 Then
                Dim sb As New StringBuilder()
                sb.Append(baseName)
                sb.Append("<")
                For i As Integer = 0 To pt.TypeArguments.Count - 1
                    If i > 0 Then sb.Append(",")
                    sb.Append(FormatTypeShort(pt.TypeArguments(i)))
                Next
                sb.Append(">")
                result = sb.ToString()
            Else
                result = baseName
            End If

            ' Reference-type nullability (e.g. string?, Dictionary<...>?)
            ' Value-type nullability was already handled above via the
            ' Nullable<T> short-circuit, so no risk of "int??".
            Try
                If t.Nullability = Nullability.Nullable AndAlso
                   t.IsReferenceType.GetValueOrDefault(False) Then
                    result &= "?"
                End If
            Catch
                ' Older ICSharpCode shapes may not expose Nullability on
                ' every IType — fall through with the un-annotated name.
            End Try

            Return result
        Catch
            Return "?"
        End Try
    End Function

    Private Sub ApplyTreeDto(dto As TreeDto)
        If dto Is Nothing Then Return
        _tree.BeginUpdate()
        Try
            _tree.Nodes.Clear()
            Dim root As New TreeNode(dto.AssemblyLabel) With {
                .Tag = New NodePayload(NodeKind.Assembly, Nothing)
            }
            _tree.Nodes.Add(root)
            For Each ns In dto.Namespaces
                Dim nsNode As New TreeNode(ns.Name) With {
                    .Tag = New NodePayload(NodeKind.Namespace, Nothing)
                }
                For Each t In ns.Types
                    nsNode.Nodes.Add(BuildNodeFromDto(t))
                Next
                root.Nodes.Add(nsNode)
            Next
            root.Expand()
        Finally
            _tree.EndUpdate()
        End Try
    End Sub

    Private Function BuildNodeFromDto(dto As TypeDto) As TreeNode
        Dim node As New TreeNode(dto.Label) With {
            .Tag = New NodePayload(NodeKind.Type, dto.FullName)
        }
        ' ILSpy ordering: Fields/Properties/Events, then nested types,
        ' then Methods (constructors first within the Methods group).
        For Each mem In dto.Members
            node.Nodes.Add(New TreeNode(mem.Label) With {
                .Tag = New NodePayload(mem.Kind, dto.FullName, mem.Token)
            })
        Next
        For Each nested In dto.Nested
            node.Nodes.Add(BuildNodeFromDto(nested))
        Next
        For Each m In dto.Methods
            node.Nodes.Add(New TreeNode(m.Label) With {
                .Tag = New NodePayload(m.Kind, dto.FullName, m.Token)
            })
        Next
        Return node
    End Function

    ' ── Decompilation result cache ─────────────────────────────────────

    ' Cache key is {mode}|{type-reflection-name}|{member-token}.  The
    ' token component is 0 for a whole-type decompile and the SRM
    ' handle's raw int otherwise, so member and whole-type results for
    ' the same type live in distinct cache slots and never collide.
    Private Shared Function CacheKey(name As FullTypeName, memberToken As EntityHandle, mode As String) As String
        Dim tokenPart As Integer = If(memberToken.IsNil, 0, MetadataTokens.GetToken(memberToken))
        Return mode & "|" & name.ReflectionName & "|" & tokenPart.ToString("X8")
    End Function

    Private Function GetCached(name As FullTypeName, memberToken As EntityHandle, mode As String) As String
        Dim v As String = Nothing
        _decompileCache.TryGetValue(CacheKey(name, memberToken, mode), v)
        Return v
    End Function

    Private Sub PutCached(name As FullTypeName, memberToken As EntityHandle, mode As String, value As String)
        If value Is Nothing Then Return
        Dim key = CacheKey(name, memberToken, mode)
        If _decompileCache.ContainsKey(key) Then Return
        _decompileCache(key) = value
        _cacheOrder.Enqueue(key)
        While _decompileCache.Count > CacheCap AndAlso _cacheOrder.Count > 0
            Dim oldest = _cacheOrder.Dequeue()
            _decompileCache.Remove(oldest)
        End While
    End Sub

    Private Sub ClearCache()
        _decompileCache.Clear()
        _cacheOrder.Clear()
    End Sub

    Private Sub OnTreeSelect(sender As Object, e As TreeViewEventArgs)
        Dim payload = TryCast(e.Node?.Tag, NodePayload)
        If payload Is Nothing Then Return
        Select Case payload.Kind
            Case NodeKind.Type
                ScheduleDecompile(payload.TypeName, Nothing)
            Case NodeKind.Field, NodeKind.Property, NodeKind.Event, NodeKind.Method
                ScheduleDecompile(payload.TypeName, payload.MemberToken)
        End Select
    End Sub

    Private Sub OnModeChanged(sender As Object, e As EventArgs)
        Dim payload = TryCast(_tree.SelectedNode?.Tag, NodePayload)
        If payload Is Nothing Then Return
        Select Case payload.Kind
            Case NodeKind.Type
                ScheduleDecompile(payload.TypeName, Nothing)
            Case NodeKind.Field, NodeKind.Property, NodeKind.Event, NodeKind.Method
                ScheduleDecompile(payload.TypeName, payload.MemberToken)
        End Select
    End Sub

    Private Sub ScheduleDecompile(name As FullTypeName, memberToken As EntityHandle)
        ' Cancel+Dispose+null the previous CTS: without the null, a cache-
        ' hit early-return below would leave _pending pointing at the
        ' just-disposed CTS, and the next ScheduleDecompile call would
        ' throw ObjectDisposedException on .Cancel().
        _pending?.Cancel()
        _pending?.Dispose()
        _pending = Nothing
        Dim mode = _tsMode.SelectedItem?.ToString()
        Dim isMember As Boolean = Not memberToken.IsNil
        Dim statusLabel As String = name.ReflectionName

        ' Cache hit: skip the Task entirely and paint immediately.
        ' Back-navigating between the same handful of types (a very
        ' common pattern) becomes instant instead of re-running the
        ' decompiler each time.
        Dim cached = GetCached(name, memberToken, mode)
        If cached IsNot Nothing Then
            SetPaneText(cached)
            If Not isMember Then ScrollToTypeDeclaration(name)
            _tsStatus.Text = $"{IO.Path.GetFileName(_asmPath)}  —  {statusLabel}  (cached)"
            Return
        End If

        Dim cts As New CancellationTokenSource()
        _pending = cts
        Dim token = cts.Token
        SetScanActive(True)

        _tsStatus.Text = $"Decompiling {statusLabel}..."

        ' Immediate visual feedback: blank the pane the instant a new
        ' node is selected.  Otherwise a slow decompile leaves the
        ' previous output on-screen for seconds and the click looks
        ' ignored.
        SetPaneText("")

        Task.Run(Function()
                     Try
                         Select Case mode
                             Case ModeIL
                                 If isMember Then
                                     Return DisassembleMember(memberToken, token)
                                 Else
                                     Return DisassembleType(name, token)
                                 End If
                             Case ModeMetadata
                                 ' Metadata dump is always type-level.
                                 Return DumpMetadata(name, token)
                             Case Else
                                 If isMember Then
                                     Return DecompileCSharpMember(memberToken, token)
                                 Else
                                     Return DecompileCSharpType(name, token)
                                 End If
                         End Select
                     Catch ex As OperationCanceledException
                         Return Nothing
                     Catch ex As Exception
                         Return $"// Decompilation failed:{Environment.NewLine}// {ex.GetType().Name}: {ex.Message}"
                     End Try
                 End Function, token).
            ContinueWith(Sub(t)
                             SetScanActive(False)
                             If token.IsCancellationRequested Then Return
                             If t.Result Is Nothing Then Return
                             SetPaneText(t.Result)
                             If Not isMember Then ScrollToTypeDeclaration(name)
                             PutCached(name, memberToken, mode, t.Result)
                             _tsStatus.Text = $"{IO.Path.GetFileName(_asmPath)}  —  {statusLabel}"
                         End Sub, TaskScheduler.FromCurrentSynchronizationContext())
    End Sub

    ' Write text into the code pane and make sure both scrollbars are
    ' reset to the origin.  Tabs are normalized to 4 spaces because the
    ' TextBox's built-in 8-char tab stops push nested code far off to
    ' the right; every real IDE does the same normalization.
    Private Sub SetPaneText(text As String)
        CodeEditor.SetText(_txt, If(text, "").Replace(vbTab, IndentSpaces))
    End Sub

    ' After a decompile result lands in the pane, scroll Scintilla to the
    ' line that actually declares the clicked type and briefly select the
    ' type name.  For top-level types this usually sits near the top of
    ' the file so the scroll is a no-op; for nested types (e.g. the
    ' compiler-generated <>c closures that ICSharpCode wraps in their
    ' containing class) it means a click on the tree node parks the user
    ' on the right class body instead of leaving them staring at the
    ' outer wrapper.
    '
    ' Search strategy: look for every C# keyword that can precede a type
    ' name (class / interface / struct / enum / record), take the
    ' earliest match of "<kw> <simple-name>".  First match wins because
    ' ICSharpCode always renders the containing class declaration above
    ' nested bodies, so the nested type's line comes later.
    Private Shared ReadOnly DeclKeywords As String() = {"class ", "interface ", "struct ", "enum ", "record "}

    Private Sub ScrollToTypeDeclaration(name As FullTypeName)
        If _txt.TextLength = 0 Then Return
        Dim simple As String = name.Name
        If String.IsNullOrEmpty(simple) Then Return

        Dim text As String = _txt.Text
        Dim bestPos As Integer = -1
        Dim bestKwLen As Integer = 0
        For Each kw In DeclKeywords
            Dim pos As Integer = text.IndexOf(kw & simple, StringComparison.Ordinal)
            If pos >= 0 AndAlso (bestPos < 0 OrElse pos < bestPos) Then
                bestPos = pos
                bestKwLen = kw.Length
            End If
        Next
        If bestPos < 0 Then Return

        Try
            ' Select the type name so Ctrl+C right after clicking the
            ' tree node copies something useful, and the viewport
            ' highlight tells the user what we jumped to.
            _txt.SelectionStart = bestPos + bestKwLen
            _txt.SelectionEnd = bestPos + bestKwLen + simple.Length
            _txt.ScrollCaret()
            ' Pull the view up a couple of lines so the declaration
            ' isn't glued to the very top edge of the viewport.
            Dim line As Integer = _txt.LineFromPosition(bestPos)
            _txt.FirstVisibleLine = Math.Max(0, line - 2)
        Catch
        End Try
    End Sub

    Private Function DecompileCSharpType(name As FullTypeName, token As CancellationToken) As String
        token.ThrowIfCancellationRequested()
        Return _decompiler.DecompileTypeAsString(name)
    End Function

    ' Member-level C# decompile — the SRM handle goes straight to the
    ' decompiler, which emits only that one entity's source (no type
    ' wrapper, no neighboring members).  This is what ILSpy does when
    ' you click a leaf node, and it sidesteps the whole class of
    ' "scroll to the right line" bugs that type-level output has.
    Private Function DecompileCSharpMember(memberToken As EntityHandle, token As CancellationToken) As String
        token.ThrowIfCancellationRequested()
        Return _decompiler.DecompileAsString(memberToken)
    End Function

    ' IL disassembly goes through the same PEFile that backs the
    ' decompiler.  We look the type up by its ReflectionName in the
    ' metadata reader, hand the resulting handle to ReflectionDisassembler,
    ' and buffer the output through PlainTextOutput → StringWriter.
    Private Function DisassembleType(name As FullTypeName, token As CancellationToken) As String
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

    ' Per-member IL disassembly.  Dispatches on the SRM HandleKind so a
    ' method goes through DisassembleMethod, a field through
    ' DisassembleField, etc. — mirrors the C#-member path above and
    ' keeps IL mode in sync with the per-entity model.
    Private Function DisassembleMember(memberToken As EntityHandle, token As CancellationToken) As String
        token.ThrowIfCancellationRequested()
        Using sw As New StringWriter()
            Dim output = New PlainTextOutput(sw)
            Dim disasm As New ReflectionDisassembler(output, token) With {
                .DetectControlStructure = True,
                .ShowSequencePoints = False
            }
            Select Case memberToken.Kind
                Case System.Reflection.Metadata.HandleKind.MethodDefinition
                    disasm.DisassembleMethod(_peFile, CType(memberToken, MethodDefinitionHandle))
                Case System.Reflection.Metadata.HandleKind.FieldDefinition
                    disasm.DisassembleField(_peFile, CType(memberToken, FieldDefinitionHandle))
                Case System.Reflection.Metadata.HandleKind.PropertyDefinition
                    disasm.DisassembleProperty(_peFile, CType(memberToken, PropertyDefinitionHandle))
                Case System.Reflection.Metadata.HandleKind.EventDefinition
                    disasm.DisassembleEvent(_peFile, CType(memberToken, EventDefinitionHandle))
                Case Else
                    Return $"// Unsupported member kind for IL view: {memberToken.Kind}"
            End Select
            Return sw.ToString()
        End Using
    End Function

    Private Sub OnWholeClick(sender As Object, e As EventArgs)
        If _decompiler Is Nothing Then Return

        Dim confirm = MessageBox.Show(Me,
            "Decompile the whole module?  For large assemblies this can take a while and use a lot of memory.",
            "Decompiler", MessageBoxButtons.OKCancel, MessageBoxIcon.Information)
        If confirm <> DialogResult.OK Then Return

        _pending?.Cancel()
        _pending?.Dispose()
        _pending = Nothing
        Dim cts As New CancellationTokenSource()
        _pending = cts
        Dim token = cts.Token
        SetScanActive(True)
        _tsStatus.Text = "Decompiling whole module..."

        Task.Run(Function()
                     Try
                         Return _decompiler.DecompileWholeModuleAsString()
                     Catch ex As Exception
                         Return $"// Decompilation failed:{Environment.NewLine}// {ex.Message}"
                     End Try
                 End Function).
            ContinueWith(Sub(t)
                             SetScanActive(False)
                             If token.IsCancellationRequested Then Return
                             Dim result = If(t.Result, "")

                             ' Guard the TextBox against multi-MB text —
                             ' WinForms TextBox is not virtualised and
                             ' setting .Text on huge strings freezes the
                             ' UI for seconds.  Above the display cap we
                             ' offer to save straight to disk instead.
                             If result.Length > WholeDisplayCap Then
                                 Dim mb = result.Length / 1024.0 / 1024.0
                                 Dim ans = MessageBox.Show(Me,
                                     $"Decompiled output is {mb:F1} MB — too large to display in the pane without freezing the UI. Save to a file instead?",
                                     "Decompiler", MessageBoxButtons.YesNo, MessageBoxIcon.Warning)
                                 If ans = DialogResult.Yes Then
                                     Using sfd As New SaveFileDialog()
                                         sfd.Filter = "C# Source (*.cs)|*.cs|All Files (*.*)|*.*"
                                         sfd.FileName = IO.Path.GetFileNameWithoutExtension(_asmPath) & ".cs"
                                         If sfd.ShowDialog(Me) = DialogResult.OK Then
                                             Try
                                                 File.WriteAllText(sfd.FileName, result.Replace(vbTab, IndentSpaces))
                                                 _tsStatus.Text = $"{IO.Path.GetFileName(_asmPath)}  —  saved {mb:F1} MB to {IO.Path.GetFileName(sfd.FileName)}"
                                                 AppUtils.Log("Decompiler", $"saved whole module ({result.Length:N0} chars) to {sfd.FileName}")
                                             Catch ex As Exception
                                                 MessageBox.Show(Me, $"Save failed:{Environment.NewLine}{ex.Message}",
                                                     "Decompiler", MessageBoxButtons.OK, MessageBoxIcon.Error)
                                             End Try
                                         End If
                                     End Using
                                 End If
                                 SetPaneText($"// Whole-module output was {result.Length:N0} characters ({mb:F1} MB) — not displayed to avoid UI freeze." & Environment.NewLine &
                                             "// Re-run and click Yes when prompted to save it to disk, or pick a specific type from the tree.")
                                 Return
                             End If

                             SetPaneText(result)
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
        sb.AppendLine($"  Token       : 0x{MetadataTokens.GetToken(t.MetadataToken):X8}")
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
                sb.AppendLine($"  0x{MetadataTokens.GetToken(m.MetadataToken):X8}  {m.Accessibility}{mods} {m.ReturnType.ReflectionName} {m.Name}({parms})")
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
                AppUtils.Log("Decompiler", $"saved {_txt.TextLength} chars to {sfd.FileName}")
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
        _treeMenu.Items(1).Enabled = isType     ' Save Type As
    End Sub

    Private Sub OnTreeCopyName(sender As Object, e As EventArgs)
        Dim payload = TryCast(_tree.SelectedNode?.Tag, NodePayload)
        If payload Is Nothing OrElse payload.Kind <> NodeKind.Type Then Return
        Try
            Clipboard.SetText(payload.TypeName.ReflectionName)
            _tsStatus.Text = $"Copied: {payload.TypeName.ReflectionName}"
        Catch ex As Exception
            AppUtils.Log("Decompiler", $"clipboard write failed — {ex.Message}")
        End Try
    End Sub

    ' "Save Type As" decompiles the currently-selected type in the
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
                                                  Case ModeIL : Return DisassembleType(name, CancellationToken.None)
                                                  Case ModeMetadata : Return DumpMetadata(name, CancellationToken.None)
                                                  Case Else : Return DecompileCSharpType(name, CancellationToken.None)
                                              End Select
                                          End Function)
                ' Form may have been closed while decompile was running;
                ' the file write is fine but UI touches would throw.
                If Me.IsDisposed Then Return
                File.WriteAllText(sfd.FileName, text.Replace(vbTab, IndentSpaces))
                _tsStatus.Text = $"Saved {name.ReflectionName} → {IO.Path.GetFileName(sfd.FileName)}"
                AppUtils.Log("Decompiler", $"saved type {name.ReflectionName} to {sfd.FileName}")
            Catch ex As Exception
                If Not Me.IsDisposed Then
                    MessageBox.Show(Me, $"Save failed:{Environment.NewLine}{ex.Message}",
                                    "Decompiler", MessageBoxButtons.OK, MessageBoxIcon.Error)
                End If
            End Try
        End Using
    End Sub

    ' Modal single-line text input with real Cancel semantics.  Returns
    ' Nothing if the user clicked Cancel / closed the dialog, or the
    ' entered text (possibly empty) if they clicked OK.  Microsoft's
    ' VisualBasic.InputBox can't tell the two apart — it returns "" for
    ' both — which breaks any UI convention where "empty = list all".
    Private Shared Function PromptForString(owner As IWin32Window,
                                             prompt As String,
                                             title As String,
                                             Optional initial As String = "") As String
        Using f As New Form()
            f.Text = title
            f.FormBorderStyle = FormBorderStyle.FixedDialog
            f.StartPosition = FormStartPosition.CenterParent
            f.MaximizeBox = False
            f.MinimizeBox = False
            f.ClientSize = New Size(500, 150)
            Dim lbl As New Label() With {
                .Text = prompt,
                .Left = 10, .Top = 10,
                .Width = 480, .Height = 60,
                .AutoSize = False
            }
            Dim txt As New TextBox() With {
                .Left = 10, .Top = 75,
                .Width = 480,
                .Text = initial
            }
            Dim btnOk As New Button() With {
                .Text = "OK", .DialogResult = DialogResult.OK,
                .Left = 320, .Top = 110, .Width = 80
            }
            Dim btnCancel As New Button() With {
                .Text = "Cancel", .DialogResult = DialogResult.Cancel,
                .Left = 410, .Top = 110, .Width = 80
            }
            f.Controls.AddRange(New Control() {lbl, txt, btnOk, btnCancel})
            f.AcceptButton = btnOk
            f.CancelButton = btnCancel
            Dim result As DialogResult = f.ShowDialog(owner)
            If result = DialogResult.OK Then
                Return txt.Text
            End If
            Return Nothing
        End Using
    End Function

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
        _pending?.Dispose()
        _pending = Nothing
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

        ' Each loop below is wrapped in its own try — a mangled PE can
        ' make GetAssemblyReference / GetModuleReference / GetManifestResource
        ' throw partway through, and we'd rather surface the partial list
        ' with a diagnostic than lose the whole report (and have the
        ' exception escape to the WinForms thread handler).
        sb.AppendLine()
        sb.AppendLine($"Assembly References ({reader.AssemblyReferences.Count}):")
        Try
            For Each h In reader.AssemblyReferences
                Dim ar = reader.GetAssemblyReference(h)
                Dim token = If(ar.PublicKeyOrToken.IsNil, "",
                               BitConverter.ToString(reader.GetBlobBytes(ar.PublicKeyOrToken)).Replace("-", "").ToLowerInvariant())
                Dim culture = If(ar.Culture.IsNil, "neutral", reader.GetString(ar.Culture))
                sb.AppendLine($"  {reader.GetString(ar.Name)}, Version={ar.Version}, Culture={culture}, PublicKeyToken={If(token = "", "null", token)}")
            Next
        Catch ex As Exception
            sb.AppendLine($"  (enumeration halted: {ex.GetType().Name}: {ex.Message})")
        End Try

        sb.AppendLine()
        sb.AppendLine($"Module References ({reader.GetTableRowCount(TableIndex.ModuleRef)}):")
        Try
            For i = 1 To reader.GetTableRowCount(TableIndex.ModuleRef)
                Dim h = MetadataTokens.ModuleReferenceHandle(i)
                Dim mr = reader.GetModuleReference(h)
                sb.AppendLine($"  {reader.GetString(mr.Name)}")
            Next
        Catch ex As Exception
            sb.AppendLine($"  (enumeration halted: {ex.GetType().Name}: {ex.Message})")
        End Try

        sb.AppendLine()
        sb.AppendLine($"Manifest Resources ({reader.ManifestResources.Count}):")
        Try
            For Each h In reader.ManifestResources
                Dim mr = reader.GetManifestResource(h)
                Dim location = If(mr.Implementation.IsNil, "embedded", "external")
                sb.AppendLine($"  [{location}] {reader.GetString(mr.Name)}  attrs={mr.Attributes}")
            Next
        Catch ex As Exception
            sb.AppendLine($"  (enumeration halted: {ex.GetType().Name}: {ex.Message})")
        End Try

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
            If Me.IsDisposed Then Return
            SetPaneText(report)
            _tsStatus.Text = $"{IO.Path.GetFileName(_asmPath)}  —  <extracted to {rootDir}>"
            AppUtils.Log("Decompiler", $"extracted managed resources to {rootDir}")
        Catch ex As Exception
            If Not Me.IsDisposed Then
                MessageBox.Show(Me, $"Extraction failed:{Environment.NewLine}{ex.Message}",
                                "Extract Resources", MessageBoxButtons.OK, MessageBoxIcon.Error)
            End If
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

    ' Walk a .resources stream and write each entry to disk with a
    ' type-labelled filename ("Image_logo.png", "Icon_appIcon.ico",
    ' "String_greeting.txt", …), mirroring the naming pattern the Win32
    ' resource extractor in PeInspector uses.
    '
    ' We deliberately never call IDictionaryEnumerator.Value — modern
    ' .NET throws NotSupportedException on any user type serialized via
    ' BinaryFormatter (Icon / Bitmap / Cursor from .NET Framework's
    ' resgen), AND some ResourceReader code paths bubble the same
    ' exception out through MoveNext / Key.  Instead we advance the
    ' enumerator inside a per-entry try/catch to get the key, then use
    ' ResourceReader.GetResourceData() which hands back the RAW bytes
    ' — no BinaryFormatter involvement.  For built-in types (String,
    ' ByteArray, Stream) we decode the length-prefixed payload
    ' ourselves; for user Icon/Bitmap/Cursor we scan the raw NRBF blob
    ' for a recognisable file signature and dump from there.
    '
    ' Any entry whose key ends in .baml gets an additional XAML file
    ' written alongside via ICSharpCode.BamlDecompiler.
    Private Function TryExtractResourceEntries(blob As Byte(), entryDir As String,
                                                sb As StringBuilder, ownerName As String) As Integer
        Dim written = 0
        Dim rr As DeserializingResourceReader = Nothing
        ' Lazily opened on the first entry that DeserializingResourceReader
        ' can't decode (BinaryFormatter-serialized user type in a legacy
        ' .NET Framework .resources file).  System.Resources.ResourceReader
        ' can't run BinaryFormatter either, but its GetResourceData()
        ' returns the raw NRBF bytes without invoking it — from which we
        ' scan out the embedded Icon/Bitmap/Cursor payload by hand.
        ' Cached across entries so we don't reparse the blob per fallback.
        Dim legacyRR As ResourceReader = Nothing
        Dim legacyOpenAttempted = False
        Try
            Directory.CreateDirectory(entryDir)
            Dim ms As New MemoryStream(blob)
            ' DeserializingResourceReader from System.Resources.Extensions
            ' is the modern reader that WinForms in .NET Core+ writes
            ' with, and it also handles legacy ResourceReader-format
            ' files.  Using it as the single reader covers both without
            ' the "wrong reader" NotSupportedException the legacy
            ' ResourceReader throws on modern files.
            Try
                rr = New DeserializingResourceReader(ms)
            Catch ex As Exception
                sb.AppendLine($"           [{ownerName}] not a .resources stream ({ex.GetType().Name}: {ex.Message}) — left as raw blob")
                Return 0
            End Try

            Dim it As IDictionaryEnumerator
            Try
                it = rr.GetEnumerator()
            Catch ex As Exception
                sb.AppendLine($"           [{ownerName}] enumerator init failed ({ex.GetType().Name}: {ex.Message})")
                Return 0
            End Try

            Do
                Dim key As String = Nothing
                Dim value As Object = Nothing
                Dim rawType As String = Nothing
                Dim rawData As Byte() = Nothing
                Dim usingRawFallback As Boolean = False

                ' DeserializingResourceReader.Value is safe on modern
                ' resources (WinForms in .NET Core+ writes via
                ' PreserializedResourceWriter, which stores entries
                ' without BinaryFormatter and gives real objects back
                ' on read).  For legacy .NET Framework files that
                ' still carry BinaryFormatter blobs (Icon / Bitmap /
                ' Cursor entries from the old resgen), .Value throws
                ' NotSupportedException per entry — we then fall back
                ' to the legacy ResourceReader.GetResourceData() path,
                ' which returns raw NRBF bytes we can magic-scan.
                Dim entryFailed = False
                Try
                    If Not it.MoveNext() Then Exit Do
                    key = TryCast(it.Key, String)
                    value = it.Value
                Catch ex As Exception
                    ' If MoveNext or Key threw (no key in hand) the
                    ' iterator is in an unrecoverable state — stop.
                    If String.IsNullOrEmpty(key) Then
                        sb.AppendLine($"           [{ownerName}] iterator halted after {written} entries ({ex.GetType().Name}: {ex.Message})")
                        Exit Do
                    End If
                    ' Otherwise .Value threw for this specific entry —
                    ' try the raw-bytes fallback so BinaryFormatter-
                    ' serialized Icon/Bitmap/Cursor from legacy files
                    ' still get extracted.
                    If TryLegacyRawFetch(blob, key, legacyRR, legacyOpenAttempted, rawType, rawData) Then
                        usingRawFallback = True
                    Else
                        sb.AppendLine($"           [{ownerName}] {key}  — value read failed: {ex.GetType().Name}: {ex.Message}")
                        entryFailed = True
                    End If
                End Try
                If entryFailed Then Continue Do

                If String.IsNullOrEmpty(key) Then key = "entry_" & written
                Dim safeKey = SanitizeFileName(key)

                Dim payload As Byte() = Nothing
                Dim ext As String = ".bin"
                Dim label As String = "Data"

                If usingRawFallback Then
                    ' Legacy raw-bytes path — interpret rawType +
                    ' rawData (NRBF blob) and pull out the embedded
                    ' image bytes via signature scan.
                    Select Case True
                        Case IsTypeName(rawType, "System.Drawing.Icon")
                            payload = ExtractPayloadByMagic(rawData, IcoMagic, PngMagic)
                            ext = ".ico" : label = "Icon"
                        Case IsTypeName(rawType, "System.Drawing.Bitmap"),
                             IsTypeName(rawType, "System.Drawing.Image")
                            payload = ExtractPayloadByMagic(rawData, PngMagic, JpegMagic, BmpMagic, GifMagic, TiffLeMagic, TiffBeMagic)
                            ext = If(payload IsNot Nothing, GuessExtension(payload), ".bin")
                            label = "Image"
                        Case IsTypeName(rawType, "System.Windows.Forms.Cursor"),
                             IsTypeName(rawType, "System.Drawing.Cursor")
                            payload = ExtractPayloadByMagic(rawData, CurMagic)
                            ext = ".cur" : label = "Cursor"
                        Case Else
                            payload = rawData
                            ext = ".serialized"
                            Dim typeShort = If(String.IsNullOrEmpty(rawType), "Unknown", rawType.Split(","c)(0))
                            label = "Object[" & typeShort & "]"
                    End Select

                    If payload Is Nothing Then
                        sb.AppendLine($"           [{ownerName}] {label}: {key}  — could not extract image payload from serialized {rawType}")
                        Continue Do
                    End If

                    Dim destA = IO.Path.Combine(entryDir, label & "_" & safeKey & ext)
                    Try
                        File.WriteAllBytes(destA, payload)
                    Catch ex As Exception
                        sb.AppendLine($"           [{ownerName}] {label}: {key}  — write failed: {ex.Message}")
                        Continue Do
                    End Try
                    written += 1
                    sb.AppendLine($"           [{ownerName}] {label}: {key}  →  {IO.Path.GetFileName(destA)}  ({payload.Length:N0} bytes) [legacy raw]")
                    Continue Do
                End If

                Try
                    If value Is Nothing Then
                        sb.AppendLine($"           [{ownerName}] Null: {key}")
                        Continue Do
                    ElseIf TypeOf value Is String Then
                        payload = Encoding.UTF8.GetBytes(DirectCast(value, String))
                        ext = ".txt" : label = "String"
                    ElseIf TypeOf value Is Byte() Then
                        payload = DirectCast(value, Byte())
                        ext = GuessExtension(payload)
                        ' Byte-array entries that ARE .ico/.cur payloads
                        ' get a specific label so the filename tells you
                        ' what it is rather than just "Bytes_x.ico".
                        label = If(ext = ".ico", "Icon", If(ext = ".cur", "Cursor", "Bytes"))
                    ElseIf TypeOf value Is MemoryStream Then
                        payload = DirectCast(value, MemoryStream).ToArray()
                        ext = GuessExtension(payload)
                        label = If(ext = ".ico", "Icon", If(ext = ".cur", "Cursor", "Stream"))
                    ElseIf TypeOf value Is Stream Then
                        Using tmp As New MemoryStream()
                            DirectCast(value, Stream).CopyTo(tmp)
                            payload = tmp.ToArray()
                        End Using
                        ext = GuessExtension(payload)
                        label = If(ext = ".ico", "Icon", If(ext = ".cur", "Cursor", "Stream"))
                    ElseIf TypeOf value Is Icon Then
                        ' System.Drawing.Icon has a Save(Stream) that
                        ' writes a proper .ico file.
                        Using tmp As New MemoryStream()
                            DirectCast(value, Icon).Save(tmp)
                            payload = tmp.ToArray()
                        End Using
                        ext = ".ico" : label = "Icon"
                    ElseIf TypeOf value Is Bitmap Then
                        Using tmp As New MemoryStream()
                            DirectCast(value, Bitmap).Save(tmp, ImageFormat.Png)
                            payload = tmp.ToArray()
                        End Using
                        ext = ".png" : label = "Image"
                    ElseIf TypeOf value Is Image Then
                        Using tmp As New MemoryStream()
                            DirectCast(value, Image).Save(tmp, ImageFormat.Png)
                            payload = tmp.ToArray()
                        End Using
                        ext = ".png" : label = "Image"
                    Else
                        ' Unknown reference type — nothing to serialize
                        ' generically without invoking BinaryFormatter.
                        ' Log the CLR type so the operator knows what
                        ' was there.
                        sb.AppendLine($"           [{ownerName}] {value.GetType().FullName}: {key}  — no writer for this type, skipped")
                        Continue Do
                    End If
                Catch ex As Exception
                    sb.AppendLine($"           [{ownerName}] {key}  — convert failed: {ex.GetType().Name}: {ex.Message}")
                    Continue Do
                End Try

                If payload Is Nothing OrElse payload.Length = 0 Then
                    sb.AppendLine($"           [{ownerName}] {label}: {key}  — no payload extracted")
                    Continue Do
                End If

                Dim dest = IO.Path.Combine(entryDir, label & "_" & safeKey & ext)
                Try
                    File.WriteAllBytes(dest, payload)
                Catch ex As Exception
                    sb.AppendLine($"           [{ownerName}] {label}: {key}  — write failed: {ex.Message}")
                    Continue Do
                End Try
                written += 1
                sb.AppendLine($"           [{ownerName}] {label}: {key}  →  {IO.Path.GetFileName(dest)}  ({payload.Length:N0} bytes)")

                ' BAML → XAML for compiled WPF XAML resources.
                If key.EndsWith(".baml", StringComparison.OrdinalIgnoreCase) Then
                    Dim xamlWritten = TryBamlToXaml(payload, entryDir, safeKey, sb, ownerName, key)
                    If xamlWritten Then written += 1
                End If
            Loop
        Catch ex As Exception
            sb.AppendLine($"           [{ownerName}] unexpected error ({ex.GetType().Name}: {ex.Message})")
        Finally
            Try
                rr?.Close()
            Catch
            End Try
            Try
                legacyRR?.Close()
            Catch
            End Try
        End Try
        Return written
    End Function

    ' Open (once) a legacy System.Resources.ResourceReader on the same
    ' bytes and pull the raw serialized data for a given key.  Modern
    ' preserialized .resources files cause the constructor to throw
    ' ("wrong reader") — in that case we mark the attempt as tried and
    ' return False without retrying on subsequent entries.  For legacy
    ' files, GetResourceData succeeds and hands back the NRBF blob
    ' without ever invoking BinaryFormatter, which the caller then
    ' magic-scans for the embedded image payload.
    Private Shared Function TryLegacyRawFetch(blob As Byte(), key As String,
                                               ByRef legacyRR As ResourceReader,
                                               ByRef openAttempted As Boolean,
                                               ByRef resType As String,
                                               ByRef resData As Byte()) As Boolean
        If legacyRR Is Nothing Then
            If openAttempted Then Return False   ' prior open failed; don't retry
            openAttempted = True
            Try
                legacyRR = New ResourceReader(New MemoryStream(blob))
            Catch
                Return False
            End Try
        End If
        Try
            legacyRR.GetResourceData(key, resType, resData)
            Return resData IsNot Nothing
        Catch
            Return False
        End Try
    End Function

    ' Match a ResourceReader.GetResourceData type string against a
    ' built-in ResourceTypeCode name.  The exact prefix has varied
    ' between .NET versions ("ResourceTypeCode.String" vs plain
    ' "String") so we accept both.
    Private Shared Function IsBuiltinCode(resType As String, code As String) As Boolean
        If String.IsNullOrEmpty(resType) Then Return False
        Return resType = code OrElse resType = "ResourceTypeCode." & code
    End Function

    ' Read a 7-bit-encoded length prefix (System.IO.BinaryReader format)
    ' — used by ResourceReader for String payload lengths.
    Private Shared Function Read7BitEncodedInt(data As Byte(), ByRef offset As Integer) As Integer
        Dim result As Integer = 0
        Dim shift As Integer = 0
        Do
            If offset >= data.Length OrElse shift >= 35 Then Return -1
            Dim b As Byte = data(offset)
            offset += 1
            result = result Or ((CInt(b) And &H7F) << shift)
            If (b And &H80) = 0 Then Return result
            shift += 7
        Loop
    End Function

    Private Shared Function DecodeStringPayload(data As Byte()) As String
        If data Is Nothing OrElse data.Length = 0 Then Return ""
        Dim offset As Integer = 0
        Dim length As Integer = Read7BitEncodedInt(data, offset)
        If length < 0 OrElse offset + length > data.Length Then Return ""
        Return Encoding.UTF8.GetString(data, offset, length)
    End Function

    ' ByteArray / Stream payloads are stored as [int32 length][bytes].
    ' Fall back to the raw data when the length prefix looks wrong so
    ' we never accidentally throw away recoverable bytes.
    Private Shared Function ExtractLengthPrefixedBytes(data As Byte()) As Byte()
        If data Is Nothing OrElse data.Length < 4 Then Return data
        Dim length As Integer = BitConverter.ToInt32(data, 0)
        If length < 0 OrElse 4 + length > data.Length Then Return data
        Dim result(length - 1) As Byte
        Buffer.BlockCopy(data, 4, result, 0, length)
        Return result
    End Function

    ' Case-insensitive prefix match on an AssemblyQualifiedName so
    ' "System.Drawing.Icon, System.Drawing, Version=..." matches
    ' "System.Drawing.Icon".
    Private Shared Function IsTypeName(assemblyQualifiedName As String, simpleName As String) As Boolean
        If String.IsNullOrEmpty(assemblyQualifiedName) Then Return False
        Return assemblyQualifiedName.StartsWith(simpleName & ",", StringComparison.Ordinal) OrElse
               assemblyQualifiedName.Equals(simpleName, StringComparison.Ordinal)
    End Function

    ' File-signature constants — 2-8 byte magic sequences at file start.
    Private Shared ReadOnly PngMagic As Byte() = {&H89, &H50, &H4E, &H47, &HD, &HA, &H1A, &HA}
    Private Shared ReadOnly JpegMagic As Byte() = {&HFF, &HD8, &HFF}
    Private Shared ReadOnly GifMagic As Byte() = {&H47, &H49, &H46, &H38}
    Private Shared ReadOnly BmpMagic As Byte() = {&H42, &H4D}
    Private Shared ReadOnly IcoMagic As Byte() = {&H0, &H0, &H1, &H0}
    Private Shared ReadOnly CurMagic As Byte() = {&H0, &H0, &H2, &H0}
    Private Shared ReadOnly IcoPngMagic As Byte() = PngMagic   ' modern .ico files may wrap PNG frames
    Private Shared ReadOnly TiffLeMagic As Byte() = {&H49, &H49, &H2A, &H0}
    Private Shared ReadOnly TiffBeMagic As Byte() = {&H4D, &H4D, &H0, &H2A}
    Private Shared ReadOnly PdfMagic As Byte() = {&H25, &H50, &H44, &H46, &H2D}    ' "%PDF-"
    Private Shared ReadOnly ZipMagic As Byte() = {&H50, &H4B, &H3, &H4}
    Private Shared ReadOnly RiffMagic As Byte() = {&H52, &H49, &H46, &H46}          ' "RIFF"
    Private Shared ReadOnly OggMagic As Byte() = {&H4F, &H67, &H67, &H53}           ' "OggS"
    Private Shared ReadOnly FlacMagic As Byte() = {&H66, &H4C, &H61, &H43}          ' "fLaC"
    Private Shared ReadOnly Id3Magic As Byte() = {&H49, &H44, &H33}                 ' "ID3" (MP3 with tag)
    Private Shared ReadOnly DdsMagic As Byte() = {&H44, &H44, &H53, &H20}           ' "DDS "
    Private Shared ReadOnly WoffMagic As Byte() = {&H77, &H4F, &H46, &H46}          ' "wOFF"
    Private Shared ReadOnly Woff2Magic As Byte() = {&H77, &H4F, &H46, &H32}         ' "wOF2"
    Private Shared ReadOnly XmlMagic As Byte() = {&H3C, &H3F, &H78, &H6D, &H6C}     ' "<?xml"

    ' Locate the first occurrence of any of the given magic sequences in
    ' `data`, then return the bytes from that offset to end-of-payload.
    ' For BinaryFormatter-serialized Icon/Bitmap/Cursor entries, the
    ' image bytes live as an inline byte[] near the end of the NRBF
    ' stream; the trailing byte is the 0x0B "message end" marker and
    ' gets trimmed so file readers don't choke on the extra byte.
    Private Shared Function ExtractPayloadByMagic(data As Byte(), ParamArray magics()() As Byte) As Byte()
        If data Is Nothing OrElse data.Length = 0 Then Return Nothing
        For Each magic In magics
            Dim idx = IndexOfBytes(data, magic)
            If idx < 0 Then Continue For
            Dim endPos = data.Length
            If endPos > 0 AndAlso data(endPos - 1) = &HB Then endPos -= 1   ' NRBF MessageEnd
            Dim length = endPos - idx
            If length <= 0 Then Continue For
            Dim result(length - 1) As Byte
            Buffer.BlockCopy(data, idx, result, 0, length)
            Return result
        Next
        Return Nothing
    End Function

    Private Shared Function IndexOfBytes(haystack As Byte(), needle As Byte()) As Integer
        If haystack Is Nothing OrElse needle Is Nothing OrElse needle.Length = 0 Then Return -1
        For i = 0 To haystack.Length - needle.Length
            Dim match = True
            For j = 0 To needle.Length - 1
                If haystack(i + j) <> needle(j) Then
                    match = False
                    Exit For
                End If
            Next
            If match Then Return i
        Next
        Return -1
    End Function

    Private Shared Function StartsWith(data As Byte(), signature As Byte()) As Boolean
        If data Is Nothing OrElse data.Length < signature.Length Then Return False
        For i = 0 To signature.Length - 1
            If data(i) <> signature(i) Then Return False
        Next
        Return True
    End Function

    ' File-signature sniffing, extended to cover the common image / audio /
    ' video / container / font / document formats you'll actually see in a
    ' shipped .NET app.  Anything unrecognized falls back to .bin.
    Private Shared Function GuessExtension(bytes As Byte()) As String
        If bytes Is Nothing OrElse bytes.Length < 4 Then Return ".bin"

        If StartsWith(bytes, PngMagic) Then Return ".png"
        If StartsWith(bytes, JpegMagic) Then Return ".jpg"
        If StartsWith(bytes, GifMagic) Then Return ".gif"
        If StartsWith(bytes, BmpMagic) Then Return ".bmp"
        If StartsWith(bytes, IcoMagic) Then Return ".ico"
        If StartsWith(bytes, CurMagic) Then Return ".cur"
        If StartsWith(bytes, TiffLeMagic) OrElse StartsWith(bytes, TiffBeMagic) Then Return ".tif"
        If StartsWith(bytes, PdfMagic) Then Return ".pdf"
        If StartsWith(bytes, ZipMagic) Then Return ".zip"
        If StartsWith(bytes, DdsMagic) Then Return ".dds"
        If StartsWith(bytes, WoffMagic) Then Return ".woff"
        If StartsWith(bytes, Woff2Magic) Then Return ".woff2"
        If StartsWith(bytes, OggMagic) Then Return ".ogg"
        If StartsWith(bytes, FlacMagic) Then Return ".flac"
        If StartsWith(bytes, Id3Magic) Then Return ".mp3"

        ' RIFF container: WAV / WEBP / AVI live under this — the format
        ' name sits at offset 8.
        If bytes.Length >= 12 AndAlso StartsWith(bytes, RiffMagic) Then
            Dim fmt = Encoding.ASCII.GetString(bytes, 8, 4)
            Select Case fmt
                Case "WAVE" : Return ".wav"
                Case "WEBP" : Return ".webp"
                Case "AVI " : Return ".avi"
                Case Else : Return ".riff"
            End Select
        End If

        ' MP4 / MOV / 3GP — the "ftyp" box sits at offset 4.
        If bytes.Length >= 12 AndAlso bytes(4) = &H66 AndAlso bytes(5) = &H74 AndAlso bytes(6) = &H79 AndAlso bytes(7) = &H70 Then
            Return ".mp4"
        End If

        ' XML / SVG — cheap text sniff.  SVG is XML with a root <svg;
        ' anything else stays generic .xml.
        If StartsWith(bytes, XmlMagic) Then
            Dim preview = Encoding.UTF8.GetString(bytes, 0, Math.Min(bytes.Length, 512))
            If preview.IndexOf("<svg", StringComparison.OrdinalIgnoreCase) >= 0 Then Return ".svg"
            Return ".xml"
        End If

        Return ".bin"
    End Function

    ' ── BAML → XAML ────────────────────────────────────────────────────

    ' Attempt to convert a BAML byte stream to a readable XAML document
    ' via ICSharpCode.BamlDecompiler.  Failure is non-fatal — the raw
    ' .baml is still on disk from the previous write, so a failed
    ' conversion just means the operator has the compiled binary but
    ' not the pretty text version.
    Private Function TryBamlToXaml(bamlBytes As Byte(),
                                    entryDir As String,
                                    safeKey As String,
                                    sb As StringBuilder,
                                    ownerName As String,
                                    key As String) As Boolean
        Try
            If _peFile Is Nothing Then Return False

            If _bamlResolver Is Nothing Then
                ' throwOnError:=False so a missing referenced assembly
                ' downgrades to a warning instead of aborting; the BAML
                ' decompiler can still produce useful output when it
                ' can't resolve every type.
                _bamlResolver = New UniversalAssemblyResolver(_asmPath, False, Nothing)
            End If

            Dim settings = New BamlDecompilerSettings() With {.ThrowOnAssemblyResolveErrors = False}
            Dim decompiler = New XamlDecompiler(_peFile, _bamlResolver, settings)
            Using ms As New MemoryStream(bamlBytes)
                Dim result = decompiler.Decompile(ms)
                If result Is Nothing OrElse result.Xaml Is Nothing Then Return False

                Dim baseName = safeKey
                If baseName.EndsWith(".baml", StringComparison.OrdinalIgnoreCase) Then
                    baseName = baseName.Substring(0, baseName.Length - 5)
                End If
                Dim dest = IO.Path.Combine(entryDir, "Xaml_" & baseName & ".xaml")
                result.Xaml.Save(dest)
                sb.AppendLine($"           [{ownerName}] Xaml: {key}  →  {IO.Path.GetFileName(dest)}  (decompiled from BAML)")
                Return True
            End Using
        Catch ex As Exception
            sb.AppendLine($"           [{ownerName}] BAML → XAML failed for {key}: {ex.GetType().Name}: {ex.Message}")
            Return False
        End Try
    End Function

    ' ── String literal search ──────────────────────────────────────────

    ' Scans every method body's IL bytes for the ldstr opcode (0x72)
    ' followed by a UserString metadata token (high byte 0x70).  This is
    ' the classic RE technique for finding string constants in a managed
    ' assembly.  The 0x70 filter on the token type keeps false positives
    ' from unrelated 0x72 bytes inside operands negligible.
    Private Async Sub OnFindStringsClick(sender As Object, e As EventArgs)
        If _peFile Is Nothing Then Return

        ' VB's InputBox returns "" for BOTH Cancel and OK-with-empty-input,
        ' which collides with the "blank = list all" convention and makes
        ' Cancel silently kick off a full enumeration.  Use the small
        ' custom prompt which returns Nothing for Cancel so we can
        ' distinguish "the user doesn't want this" from "the user wants
        ' everything".
        Dim raw As String = PromptForString(Me,
            "Enter a substring or /regex/ pattern to match (blank = list all strings):",
            "Find Strings")
        If raw Is Nothing Then Return   ' Cancel
        Dim needle As String = raw.Trim()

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
        _pending?.Dispose()
        _pending = Nothing
        Dim cts As New CancellationTokenSource()
        _pending = cts
        Dim token = cts.Token
        SetScanActive(True)
        _tsStatus.Text = "Scanning strings..."

        Try
            Dim result = Await Task.Run(Function() ScanUserStrings(needle, rx, useRegex, token))
            If Me.IsDisposed OrElse token.IsCancellationRequested Then Return
            SetPaneText(result)
            _tsStatus.Text = $"{IO.Path.GetFileName(_asmPath)}  —  <strings>"
        Catch ex As Exception
            If Not Me.IsDisposed Then
                MessageBox.Show(Me, $"String scan failed:{Environment.NewLine}{ex.Message}",
                                "Find Strings", MessageBoxButtons.OK, MessageBoxIcon.Error)
            End If
        Finally
            SetScanActive(False)
        End Try
    End Sub

    ' Parallel string-literal scan.  System.Reflection.Metadata's
    ' MetadataReader isn't thread-safe (its underlying stream and
    ' caches are shared), so we can't just Parallel.ForEach over the
    ' primary _peFile — instead we memory-map the assembly once and
    ' hand each worker its own view-stream + PEReader against a
    ' disjoint partition of MethodDefinitions.  Memory-mapping avoids
    ' the whole-file managed allocation the old File.ReadAllBytes path
    ' did (500 MB RAM for a 500 MB assembly); the OS pages in only the
    ' sections each worker actually touches.  Each worker has its own
    ' per-partition dedupe set (correct because a method is scanned by
    ' exactly one worker), and hits go into a shared ConcurrentBag we
    ' sort at the end for reproducible output.
    Private Function ScanUserStrings(needle As String, rx As Regex, useRegex As Boolean, token As CancellationToken) As String
        Dim methodHandles = _peFile.Metadata.MethodDefinitions.ToList()
        If methodHandles.Count = 0 Then Return "// (no methods)"

        Dim threadCount = Math.Max(1, Math.Min(Environment.ProcessorCount, (methodHandles.Count + 499) \ 500))
        Dim chunkSize = (methodHandles.Count + threadCount - 1) \ threadCount

        Dim results As New ConcurrentBag(Of (Owner As String, Text As String))()
        Dim opts As New ParallelOptions With {
            .CancellationToken = token,
            .MaxDegreeOfParallelism = threadCount
        }

        Try
            Using mmf = MemoryMappedFile.CreateFromFile(
                _asmPath, FileMode.Open, mapName:=Nothing, capacity:=0,
                access:=MemoryMappedFileAccess.Read)
                Parallel.For(0, threadCount, opts,
                Sub(threadIdx)
                    Dim startIdx = threadIdx * chunkSize
                    Dim endIdx = Math.Min(startIdx + chunkSize, methodHandles.Count)
                    If startIdx >= endIdx Then Return

                    Using vs = mmf.CreateViewStream(0, 0, MemoryMappedFileAccess.Read)
                        Using pr As New PEReader(vs)
                            Dim reader = pr.GetMetadataReader()
                            Dim seen As New HashSet(Of Long)()

                            For i = startIdx To endIdx - 1
                                token.ThrowIfCancellationRequested()
                                Dim mh = methodHandles(i)
                                Dim md = reader.GetMethodDefinition(mh)
                                If md.RelativeVirtualAddress = 0 Then Continue For

                                Dim ilBytes As Byte() = Nothing
                                Try
                                    ilBytes = pr.GetMethodBody(md.RelativeVirtualAddress).GetILBytes()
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

                                ' Byte-scan for ldstr.  Payload token is
                                ' little-endian so the "table id" byte
                                ' is at +4 from the opcode.  The 0x72 +
                                ' 0x70 pair is specific enough in
                                ' practice to avoid a full IL decoder.
                                Dim j = 0
                                While j <= ilBytes.Length - 5
                                    If ilBytes(j) = &H72 AndAlso ilBytes(j + 4) = &H70 Then
                                        Dim heapOffset = ilBytes(j + 1) Or (CInt(ilBytes(j + 2)) << 8) Or (CInt(ilBytes(j + 3)) << 16)
                                        Dim dedupeKey = (CLng(MetadataTokens.GetToken(mh)) << 32) Or CLng(heapOffset)
                                        If seen.Add(dedupeKey) Then
                                            Try
                                                Dim ush = MetadataTokens.UserStringHandle(heapOffset)
                                                Dim s = reader.GetUserString(ush)
                                                If MatchesFilter(s, needle, rx, useRegex) Then
                                                    results.Add((ownerName, s))
                                                End If
                                            Catch
                                            End Try
                                        End If
                                        j += 5
                                    Else
                                        j += 1
                                    End If
                                End While
                            Next
                        End Using
                    End Using
                End Sub)
            End Using
        Catch aex As AggregateException
            If aex.Flatten().InnerExceptions.OfType(Of OperationCanceledException)().Any() Then
                Throw New OperationCanceledException()
            End If
            Throw
        End Try

        ' ConcurrentBag has no ordering — sort so the same scan against
        ' the same assembly always renders the same output.
        Dim hits = results.ToList()
        hits.Sort(Function(a, b) String.Compare(a.Owner, b.Owner, StringComparison.Ordinal))

        Dim sb As New StringBuilder()
        sb.AppendLine($"// String literal scan — {IO.Path.GetFileName(_asmPath)}")
        If Not String.IsNullOrEmpty(needle) Then
            sb.AppendLine($"// Filter: {If(useRegex, $"regex {needle}", $"substring '{needle}'")}")
        End If
        sb.AppendLine($"// {hits.Count} match(es)  —  {threadCount} scan thread(s), {methodHandles.Count:N0} method(s)")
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

    ' Enables the status-bar Cancel button for the duration of a background
    ' job that writes _pending.  Call SetScanActive(True) right after
    ' assigning _pending, and SetScanActive(False) in the continuation
    ' (whether successful, cancelled, or faulted) so the button never
    ' sits enabled with no job to cancel.
    Private Sub SetScanActive(active As Boolean)
        If Me.IsDisposed Then Return
        _tsCancel.Enabled = active
    End Sub

    Private Sub OnCancelClick(sender As Object, e As EventArgs)
        Try
            _pending?.Cancel()
            _pending?.Dispose()
        Catch
        End Try
        _pending = Nothing
        _tsCancel.Enabled = False
        _tsStatus.Text = "Cancelled."
    End Sub

    Private Sub OnClosedHandler(sender As Object, e As FormClosedEventArgs)
        DisposeCurrent()
        ' Release instance-owned GDI / UI resources that WinForms doesn't
        ' auto-dispose via the control cascade: the tree's context menu
        ' (bound via Control.ContextMenuStrip) and the two Fonts we
        ' allocated for the tree and the inline search box.
        Try
            _treeMenu?.Dispose()
        Catch
        End Try
        Try
            _treeFont?.Dispose()
        Catch
        End Try
        Try
            _searchFont?.Dispose()
        Catch
        End Try
    End Sub

    Private Sub DisposeCurrent()
        Try
            _pending?.Cancel()
            _pending?.Dispose()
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
        _bamlResolver = Nothing
    End Sub

    Private Enum NodeKind
        Assembly
        [Namespace]
        Type
        Field
        [Property]
        [Event]
        Method
    End Enum

    Private NotInheritable Class NodePayload
        Public ReadOnly Kind As NodeKind
        ' For Type nodes: the type to decompile.
        ' For member nodes: the containing type (used only for the
        ' status-bar display; decompilation itself goes through
        ' MemberToken so there's no name-based lookup).
        Public ReadOnly TypeName As FullTypeName
        ' For member nodes: the SRM metadata handle of the member
        ' itself.  IsNil for Type / Namespace / Assembly nodes.
        Public ReadOnly MemberToken As EntityHandle
        Public Sub New(k As NodeKind, name As FullTypeName, Optional memberToken As EntityHandle = Nothing)
            Kind = k
            TypeName = name
            Me.MemberToken = memberToken
        End Sub
    End Class

    ' Off-thread tree DTOs — plain data that BuildTreeDto can produce
    ' from any thread and ApplyTreeDto turns into real TreeNodes on
    ' the UI thread.  Kept minimal so the crossings are cheap.

    Private NotInheritable Class TreeDto
        Public Property AssemblyLabel As String
        Public Property Namespaces As List(Of NsDto)
    End Class

    Private NotInheritable Class NsDto
        Public Property Name As String
        Public Property Types As List(Of TypeDto)
    End Class

    Private NotInheritable Class TypeDto
        Public Property Label As String
        Public Property FullName As FullTypeName
        ' Fields + properties + events (in that order).  Rendered first
        ' under the type node — matches ILSpy's layout.
        Public Property Members As List(Of MemberDto)
        ' Nested types — rendered BETWEEN non-method members and methods,
        ' matching ILSpy (nested type `DecryptResult` appears above
        ' Es3Crypto's own methods in that tree).
        Public Property Nested As List(Of TypeDto)
        ' Methods, including constructors.  Rendered last.
        Public Property Methods As List(Of MemberDto)
    End Class

    ' Field / Property / Event / Method entries hung under their containing
    ' TypeDto.  Label is the tree display text (ILSpy format:
    ' "name : TypeName" for fields/props/events, "Name(ArgTypes) : Return"
    ' for methods).  Token is the SRM metadata handle, handed straight to
    ' the decompiler/disassembler so a click renders just that member
    ' instead of the whole containing type.
    Private NotInheritable Class MemberDto
        Public Property Kind As NodeKind
        Public Property Label As String
        Public Property Token As EntityHandle
    End Class

    Private NotInheritable Class LoadResult
        Public Property PEFile As PEFile
        Public Property Decompiler As CSharpDecompiler
        Public Property Dto As TreeDto
        Public Property [Error] As Exception
    End Class

End Class
