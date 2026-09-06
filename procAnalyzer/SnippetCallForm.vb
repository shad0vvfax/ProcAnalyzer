
Imports System.Threading
Imports System.Threading.Tasks
Imports System.ComponentModel
Imports ScintillaNET

Public Class SnippetCallForm

    ' TextBoxOutput stays owned by the Designer (Scintilla isn't
    ' toolbox-registered so the designer would balk).  On Load we
    ' hot-swap it for a Scintilla log view at the same bounds and
    ' route DebugLog / CopyLogToClipboard through _output instead.
    Private _output As Scintilla

    ' Cached fonts shared across every dynamically-built control in this
    ' form.  Each `New Drawing.Font(...)` allocates a GDI handle that
    ' WinForms does not auto-dispose when the control assigning it goes
    ' away, so repeatedly opening the form (or the Flag Ref dialog) leaked
    ' handles.  These are created once per form instance and disposed
    ' together in Dispose(disposing:=True).
    Private Shared ReadOnly _fntSegoe9 As New Drawing.Font("Segoe UI", 9.0F)
    Private Shared ReadOnly _fntConsolas9 As New Drawing.Font("Consolas", 9.0F)
    Private Shared ReadOnly _fntCourier9 As New Drawing.Font("Courier New", 9.0F)

    ' ── Properties set by caller ──────────────────────────────────────────────
    <DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)>
    Public Property ProcessId As Integer
    <DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)>
    Public Property DllName As String
    <DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)>
    Public Property FunctionName As String

    ' True when the DllName above refers to a manually-mapped DLL (no PEB.Ldr
    ' entry, no import lib).  Only affects TEMPLATE GENERATION: the emitted
    ' Run() body calls SnippetResolveManualExport(DllName, FunctionName) to
    ' locate the export at runtime by walking process memory, instead of the
    ' linker-resolved direct call the loader-tracked path uses.  Once the
    ' snippet source exists (generated OR hand-written OR loaded from disk),
    ' this flag has no further effect — the source alone drives behavior.
    <DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)>
    Public Property IsManualMapped As Boolean

    ' Optional. When provided (symbol resolve succeeded), Form3 builds a
    ' dynamic input row per parameter instead of using the generic struct tab.
    <DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)>
    Public Property ResolvedParameters As List(Of SymbolResolver.ResolvedParameter)

    ' Optional full signature string for display (e.g. "BOOL __stdcall MessageBoxW(...)").
    <DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)>
    Public Property ResolvedSignature As String

    Private Class FlagItem
        Public Property Name As String
        Public Property Value As Long

        Public Overrides Function ToString() As String
            Return Name
        End Function
    End Class

    Private Class FlagGroupItem
        Public Property Text As String
        Public Property Group As WinApiFlags.FlagGroup

        Public Overrides Function ToString() As String
            Return Text
        End Function
    End Class

    ' ── Internal state ────────────────────────────────────────────────────────
    ' ── Call history record ───────────────────────────────────────────────────
    Private Class CallRecord
        Public Property Timestamp As DateTime = DateTime.Now
        Public Property FunctionLabel As String = ""
        Public Property FormattedReturn As String = ""
        Public Property Succeeded As Boolean
        ' The entire snippet source is what gets replayed/saved/loaded —
        ' there's no fixed set of named fields to snapshot.
        Public Property SnippetSource As String = ""
        ' Source extension the editor was populated from — drives the temp
        ' file's extension in CallWithSnippetAsync so cl.exe picks C vs C++
        ' language mode from it.  Defaults to ".cpp" because the generated
        ' template targets C++.
        Public Property SourceExtension As String = ".cpp"
        Public Overrides Function ToString() As String
            Return $"[{Timestamp:HH:mm:ss}]  {FunctionLabel}  →  {FormattedReturn}"
        End Function
    End Class

    Private _snippetEditor As Scintilla   ' the Snippet tab's C-source editor — created in BuildSnippetTab()
    ' Tracks whether the editor currently holds C or C++ source, so
    ' CallWithSnippetAsync can name the temp file with the right extension
    ' (cl.exe picks language mode from it: .c → C, .cpp/.cc/.cxx → C++).
    ' Set from the loaded/saved filename; reset to ".cpp" when the template
    ' is (re)generated, since the template targets C++.
    Private _snippetSourceExt As String = ".cpp"
    ' Identity of the snippet currently in the editor, used for the call log
    ' and history label.  A loaded snippet may call something entirely
    ' different from the module-list row the form was opened on (e.g.
    ' direct_syscall.cpp actually calls NtOpenProcess), so DllName/FunctionName
    ' alone would be a lie in history.  Filled from the loaded/saved file's
    ' basename when the snippet comes from disk, from Dll!Function (template)
    ' when the built-in template is (re)generated.
    Private _snippetSourceLabel As String = ""
    ' Whether the user has typed into the editor since the last programmatic
    ' fill.  If false, an async resolve (or any other event that wants to
    ' refresh the pre-filled template) may replace the editor's contents
    ' without asking.  If true, we leave the user's edits alone.
    Private _editorDirty As Boolean = False
    ' True when the form was opened on a specific API (from the module list
    ' or syscall viewer); false when opened as a generic snippet runner
    ' (from the process grid) with no target function.  Drives window title,
    ' save-dialog default, hex-form title, and initial template choice.
    Private _hasTargetFunction As Boolean = False
    Private _callHistory As New List(Of CallRecord)()
    Private _callInProgress As Boolean = False
    Private _listHistory As ListBox

    ' =========================================================================
    ' Snippet save / load
    ' =========================================================================
    ' Persists whatever C source is currently in the editor as a plain .c
    ' file, so it's also directly usable outside this tool (hand it to
    ' tcc.exe yourself, diff it, put it in source control next to the real
    ' target you're reversing, etc).

    ' Maps a filename's extension to one cl.exe understands as C or C++.
    ' Anything unrecognized (blank, ".txt", weird casing) falls back to ".cpp"
    ' so we don't accidentally hand cl.exe a name it treats as an object file
    ' or refuses outright.
    Private Shared Function NormalizeSnippetExt(fileName As String) As String
        Dim ext = IO.Path.GetExtension(If(fileName, "")).ToLowerInvariant()
        Select Case ext
            Case ".c", ".cpp", ".cxx", ".cc"
                Return ext
            Case Else
                Return ".cpp"
        End Select
    End Function

    Private Sub SaveParamSet()
        If _snippetEditor Is Nothing Then Return
        Dim defaultBase As String = If(_hasTargetFunction, FunctionName, "snippet")
        Dim sfd As New SaveFileDialog() With {
            .Filter = "Cpp source|*.cpp|C source|*.c|All files|*.*",
            .InitialDirectory = System.IO.Path.GetDirectoryName(Application.ExecutablePath) & "\Includes\snippets",
            .FileName = defaultBase & _snippetSourceExt,
            .OverwritePrompt = True,
            .AddExtension = True
        }
        If sfd.ShowDialog(Me) <> DialogResult.OK Then Return
        Try
            IO.File.WriteAllText(sfd.FileName, _snippetEditor.Text, System.Text.Encoding.UTF8)
            _snippetSourceExt = NormalizeSnippetExt(sfd.FileName)
            _snippetSourceLabel = IO.Path.GetFileName(sfd.FileName)
            UpdateFormTitle()
            DebugLog($"Snippet saved to {sfd.FileName}")
        Catch ex As Exception
            DebugLog($"ERROR: Failed to save snippet to '{sfd.FileName}': {ex.Message}")
        End Try
    End Sub

    Private Sub LoadParamSet()
        If _snippetEditor Is Nothing Then Return
        Dim ofd As New OpenFileDialog() With {
            .Filter = "Cpp source|*.cpp|C source|*.c|All files|*.*",
            .InitialDirectory = System.IO.Path.GetDirectoryName(Application.ExecutablePath) & "\Includes\snippets"
        }
        If ofd.ShowDialog(Me) <> DialogResult.OK Then Return
        Try
            Dim raw = IO.File.ReadAllText(ofd.FileName)
            SetEditorTextProgrammatically(raw.Replace(vbCrLf, vbLf).Replace(vbLf, vbCrLf))
            _snippetSourceExt = NormalizeSnippetExt(ofd.FileName)
            _snippetSourceLabel = IO.Path.GetFileName(ofd.FileName)
            UpdateFormTitle()
            DebugLog($"Snippet loaded from {ofd.FileName}")
        Catch ex As Exception
            DebugLog($"ERROR: Failed to load snippet from '{ofd.FileName}': {ex.Message}")
        End Try
    End Sub


    ' =========================================================================
    ' Call history helpers
    ' =========================================================================

    Private Sub AddToHistory(rec As CallRecord)
        _callHistory.Insert(0, rec)
        If _callHistory.Count > 100 Then _callHistory.RemoveAt(100)
        RefreshHistoryList()
    End Sub

    Private Sub RefreshHistoryList()
        If _listHistory Is Nothing OrElse _listHistory.IsDisposed Then Return
        _listHistory.BeginUpdate()
        _listHistory.Items.Clear()
        For Each rec In _callHistory : _listHistory.Items.Add(rec) : Next
        _listHistory.EndUpdate()
    End Sub

    Private Sub ReplayCall(rec As CallRecord)
        SetEditorTextProgrammatically(rec.SnippetSource)
        _snippetSourceExt = NormalizeSnippetExt(rec.SourceExtension)
        If Not String.IsNullOrEmpty(rec.FunctionLabel) Then _snippetSourceLabel = rec.FunctionLabel
        UpdateFormTitle()
        TabControlArgs.SelectedTab = TabPageResolved
        DebugLog($"[Replay] Loaded call from {rec.Timestamp:HH:mm:ss}")
    End Sub

    Private Sub CopyLogToClipboard()
        Dim src As Control = If(CType(_output, Control), CType(TextBoxOutput, Control))
        If src IsNot Nothing AndAlso src.Text.Length > 0 Then
            Clipboard.SetText(src.Text)
            DebugLog("[Log copied to clipboard]")
        End If
    End Sub

    ' ResolveTypedefFull, GetNativeFieldLayout moved to InjectDLL.

    ' ── DebugLog ──────────────────────────────────────────────────────────────
    Private Sub DebugLog(msg As String)
        Try
            If InvokeRequired Then
                Invoke(Sub() DebugLog(msg))
                Return
            End If

            If _output IsNot Nothing Then
                CodeEditor.AppendLog(_output, msg & vbCrLf)
            ElseIf TextBoxOutput IsNot Nothing Then
                ' Called before the Load-time swap (e.g. PreloadSnippet
                ' racing DebugLog).  Fall back to the designer control.
                TextBoxOutput.AppendText(msg & vbCrLf)
            End If

        Catch ex As Exception
            Debug.WriteLine($"DebugLog error: {ex.Message}")
        End Try
    End Sub

    ' Hide the designer's TextBoxOutput and drop a Scintilla into the
    ' same slot on the form.  Preserves bounds/anchor so window resize
    ' keeps behaving as it did with the TextBox.
    Private Sub SwapOutputForScintilla()
        If _output IsNot Nothing OrElse TextBoxOutput Is Nothing Then Return

        _output = CodeEditor.CreateLogView()
        _output.Dock = DockStyle.None
        _output.Location = TextBoxOutput.Location
        _output.Size = TextBoxOutput.Size
        _output.Anchor = TextBoxOutput.Anchor
        _output.TabIndex = TextBoxOutput.TabIndex
        _output.Name = "OutputLog"

        Dim host = TextBoxOutput.Parent
        If host Is Nothing Then Return
        host.Controls.Add(_output)
        host.Controls.Remove(TextBoxOutput)

        ' Copy over anything DebugLog / PreloadSnippet wrote before the
        ' swap ran (rare — DebugLog's fallback path only kicks in when
        ' invoked between InitializeComponent and Form3_Load).
        If TextBoxOutput.TextLength > 0 Then
            CodeEditor.AppendLog(_output, TextBoxOutput.Text)
        End If
        TextBoxOutput.Dispose()
    End Sub

    ' ── Public entry points for callers ───────────────────────────────────────

    ' Called by DisplayForm when an async parameter resolve finishes after
    ' the form is already open.  If the user hasn't touched the editor
    ' (_editorDirty = False) and we opened on a specific target function, we
    ' regenerate the template from the newly resolved signature.  Otherwise
    ' we just update the cached signature/params for future regenerate clicks
    ' and log a note so the user knows the info arrived.
    '
    ' errorMessage is non-empty when the resolve failed — surfaced in the
    ' form's own log so the user sees it in the right place instead of
    ' scrolling the main app log.
    Public Sub SetResolvedSignature(sig As String,
                                     params As List(Of SymbolResolver.ResolvedParameter),
                                     Optional errorMessage As String = Nothing)
        If Me.InvokeRequired Then
            Me.BeginInvoke(Sub() SetResolvedSignature(sig, params, errorMessage))
            Return
        End If

        If Not String.IsNullOrEmpty(errorMessage) Then
            DebugLog($"[Resolve] Failed: {errorMessage}")
            Return
        End If

        ResolvedSignature = sig
        ResolvedParameters = params

        Dim paramCount = If(params IsNot Nothing, params.Count, 0)
        If _hasTargetFunction AndAlso Not _editorDirty AndAlso _snippetEditor IsNot Nothing Then
            SetEditorTextProgrammatically(
                SnippetTemplateBuilder.BuildTemplate(DllName, FunctionName, params, sig,
                                                     isManualMapped:=IsManualMapped))
            _snippetSourceExt = ".cpp"
            _snippetSourceLabel = $"{DllName}!{FunctionName} (template)"
            UpdateFormTitle()
            DebugLog($"[Resolve] Signature arrived — template refreshed ({paramCount} parameter(s)).")
        Else
            DebugLog($"[Resolve] Signature arrived ({paramCount} parameter(s)) — editor left untouched (user edits present).")
        End If
    End Sub

    ' Called by callers that want to seed the editor with a specific starting
    ' snippet — syscall viewer preloading direct_syscall.cpp with the row's
    ' SSN substituted in, MainAppForm preloading the generic sample, etc.
    ' Overwrites the current editor contents unconditionally; the caller is
    ' expected to make that decision (usually right after New()).
    Public Sub PreloadSnippet(source As String, label As String, ext As String)
        If Me.InvokeRequired Then
            Me.BeginInvoke(Sub() PreloadSnippet(source, label, ext))
            Return
        End If
        If _snippetEditor Is Nothing Then
            ' Form_Load hasn't run yet — stash a one-shot so BuildSnippetTab
            ' picks it up.  In practice callers call this after Show(), so
            ' the editor exists; the guard keeps a rare race from crashing.
            _pendingPreload = (source, label, ext)
            Return
        End If
        ' WinForms multiline TextBox only renders CRLF as a line break — bare
        ' LF collapses into one line, which is what happens when a caller reads
        ' a .cpp saved with Unix endings.  Normalize here so every caller
        ' (LoadParamSet already did this itself, but syscall viewer / main
        ' app just hand us the raw file text) gets the right rendering.
        Dim normalized As String = If(source, "").Replace(vbCrLf, vbLf).Replace(vbLf, vbCrLf)
        SetEditorTextProgrammatically(normalized)
        _snippetSourceExt = NormalizeSnippetExt(ext)
        _snippetSourceLabel = If(label, "")
        UpdateFormTitle()
        DebugLog($"[Snippet] Preloaded: {_snippetSourceLabel}")
    End Sub

    ' One-shot buffer for PreloadSnippet calls that land before the form
    ' is fully loaded.  Nothing when unused.
    Private _pendingPreload As (Source As String, Label As String, Ext As String)? = Nothing

    ' ── Form load ─────────────────────────────────────────────────────────────
    Private Sub Form3_Load(sender As Object, e As EventArgs) Handles MyBase.Load
        ' Hot-swap the designer's TextBoxOutput for a Scintilla log
        ' view *before* the first DebugLog call in this handler.
        SwapOutputForScintilla()

        ' A caller may open the form with either (Dll, Function) — the module
        ' list / syscall viewer path — or with neither, meaning "generic
        ' snippet runner for this PID" from MainAppForm.  We branch the title,
        ' banner, and template default off that.
        _hasTargetFunction = Not String.IsNullOrEmpty(FunctionName)
        UpdateFormTitle()

        DebugLog($"  PID      : {ProcessId}")
        If _hasTargetFunction Then
            If ResolvedParameters IsNot Nothing AndAlso ResolvedParameters.Count > 0 Then
                DebugLog($"  Signature: {If(ResolvedSignature, FunctionName)}")
                DebugLog($"  Params   : {ResolvedParameters.Count} resolved — snippet pre-filled from real types.")
            Else
                DebugLog("  Params   : No resolved parameters — snippet starts blank")
            End If
        Else
            DebugLog("  No target API — the editor is preloaded with a sample snippet; edit or Load a different one, then Call Function.")
        End If
        BuildSnippetTab()
        ' If PreloadSnippet was called before Form_Load could build the
        ' editor, apply that stashed preload now.
        If _pendingPreload.HasValue Then
            Dim p = _pendingPreload.Value
            _pendingPreload = Nothing
            PreloadSnippet(p.Source, p.Label, p.Ext)
        End If
        TabControlArgs.SelectedTab = TabPageResolved

        DebugLog("")
        UpdateModeHint()

        ' Detect target bitness — used by CallWithSnippetAsync / CompileAndRun.
        Try
            If XExeAndXDll.IsRemoteProcess32Bit(ProcessId) Then
                DebugLog("  ℹ Target is a 32-bit (WOW64) process — snippets will be compiled for x86.")
            Else
                DebugLog("  ℹ Target is a 64-bit process — snippets will be compiled for x64.")
            End If
        Catch ex As Exception
            DebugLog($"  WARNING: Could not determine target bitness: {ex.Message}")
        End Try

        ' Call History tab
        Dim tabHist As New TabPage("Call History")
        _listHistory = New ListBox() With {
            .Dock = DockStyle.Fill,
            .Font = _fntConsolas9,
            .BackColor = SystemColors.Window,
            .ForeColor = SystemColors.WindowText,
            .BorderStyle = System.Windows.Forms.BorderStyle.None
        }
        Dim pnlBtns As New Panel() With {.Dock = DockStyle.Bottom, .Height = 36}
        Dim btnReplay As New Button() With {.Text = "↺ Replay", .Location = New Drawing.Point(4, 4), .Width = 80}
        Dim btnClrHst As New Button() With {.Text = "Clear", .Location = New Drawing.Point(88, 4), .Width = 60}
        AddHandler btnReplay.Click, Sub(s, e2)
                                        If _listHistory.SelectedItem IsNot Nothing Then
                                            ReplayCall(DirectCast(_listHistory.SelectedItem, CallRecord))
                                        End If
                                    End Sub
        AddHandler btnClrHst.Click, Sub(s, e2)
                                        _callHistory.Clear() : RefreshHistoryList()
                                    End Sub
        pnlBtns.Controls.AddRange({btnReplay, btnClrHst})
        tabHist.Controls.AddRange({_listHistory, pnlBtns})
        TabControlArgs.TabPages.Add(tabHist)
        RefreshHistoryList()
    End Sub

    ' =========================================================================
    ' Dynamic tab builder
    ' =========================================================================

    ' Populates PanelResolvedParams with a single C-source editor pre-filled
    ' by SnippetTemplateBuilder from ResolvedParameters, plus a toolbar to
    ' regenerate it.
    Private Sub BuildSnippetTab()
        PanelResolvedParams.Controls.Clear()
        PanelResolvedParams.AutoScroll = False   ' the TextBox handles its own scrolling

        ' ForeColor override is deliberate — PanelResolvedParams.ForeColor is
        ' Color.White (set in the Designer for the dark-editor look), which
        ' otherwise propagates through this toolbar into child Buttons whose
        ' text then renders white on their light Windows-styled face and
        ' disappears entirely.
        Dim toolbar As New Panel() With {
            .Dock = DockStyle.Top, .Height = 40,
            .BackColor = SystemColors.Control,
            .ForeColor = SystemColors.ControlText
        }

        ' Button font is set explicitly so it doesn't inherit the form's
        ' oversized default (which caused the fuzzy/clipped look on the
        ' previous dark-toolbar rendering).
        Dim btnRegen As New Button() With {
            .Text = "↺ Regenerate from resolved types",
            .Location = New Drawing.Point(4, 4),
            .Size = New Drawing.Size(220, 32),
            .Font = _fntSegoe9,
            .ForeColor = SystemColors.ControlText,
            .UseVisualStyleBackColor = True
        }
        AddHandler btnRegen.Click, Sub(s, e)
                                       If _snippetEditor IsNot Nothing AndAlso _hasTargetFunction Then
                                           SetEditorTextProgrammatically(
                                               SnippetTemplateBuilder.BuildTemplate(
                                                   DllName, FunctionName, ResolvedParameters, ResolvedSignature,
                                                   isManualMapped:=IsManualMapped))
                                           _snippetSourceExt = ".cpp"
                                           _snippetSourceLabel = $"{DllName}!{FunctionName} (template)"
                                           UpdateFormTitle()
                                           DebugLog("[Snippet] Regenerated from resolved parameter types — any manual edits were discarded.")
                                       End If
                                   End Sub
        btnRegen.Enabled = _hasTargetFunction

        Dim lblHint As New Label() With {
            .Text = "Edit the values below, then Call Function. The compiler validates structure and layout for you.",
            .AutoSize = True,
            .Location = New Drawing.Point(232, 12),
            .Font = _fntSegoe9,
            .ForeColor = SystemColors.ControlText
        }

        toolbar.Controls.Add(btnRegen)
        toolbar.Controls.Add(lblHint)

        ' Initial editor text: the resolved-types template if we know a target
        ' function, otherwise leave it empty here.  Generic-runner callers
        ' (MainAppForm) and syscall-viewer callers push their own starting
        ' snippet via PreloadSnippet() after the form is shown.
        Dim initialText As String = If(_hasTargetFunction,
            SnippetTemplateBuilder.BuildTemplate(DllName, FunctionName, ResolvedParameters, ResolvedSignature,
                                                 isManualMapped:=IsManualMapped),
            "")

        _snippetEditor = CodeEditor.Create(editable:=True)
        CodeEditor.SetText(_snippetEditor, initialText)
        ' Track user edits so async paths (SetResolvedSignature) and the
        ' Regenerate button know whether they'd clobber real work.
        AddHandler _snippetEditor.TextChanged, AddressOf OnSnippetEditorTextChanged
        _editorDirty = False

        ' Fill-docked control added first, Top-docked toolbar added second —
        ' the toolbar claims its 40px from the top first (later Z-order docks
        ' first), leaving the rest of the panel for the editor.
        PanelResolvedParams.Controls.Add(_snippetEditor)
        PanelResolvedParams.Controls.Add(toolbar)

        If _hasTargetFunction Then
            _snippetSourceLabel = $"{DllName}!{FunctionName} (template)"
            UpdateFormTitle()
            Dim paramCount = If(ResolvedParameters IsNot Nothing, ResolvedParameters.Count, 0)
            DebugLog($"[Snippet] Template generated for {DllName}!{FunctionName} ({paramCount} parameter(s)).")
        End If
    End Sub

    ' Replaces the editor's contents without tripping the dirty flag.  Any
    ' code path that programmatically fills the editor (template regen,
    ' async resolve, PreloadSnippet, load-from-disk, replay) should route
    ' through this rather than assigning .Text directly.
    Private Sub SetEditorTextProgrammatically(newText As String)
        If _snippetEditor Is Nothing Then Return
        RemoveHandler _snippetEditor.TextChanged, AddressOf OnSnippetEditorTextChanged
        Try
            CodeEditor.SetText(_snippetEditor, newText)
        Finally
            AddHandler _snippetEditor.TextChanged, AddressOf OnSnippetEditorTextChanged
        End Try
        _editorDirty = False
    End Sub

    Private Sub OnSnippetEditorTextChanged(sender As Object, e As EventArgs)
        _editorDirty = True
    End Sub

    ' Recomputes the window title from the current snippet identity.  Called
    ' from Form3_Load and from every path that changes what's in the editor
    ' (load, save-as, preload, replay, template regenerate) so the title
    ' doesn't lie about what's actually loaded.
    Private Sub UpdateFormTitle()
        Dim label As String = _snippetSourceLabel
        If String.IsNullOrEmpty(label) Then
            Me.Text = If(_hasTargetFunction,
                         $"Snippet Call Form — {FunctionName}",
                         $"Snippet Call Form — PID {ProcessId}")
        Else
            Me.Text = $"Snippet Call Form — {label}"
        End If
    End Sub

    ' =========================================================================
    ' Tab hint
    ' =========================================================================
    Private Sub TabControlArgs_SelectedIndexChanged(sender As Object, e As EventArgs) Handles TabControlArgs.SelectedIndexChanged
        UpdateModeHint()
    End Sub

    Private Sub UpdateModeHint()
        If TabControlArgs.SelectedTab Is TabPageResolved Then
            LabelModeHint.Text = "Edit the C source directly, then Call Function — it's compiled with cl.exe (MSVC) and " &
                "injected as a DLL. Fields pre-filled with TODO need a real value before calling."
        End If
    End Sub

    ' =========================================================================
    ' Call dispatcher
    ' =========================================================================
    Private Async Sub ButtonCall_Click(sender As Object, e As EventArgs) Handles ButtonCall.Click
        If _callInProgress Then Return
        _callInProgress = True
        ButtonCall.Enabled = False

        DebugLog($"--- Calling {If(String.IsNullOrEmpty(_snippetSourceLabel), FunctionName, _snippetSourceLabel)} ---")
        Me.Cursor = Cursors.WaitCursor
        Try
            If TabControlArgs.SelectedTab Is TabPageResolved Then
                Await CallWithSnippetAsync()
            End If
        Catch ex As OperationCanceledException
            DebugLog("  Call cancelled.")
        Catch ex As Exception
            DebugLog($"ERROR: {ex.GetType.Name}: {ex.Message}")
        Finally
            _callInProgress = False
            ButtonCall.Enabled = True
            Me.Cursor = Cursors.Default
        End Try
    End Sub

    ' =========================================================================
    ' Mode: Snippet — compile with cl.exe (MSVC), inject as a DLL, call Run(void*)
    ' =========================================================================
    Private Async Function CallWithSnippetAsync() As Task
        If _snippetEditor Is Nothing OrElse String.IsNullOrWhiteSpace(_snippetEditor.Text) Then
            DebugLog("No snippet to compile.")
            Return
        End If

        Dim debugAction As Action(Of String) = AddressOf DebugLog

        ' CompileAndRun shells out to a real cl.exe, which needs an actual
        ' file on disk — write the editor's current contents there first.
        ' Extension matters: cl.exe picks C vs C++ language mode from it
        ' (.c → C, .cpp/.cc/.cxx → C++).  _snippetSourceExt tracks whichever
        ' the editor was populated from (loaded file / saved file / template
        ' default of .cpp), so a .cpp snippet actually compiles as C++.
        Dim tempSource As String = IO.Path.Combine(IO.Path.GetTempPath(), $"snippet_{Guid.NewGuid():N}{_snippetSourceExt}")
        Try
            IO.File.WriteAllText(tempSource, _snippetEditor.Text, System.Text.Encoding.UTF8)
        Catch ex As Exception
            DebugLog($"ERROR: Could not write temp snippet source: {ex.Message}")
            Return
        End Try

        Try
            DebugLog($"  Compiling and injecting snippet into PID {ProcessId}...")

            Dim outputBytes As Byte() = Await Task.Run(
                Function() CompileAndRun.CompileInjectAndRun(tempSource, ProcessId, debugAction))

            If outputBytes Is Nothing Then
                DebugLog($"ERROR: {If(String.IsNullOrEmpty(_snippetSourceLabel), FunctionName, _snippetSourceLabel)}: compile, inject, or call did not complete — see log above.")
                Return
            End If

            If outputBytes.All(Function(b) b = 0) Then
                DebugLog($"  Output buffer ({outputBytes.Length} bytes): all zero — nothing written, hex view skipped.")
            Else
                DebugLog($"  Output buffer ({outputBytes.Length} bytes) — opening hex editor…")
                Dim hexForm As New HexEditorForm With {
                    .StartPosition = FormStartPosition.Manual,
                    .Location = New Point(Me.Left + 60, Me.Top - 100)
                }
                hexForm.Show()
                Dim hexTitle As String = If(_hasTargetFunction,
                    $"{DllName}!{FunctionName}() output ({outputBytes.Length} bytes)",
                    $"{If(String.IsNullOrEmpty(_snippetSourceLabel), "snippet", _snippetSourceLabel)} output ({outputBytes.Length} bytes)")
                hexForm.LoadBytes(outputBytes, hexTitle)
            End If

            AddToHistory(New CallRecord() With {
                .FunctionLabel = If(String.IsNullOrEmpty(_snippetSourceLabel), $"{DllName}!{FunctionName}", _snippetSourceLabel),
                .FormattedReturn = $"{outputBytes.Length} byte(s) — see output buffer",
                .Succeeded = True,
                .SnippetSource = _snippetEditor.Text,
                .SourceExtension = _snippetSourceExt
            })
        Finally
            Try
                IO.File.Delete(tempSource)
            Catch
            End Try
        End Try
    End Function

    Private Sub ButtonSaveParams_Click(sender As Object, e As EventArgs) Handles ButtonSaveParams.Click
        SaveParamSet()
    End Sub

    Private Sub ButtonLoadParams_Click(sender As Object, e As EventArgs) Handles ButtonLoadParams.Click
        LoadParamSet()
    End Sub

    Private Sub ButtonCopyLog_Click(sender As Object, e As EventArgs) Handles ButtonCopyLog.Click
        CopyLogToClipboard()
    End Sub

    Private Sub ShowFlagRef()

        ' Composer dialog — starts from 0 and lets the analyst OR bits from
        ' any number of flag groups together to compute a combined mask.
        ' The dialog has no input value; there is no "current field" behind
        ' it, so runningValue simply starts at 0.
        Dim groups = WinApiFlags.GetAllGroups()
        If groups Is Nothing OrElse groups.Length = 0 Then Return

        ' Scale the dialog size from 96-DPI design pixels to the actual device DPI.
        ' Me.DeviceDpi gives the real DPI (e.g. 144 at 150 %).
        Dim dpiScale As Single = Me.DeviceDpi / 96.0!
        Dim dlgW As Integer = CInt(Math.Round(400 * dpiScale))
        Dim dlgH As Integer = CInt(Math.Round(505 * dpiScale))

        Dim dlg As New Form() With {
            .Text = $"Flag Ref.",
            .Size = New Drawing.Size(dlgW, dlgH),
            .MinimumSize = New Drawing.Size(dlgW, dlgH),
            .StartPosition = FormStartPosition.CenterParent,
            .FormBorderStyle = FormBorderStyle.Sizable,
            .MaximizeBox = False,
            .MinimizeBox = False,
            .AutoScaleMode = AutoScaleMode.Dpi,
            .AutoScaleDimensions = New Drawing.SizeF(96.0!, 96.0!)
        }

        ' ── Outer TableLayoutPanel: fills the whole dialog ──────────────────────
        '   Row 0: "Flag Group:" label          (AutoSize)
        '   Row 1: group ComboBox               (AutoSize)
        '   Row 2: "additive" checkbox          (AutoSize)
        '   Row 3: CheckedListBox               (*)  ← takes all spare space
        '   Row 4: preview TextBox              (AutoSize)
        '   Row 5: Close buttons       (AutoSize)
        Dim tbl As New TableLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .ColumnCount = 1,
            .RowCount = 6,
            .Padding = New Padding(8)
        }
        tbl.ColumnStyles.Add(New ColumnStyle(SizeType.Percent, 100.0!))
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))          ' label
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))          ' combo
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))          ' additive checkbox
        tbl.RowStyles.Add(New RowStyle(SizeType.Percent, 100.0!))   ' clb
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))          ' preview
        tbl.RowStyles.Add(New RowStyle(SizeType.AutoSize))          ' buttons
        dlg.Controls.Add(tbl)

        Dim lblGroup As New Label() With {
            .Text = "Flag Group:",
            .AutoSize = True,
            .Margin = New Padding(0, 0, 0, 4)
        }
        tbl.Controls.Add(lblGroup, 0, 0)

        Dim cboGroups As New ComboBox() With {
            .Dock = DockStyle.Fill,
            .DropDownStyle = ComboBoxStyle.DropDownList,
            .Margin = New Padding(0, 0, 0, 6)
        }
        tbl.Controls.Add(cboGroups, 0, 1)

        ' "Additive" mode (default ON) fixes the old documented limitation where
        ' switching groups and applying a second time replaced the first group's
        ' contribution entirely instead of OR'ing with it. With this checked,
        ' bits belonging to a group you've already configured are preserved when
        ' you switch to a different group; with it unchecked, the picker reverts
        ' to the old "whatever is checked in the currently visible group is the
        ' entire result" behaviour.
        Dim chkAdditive As New CheckBox() With {
            .Text = "Combine with other groups (additive)",
            .AutoSize = True,
            .Checked = True,
            .Margin = New Padding(0, 0, 0, 6)
        }
        tbl.Controls.Add(chkAdditive, 0, 2)

        Dim clb As New CheckedListBox() With {
            .Dock = DockStyle.Fill,
            .CheckOnClick = True,
            .Margin = New Padding(0, 0, 0, 6)
        }
        tbl.Controls.Add(clb, 0, 3)

        Dim txtPrev As New TextBox() With {
            .Dock = DockStyle.Fill,
            .ReadOnly = True,
            .Font = _fntCourier9,
            .Margin = New Padding(0, 0, 0, 6)
        }
        tbl.Controls.Add(txtPrev, 0, 4)

        ' Button row — right-aligned per Windows dialog convention
        ' (OK/Copy left of Cancel/Close, both hugging the right edge).
        ' FlowDirection.RightToLeft adds the first child at the right,
        ' each subsequent child to its left; so Close first, Copy second
        ' renders as "[    Copy] [Close]" flush right.
        Dim btnPanel As New FlowLayoutPanel() With {
            .Dock = DockStyle.Fill,
            .FlowDirection = FlowDirection.RightToLeft,
            .AutoSize = True,
            .Margin = New Padding(0),
            .Padding = New Padding(0)
        }
        Dim btnW As Integer = CInt(Math.Round(88 * dpiScale))
        Dim btnH As Integer = CInt(Math.Round(30 * dpiScale))

        ' Two distinct buttons so Escape cancels without side effects.
        ' The previous single "Copy/Close" button was both AcceptButton
        ' target and CancelButton, and Escape returned DialogResult.OK —
        ' which silently pushed the composed mask to the clipboard as if
        ' the analyst had clicked Copy.
        Dim btnCopy As New Button() With {
            .Text = "Copy",
            .Size = New Drawing.Size(btnW, btnH),
            .DialogResult = DialogResult.OK,
            .Margin = New Padding(0, 0, 6, 0)
        }
        Dim btnClose As New Button() With {
            .Text = "Close",
            .Size = New Drawing.Size(btnW, btnH),
            .DialogResult = DialogResult.Cancel,
            .Margin = New Padding(0)
        }
        btnPanel.Controls.Add(btnClose)
        btnPanel.Controls.Add(btnCopy)
        tbl.Controls.Add(btnPanel, 0, 5)

        dlg.AcceptButton = btnCopy
        dlg.CancelButton = btnClose

        ' Populate group dropdown
        For Each g In groups
            cboGroups.Items.Add(New FlagGroupItem With {
            .Text = $"{g.Category} — {g.Name}",
            .Group = g
        })
        Next

        ' ── Additive-mode bookkeeping ─────────────────────────────────────────
        ' runningValue accumulates the combined result across every group the
        ' user has visited in this dialog session — starts at 0 because the
        ' dialog is a from-scratch composer with no input value.
        ' activeGroup tracks which group's bits currently live in the visible
        ' CheckedListBox so they can be folded back into runningValue before
        ' a different group replaces the list.
        Dim runningValue As Long = 0L
        Dim activeGroup As WinApiFlags.FlagGroup = Nothing

        Dim groupMaskOf As Func(Of WinApiFlags.FlagGroup, Long) =
            Function(g As WinApiFlags.FlagGroup) As Long
                Dim m As Long = 0
                If g IsNot Nothing Then
                    For Each f In g.Entries
                        m = m Or f.Value
                    Next
                End If
                Return m
            End Function

        Dim currentGroupCheckedTotal As Func(Of Long) =
            Function() As Long
                Dim t As Long = 0
                For i As Integer = 0 To clb.Items.Count - 1
                    If clb.GetItemChecked(i) Then
                        t = t Or DirectCast(clb.Items(i), FlagItem).Value
                    End If
                Next
                Return t
            End Function

        ' Commits whatever is currently checked in the visible group into
        ' runningValue (replacing only the bits that belong to that group's
        ' own universe), so switching away from it doesn't lose the selection.
        Dim foldActiveGroupIntoRunningValue As Action =
            Sub()
                If Not chkAdditive.Checked OrElse activeGroup Is Nothing Then Return
                Dim mask = groupMaskOf(activeGroup)
                runningValue = (runningValue And Not mask) Or currentGroupCheckedTotal()
            End Sub

        Dim refreshPreview As Action =
        Sub()
            Dim v As Long
            If chkAdditive.Checked Then
                Dim mask = groupMaskOf(activeGroup)
                v = (runningValue And Not mask) Or currentGroupCheckedTotal()
            Else
                v = currentGroupCheckedTotal()
            End If
            txtPrev.Text = $"0x{v:X8}"
        End Sub

        Dim loadGroup As Action(Of WinApiFlags.FlagGroup) =
        Sub(grp As WinApiFlags.FlagGroup)
            foldActiveGroupIntoRunningValue()   ' commit the outgoing group first
            activeGroup = grp
            clb.Items.Clear()
            If grp Is Nothing Then
                refreshPreview()
                Return
            End If

            ' Pre-check against runningValue in additive mode (so previously
            ' configured groups stay reflected as you browse), or against 0
            ' in non-additive mode (no seed value to compare against).
            Dim checkAgainst As Long = If(chkAdditive.Checked, runningValue, 0L)
            For Each f In grp.Entries
                Dim item As New FlagItem With {
                    .Name = f.Label,
                    .Value = f.Value
                }

                Dim isChecked As Boolean =
                    If(f.Value = 0,
                       checkAgainst = 0,
                       (checkAgainst And f.Value) = f.Value)

                clb.Items.Add(item, isChecked)
            Next

            refreshPreview()
        End Sub

        AddHandler cboGroups.SelectedIndexChanged,
        Sub()
            Dim sel = TryCast(cboGroups.SelectedItem, FlagGroupItem)
            loadGroup(If(sel Is Nothing, Nothing, sel.Group))
        End Sub

        AddHandler clb.ItemCheck,
        Sub(s, e2)
            BeginInvoke(Sub() refreshPreview())
        End Sub

        AddHandler chkAdditive.CheckedChanged,
        Sub(s, e2)
            ' Switching the additive toggle re-syncs runningValue so neither
            ' mode is left holding stale state from the other.
            runningValue = 0L
            refreshPreview()
        End Sub

        ' Default selection = first group
        If cboGroups.Items.Count > 0 Then
            cboGroups.SelectedIndex = 0
        End If

        If dlg.ShowDialog(Me) = DialogResult.OK Then
            Clipboard.SetText(txtPrev.Text)
        End If

    End Sub

    Private Sub ButtonFlagsRef_Click(sender As Object, e As EventArgs) Handles ButtonFlagsRef.Click
        ShowFlagRef()
    End Sub
End Class
