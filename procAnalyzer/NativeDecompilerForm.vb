Option Strict Off
Option Infer On

Imports System.Collections.Concurrent
Imports System.Collections.Generic
Imports System.ComponentModel.Design
Imports System.Drawing
Imports System.IO
Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Threading
Imports System.Threading.Tasks

' Reko namespaces collide with a couple of BCL names once imported —
' Reko.Core defines a Reko.Core.IO namespace that shadows System.IO
' when Imports Reko.Core is in scope, and Reko has no ServiceContainer
' of its own (the one the CLI driver uses is
' System.ComponentModel.Design.ServiceContainer).  We deal with the IO
' shadow by fully-qualifying every use of System.IO.Path below and
' aliasing SysPath so the intent is obvious.
Imports SysPath = System.IO.Path

Imports Reko.Core
Imports Reko.Core.Collections
Imports Reko.Core.Configuration
Imports Reko.Core.Loading
Imports Reko.Core.Output
Imports Reko.Core.Scripts
Imports Reko.Core.Services
Imports Reko.Loading
Imports Reko.Services

' Native-code decompiler view — sibling of DecompilerForm.  DecompilerForm
' handles managed .NET assemblies via ICSharpCode.Decompiler; this one
' handles native PE / ELF / Mach-O / raw binaries via Reko.  Kept
' code-only (no Designer file) to match the .NET decompiler and cut down
' on VB Designer round-trips.
'
' Reko has none of the "look up a single type by name" ergonomics the
' managed decompiler has — its pipeline is a whole-program lift from
' bytes → decompiled C, emitted through an IDecompiledFileService that
' writes per-program .c/.h files.  So this first cut runs the full
' pipeline once, captures every emitted file into memory via a custom
' service, concatenates them into a single labelled dump, and shows the
' result.  A future revision can lazily decompile per-procedure the way
' DecompilerForm does per-type, but the Reko API is not set up for that
' path — you'd have to reach past WriteDecompilerProducts into
' StructureProgram's per-procedure ProcedureFormatter directly.
Public Class NativeDecompilerForm
    Inherits Form

    Private ReadOnly _txt As ScintillaNET.Scintilla
    Private ReadOnly _tree As TreeView
    Private ReadOnly _split As SplitContainer
    Private ReadOnly _tsOpen As ToolStripButton
    Private ReadOnly _tsSave As ToolStripButton
    Private ReadOnly _tsCancel As ToolStripButton
    Private ReadOnly _tsStatus As ToolStripStatusLabel
    Private ReadOnly _statusBar As StatusStrip

    Private ReadOnly _searchPanel As Panel
    Private ReadOnly _searchBox As TextBox
    Private ReadOnly _searchNext As Button
    Private ReadOnly _searchPrev As Button
    Private ReadOnly _searchClose As Button
    Private ReadOnly _searchStatus As Label

    Private _asmPath As String = ""
    Private _pending As CancellationTokenSource

    ' Parsed decompiled content, populated after the pipeline succeeds.
    ' Kept as a field so tree-node selection can pull cached per-procedure
    ' text without re-running any Reko phase.  Nothing here needs an
    ' object graph deeper than string buckets — the "expensive" state
    ' (Program, Project, decompiler) is dropped as soon as
    ' DoDecompile returns, since we do all per-procedure display off the
    ' already-emitted whole-module output rather than re-formatting.
    Private _content As ProgramContent

    ' Scintilla is a virtualised control — displaying multi-MB text is
    ' fine, no WM_SETTEXT freeze, no WM_HSCROLL hack, no per-pane
    ' display cap.  If the whole-module output ever grows *truly*
    ' pathological (hundreds of MB) we'd want a cap, but at that point
    ' the earlier phases of the Reko pipeline have already blown out.
    Private Const WholeDisplayCap As Integer = 64 * 1024 * 1024

    Public Sub New()
        Me.Text = "Native Decompiler (Reko)"
        Me.Size = New Size(1200, 780)
        Me.MinimumSize = New Size(700, 400)

        Dim ts As New ToolStrip() With {.GripStyle = ToolStripGripStyle.Hidden}
        _tsOpen = New ToolStripButton("Open Binary")
        _tsSave = New ToolStripButton("Save Output") With {.Enabled = False}
        _tsCancel = New ToolStripButton("Cancel") With {.Enabled = False}
        ts.Items.AddRange(New ToolStripItem() {
            _tsOpen,
            New ToolStripSeparator(),
            _tsSave,
            _tsCancel
        })
        Me.Controls.Add(ts)

        _tsStatus = New ToolStripStatusLabel("(no binary loaded)") With {
            .Spring = True,
            .TextAlign = ContentAlignment.MiddleLeft,
            .AutoToolTip = True
        }
        _statusBar = New StatusStrip() With {.SizingGrip = False}
        _statusBar.Items.Add(_tsStatus)
        Me.Controls.Add(_statusBar)

        _searchPanel = New Panel() With {
            .Dock = DockStyle.Bottom,
            .Height = 30,
            .BackColor = SystemColors.ControlLight,
            .Visible = False
        }
        Dim lbl As New Label() With {.Text = "Find:", .AutoSize = True, .Location = New Point(6, 8)}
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
            .Text = "X",
            .Width = 26,
            .Anchor = AnchorStyles.Top Or AnchorStyles.Right
        }
        _searchClose.Location = New Point(_searchPanel.ClientSize.Width - 30, 3)
        _searchPanel.Controls.AddRange(New Control() {lbl, _searchBox, _searchNext, _searchPrev, _searchStatus, _searchClose})
        AddHandler _searchNext.Click, Sub(s, e) FindInPane(True)
        AddHandler _searchPrev.Click, Sub(s, e) FindInPane(False)
        AddHandler _searchClose.Click, Sub(s, e) HideSearchBar()
        AddHandler _searchBox.KeyDown, AddressOf OnSearchKeyDown

        ' SplitContainer with tree of procedures on the left, code pane
        ' on the right.  FixedPanel=Panel1 keeps the tree at its chosen
        ' width as the window resizes so new horizontal space goes to
        ' the code pane rather than the tree — matches DecompilerForm's
        ' behaviour and is what users of ILSpy-style tools expect.
        _split = New SplitContainer() With {
            .Dock = DockStyle.Fill,
            .Orientation = Orientation.Vertical,
            .FixedPanel = FixedPanel.Panel1,
            .Panel1MinSize = 180
        }
        Me.Controls.Add(_split)
        _split.BringToFront()

        _tree = New TreeView() With {
            .Dock = DockStyle.Fill,
            .HideSelection = False,
            .Font = New Font("Segoe UI", 9.0!),
            .FullRowSelect = True,
            .ShowNodeToolTips = True
        }
        _split.Panel1.Controls.Add(_tree)
        AddHandler _tree.AfterSelect, AddressOf OnTreeSelect

        _txt = CodeEditor.Create()
        _split.Panel2.Controls.Add(_txt)
        _split.Panel2.Controls.Add(_searchPanel)
        _txt.BringToFront()
        _searchPanel.BringToFront()

        AddHandler _tsOpen.Click, AddressOf OnOpenClick
        AddHandler _tsSave.Click, AddressOf OnSaveClick
        AddHandler _tsCancel.Click, AddressOf OnCancelClick

        Me.KeyPreview = True
    End Sub

    ' SplitterDistance is clamped against the container's design-time
    ' width until layout happens; set it in OnLoad so the tree gets its
    ' real width on the actual form, not the 150-pixel construction-time
    ' default.  ~33% of client width fits full-width procedure labels
    ' like "0x0000000140003000  fn0000000140003000" without truncation;
    ' the previous 24% was clipping the tail of every fn-name.
    Protected Overrides Sub OnLoad(e As EventArgs)
        MyBase.OnLoad(e)
        Try
            _split.SplitterDistance = CInt(Math.Max(320, _split.Width * 0.33))
        Catch
        End Try
    End Sub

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

    ' Public entry point — mirrors DecompilerForm.LoadAssembly so callers
    ' (module context menu, batch scan, etc.) can hand us a path.
    Public Sub LoadBinary(path As String)
        If String.IsNullOrWhiteSpace(path) OrElse Not File.Exists(path) Then
            MessageBox.Show(Me, $"File not found:{Environment.NewLine}{path}", "Native Decompiler",
                            MessageBoxButtons.OK, MessageBoxIcon.Warning)
            Return
        End If

        _pending?.Cancel()
        _asmPath = path
        Me.Text = $"Native Decompiler (Reko) — {SysPath.GetFileName(path)}"
        _tsStatus.Text = $"Loading {SysPath.GetFileName(path)}..."
        SetPaneText("")
        _tree.Nodes.Clear()
        _content = Nothing
        _tsSave.Enabled = False
        _tsCancel.Enabled = True

        Dim cts As New CancellationTokenSource()
        _pending = cts
        Dim token = cts.Token

        ' Marshal every progress line onto the UI thread and drop it in
        ' the status bar.  BeginInvoke rather than Invoke so the pipeline
        ' thread never blocks on the message pump — Reko fires status
        ' updates from tight per-procedure loops and a synchronous hop
        ' per event would meaningfully drag the whole run.
        Dim progress As Action(Of String) =
            Sub(msg)
                If Me.IsDisposed OrElse Not Me.IsHandleCreated Then Return
                Try
                    Me.BeginInvoke(Sub()
                                       If Not Me.IsDisposed Then _tsStatus.Text = msg
                                   End Sub)
                Catch
                End Try
            End Sub

        AppUtils.Log($"NativeDecompiler: starting decompile of {SysPath.GetFileName(path)}" &
                     " on a default-stack worker thread.  If the app dies mid-call, Reko" &
                     " recursed past its stack budget faster than its own early-warning" &
                     " check could trip; only process isolation cures that.")

        ' Counterintuitive but empirically necessary: run Reko on the
        ' *default* stack size, not an enlarged one.
        '
        ' Reko's SSA transform calls RuntimeHelpers.EnsureSufficientExecutionStack
        ' (or trips a similar early warning) inside its deep recursion.
        ' That call throws a *catchable* InsufficientExecutionStackException
        ' when the runtime decides the remaining stack is getting low —
        ' Reko's own outer try/catch converts that to "skip this procedure"
        ' and the pipeline survives.  With the huge 32 MB stack we were
        ' handing it, that early-warning threshold never triggered
        ' until the recursion was already at the edge of the *real*
        ' uncatchable StackOverflowException — turning a survivable
        ' skip into a process-killing crash.  The standalone Reko GUI
        ' runs on a thread-pool-adjacent default stack (~1 MB) and
        ' survives files that killed us; matching that reproduces its
        ' resilience.  We still use RunOnLargeStack for its
        ' TaskCompletionSource-based ContinueWith flow, but pass 0 to
        ' request the runtime default.
        RunOnDedicatedThread(Function() DoDecompile(path, token, progress)).
            ContinueWith(Sub(t)
                             _tsCancel.Enabled = False
                             If token.IsCancellationRequested Then
                                 _tsStatus.Text = "Cancelled"
                                 Return
                             End If
                             Dim r = t.Result
                             If r.Error IsNot Nothing Then
                                 AppUtils.Log($"NativeDecompiler: {r.Error.GetType().Name}: {r.Error.Message}")
                                 _tsStatus.Text = $"Failed: {r.Error.Message}"
                                 SetPaneText($"// Decompilation failed:{Environment.NewLine}" &
                                             $"// {r.Error.GetType().FullName}: {r.Error.Message}{Environment.NewLine}" &
                                             $"//{Environment.NewLine}" &
                                             $"// {r.Error.StackTrace}")
                                 Return
                             End If
                             DisplayResult(r, path)
                         End Sub, TaskScheduler.FromCurrentSynchronizationContext())
    End Sub

    Private Sub OnOpenClick(sender As Object, e As EventArgs)
        Using ofd As New OpenFileDialog()
            ofd.Title = "Open Native Binary"
            ofd.Filter = "Executables (*.exe;*.dll;*.sys;*.so;*.dylib)|*.exe;*.dll;*.sys;*.so;*.dylib|All Files (*.*)|*.*"
            If ofd.ShowDialog(Me) <> DialogResult.OK Then Return
            LoadBinary(ofd.FileName)
        End Using
    End Sub

    Private Sub OnCancelClick(sender As Object, e As EventArgs)
        _pending?.Cancel()
        _tsStatus.Text = "Cancelling..."
    End Sub

    Private Sub OnSaveClick(sender As Object, e As EventArgs)
        If _txt.TextLength = 0 Then Return
        Using sfd As New SaveFileDialog()
            sfd.Filter = "C Source (*.c)|*.c|Text (*.txt)|*.txt|All Files (*.*)|*.*"
            sfd.FileName = SysPath.GetFileNameWithoutExtension(_asmPath) & ".c"
            If sfd.ShowDialog(Me) <> DialogResult.OK Then Return
            Try
                File.WriteAllText(sfd.FileName, _txt.Text)
                AppUtils.Log($"NativeDecompiler: saved {_txt.TextLength:N0} chars to {sfd.FileName}")
            Catch ex As Exception
                MessageBox.Show(Me, $"Save failed:{Environment.NewLine}{ex.Message}",
                                "Native Decompiler", MessageBoxButtons.OK, MessageBoxIcon.Error)
            End Try
        End Using
    End Sub

    Private Sub SetPaneText(text As String)
        CodeEditor.SetText(_txt, If(text, "").Replace(vbTab, "    "))
    End Sub

    Private Sub DisplayResult(result As DecompileResult, path As String)
        Dim output = If(result.Output, "// (no output emitted)")
        Dim content = result.Content
        If content Is Nothing Then
            ' Parse failed for whatever reason; fall back to dumping the
            ' raw aggregate.  The tree stays empty in that case — no
            ' pretence that per-proc nav works.
            _content = Nothing
            _tree.Nodes.Clear()
            SetPaneText(output)
            _tsSave.Enabled = _txt.TextLength > 0
            _tsStatus.Text = $"{SysPath.GetFileName(path)}  —  {output.Length:N0} chars (raw)"
            Return
        End If

        ' Guard the whole-module tree node against multi-MB text.  For
        ' selecting the "Whole Module" node with a huge blob we hand
        ' back the size, not the content — WinForms TextBox freezes for
        ' seconds on multi-MB Text assignments.
        If output.Length > WholeDisplayCap Then
            Dim mb = output.Length / 1024.0 / 1024.0
            content.WholeModule = $"// Whole-module output is {output.Length:N0} chars ({mb:F1} MB) — too large" &
                                  " to render without freezing the UI." & Environment.NewLine &
                                  "// Pick individual procedures from the Procedures node instead, or use Save Output" &
                                  " to write the whole thing to disk."
        Else
            content.WholeModule = output
        End If

        _content = content
        BuildTree(content, content.WholeModule)
        Dim procCount = content.Programs.Sum(Function(pe) pe.Procedures.Count)
        _tsStatus.Text = $"{SysPath.GetFileName(path)}  —  {procCount:N0} procedures ({output.Length:N0} chars)"
        _tsSave.Enabled = _txt.TextLength > 0
    End Sub

    ' Task.Run-alike that runs the delegate on a fresh Thread instead
    ' of a thread-pool thread.  Returned Task tracks completion the
    ' same way Task.Run does, so the existing ContinueWith(...) at
    ' the call site still works.
    '
    ' Named "OnDedicatedThread" (not "OnLargeStack") on purpose — the
    ' obvious-sounding "make the stack bigger" move actually broke
    ' Reko: RuntimeHelpers.EnsureSufficientExecutionStack in its SSA
    ' recursion needs the *default* stack to trip its catchable early
    ' warning on time; a huge stack pushes that trip past the point
    ' where a real (uncatchable) StackOverflowException fires and
    ' kills the process.  We keep the stackBytes parameter for
    ' completeness — 0 means "use the runtime default", which is what
    ' every current caller wants — but never pass a non-zero value
    ' without re-reading that entire comment thread.
    Private Shared Function RunOnDedicatedThread(Of TResult)(f As Func(Of TResult), Optional stackBytes As Integer = 0) As Task(Of TResult)
        Dim tcs As New TaskCompletionSource(Of TResult)()
        Dim worker As New Thread(
            Sub()
                Try
                    tcs.SetResult(f())
                Catch ex As Exception
                    tcs.SetException(ex)
                End Try
            End Sub, stackBytes)
        worker.IsBackground = True
        worker.Name = "Reko decompile worker"
        worker.Start()
        Return tcs.Task
    End Function

    ' ── Reko pipeline ──────────────────────────────────────────────────
    ' Runs on a background thread.  Cancellation is best-effort but
    ' better than it looks — Reko checks IEventListener.IsCanceled()
    ' inside its per-procedure loops, so a cancel between phases *and*
    ' partway through a slow phase both get honoured.  Progress lines
    ' get funnelled through the caller-supplied action, which is
    ' expected to marshal to the UI thread.
    Private Shared Function DoDecompile(path As String,
                                        token As CancellationToken,
                                        progress As Action(Of String)) As DecompileResult
        Dim r As New DecompileResult()
        If progress Is Nothing Then progress = Sub(msg)
                                               End Sub
        Try
            Dim services As New ServiceContainer()
            Dim listener As New ProgressListener(progress, token)
            Dim fsSvc As New FileSystemService()
            Dim dcSvc As New DecompilerService()
            Dim capture As New CapturingDecompiledFileService()

            ' RekoConfigurationService.Load() with no path probes off
            ' the *entry* assembly's directory, which is our WinForms
            ' host in the normal case but PowerShell's install dir when
            ' the pipeline is driven from a smoke script.  Anchor the
            ' lookup to *this* assembly's Location instead so it works
            ' from any hosting context — the reko/ subtree ships next
            ' to ProcAnalyzer.dll regardless of who launched the process.
            Dim ourDir = SysPath.GetDirectoryName(GetType(NativeDecompilerForm).Assembly.Location)
            ' The NuGet package ships this as reko/reko.config, though
            ' older Reko builds and docs call it reko-config.xml.
            ' Prefer the shipped name; fall back to the docs name in
            ' case the packaging changes back.
            Dim configPath = SysPath.Combine(ourDir, "reko", "reko.config")
            If Not File.Exists(configPath) Then
                configPath = SysPath.Combine(ourDir, "reko", "reko-config.xml")
            End If
            If Not File.Exists(configPath) Then
                Throw New FileNotFoundException(
                    $"Reko config not found at {configPath}. The reko/ folder must be copied into the app's output directory.",
                    configPath)
            End If
            Dim config = RekoConfigurationService.Load(services, configPath)

            services.AddService(Of IDecompilerService)(dcSvc)
            services.AddService(Of IEventListener)(listener)
            services.AddService(Of IDecompilerEventListener)(listener)
            services.AddService(Of IConfigurationService)(config)
            services.AddService(Of ITypeLibraryLoaderService)(New TypeLibraryLoaderServiceImpl(services))
            services.AddService(Of IFileSystemService)(fsSvc)
            services.AddService(Of IDecompiledFileService)(capture)
            services.AddService(Of IPluginLoaderService)(New PluginLoaderService())
            services.AddService(Of ITestGenerationService)(New TestGenerationService(services))

            token.ThrowIfCancellationRequested()

            Dim loader As New Loader(services)
            Dim loc = ImageLocation.FromUri(SysPath.GetFullPath(path))
            Dim loaded = loader.Load(loc, Nothing, Nothing, Nothing)

            Dim project As Reko.Core.Project
            Dim asProgram = TryCast(loaded, Reko.Core.Program)
            If asProgram IsNot Nothing Then
                project = Reko.Core.Project.FromSingleProgram(asProgram)
            Else
                project = TryCast(loaded, Reko.Core.Project)
            End If
            If project Is Nothing Then
                Throw New InvalidOperationException($"Reko loader returned unsupported image type: {loaded?.GetType().FullName}")
            End If

            Dim decompiler As New Reko.Decompiler(project, services)
            dcSvc.Decompiler = decompiler

            ' Announce each phase before entering it — inside a phase,
            ' Reko's own IProgressIndicator updates (per-procedure %,
            ' sub-status) overwrite this label, so the "Scanning..."
            ' text is a safety net for phases that don't drive the
            ' indicator at all rather than the primary display.
            token.ThrowIfCancellationRequested()
            progress("Extracting resources...")
            decompiler.ExtractResources()
            token.ThrowIfCancellationRequested()
            progress("Scanning programs...")
            decompiler.ScanPrograms()
            token.ThrowIfCancellationRequested()
            progress("Analyzing data flow...")
            decompiler.AnalyzeDataFlow()
            token.ThrowIfCancellationRequested()
            progress("Reconstructing types...")
            decompiler.ReconstructTypes()
            token.ThrowIfCancellationRequested()
            progress("Structuring program...")
            decompiler.StructureProgram()
            token.ThrowIfCancellationRequested()
            progress("Writing decompiler output...")
            decompiler.WriteDecompilerProducts()

            progress("Aggregating output...")
            r.Output = capture.Aggregate(path, project)
            r.Content = ProgramContent.Parse(path, capture, project)

            ' Collapse the per-item warning spam into one summary line
            ' per class.  Emitted last so it lands at the bottom of the
            ' log, right where a user scrolling to "did it finish?"
            ' will see it.
            listener.EmitSummary()
        Catch ex As OperationCanceledException
            r.Cancelled = True
        Catch ex As Exception
            r.Error = ex
        End Try
        Return r
    End Function

    Private Class DecompileResult
        Public Property Output As String
        Public Property Content As ProgramContent
        Public Property [Error] As Exception
        Public Property Cancelled As Boolean
    End Class

    ' Parsed per-program contents ready for tree navigation.  Populated
    ' on the pipeline thread (via Parse below) so the UI thread only has
    ' to iterate ready-made lists when building the TreeView.  We split
    ' the whole-module decompiled.c output on function boundaries by
    ' regex rather than re-invoking Reko's formatter per procedure —
    ' this avoids depending on any Reko internal API and reuses work
    ' the pipeline already did.  Downside: if Reko changes its per-proc
    ' comment format, the regex breaks; the fallback is one node called
    ' "Whole Module" that always shows the raw output.
    Private Class ProgramContent
        Public Property AssemblyName As String
        Public Property Arch As String
        Public Property Platform As String
        Public Property WholeModule As String
        Public Programs As New List(Of ProgramEntry)()

        Public Class ProgramEntry
            Public Property Name As String
            Public Property Declarations As String
            Public Property Globals As String
            ' The bit of decompiled.c ahead of the first function — file
            ' preamble, #include lines, generator banner.  Rendered under
            ' its own tree node so procs can be shown as clean isolated
            ' snippets instead of prefixed with unrelated boilerplate.
            Public Property DecompiledPreamble As String
            Public Procedures As New List(Of Procedure)()
        End Class

        Public Class Procedure
            Public Property Address As String   ' e.g. "0000000140001010"
            Public Property Name As String      ' fnAAAA... or user name
            Public Property Body As String      ' comment header + function body
        End Class

        Public Shared Function Parse(originalPath As String,
                                      capture As CapturingDecompiledFileService,
                                      project As Reko.Core.Project) As ProgramContent
            Dim c As New ProgramContent With {
                .AssemblyName = SysPath.GetFileName(originalPath)
            }
            Try
                Dim first = project.Programs.FirstOrDefault()
                If first IsNot Nothing Then
                    c.Arch = first.Architecture?.Name
                    c.Platform = first.Platform?.Name
                End If
            Catch
            End Try

            For Each p In project.Programs
                Dim baseName = ProgramContent.ProgramBaseName(p)
                Dim pe As New ProgramEntry With {.Name = baseName}
                pe.Declarations = If(capture.TryGetFile(baseName & ".declarations.h"), "")
                pe.Globals = If(capture.TryGetFile(baseName & ".globals.c"), "")

                Dim dec = If(capture.TryGetFile(baseName & ".decompiled.c"), "")
                Dim split = SplitProcedures(dec)
                pe.DecompiledPreamble = split.Preamble

                ' Reko emits addresses in the per-proc comment as the
                ' raw entry-address string.  Match against project
                ' procedures to pull the actual Name (which may be a
                ' user-specified symbol like "main" or "WinMain"
                ' instead of the synthetic "fnAAAA" fallback).
                Dim nameByAddr As New Dictionary(Of String, String)(StringComparer.OrdinalIgnoreCase)
                Try
                    For Each kvp In p.Procedures
                        Dim addr = kvp.Key.ToString()
                        Dim addrHex = NormalizeAddress(addr)
                        If Not String.IsNullOrEmpty(addrHex) Then
                            nameByAddr(addrHex) = kvp.Value.Name
                        End If
                    Next
                Catch
                End Try

                ' Reko calls WriteDecompiledCode more than once per
                ' program (an intermediate pass during ReconstructTypes
                ' plus the final one from WriteDecompilerProducts).  Our
                ' capture appends every write to the same buffer, so
                ' the concatenated .decompiled.c has every function
                ' twice.  Dedupe by normalized address, keeping the
                ' LAST occurrence — that's the final, polished body.
                Dim byAddr As New Dictionary(Of String, Procedure)(StringComparer.OrdinalIgnoreCase)
                Dim order As New List(Of String)()
                For Each ps In split.Procedures
                    Dim key = NormalizeAddress(ps.Address)
                    Dim nm As String = Nothing
                    If Not nameByAddr.TryGetValue(key, nm) Then nm = "fn" & ps.Address
                    Dim entry As New Procedure With {.Address = ps.Address, .Name = nm, .Body = ps.Body}
                    If Not byAddr.ContainsKey(key) Then order.Add(key)
                    byAddr(key) = entry
                Next
                For Each k In order
                    pe.Procedures.Add(byAddr(k))
                Next

                c.Programs.Add(pe)
            Next
            Return c
        End Function

        Private Shared Function ProgramBaseName(program As Reko.Core.Program) As String
            Try
                Dim loc = program.Location
                If loc IsNot Nothing Then
                    Dim fs = loc.FilesystemPath
                    If Not String.IsNullOrEmpty(fs) Then Return SysPath.GetFileNameWithoutExtension(fs)
                End If
            Catch
            End Try
            Return "program"
        End Function

        ' Reko procedure addresses come in a few flavours across
        ' architectures (bare hex, "0000:1234" seg:off, "140001010h"
        ' suffix, ...).  Strip everything to a lower-case hex tail so
        ' the name-lookup dictionary keys line up regardless of source
        ' representation.
        Private Shared Function NormalizeAddress(s As String) As String
            If String.IsNullOrEmpty(s) Then Return ""
            Dim colon = s.LastIndexOf(":"c)
            If colon >= 0 Then s = s.Substring(colon + 1)
            If s.EndsWith("h", StringComparison.OrdinalIgnoreCase) Then s = s.Substring(0, s.Length - 1)
            Return s.TrimStart("0"c).ToLowerInvariant()
        End Function

        ' Slice the decompiled.c text on function boundaries.  Reko
        ' precedes every function with a line like
        '     // 0000000140001010: void fnFoo()
        ' which is our anchor.  Preamble = everything before the first
        ' anchor; each function block spans from its anchor up to the
        ' next anchor (or EOF for the last).
        Private Shared ReadOnly ProcRegex As New System.Text.RegularExpressions.Regex(
            "^// ([0-9A-Fa-f]{4,16}): ", System.Text.RegularExpressions.RegexOptions.Multiline)

        Private Shared Function SplitProcedures(text As String) As SplitResult
            Dim r As New SplitResult With {.Preamble = text, .Procedures = New List(Of ParsedProc)()}
            If String.IsNullOrEmpty(text) Then Return r
            Dim matches = ProcRegex.Matches(text)
            If matches.Count = 0 Then Return r
            r.Preamble = text.Substring(0, matches(0).Index)
            For i = 0 To matches.Count - 1
                Dim start = matches(i).Index
                Dim [end] = If(i < matches.Count - 1, matches(i + 1).Index, text.Length)
                r.Procedures.Add(New ParsedProc With {
                    .Address = matches(i).Groups(1).Value,
                    .Body = text.Substring(start, [end] - start)
                })
            Next
            Return r
        End Function

        Private Class SplitResult
            Public Property Preamble As String
            Public Property Procedures As List(Of ParsedProc)
        End Class

        Private Class ParsedProc
            Public Property Address As String
            Public Property Body As String
        End Class
    End Class

    ' Tag object attached to each TreeNode so the AfterSelect handler
    ' knows what to display without another lookup.  Kept as its own
    ' class rather than a string tag so future node kinds (per-block,
    ' cross-refs) can be added without breaking existing dispatch.
    Private Class NodePayload
        Public Enum Kind
            Root
            WholeModule
            ProgramRoot
            Declarations
            Globals
            Preamble
            ProceduresRoot
            Procedure
        End Enum
        Public Property NodeKind As Kind
        Public Property Text As String
    End Class

    Private Sub BuildTree(content As ProgramContent, wholeModule As String)
        _tree.BeginUpdate()
        Try
            _tree.Nodes.Clear()
            Dim root As New TreeNode(content.AssemblyName) With {
                .Tag = New NodePayload With {.NodeKind = NodePayload.Kind.Root, .Text = MakeSummary(content, wholeModule)}
            }
            _tree.Nodes.Add(root)

            Dim wholeSizeMb = wholeModule.Length / 1024.0 / 1024.0
            root.Nodes.Add(New TreeNode($"Whole Module ({wholeSizeMb:F1} MB)") With {
                .Tag = New NodePayload With {.NodeKind = NodePayload.Kind.WholeModule, .Text = wholeModule}
            })

            For Each pe In content.Programs
                Dim pnode As New TreeNode(pe.Name) With {
                    .Tag = New NodePayload With {.NodeKind = NodePayload.Kind.ProgramRoot,
                                                  .Text = $"// Program: {pe.Name}" & Environment.NewLine &
                                                          $"// Procedures: {pe.Procedures.Count:N0}"}
                }
                If Not String.IsNullOrEmpty(pe.Declarations) Then
                    pnode.Nodes.Add(New TreeNode("Declarations") With {
                        .Tag = New NodePayload With {.NodeKind = NodePayload.Kind.Declarations, .Text = pe.Declarations}
                    })
                End If
                If Not String.IsNullOrEmpty(pe.Globals) Then
                    pnode.Nodes.Add(New TreeNode("Globals") With {
                        .Tag = New NodePayload With {.NodeKind = NodePayload.Kind.Globals, .Text = pe.Globals}
                    })
                End If
                If Not String.IsNullOrEmpty(pe.DecompiledPreamble) Then
                    pnode.Nodes.Add(New TreeNode("File Preamble") With {
                        .Tag = New NodePayload With {.NodeKind = NodePayload.Kind.Preamble, .Text = pe.DecompiledPreamble}
                    })
                End If
                Dim procsNode As New TreeNode($"Procedures ({pe.Procedures.Count:N0})") With {
                    .Tag = New NodePayload With {.NodeKind = NodePayload.Kind.ProceduresRoot,
                                                  .Text = MakeProcedureIndex(pe)}
                }
                For Each pr In pe.Procedures
                    Dim label = $"0x{pr.Address}   {pr.Name}"
                    procsNode.Nodes.Add(New TreeNode(label) With {
                        .Tag = New NodePayload With {.NodeKind = NodePayload.Kind.Procedure, .Text = pr.Body},
                        .ToolTipText = pr.Name
                    })
                Next
                pnode.Nodes.Add(procsNode)
                root.Nodes.Add(pnode)
            Next

            root.Expand()
            For Each n As TreeNode In root.Nodes
                n.Expand()
            Next
            _tree.SelectedNode = root
        Finally
            _tree.EndUpdate()
        End Try
    End Sub

    Private Sub OnTreeSelect(sender As Object, e As TreeViewEventArgs)
        Dim payload = TryCast(e.Node?.Tag, NodePayload)
        If payload Is Nothing Then Return
        SetPaneText(If(payload.Text, ""))
        _tsSave.Enabled = _txt.TextLength > 0
    End Sub

    Private Shared Function MakeSummary(content As ProgramContent, wholeModule As String) As String
        Dim sb As New StringBuilder()
        sb.AppendLine($"// Reko decompilation of {content.AssemblyName}")
        If Not String.IsNullOrEmpty(content.Arch) Then sb.AppendLine($"// Architecture: {content.Arch}")
        If Not String.IsNullOrEmpty(content.Platform) Then sb.AppendLine($"// Platform:     {content.Platform}")
        sb.AppendLine($"// Whole-module output: {wholeModule.Length:N0} chars")
        sb.AppendLine()
        For Each pe In content.Programs
            sb.AppendLine($"//   {pe.Name}: {pe.Procedures.Count:N0} procedures")
        Next
        sb.AppendLine()
        sb.AppendLine("// Select a procedure from the tree on the left to view its decompiled C.")
        Return sb.ToString()
    End Function

    Private Shared Function MakeProcedureIndex(pe As ProgramContent.ProgramEntry) As String
        Dim sb As New StringBuilder()
        sb.AppendLine($"// {pe.Procedures.Count:N0} procedure(s) in {pe.Name}")
        sb.AppendLine()
        For Each pr In pe.Procedures
            sb.AppendLine($"0x{pr.Address}   {pr.Name}")
        Next
        Return sb.ToString()
    End Function

    ' ── Capturing IDecompiledFileService ───────────────────────────────
    ' Reko normally writes .c / .h / .globals.c / .dis / .asm files
    ' straight to disk via DecompiledFileService.  We plug in this
    ' in-memory replacement so WriteDecompilerProducts() feeds every
    ' emitted file into a StringWriter we own; Aggregate() then stitches
    ' those buffers into a single labelled string for the UI pane.
    '
    ' All six interface methods take an Action callback the caller
    ' invokes once per logical output artifact.  Our job on each call
    ' is to construct a StringWriter, invoke the action with (filename,
    ' items?, writer), and stash the resulting text under the filename.
    Private Class CapturingDecompiledFileService
        Implements IDecompiledFileService

        ' Reko's pipeline calls each Write* method more than once per
        ' program (e.g. WriteDeclarations fires during ReconstructTypes
        ' AND again in WriteDecompilerProducts).  Aggregating into a
        ' dictionary keyed by filename means repeated writes append
        ' rather than duplicating a whole labelled section in the pane.
        Private ReadOnly _files As New Dictionary(Of String, StringBuilder)(StringComparer.Ordinal)
        Private ReadOnly _order As New List(Of String)()

        Public Function CreateTextWriter(filename As String) As TextWriter _
            Implements IDecompiledFileService.CreateTextWriter
            ' This is used for ad-hoc writes (assembler dumps triggered
            ' by callers other than WriteDecompilerProducts).  We hand
            ' back a StringWriter that stashes its contents into the
            ' aggregate on Dispose.
            Return New CapturingTextWriter(filename, Sub(name, text) Append(name, text))
        End Function

        Public Sub WriteDisassembly(program As Reko.Core.Program,
                                    writer As Action(Of String, Dictionary(Of ImageSegment, List(Of ImageMapItem)), Formatter)) _
            Implements IDecompiledFileService.WriteDisassembly
            ' We deliberately skip disassembly output — the existing
            ' Iced-based DisassemblerForm covers this and mixing raw
            ' asm into the pseudo-C pane just clutters the view.  Left
            ' as an explicit no-op so it's obvious we're intentionally
            ' dropping it rather than forgetting to hook it up.
        End Sub

        Public Sub WriteIntermediateCode(program As Reko.Core.Program,
                                         writer As Action(Of String, IEnumerable(Of IAddressable), TextWriter)) _
            Implements IDecompiledFileService.WriteIntermediateCode
            ' Intermediate code is Reko's SSA-form IR — useful for
            ' debugging Reko itself but not for a user reading pseudo-C.
        End Sub

        Public Sub WriteDeclarations(program As Reko.Core.Program,
                                     writer As Action(Of String, TextWriter)) _
            Implements IDecompiledFileService.WriteDeclarations
            Capture(program, "declarations.h",
                    Sub(name, sw) writer(name, sw))
        End Sub

        Public Sub WriteDecompiledCode(program As Reko.Core.Program,
                                       writer As Action(Of String, IEnumerable(Of IAddressable), TextWriter)) _
            Implements IDecompiledFileService.WriteDecompiledCode
            Capture(program, "decompiled.c",
                    Sub(name, sw) writer(name, program.Procedures.Values.Cast(Of IAddressable)(), sw))
        End Sub

        Public Sub WriteGlobals(program As Reko.Core.Program,
                                writer As Action(Of String, TextWriter)) _
            Implements IDecompiledFileService.WriteGlobals
            Capture(program, "globals.c",
                    Sub(name, sw) writer(name, sw))
        End Sub

        Private Sub Capture(program As Reko.Core.Program, suffix As String, invoke As Action(Of String, TextWriter))
            Try
                Dim baseName = ProgramBaseName(program)
                Dim fileName = baseName & "." & suffix
                Using sw As New StringWriter()
                    invoke(fileName, sw)
                    Append(fileName, sw.ToString())
                End Using
            Catch ex As Exception
                Append($"__error__/{suffix}",
                       $"// Capture failed for {suffix}: {ex.GetType().Name}: {ex.Message}")
            End Try
        End Sub

        Public Function TryGetFile(name As String) As String
            Dim sb As StringBuilder = Nothing
            If _files.TryGetValue(name, sb) Then Return sb.ToString()
            Return Nothing
        End Function

        Private Sub Append(name As String, text As String)
            Dim sb As StringBuilder = Nothing
            If Not _files.TryGetValue(name, sb) Then
                sb = New StringBuilder()
                _files(name) = sb
                _order.Add(name)
            End If
            sb.Append(text)
        End Sub

        Private Shared Function ProgramBaseName(program As Reko.Core.Program) As String
            Try
                Dim loc = program.Location
                If loc IsNot Nothing Then
                    Dim fs = loc.FilesystemPath
                    If Not String.IsNullOrEmpty(fs) Then Return SysPath.GetFileNameWithoutExtension(fs)
                End If
            Catch
            End Try
            Return "program"
        End Function

        Public Function Aggregate(originalPath As String, project As Reko.Core.Project) As String
            Dim sb As New StringBuilder()
            sb.AppendLine($"// Reko decompilation of {SysPath.GetFileName(originalPath)}")
            sb.AppendLine($"// {_order.Count} output section(s)")

            Try
                For Each p In project.Programs
                    sb.AppendLine($"// Program: {ProgramBaseName(p)}   arch={p.Architecture?.Name}   platform={p.Platform?.Name}   procedures={p.Procedures.Count}")
                Next
            Catch
            End Try

            sb.AppendLine()

            ' Order sections predictably: declarations first, then
            ' decompiled code, then globals, then anything else.  Stable
            ' within a bucket via original insertion order (_order).
            Dim ordered = _order.
                Select(Function(name, idx) New With {.Name = name, .Idx = idx}).
                OrderBy(Function(x) SectionOrder(x.Name)).
                ThenBy(Function(x) x.Idx)
            For Each entry In ordered
                Dim name = entry.Name
                sb.AppendLine("// ────────────────────────────────────────────────────────")
                sb.AppendLine($"// {name}")
                sb.AppendLine("// ────────────────────────────────────────────────────────")
                sb.AppendLine(_files(name).ToString())
                sb.AppendLine()
            Next
            Return sb.ToString()
        End Function

        Private Shared Function SectionOrder(name As String) As Integer
            If name.EndsWith(".declarations.h", StringComparison.OrdinalIgnoreCase) Then Return 0
            If name.EndsWith(".decompiled.c", StringComparison.OrdinalIgnoreCase) Then Return 1
            If name.EndsWith(".globals.c", StringComparison.OrdinalIgnoreCase) Then Return 2
            Return 3
        End Function
    End Class

    ' ── Progress + cancellation bridge ─────────────────────────────────
    ' Reko splits status reporting across three interfaces:
    '   * IEventListener          — Info/Warn/Error strings, IsCanceled(),
    '                               and a Progress property.
    '   * IDecompilerEventListener — OnProcedureFound (fires per scanned
    '                               procedure during ScanPrograms).
    '   * IProgressIndicator      — SetCaption / ShowStatus /
    '                               ShowProgress / Advance / Finish; the
    '                               fine-grained progress source that
    '                               drives WriteDecompilerProducts's
    '                               per-procedure emit loop.
    ' One class implements all three so the same callback receives every
    ' update.  IsCanceled() is bound to our CancellationToken, which is
    ' how a click on the Cancel button actually preempts Reko mid-phase
    ' (between phases the outer ThrowIfCancellationRequested calls take
    ' care of it, but StructureProgram and WriteDecompilerProducts can
    ' each be minutes on a big binary — polling IsCanceled is the only
    ' way to bail out during that time).
    '
    ' OnProcedureFound fires on every discovered procedure, which for a
    ' large module means thousands of calls.  We rate-limit by only
    ' emitting a status line once per 32 procedures — the label updates
    ' fast enough to feel live without saturating the UI thread.
    Private Class ProgressListener
        Implements IEventListener, IDecompilerEventListener, IProgressIndicator

        Private ReadOnly _sink As Action(Of String)
        Private ReadOnly _token As CancellationToken
        Private _caption As String = ""
        Private _procCount As Integer = 0
        Private _cur As Integer = 0
        Private _tot As Integer = 0

        Public Sub New(sink As Action(Of String), token As CancellationToken)
            _sink = sink
            _token = token
        End Sub

        ' IEventListener ────────────────────────────────────────────
        Public ReadOnly Property Progress As IProgressIndicator Implements IEventListener.Progress
            Get
                Return Me
            End Get
        End Property

        Public Function IsCanceled() As Boolean Implements IEventListener.IsCanceled
            Return _token.IsCancellationRequested
        End Function

        Public Function CreateAddressNavigator(program As IReadOnlyProgram, address As Address) As ICodeLocation _
            Implements IEventListener.CreateAddressNavigator
            Return New TextCodeLocation(address.ToString())
        End Function

        Public Function CreateProcedureNavigator(program As IReadOnlyProgram, proc As Procedure) As ICodeLocation _
            Implements IEventListener.CreateProcedureNavigator
            Return New TextCodeLocation(proc.Name)
        End Function

        Public Function CreateBlockNavigator(program As IReadOnlyProgram, block As Block) As ICodeLocation _
            Implements IEventListener.CreateBlockNavigator
            Return New TextCodeLocation(block.DisplayName)
        End Function

        Public Function CreateStatementNavigator(program As IReadOnlyProgram, stm As Statement) As ICodeLocation _
            Implements IEventListener.CreateStatementNavigator
            Return New TextCodeLocation($"stm@{stm.Address}")
        End Function

        Public Function CreateJumpTableNavigator(program As IReadOnlyProgram, arch As IProcessorArchitecture,
                                                  address As Address, addrDest As Address?, stride As Integer) As ICodeLocation _
            Implements IEventListener.CreateJumpTableNavigator
            Return New TextCodeLocation($"jumptable@{address}")
        End Function

        Public Sub Info(msg As String) Implements IEventListener.Info
            _sink($"{_caption}: {msg}")
        End Sub
        Public Sub Info(msg As String, ParamArray args As Object()) Implements IEventListener.Info
            _sink($"{_caption}: {String.Format(msg, args)}")
        End Sub
        Public Sub Info(loc As ICodeLocation, msg As String) Implements IEventListener.Info
            _sink($"{_caption}: {loc?.Text} {msg}")
        End Sub
        Public Sub Info(loc As ICodeLocation, msg As String, ParamArray args As Object()) Implements IEventListener.Info
            _sink($"{_caption}: {loc?.Text} {String.Format(msg, args)}")
        End Sub

        ' Warning aggregation — Reko fires a lot of the same handful of
        ' warnings on any real binary (unresolved api-set imports, ordinal-
        ' only exports from vendor DLLs, etc).  Rather than dump 200 of
        ' them into the log, we bucket the ones we recognise and emit a
        ' single labelled summary at the end via EmitSummary.  Warnings
        ' we don't classify still pass through immediately, so anything
        ' unexpected still shows up in real time.
        Private ReadOnly _bucketCounts As New Dictionary(Of WarnBucket, Integer)()
        Private ReadOnly _bucketSamples As New Dictionary(Of WarnBucket, HashSet(Of String))()

        Private Enum WarnBucket
            ApiSetSignature      ' "Unable to guess parameters of api-ms-win-*"
            ApiSetImport         ' "Unable to resolve imported reference api-ms-win-*"
            OrdinalImport        ' "Unable to resolve imported reference X.dll!Ordinal_N"
        End Enum

        Public Sub Warn(msg As String) Implements IEventListener.Warn
            LogOrBucketWarn("", msg)
        End Sub
        Public Sub Warn(msg As String, ParamArray args As Object()) Implements IEventListener.Warn
            LogOrBucketWarn("", String.Format(msg, args))
        End Sub
        Public Sub Warn(addr As ProgramAddress, msg As String) Implements IEventListener.Warn
            LogOrBucketWarn($" @ {addr.Address}", msg)
        End Sub
        Public Sub Warn(loc As ICodeLocation, msg As String) Implements IEventListener.Warn
            LogOrBucketWarn($" @ {loc?.Text}", msg)
        End Sub
        Public Sub Warn(loc As ICodeLocation, msg As String, ParamArray args As Object()) Implements IEventListener.Warn
            LogOrBucketWarn($" @ {loc?.Text}", String.Format(msg, args))
        End Sub

        Private Shared ReadOnly ApiSetGuessRx As New System.Text.RegularExpressions.Regex(
            "api-ms-win-[A-Za-z0-9\-]+\.dll![^\s.]+",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase)

        Private Shared ReadOnly OrdinalRx As New System.Text.RegularExpressions.Regex(
            "([A-Za-z0-9_.\-]+\.dll)!Ordinal_\d+",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase)

        Private Sub LogOrBucketWarn(prefix As String, msg As String)
            If msg Is Nothing Then msg = ""

            ' Ordinal-import warnings — bucket by DLL name (the ordinal
            ' itself isn't useful for a summary; the interesting piece
            ' is "which vendor DLL is Reko missing signatures for").
            Dim ordMatch = OrdinalRx.Match(msg)
            If ordMatch.Success Then
                Bucket(WarnBucket.OrdinalImport, ordMatch.Groups(1).Value)
                Return
            End If

            ' api-set warnings split by "guess parameters" vs "resolve
            ' imported reference" — same root cause (no Universal CRT
            ' type library) but the two phrasings both appear and both
            ' benefit from being counted.
            Dim apiMatch = ApiSetGuessRx.Match(msg)
            If apiMatch.Success Then
                Dim kind = If(msg.Contains("Unable to resolve imported reference"),
                              WarnBucket.ApiSetImport, WarnBucket.ApiSetSignature)
                Bucket(kind, apiMatch.Value)
                Return
            End If

            AppUtils.Log($"NativeDecompiler warn{prefix}: {msg}")
        End Sub

        Private Sub Bucket(kind As WarnBucket, sample As String)
            Dim cnt = 0
            _bucketCounts.TryGetValue(kind, cnt)
            _bucketCounts(kind) = cnt + 1

            Dim samples As HashSet(Of String) = Nothing
            If Not _bucketSamples.TryGetValue(kind, samples) Then
                samples = New HashSet(Of String)(StringComparer.OrdinalIgnoreCase)
                _bucketSamples(kind) = samples
            End If
            If samples.Count < 6 Then samples.Add(sample)
        End Sub

        ' Called from DoDecompile after WriteDecompilerProducts.  Emits
        ' one log line per non-empty bucket with a count, a short user-
        ' facing explanation, and a few example targets so it's obvious
        ' what Reko was struggling with without having to unpack every
        ' individual warning.
        Public Sub EmitSummary()
            For Each kind In DirectCast([Enum].GetValues(GetType(WarnBucket)), WarnBucket())
                Dim cnt = 0
                If Not _bucketCounts.TryGetValue(kind, cnt) OrElse cnt = 0 Then Continue For

                Dim samples As HashSet(Of String) = Nothing
                _bucketSamples.TryGetValue(kind, samples)
                Dim sampleText = ""
                If samples IsNot Nothing AndAlso samples.Count > 0 Then
                    sampleText = " (e.g. " & String.Join(", ", samples.Take(4)) &
                                 If(cnt > samples.Count, ", ...", "") & ")"
                End If

                Select Case kind
                    Case WarnBucket.ApiSetSignature
                        AppUtils.Log(
                            $"NativeDecompiler: {cnt} Universal CRT signature warning(s){sampleText}. " &
                            "Reko ships type signatures for classic msvcrt.dll but not for the " &
                            "api-ms-win-crt-* API sets, so parameters of these calls are shown " &
                            "as opaque values instead of typed arguments. Cosmetic — decompiled " &
                            "output is otherwise valid.")
                    Case WarnBucket.ApiSetImport
                        AppUtils.Log(
                            $"NativeDecompiler: {cnt} Universal CRT unresolved import(s){sampleText}. " &
                            "Same root cause as the signature warnings above — no type library " &
                            "for the api-ms-win-* API sets. Calls to these functions appear " &
                            "unresolved but the binary itself is fine.")
                    Case WarnBucket.OrdinalImport
                        AppUtils.Log(
                            $"NativeDecompiler: {cnt} ordinal-only import warning(s){sampleText}. " &
                            "These DLLs export functions by ordinal number only, and Reko has no " &
                            "signature file mapping those ordinals to names. Fix would require " &
                            "shipping a Reko .xml type library for each affected DLL.")
                End Select
            Next
        End Sub

        Public Sub [Error](msg As String) Implements IEventListener.Error
            AppUtils.Log($"NativeDecompiler error: {msg}")
        End Sub
        Public Sub [Error](msg As String, ParamArray args As Object()) Implements IEventListener.Error
            AppUtils.Log($"NativeDecompiler error: {String.Format(msg, args)}")
        End Sub
        Public Sub [Error](ex As Exception, msg As String) Implements IEventListener.Error
            AppUtils.Log($"NativeDecompiler error: {msg} — {ex.GetType().Name}: {ex.Message}")
        End Sub
        Public Sub [Error](ex As Exception, msg As String, ParamArray args As Object()) Implements IEventListener.Error
            AppUtils.Log($"NativeDecompiler error: {String.Format(msg, args)} — {ex.GetType().Name}: {ex.Message}")
        End Sub
        Public Sub [Error](addr As ProgramAddress, msg As String) Implements IEventListener.Error
            AppUtils.Log($"NativeDecompiler error @ {addr.Address}: {msg}")
        End Sub
        Public Sub [Error](loc As ICodeLocation, msg As String) Implements IEventListener.Error
            AppUtils.Log($"NativeDecompiler error @ {loc?.Text}: {msg}")
        End Sub
        Public Sub [Error](loc As ICodeLocation, msg As String, ParamArray args As Object()) Implements IEventListener.Error
            AppUtils.Log($"NativeDecompiler error @ {loc?.Text}: {String.Format(msg, args)}")
        End Sub
        Public Sub [Error](loc As ICodeLocation, ex As Exception, msg As String) Implements IEventListener.Error
            AppUtils.Log($"NativeDecompiler error @ {loc?.Text}: {msg} — {ex.GetType().Name}: {ex.Message}")
        End Sub
        Public Sub [Error](loc As ICodeLocation, ex As Exception, msg As String, ParamArray args As Object()) Implements IEventListener.Error
            AppUtils.Log($"NativeDecompiler error @ {loc?.Text}: {String.Format(msg, args)} — {ex.GetType().Name}: {ex.Message}")
        End Sub
        Public Sub [Error](err As ScriptError) Implements IEventListener.Error
            AppUtils.Log($"NativeDecompiler script error: {err}")
        End Sub

        ' IDecompilerEventListener ──────────────────────────────────
        Public Sub OnProcedureFound(program As Reko.Core.Program, address As Address) _
            Implements IDecompilerEventListener.OnProcedureFound
            _procCount += 1
            ' Rate-limit: post to the UI every 32 procs.  Powers of two
            ' let the check compile to a mask AND, and 32 keeps the
            ' status label readable (~30 updates per second at typical
            ' Reko scan rates) without flooding BeginInvoke.
            If (_procCount And 31) = 0 Then
                _sink($"Scanning... {_procCount} procedures")
            End If
        End Sub

        ' IProgressIndicator ────────────────────────────────────────
        Public Sub SetCaption(caption As String) Implements IProgressIndicator.SetCaption
            _caption = If(caption, "")
            _sink(_caption)
        End Sub

        Public Sub ShowStatus(status As String) Implements IProgressIndicator.ShowStatus
            _sink(If(String.IsNullOrEmpty(_caption), status, $"{_caption}: {status}"))
        End Sub

        Public Sub ShowProgress(caption As String, current As Integer, total As Integer) _
            Implements IProgressIndicator.ShowProgress
            _caption = If(caption, "")
            _cur = current
            _tot = total
            EmitProgress()
        End Sub

        Public Sub ShowProgress(current As Integer, total As Integer) _
            Implements IProgressIndicator.ShowProgress
            _cur = current
            _tot = total
            EmitProgress()
        End Sub

        Public Sub Advance(count As Integer) Implements IProgressIndicator.Advance
            _cur += count
            EmitProgress()
        End Sub

        Public Sub Finish() Implements IProgressIndicator.Finish
            ' Nothing to reset — the next phase overwrites _caption.
        End Sub

        Private Sub EmitProgress()
            If _tot > 0 Then
                Dim pct = CInt(100.0 * _cur / _tot)
                _sink($"{_caption} — {_cur:N0}/{_tot:N0} ({pct}%)")
            Else
                _sink($"{_caption} — {_cur:N0}")
            End If
        End Sub
    End Class

    ' Trivial ICodeLocation whose only job is to carry a text label so
    ' Reko's Info/Warn/Error(location, ...) overloads have something to
    ' name when we log them.  NavigateTo is a no-op — we're not a
    ' full-fat GUI and there's nowhere to navigate to.
    Private Class TextCodeLocation
        Implements ICodeLocation

        Private ReadOnly _text As String
        Public Sub New(text As String)
            _text = If(text, "")
        End Sub

        Public ReadOnly Property Text As String Implements ICodeLocation.Text
            Get
                Return _text
            End Get
        End Property

        Public Function NavigateTo() As Threading.Tasks.ValueTask Implements ICodeLocation.NavigateTo
            Return New Threading.Tasks.ValueTask()
        End Function
    End Class

    ' StringWriter that fires a callback on Dispose so ad-hoc writers
    ' created via CreateTextWriter also land in the aggregate.
    Private Class CapturingTextWriter
        Inherits StringWriter

        Private ReadOnly _name As String
        Private ReadOnly _sink As Action(Of String, String)
        Private _disposed As Boolean

        Public Sub New(name As String, sink As Action(Of String, String))
            _name = name
            _sink = sink
        End Sub

        Protected Overrides Sub Dispose(disposing As Boolean)
            If Not _disposed Then
                _disposed = True
                Try
                    _sink(_name, Me.ToString())
                Catch
                End Try
            End If
            MyBase.Dispose(disposing)
        End Sub
    End Class

End Class
