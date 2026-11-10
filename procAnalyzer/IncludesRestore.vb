Option Strict On
Option Infer On

Imports System.IO
Imports System.Reflection
Imports System.Windows.Forms

' Extracts source files embedded in the ProcAnalyzer assembly back onto disk
' under Includes\ next to the exe.  The restore flow is invoked from
' MainAppForm → More… → App Settings → Restore Includes.
'
' Two sibling folders are covered — the restore walks every
' <EmbeddedResource Include="..."> block in procAnalyzer.vbproj whose
' LogicalName matches one of the prefixes below and copies the resource out
' to the matching on-disk subdir:
'
'   Prefix "ProcAnalyzer.Snippets."   → Includes\snippets\
'       Snippet sources (api_tracer.cpp, direct_syscall.asm, etc.).  A
'       handful are load-bearing for in-app features (live API tracer,
'       window-message capture, every snippet that references Direct/
'       IndirectSyscall, every template that #includes SnippetContract.h
'       or SnippetManualMap.h, SyscallViewer's Open-in-Call-Form).  The
'       rest are user-facing sample snippets — losing them only trims the
'       starter library.
'
'   Prefix "ProcAnalyzer.Reflective." → Includes\reflective\
'       The reflective-loader C source plus its build scripts
'       (ReflectiveLoader.c, build.bat, extract.ps1, README.md).  Those
'       produce the .bin blobs ReflectiveLoaderPatcher.vb consumes — the
'       .bin files themselves are NOT embedded, because they're build
'       output derived from the .c source and embedding them would create
'       a "which is authoritative" question.  A user who wipes
'       Includes\reflective\ can restore the sources from here and then
'       re-run build.bat to regenerate the blobs.
'
' The restore flow doesn't distinguish load-bearing from sample: every
' embedded resource is equally restorable, which is what a user pressing
' "Restore Includes" would expect.
Public Module IncludesRestore

    ' One entry per embedded-resource LogicalName prefix we recognize.  To
    ' ship a new subfolder's source files for restore, add its prefix here
    ' AND a matching <EmbeddedResource LogicalName="ProcAnalyzer.<X>.…">
    ' block in procAnalyzer.vbproj — the pair stays in sync by convention.
    Private ReadOnly FolderConfigs As (Prefix As String, SubDir As String)() = {
        ("ProcAnalyzer.Snippets.", "snippets"),
        ("ProcAnalyzer.Reflective.", "reflective")
    }

    Public Class RestoreResult
        ' Display names are "<subdir>/<filename>" (e.g. "snippets/foo.cpp" or
        ' "reflective/build.bat") so a single flat list stays readable when
        ' it mixes files from multiple folders.
        Public Property Written As New List(Of String)()
        Public Property Skipped As New List(Of String)()
        Public Property Failed As New List(Of (FileName As String, Reason As String))()

        Public ReadOnly Property Total As Integer
            Get
                Return Written.Count + Skipped.Count + Failed.Count
            End Get
        End Property
    End Class

    ' Absolute path of the on-disk Includes directory next to the running exe.
    ' Returns "" when the entry-assembly location can't be resolved (e.g.
    ' single-file publish edge cases) — every callsite treats that as a hard
    ' failure and shows a message rather than silently writing to whatever
    ' CurrentDirectory happens to be.
    Public Function GetIncludesRoot() As String
        ' Prefer the directory holding the running ProcAnalyzer assembly —
        ' when ProcAnalyzer is loaded into something else (PowerShell
        ' harness, unit-test host), GetEntryAssembly points at the host and
        ' the Includes\ tree isn't there.  Same pattern as
        ' ReflectiveLoaderPatcher.GetLoaderBlobsDirectory.
        Dim thisAsmDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly()?.Location)
        If Not String.IsNullOrEmpty(thisAsmDir) Then
            Dim p = Path.Combine(thisAsmDir, "Includes")
            If Directory.Exists(p) Then Return p
        End If
        Dim entryDir = Path.GetDirectoryName(Assembly.GetEntryAssembly()?.Location)
        If String.IsNullOrEmpty(entryDir) Then Return String.Empty
        Return Path.Combine(entryDir, "Includes")
    End Function

    ' Names of every restorable file embedded in this build, qualified by
    ' subdir ("snippets/foo.cpp", "reflective/build.bat").  The .vbproj's
    ' EmbeddedResource LogicalName entries decide the set — no manual list
    ' to keep in sync.
    Public Function GetEmbeddedFileNames() As IEnumerable(Of String)
        Dim asm = Assembly.GetExecutingAssembly()
        Dim names As New List(Of String)()
        For Each resName In asm.GetManifestResourceNames()
            For Each cfg In FolderConfigs
                If resName.StartsWith(cfg.Prefix, StringComparison.Ordinal) Then
                    names.Add(cfg.SubDir & "/" & resName.Substring(cfg.Prefix.Length))
                    Exit For
                End If
            Next
        Next
        names.Sort(StringComparer.OrdinalIgnoreCase)
        Return names
    End Function

    ' How many of those embedded files are currently present on disk — used
    ' by the restore dialog's status line so the user knows how many are
    ' missing before they pick a mode.
    Public Function CountPresentOnDisk(embedded As IEnumerable(Of String)) As Integer
        Dim root = GetIncludesRoot()
        If String.IsNullOrEmpty(root) Then Return 0
        Dim count As Integer = 0
        For Each f In embedded
            Dim p = Path.Combine(root, f.Replace("/"c, Path.DirectorySeparatorChar))
            If File.Exists(p) Then count += 1
        Next
        Return count
    End Function

    ' Restore mode is a single overwrite flag rather than two overloaded
    ' entry points so the caller-side "Restore missing only" vs "Reset all
    ' to defaults" split stays a one-line change and both paths share the
    ' identical enumerate/write/log body below.
    '   overwrite:=False → writes only files that don't already exist
    '   overwrite:=True  → replaces every file, unconditionally
    Public Function Restore(overwrite As Boolean,
                             Optional debugAction As Action(Of String) = Nothing) As RestoreResult
        Dim result As New RestoreResult()
        Dim root = GetIncludesRoot()
        If String.IsNullOrEmpty(root) Then
            result.Failed.Add(("(all)", "Could not resolve the exe's Includes directory."))
            AppUtils.DebugLog("Includes", "Restore aborted: exe location unresolved.", debugAction)
            Return result
        End If

        Dim asm = Assembly.GetExecutingAssembly()
        For Each resName In asm.GetManifestResourceNames()
            Dim matched As Boolean = False
            For Each cfg In FolderConfigs
                If Not resName.StartsWith(cfg.Prefix, StringComparison.Ordinal) Then Continue For
                matched = True

                Dim fileName = resName.Substring(cfg.Prefix.Length)
                Dim displayName = cfg.SubDir & "/" & fileName
                Dim destDir = Path.Combine(root, cfg.SubDir)
                Dim destPath = Path.Combine(destDir, fileName)

                If Not overwrite AndAlso File.Exists(destPath) Then
                    result.Skipped.Add(displayName)
                    Exit For
                End If

                Try
                    Directory.CreateDirectory(destDir)
                    ' Byte-level copy so .asm / .h / .cpp / .bat / .ps1 all
                    ' round-trip identically regardless of encoding — no
                    ' StreamReader-followed-by-WriteAllText that would rewrite
                    ' the BOM or collapse CRLF into LF.  Especially important
                    ' for the .bat / .ps1 pair in Includes\reflective\: cmd.exe
                    ' breaks on LF-only line endings.
                    Using resStream = asm.GetManifestResourceStream(resName)
                        If resStream Is Nothing Then
                            result.Failed.Add((displayName, "GetManifestResourceStream returned Nothing."))
                            Exit For
                        End If
                        Using fs As New FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.None)
                            resStream.CopyTo(fs)
                        End Using
                    End Using
                    result.Written.Add(displayName)
                Catch ex As Exception
                    result.Failed.Add((displayName, ex.Message))
                End Try
                Exit For
            Next
            ' Resources that don't match any known prefix are silently
            ' ignored — those are the WinForms .resx bundles, the default
            ' settings.json, and anything else embedded for its own reasons.
            ' Guarded here (matched flag) only so this comment has somewhere
            ' to live; the actual skip is implicit in the loop.
            If Not matched Then Continue For
        Next

        AppUtils.DebugLog("Includes",
            $"Restore ({If(overwrite, "reset all", "missing only")}): " &
            $"{result.Written.Count} written, {result.Skipped.Count} skipped, {result.Failed.Count} failed.",
            debugAction)
        Return result
    End Function

End Module

' Small modal picker for the MainAppForm → More… → App Settings → Restore
' Includes flow.  Two-button choice with a status line above so the user
' sees exactly how many files are on disk and how many the current build
' embeds before they pick.  Kept inline here (rather than as a .Designer
' pair) because it's a five-control transient dialog with no persistent
' state — a full Designer file would be more overhead than the form itself.
Friend Class RestoreIncludesDialog
    Inherits Form

    Public Enum RestoreChoice
        Cancel
        MissingOnly
        ResetAll
    End Enum

    ' Plain field (not a Property) to sidestep WFO1000 — the WinForms
    ' analyzer flags any public property on a Form/Control that doesn't
    ' annotate its designer-serialization behavior, and this dialog is
    ' never opened in the Designer.
    Public Choice As RestoreChoice = RestoreChoice.Cancel

    Public Sub New(embeddedCount As Integer, presentCount As Integer, includesRoot As String)
        Text = "Restore Includes"
        FormBorderStyle = FormBorderStyle.FixedDialog
        MinimizeBox = False
        MaximizeBox = False
        StartPosition = FormStartPosition.CenterParent
        ShowInTaskbar = False
        ClientSize = New Size(560, 280)
        Padding = New Padding(12)

        Dim missing As Integer = Math.Max(0, embeddedCount - presentCount)

        Dim header As New Label() With {
            .Text = $"Includes folder: {includesRoot}",
            .AutoSize = False,
            .Dock = DockStyle.Top,
            .Height = 60,
            .AutoEllipsis = True,
            .Font = New Font(SystemFonts.MessageBoxFont.FontFamily, 8.5F, FontStyle.Regular)
        }
        Dim tip As New ToolTip()
        tip.SetToolTip(header, includesRoot)

        Dim status As New Label() With {
            .Text = $"{embeddedCount} file(s) shipped with this build across Includes\snippets\ and Includes\reflective\, " &
                    $"{presentCount} currently present on disk, {missing} missing.",
            .AutoSize = False,
            .Dock = DockStyle.Top,
            .Height = 50,
            .Padding = New Padding(0, 4, 0, 0)
        }

        Dim explain As New Label() With {
            .Text = "‘Restore missing only’ is non-destructive: it writes just the files that are not already on disk, so any edits you have made to existing files are kept." & Environment.NewLine & Environment.NewLine &
                    "‘Reset all to defaults’ overwrites every file with the version shipped in this build. Any local edits will be lost.",
            .AutoSize = False,
            .Dock = DockStyle.Top,
            .Height = 90
        }

        Dim panel As New FlowLayoutPanel() With {
            .Dock = DockStyle.Bottom,
            .FlowDirection = FlowDirection.RightToLeft,
            .Height = 40,
            .Padding = New Padding(0, 4, 0, 0)
        }

        Dim btnCancel As New Button() With {.Text = "Cancel", .AutoSize = True, .DialogResult = DialogResult.Cancel}
        Dim btnResetAll As New Button() With {.Text = "Reset all to defaults", .AutoSize = True}
        Dim btnMissing As New Button() With {.Text = "Restore missing only", .AutoSize = True}

        AddHandler btnMissing.Click, Sub()
                                         Choice = RestoreChoice.MissingOnly
                                         DialogResult = DialogResult.OK
                                         Close()
                                     End Sub
        AddHandler btnResetAll.Click, Sub()
                                          ' Second-chance confirmation because this one is
                                          ' destructive — deliberately harder than the
                                          ' missing-only path so a stray click doesn't wipe
                                          ' every user edit under Includes\snippets\ or
                                          ' Includes\reflective\.
                                          Dim confirm = MessageBox.Show(Me,
                                              "This overwrites every file under Includes\snippets\ and Includes\reflective\ with the version shipped in this build, discarding any edits." & Environment.NewLine & Environment.NewLine & "Proceed?",
                                              "Reset All Includes",
                                              MessageBoxButtons.YesNo,
                                              MessageBoxIcon.Warning,
                                              MessageBoxDefaultButton.Button2)
                                          If confirm = DialogResult.Yes Then
                                              Choice = RestoreChoice.ResetAll
                                              DialogResult = DialogResult.OK
                                              Close()
                                          End If
                                      End Sub

        panel.Controls.Add(btnCancel)
        panel.Controls.Add(btnResetAll)
        panel.Controls.Add(btnMissing)

        Controls.Add(panel)
        Controls.Add(explain)
        Controls.Add(status)
        Controls.Add(header)

        AcceptButton = btnMissing
        CancelButton = btnCancel
    End Sub
End Class
