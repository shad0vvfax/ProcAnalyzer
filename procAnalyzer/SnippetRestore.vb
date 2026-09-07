Option Strict On
Option Infer On

Imports System.IO
Imports System.Reflection
Imports System.Windows.Forms

' Extracts snippet source files embedded in the ProcAnalyzer assembly back
' to Includes\snippets\ next to the exe.  Every file under that folder is
' embedded at build time (see the <EmbeddedResource Include="Includes\
' snippets\*.*"> block in procAnalyzer.vbproj), so this module is the
' authoritative "what shipped with this build" source for the restore flow
' invoked from MainAppForm → More… → App Settings → Restore Snippets.
'
' Why this exists: a handful of files under Includes\snippets\ are load-
' bearing for in-app features that don't look like snippets at all —
'
'   * api_tracer.cpp / msg_capture.cpp — compiled on demand by
'     ApiTracer.vb / MsgCaptureSession.vb; deleting them silently breaks
'     the live API tracer and window-message capture.
'   * direct_syscall.asm / indirect_syscall.asm (+ their _x86 twins) —
'     CompileAndRun.EnsureSyscallDispatchLib refuses to build the syscall-
'     dispatch .lib without them, disabling every snippet that references
'     DirectSyscall / IndirectSyscall.
'   * SnippetContract.h / SnippetManualMap.h — #included by every snippet
'     template; without them nothing compiles at all.
'   * inline_hook.h — #included by api_tracer.cpp.
'   * direct_syscall.cpp / indirect_syscall.cpp — SyscallViewer's right-
'     click "Open in Call Form" loads these as templates.
'
' The rest (dir_list.cpp, file_info.cpp, etc.) are user-facing sample
' snippets — losing them only trims the starter library.  The restore
' flow doesn't distinguish between the two categories: it treats every
' embedded resource as equally restorable, which is what a user pressing
' "Restore Snippets" would expect.
Public Module SnippetRestore

    ' Every embedded snippet resource is stamped with this prefix (see the
    ' <LogicalName>ProcAnalyzer.Snippets.%(Filename)%(Extension)</LogicalName>
    ' in the .vbproj).  Keeping the prefix in one place so a future rename
    ' only has to be changed here + the .vbproj.
    Private Const ResourcePrefix As String = "ProcAnalyzer.Snippets."

    Public Class RestoreResult
        Public Property Written As New List(Of String)()
        Public Property Skipped As New List(Of String)()
        Public Property Failed As New List(Of (FileName As String, Reason As String))()

        Public ReadOnly Property Total As Integer
            Get
                Return Written.Count + Skipped.Count + Failed.Count
            End Get
        End Property
    End Class

    ' Absolute path of the on-disk snippets folder next to the running exe.
    ' Returns "" when the entry-assembly location can't be resolved (e.g.
    ' single-file publish edge cases) — every callsite treats that as a
    ' hard failure and shows a message rather than silently writing to
    ' whatever CurrentDirectory happens to be.
    Public Function GetSnippetsDirectory() As String
        Dim exeDir = Path.GetDirectoryName(Assembly.GetEntryAssembly()?.Location)
        If String.IsNullOrEmpty(exeDir) Then Return String.Empty
        Return Path.Combine(exeDir, "Includes", "snippets")
    End Function

    ' Names of every snippet file embedded in this build — the .vbproj's
    ' wildcarded <EmbeddedResource Include="Includes\snippets\*.*">
    ' determines the set, and there's no manual list to keep in sync.
    Public Function GetEmbeddedFileNames() As IEnumerable(Of String)
        Dim asm = Assembly.GetExecutingAssembly()
        Dim names As New List(Of String)()
        For Each resName In asm.GetManifestResourceNames()
            If resName.StartsWith(ResourcePrefix, StringComparison.Ordinal) Then
                names.Add(resName.Substring(ResourcePrefix.Length))
            End If
        Next
        names.Sort(StringComparer.OrdinalIgnoreCase)
        Return names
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
        Dim destDir = GetSnippetsDirectory()
        If String.IsNullOrEmpty(destDir) Then
            result.Failed.Add(("(all)", "Could not resolve the exe's Includes\snippets directory."))
            AppUtils.DebugLog("Snippets", "Restore aborted: exe location unresolved.", debugAction)
            Return result
        End If

        Try
            Directory.CreateDirectory(destDir)
        Catch ex As Exception
            result.Failed.Add(("(all)", $"Could not create '{destDir}': {ex.Message}"))
            AppUtils.DebugLog("Snippets", $"Restore aborted: {ex.Message}", debugAction)
            Return result
        End Try

        Dim asm = Assembly.GetExecutingAssembly()
        For Each resName In asm.GetManifestResourceNames()
            If Not resName.StartsWith(ResourcePrefix, StringComparison.Ordinal) Then Continue For
            Dim fileName = resName.Substring(ResourcePrefix.Length)
            Dim destPath = Path.Combine(destDir, fileName)

            If Not overwrite AndAlso File.Exists(destPath) Then
                result.Skipped.Add(fileName)
                Continue For
            End If

            Try
                ' Byte-level copy so .asm / .h / .cpp all round-trip
                ' identically regardless of encoding — no StreamReader-
                ' followed-by-WriteAllText that would rewrite the BOM or
                ' collapse CRLF into LF on any of these source files.
                Using resStream = asm.GetManifestResourceStream(resName)
                    If resStream Is Nothing Then
                        result.Failed.Add((fileName, "GetManifestResourceStream returned Nothing."))
                        Continue For
                    End If
                    Using fs As New FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.None)
                        resStream.CopyTo(fs)
                    End Using
                End Using
                result.Written.Add(fileName)
            Catch ex As Exception
                result.Failed.Add((fileName, ex.Message))
            End Try
        Next

        AppUtils.DebugLog("Snippets",
            $"Restore ({If(overwrite, "reset all", "missing only")}): " &
            $"{result.Written.Count} written, {result.Skipped.Count} skipped, {result.Failed.Count} failed.",
            debugAction)
        Return result
    End Function

End Module

' Small modal picker for the MainAppForm → More… → App Settings → Restore
' Snippets flow.  Two-button choice with a status line above so the user
' sees exactly how many files are on disk and how many the current build
' embeds before they pick.  Kept inline here (rather than as a .Designer
' pair) because it's a five-control transient dialog with no persistent
' state — a full Designer file would be more overhead than the form itself.
Friend Class RestoreSnippetsDialog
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

    Public Sub New(embeddedCount As Integer, presentCount As Integer, destDir As String)
        Text = "Restore Snippets"
        FormBorderStyle = FormBorderStyle.FixedDialog
        MinimizeBox = False
        MaximizeBox = False
        StartPosition = FormStartPosition.CenterParent
        ShowInTaskbar = False
        ClientSize = New Size(560, 260)
        Padding = New Padding(12)

        Dim missing As Integer = Math.Max(0, embeddedCount - presentCount)

        ' AutoEllipsis + tooltip so a path that still wraps past two lines
        ' truncates cleanly with "..." and shows the full path on hover
        ' rather than silently clipping at the label's bottom edge.
        Dim header As New Label() With {
            .Text = $"Snippets folder: {destDir}",
            .AutoSize = False,
            .Dock = DockStyle.Top,
            .Height = 60,
            .AutoEllipsis = True,
            .Font = New Font(SystemFonts.MessageBoxFont.FontFamily, 8.5F, FontStyle.Regular)
        }
        Dim tip As New ToolTip()
        tip.SetToolTip(header, destDir)

        Dim status As New Label() With {
            .Text = $"{embeddedCount} snippet file(s) shipped with this build, {presentCount} currently present on disk, {missing} missing.",
            .AutoSize = False,
            .Dock = DockStyle.Top,
            .Height = 32,
            .Padding = New Padding(0, 4, 0, 0)
        }

        Dim explain As New Label() With {
            .Text = "‘Restore missing only’ is non-destructive: it writes just the files that are not already on disk, so any edits you have made to existing snippets are kept." & Environment.NewLine & Environment.NewLine &
                    "‘Reset all to defaults’ overwrites every snippet file with the version shipped in this build. Any local edits will be lost.",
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
                                          ' every user edit under Includes\snippets\.
                                          Dim confirm = MessageBox.Show(Me,
                                              "This overwrites every snippet file under Includes\snippets\ with the version shipped in this build, discarding any edits." & Environment.NewLine & Environment.NewLine & "Proceed?",
                                              "Reset All Snippets",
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
