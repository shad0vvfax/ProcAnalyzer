Option Strict On
Option Infer On

Imports System.IO
Imports ScintillaNET

' Reusable Scintilla-based text-file editor.  Used first by the "Open
' Settings File" flow to view/edit Includes\settings.json, but written
' generically so any caller can point it at another text file (Yara
' rule set, snippet template, notes, whatever) without a new form.
'
' Constructor knobs:
'   path                 — file to open (required).  If it doesn't exist
'                          and no defaultTemplate is supplied, the editor
'                          opens with an empty buffer.  When
'                          defaultTemplate is supplied and the file is
'                          missing, the editor is seeded with the
'                          template so the first Save creates the file.
'   title                — window title.  Empty ⇒ derived from the path.
'   onSaved              — invoked (on the UI thread) after a successful
'                          Save with the file path.  Use it to hook a
'                          post-save reload — e.g. AppSettings.Reload().
'   defaultTemplate      — when non-empty, adds a "Restore Defaults"
'                          button that replaces the editor buffer with
'                          this string (the operator still has to Save
'                          to write it to disk).
'   restoreButtonLabel   — label for the Restore button; defaults to
'                          "Restore Defaults".
Public Class TextFileEditorForm
    Inherits Form

    Private ReadOnly _path As String
    Private ReadOnly _editor As Scintilla
    Private WithEvents _btnSave As Button
    Private WithEvents _btnRestore As Button
    Private WithEvents _btnClose As Button
    Private _originalText As String = ""
    Private ReadOnly _onSaved As Action(Of String)
    Private ReadOnly _defaultTemplate As String

    Public Sub New(path As String,
                    Optional title As String = "",
                    Optional onSaved As Action(Of String) = Nothing,
                    Optional defaultTemplate As String = "",
                    Optional restoreButtonLabel As String = "Restore Defaults")
        _path = path
        _onSaved = onSaved
        _defaultTemplate = If(defaultTemplate, "")

        Me.Text = If(String.IsNullOrEmpty(title), $"Editor — {path}", title)
        Me.Size = New Size(900, 640)
        Me.MinimumSize = New Size(480, 320)
        Me.StartPosition = FormStartPosition.CenterParent
        Me.AutoScaleMode = AutoScaleMode.Dpi

        _editor = CodeEditor.Create(editable:=True)
        _editor.Dock = DockStyle.Fill

        Dim btnPanel As New FlowLayoutPanel() With {
            .Dock = DockStyle.Bottom,
            .FlowDirection = FlowDirection.RightToLeft,
            .Height = 40,
            .Padding = New Padding(6)
        }
        _btnClose = New Button() With {.Text = "Close", .AutoSize = True, .Margin = New Padding(4, 4, 0, 4)}
        _btnSave = New Button() With {.Text = "Save", .AutoSize = True, .Margin = New Padding(4, 4, 0, 4)}
        btnPanel.Controls.Add(_btnClose)
        btnPanel.Controls.Add(_btnSave)

        If _defaultTemplate.Length > 0 Then
            ' Restore lives left of Save/Close so it isn't the default
            ' focus target — it overwrites the buffer, so we don't want
            ' an accidental Enter press to hit it.
            _btnRestore = New Button() With {.Text = restoreButtonLabel, .AutoSize = True, .Margin = New Padding(4, 4, 0, 4)}
            btnPanel.Controls.Add(_btnRestore)
        End If

        Me.Controls.Add(_editor)
        Me.Controls.Add(btnPanel)

        LoadFileText()
    End Sub

    ' Reads the file into the editor if it exists; when it doesn't and a
    ' default template was supplied, seeds the buffer with the template.
    ' Either way the original-text baseline is set to whatever the editor
    ' shows, so the unsaved-changes check fires only after a user edit.
    Private Sub LoadFileText()
        Try
            Dim text As String
            If File.Exists(_path) Then
                text = File.ReadAllText(_path)
            ElseIf _defaultTemplate.Length > 0 Then
                text = _defaultTemplate
                AppUtils.Log("TextEditor", $"{_path} missing — pre-loaded default template (Save to create).")
            Else
                text = ""
            End If
            _originalText = text
            CodeEditor.SetText(_editor, text)
        Catch ex As Exception
            MessageBox.Show(Me, $"Failed to read {_path}: {ex.Message}",
                            "Open File", MessageBoxButtons.OK, MessageBoxIcon.Warning)
            AppUtils.Log("TextEditor", $"read failed: {ex.Message}")
        End Try
    End Sub

    Private Sub BtnSave_Click(sender As Object, e As EventArgs) Handles _btnSave.Click
        Try
            ' Match AppSettings.TryLoadFile's reader convention: UTF-8
            ' without BOM.  Generic enough for other text files too —
            ' none of ProcAnalyzer's read paths care about BOMs, but
            ' external tools sometimes do.
            Dim dir = Path.GetDirectoryName(_path)
            If Not String.IsNullOrEmpty(dir) AndAlso Not Directory.Exists(dir) Then
                Directory.CreateDirectory(dir)
            End If
            File.WriteAllText(_path, _editor.Text, New Text.UTF8Encoding(encoderShouldEmitUTF8Identifier:=False))
            _originalText = _editor.Text
            AppUtils.Log("TextEditor", $"saved: {_path}")
            _onSaved?.Invoke(_path)
        Catch ex As Exception
            MessageBox.Show(Me, $"Failed to save: {ex.Message}",
                            "Save File", MessageBoxButtons.OK, MessageBoxIcon.Warning)
            AppUtils.Log("TextEditor", $"save failed: {ex.Message}")
        End Try
    End Sub

    Private Sub BtnRestore_Click(sender As Object, e As EventArgs) Handles _btnRestore.Click
        If _defaultTemplate.Length = 0 Then Return
        Dim answer = MessageBox.Show(Me,
            "Replace the current editor contents with the shipped default template?" & vbCrLf & vbCrLf &
            "Nothing is written to disk until you click Save.",
            "Restore Defaults",
            MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2)
        If answer <> DialogResult.Yes Then Return
        CodeEditor.SetText(_editor, _defaultTemplate)
    End Sub

    Private Sub BtnClose_Click(sender As Object, e As EventArgs) Handles _btnClose.Click
        Me.Close()
    End Sub

    Protected Overrides Sub OnFormClosing(e As FormClosingEventArgs)
        ' Prompt on unsaved changes for any close reason other than an
        ' already-in-progress Application.Exit (that path is unattended,
        ' and a modal MessageBox there would deadlock the shutdown).
        If _editor IsNot Nothing AndAlso
           Not String.Equals(_editor.Text, _originalText, StringComparison.Ordinal) AndAlso
           e.CloseReason <> CloseReason.ApplicationExitCall Then
            Dim answer = MessageBox.Show(Me,
                "File has unsaved changes.  Discard them?",
                "Unsaved changes",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2)
            If answer <> DialogResult.Yes Then
                e.Cancel = True
                Return
            End If
        End If
        MyBase.OnFormClosing(e)
    End Sub

End Class
