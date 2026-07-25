<Global.Microsoft.VisualBasic.CompilerServices.DesignerGenerated()>
Partial Class SnippetCallForm
    Inherits System.Windows.Forms.Form

    <System.Diagnostics.DebuggerNonUserCode()>
    Protected Overrides Sub Dispose(ByVal disposing As Boolean)
        Try
            If disposing AndAlso components IsNot Nothing Then
                components.Dispose()
            End If
        Finally
            MyBase.Dispose(disposing)
        End Try
    End Sub

    Private components As System.ComponentModel.IContainer

    <System.Diagnostics.DebuggerStepThrough()>
    Private Sub InitializeComponent()
        LabelModeHint = New Label()
        ButtonCall = New Button()
        TextBoxOutput = New TextBox()
        ButtonSaveParams = New Button()
        ButtonLoadParams = New Button()
        ButtonCopyLog = New Button()
        ButtonFlagsRef = New Button()
        TabPageResolved = New TabPage()
        PanelResolvedParams = New Panel()
        TabPage1 = New TabPage()
        RtfHelpFile = New RichTextBox()
        TabControlArgs = New TabControl()
        TabPageResolved.SuspendLayout()
        TabPage1.SuspendLayout()
        TabControlArgs.SuspendLayout()
        SuspendLayout()
        ' 
        ' LabelModeHint
        ' 
        LabelModeHint.Font = New Font("Segoe UI", 8.5F, FontStyle.Italic)
        LabelModeHint.ForeColor = Color.DimGray
        LabelModeHint.Location = New Point(10, 9)
        LabelModeHint.Name = "LabelModeHint"
        LabelModeHint.Size = New Size(1162, 45)
        LabelModeHint.TabIndex = 4
        LabelModeHint.Text = "Select a tab to choose the argument mode."
        ' 
        ' ButtonCall
        ' 
        ButtonCall.Anchor = AnchorStyles.Bottom Or AnchorStyles.Left
        ButtonCall.Location = New Point(13, 662)
        ButtonCall.Margin = New Padding(3, 4, 3, 4)
        ButtonCall.Name = "ButtonCall"
        ButtonCall.Size = New Size(144, 40)
        ButtonCall.TabIndex = 6
        ButtonCall.Text = "Call Function"
        ButtonCall.UseVisualStyleBackColor = True
        ' 
        ' TextBoxOutput
        ' 
        TextBoxOutput.Anchor = AnchorStyles.Bottom Or AnchorStyles.Left Or AnchorStyles.Right
        TextBoxOutput.BackColor = Color.White
        TextBoxOutput.Font = New Font("Courier New", 9F, FontStyle.Regular, GraphicsUnit.Point, CByte(0))
        TextBoxOutput.ForeColor = Color.Black
        TextBoxOutput.Location = New Point(13, 710)
        TextBoxOutput.Margin = New Padding(3, 4, 3, 4)
        TextBoxOutput.Multiline = True
        TextBoxOutput.Name = "TextBoxOutput"
        TextBoxOutput.ReadOnly = True
        TextBoxOutput.ScrollBars = ScrollBars.Both
        TextBoxOutput.Size = New Size(1165, 289)
        TextBoxOutput.TabIndex = 8
        TextBoxOutput.WordWrap = False
        ' 
        ' ButtonSaveParams
        ' 
        ButtonSaveParams.Anchor = AnchorStyles.Bottom Or AnchorStyles.Left
        ButtonSaveParams.Location = New Point(163, 662)
        ButtonSaveParams.Margin = New Padding(3, 4, 3, 4)
        ButtonSaveParams.Name = "ButtonSaveParams"
        ButtonSaveParams.Size = New Size(144, 40)
        ButtonSaveParams.TabIndex = 9
        ButtonSaveParams.Text = "Save Snippet"
        ButtonSaveParams.UseVisualStyleBackColor = True
        ' 
        ' ButtonLoadParams
        ' 
        ButtonLoadParams.Anchor = AnchorStyles.Bottom Or AnchorStyles.Left
        ButtonLoadParams.Location = New Point(313, 662)
        ButtonLoadParams.Margin = New Padding(3, 4, 3, 4)
        ButtonLoadParams.Name = "ButtonLoadParams"
        ButtonLoadParams.Size = New Size(144, 40)
        ButtonLoadParams.TabIndex = 10
        ButtonLoadParams.Text = "Load Snippet"
        ButtonLoadParams.UseVisualStyleBackColor = True
        ' 
        ' ButtonCopyLog
        ' 
        ButtonCopyLog.Anchor = AnchorStyles.Bottom Or AnchorStyles.Left
        ButtonCopyLog.Location = New Point(613, 662)
        ButtonCopyLog.Margin = New Padding(3, 4, 3, 4)
        ButtonCopyLog.Name = "ButtonCopyLog"
        ButtonCopyLog.Size = New Size(144, 40)
        ButtonCopyLog.TabIndex = 11
        ButtonCopyLog.Text = "Copy Log"
        ButtonCopyLog.UseVisualStyleBackColor = True
        ' 
        ' ButtonFlagsRef
        ' 
        ButtonFlagsRef.Anchor = AnchorStyles.Bottom Or AnchorStyles.Left
        ButtonFlagsRef.Location = New Point(463, 662)
        ButtonFlagsRef.Margin = New Padding(3, 4, 3, 4)
        ButtonFlagsRef.Name = "ButtonFlagsRef"
        ButtonFlagsRef.Size = New Size(144, 40)
        ButtonFlagsRef.TabIndex = 12
        ButtonFlagsRef.Text = "Flags Ref."
        ButtonFlagsRef.UseVisualStyleBackColor = True
        ' 
        ' TabPageResolved
        ' 
        TabPageResolved.Controls.Add(PanelResolvedParams)
        TabPageResolved.Location = New Point(4, 34)
        TabPageResolved.Margin = New Padding(3, 4, 3, 4)
        TabPageResolved.Name = "TabPageResolved"
        TabPageResolved.Size = New Size(1158, 558)
        TabPageResolved.TabIndex = 0
        TabPageResolved.Text = "Snippet"
        TabPageResolved.UseVisualStyleBackColor = True
        ' 
        ' PanelResolvedParams
        ' 
        PanelResolvedParams.Anchor = AnchorStyles.Top Or AnchorStyles.Bottom Or AnchorStyles.Left Or AnchorStyles.Right
        PanelResolvedParams.AutoScroll = True
        PanelResolvedParams.BackColor = Color.Black
        PanelResolvedParams.ForeColor = Color.White
        PanelResolvedParams.Location = New Point(3, 4)
        PanelResolvedParams.Margin = New Padding(3, 4, 3, 4)
        PanelResolvedParams.Name = "PanelResolvedParams"
        PanelResolvedParams.Size = New Size(1152, 550)
        PanelResolvedParams.TabIndex = 0
        ' 
        ' TabPage1
        ' 
        TabPage1.Controls.Add(RtfHelpFile)
        TabPage1.Location = New Point(4, 34)
        TabPage1.Margin = New Padding(3, 4, 3, 4)
        TabPage1.Name = "TabPage1"
        TabPage1.Size = New Size(1158, 558)
        TabPage1.TabIndex = 3
        TabPage1.Text = "Help"
        TabPage1.UseVisualStyleBackColor = True
        ' 
        ' RtfHelpFile
        ' 
        RtfHelpFile.Anchor = AnchorStyles.Top Or AnchorStyles.Bottom Or AnchorStyles.Left Or AnchorStyles.Right
        RtfHelpFile.Font = New Font("Courier New", 9F, FontStyle.Regular, GraphicsUnit.Point, CByte(0))
        RtfHelpFile.Location = New Point(3, 4)
        RtfHelpFile.Margin = New Padding(3, 4, 3, 4)
        RtfHelpFile.Name = "RtfHelpFile"
        RtfHelpFile.ReadOnly = True
        RtfHelpFile.Size = New Size(1152, 550)
        RtfHelpFile.TabIndex = 0
        RtfHelpFile.Text = ""
        ' 
        ' TabControlArgs
        ' 
        TabControlArgs.Anchor = AnchorStyles.Top Or AnchorStyles.Bottom Or AnchorStyles.Left Or AnchorStyles.Right
        TabControlArgs.Controls.Add(TabPage1)
        TabControlArgs.Controls.Add(TabPageResolved)
        TabControlArgs.Location = New Point(10, 58)
        TabControlArgs.Margin = New Padding(3, 4, 3, 4)
        TabControlArgs.Name = "TabControlArgs"
        TabControlArgs.SelectedIndex = 0
        TabControlArgs.Size = New Size(1166, 596)
        TabControlArgs.TabIndex = 5
        ' 
        ' SnippetCallForm
        ' 
        AutoScaleDimensions = New SizeF(144F, 144F)
        AutoScaleMode = AutoScaleMode.Dpi
        ClientSize = New Size(1192, 1015)
        Controls.Add(ButtonFlagsRef)
        Controls.Add(ButtonCopyLog)
        Controls.Add(ButtonLoadParams)
        Controls.Add(ButtonSaveParams)
        Controls.Add(LabelModeHint)
        Controls.Add(TabControlArgs)
        Controls.Add(ButtonCall)
        Controls.Add(TextBoxOutput)
        Margin = New Padding(3, 4, 3, 4)
        MinimumSize = New Size(798, 961)
        Name = "SnippetCallForm"
        StartPosition = FormStartPosition.CenterScreen
        Text = "Snippet Call Form"
        TabPageResolved.ResumeLayout(False)
        TabPage1.ResumeLayout(False)
        TabControlArgs.ResumeLayout(False)
        ResumeLayout(False)
        PerformLayout()

    End Sub
    Friend WithEvents LabelModeHint As Label
    Friend WithEvents ButtonCall As Button
    Friend WithEvents TextBoxOutput As TextBox
    Friend WithEvents ButtonSaveParams As Button
    Friend WithEvents ButtonLoadParams As Button
    Friend WithEvents ButtonCopyLog As Button
    Friend WithEvents ButtonFlagsRef As Button
    Friend WithEvents TabPageResolved As TabPage
    Friend WithEvents PanelResolvedParams As Panel
    Friend WithEvents TabPage1 As TabPage
    Friend WithEvents RtfHelpFile As RichTextBox
    Friend WithEvents TabControlArgs As TabControl
End Class
