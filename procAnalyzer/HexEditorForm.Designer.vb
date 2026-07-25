<Global.Microsoft.VisualBasic.CompilerServices.DesignerGenerated()> _
Partial Class HexEditorForm
    Inherits System.Windows.Forms.Form

    'Form overrides dispose to clean up the component list.
    <System.Diagnostics.DebuggerNonUserCode()> _
    Protected Overrides Sub Dispose(ByVal disposing As Boolean)
        Try
            If disposing AndAlso components IsNot Nothing Then
                components.Dispose()
            End If
        Finally
            MyBase.Dispose(disposing)
        End Try
    End Sub

    'Required by the Windows Form Designer
    Private components As System.ComponentModel.IContainer

    'NOTE: The following procedure is required by the Windows Form Designer
    'It can be modified using the Windows Form Designer.  
    'Do not modify it using the code editor.
    <System.Diagnostics.DebuggerStepThrough()> _
    Private Sub InitializeComponent()
        DataGridView1 = New DataGridView()
        OpenFileButton = New Button()
        TextBoxFilename = New TextBox()
        CType(DataGridView1, ComponentModel.ISupportInitialize).BeginInit()
        SuspendLayout()
        ' 
        ' DataGridView1
        ' 
        DataGridView1.AllowUserToAddRows = False
        DataGridView1.AllowUserToDeleteRows = False
        DataGridView1.AllowUserToResizeRows = False
        DataGridView1.Anchor = AnchorStyles.Top Or AnchorStyles.Bottom Or AnchorStyles.Left Or AnchorStyles.Right
        DataGridView1.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize
        DataGridView1.Location = New Point(15, 66)
        DataGridView1.Margin = New Padding(3, 4, 3, 4)
        DataGridView1.Name = "DataGridView1"
        DataGridView1.ReadOnly = True
        DataGridView1.RowHeadersVisible = False
        DataGridView1.RowHeadersWidth = 62
        DataGridView1.RowTemplate.Height = 28
        DataGridView1.SelectionMode = DataGridViewSelectionMode.FullRowSelect
        DataGridView1.Size = New Size(1272, 766)
        DataGridView1.TabIndex = 0
        DataGridView1.VirtualMode = True
        ' 
        ' OpenFileButton
        ' 
        OpenFileButton.Location = New Point(12, 13)
        OpenFileButton.Margin = New Padding(3, 4, 3, 4)
        OpenFileButton.Name = "OpenFileButton"
        OpenFileButton.Size = New Size(149, 45)
        OpenFileButton.TabIndex = 1
        OpenFileButton.Text = "Open File"
        OpenFileButton.UseVisualStyleBackColor = True
        ' 
        ' TextBoxFilename
        ' 
        TextBoxFilename.Anchor = AnchorStyles.Top Or AnchorStyles.Left Or AnchorStyles.Right
        TextBoxFilename.Location = New Point(167, 13)
        TextBoxFilename.Margin = New Padding(3, 4, 3, 4)
        TextBoxFilename.Name = "TextBoxFilename"
        TextBoxFilename.ReadOnly = True
        TextBoxFilename.Size = New Size(1118, 31)
        TextBoxFilename.TabIndex = 2
        ' 
        ' HexEditorForm
        ' 
        AutoScaleDimensions = New SizeF(144F, 144F)
        AutoScaleMode = AutoScaleMode.Dpi
        ClientSize = New Size(1299, 845)
        Controls.Add(TextBoxFilename)
        Controls.Add(OpenFileButton)
        Controls.Add(DataGridView1)
        Margin = New Padding(3, 4, 3, 4)
        MinimumSize = New Size(932, 632)
        Name = "HexEditorForm"
        StartPosition = FormStartPosition.CenterScreen
        Text = "Hex Editor"
        CType(DataGridView1, ComponentModel.ISupportInitialize).EndInit()
        ResumeLayout(False)
        PerformLayout()

    End Sub

    Friend WithEvents DataGridView1 As DataGridView
    Friend WithEvents OpenFileButton As Button
    Friend WithEvents TextBoxFilename As TextBox
End Class
