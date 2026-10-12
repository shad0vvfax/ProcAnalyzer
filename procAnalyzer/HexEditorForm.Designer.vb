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
        ToolStrip1 = New ToolStrip()
        ToolStripButtonOpen = New ToolStripButton()
        ToolStripSeparatorFind = New ToolStripSeparator()
        ToolStripButtonFind = New ToolStripButton()
        ToolStripButtonFindNext = New ToolStripButton()
        DataGridView1 = New DataGridView()
        ToolStrip1.SuspendLayout()
        CType(DataGridView1, ComponentModel.ISupportInitialize).BeginInit()
        SuspendLayout()
        '
        ' ToolStrip1
        '
        ToolStrip1.ImageScalingSize = New Size(24, 24)
        ToolStrip1.Items.AddRange(New ToolStripItem() {ToolStripButtonOpen, ToolStripSeparatorFind, ToolStripButtonFind, ToolStripButtonFindNext})
        ToolStrip1.Location = New Point(0, 0)
        ToolStrip1.Name = "ToolStrip1"
        ToolStrip1.Size = New Size(1299, 34)
        ToolStrip1.TabIndex = 0
        ToolStrip1.Text = "ToolStrip1"
        '
        ' ToolStripButtonOpen
        '
        ToolStripButtonOpen.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonOpen.ImageTransparentColor = Color.Magenta
        ToolStripButtonOpen.Name = "ToolStripButtonOpen"
        ToolStripButtonOpen.Size = New Size(91, 29)
        ToolStripButtonOpen.Text = "Open File"
        '
        ' ToolStripSeparatorFind
        '
        ToolStripSeparatorFind.Name = "ToolStripSeparatorFind"
        '
        ' ToolStripButtonFind
        '
        ToolStripButtonFind.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonFind.ImageTransparentColor = Color.Magenta
        ToolStripButtonFind.Name = "ToolStripButtonFind"
        ToolStripButtonFind.Size = New Size(60, 29)
        ToolStripButtonFind.Text = "Find…"
        ToolStripButtonFind.ToolTipText = "Find bytes / text / UTF-16 (Ctrl+F)"
        '
        ' ToolStripButtonFindNext
        '
        ToolStripButtonFindNext.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonFindNext.ImageTransparentColor = Color.Magenta
        ToolStripButtonFindNext.Name = "ToolStripButtonFindNext"
        ToolStripButtonFindNext.Size = New Size(85, 29)
        ToolStripButtonFindNext.Text = "Find Next"
        ToolStripButtonFindNext.ToolTipText = "Find next match (F3)"
        '
        ' DataGridView1
        '
        DataGridView1.AllowUserToAddRows = False
        DataGridView1.AllowUserToDeleteRows = False
        DataGridView1.AllowUserToResizeRows = False
        DataGridView1.Anchor = AnchorStyles.Top Or AnchorStyles.Bottom Or AnchorStyles.Left Or AnchorStyles.Right
        DataGridView1.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize
        DataGridView1.Location = New Point(15, 46)
        DataGridView1.Margin = New Padding(3, 4, 3, 4)
        DataGridView1.Name = "DataGridView1"
        DataGridView1.ReadOnly = True
        DataGridView1.RowHeadersVisible = False
        DataGridView1.RowHeadersWidth = 62
        DataGridView1.RowTemplate.Height = 28
        DataGridView1.SelectionMode = DataGridViewSelectionMode.FullRowSelect
        DataGridView1.Size = New Size(1272, 786)
        DataGridView1.TabIndex = 1
        DataGridView1.VirtualMode = True
        '
        ' HexEditorForm
        '
        AutoScaleDimensions = New SizeF(144F, 144F)
        AutoScaleMode = AutoScaleMode.Dpi
        ClientSize = New Size(1299, 845)
        Controls.Add(DataGridView1)
        Controls.Add(ToolStrip1)
        Margin = New Padding(3, 4, 3, 4)
        MinimumSize = New Size(932, 632)
        Name = "HexEditorForm"
        StartPosition = FormStartPosition.CenterScreen
        Text = "Hex Editor"
        ToolStrip1.ResumeLayout(False)
        ToolStrip1.PerformLayout()
        CType(DataGridView1, ComponentModel.ISupportInitialize).EndInit()
        ResumeLayout(False)
        PerformLayout()

    End Sub

    Friend WithEvents ToolStrip1 As ToolStrip
    Friend WithEvents ToolStripButtonOpen As ToolStripButton
    Friend WithEvents ToolStripSeparatorFind As ToolStripSeparator
    Friend WithEvents ToolStripButtonFind As ToolStripButton
    Friend WithEvents ToolStripButtonFindNext As ToolStripButton
    Friend WithEvents DataGridView1 As DataGridView
End Class
