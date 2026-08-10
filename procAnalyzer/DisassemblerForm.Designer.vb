<Global.Microsoft.VisualBasic.CompilerServices.DesignerGenerated()> _
Partial Class DisassemblerForm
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
        Dim resources As System.ComponentModel.ComponentResourceManager = New System.ComponentModel.ComponentResourceManager(GetType(DisassemblerForm))
        ToolStrip1 = New ToolStrip()
        ToolStripButtonDis = New ToolStripButton()
        ToolStripButtonCG = New ToolStripButton()
        ToolStripSeparator1 = New ToolStripSeparator()
        ToolStripButtonSearch = New ToolStripButton()
        ToolStripButtonExport = New ToolStripButton()
        DgvDis = New DataGridView()
        TreeView1 = New TreeView()
        ToolStripButtonOpen = New ToolStripButton()
        ToolStripSeparator2 = New ToolStripSeparator()
        ToolStrip1.SuspendLayout()
        CType(DgvDis, ComponentModel.ISupportInitialize).BeginInit()
        SuspendLayout()
        ' 
        ' ToolStrip1
        ' 
        ToolStrip1.ImageScalingSize = New Size(24, 24)
        ToolStrip1.Items.AddRange(New ToolStripItem() {ToolStripButtonOpen, ToolStripSeparator2, ToolStripButtonDis, ToolStripButtonCG, ToolStripSeparator1, ToolStripButtonSearch, ToolStripButtonExport})
        ToolStrip1.Location = New Point(0, 0)
        ToolStrip1.Name = "ToolStrip1"
        ToolStrip1.Size = New Size(1348, 34)
        ToolStrip1.TabIndex = 0
        ToolStrip1.Text = "ToolStrip1"
        ' 
        ' ToolStripButtonDis
        ' 
        ToolStripButtonDis.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonDis.Image = CType(resources.GetObject("ToolStripButtonDis.Image"), Image)
        ToolStripButtonDis.ImageTransparentColor = Color.Magenta
        ToolStripButtonDis.Name = "ToolStripButtonDis"
        ToolStripButtonDis.Size = New Size(115, 29)
        ToolStripButtonDis.Text = "Disassembly"
        ' 
        ' ToolStripButtonCG
        ' 
        ToolStripButtonCG.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonCG.Image = CType(resources.GetObject("ToolStripButtonCG.Image"), Image)
        ToolStripButtonCG.ImageTransparentColor = Color.Magenta
        ToolStripButtonCG.Name = "ToolStripButtonCG"
        ToolStripButtonCG.Size = New Size(97, 29)
        ToolStripButtonCG.Text = "Call Graph"
        ' 
        ' ToolStripSeparator1
        ' 
        ToolStripSeparator1.Name = "ToolStripSeparator1"
        ToolStripSeparator1.Size = New Size(6, 34)
        ' 
        ' ToolStripButtonSearch
        ' 
        ToolStripButtonSearch.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonSearch.Image = CType(resources.GetObject("ToolStripButtonSearch.Image"), Image)
        ToolStripButtonSearch.ImageTransparentColor = Color.Magenta
        ToolStripButtonSearch.Name = "ToolStripButtonSearch"
        ToolStripButtonSearch.Size = New Size(106, 29)
        ToolStripButtonSearch.Text = "Search Grid"
        ' 
        ' ToolStripButtonExport
        ' 
        ToolStripButtonExport.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonExport.Image = CType(resources.GetObject("ToolStripButtonExport.Image"), Image)
        ToolStripButtonExport.ImageTransparentColor = Color.Magenta
        ToolStripButtonExport.Name = "ToolStripButtonExport"
        ToolStripButtonExport.Size = New Size(105, 29)
        ToolStripButtonExport.Text = "Export Grid"
        ' 
        ' DgvDis
        ' 
        DgvDis.AllowUserToAddRows = False
        DgvDis.AllowUserToDeleteRows = False
        DgvDis.AllowUserToResizeRows = False
        DgvDis.Anchor = AnchorStyles.Top Or AnchorStyles.Bottom Or AnchorStyles.Left Or AnchorStyles.Right
        DgvDis.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize
        DgvDis.Location = New Point(13, 46)
        DgvDis.Margin = New Padding(3, 4, 3, 4)
        DgvDis.Name = "DgvDis"
        DgvDis.RowHeadersVisible = False
        DgvDis.RowHeadersWidth = 62
        DgvDis.RowTemplate.Height = 28
        DgvDis.SelectionMode = DataGridViewSelectionMode.FullRowSelect
        DgvDis.Size = New Size(1321, 914)
        DgvDis.TabIndex = 1
        DgvDis.VirtualMode = True
        ' 
        ' TreeView1
        ' 
        TreeView1.Anchor = AnchorStyles.Top Or AnchorStyles.Bottom Or AnchorStyles.Left Or AnchorStyles.Right
        TreeView1.Location = New Point(13, 46)
        TreeView1.Margin = New Padding(3, 4, 3, 4)
        TreeView1.Name = "TreeView1"
        TreeView1.Size = New Size(1321, 913)
        TreeView1.TabIndex = 2
        TreeView1.Visible = False
        ' 
        ' ToolStripButtonOpen
        ' 
        ToolStripButtonOpen.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonOpen.Image = CType(resources.GetObject("ToolStripButtonOpen.Image"), Image)
        ToolStripButtonOpen.ImageTransparentColor = Color.Magenta
        ToolStripButtonOpen.Name = "ToolStripButtonOpen"
        ToolStripButtonOpen.Size = New Size(91, 29)
        ToolStripButtonOpen.Text = "Open File"
        ' 
        ' ToolStripSeparator2
        ' 
        ToolStripSeparator2.Name = "ToolStripSeparator2"
        ToolStripSeparator2.Size = New Size(6, 34)
        ' 
        ' DisassemblerForm
        ' 
        AutoScaleDimensions = New SizeF(144F, 144F)
        AutoScaleMode = AutoScaleMode.Dpi
        ClientSize = New Size(1348, 975)
        Controls.Add(ToolStrip1)
        Controls.Add(DgvDis)
        Controls.Add(TreeView1)
        Margin = New Padding(3, 4, 3, 4)
        MinimumSize = New Size(932, 632)
        Name = "DisassemblerForm"
        StartPosition = FormStartPosition.CenterScreen
        Text = "Disassembly"
        ToolStrip1.ResumeLayout(False)
        ToolStrip1.PerformLayout()
        CType(DgvDis, ComponentModel.ISupportInitialize).EndInit()
        ResumeLayout(False)
        PerformLayout()

    End Sub

    Friend WithEvents ToolStrip1 As ToolStrip
    Friend WithEvents ToolStripButtonExport As ToolStripButton
    Friend WithEvents ToolStripButtonSearch As ToolStripButton
    Friend WithEvents DgvDis As DataGridView
    Friend WithEvents ToolStripButtonCG As ToolStripButton
    Friend WithEvents ToolStripSeparator1 As ToolStripSeparator
    Friend WithEvents ToolStripButtonDis As ToolStripButton
    Friend WithEvents TreeView1 As TreeView
    Friend WithEvents ToolStripButtonOpen As ToolStripButton
    Friend WithEvents ToolStripSeparator2 As ToolStripSeparator
End Class
