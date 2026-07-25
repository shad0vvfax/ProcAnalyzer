<Global.Microsoft.VisualBasic.CompilerServices.DesignerGenerated()>
Partial Class DisplayForm
    Inherits System.Windows.Forms.Form

    'Form overrides dispose to clean up the component list.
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

    'Required by the Windows Form Designer
    Private components As System.ComponentModel.IContainer

    'NOTE: The following procedure is required by the Windows Form Designer
    'It can be modified using the Windows Form Designer.  
    'Do not modify it using the code editor.
    <System.Diagnostics.DebuggerStepThrough()>
    Private Sub InitializeComponent()
        Dim resources As System.ComponentModel.ComponentResourceManager = New System.ComponentModel.ComponentResourceManager(GetType(DisplayForm))
        ToolStrip1 = New ToolStrip()
        ToolStripButtonModules = New ToolStripButton()
        ToolStripButtonHandles = New ToolStripButton()
        ToolStripButtonThreads = New ToolStripButton()
        ToolStripButtonMemRegions = New ToolStripButton()
        ToolStripButtonNetwork = New ToolStripButton()
        ToolStripButtonPEInfo = New ToolStripButton()
        ToolStripSeparator3 = New ToolStripSeparator()
        ToolStripButtonSearch = New ToolStripButton()
        ToolStripButtonExportDgv2 = New ToolStripButton()
        ToolStripSeparator4 = New ToolStripSeparator()
        Dgv2 = New DataGridView()
        ToolStrip1.SuspendLayout()
        CType(Dgv2, ComponentModel.ISupportInitialize).BeginInit()
        SuspendLayout()
        ' 
        ' ToolStrip1
        ' 
        ToolStrip1.ImageScalingSize = New Size(24, 24)
        ToolStrip1.Items.AddRange(New ToolStripItem() {ToolStripButtonModules, ToolStripButtonHandles, ToolStripButtonThreads, ToolStripButtonMemRegions, ToolStripButtonNetwork, ToolStripButtonPEInfo, ToolStripSeparator3, ToolStripButtonSearch, ToolStripButtonExportDgv2, ToolStripSeparator4})
        ToolStrip1.Location = New Point(0, 0)
        ToolStrip1.Name = "ToolStrip1"
        ToolStrip1.Size = New Size(1326, 34)
        ToolStrip1.TabIndex = 5
        ToolStrip1.Text = "ToolStrip1"
        ' 
        ' ToolStripButtonModules
        ' 
        ToolStripButtonModules.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonModules.Image = CType(resources.GetObject("ToolStripButtonModules.Image"), Image)
        ToolStripButtonModules.ImageTransparentColor = Color.Magenta
        ToolStripButtonModules.Name = "ToolStripButtonModules"
        ToolStripButtonModules.Size = New Size(85, 29)
        ToolStripButtonModules.Text = "Modules"
        ToolStripButtonModules.ToolTipText = "Modules (Current Process)"
        ' 
        ' ToolStripButtonHandles
        ' 
        ToolStripButtonHandles.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonHandles.Image = CType(resources.GetObject("ToolStripButtonHandles.Image"), Image)
        ToolStripButtonHandles.ImageTransparentColor = Color.Magenta
        ToolStripButtonHandles.Name = "ToolStripButtonHandles"
        ToolStripButtonHandles.Size = New Size(80, 29)
        ToolStripButtonHandles.Text = "Handles"
        ToolStripButtonHandles.ToolTipText = "Handles (Current Process)"
        ' 
        ' ToolStripButtonThreads
        ' 
        ToolStripButtonThreads.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonThreads.Image = CType(resources.GetObject("ToolStripButtonThreads.Image"), Image)
        ToolStripButtonThreads.ImageTransparentColor = Color.Magenta
        ToolStripButtonThreads.Name = "ToolStripButtonThreads"
        ToolStripButtonThreads.Size = New Size(78, 29)
        ToolStripButtonThreads.Text = "Threads"
        ToolStripButtonThreads.ToolTipText = "Threads (Current Process)"
        ' 
        ' ToolStripButtonMemRegions
        ' 
        ToolStripButtonMemRegions.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonMemRegions.Image = CType(resources.GetObject("ToolStripButtonMemRegions.Image"), Image)
        ToolStripButtonMemRegions.ImageTransparentColor = Color.Magenta
        ToolStripButtonMemRegions.Name = "ToolStripButtonMemRegions"
        ToolStripButtonMemRegions.Size = New Size(125, 29)
        ToolStripButtonMemRegions.Text = "Mem Regions"
        ToolStripButtonMemRegions.ToolTipText = "Mem Regions (Current Process)"
        ' 
        ' ToolStripButtonNetwork
        ' 
        ToolStripButtonNetwork.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonNetwork.Image = CType(resources.GetObject("ToolStripButtonNetwork.Image"), Image)
        ToolStripButtonNetwork.ImageTransparentColor = Color.Magenta
        ToolStripButtonNetwork.Name = "ToolStripButtonNetwork"
        ToolStripButtonNetwork.Size = New Size(83, 29)
        ToolStripButtonNetwork.Text = "Network"
        ToolStripButtonNetwork.ToolTipText = "Network (Current Process)"
        ' 
        ' ToolStripButtonPEInfo
        ' 
        ToolStripButtonPEInfo.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonPEInfo.Image = CType(resources.GetObject("ToolStripButtonPEInfo.Image"), Image)
        ToolStripButtonPEInfo.ImageTransparentColor = Color.Magenta
        ToolStripButtonPEInfo.Name = "ToolStripButtonPEInfo"
        ToolStripButtonPEInfo.Size = New Size(72, 29)
        ToolStripButtonPEInfo.Text = "PE Info"
        ToolStripButtonPEInfo.ToolTipText = "PE Info (Current Process)"
        ' 
        ' ToolStripSeparator3
        ' 
        ToolStripSeparator3.Name = "ToolStripSeparator3"
        ToolStripSeparator3.Size = New Size(6, 34)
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
        ' ToolStripButtonExportDgv2
        ' 
        ToolStripButtonExportDgv2.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonExportDgv2.Image = CType(resources.GetObject("ToolStripButtonExportDgv2.Image"), Image)
        ToolStripButtonExportDgv2.ImageTransparentColor = Color.Magenta
        ToolStripButtonExportDgv2.Name = "ToolStripButtonExportDgv2"
        ToolStripButtonExportDgv2.Size = New Size(105, 29)
        ToolStripButtonExportDgv2.Text = "Export Grid"
        ' 
        ' ToolStripSeparator4
        ' 
        ToolStripSeparator4.Name = "ToolStripSeparator4"
        ToolStripSeparator4.Size = New Size(6, 34)
        ' 
        ' Dgv2
        ' 
        Dgv2.AllowUserToAddRows = False
        Dgv2.AllowUserToDeleteRows = False
        Dgv2.AllowUserToResizeRows = False
        Dgv2.Anchor = AnchorStyles.Top Or AnchorStyles.Bottom Or AnchorStyles.Left Or AnchorStyles.Right
        Dgv2.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize
        Dgv2.Location = New Point(13, 51)
        Dgv2.Margin = New Padding(3, 4, 3, 4)
        Dgv2.Name = "Dgv2"
        Dgv2.ReadOnly = True
        Dgv2.RowHeadersVisible = False
        Dgv2.RowHeadersWidth = 62
        Dgv2.RowTemplate.Height = 28
        Dgv2.SelectionMode = DataGridViewSelectionMode.FullRowSelect
        Dgv2.Size = New Size(1299, 779)
        Dgv2.TabIndex = 7
        ' 
        ' DisplayForm
        ' 
        AutoScaleDimensions = New SizeF(144.0F, 144.0F)
        AutoScaleMode = AutoScaleMode.Dpi
        ClientSize = New Size(1326, 845)
        Controls.Add(Dgv2)
        Controls.Add(ToolStrip1)
        Margin = New Padding(3, 4, 3, 4)
        MinimumSize = New Size(932, 632)
        Name = "DisplayForm"
        StartPosition = FormStartPosition.CenterScreen
        Text = "Info"
        ToolStrip1.ResumeLayout(False)
        ToolStrip1.PerformLayout()
        CType(Dgv2, ComponentModel.ISupportInitialize).EndInit()
        ResumeLayout(False)
        PerformLayout()

    End Sub

    Friend WithEvents ToolStrip1 As ToolStrip
    Friend WithEvents ToolStripButtonHandles As ToolStripButton
    Friend WithEvents ToolStripButtonModules As ToolStripButton
    Friend WithEvents ToolStripSeparator3 As ToolStripSeparator
    Friend WithEvents ToolStripButtonExportDgv2 As ToolStripButton
    Friend WithEvents Dgv2 As DataGridView
    Friend WithEvents ToolStripSeparator4 As ToolStripSeparator
    Friend WithEvents ToolStripButtonThreads As ToolStripButton
    Friend WithEvents ToolStripButtonSearch As ToolStripButton
    Friend WithEvents ToolStripButtonPEInfo As ToolStripButton
    Friend WithEvents ToolStripButtonMemRegions As ToolStripButton
    Friend WithEvents ToolStripButtonNetwork As ToolStripButton
End Class
