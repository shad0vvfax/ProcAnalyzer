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
        ToolStripSeparatorInspector = New ToolStripSeparator()
        ToolStripButtonInspector = New ToolStripButton()
        DataGridView1 = New DataGridView()
        SplitContainerMain = New SplitContainer()
        ListViewInspector = New ListView()
        ColHdrInspName = New ColumnHeader()
        ColHdrInspValue = New ColumnHeader()
        ToolStrip1.SuspendLayout()
        CType(DataGridView1, ComponentModel.ISupportInitialize).BeginInit()
        CType(SplitContainerMain, ComponentModel.ISupportInitialize).BeginInit()
        SplitContainerMain.Panel1.SuspendLayout()
        SplitContainerMain.Panel2.SuspendLayout()
        SplitContainerMain.SuspendLayout()
        SuspendLayout()
        '
        ' ToolStrip1
        '
        ToolStrip1.ImageScalingSize = New Size(24, 24)
        ToolStrip1.Items.AddRange(New ToolStripItem() {ToolStripButtonOpen, ToolStripSeparatorFind, ToolStripButtonFind, ToolStripButtonFindNext, ToolStripSeparatorInspector, ToolStripButtonInspector})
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
        ' ToolStripSeparatorInspector
        '
        ToolStripSeparatorInspector.Name = "ToolStripSeparatorInspector"
        '
        ' ToolStripButtonInspector
        '
        ToolStripButtonInspector.CheckOnClick = True
        ToolStripButtonInspector.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonInspector.ImageTransparentColor = Color.Magenta
        ToolStripButtonInspector.Name = "ToolStripButtonInspector"
        ToolStripButtonInspector.Size = New Size(110, 29)
        ToolStripButtonInspector.Text = "Data Inspector"
        ToolStripButtonInspector.ToolTipText = "Show / hide the data inspector pane"
        '
        ' DataGridView1
        '
        DataGridView1.AllowUserToAddRows = False
        DataGridView1.AllowUserToDeleteRows = False
        DataGridView1.AllowUserToResizeRows = False
        DataGridView1.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize
        DataGridView1.Dock = DockStyle.Fill
        DataGridView1.Location = New Point(0, 0)
        DataGridView1.Margin = New Padding(3, 4, 3, 4)
        DataGridView1.Name = "DataGridView1"
        DataGridView1.ReadOnly = True
        DataGridView1.RowHeadersVisible = False
        DataGridView1.RowHeadersWidth = 62
        DataGridView1.RowTemplate.Height = 28
        DataGridView1.SelectionMode = DataGridViewSelectionMode.FullRowSelect
        DataGridView1.Size = New Size(930, 811)
        DataGridView1.TabIndex = 1
        DataGridView1.VirtualMode = True
        '
        ' SplitContainerMain
        '
        SplitContainerMain.Dock = DockStyle.Fill
        SplitContainerMain.FixedPanel = FixedPanel.Panel2
        SplitContainerMain.Location = New Point(0, 34)
        SplitContainerMain.Name = "SplitContainerMain"
        '
        ' SplitContainerMain.Panel1
        '
        SplitContainerMain.Panel1.Controls.Add(DataGridView1)
        '
        ' SplitContainerMain.Panel2
        '
        SplitContainerMain.Panel2.Controls.Add(ListViewInspector)
        SplitContainerMain.Panel2MinSize = 180
        SplitContainerMain.Size = New Size(1299, 811)
        SplitContainerMain.SplitterDistance = 930
        SplitContainerMain.SplitterWidth = 5
        SplitContainerMain.TabIndex = 2
        '
        ' ListViewInspector
        '
        ListViewInspector.Columns.AddRange(New ColumnHeader() {ColHdrInspName, ColHdrInspValue})
        ListViewInspector.Dock = DockStyle.Fill
        ListViewInspector.FullRowSelect = True
        ListViewInspector.GridLines = True
        ListViewInspector.HeaderStyle = ColumnHeaderStyle.Nonclickable
        ListViewInspector.Location = New Point(0, 0)
        ListViewInspector.MultiSelect = False
        ListViewInspector.Name = "ListViewInspector"
        ListViewInspector.Size = New Size(364, 811)
        ListViewInspector.TabIndex = 0
        ListViewInspector.UseCompatibleStateImageBehavior = False
        ListViewInspector.View = View.Details
        '
        ' ColHdrInspName
        '
        ColHdrInspName.Text = "Name"
        ColHdrInspName.Width = 140
        '
        ' ColHdrInspValue
        '
        ColHdrInspValue.Text = "Value"
        ColHdrInspValue.Width = 200
        '
        ' HexEditorForm
        '
        AutoScaleDimensions = New SizeF(144F, 144F)
        AutoScaleMode = AutoScaleMode.Dpi
        ClientSize = New Size(1299, 845)
        Controls.Add(SplitContainerMain)
        Controls.Add(ToolStrip1)
        Margin = New Padding(3, 4, 3, 4)
        MinimumSize = New Size(932, 632)
        Name = "HexEditorForm"
        StartPosition = FormStartPosition.CenterScreen
        Text = "Hex Editor"
        ToolStrip1.ResumeLayout(False)
        ToolStrip1.PerformLayout()
        CType(DataGridView1, ComponentModel.ISupportInitialize).EndInit()
        SplitContainerMain.Panel1.ResumeLayout(False)
        SplitContainerMain.Panel2.ResumeLayout(False)
        CType(SplitContainerMain, ComponentModel.ISupportInitialize).EndInit()
        SplitContainerMain.ResumeLayout(False)
        ResumeLayout(False)
        PerformLayout()

    End Sub

    Friend WithEvents ToolStrip1 As ToolStrip
    Friend WithEvents ToolStripButtonOpen As ToolStripButton
    Friend WithEvents ToolStripSeparatorFind As ToolStripSeparator
    Friend WithEvents ToolStripButtonFind As ToolStripButton
    Friend WithEvents ToolStripButtonFindNext As ToolStripButton
    Friend WithEvents ToolStripSeparatorInspector As ToolStripSeparator
    Friend WithEvents ToolStripButtonInspector As ToolStripButton
    Friend WithEvents DataGridView1 As DataGridView
    Friend WithEvents SplitContainerMain As SplitContainer
    Friend WithEvents ListViewInspector As ListView
    Friend WithEvents ColHdrInspName As ColumnHeader
    Friend WithEvents ColHdrInspValue As ColumnHeader
End Class
