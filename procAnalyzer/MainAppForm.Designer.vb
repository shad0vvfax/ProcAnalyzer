<Global.Microsoft.VisualBasic.CompilerServices.DesignerGenerated()>
Partial Class MainAppForm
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
        Dim resources As System.ComponentModel.ComponentResourceManager = New System.ComponentModel.ComponentResourceManager(GetType(MainAppForm))
        ToolStrip1 = New ToolStrip()
        ToolStripButtonEnumProcs = New ToolStripButton()
        ToolStripSeparator1 = New ToolStripSeparator()
        ToolStripButtonShowModules = New ToolStripButton()
        ToolStripButtonShowHandles = New ToolStripButton()
        ToolStripButtonThreads = New ToolStripButton()
        ToolStripButtonMemRegions = New ToolStripButton()
        ToolStripButtonNetwork = New ToolStripButton()
        ToolStripButtonPEInfo = New ToolStripButton()
        ToolStripSeparator2 = New ToolStripSeparator()
        ToolStripButtonLaunch = New ToolStripButton()
        ToolStripButtonDebug = New ToolStripButton()
        ToolStripSeparator6 = New ToolStripSeparator()
        ToolStripButtonFind = New ToolStripButton()
        ToolStripButtonExportGrid = New ToolStripButton()
        ToolStripSeparator3 = New ToolStripSeparator()
        ToolStripDropDownButtonMore = New ToolStripDropDownButton()
        ToolStripMenuItemFileTools = New ToolStripMenuItem()
        ToolStripButtonHexView = New ToolStripMenuItem()
        ToolStripButtonDis = New ToolStripMenuItem()
        ToolStripMenuItemDecompiler = New ToolStripMenuItem()
        ToolStripMenuItemDiffFiles = New ToolStripMenuItem()
        ToolStripMenuItemDeleteOnReboot = New ToolStripMenuItem()
        ToolStripMenuItemPatchReflective = New ToolStripMenuItem()
        ToolStripMenuItemUtilities = New ToolStripMenuItem()
        ToolStripMenuItemApiHash = New ToolStripMenuItem()
        ToolStripMenuItemObjectNamespace = New ToolStripMenuItem()
        ToolStripMenuItemRpcViewer = New ToolStripMenuItem()
        ToolStripMenuItemPortScanner = New ToolStripMenuItem()
        ToolStripMenuItemDirBuster = New ToolStripMenuItem()
        ToolStripMenuItemPktMonCapture = New ToolStripMenuItem()
        ToolStripMenuItemBulkReports = New ToolStripMenuItem()
        ToolStripMenuItemBatchScan = New ToolStripMenuItem()
        ToolStripMenuItemJsonToHtml = New ToolStripMenuItem()
        ToolStripMenuItemSystemViews = New ToolStripMenuItem()
        ToolStripMenuItemLoadedDrivers = New ToolStripMenuItem()
        ToolStripMenuItemAutoruns = New ToolStripMenuItem()
        ToolStripMenuItemDllHijack = New ToolStripMenuItem()
        ToolStripMenuItemBrowserHijack = New ToolStripMenuItem()
        ToolStripMenuItemEtwProviders = New ToolStripMenuItem()
        ToolStripMenuItemTaskScheduler = New ToolStripMenuItem()
        ToolStripMenuItemAppSettings = New ToolStripMenuItem()
        ToolStripMenuItemReloadYaraRules = New ToolStripMenuItem()
        ToolStripMenuItemYaraDebug = New ToolStripMenuItem()
        ToolStripMenuItemClrSymbols = New ToolStripMenuItem()
        ToolStripMenuItemOpenSettings = New ToolStripMenuItem()
        ToolStripMenuItemRestoreIncludes = New ToolStripMenuItem()
        ToolStripMenuItemPatchPhnt = New ToolStripMenuItem()
        ToolStripMenuItemSaveLog = New ToolStripMenuItem()
        ToolStripMenuItemHeapBreakdown = New ToolStripMenuItem()
        ToolStripMenuItemAsAdmin = New ToolStripMenuItem()
        ToolStripSeparator4 = New ToolStripSeparator()
        ToolStripMenuItemAbout = New ToolStripMenuItem()
        TextBox1 = New TextBox()
        Dgv1 = New DataGridView()
        TxtDbg = New TextBox()
        ButtonSelectExec = New Button()
        cbSandbox = New ComboBox()
        cbCaps = New ComboBox()
        bKoc = New Button()
        ToolStrip1.SuspendLayout()
        CType(Dgv1, ComponentModel.ISupportInitialize).BeginInit()
        SuspendLayout()
        ' 
        ' ToolStrip1
        ' 
        ToolStrip1.ImageScalingSize = New Size(24, 24)
        ToolStrip1.Items.AddRange(New ToolStripItem() {ToolStripButtonEnumProcs, ToolStripSeparator1, ToolStripButtonShowModules, ToolStripButtonShowHandles, ToolStripButtonThreads, ToolStripButtonMemRegions, ToolStripButtonNetwork, ToolStripButtonPEInfo, ToolStripSeparator2, ToolStripButtonLaunch, ToolStripButtonDebug, ToolStripSeparator6, ToolStripButtonFind, ToolStripButtonExportGrid, ToolStripSeparator3, ToolStripDropDownButtonMore})
        ToolStrip1.Location = New Point(0, 0)
        ToolStrip1.Name = "ToolStrip1"
        ToolStrip1.Size = New Size(1511, 34)
        ToolStrip1.TabIndex = 0
        ToolStrip1.Text = "ToolStrip1"
        ' 
        ' ToolStripButtonEnumProcs
        ' 
        ToolStripButtonEnumProcs.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonEnumProcs.ImageTransparentColor = Color.Magenta
        ToolStripButtonEnumProcs.Name = "ToolStripButtonEnumProcs"
        ToolStripButtonEnumProcs.Size = New Size(109, 29)
        ToolStripButtonEnumProcs.Text = "Enum Procs"
        ' 
        ' ToolStripSeparator1
        ' 
        ToolStripSeparator1.Name = "ToolStripSeparator1"
        ToolStripSeparator1.Size = New Size(6, 34)
        ' 
        ' ToolStripButtonShowModules
        ' 
        ToolStripButtonShowModules.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonShowModules.ImageTransparentColor = Color.Magenta
        ToolStripButtonShowModules.Name = "ToolStripButtonShowModules"
        ToolStripButtonShowModules.Size = New Size(85, 29)
        ToolStripButtonShowModules.Text = "Modules"
        ' 
        ' ToolStripButtonShowHandles
        ' 
        ToolStripButtonShowHandles.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonShowHandles.Image = CType(resources.GetObject("ToolStripButtonShowHandles.Image"), Image)
        ToolStripButtonShowHandles.ImageTransparentColor = Color.Magenta
        ToolStripButtonShowHandles.Name = "ToolStripButtonShowHandles"
        ToolStripButtonShowHandles.Size = New Size(80, 29)
        ToolStripButtonShowHandles.Text = "Handles"
        ' 
        ' ToolStripButtonThreads
        ' 
        ToolStripButtonThreads.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonThreads.Image = CType(resources.GetObject("ToolStripButtonThreads.Image"), Image)
        ToolStripButtonThreads.ImageTransparentColor = Color.Magenta
        ToolStripButtonThreads.Name = "ToolStripButtonThreads"
        ToolStripButtonThreads.Size = New Size(78, 29)
        ToolStripButtonThreads.Text = "Threads"
        ' 
        ' ToolStripButtonMemRegions
        ' 
        ToolStripButtonMemRegions.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonMemRegions.Image = CType(resources.GetObject("ToolStripButtonMemRegions.Image"), Image)
        ToolStripButtonMemRegions.ImageTransparentColor = Color.Magenta
        ToolStripButtonMemRegions.Name = "ToolStripButtonMemRegions"
        ToolStripButtonMemRegions.Size = New Size(125, 29)
        ToolStripButtonMemRegions.Text = "Mem Regions"
        ' 
        ' ToolStripButtonNetwork
        ' 
        ToolStripButtonNetwork.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonNetwork.Image = CType(resources.GetObject("ToolStripButtonNetwork.Image"), Image)
        ToolStripButtonNetwork.ImageTransparentColor = Color.Magenta
        ToolStripButtonNetwork.Name = "ToolStripButtonNetwork"
        ToolStripButtonNetwork.Size = New Size(83, 29)
        ToolStripButtonNetwork.Text = "Network"
        ' 
        ' ToolStripButtonPEInfo
        ' 
        ToolStripButtonPEInfo.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonPEInfo.Image = CType(resources.GetObject("ToolStripButtonPEInfo.Image"), Image)
        ToolStripButtonPEInfo.ImageTransparentColor = Color.Magenta
        ToolStripButtonPEInfo.Name = "ToolStripButtonPEInfo"
        ToolStripButtonPEInfo.Size = New Size(72, 29)
        ToolStripButtonPEInfo.Text = "PE Info"
        ' 
        ' ToolStripSeparator2
        ' 
        ToolStripSeparator2.Name = "ToolStripSeparator2"
        ToolStripSeparator2.Size = New Size(6, 34)
        ' 
        ' ToolStripButtonLaunch
        ' 
        ToolStripButtonLaunch.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonLaunch.Image = CType(resources.GetObject("ToolStripButtonLaunch.Image"), Image)
        ToolStripButtonLaunch.ImageTransparentColor = Color.Magenta
        ToolStripButtonLaunch.Name = "ToolStripButtonLaunch"
        ToolStripButtonLaunch.Size = New Size(71, 29)
        ToolStripButtonLaunch.Text = "Launch"
        ' 
        ' ToolStripButtonDebug
        ' 
        ToolStripButtonDebug.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonDebug.Image = CType(resources.GetObject("ToolStripButtonDebug.Image"), Image)
        ToolStripButtonDebug.ImageTransparentColor = Color.Magenta
        ToolStripButtonDebug.Name = "ToolStripButtonDebug"
        ToolStripButtonDebug.Size = New Size(70, 29)
        ToolStripButtonDebug.Text = "Debug"
        ' 
        ' ToolStripSeparator6
        ' 
        ToolStripSeparator6.Name = "ToolStripSeparator6"
        ToolStripSeparator6.Size = New Size(6, 34)
        ' 
        ' ToolStripButtonFind
        ' 
        ToolStripButtonFind.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonFind.ImageTransparentColor = Color.Magenta
        ToolStripButtonFind.Name = "ToolStripButtonFind"
        ToolStripButtonFind.Size = New Size(106, 29)
        ToolStripButtonFind.Text = "Search Grid"
        ' 
        ' ToolStripButtonExportGrid
        ' 
        ToolStripButtonExportGrid.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripButtonExportGrid.Image = CType(resources.GetObject("ToolStripButtonExportGrid.Image"), Image)
        ToolStripButtonExportGrid.ImageTransparentColor = Color.Magenta
        ToolStripButtonExportGrid.Name = "ToolStripButtonExportGrid"
        ToolStripButtonExportGrid.Size = New Size(105, 29)
        ToolStripButtonExportGrid.Text = "Export Grid"
        ' 
        ' ToolStripSeparator3
        ' 
        ToolStripSeparator3.Name = "ToolStripSeparator3"
        ToolStripSeparator3.Size = New Size(6, 34)
        ' 
        ' ToolStripDropDownButtonMore
        ' 
        ToolStripDropDownButtonMore.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripDropDownButtonMore.DropDownItems.AddRange(New ToolStripItem() {ToolStripMenuItemFileTools, ToolStripMenuItemUtilities, ToolStripMenuItemBulkReports, ToolStripMenuItemSystemViews, ToolStripMenuItemAppSettings, ToolStripSeparator4, ToolStripMenuItemAbout})
        ToolStripDropDownButtonMore.Image = CType(resources.GetObject("ToolStripDropDownButtonMore.Image"), Image)
        ToolStripDropDownButtonMore.ImageTransparentColor = Color.Magenta
        ToolStripDropDownButtonMore.Name = "ToolStripDropDownButtonMore"
        ToolStripDropDownButtonMore.Size = New Size(84, 29)
        ToolStripDropDownButtonMore.Text = "More..."
        ' 
        ' ToolStripMenuItemFileTools
        ' 
        ToolStripMenuItemFileTools.DropDownItems.AddRange(New ToolStripItem() {ToolStripButtonHexView, ToolStripButtonDis, ToolStripMenuItemDecompiler, ToolStripMenuItemDiffFiles, ToolStripMenuItemDeleteOnReboot, ToolStripMenuItemPatchReflective})
        ToolStripMenuItemFileTools.Name = "ToolStripMenuItemFileTools"
        ToolStripMenuItemFileTools.Size = New Size(270, 34)
        ToolStripMenuItemFileTools.Text = "File Tools"
        ' 
        ' ToolStripButtonHexView
        ' 
        ToolStripButtonHexView.Name = "ToolStripButtonHexView"
        ToolStripButtonHexView.Size = New Size(338, 34)
        ToolStripButtonHexView.Text = "Hex Editor"
        ' 
        ' ToolStripButtonDis
        ' 
        ToolStripButtonDis.Name = "ToolStripButtonDis"
        ToolStripButtonDis.Size = New Size(338, 34)
        ToolStripButtonDis.Text = "Disassembler"
        ' 
        ' ToolStripMenuItemDecompiler
        ' 
        ToolStripMenuItemDecompiler.Name = "ToolStripMenuItemDecompiler"
        ToolStripMenuItemDecompiler.Size = New Size(338, 34)
        ToolStripMenuItemDecompiler.Text = "Decompiler (.NET)"
        ' 
        ' ToolStripMenuItemDiffFiles
        ' 
        ToolStripMenuItemDiffFiles.Name = "ToolStripMenuItemDiffFiles"
        ToolStripMenuItemDiffFiles.Size = New Size(338, 34)
        ToolStripMenuItemDiffFiles.Text = "Diff Files"
        ' 
        ' ToolStripMenuItemDeleteOnReboot
        ' 
        ToolStripMenuItemDeleteOnReboot.Name = "ToolStripMenuItemDeleteOnReboot"
        ToolStripMenuItemDeleteOnReboot.Size = New Size(338, 34)
        ToolStripMenuItemDeleteOnReboot.Text = "Delete on Reboot"
        ' 
        ' ToolStripMenuItemPatchReflective
        ' 
        ToolStripMenuItemPatchReflective.Name = "ToolStripMenuItemPatchReflective"
        ToolStripMenuItemPatchReflective.Size = New Size(338, 34)
        ToolStripMenuItemPatchReflective.Text = "Patch DLL (Reflective Loader)"
        ' 
        ' ToolStripMenuItemUtilities
        ' 
        ToolStripMenuItemUtilities.DropDownItems.AddRange(New ToolStripItem() {ToolStripMenuItemApiHash, ToolStripMenuItemObjectNamespace, ToolStripMenuItemRpcViewer, ToolStripMenuItemPortScanner, ToolStripMenuItemDirBuster, ToolStripMenuItemPktMonCapture})
        ToolStripMenuItemUtilities.Name = "ToolStripMenuItemUtilities"
        ToolStripMenuItemUtilities.Size = New Size(270, 34)
        ToolStripMenuItemUtilities.Text = "Utilities"
        ' 
        ' ToolStripMenuItemApiHash
        ' 
        ToolStripMenuItemApiHash.Name = "ToolStripMenuItemApiHash"
        ToolStripMenuItemApiHash.Size = New Size(347, 34)
        ToolStripMenuItemApiHash.Text = "Reverse API Hash"
        ' 
        ' ToolStripMenuItemObjectNamespace
        ' 
        ToolStripMenuItemObjectNamespace.Name = "ToolStripMenuItemObjectNamespace"
        ToolStripMenuItemObjectNamespace.Size = New Size(347, 34)
        ToolStripMenuItemObjectNamespace.Text = "Object Namespace Browser"
        ' 
        ' ToolStripMenuItemRpcViewer
        ' 
        ToolStripMenuItemRpcViewer.Name = "ToolStripMenuItemRpcViewer"
        ToolStripMenuItemRpcViewer.Size = New Size(347, 34)
        ToolStripMenuItemRpcViewer.Text = "RPC Endpoint Mapper Viewer"
        ' 
        ' ToolStripMenuItemPortScanner
        ' 
        ToolStripMenuItemPortScanner.Name = "ToolStripMenuItemPortScanner"
        ToolStripMenuItemPortScanner.Size = New Size(347, 34)
        ToolStripMenuItemPortScanner.Text = "Port Scanner"
        ' 
        ' ToolStripMenuItemDirBuster
        ' 
        ToolStripMenuItemDirBuster.Name = "ToolStripMenuItemDirBuster"
        ToolStripMenuItemDirBuster.Size = New Size(347, 34)
        ToolStripMenuItemDirBuster.Text = "Directory Buster (Wordlist)"
        ' 
        ' ToolStripMenuItemPktMonCapture
        ' 
        ToolStripMenuItemPktMonCapture.Name = "ToolStripMenuItemPktMonCapture"
        ToolStripMenuItemPktMonCapture.Size = New Size(347, 34)
        ToolStripMenuItemPktMonCapture.Text = "Full Packet Capture (pktmon)"
        ' 
        ' ToolStripMenuItemBulkReports
        ' 
        ToolStripMenuItemBulkReports.DropDownItems.AddRange(New ToolStripItem() {ToolStripMenuItemBatchScan, ToolStripMenuItemJsonToHtml})
        ToolStripMenuItemBulkReports.Name = "ToolStripMenuItemBulkReports"
        ToolStripMenuItemBulkReports.Size = New Size(270, 34)
        ToolStripMenuItemBulkReports.Text = "Bulk && Reports"
        ' 
        ' ToolStripMenuItemBatchScan
        ' 
        ToolStripMenuItemBatchScan.Name = "ToolStripMenuItemBatchScan"
        ToolStripMenuItemBatchScan.Size = New Size(349, 34)
        ToolStripMenuItemBatchScan.Text = "Batch Malware Scan"
        ' 
        ' ToolStripMenuItemJsonToHtml
        ' 
        ToolStripMenuItemJsonToHtml.Name = "ToolStripMenuItemJsonToHtml"
        ToolStripMenuItemJsonToHtml.Size = New Size(349, 34)
        ToolStripMenuItemJsonToHtml.Text = "HTML Report from JSON Files"
        ' 
        ' ToolStripMenuItemSystemViews
        ' 
        ToolStripMenuItemSystemViews.DropDownItems.AddRange(New ToolStripItem() {ToolStripMenuItemLoadedDrivers, ToolStripMenuItemAutoruns, ToolStripMenuItemDllHijack, ToolStripMenuItemBrowserHijack, ToolStripMenuItemEtwProviders, ToolStripMenuItemTaskScheduler})
        ToolStripMenuItemSystemViews.Name = "ToolStripMenuItemSystemViews"
        ToolStripMenuItemSystemViews.Size = New Size(270, 34)
        ToolStripMenuItemSystemViews.Text = "System-Wide Views"
        ' 
        ' ToolStripMenuItemLoadedDrivers
        ' 
        ToolStripMenuItemLoadedDrivers.Name = "ToolStripMenuItemLoadedDrivers"
        ToolStripMenuItemLoadedDrivers.Size = New Size(296, 34)
        ToolStripMenuItemLoadedDrivers.Text = "Loaded Drivers"
        ' 
        ' ToolStripMenuItemAutoruns
        ' 
        ToolStripMenuItemAutoruns.Name = "ToolStripMenuItemAutoruns"
        ToolStripMenuItemAutoruns.Size = New Size(296, 34)
        ToolStripMenuItemAutoruns.Text = "Autoruns"
        ' 
        ' ToolStripMenuItemDllHijack
        ' 
        ToolStripMenuItemDllHijack.Name = "ToolStripMenuItemDllHijack"
        ToolStripMenuItemDllHijack.Size = New Size(296, 34)
        ToolStripMenuItemDllHijack.Text = "DLL Hijack Scanner"
        ' 
        ' ToolStripMenuItemBrowserHijack
        ' 
        ToolStripMenuItemBrowserHijack.Name = "ToolStripMenuItemBrowserHijack"
        ToolStripMenuItemBrowserHijack.Size = New Size(296, 34)
        ToolStripMenuItemBrowserHijack.Text = "Browser Hijack Scanner"
        ' 
        ' ToolStripMenuItemEtwProviders
        ' 
        ToolStripMenuItemEtwProviders.Name = "ToolStripMenuItemEtwProviders"
        ToolStripMenuItemEtwProviders.Size = New Size(296, 34)
        ToolStripMenuItemEtwProviders.Text = "ETW Provider Explorer"
        ' 
        ' ToolStripMenuItemTaskScheduler
        ' 
        ToolStripMenuItemTaskScheduler.Name = "ToolStripMenuItemTaskScheduler"
        ToolStripMenuItemTaskScheduler.Size = New Size(296, 34)
        ToolStripMenuItemTaskScheduler.Text = "Task Scheduler (in app)"
        ' 
        ' ToolStripMenuItemAppSettings
        ' 
        ToolStripMenuItemAppSettings.DropDownItems.AddRange(New ToolStripItem() {ToolStripMenuItemReloadYaraRules, ToolStripMenuItemYaraDebug, ToolStripMenuItemClrSymbols, ToolStripMenuItemOpenSettings, ToolStripMenuItemRestoreIncludes, ToolStripMenuItemPatchPhnt, ToolStripMenuItemSaveLog, ToolStripMenuItemHeapBreakdown, ToolStripMenuItemAsAdmin})
        ToolStripMenuItemAppSettings.Name = "ToolStripMenuItemAppSettings"
        ToolStripMenuItemAppSettings.Size = New Size(270, 34)
        ToolStripMenuItemAppSettings.Text = "ProcAnalyzer"
        ' 
        ' ToolStripMenuItemReloadYaraRules
        ' 
        ToolStripMenuItemReloadYaraRules.Name = "ToolStripMenuItemReloadYaraRules"
        ToolStripMenuItemReloadYaraRules.Size = New Size(284, 34)
        ToolStripMenuItemReloadYaraRules.Text = "Reload YARA Rules"
        ' 
        ' ToolStripMenuItemYaraDebug
        ' 
        ToolStripMenuItemYaraDebug.CheckOnClick = True
        ToolStripMenuItemYaraDebug.Name = "ToolStripMenuItemYaraDebug"
        ToolStripMenuItemYaraDebug.Size = New Size(284, 34)
        ToolStripMenuItemYaraDebug.Text = "Debug .yar Loading"
        ' 
        ' ToolStripMenuItemClrSymbols
        ' 
        ToolStripMenuItemClrSymbols.Name = "ToolStripMenuItemClrSymbols"
        ToolStripMenuItemClrSymbols.Size = New Size(284, 34)
        ToolStripMenuItemClrSymbols.Text = "Clear Symbols Cache"
        ' 
        ' ToolStripMenuItemOpenSettings
        ' 
        ToolStripMenuItemOpenSettings.DisplayStyle = ToolStripItemDisplayStyle.Text
        ToolStripMenuItemOpenSettings.Name = "ToolStripMenuItemOpenSettings"
        ToolStripMenuItemOpenSettings.Size = New Size(284, 34)
        ToolStripMenuItemOpenSettings.Text = "Open Settings File"
        ' 
        ' ToolStripMenuItemRestoreIncludes
        ' 
        ToolStripMenuItemRestoreIncludes.Name = "ToolStripMenuItemRestoreIncludes"
        ToolStripMenuItemRestoreIncludes.Size = New Size(284, 34)
        ToolStripMenuItemRestoreIncludes.Text = "Restore Includes…"
        ' 
        ' ToolStripMenuItemPatchPhnt
        ' 
        ToolStripMenuItemPatchPhnt.Name = "ToolStripMenuItemPatchPhnt"
        ToolStripMenuItemPatchPhnt.Size = New Size(284, 34)
        ToolStripMenuItemPatchPhnt.Text = "Patch PHNT Headers"
        ' 
        ' ToolStripMenuItemSaveLog
        ' 
        ToolStripMenuItemSaveLog.Name = "ToolStripMenuItemSaveLog"
        ToolStripMenuItemSaveLog.Size = New Size(284, 34)
        ToolStripMenuItemSaveLog.Text = "Save Log to File…"
        ' 
        ' ToolStripMenuItemHeapBreakdown
        ' 
        ToolStripMenuItemHeapBreakdown.Name = "ToolStripMenuItemHeapBreakdown"
        ToolStripMenuItemHeapBreakdown.Size = New Size(284, 34)
        ToolStripMenuItemHeapBreakdown.Text = "Log Heap Breakdown"
        ' 
        ' ToolStripMenuItemAsAdmin
        ' 
        ToolStripMenuItemAsAdmin.Name = "ToolStripMenuItemAsAdmin"
        ToolStripMenuItemAsAdmin.Size = New Size(284, 34)
        ToolStripMenuItemAsAdmin.Text = "Restart (Admin)"
        ' 
        ' ToolStripSeparator4
        ' 
        ToolStripSeparator4.Name = "ToolStripSeparator4"
        ToolStripSeparator4.Size = New Size(267, 6)
        ' 
        ' ToolStripMenuItemAbout
        ' 
        ToolStripMenuItemAbout.Name = "ToolStripMenuItemAbout"
        ToolStripMenuItemAbout.Size = New Size(270, 34)
        ToolStripMenuItemAbout.Text = "About"
        ' 
        ' TextBox1
        ' 
        TextBox1.Anchor = AnchorStyles.Top Or AnchorStyles.Left Or AnchorStyles.Right
        TextBox1.Font = New Font("Courier New", 9F, FontStyle.Regular, GraphicsUnit.Point, CByte(0))
        TextBox1.Location = New Point(131, 49)
        TextBox1.Margin = New Padding(4, 6, 4, 6)
        TextBox1.Name = "TextBox1"
        TextBox1.Size = New Size(941, 28)
        TextBox1.TabIndex = 1
        TextBox1.Text = "C:\path\to\exe.exe | /arg1 /arg2"
        ' 
        ' Dgv1
        ' 
        Dgv1.AllowUserToAddRows = False
        Dgv1.AllowUserToDeleteRows = False
        Dgv1.AllowUserToResizeRows = False
        Dgv1.Anchor = AnchorStyles.Top Or AnchorStyles.Bottom Or AnchorStyles.Left Or AnchorStyles.Right
        Dgv1.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize
        Dgv1.Location = New Point(13, 95)
        Dgv1.Margin = New Padding(3, 4, 3, 4)
        Dgv1.Name = "Dgv1"
        Dgv1.ReadOnly = True
        Dgv1.RowHeadersVisible = False
        Dgv1.RowHeadersWidth = 62
        Dgv1.RowTemplate.Height = 28
        Dgv1.SelectionMode = DataGridViewSelectionMode.FullRowSelect
        Dgv1.Size = New Size(1484, 674)
        Dgv1.TabIndex = 2
        ' 
        ' TxtDbg
        ' 
        TxtDbg.Anchor = AnchorStyles.Bottom Or AnchorStyles.Left Or AnchorStyles.Right
        TxtDbg.BackColor = SystemColors.Control
        TxtDbg.Font = New Font("Courier New", 9F, FontStyle.Regular, GraphicsUnit.Point, CByte(0))
        TxtDbg.Location = New Point(13, 781)
        TxtDbg.Margin = New Padding(4, 6, 4, 6)
        TxtDbg.Multiline = True
        TxtDbg.Name = "TxtDbg"
        TxtDbg.ReadOnly = True
        TxtDbg.ScrollBars = ScrollBars.Both
        TxtDbg.Size = New Size(1484, 184)
        TxtDbg.TabIndex = 3
        TxtDbg.WordWrap = False
        ' 
        ' ButtonSelectExec
        ' 
        ButtonSelectExec.Location = New Point(13, 45)
        ButtonSelectExec.Name = "ButtonSelectExec"
        ButtonSelectExec.Size = New Size(111, 34)
        ButtonSelectExec.TabIndex = 4
        ButtonSelectExec.Text = "Select Exec."
        ButtonSelectExec.UseVisualStyleBackColor = True
        ' 
        ' cbSandbox
        ' 
        cbSandbox.Anchor = AnchorStyles.Top Or AnchorStyles.Right
        cbSandbox.FormattingEnabled = True
        cbSandbox.Location = New Point(1141, 47)
        cbSandbox.Name = "cbSandbox"
        cbSandbox.Size = New Size(175, 33)
        cbSandbox.TabIndex = 6
        ' 
        ' cbCaps
        ' 
        cbCaps.Anchor = AnchorStyles.Top Or AnchorStyles.Right
        cbCaps.FormattingEnabled = True
        cbCaps.Location = New Point(1322, 47)
        cbCaps.Name = "cbCaps"
        cbCaps.Size = New Size(175, 33)
        cbCaps.TabIndex = 7
        ' 
        ' bKoc
        ' 
        bKoc.Anchor = AnchorStyles.Top Or AnchorStyles.Right
        bKoc.Location = New Point(1079, 45)
        bKoc.Name = "bKoc"
        bKoc.Size = New Size(56, 34)
        bKoc.TabIndex = 8
        bKoc.Text = "KOC"
        bKoc.UseVisualStyleBackColor = True
        ' 
        ' MainAppForm
        ' 
        AutoScaleDimensions = New SizeF(144F, 144F)
        AutoScaleMode = AutoScaleMode.Dpi
        ClientSize = New Size(1511, 976)
        Controls.Add(bKoc)
        Controls.Add(cbCaps)
        Controls.Add(cbSandbox)
        Controls.Add(ButtonSelectExec)
        Controls.Add(TxtDbg)
        Controls.Add(Dgv1)
        Controls.Add(TextBox1)
        Controls.Add(ToolStrip1)
        Margin = New Padding(4, 6, 4, 6)
        MinimumSize = New Size(932, 632)
        Name = "MainAppForm"
        StartPosition = FormStartPosition.CenterScreen
        Text = "ProcAnalyzer"
        ToolStrip1.ResumeLayout(False)
        ToolStrip1.PerformLayout()
        CType(Dgv1, ComponentModel.ISupportInitialize).EndInit()
        ResumeLayout(False)
        PerformLayout()

    End Sub
    Friend WithEvents ToolStrip1 As ToolStrip
    Friend WithEvents ToolStripButtonEnumProcs As ToolStripButton
    Friend WithEvents ToolStripSeparator1 As ToolStripSeparator
    Friend WithEvents ToolStripButtonFind As ToolStripButton
    Friend WithEvents ToolStripSeparator2 As ToolStripSeparator
    Friend WithEvents ToolStripSeparator3 As ToolStripSeparator
    Friend WithEvents TextBox1 As TextBox
    Friend WithEvents Dgv1 As DataGridView
    Friend WithEvents TxtDbg As TextBox
    Friend WithEvents ToolStripSeparator6 As ToolStripSeparator
    Friend WithEvents ToolStripButtonMemRegions As ToolStripButton
    Friend WithEvents ToolStripButtonExportGrid As ToolStripButton
    Friend WithEvents ToolStripButtonThreads As ToolStripButton
    Friend WithEvents ToolStripButtonShowModules As ToolStripButton
    Friend WithEvents ToolStripButtonShowHandles As ToolStripButton
    Friend WithEvents ToolStripButtonPEInfo As ToolStripButton
    Friend WithEvents ToolStripButtonNetwork As ToolStripButton
    Friend WithEvents ButtonSelectExec As Button
    Friend WithEvents ToolStripDropDownButtonMore As ToolStripDropDownButton
    Friend WithEvents ToolStripMenuItemAsAdmin As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemHeapBreakdown As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemClrSymbols As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemApiHash As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemDiffFiles As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemDeleteOnReboot As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemPktMonCapture As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemBatchScan As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemJsonToHtml As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemObjectNamespace As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemRpcViewer As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemPortScanner As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemDirBuster As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemReloadYaraRules As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemYaraDebug As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemAbout As ToolStripMenuItem
    Friend WithEvents ToolStripButtonDebug As ToolStripButton
    Friend WithEvents ToolStripSeparator4 As ToolStripSeparator
    Friend WithEvents bLaunch As Button
    Friend WithEvents cbSandbox As ComboBox
    Friend WithEvents cbCaps As ComboBox
    Friend WithEvents bKoc As Button
    Friend WithEvents ToolStripButtonLaunch As ToolStripButton
    Friend WithEvents ToolStripButtonHexView As ToolStripMenuItem
    Friend WithEvents ToolStripButtonDis As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemDecompiler As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemLoadedDrivers As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemAutoruns As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemDllHijack As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemBrowserHijack As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemEtwProviders As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemTaskScheduler As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemFileTools As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemUtilities As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemBulkReports As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemSystemViews As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemAppSettings As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemOpenSettings As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemRestoreIncludes As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemSaveLog As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemPatchPhnt As ToolStripMenuItem
    Friend WithEvents ToolStripMenuItemPatchReflective As ToolStripMenuItem
End Class
