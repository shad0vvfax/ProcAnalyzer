Option Explicit On
Imports System.Reflection

Public Class AboutForm
    Inherits Form

    Private Const MitLicenseText As String =
"Permission is hereby granted, free of charge, to any person obtaining a copy " &
"of this software and associated documentation files (the ""Software""), to deal " &
"in the Software without restriction, including without limitation the rights " &
"to use, copy, modify, merge, publish, distribute, sublicense, and/or sell " &
"copies of the Software, and to permit persons to whom the Software is " &
"furnished to do so, subject to the following conditions:" & vbCrLf & vbCrLf &
"The above copyright notice and this permission notice shall be included in " &
"all copies or substantial portions of the Software." & vbCrLf & vbCrLf &
"THE SOFTWARE IS PROVIDED ""AS IS"", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR " &
"IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, " &
"FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE " &
"AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER " &
"LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, " &
"OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE " &
"SOFTWARE."

    Public Sub New()
        Text = "About ProcAnalyzer"
        FormBorderStyle = FormBorderStyle.FixedDialog
        StartPosition = FormStartPosition.CenterParent
        MinimizeBox = False
        MaximizeBox = False
        ShowInTaskbar = False
        ClientSize = New Size(620, 500)
        Font = SystemFonts.MessageBoxFont

        Dim titleLabel As New Label() With {
            .Text = "ProcAnalyzer",
            .Font = New Font(SystemFonts.MessageBoxFont.FontFamily, 14.0F, FontStyle.Bold),
            .AutoSize = True,
            .Location = New Point(14, 12)
        }

        Dim infoLabel As New Label() With {
            .Text = BuildHeaderText(),
            .AutoSize = False,
            .Location = New Point(16, 44),
            .Size = New Size(588, 92)
        }

        Dim tabs As New TabControl() With {
            .Location = New Point(12, 140),
            .Size = New Size(596, 310),
            .Anchor = AnchorStyles.Top Or AnchorStyles.Left Or AnchorStyles.Right Or AnchorStyles.Bottom
        }

        tabs.TabPages.Add(BuildTab("Third-Party Licenses", BuildLicensesText()))
        tabs.TabPages.Add(BuildTab("Build Requirements", BuildRequirementsText()))

        Dim okButton As New Button() With {
            .Text = "OK",
            .DialogResult = DialogResult.OK,
            .Size = New Size(90, 28),
            .Anchor = AnchorStyles.Bottom Or AnchorStyles.Right
        }
        okButton.Location = New Point(ClientSize.Width - okButton.Width - 14,
                                      ClientSize.Height - okButton.Height - 12)

        AcceptButton = okButton
        CancelButton = okButton

        Controls.AddRange(New Control() {titleLabel, infoLabel, tabs, okButton})
    End Sub

    Private Shared Function BuildHeaderText() As String
        Dim asm = Assembly.GetExecutingAssembly()
        Dim ver = asm.GetName().Version?.ToString(3)
        If String.IsNullOrEmpty(ver) Then ver = "1.0"

        Return "Version " & ver & vbCrLf &
               "A feature-packed Process and PE utility." & vbCrLf &
               "Built with Visual Studio 2026 — VB.NET on .NET 10.0" & vbCrLf &
               "By: Anthony Pallone"
    End Function

    Private Shared Function BuildLicensesText() As String
        Dim sb As New Text.StringBuilder()

        sb.AppendLine("ProcAnalyzer uses the following third-party NuGet packages.")
        sb.AppendLine("Each is distributed under the MIT License, reproduced below.")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("Iced — https://github.com/icedland/iced")
        sb.AppendLine("Version: 1.21.0")
        sb.AppendLine("Copyright (C) 2018-present iced project and contributors")
        sb.AppendLine("License: MIT")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("WinForms.DataVisualization — https://github.com/dotnet/winforms-datavisualization")
        sb.AppendLine("Version: 1.10.2")
        sb.AppendLine("Copyright (c) .NET Foundation and Contributors")
        sb.AppendLine("License: MIT")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine()
        sb.AppendLine("MIT License")
        sb.AppendLine()
        sb.AppendLine(MitLicenseText)

        Return sb.ToString()
    End Function

    Private Shared Function BuildRequirementsText() As String
        Dim sb As New Text.StringBuilder()

        sb.AppendLine("ProcAnalyzer targets net10.0-windows10.0.26100.0 and depends")
        sb.AppendLine("on Microsoft tooling and SDKs for the full feature set.")
        sb.AppendLine()
        sb.AppendLine("Runtime / build tooling:")
        sb.AppendLine("  • .NET 10.0 runtime (Windows)")
        sb.AppendLine("  • Windows 10 SDK (build 10.0.26100 or later)")
        sb.AppendLine("  • Visual Studio 2026 Build Tools — MSVC compiler + linker,")
        sb.AppendLine("    used by the Compile-and-Run and snippet-execution features")
        sb.AppendLine("    to build native code at runtime.")
        sb.AppendLine()
        sb.AppendLine("Bundled native components (Includes\):")
        sb.AppendLine("  • dbghelp.dll / symsrv.dll — Microsoft Debugging Tools for Windows")
        sb.AppendLine("    Redistributed under the Microsoft Debugging Tools for Windows")
        sb.AppendLine("    license terms. Used for symbol resolution and PDB download.")
        sb.AppendLine("  • libyara64.dll — YARA (BSD 3-Clause), used by the malware scanner.")
        sb.AppendLine("  • phnt headers — Process Hacker Native API headers (MIT).")
        sb.AppendLine()
        sb.AppendLine("Microsoft tooling and SDK components remain the property of")
        sb.AppendLine("Microsoft Corporation and are subject to their respective license")
        sb.AppendLine("agreements. Nothing in ProcAnalyzer's own license grants any right")
        sb.AppendLine("to those components.")

        Return sb.ToString()
    End Function

    Private Shared Function BuildTab(title As String, body As String) As TabPage
        Dim page As New TabPage(title)

        Dim box As New TextBox() With {
            .Multiline = True,
            .ReadOnly = True,
            .ScrollBars = ScrollBars.Vertical,
            .WordWrap = True,
            .BackColor = SystemColors.Window,
            .Dock = DockStyle.Fill,
            .Font = New Font("Consolas", 9.0F, FontStyle.Regular),
            .Text = body
        }
        box.Select(0, 0)

        page.Controls.Add(box)
        Return page
    End Function

End Class
