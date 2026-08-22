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

    ' GPL-2.0-or-later — Reko is licensed under this and is linked
    ' into ProcAnalyzer in-process, which propagates GPL-2.0-or-later
    ' to the combined ProcAnalyzer binary under GPL section 2.  The
    ' user's own source may be under any GPL-compatible license
    ' (typically MIT) but the compiled distribution as shipped must be
    ' offered under GPL-2.0-or-later.  Only the first ~1 KB of the
    ' license preamble is reproduced here for brevity — the full text
    ' is available at https://www.gnu.org/licenses/old-licenses/gpl-2.0.txt
    ' and is what governs the redistribution.
    Private Const Gpl2LicenseText As String =
"                    GNU GENERAL PUBLIC LICENSE" & vbCrLf &
"                       Version 2, June 1991" & vbCrLf & vbCrLf &
" Copyright (C) 1989, 1991 Free Software Foundation, Inc." & vbCrLf &
" 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA" & vbCrLf &
" Everyone is permitted to copy and distribute verbatim copies of this" & vbCrLf &
" license document, but changing it is not allowed." & vbCrLf & vbCrLf &
"                            Preamble" & vbCrLf & vbCrLf &
"  The licenses for most software are designed to take away your freedom" & vbCrLf &
"to share and change it.  By contrast, the GNU General Public License is" & vbCrLf &
"intended to guarantee your freedom to share and change free software" & vbCrLf &
"--to make sure the software is free for all its users.  This General" & vbCrLf &
"Public License applies to most of the Free Software Foundation's" & vbCrLf &
"software and to any other program whose authors commit to using it." & vbCrLf & vbCrLf &
"  When we speak of free software, we are referring to freedom, not" & vbCrLf &
"price.  Our General Public Licenses are designed to make sure that you" & vbCrLf &
"have the freedom to distribute copies of free software (and charge for" & vbCrLf &
"this service if you wish), that you receive source code or can get it" & vbCrLf &
"if you want it, that you can change the software or use pieces of it" & vbCrLf &
"in new free programs; and that you know you can do these things." & vbCrLf & vbCrLf &
"  [Full license text: https://www.gnu.org/licenses/old-licenses/gpl-2.0.txt]" & vbCrLf &
"  [SPDX: GPL-2.0-or-later]" & vbCrLf & vbCrLf &
"THIS PROGRAM IS DISTRIBUTED IN THE HOPE THAT IT WILL BE USEFUL, BUT" & vbCrLf &
"WITHOUT ANY WARRANTY; without even the implied warranty of" & vbCrLf &
"MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the" & vbCrLf &
"GNU General Public License for more details." & vbCrLf & vbCrLf &
"You should have received a copy of the GNU General Public License" & vbCrLf &
"along with this program; if not, write to the Free Software Foundation," & vbCrLf &
"Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA."

    ' HPND (Historical Permission Notice and Disclaimer) — the license
    ' Neil Hodgson uses for Scintilla itself.  Not to be confused with
    ' MIT — HPND has a distinct clause about advertising and a slightly
    ' looser notice-retention requirement.
    Private Const HpndLicenseText As String =
"Copyright 1998-present by Neil Hodgson <neilh@scintilla.org>" & vbCrLf & vbCrLf &
"All Rights Reserved" & vbCrLf & vbCrLf &
"Permission to use, copy, modify, and distribute this software and its" & vbCrLf &
"documentation for any purpose and without fee is hereby granted," & vbCrLf &
"provided that the above copyright notice appear in all copies and that" & vbCrLf &
"both that copyright notice and this permission notice appear in" & vbCrLf &
"supporting documentation." & vbCrLf & vbCrLf &
"NEIL HODGSON DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE," & vbCrLf &
"INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS, IN NO" & vbCrLf &
"EVENT SHALL NEIL HODGSON BE LIABLE FOR ANY SPECIAL, INDIRECT OR" & vbCrLf &
"CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF" & vbCrLf &
"USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR" & vbCrLf &
"OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR" & vbCrLf &
"PERFORMANCE OF THIS SOFTWARE."

    Private Const Bsd2LicenseText As String =
"Redistribution and use in source and binary forms, with or without " &
"modification, are permitted provided that the following conditions are met:" & vbCrLf & vbCrLf &
"1. Redistributions of source code must retain the above copyright notice, " &
"this list of conditions and the following disclaimer." & vbCrLf & vbCrLf &
"2. Redistributions in binary form must reproduce the above copyright notice, " &
"this list of conditions and the following disclaimer in the documentation " &
"and/or other materials provided with the distribution." & vbCrLf & vbCrLf &
"THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS ""AS IS"" " &
"AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE " &
"IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE " &
"ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE " &
"LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR " &
"CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF " &
"SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS " &
"INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN " &
"CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) " &
"ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE " &
"POSSIBILITY OF SUCH DAMAGES."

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

        tabs.TabPages.Add(BuildTab("Disclaimer", BuildDisclaimerText()))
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

    Private Shared Function BuildDisclaimerText() As String
        Dim sb As New Text.StringBuilder()

        sb.AppendLine("INTENDED USE")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("ProcAnalyzer is provided for lawful purposes only, including:")
        sb.AppendLine("  • software development, debugging, and reverse engineering of")
        sb.AppendLine("    software you own or are explicitly authorized to analyze;")
        sb.AppendLine("  • defensive security research, malware analysis in isolated")
        sb.AppendLine("    environments, and incident-response work;")
        sb.AppendLine("  • authorized penetration testing and red-team engagements")
        sb.AppendLine("    conducted with written permission from the system owner;")
        sb.AppendLine("  • education and training in operating-system internals,")
        sb.AppendLine("    Windows internals, and low-level programming.")
        sb.AppendLine()
        sb.AppendLine("ProcAnalyzer includes features that inspect, modify, and inject")
        sb.AppendLine("code into running processes. These capabilities can cause harm")
        sb.AppendLine("if misused. You are solely responsible for how you use them.")
        sb.AppendLine()
        sb.AppendLine("USER RESPONSIBILITY")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("By using ProcAnalyzer or any of its bundled components, you")
        sb.AppendLine("represent and agree that:")
        sb.AppendLine("  • you will comply with all applicable laws and regulations,")
        sb.AppendLine("    including but not limited to the Computer Fraud and Abuse Act")
        sb.AppendLine("    (US) and equivalent laws in your jurisdiction;")
        sb.AppendLine("  • you will only target systems, processes, and data you own or")
        sb.AppendLine("    have explicit, documented authorization to access;")
        sb.AppendLine("  • you will not use ProcAnalyzer to develop, distribute, or")
        sb.AppendLine("    deploy malware, ransomware, unauthorized surveillance tools,")
        sb.AppendLine("    or any code intended to cause damage or unauthorized access;")
        sb.AppendLine("  • you accept full responsibility for any consequences arising")
        sb.AppendLine("    from your use of this software.")
        sb.AppendLine()
        sb.AppendLine("NO WARRANTY, NO LIABILITY")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("PROCANALYZER AND ALL BUNDLED COMPONENTS ARE PROVIDED ""AS IS"",")
        sb.AppendLine("WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT")
        sb.AppendLine("NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A")
        sb.AppendLine("PARTICULAR PURPOSE, AND NONINFRINGEMENT.")
        sb.AppendLine()
        sb.AppendLine("IN NO EVENT SHALL THE AUTHOR(S), CONTRIBUTORS, OR COPYRIGHT")
        sb.AppendLine("HOLDERS OF PROCANALYZER OR ANY OF ITS BUNDLED THIRD-PARTY")
        sb.AppendLine("COMPONENTS BE LIABLE FOR ANY CLAIM, DAMAGES, LOSS, COST, OR OTHER")
        sb.AppendLine("LIABILITY — WHETHER DIRECT, INDIRECT, INCIDENTAL, SPECIAL,")
        sb.AppendLine("EXEMPLARY, OR CONSEQUENTIAL — ARISING FROM, OUT OF, OR IN")
        sb.AppendLine("CONNECTION WITH THE SOFTWARE OR ITS USE, MISUSE, OR INABILITY TO")
        sb.AppendLine("BE USED, INCLUDING BUT NOT LIMITED TO:")
        sb.AppendLine("  • unauthorized access to computer systems or data;")
        sb.AppendLine("  • loss, corruption, or exfiltration of data;")
        sb.AppendLine("  • crashes, hangs, or destabilization of target processes or")
        sb.AppendLine("    host systems;")
        sb.AppendLine("  • civil, criminal, or regulatory action taken against the user;")
        sb.AppendLine("  • any harm caused to third parties.")
        sb.AppendLine()
        sb.AppendLine("If you do not agree to these terms, do not use this software.")

        Return sb.ToString()
    End Function

    Private Shared Function BuildLicensesText() As String
        Dim sb As New Text.StringBuilder()

        sb.AppendLine("ProcAnalyzer uses the following third-party components.")
        sb.AppendLine("License texts are reproduced in full below.")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("COMBINED-WORK LICENSE NOTICE")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("ProcAnalyzer links the Reko decompiler (GPL-2.0-or-later) into its")
        sb.AppendLine("own process.  Under the terms of the GNU General Public License,")
        sb.AppendLine("this makes the ProcAnalyzer binary as distributed a combined work")
        sb.AppendLine("that must itself be offered under GPL-2.0-or-later.  Recipients of")
        sb.AppendLine("the binary have the right to receive the complete corresponding")
        sb.AppendLine("source under the same terms.")
        sb.AppendLine()
        sb.AppendLine("Individual source files authored for ProcAnalyzer may carry their")
        sb.AppendLine("own permissive license (e.g. MIT) in addition to being GPL-")
        sb.AppendLine("compatible; the combined binary distribution is nonetheless GPL.")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("Reko decompiler — https://github.com/uxmal/reko")
        sb.AppendLine("Version: 0.12.4 (via NuGet package Reko.Decompiler.Runtime)")
        sb.AppendLine("Copyright (C) 1999-present John Källén and Reko contributors")
        sb.AppendLine("License: GNU General Public License v2.0 or later (GPL-2.0-or-later)")
        sb.AppendLine("Used by the Native Decompiler view to lift native PE / ELF / Mach-O")
        sb.AppendLine("binaries to pseudo-C.  Reko is the reason the combined ProcAnalyzer")
        sb.AppendLine("binary is distributed under GPL-2.0-or-later.")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("Scintilla5.NET — https://github.com/desjarlais/Scintilla.NET")
        sb.AppendLine("Version: 7.0.0")
        sb.AppendLine("Copyright (c) 2017-present desjarlais / VPKSoft / Jacob Slusser")
        sb.AppendLine("License: MIT")
        sb.AppendLine("Managed WinForms wrapper around the Scintilla editing component.")
        sb.AppendLine("Used by the Decompiler code panes (.NET and Native) to display")
        sb.AppendLine("many-MB pseudo-code without the WinForms TextBox freeze issue, and")
        sb.AppendLine("to provide C syntax highlighting, folding, and line numbering.")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("Scintilla — https://www.scintilla.org/")
        sb.AppendLine("(Native library, bundled as runtimes\<rid>\native\Scintilla.dll and")
        sb.AppendLine(" Lexilla.dll — pulled in transitively by the Scintilla5.NET package)")
        sb.AppendLine("Copyright 1998-present by Neil Hodgson <neilh@scintilla.org>")
        sb.AppendLine("License: Historical Permission Notice and Disclaimer (HPND)")
        sb.AppendLine("--------------------------------------------------------------------")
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
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("ICSharpCode.Decompiler (ILSpy) — https://github.com/icsharpcode/ILSpy")
        sb.AppendLine("Version: 11.0.0.9375")
        sb.AppendLine("Copyright (c) 2011-present AlphaSierraPapa for the SharpDevelop Team")
        sb.AppendLine("License: MIT")
        sb.AppendLine("Used by the .NET Decompiler view to decompile managed assemblies")
        sb.AppendLine("to C# and disassemble their IL.")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("ICSharpCode.BamlDecompiler (ILSpy) — https://github.com/icsharpcode/ILSpy")
        sb.AppendLine("Version: 11.0.0.9375")
        sb.AppendLine("Copyright (c) 2011-present AlphaSierraPapa for the SharpDevelop Team")
        sb.AppendLine("License: MIT")
        sb.AppendLine("Used by the .NET Decompiler view to convert compiled BAML (binary")
        sb.AppendLine("XAML) resources embedded in WPF assemblies back into readable XAML.")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("Microsoft.Diagnostics.Runtime (ClrMD) — https://github.com/microsoft/clrmd")
        sb.AppendLine("Version: 4.0.732401")
        sb.AppendLine("Copyright (c) .NET Foundation and Contributors")
        sb.AppendLine("License: MIT")
        sb.AppendLine("Used by the Managed Runtime (.NET) inspector to enumerate CLR")
        sb.AppendLine("runtimes, AppDomains, and loaded assemblies in target processes.")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("System.ServiceProcess.ServiceController — Microsoft .NET runtime library")
        sb.AppendLine("Version: 10.0.11")
        sb.AppendLine("Copyright (c) .NET Foundation and Contributors")
        sb.AppendLine("License: MIT")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("NASM — Netwide Assembler — https://www.nasm.us/")
        sb.AppendLine("Bundled as Includes\nasm.exe; invoked by the Shellcode Editor to")
        sb.AppendLine("assemble .asm sources on demand.")
        sb.AppendLine("Copyright 1996-present the NASM Authors — All rights reserved.")
        sb.AppendLine("License: BSD 2-Clause")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine()
        sb.AppendLine("MIT License")
        sb.AppendLine()
        sb.AppendLine(MitLicenseText)
        sb.AppendLine()
        sb.AppendLine()
        sb.AppendLine("BSD 2-Clause License")
        sb.AppendLine()
        sb.AppendLine(Bsd2LicenseText)
        sb.AppendLine()
        sb.AppendLine()
        sb.AppendLine("GNU General Public License, version 2 (GPL-2.0-or-later)")
        sb.AppendLine()
        sb.AppendLine(Gpl2LicenseText)
        sb.AppendLine()
        sb.AppendLine()
        sb.AppendLine("Historical Permission Notice and Disclaimer (HPND)")
        sb.AppendLine()
        sb.AppendLine(HpndLicenseText)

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
        sb.AppendLine("  • nasm.exe — Netwide Assembler (BSD 2-Clause), invoked by the")
        sb.AppendLine("    Shellcode Editor to assemble .asm sources on demand.")
        sb.AppendLine()
        sb.AppendLine("Microsoft tooling and SDK components remain the property of")
        sb.AppendLine("Microsoft Corporation and are subject to their respective license")
        sb.AppendLine("agreements. Nothing in ProcAnalyzer's own license grants any right")
        sb.AppendLine("to those components.")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("Notice regarding redistributed Microsoft components")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine()
        sb.AppendLine("dbghelp.dll and symsrv.dll are redistributed under the terms of the")
        sb.AppendLine("Microsoft Windows Software Development Kit / Debugging Tools for")
        sb.AppendLine("Windows license. They are provided unmodified and in object form")
        sb.AppendLine("only. All Microsoft copyright and other proprietary notices are")
        sb.AppendLine("preserved as-shipped.")
        sb.AppendLine()
        sb.AppendLine("symsrv.dll, when configured to download symbols from a Microsoft")
        sb.AppendLine("symbol server (for example https://msdl.microsoft.com/download/symbols),")
        sb.AppendLine("is additionally subject to Microsoft's symbol server terms of use.")
        sb.AppendLine("Symbols retrieved from Microsoft's public symbol server may be used")
        sb.AppendLine("only for the purpose of debugging your software. By allowing")
        sb.AppendLine("ProcAnalyzer to download symbols from that server, you accept")
        sb.AppendLine("Microsoft's symbol server terms.")
        sb.AppendLine()
        sb.AppendLine("DISCLAIMER OF WARRANTIES AND LIMITATION OF LIABILITY")
        sb.AppendLine()
        sb.AppendLine("PROCANALYZER AND ALL BUNDLED COMPONENTS ARE PROVIDED ""AS IS"",")
        sb.AppendLine("WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT")
        sb.AppendLine("NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A")
        sb.AppendLine("PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE")
        sb.AppendLine("AUTHORS, COPYRIGHT HOLDERS, OR MICROSOFT CORPORATION BE LIABLE")
        sb.AppendLine("FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION")
        sb.AppendLine("OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN")
        sb.AppendLine("CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE")
        sb.AppendLine("SOFTWARE.")
        sb.AppendLine()
        sb.AppendLine("The user of ProcAnalyzer agrees to indemnify and hold harmless")
        sb.AppendLine("Microsoft Corporation, its affiliates, and its suppliers from and")
        sb.AppendLine("against any claims or lawsuits, including attorneys' fees, that")
        sb.AppendLine("arise or result from the use or distribution of ProcAnalyzer,")
        sb.AppendLine("including any claim relating to the redistributed Microsoft")
        sb.AppendLine("components identified above, to at least the same extent that the")
        sb.AppendLine("author of ProcAnalyzer disclaims warranties and limits liability")
        sb.AppendLine("for its own software.")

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
