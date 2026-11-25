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

    ' Apache-2.0 — reproduced in full for SQLitePCLRaw (Microsoft.Data.Sqlite's
    ' native binding layer). The Apache license is long; kept verbatim to
    ' satisfy the license's "include a copy" requirement without linking out.
    Private Const Apache2LicenseText As String =
"                                 Apache License" & vbCrLf &
"                           Version 2.0, January 2004" & vbCrLf &
"                        http://www.apache.org/licenses/" & vbCrLf & vbCrLf &
"TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION" & vbCrLf & vbCrLf &
"1. Definitions." & vbCrLf & vbCrLf &
"   ""License"" shall mean the terms and conditions for use, reproduction, and" & vbCrLf &
"   distribution as defined by Sections 1 through 9 of this document." & vbCrLf & vbCrLf &
"   ""Licensor"" shall mean the copyright owner or entity authorized by the" & vbCrLf &
"   copyright owner that is granting the License." & vbCrLf & vbCrLf &
"   ""Legal Entity"" shall mean the union of the acting entity and all other" & vbCrLf &
"   entities that control, are controlled by, or are under common control" & vbCrLf &
"   with that entity." & vbCrLf & vbCrLf &
"   ""You"" (or ""Your"") shall mean an individual or Legal Entity exercising" & vbCrLf &
"   permissions granted by this License." & vbCrLf & vbCrLf &
"   ""Source"" form shall mean the preferred form for making modifications," & vbCrLf &
"   including but not limited to software source code, documentation source," & vbCrLf &
"   and configuration files." & vbCrLf & vbCrLf &
"   ""Object"" form shall mean any form resulting from mechanical transformation" & vbCrLf &
"   or translation of a Source form, including but not limited to compiled" & vbCrLf &
"   object code, generated documentation, and conversions to other media types." & vbCrLf & vbCrLf &
"   ""Work"" shall mean the work of authorship, whether in Source or Object" & vbCrLf &
"   form, made available under the License, as indicated by a copyright notice" & vbCrLf &
"   that is included in or attached to the work." & vbCrLf & vbCrLf &
"   ""Derivative Works"" shall mean any work that is based on (or derived from)" & vbCrLf &
"   the Work and for which the editorial revisions, annotations, elaborations," & vbCrLf &
"   or other modifications represent, as a whole, an original work of authorship." & vbCrLf &
"   For the purposes of this License, Derivative Works shall not include works" & vbCrLf &
"   that remain separable from, or merely link (or bind by name) to the" & vbCrLf &
"   interfaces of, the Work and Derivative Works thereof." & vbCrLf & vbCrLf &
"   ""Contribution"" shall mean any work of authorship, including the original" & vbCrLf &
"   version of the Work and any modifications or additions to that Work or" & vbCrLf &
"   Derivative Works thereof, that is intentionally submitted to Licensor for" & vbCrLf &
"   inclusion in the Work by the copyright owner or by an individual or Legal" & vbCrLf &
"   Entity authorized to submit on behalf of the copyright owner." & vbCrLf & vbCrLf &
"   ""Contributor"" shall mean Licensor and any individual or Legal Entity on" & vbCrLf &
"   behalf of whom a Contribution has been received by Licensor and subsequently" & vbCrLf &
"   incorporated within the Work." & vbCrLf & vbCrLf &
"2. Grant of Copyright License. Subject to the terms and conditions of this" & vbCrLf &
"   License, each Contributor hereby grants to You a perpetual, worldwide," & vbCrLf &
"   non-exclusive, no-charge, royalty-free, irrevocable copyright license to" & vbCrLf &
"   reproduce, prepare Derivative Works of, publicly display, publicly perform," & vbCrLf &
"   sublicense, and distribute the Work and such Derivative Works in Source or" & vbCrLf &
"   Object form." & vbCrLf & vbCrLf &
"3. Grant of Patent License. Subject to the terms and conditions of this" & vbCrLf &
"   License, each Contributor hereby grants to You a perpetual, worldwide," & vbCrLf &
"   non-exclusive, no-charge, royalty-free, irrevocable (except as stated in" & vbCrLf &
"   this section) patent license to make, have made, use, offer to sell, sell," & vbCrLf &
"   import, and otherwise transfer the Work, where such license applies only" & vbCrLf &
"   to those patent claims licensable by such Contributor that are necessarily" & vbCrLf &
"   infringed by their Contribution(s) alone or by combination of their" & vbCrLf &
"   Contribution(s) with the Work to which such Contribution(s) was submitted." & vbCrLf &
"   If You institute patent litigation against any entity (including a" & vbCrLf &
"   cross-claim or counterclaim in a lawsuit) alleging that the Work or a" & vbCrLf &
"   Contribution incorporated within the Work constitutes direct or contributory" & vbCrLf &
"   patent infringement, then any patent licenses granted to You under this" & vbCrLf &
"   License for that Work shall terminate as of the date such litigation is filed." & vbCrLf & vbCrLf &
"4. Redistribution. You may reproduce and distribute copies of the Work or" & vbCrLf &
"   Derivative Works thereof in any medium, with or without modifications, and" & vbCrLf &
"   in Source or Object form, provided that You meet the following conditions:" & vbCrLf & vbCrLf &
"   (a) You must give any other recipients of the Work or Derivative Works a" & vbCrLf &
"       copy of this License; and" & vbCrLf &
"   (b) You must cause any modified files to carry prominent notices stating" & vbCrLf &
"       that You changed the files; and" & vbCrLf &
"   (c) You must retain, in the Source form of any Derivative Works that You" & vbCrLf &
"       distribute, all copyright, patent, trademark, and attribution notices" & vbCrLf &
"       from the Source form of the Work, excluding those notices that do not" & vbCrLf &
"       pertain to any part of the Derivative Works; and" & vbCrLf &
"   (d) If the Work includes a ""NOTICE"" text file as part of its distribution," & vbCrLf &
"       then any Derivative Works that You distribute must include a readable" & vbCrLf &
"       copy of the attribution notices contained within such NOTICE file." & vbCrLf & vbCrLf &
"5. Submission of Contributions. Unless You explicitly state otherwise, any" & vbCrLf &
"   Contribution intentionally submitted for inclusion in the Work by You to" & vbCrLf &
"   the Licensor shall be under the terms and conditions of this License," & vbCrLf &
"   without any additional terms or conditions." & vbCrLf & vbCrLf &
"6. Trademarks. This License does not grant permission to use the trade names," & vbCrLf &
"   trademarks, service marks, or product names of the Licensor." & vbCrLf & vbCrLf &
"7. Disclaimer of Warranty. Unless required by applicable law or agreed to in" & vbCrLf &
"   writing, Licensor provides the Work (and each Contributor provides its" & vbCrLf &
"   Contributions) on an ""AS IS"" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF" & vbCrLf &
"   ANY KIND, either express or implied, including, without limitation, any" & vbCrLf &
"   warranties or conditions of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or" & vbCrLf &
"   FITNESS FOR A PARTICULAR PURPOSE." & vbCrLf & vbCrLf &
"8. Limitation of Liability. In no event and under no legal theory shall any" & vbCrLf &
"   Contributor be liable to You for damages, including any direct, indirect," & vbCrLf &
"   special, incidental, or consequential damages of any character arising as" & vbCrLf &
"   a result of this License or out of the use or inability to use the Work." & vbCrLf & vbCrLf &
"9. Accepting Warranty or Additional Liability. While redistributing the Work" & vbCrLf &
"   or Derivative Works thereof, You may choose to offer, and charge a fee" & vbCrLf &
"   for, acceptance of support, warranty, indemnity, or other liability" & vbCrLf &
"   obligations and/or rights consistent with this License."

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
        ClientSize = New Size(700, 555)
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
            .Size = New Size(668, 92)
        }

        Dim tabs As New TabControl() With {
            .Location = New Point(12, 140),
            .Size = New Size(676, 310),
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

        ' One LinkLabel with LinkArea on just the clickable phrase, so the whole
        ' sentence lays out as a single line and never collides with the OK button.
        Const DonateText As String = "If you find this program useful, please consider donating to support the project."
        Const DonateLinkPhrase As String = "donating to support the project"
        Dim donateLink As New LinkLabel() With {
            .Text = DonateText,
            .AutoSize = True,
            .Anchor = AnchorStyles.Bottom Or AnchorStyles.Left,
            .Font = New Font(SystemFonts.MessageBoxFont.FontFamily, 10.0F, FontStyle.Bold),
            .LinkArea = New LinkArea(DonateText.IndexOf(DonateLinkPhrase), DonateLinkPhrase.Length),
            .LinkBehavior = LinkBehavior.AlwaysUnderline,
            .LinkColor = Color.FromArgb(0, 102, 204)
        }
        donateLink.Location = New Point(14, tabs.Bottom + 12)
        AddHandler donateLink.LinkClicked, AddressOf OnDonateLinkClicked

        AcceptButton = okButton
        CancelButton = okButton

        Controls.AddRange(New Control() {titleLabel, infoLabel, tabs,
                                         donateLink, okButton})
    End Sub

    Private Sub OnDonateLinkClicked(sender As Object, e As LinkLabelLinkClickedEventArgs)
        DirectCast(sender, LinkLabel).LinkVisited = True
        Try
            Process.Start(New ProcessStartInfo("https://paypal.me/shad0vvfax") With {
                .UseShellExecute = True
            })
        Catch
            ' Opening the browser is a best-effort courtesy; never fail the About box.
        End Try
    End Sub

    ' Package name -> version string, loaded once from the deps.json file
    ' MSBuild drops next to the exe. Replaces the hand-maintained version
    ' numbers that used to drift out of sync with the .vbproj.
    Private Shared ReadOnly PackageVersions As Dictionary(Of String, String) = LoadPackageVersions()

    Private Shared Function LoadPackageVersions() As Dictionary(Of String, String)
        Dim result As New Dictionary(Of String, String)(StringComparer.OrdinalIgnoreCase)
        Try
            Dim asmPath = Assembly.GetExecutingAssembly().Location
            If String.IsNullOrEmpty(asmPath) Then Return result

            Dim depsPath = System.IO.Path.ChangeExtension(asmPath, ".deps.json")
            If Not System.IO.File.Exists(depsPath) Then Return result

            Using doc = System.Text.Json.JsonDocument.Parse(System.IO.File.ReadAllBytes(depsPath))
                Dim libs As System.Text.Json.JsonElement
                If doc.RootElement.TryGetProperty("libraries", libs) Then
                    For Each entry In libs.EnumerateObject()
                        Dim typeProp As System.Text.Json.JsonElement
                        If entry.Value.TryGetProperty("type", typeProp) AndAlso
                           typeProp.GetString() = "package" Then
                            ' Key is "<name>/<version>" — e.g. "Iced/1.21.0".
                            Dim slash = entry.Name.IndexOf("/"c)
                            If slash > 0 Then
                                result(entry.Name.Substring(0, slash)) = entry.Name.Substring(slash + 1)
                            End If
                        End If
                    Next
                End If
            End Using
        Catch
            ' The About box must never fail to open; return what we have.
        End Try
        Return result
    End Function

    Private Shared Function PkgVer(packageId As String) As String
        Dim v As String = Nothing
        If PackageVersions.TryGetValue(packageId, v) Then Return v
        Return "unknown"
    End Function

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
        sb.AppendLine("Scintilla5.NET — https://github.com/desjarlais/Scintilla.NET")
        sb.AppendLine("Version: " & PkgVer("Scintilla5.NET"))
        sb.AppendLine("Copyright (c) 2017-present desjarlais / VPKSoft / Jacob Slusser")
        sb.AppendLine("License: MIT")
        sb.AppendLine("Managed WinForms wrapper around the Scintilla editing component.")
        sb.AppendLine("Used by the .NET Decompiler code pane to display many-MB decompiled")
        sb.AppendLine("output without the WinForms TextBox freeze issue, and to provide")
        sb.AppendLine("C-family syntax highlighting, folding, and line numbering.")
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
        sb.AppendLine("Version: " & PkgVer("Iced"))
        sb.AppendLine("Copyright (C) 2018-present iced project and contributors")
        sb.AppendLine("License: MIT")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("WinForms.DataVisualization — https://github.com/dotnet/winforms-datavisualization")
        sb.AppendLine("Version: " & PkgVer("WinForms.DataVisualization"))
        sb.AppendLine("Copyright (c) .NET Foundation and Contributors")
        sb.AppendLine("License: MIT")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("ICSharpCode.Decompiler (ILSpy) — https://github.com/icsharpcode/ILSpy")
        sb.AppendLine("Version: " & PkgVer("ICSharpCode.Decompiler"))
        sb.AppendLine("Copyright (c) 2011-present AlphaSierraPapa for the SharpDevelop Team")
        sb.AppendLine("License: MIT")
        sb.AppendLine("Used by the .NET Decompiler view to decompile managed assemblies")
        sb.AppendLine("to C# and disassemble their IL.")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("ICSharpCode.BamlDecompiler (ILSpy) — https://github.com/icsharpcode/ILSpy")
        sb.AppendLine("Version: " & PkgVer("ICSharpCode.BamlDecompiler"))
        sb.AppendLine("Copyright (c) 2011-present AlphaSierraPapa for the SharpDevelop Team")
        sb.AppendLine("License: MIT")
        sb.AppendLine("Used by the .NET Decompiler view to convert compiled BAML (binary")
        sb.AppendLine("XAML) resources embedded in WPF assemblies back into readable XAML.")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("Microsoft.Diagnostics.Runtime (ClrMD) — https://github.com/microsoft/clrmd")
        sb.AppendLine("Version: " & PkgVer("Microsoft.Diagnostics.Runtime"))
        sb.AppendLine("Copyright (c) .NET Foundation and Contributors")
        sb.AppendLine("License: MIT")
        sb.AppendLine("Used by the Managed Runtime (.NET) inspector to enumerate CLR")
        sb.AppendLine("runtimes, AppDomains, and loaded assemblies in target processes.")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("Additional transitive dependencies pulled in by")
        sb.AppendLine("Microsoft.Diagnostics.Runtime (for Azure symbol-server auth support):")
        sb.AppendLine("  • Microsoft.Diagnostics.NETCore.Client")
        sb.AppendLine("  • Azure.Identity, Azure.Core")
        sb.AppendLine("  • Microsoft.Identity.Client (+ Extensions.Msal)")
        sb.AppendLine("  • Microsoft.IdentityModel.Abstractions")
        sb.AppendLine("  • Microsoft.Security.AntiSSRF")
        sb.AppendLine("  • System.ClientModel, System.Memory.Data")
        sb.AppendLine("  • System.Diagnostics.EventLog")
        sb.AppendLine("  • Microsoft.Bcl.AsyncInterfaces")
        sb.AppendLine("  • Microsoft.Extensions.* (Configuration.Abstractions,")
        sb.AppendLine("    DependencyInjection.Abstractions, Diagnostics.Abstractions,")
        sb.AppendLine("    FileProviders.Abstractions, Hosting.Abstractions,")
        sb.AppendLine("    Logging.Abstractions, Options, Primitives)")
        sb.AppendLine("All © .NET Foundation / Microsoft / Azure SDK contributors.")
        sb.AppendLine("License: MIT")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("System.ServiceProcess.ServiceController — Microsoft .NET runtime library")
        sb.AppendLine("Version: " & PkgVer("System.ServiceProcess.ServiceController"))
        sb.AppendLine("Copyright (c) .NET Foundation and Contributors")
        sb.AppendLine("License: MIT")
        sb.AppendLine("Used by the Autoruns view to enumerate installed Windows services.")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("Microsoft.Data.Sqlite — https://github.com/dotnet/efcore")
        sb.AppendLine("Version: " & PkgVer("Microsoft.Data.Sqlite"))
        sb.AppendLine("Copyright (c) .NET Foundation and Contributors")
        sb.AppendLine("License: MIT")
        sb.AppendLine("Used by the Browser Hijack Scanner to read Firefox permissions.sqlite")
        sb.AppendLine("(site notification / permission overrides) and Chromium 'Web Data'")
        sb.AppendLine("(keywords table — all registered search engines).")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("SQLitePCLRaw — https://github.com/ericsink/SQLitePCL.raw")
        sb.AppendLine("(Transitive dependency of Microsoft.Data.Sqlite — provides the")
        sb.AppendLine(" native binding layer and bundles the e_sqlite3 native library)")
        sb.AppendLine("Copyright (c) 2014-present Eric Sink")
        sb.AppendLine("License: Apache License 2.0")
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine()
        sb.AppendLine("--------------------------------------------------------------------")
        sb.AppendLine("SQLite — https://www.sqlite.org/")
        sb.AppendLine("(Native library, bundled by SQLitePCLRaw as e_sqlite3.dll)")
        sb.AppendLine("License: Public Domain")
        sb.AppendLine()
        sb.AppendLine("SQLite is in the public domain. The author disclaims copyright to")
        sb.AppendLine("the source code. Anyone is free to copy, modify, publish, use," & Chr(10) &
                      "compile, sell, or distribute the original SQLite code, either in")
        sb.AppendLine("source code form or as a compiled binary, for any purpose,")
        sb.AppendLine("commercial or non-commercial, and by any means.")
        sb.AppendLine()
        sb.AppendLine("See https://www.sqlite.org/copyright.html for the full statement.")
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
        sb.AppendLine("Historical Permission Notice and Disclaimer (HPND)")
        sb.AppendLine()
        sb.AppendLine(HpndLicenseText)
        sb.AppendLine()
        sb.AppendLine()
        sb.AppendLine("Apache License, Version 2.0")
        sb.AppendLine()
        sb.AppendLine(Apache2LicenseText)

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
