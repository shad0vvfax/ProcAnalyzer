Option Strict On
Option Infer On

Imports System.IO
Imports System.Text
Imports System.Text.Json

' Combines any number of .json files produced by the app into a single HTML
' report. Three in-app shapes are rendered as structured tables:
'
'   1. DGV grid export (AppUtils.ExportDgvToJsonFile and ApiTraceForm):
'        { "exported", "source", "columns": [...], "rows": [ {..}, .. ] }
'
'   2. Module call graph (AppUtils.ExportCallGraphToJsonFile):
'        { "exported", "source", "roots": [rva, ...],
'          "nodes": { "0xRVA": { "name", "internalCallees", "externalCallees",
'                                "truncated"? }, ... } }
'
'   3. Browser-hijack scan result (BrowserHijackScanForm.BuildJson):
'        { "StartedUtc", "CompletedUtc", "Findings": [{...}],
'          "IsManagedDevice", "ManagedReason", "InspectedProfiles",
'          "Errors", ... }
'
' Anything else falls through to a raw pretty-printed JSON dump so the
' report is still useful for one-off exporters.
Public Module JsonReportBuilder

    ' Cap per-file row count so a 185k-row grid doesn't produce an HTML
    ' file the browser refuses to open. Truncation is called out inline.
    Private Const MaxRowsPerFile As Integer = 10000

    Public Function BuildCombinedHtmlReport(files As IList(Of String), outPath As String) As Boolean
        Try
            Dim sb As New StringBuilder(64 * 1024)
            WriteHeader(sb, files.Count)
            WriteToc(sb, files)

            For i = 0 To files.Count - 1
                WriteFileSection(sb, files(i), i)
            Next

            sb.AppendLine("</body></html>")
            File.WriteAllText(outPath, sb.ToString(), Encoding.UTF8)
            Return True
        Catch ex As Exception
            AppUtils.Log("Report", $"BuildCombinedHtmlReport failed: {ex.Message}")
            Return False
        End Try
    End Function

    Private Sub WriteHeader(sb As StringBuilder, fileCount As Integer)
        sb.AppendLine("<html><head><meta charset=""utf-8""><title>ProcAnalyzer combined report</title>")
        sb.AppendLine("<style>")
        sb.AppendLine("body{font-family:Segoe UI,Arial,sans-serif;background:#1e1e1e;color:#ddd;padding:24px;max-width:1400px;margin:0 auto}")
        sb.AppendLine("h1{margin:0 0 8px 0}h2{margin-top:32px;padding-bottom:4px;border-bottom:1px solid #555;color:#e6e6e6}")
        sb.AppendLine("h3{margin-top:24px;color:#7cb7ff}")
        sb.AppendLine("a{color:#7cb7ff;text-decoration:none}a:hover{text-decoration:underline}")
        sb.AppendLine("table{border-collapse:collapse;width:100%;margin-top:8px}")
        sb.AppendLine("th,td{border:1px solid #444;padding:4px 8px;text-align:left;font-size:12px;vertical-align:top}")
        sb.AppendLine("th{background:#2d2d2d;position:sticky;top:0}")
        sb.AppendLine("tr:nth-child(even){background:#242424}")
        sb.AppendLine(".mono{font-family:Consolas,monospace;font-size:12px;color:#c4dfff}")
        sb.AppendLine(".kv{width:180px;color:#bbb}")
        sb.AppendLine(".meta{margin:6px 0 14px 0;color:#aaa;font-size:13px}")
        sb.AppendLine(".warn{background:#5c4d1a;color:#fff;padding:6px 10px;border-radius:3px;margin:8px 0;display:inline-block}")
        sb.AppendLine(".err{background:#5c1a1a;color:#fff;padding:6px 10px;border-radius:3px;margin:8px 0;display:inline-block}")
        sb.AppendLine("pre{background:#111;padding:12px;border:1px solid #333;overflow:auto;font-family:Consolas,monospace;font-size:12px;color:#c4dfff}")
        sb.AppendLine(".toc{background:#242424;padding:12px 18px;border:1px solid #333;border-radius:4px}")
        sb.AppendLine(".toc ol{margin:6px 0 0 20px;padding:0}")
        sb.AppendLine(".scroll{max-height:70vh;overflow:auto;border:1px solid #333}")
        sb.AppendLine("</style></head><body>")
        sb.AppendLine($"<h1>ProcAnalyzer combined report</h1>")
        sb.AppendLine($"<div class=""meta"">Generated {HtmlEsc(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"))} &mdash; {fileCount} file(s)</div>")
    End Sub

    Private Sub WriteToc(sb As StringBuilder, files As IList(Of String))
        sb.AppendLine("<div class=""toc""><b>Contents</b><ol>")
        For i = 0 To files.Count - 1
            sb.AppendLine($"<li><a href=""#f{i}"">{HtmlEsc(Path.GetFileName(files(i)))}</a></li>")
        Next
        sb.AppendLine("</ol></div>")
    End Sub

    Private Sub WriteFileSection(sb As StringBuilder, filePath As String, idx As Integer)
        sb.AppendLine($"<h2 id=""f{idx}"">{HtmlEsc(Path.GetFileName(filePath))}</h2>")
        sb.AppendLine($"<div class=""meta mono"">{HtmlEsc(filePath)}</div>")

        Dim raw As String
        Try
            raw = File.ReadAllText(filePath)
        Catch ex As Exception
            sb.AppendLine($"<div class=""err"">Could not read file: {HtmlEsc(ex.Message)}</div>")
            Return
        End Try

        Dim doc As JsonDocument = Nothing
        Try
            doc = JsonDocument.Parse(raw)
        Catch ex As Exception
            sb.AppendLine($"<div class=""err"">Not valid JSON: {HtmlEsc(ex.Message)}</div>")
            sb.AppendLine("<pre>" & HtmlEsc(Truncate(raw, 20000)) & "</pre>")
            Return
        End Try

        Using doc
            If IsDgvExportShape(doc.RootElement) Then
                WriteDgvTable(sb, doc.RootElement)
            ElseIf IsCallGraphShape(doc.RootElement) Then
                WriteCallGraph(sb, doc.RootElement)
            ElseIf IsBrowserHijackShape(doc.RootElement) Then
                WriteBrowserHijack(sb, doc.RootElement)
            Else
                sb.AppendLine("<div class=""warn"">JSON shape not recognised &mdash; dumping raw content.</div>")
                sb.AppendLine("<pre>" & HtmlEsc(Truncate(PrettyPrint(doc.RootElement), 200000)) & "</pre>")
            End If
        End Using
    End Sub

    Private Function IsDgvExportShape(root As JsonElement) As Boolean
        If root.ValueKind <> JsonValueKind.Object Then Return False
        Dim colsEl As JsonElement, rowsEl As JsonElement
        If Not root.TryGetProperty("columns", colsEl) Then Return False
        If Not root.TryGetProperty("rows", rowsEl) Then Return False
        Return colsEl.ValueKind = JsonValueKind.Array AndAlso rowsEl.ValueKind = JsonValueKind.Array
    End Function

    Private Function IsCallGraphShape(root As JsonElement) As Boolean
        If root.ValueKind <> JsonValueKind.Object Then Return False
        Dim rootsEl As JsonElement, nodesEl As JsonElement
        If Not root.TryGetProperty("roots", rootsEl) Then Return False
        If Not root.TryGetProperty("nodes", nodesEl) Then Return False
        Return rootsEl.ValueKind = JsonValueKind.Array AndAlso nodesEl.ValueKind = JsonValueKind.Object
    End Function

    Private Function IsBrowserHijackShape(root As JsonElement) As Boolean
        If root.ValueKind <> JsonValueKind.Object Then Return False
        Dim findingsEl As JsonElement, profilesEl As JsonElement
        If Not root.TryGetProperty("Findings", findingsEl) Then Return False
        If Not root.TryGetProperty("InspectedProfiles", profilesEl) Then Return False
        Return findingsEl.ValueKind = JsonValueKind.Array
    End Function

    Private Sub WriteDgvTable(sb As StringBuilder, root As JsonElement)
        Dim source As String = ""
        Dim exported As String = ""
        Dim tmp As JsonElement
        If root.TryGetProperty("source", tmp) AndAlso tmp.ValueKind = JsonValueKind.String Then source = tmp.GetString()
        If root.TryGetProperty("exported", tmp) AndAlso tmp.ValueKind = JsonValueKind.String Then exported = tmp.GetString()

        Dim cols As New List(Of String)
        Dim colsEl = root.GetProperty("columns")
        For Each c In colsEl.EnumerateArray()
            cols.Add(If(c.ValueKind = JsonValueKind.String, c.GetString(), c.ToString()))
        Next

        Dim rowsEl = root.GetProperty("rows")
        Dim totalRows = rowsEl.GetArrayLength()

        sb.AppendLine("<table><tr><td class=""kv"">Source</td><td>" & HtmlEsc(source) & "</td></tr>")
        sb.AppendLine("<tr><td class=""kv"">Exported</td><td class=""mono"">" & HtmlEsc(exported) & "</td></tr>")
        sb.AppendLine("<tr><td class=""kv"">Columns</td><td>" & cols.Count.ToString() & "</td></tr>")
        sb.AppendLine("<tr><td class=""kv"">Rows</td><td>" & totalRows.ToString() & "</td></tr></table>")

        If cols.Count = 0 Then
            sb.AppendLine("<div class=""warn"">No columns declared.</div>")
            Return
        End If

        Dim shown = Math.Min(totalRows, MaxRowsPerFile)
        If shown < totalRows Then
            sb.AppendLine($"<div class=""warn"">Showing first {shown:N0} of {totalRows:N0} rows (per-file cap).</div>")
        End If

        sb.AppendLine("<div class=""scroll""><table><thead><tr>")
        For Each col In cols
            sb.AppendLine("<th>" & HtmlEsc(col) & "</th>")
        Next
        sb.AppendLine("</tr></thead><tbody>")

        Dim i As Integer = 0
        For Each rowEl In rowsEl.EnumerateArray()
            If i >= shown Then Exit For
            sb.Append("<tr>")
            For Each col In cols
                Dim v As JsonElement, cell As String = ""
                If rowEl.ValueKind = JsonValueKind.Object AndAlso rowEl.TryGetProperty(col, v) Then
                    cell = If(v.ValueKind = JsonValueKind.String, v.GetString(), v.ToString())
                End If
                sb.Append("<td>").Append(HtmlEsc(cell)).Append("</td>")
            Next
            sb.AppendLine("</tr>")
            i += 1
        Next
        sb.AppendLine("</tbody></table></div>")
    End Sub

    ' ── Call graph renderer ──────────────────────────────────────────────
    ' Renders ExportCallGraphToJsonFile output: metadata table, a list of
    ' root RVAs, then one row per node (analyzed + truncation stubs).
    Private Sub WriteCallGraph(sb As StringBuilder, root As JsonElement)
        Dim source As String = ""
        Dim exported As String = ""
        Dim tmp As JsonElement
        If root.TryGetProperty("source", tmp) AndAlso tmp.ValueKind = JsonValueKind.String Then source = tmp.GetString()
        If root.TryGetProperty("exported", tmp) AndAlso tmp.ValueKind = JsonValueKind.String Then exported = tmp.GetString()

        Dim rootsEl = root.GetProperty("roots")
        Dim nodesEl = root.GetProperty("nodes")

        Dim totalNodes As Integer = 0
        Dim stubCount As Integer = 0
        For Each prop In nodesEl.EnumerateObject()
            totalNodes += 1
            Dim tr As JsonElement
            If prop.Value.ValueKind = JsonValueKind.Object _
                    AndAlso prop.Value.TryGetProperty("truncated", tr) _
                    AndAlso tr.ValueKind = JsonValueKind.True Then
                stubCount += 1
            End If
        Next

        sb.AppendLine("<table><tr><td class=""kv"">Source</td><td>" & HtmlEsc(source) & "</td></tr>")
        sb.AppendLine("<tr><td class=""kv"">Exported</td><td class=""mono"">" & HtmlEsc(exported) & "</td></tr>")
        sb.AppendLine("<tr><td class=""kv"">Roots</td><td>" & rootsEl.GetArrayLength().ToString() & "</td></tr>")
        sb.AppendLine("<tr><td class=""kv"">Nodes</td><td>" & totalNodes.ToString() &
                      " (" & (totalNodes - stubCount).ToString() & " analyzed, " & stubCount.ToString() & " truncation stub(s))</td></tr></table>")

        If rootsEl.GetArrayLength() > 0 Then
            sb.AppendLine("<h3>Roots</h3><div class=""mono""><pre>")
            For Each r In rootsEl.EnumerateArray()
                sb.AppendLine(HtmlEsc(If(r.ValueKind = JsonValueKind.String, r.GetString(), r.ToString())))
            Next
            sb.AppendLine("</pre></div>")
        End If

        Dim shown = Math.Min(totalNodes, MaxRowsPerFile)
        If shown < totalNodes Then
            sb.AppendLine($"<div class=""warn"">Showing first {shown:N0} of {totalNodes:N0} nodes (per-file cap).</div>")
        End If

        sb.AppendLine("<h3>Nodes</h3>")
        sb.AppendLine("<div class=""scroll""><table><thead><tr>")
        sb.AppendLine("<th>RVA</th><th>Name</th><th>Internal callees</th><th>External callees</th><th>Note</th>")
        sb.AppendLine("</tr></thead><tbody>")

        Dim i As Integer = 0
        For Each prop In nodesEl.EnumerateObject()
            If i >= shown Then Exit For
            i += 1

            Dim rva = prop.Name
            Dim name As String = ""
            Dim intList As String = ""
            Dim extList As String = ""
            Dim note As String = ""

            If prop.Value.ValueKind = JsonValueKind.Object Then
                Dim v As JsonElement
                If prop.Value.TryGetProperty("name", v) AndAlso v.ValueKind = JsonValueKind.String Then name = v.GetString()
                If prop.Value.TryGetProperty("internalCallees", v) AndAlso v.ValueKind = JsonValueKind.Array Then intList = JoinStringArray(v)
                If prop.Value.TryGetProperty("externalCallees", v) AndAlso v.ValueKind = JsonValueKind.Array Then extList = JoinStringArray(v)
                If prop.Value.TryGetProperty("truncated", v) AndAlso v.ValueKind = JsonValueKind.True Then note = "truncated"
            End If

            sb.Append("<tr><td class=""mono"">").Append(HtmlEsc(rva)).Append("</td>")
            sb.Append("<td class=""mono"">").Append(HtmlEsc(name)).Append("</td>")
            sb.Append("<td class=""mono"">").Append(HtmlEsc(intList)).Append("</td>")
            sb.Append("<td class=""mono"">").Append(HtmlEsc(extList)).Append("</td>")
            sb.Append("<td>").Append(HtmlEsc(note)).AppendLine("</td></tr>")
        Next

        sb.AppendLine("</tbody></table></div>")
    End Sub

    Private Function JoinStringArray(arr As JsonElement) As String
        Dim parts As New List(Of String)
        For Each el In arr.EnumerateArray()
            parts.Add(If(el.ValueKind = JsonValueKind.String, el.GetString(), el.ToString()))
        Next
        Return String.Join(", ", parts)
    End Function

    ' ── Browser-hijack scan renderer ─────────────────────────────────────
    ' Renders BrowserHijackScanForm.BuildJson output (System.Text.Json
    ' serialization of BrowserHijackScanner.ScanResult, so property names
    ' are PascalCase and Severity is an integer 0..4).
    Private ReadOnly BrowserHijackSeverityNames As String() =
        {"Info", "Low", "Medium", "High", "Critical"}

    Private Sub WriteBrowserHijack(sb As StringBuilder, root As JsonElement)
        Dim startedUtc = GetStringProp(root, "StartedUtc")
        Dim completedUtc = GetStringProp(root, "CompletedUtc")
        Dim managed As String = ""
        Dim managedTmp As JsonElement
        If root.TryGetProperty("IsManagedDevice", managedTmp) Then
            managed = managedTmp.ToString()
        End If
        Dim managedReason = GetStringProp(root, "ManagedReason")

        Dim findingsEl = root.GetProperty("Findings")
        Dim findingCount = findingsEl.GetArrayLength()

        ' Tally severities for the summary row.
        Dim sevTally As Integer() = New Integer(BrowserHijackSeverityNames.Length - 1) {}
        For Each f In findingsEl.EnumerateArray()
            Dim sevIdx = ReadSeverity(f)
            If sevIdx >= 0 AndAlso sevIdx < sevTally.Length Then sevTally(sevIdx) += 1
        Next

        Dim inspectedEl As JsonElement, errorsEl As JsonElement
        root.TryGetProperty("InspectedProfiles", inspectedEl)
        root.TryGetProperty("Errors", errorsEl)
        Dim inspectedCount = If(inspectedEl.ValueKind = JsonValueKind.Array, inspectedEl.GetArrayLength(), 0)
        Dim errorCount = If(errorsEl.ValueKind = JsonValueKind.Array, errorsEl.GetArrayLength(), 0)

        sb.AppendLine("<table>")
        sb.AppendLine("<tr><td class=""kv"">Started</td><td class=""mono"">" & HtmlEsc(startedUtc) & "</td></tr>")
        sb.AppendLine("<tr><td class=""kv"">Completed</td><td class=""mono"">" & HtmlEsc(completedUtc) & "</td></tr>")
        sb.AppendLine("<tr><td class=""kv"">Managed device</td><td>" & HtmlEsc(managed) &
                      If(String.IsNullOrEmpty(managedReason), "", " &mdash; " & HtmlEsc(managedReason)) & "</td></tr>")
        Dim tallyParts As New List(Of String)
        For idx = BrowserHijackSeverityNames.Length - 1 To 0 Step -1
            tallyParts.Add($"{BrowserHijackSeverityNames(idx)}={sevTally(idx)}")
        Next
        sb.AppendLine("<tr><td class=""kv"">Findings</td><td>" & findingCount.ToString() &
                      " (" & HtmlEsc(String.Join(", ", tallyParts)) & ")</td></tr>")
        sb.AppendLine("<tr><td class=""kv"">Inspected profiles</td><td>" & inspectedCount.ToString() & "</td></tr>")
        sb.AppendLine("<tr><td class=""kv"">Probe errors</td><td>" & errorCount.ToString() & "</td></tr>")
        sb.AppendLine("</table>")

        If findingCount > 0 Then
            Dim shown = Math.Min(findingCount, MaxRowsPerFile)
            If shown < findingCount Then
                sb.AppendLine($"<div class=""warn"">Showing first {shown:N0} of {findingCount:N0} findings (per-file cap).</div>")
            End If

            sb.AppendLine("<h3>Findings</h3>")
            sb.AppendLine("<div class=""scroll""><table><thead><tr>")
            sb.AppendLine("<th>Severity</th><th>Category</th><th>Title</th><th>Location</th><th>Detail</th><th>Remediation</th>")
            sb.AppendLine("</tr></thead><tbody>")

            Dim i As Integer = 0
            For Each f In findingsEl.EnumerateArray()
                If i >= shown Then Exit For
                i += 1
                Dim sevIdx = ReadSeverity(f)
                Dim sevName As String = If(sevIdx >= 0 AndAlso sevIdx < BrowserHijackSeverityNames.Length,
                                           BrowserHijackSeverityNames(sevIdx), "?")
                sb.Append("<tr><td>").Append(HtmlEsc(sevName)).Append("</td>")
                sb.Append("<td>").Append(HtmlEsc(GetStringProp(f, "Category"))).Append("</td>")
                sb.Append("<td>").Append(HtmlEsc(GetStringProp(f, "Title"))).Append("</td>")
                sb.Append("<td class=""mono"">").Append(HtmlEsc(GetStringProp(f, "Location"))).Append("</td>")
                sb.Append("<td>").Append(HtmlEsc(GetStringProp(f, "Detail")).Replace(vbCrLf, "<br>").Replace(vbLf, "<br>")).Append("</td>")
                sb.Append("<td>").Append(HtmlEsc(GetStringProp(f, "Remediation"))).AppendLine("</td></tr>")
            Next

            sb.AppendLine("</tbody></table></div>")
        End If

        If inspectedCount > 0 Then
            sb.AppendLine("<h3>Inspected profiles</h3><div class=""mono""><pre>")
            For Each p In inspectedEl.EnumerateArray()
                sb.AppendLine(HtmlEsc(If(p.ValueKind = JsonValueKind.String, p.GetString(), p.ToString())))
            Next
            sb.AppendLine("</pre></div>")
        End If

        If errorCount > 0 Then
            sb.AppendLine("<h3>Probe errors</h3><div class=""mono""><pre>")
            For Each er In errorsEl.EnumerateArray()
                sb.AppendLine(HtmlEsc(If(er.ValueKind = JsonValueKind.String, er.GetString(), er.ToString())))
            Next
            sb.AppendLine("</pre></div>")
        End If
    End Sub

    ' Severity may serialize as an integer (System.Text.Json default) or
    ' as a string ("High") if a StringEnumConverter is ever wired up.
    ' Returns -1 for an unparseable value.
    Private Function ReadSeverity(f As JsonElement) As Integer
        If f.ValueKind <> JsonValueKind.Object Then Return -1
        Dim sev As JsonElement
        If Not f.TryGetProperty("Severity", sev) Then Return -1
        Select Case sev.ValueKind
            Case JsonValueKind.Number
                Dim n As Integer
                If sev.TryGetInt32(n) Then Return n
            Case JsonValueKind.String
                Dim s = sev.GetString()
                For i = 0 To BrowserHijackSeverityNames.Length - 1
                    If String.Equals(BrowserHijackSeverityNames(i), s, StringComparison.OrdinalIgnoreCase) Then Return i
                Next
        End Select
        Return -1
    End Function

    Private Function GetStringProp(obj As JsonElement, name As String) As String
        If obj.ValueKind <> JsonValueKind.Object Then Return ""
        Dim v As JsonElement
        If Not obj.TryGetProperty(name, v) Then Return ""
        Return If(v.ValueKind = JsonValueKind.String, v.GetString(), v.ToString())
    End Function

    Private Function PrettyPrint(el As JsonElement) As String
        Using ms As New MemoryStream()
            Using w As New Utf8JsonWriter(ms, New JsonWriterOptions With {.Indented = True})
                el.WriteTo(w)
            End Using
            Return Encoding.UTF8.GetString(ms.ToArray())
        End Using
    End Function

    Private Function Truncate(s As String, max As Integer) As String
        If s Is Nothing Then Return ""
        If s.Length <= max Then Return s
        Return s.Substring(0, max) & Environment.NewLine & $"... [truncated, {s.Length - max:N0} more chars]"
    End Function

    Private Function HtmlEsc(s As String) As String
        If s Is Nothing Then Return ""
        Return s.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("""", "&quot;")
    End Function

End Module
