Option Strict On
Option Infer On

Imports System.IO
Imports System.Text
Imports System.Text.Json

' Combines any number of .json files produced by the app into a single HTML
' report. The primary shape it understands is the one emitted by
' AppUtils.ExportDgvToJsonFile:
'
'   { "exported": "...", "source": "...",
'     "columns": [...], "rows": [ {..}, .. ] }
'
' Anything that doesn't parse into that shape falls through to a raw
' pretty-printed JSON dump so the report is still useful for one-off
' exporters (e.g. the malware scanner's own JSON — which has its own
' dedicated HTML export, but we don't want to error out if the user picks
' one anyway).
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
            Else
                sb.AppendLine("<div class=""warn"">JSON shape not recognised as a grid export &mdash; dumping raw content.</div>")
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
