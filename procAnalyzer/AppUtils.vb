Option Strict On
Option Infer On
Imports System.Text
Imports System.Threading.Tasks

' Shared utility helpers used across all modules.
' No Windows API dependencies — safe to call from any context.
Public Module AppUtils

    Private _globalLogger As Action(Of String) = Nothing

    ' Set once (from Form1)
    Public Sub SetGlobalLogger(logger As Action(Of String))
        _globalLogger = logger
    End Sub

    ' ── Log line convention ───────────────────────────────────────────────────
    ' Every log line SHOULD start with a "[Source] " tag identifying the feature
    ' or module producing it (e.g. [YARA], [Compile], [PE], [ManualMap], [ETW]).
    ' Use the Log(source, msg) / DebugLog(source, msg, callback) overloads to
    ' get this formatting for free — do not hand-prefix "[Source] " in call
    ' sites, and do not include a trailing space after the source name.
    '
    ' The single-arg overloads (Log(msg) / DebugLog(msg, callback)) remain for
    ' backwards compatibility and for lines that are already fully formatted
    ' (typically re-emitting text that came from another source with its own
    ' tag, e.g. child-process stdout). Prefer the two-arg form for anything new.

    ' Safe global logging (UI-thread aware)
    Public Sub Log(msg As String)

        If _globalLogger Is Nothing Then Return

        Try
            Dim target = _globalLogger.Target
            If TypeOf target Is Control Then
                Dim ctrl = DirectCast(target, Control)

                If ctrl.InvokeRequired Then
                    ctrl.Invoke(Sub() _globalLogger(msg))
                Else
                    _globalLogger(msg)
                End If
            Else
                _globalLogger(msg)
            End If

        Catch ex As Exception
            Debug.WriteLine($"Log error: {ex.Message}")
        End Try
    End Sub

    ' Preferred overload — prefixes msg with "[source] " so every line in the
    ' UI log identifies which feature emitted it.
    Public Sub Log(source As String, msg As String)
        Log(FormatSourceLine(source, msg))
    End Sub

    ' Passes a log message to the caller-supplied callback, if any.
    ' All modules that accept an Optional debugAction As Action(Of String)
    ' delegate to this instead of each having their own identical stub.
    Public Sub DebugLog(msg As String, callback As Action(Of String))
        callback?.Invoke(msg)
    End Sub

    ' Preferred overload — prefixes msg with "[source] " (see Log(source, msg)).
    Public Sub DebugLog(source As String, msg As String, callback As Action(Of String))
        callback?.Invoke(FormatSourceLine(source, msg))
    End Sub

    ' Builds a canonical "[Source] message" line. Kept private so callers can't
    ' drift from the format; use the Log/DebugLog overloads above instead.
    Private Function FormatSourceLine(source As String, msg As String) As String
        If String.IsNullOrEmpty(source) Then Return If(msg, "")
        Return "[" & source & "] " & If(msg, "")
    End Function

    ' Converts a byte array to space-separated uppercase hex (e.g. "4D 5A 90").
    ' Used by InjectDLL (disassembly display) and HexFileProvider (plain hex column).
    Public Function BytesToHex(data As Byte()) As String
        If data Is Nothing OrElse data.Length = 0 Then Return String.Empty

        Dim sb As New StringBuilder(data.Length * 3)
        For i As Integer = 0 To data.Length - 1
            If i > 0 Then sb.Append(" "c)
            sb.Append(data(i).ToString("X2"))
        Next
        Return sb.ToString()
    End Function

    ' Converts a byte array to a printable ASCII string, replacing non-printable
    ' bytes with a configurable placeholder character (default ".").
    ' Pass placeholder:=" "c to get the space-padded variant used by PeInspector.
    ' An optional maxLen cap lets callers avoid scanning an entire large file buffer.
    Public Function BytesToAscii(data As Byte(),
                                 Optional maxLen As Integer = Integer.MaxValue,
                                 Optional placeholder As Char = "."c) As String
        If data Is Nothing OrElse data.Length = 0 Then Return String.Empty

        Dim take As Integer = Math.Min(data.Length, maxLen)
        Dim sb As New StringBuilder(take)
        For i As Integer = 0 To take - 1
            Dim b = data(i)
            sb.Append(If(b >= 32 AndAlso b <= 126, ChrW(b), placeholder))
        Next
        Return sb.ToString()
    End Function

    ' ── DGV → JSON ────────────────────────────────────────────────────────────
    ' Exports a DataGridView to a JSON file as an array of objects.
    ' One single pass over the rows — no pre-scan for column widths.
    ' Uses a 256 KB write buffer to minimise flush overhead on large grids.
    '
    ' Output shape:
    '   { "exported": "2026-06-13T...", "columns": ["RVA","Bytes",...],
    '     "rows": [ {"RVA":"0x1000","Bytes":"CC",...}, ... ] }
    Public Function ExportDgvToJsonFile(
        filePath As String,
        dgv As DataGridView,
        Optional windowTitle As String = ""
    ) As Boolean

        Try
            If dgv.Columns.Count = 0 Then Return False

            Dim visibleCols = dgv.Columns.
                              Cast(Of DataGridViewColumn)().
                              Where(Function(c) c.Visible).
                              OrderBy(Function(c) c.DisplayIndex).
                              ToList()

            If visibleCols.Count = 0 Then Return False

            ' 256 KB write buffer — drastically reduces flush calls on 185k-row grids
            Const BufSize As Integer = 256 * 1024
            Using writer As New IO.StreamWriter(filePath, False, Text.Encoding.UTF8, BufSize)

                writer.Write("{""exported"":""")
                writer.Write(DateTime.Now.ToString("o"))
                writer.Write(""",""source"":")
                writer.Write(JsonString(windowTitle))
                writer.Write(",""columns"":[")

                For i = 0 To visibleCols.Count - 1
                    If i > 0 Then writer.Write(",")
                    writer.Write(JsonString(visibleCols(i).HeaderText))
                Next

                writer.WriteLine("],""rows"":[")

                Dim firstRow As Boolean = True
                For Each row As DataGridViewRow In dgv.Rows
                    If row.IsNewRow Then Continue For
                    ' Match what the operator can actually see: filters
                    ' toggled from a context menu (SEH's "hide CoreCLR
                    ' JIT stubs", System Pipes' "show only PID N", etc.)
                    ' mark rows Visible=False; exporting them anyway
                    ' surprises the user because the file no longer
                    ' matches the on-screen state or the title-bar count.
                    If Not row.Visible Then Continue For

                    If Not firstRow Then writer.WriteLine(",")
                    firstRow = False

                    writer.Write("{")
                    For i = 0 To visibleCols.Count - 1
                        If i > 0 Then writer.Write(",")
                        Dim header = JsonString(visibleCols(i).HeaderText)
                        Dim raw = row.Cells(visibleCols(i).Index).FormattedValue
                        Dim value = If(raw Is Nothing OrElse raw Is DBNull.Value, "", raw.ToString())
                        writer.Write(header)
                        writer.Write(":")
                        writer.Write(JsonString(value))
                    Next
                    writer.Write("}")
                Next

                writer.WriteLine()
                writer.Write("]}")
            End Using

            Return True

        Catch ex As Exception
            Log($"ExportDgvToJsonFile failed writing '{filePath}': {ex.Message}")
            Debug.WriteLine(ex.ToString())
            Return False
        End Try

    End Function

    ' ── Call graph → JSON ─────────────────────────────────────────────────────
    ' Exports a ModuleCallGraph directly from its data model, bypassing the
    ' TreeView control entirely.  This is necessary because the TreeView uses
    ' lazy loading — unexpanded nodes only hold a "(loading...)" placeholder,
    ' so reading node.Nodes from the control gives incomplete data.
    '
    ' Output shape:
    '   { "exported": "...", "roots": [rva, ...],
    '     "nodes": { "0x1234": { "name":"sub_1234",
    '                            "internalCallees":["0x5678",...],
    '                            "externalCallees":["kernel32!CreateFile",...] }, ... } }
    '
    ' Stub nodes — those that were referenced from another node's
    ' internalCallees but never analyzed before BuildModuleCallGraph hit its
    ' maxNodes cap — carry a "truncated":true marker and empty callee arrays,
    ' so a downstream tool can tell "unknown callees, stopped here" apart
    ' from "known function with no callees".
    Public Function ExportCallGraphToJsonFile(
        filePath As String,
        graph As PeInspector.ModuleCallGraph,
        Optional windowTitle As String = ""
    ) As Boolean

        Try
            If graph Is Nothing OrElse graph.Nodes Is Nothing OrElse graph.Nodes.Count = 0 Then
                Return False
            End If

            ' BuildModuleCallGraph is BFS-capped by maxNodes. When the cap
            ' trips, items still in the pending queue never get their own
            ' graph.Nodes[rva] entry — but their RVAs are already sitting in
            ' some already-processed node's InternalCallees (that's how they
            ' were discovered). The TreeView papers over this at expand time
            ' by falling back to "sub_<rva>" text, but a JSON export that
            ' only wrote graph.Nodes would emit dangling internalCallees
            ' references with no corresponding nodes[...] entry. Collect
            ' every referenced-but-unprocessed RVA up front so we can emit a
            ' stub entry per one and the output stays self-contained.
            Dim stubRvas As New SortedSet(Of ULong)()
            For Each kvp In graph.Nodes
                For Each calleeRva In kvp.Value.InternalCallees
                    If Not graph.Nodes.ContainsKey(calleeRva) Then
                        stubRvas.Add(calleeRva)
                    End If
                Next
            Next

            Const BufSize As Integer = 256 * 1024
            Using writer As New IO.StreamWriter(filePath, False, Text.Encoding.UTF8, BufSize)

                writer.Write("{""exported"":""")
                writer.Write(DateTime.Now.ToString("o"))
                writer.Write(""",""source"":")
                writer.Write(JsonString(windowTitle))
                writer.WriteLine(",")

                ' ── roots array ───────────────────────────────────────────────
                writer.Write("""roots"":[")
                Dim firstRoot As Boolean = True
                For Each rva In graph.RootFunctions.OrderBy(Function(r) r)
                    If Not firstRoot Then writer.Write(",")
                    firstRoot = False
                    writer.Write(JsonString($"0x{rva:X}"))
                Next
                writer.WriteLine("],")

                ' ── nodes object ──────────────────────────────────────────────
                writer.WriteLine("""nodes"":{")

                Dim firstNode As Boolean = True
                For Each kvp In graph.Nodes.OrderBy(Function(k) k.Key)
                    Dim rva As ULong = kvp.Key
                    Dim node As PeInspector.CallGraphNodeEx = kvp.Value

                    If Not firstNode Then writer.WriteLine(",")
                    firstNode = False

                    writer.Write("  ")
                    writer.Write(JsonString($"0x{rva:X}"))
                    writer.WriteLine(":{")

                    writer.Write("    ""name"":")
                    writer.Write(JsonString(node.Name))
                    writer.WriteLine(",")

                    ' internal callees — already sorted by graph.Compact(), so
                    ' no LINQ pass needed.
                    writer.Write("    ""internalCallees"":[")
                    Dim firstInt As Boolean = True
                    For Each calleeRva In node.InternalCallees
                        If Not firstInt Then writer.Write(",")
                        firstInt = False
                        writer.Write(JsonString($"0x{calleeRva:X}"))
                    Next
                    writer.WriteLine("],")

                    ' external callees
                    writer.Write("    ""externalCallees"":[")
                    Dim firstExt As Boolean = True
                    For Each extName In node.ExternalCallees.OrderBy(Function(s) s)
                        If Not firstExt Then writer.Write(",")
                        firstExt = False
                        writer.Write(JsonString(extName))
                    Next
                    writer.Write("]")

                    writer.Write("  }")
                Next

                ' ── stub entries for referenced-but-unprocessed RVAs ──────────
                ' Emitted with "truncated":true so downstream consumers can
                ' tell "this entry exists because something pointed at it"
                ' apart from "this entry was analyzed and has empty callees".
                For Each stubRva In stubRvas
                    If Not firstNode Then writer.WriteLine(",")
                    firstNode = False

                    writer.Write("  ")
                    writer.Write(JsonString($"0x{stubRva:X}"))
                    writer.WriteLine(":{")

                    writer.Write("    ""name"":")
                    writer.Write(JsonString($"sub_{stubRva:X}"))
                    writer.WriteLine(",")

                    writer.Write("    ""truncated"":true,")
                    writer.WriteLine()
                    writer.WriteLine("    ""internalCallees"":[],")
                    writer.Write("    ""externalCallees"":[]")

                    writer.Write("  }")
                Next

                writer.WriteLine()
                writer.Write("}}")

            End Using

            Log($"ExportCallGraphToJsonFile wrote {graph.Nodes.Count:N0} analyzed node(s) + {stubRvas.Count:N0} truncation stub(s) to '{filePath}'.")
            If stubRvas.Count > 0 Then
                Log($"ExportCallGraphToJsonFile: {stubRvas.Count:N0} callee RVA(s) were referenced but never analyzed (maxNodes cap during BuildModuleCallGraph). These are now in the JSON as ""truncated"":true stubs so no dangling references remain.")
            End If

            Return True

        Catch ex As Exception
            Log($"ExportCallGraphToJsonFile failed writing '{filePath}': {ex.Message}")
            Debug.WriteLine(ex.ToString())
            Return False
        End Try

    End Function

    ' Minimal JSON string escaper — handles the characters that appear in
    ' disassembly operands, function names, and call graph labels.
    Public Function JsonString(s As String) As String
        If s Is Nothing Then Return "null"
        If s.Length = 0 Then Return """"""

        Dim sb As New StringBuilder(s.Length + 4)
        sb.Append(""""c)
        For Each c As Char In s
            Select Case c
                Case """"c : sb.Append("\""")
                Case "\"c : sb.Append("\\")
                Case ChrW(8) : sb.Append("\b")
                Case ChrW(9) : sb.Append("\t")
                Case ChrW(10) : sb.Append("\n")
                Case ChrW(12) : sb.Append("\f")
                Case ChrW(13) : sb.Append("\r")
                Case Else
                    If AscW(c) < 32 Then
                        sb.Append($"\u{AscW(c):X4}")
                    Else
                        sb.Append(c)
                    End If
            End Select
        Next
        sb.Append(""""c)
        Return sb.ToString()
    End Function

    Public Function FindInDgv(dgv As DataGridView) As String
        Dim raw As String = InputBox("Enter search term (case-insensitive):", "Search in Functions")
        If String.IsNullOrEmpty(raw) Then Return vbNullString

        ' Trim and normalise once — not inside every cell iteration.
        Dim searchTerm As String = raw.Trim()
        If String.IsNullOrEmpty(searchTerm) Then Return vbNullString

        Dim firstFound As Boolean = False
        Dim iResults As Integer = 0

        dgv.ClearSelection()
        For Each row As DataGridViewRow In dgv.Rows
            For Each cell As DataGridViewCell In row.Cells
                If cell.Value IsNot Nothing AndAlso
                   cell.Value.ToString().IndexOf(searchTerm, StringComparison.OrdinalIgnoreCase) >= 0 Then
                    row.Selected = True
                    If Not firstFound Then
                        dgv.FirstDisplayedScrollingRowIndex = row.Index
                        firstFound = True
                    End If
                    iResults += 1
                End If
            Next
        Next

        Return If(Not firstFound,
                  $"No matches found for '{searchTerm}'.",
                  $"Found {iResults} match(es) for '{searchTerm}'. See highlighted rows.")
    End Function

    Public Sub EnableDoubleBuffering(dgv As DataGridView)
        Try
            Dim dgvType = GetType(DataGridView)
            Dim pi = dgvType.GetProperty(
            "DoubleBuffered",
            Reflection.BindingFlags.NonPublic Or Reflection.BindingFlags.Instance
        )
            pi.SetValue(dgv, True, Nothing)
        Catch
            ' ignore (safe fallback)
        End Try
    End Sub

End Module

' Fixed-capacity ring buffer used as the backing store for VirtualMode
' DataGridViews that show live event streams (network trace, API trace).
' Once Count reaches Capacity, Add overwrites the oldest slot.  Item(idx)
' returns rows in oldest-first display order — index 0 = oldest visible
' event, Count-1 = newest.  No internal locking: producers and readers
' must be on the same thread (the UI thread in current callers).
'
' Declared at file scope (not inside AppUtils) because a VB Module can't
' contain a generic class.
Public Class RingBuffer(Of T)
    Private ReadOnly _buf As T()
    Private ReadOnly _cap As Integer
    Private _writeIndex As Long

    Public Sub New(capacity As Integer)
        If capacity < 1 Then Throw New ArgumentOutOfRangeException(NameOf(capacity))
        _cap = capacity
        _buf = New T(capacity - 1) {}
    End Sub

    Public ReadOnly Property Capacity As Integer
        Get
            Return _cap
        End Get
    End Property

    Public ReadOnly Property Count As Integer
        Get
            Return CInt(Math.Min(_writeIndex, CLng(_cap)))
        End Get
    End Property

    Public ReadOnly Property TotalWritten As Long
        Get
            Return _writeIndex
        End Get
    End Property

    Public Sub Add(item As T)
        _buf(CInt(_writeIndex Mod CLng(_cap))) = item
        _writeIndex += 1
    End Sub

    Public Function Item(rowIndex As Integer) As T
        Dim c As Integer = Count
        If rowIndex < 0 OrElse rowIndex >= c Then Return Nothing
        Dim startAbs As Long = _writeIndex - CLng(c)
        Return _buf(CInt((startAbs + CLng(rowIndex)) Mod CLng(_cap)))
    End Function

    ' Mutate the slot at rowIndex in place. Used by ApiTraceForm's adjacent-
    ' duplicate collapse to increment the count on the most-recent slot
    ' rather than adding a new row. Silently no-ops if rowIndex is out of
    ' range — callers should check Count first.
    Public Sub Update(rowIndex As Integer, item As T)
        Dim c As Integer = Count
        If rowIndex < 0 OrElse rowIndex >= c Then Return
        Dim startAbs As Long = _writeIndex - CLng(c)
        _buf(CInt((startAbs + CLng(rowIndex)) Mod CLng(_cap))) = item
    End Sub

    Public Sub Clear()
        _writeIndex = 0
        Array.Clear(_buf, 0, _buf.Length)
    End Sub
End Class

Module TaskExtensions
    <System.Runtime.CompilerServices.Extension>
    Public Sub FireAndForget(task As Task)
        task.ContinueWith(Sub(t)
                              AppUtils.Log("Async", $"Unhandled error: {t.Exception?.GetBaseException().Message}")
                          End Sub, TaskContinuationOptions.OnlyOnFaulted)
    End Sub
End Module