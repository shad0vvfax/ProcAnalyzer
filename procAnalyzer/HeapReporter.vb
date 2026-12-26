Imports System.Threading

' Central registry for the "Heap Breakdown" diagnostic on MainAppForm →
' More… → App Settings.  Anything that owns a non-trivial managed buffer
' (RingBuffer-backed VirtualMode grids, large List/Dictionary snapshots,
' hex file providers, disassembly caches) implements IHeapReportable and
' registers itself here; the menu handler then iterates the registry
' instead of hard-coding one TypeOf per reporter.
'
' Lifetime: entries are stored as WeakReference(Of IHeapReportable), so a
' reporter that forgets to Unregister doesn't pin itself — exactly the
' leak this diagnostic exists to find.  Register/Unregister are still
' symmetric (register at Load, unregister at FormClosed) because that
' reports only live, user-visible forms; the weak-ref layer is belt-and-
' braces.
'
' Thread safety: Register / Unregister / DumpAll serialize through _lock.
' Reporters themselves are expected to be UI-affine; DumpAll is called
' on the UI thread from MainAppForm's menu handler.
Public Interface IHeapReportable
    ' Called under the heap-breakdown menu. Implementations should
    ' AppUtils.Log one "<FormName>: ..." header line, then one indented
    ' line per non-trivial owned buffer, using the "Heap" log category
    ' so all output lands in the same log view.
    Sub LogHeapBreakdown()
End Interface

Public Module HeapReporter
    Private ReadOnly _lock As New Object()
    Private ReadOnly _entries As New List(Of WeakReference(Of IHeapReportable))()

    ' Idempotent: registering the same reporter twice is a no-op so a
    ' misbehaving Load handler can't inflate the list.
    Public Sub Register(reporter As IHeapReportable)
        If reporter Is Nothing Then Return
        SyncLock _lock
            For Each wr In _entries
                Dim existing As IHeapReportable = Nothing
                If wr.TryGetTarget(existing) AndAlso existing Is reporter Then
                    Return
                End If
            Next
            _entries.Add(New WeakReference(Of IHeapReportable)(reporter))
        End SyncLock
    End Sub

    ' Removes the specific reporter AND opportunistically prunes any
    ' dead weak refs encountered on the way.  Called from FormClosed
    ' handlers; also called from DumpAll's sweep so one invocation of
    ' the diagnostic trims abandoned entries.
    Public Sub Unregister(reporter As IHeapReportable)
        SyncLock _lock
            For i As Integer = _entries.Count - 1 To 0 Step -1
                Dim target As IHeapReportable = Nothing
                If Not _entries(i).TryGetTarget(target) Then
                    _entries.RemoveAt(i)
                ElseIf reporter IsNot Nothing AndAlso target Is reporter Then
                    _entries.RemoveAt(i)
                End If
            Next
        End SyncLock
    End Sub

    ' Walk every live reporter in registration order and invoke its
    ' LogHeapBreakdown.  Returns the live-reporter count so callers can
    ' log "no reporters" when the list is empty.  Exceptions from one
    ' reporter are caught and logged so a single bad entry doesn't
    ' abort the whole dump.
    Public Function DumpAll() As Integer
        Dim live As New List(Of IHeapReportable)()
        SyncLock _lock
            For i As Integer = _entries.Count - 1 To 0 Step -1
                Dim target As IHeapReportable = Nothing
                If _entries(i).TryGetTarget(target) Then
                    live.Add(target)
                Else
                    _entries.RemoveAt(i)
                End If
            Next
        End SyncLock

        ' Weak-ref iteration above walks newest-first; reverse so the
        ' dump prints in registration (= open) order, which tends to
        ' match the order the user opened the windows.
        live.Reverse()

        For Each r In live
            Try
                r.LogHeapBreakdown()
            Catch ex As Exception
                AppUtils.Log("Heap", $"Reporter {r.GetType().Name} threw: {ex.Message}")
            End Try
        Next
        Return live.Count
    End Function
End Module

' Byte formatter shared by every IHeapReportable implementation so one
' dump reads consistently: "N B / KiB / MiB / GiB", two decimals at the
' top of the range.  Lives here rather than on each form so there's only
' one definition to maintain.
Public Module HeapFormat
    Public Function Bytes(n As Long) As String
        If n < 1024L Then Return $"{n:N0} B"
        If n < 1024L * 1024L Then Return $"{n / 1024.0:N1} KiB"
        If n < 1024L * 1024L * 1024L Then Return $"{n / (1024.0 * 1024.0):N1} MiB"
        Return $"{n / (1024.0 * 1024.0 * 1024.0):N2} GiB"
    End Function
End Module
