Option Strict On
Option Infer On

Imports System.IO
Imports System.Text

Public Class HexFileProvider
    Implements IDisposable

    ' Serialises every access to _stream, _cachedPage*, and _pendingEdits
    ' so a background scan (HexEditorForm.FindNextMatch runs on a thread-
    ' pool worker) can safely GetRow() while the UI thread is also pulling
    ' rows via CellValueNeeded.  Uncontended lock cost is nanoseconds, so
    ' single-threaded callers (HexDiffViewerForm) are unaffected.
    Private ReadOnly _lock As New Object()

    ' _stream is always open for reading. _writePath is stored so we can
    ' open a second short-lived write stream only when WriteBytes is called.
    ' This lets us view any file (including locked executables) while still
    ' supporting edits on files that allow write access.
    Private ReadOnly _stream As FileStream
    Private ReadOnly _writePath As String
    Private ReadOnly _bytesPerRow As Integer
    Private ReadOnly _pageSize As Integer = 4096

    Private _cachedPageStart As Long = -1
    Private _cachedPage() As Byte = Nothing
    Private _cachedPageLength As Integer = 0

    ' Tracks every byte that has been edited: key = absolute file offset, value = new byte.
    ' Overlaid onto reads so the grid reflects edits without re-opening the file.
    Private ReadOnly _pendingEdits As New Dictionary(Of Long, Byte)()

    Public ReadOnly Property HasUnsavedEdits As Boolean
        Get
            Return _pendingEdits.Count > 0
        End Get
    End Property

    Public Sub New(path As String, bytesPerRow As Integer)
        _writePath = path
        _stream = New FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)
        _bytesPerRow = bytesPerRow
    End Sub

    Public ReadOnly Property FileLength As Long
        Get
            Return _stream.Length
        End Get
    End Property

    Public ReadOnly Property TotalRows As Long
        Get
            Dim len As Long = FileLength
            If len = 0 Then Return 0
            ' Integer math — avoids CDbl precision loss above 2^53 bytes.
            Return (len + _bytesPerRow - 1L) \ _bytesPerRow
        End Get
    End Property

    ' Writes bytes to the file at the given absolute offset and updates the cache.
    ' Opens a separate write stream just for the duration of the write so the
    ' read stream stays alive and the file can still be viewed after a write failure.
    ' Throws IOException if the file is not writable (caller handles and reports).
    Public Sub WriteBytes(offset As Long, data() As Byte)
        If data Is Nothing OrElse data.Length = 0 Then Return
        SyncLock _lock
            If offset < 0 OrElse offset + data.Length > _stream.Length Then
                Throw New ArgumentOutOfRangeException(NameOf(offset),
                    "Edit range exceeds file boundaries.")
            End If

            ' Open a short-lived write stream. If the file is locked for writing
            ' this throws IOException which bubbles up to the caller in Form4.
            Using ws As New FileStream(_writePath, FileMode.Open, FileAccess.Write, FileShare.ReadWrite)
                ws.Seek(offset, SeekOrigin.Begin)
                ws.Write(data, 0, data.Length)
                ws.Flush()
            End Using

            ' Record each edited byte so GetRow can overlay them in the grid.
            For i As Integer = 0 To data.Length - 1
                _pendingEdits(offset + i) = data(i)
            Next

            ' Invalidate cached pages that overlap the written range.
            InvalidateCacheRange(offset, data.Length)
        End SyncLock
    End Sub

    Private Sub InvalidateCacheRange(offset As Long, count As Integer)
        If _cachedPageStart < 0 Then Return
        Dim writeEnd As Long = offset + count - 1
        Dim cacheEnd As Long = _cachedPageStart + _cachedPageLength - 1
        If offset <= cacheEnd AndAlso writeEnd >= _cachedPageStart Then
            _cachedPageStart = -1
            _cachedPage = Nothing
            _cachedPageLength = 0
        End If
    End Sub

    Public Function GetRow(rowIndex As Long) As HexRow
        SyncLock _lock
            Dim offset As Long = rowIndex * _bytesPerRow
            If offset >= _stream.Length Then
                Return New HexRow(offset, "", "", Array.Empty(Of Byte)())
            End If

            Dim count As Integer = CInt(Math.Min(_bytesPerRow, _stream.Length - offset))
            Dim data() As Byte = GetBytes(offset, count)

            ' Overlay any pending edits so the grid reflects in-memory changes.
            For i As Integer = 0 To data.Length - 1
                Dim absOffset As Long = offset + i
                Dim edited As Byte
                If _pendingEdits.TryGetValue(absOffset, edited) Then
                    data(i) = edited
                End If
            Next

            Dim hexText As String = BytesToHex(data, _bytesPerRow)
            Dim asciiText As String = AppUtils.BytesToAscii(data)

            Return New HexRow(offset, hexText, asciiText, data)
        End SyncLock
    End Function

    Private Function GetBytes(offset As Long, count As Integer) As Byte()
        If IsRangeInCache(offset, count) Then
            Dim result(count - 1) As Byte
            Buffer.BlockCopy(_cachedPage, CInt(offset - _cachedPageStart), result, 0, count)
            Return result
        End If

        LoadPage(offset)
        Dim available As Integer = Math.Min(count, _cachedPageLength - CInt(offset - _cachedPageStart))
        If available <= 0 Then Return New Byte() {}

        If available = count Then
            ' Fast path: row fits entirely in the loaded page
            Dim data(count - 1) As Byte
            Buffer.BlockCopy(_cachedPage, CInt(offset - _cachedPageStart), data, 0, count)
            Return data
        End If

        ' Row straddles a page boundary — assemble from two pages
        Dim result2(count - 1) As Byte
        Buffer.BlockCopy(_cachedPage, CInt(offset - _cachedPageStart), result2, 0, available)

        Dim nextPageOffset As Long = _cachedPageStart + _cachedPageLength
        LoadPage(nextPageOffset)
        Dim remaining As Integer = count - available
        Dim canRead As Integer = Math.Min(remaining, _cachedPageLength)
        If canRead > 0 Then
            Buffer.BlockCopy(_cachedPage, 0, result2, available, canRead)
        End If
        Return result2
    End Function

    Private Sub LoadPage(offset As Long)
        _cachedPageStart = (offset \ _pageSize) * _pageSize
        ReDim _cachedPage(_pageSize - 1)

        _stream.Seek(_cachedPageStart, SeekOrigin.Begin)
        _cachedPageLength = _stream.Read(_cachedPage, 0, _pageSize)
    End Sub

    Private Function IsRangeInCache(offset As Long, count As Integer) As Boolean
        If _cachedPage Is Nothing OrElse _cachedPageStart < 0 Then Return False

        Dim rangeStart As Long = offset
        Dim rangeEnd As Long = offset + count - 1
        Dim cacheStart As Long = _cachedPageStart
        Dim cacheEnd As Long = _cachedPageStart + _cachedPageLength - 1

        Return rangeStart >= cacheStart AndAlso rangeEnd <= cacheEnd
    End Function

    ' Padded hex formatter: produces a fixed-width column by padding short rows
    ' with trailing spaces so the ASCII column stays aligned.
    Private Function BytesToHex(data() As Byte, bytesPerRow As Integer) As String
        Dim sb As New StringBuilder()

        For i As Integer = 0 To data.Length - 1
            sb.Append(data(i).ToString("X2"))
            If i < bytesPerRow - 1 Then
                sb.Append(" ")
            End If
        Next

        ' pad short final rows so ASCII column lines up visually
        For i As Integer = data.Length To bytesPerRow - 1
            sb.Append("   ")
        Next

        Return sb.ToString()
    End Function

    Public Sub Dispose() Implements IDisposable.Dispose
        _stream?.Dispose()
    End Sub
End Class

Public Structure HexRow
    Public ReadOnly OffsetText As String
    Public ReadOnly HexText As String
    Public ReadOnly AsciiText As String

    ' Raw bytes for this row (length <= bytesPerRow; shorter only on the final,
    ' EOF-truncated row). Lets callers address an individual byte by its
    ' in-row column index without re-parsing HexText. Never Nothing.
    Public ReadOnly Bytes As Byte()

    Public Sub New(offset As Long, hexText As String, asciiText As String, Optional bytes As Byte() = Nothing)
        ' Use 16 digits so both large virtual addresses (0x00007FF6XXXXXXXX)
        ' and ordinary file offsets (which simply zero-pad on the left) display cleanly.
        OffsetText = offset.ToString("X16")
        Me.HexText = hexText
        Me.AsciiText = asciiText
        Me.Bytes = If(bytes, Array.Empty(Of Byte)())
    End Sub
End Structure

' ---------------------------------------------------------------------------
' HexMemoryProvider — same row-based interface as HexFileProvider but backed
' by a raw Byte() snapshot instead of a FileStream.  Used by the hex editor
' when viewing a live memory region (no file on disk to open).
'
' Edits are applied in-memory only (the overlay dictionary) — there is no
' file to write back to, so WriteBytes updates the local snapshot and the
' grid reflects the change immediately.
' ---------------------------------------------------------------------------
Public Class HexMemoryProvider
    Implements IDisposable

    Private ReadOnly _data() As Byte
    Private ReadOnly _bytesPerRow As Integer
    ' The virtual address of _data(0) in the target process.
    ' All displayed offsets are relative to this base so the offset column
    ' shows real process addresses rather than zero-based array indices.
    Private ReadOnly _baseAddress As Long
    ' PID of the process this snapshot was taken from.
    ' Used by WriteBytes to patch live process memory after updating the overlay.
    Private ReadOnly _processId As Integer

    ' In-memory edit overlay: key = absolute virtual address, value = new byte.
    ' Kept in sync with _data so GetRow always reflects committed writes.
    Private ReadOnly _pendingEdits As New Dictionary(Of Long, Byte)()

    Public ReadOnly Property HasUnsavedEdits As Boolean
        Get
            Return _pendingEdits.Count > 0
        End Get
    End Property

    Public ReadOnly Property DataLength As Long
        Get
            Return _data.LongLength
        End Get
    End Property

    Public ReadOnly Property TotalRows As Long
        Get
            If DataLength = 0 Then Return 0
            Return CLng(Math.Ceiling(DataLength / CDbl(_bytesPerRow)))
        End Get
    End Property

    ' data: Raw bytes of the memory region.
    ' bytesPerRow: How many bytes to display per grid row.
    ' baseAddress:
    '   Virtual address of the first byte in data.
    '   Pass 0 for file-like views where zero-based offsets are wanted.
    ' processId:
    '   PID of the source process. Pass 0 to disable live write-back
    '   (edits will update the local snapshot only).
    Public Sub New(data() As Byte, bytesPerRow As Integer,
                   Optional baseAddress As Long = 0,
                   Optional processId As Integer = 0)
        If data Is Nothing Then Throw New ArgumentNullException(NameOf(data))
        _data = data
        _bytesPerRow = bytesPerRow
        _baseAddress = baseAddress
        _processId = processId
    End Sub

    Public Function GetRow(rowIndex As Long) As HexRow
        ' arrayOffset  = byte index into _data for this row
        ' displayAddr  = what the Offset column should show (virtual address)
        Dim arrayOffset As Long = rowIndex * _bytesPerRow
        If arrayOffset >= DataLength Then
            Return New HexRow(_baseAddress + arrayOffset, "", "", Array.Empty(Of Byte)())
        End If

        Dim count As Integer = CInt(Math.Min(_bytesPerRow, DataLength - arrayOffset))
        Dim slice(count - 1) As Byte
        Buffer.BlockCopy(_data, CInt(arrayOffset), slice, 0, count)

        ' Overlay any in-memory edits (keyed by absolute virtual address).
        ' _data is updated by WriteBytes so this is only a safety net for
        ' edits that arrived between a write and the next full re-read.
        For i As Integer = 0 To slice.Length - 1
            Dim absAddr As Long = _baseAddress + arrayOffset + i
            Dim edited As Byte
            If _pendingEdits.TryGetValue(absAddr, edited) Then
                slice(i) = edited
            End If
        Next

        Dim hexText As String = BytesToHex(slice, _bytesPerRow)
        Dim asciiText As String = AppUtils.BytesToAscii(slice)

        Return New HexRow(_baseAddress + arrayOffset, hexText, asciiText, slice)
    End Function

    ' Writes <paramref name="data"/> at absolute virtual address <paramref name="offset"/>:
    '   1. Validates bounds against the snapshot.
    '   2. Patches the live process via WriteProcessMemory (if _processId > 0).
    '      Throws InvalidOperationException if the live write fails.
    '   3. Updates the local _data array and _pendingEdits overlay so the
    '      grid reflects the change immediately without needing a re-read.
    Public Sub WriteBytes(offset As Long, data() As Byte)
        If data Is Nothing OrElse data.Length = 0 Then Return

        ' offset is an absolute virtual address
        If offset < _baseAddress OrElse offset + data.Length > _baseAddress + DataLength Then
            Throw New ArgumentOutOfRangeException(NameOf(offset),
                "Edit range exceeds memory snapshot boundaries.")
        End If

        ' ── 1. Write to live process memory ──────────────────────────────────
        If _processId > 0 Then
            Dim ok As Boolean = XExeAndXDll.WriteProcessBytes(
                _processId, New IntPtr(offset), data)
            If Not ok Then
                Throw New InvalidOperationException(
                    $"WriteProcessMemory failed at 0x{offset:X16}. " &
                    "The region may have been freed, the protection may not allow writing, " &
                    "or the process may have exited.")
            End If
        End If

        ' ── 2. Mirror into local snapshot + overlay ───────────────────────────
        Dim arrayOffset As Long = offset - _baseAddress
        For i As Integer = 0 To data.Length - 1
            Dim absAddr As Long = offset + i
            _data(CInt(arrayOffset) + i) = data(i) ' keep _data in sync
            _pendingEdits(absAddr) = data(i)        ' mark as edited for highlighting
        Next
    End Sub

    ' Padded hex formatter — identical logic to HexFileProvider.BytesToHex.
    Private Function BytesToHex(data() As Byte, bytesPerRow As Integer) As String
        Dim sb As New System.Text.StringBuilder()
        For i As Integer = 0 To data.Length - 1
            sb.Append(data(i).ToString("X2"))
            If i < bytesPerRow - 1 Then sb.Append(" "c)
        Next
        For i As Integer = data.Length To bytesPerRow - 1
            sb.Append("   ")
        Next
        Return sb.ToString()
    End Function

    Public Sub Dispose() Implements IDisposable.Dispose
        ' Nothing to release — _data is a managed array.
    End Sub
End Class
