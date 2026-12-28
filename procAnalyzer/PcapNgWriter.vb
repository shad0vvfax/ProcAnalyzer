Option Strict On
Option Infer On

Imports System.IO
Imports System.Text

' Incremental PCAPNG writer — writes one Section Header Block up front,
' one Interface Description Block per interface the caller registers, and
' an Enhanced Packet Block per frame handed in via WritePacket.
'
' Format mirrors what PcapNgReader (see PktMonCapture.vb) reads back, so
' a file produced here can be re-opened by our own viewer and by any
' standard PCAPNG consumer.  Little-endian throughout — we only ever write
' LE, and PCAPNG consumers detect endianness from the SHB byte-order magic
' (0x1A2B3C4D).
'
' Not thread-safe: callers must serialise writes.  The live-capture path
' funnels every packet through the ETW consumer thread, then to a lock
' around this writer, so a single lock is enough.
Public Class PcapNgWriter
    Implements IDisposable

    Private ReadOnly _stream As FileStream
    Private ReadOnly _leaveOpen As Boolean
    Private _disposed As Boolean

    Public ReadOnly Property FilePath As String

    Public Sub New(path As String)
        FilePath = path
        ' FileShare.Read so a reader (any PCAPNG consumer, our own
        ' PcapNgReader included) can open the file for a snapshot while
        ' we're still appending.  We
        ' flush after every packet so a mid-capture snapshot is coherent
        ' up to the last successfully-written EPB.
        _stream = New FileStream(path, FileMode.Create, FileAccess.Write,
                                 FileShare.Read Or FileShare.Delete)
        WriteSectionHeader()
    End Sub

    ' Section Header Block (block type 0x0A0D0D0A):
    '   +0   u32 block type       0x0A0D0D0A
    '   +4   u32 block length     (fill in — 28 for an option-less SHB)
    '   +8   u32 byte-order magic 0x1A2B3C4D → little-endian
    '   +12  u16 major version    1
    '   +14  u16 minor version    0
    '   +16  i64 section length   -1 (unspecified — we're appending)
    '   +24  u32 block length     (must repeat)
    Private Sub WriteSectionHeader()
        Dim buf = New BinaryWriter(_stream, Encoding.UTF8, leaveOpen:=True)
        Dim blockLen As UInteger = 28UI
        buf.Write(&HA0D0D0AUI)          ' block type
        buf.Write(blockLen)             ' block total length
        buf.Write(&H1A2B3C4DUI)         ' byte-order magic (LE)
        buf.Write(CUShort(1))           ' major
        buf.Write(CUShort(0))           ' minor
        buf.Write(-1L)                  ' section length (unspecified)
        buf.Write(blockLen)             ' trailing length copy
        buf.Flush()
    End Sub

    ' Interface Description Block (block type 1).  Returns the interface's
    ' local ID (0-based, in EPB reference order — first IDB is id 0).
    '
    '   +0   u32 block type       1
    '   +4   u32 block length
    '   +8   u16 link type        e.g. 1 = Ethernet, 101 = raw IP
    '   +10  u16 reserved         0
    '   +12  u32 snaplen          0 = no limit
    '   +16  options (TLV, code=0 terminates)
    '   +N   u32 block length
    '
    ' Options we emit:
    '   if_name (2)     — short name  ("PktMon")
    '   if_description  (3) — friendly description if caller supplied one
    '   if_tsresol (9)  — single byte, power of 10; 6 = microseconds
    '                     which matches how we build EPB timestamps below
    Public Function AddInterface(linkType As Integer,
                                 name As String,
                                 description As String) As Integer
        Dim ifaceId As Integer = _nextInterfaceId
        _nextInterfaceId += 1

        Using body As New MemoryStream()
            Using bw As New BinaryWriter(body, Encoding.UTF8, leaveOpen:=True)
                bw.Write(CUShort(linkType))                     ' link type
                bw.Write(CUShort(0))                            ' reserved
                bw.Write(CUInt(0))                              ' snaplen = no limit

                ' Options.  Every option is 4-byte padded.
                WriteOptString(bw, code:=2, s:=If(name, ""))
                WriteOptString(bw, code:=3, s:=If(description, ""))
                ' if_tsresol: one byte, negative exponent of 10.  6 = 10^-6 s = us.
                bw.Write(CUShort(9)) : bw.Write(CUShort(1))
                bw.Write(CByte(6))
                bw.Write(CByte(0)) : bw.Write(CByte(0)) : bw.Write(CByte(0)) ' pad to 4
                ' opt_endofopt terminator
                bw.Write(CUShort(0)) : bw.Write(CUShort(0))
            End Using

            EmitBlock(blockType:=1UI, body:=body.ToArray())
        End Using

        Return ifaceId
    End Function

    ' Enhanced Packet Block (block type 6):
    '   +0   u32 block type       6
    '   +4   u32 block length
    '   +8   u32 interface id
    '   +12  u32 timestamp high   (upper 32 of usecs-since-epoch when
    '   +16  u32 timestamp low     tsresol=6, which is what our IDBs use)
    '   +20  u32 captured length
    '   +24  u32 original length
    '   +28  packet bytes (4-byte padded)
    '   +N   options (TLV, code=0 terminates)
    '   +M   u32 block length (repeat)
    '
    ' timestampUtc → microseconds-since-Unix-epoch matches the
    ' tsresol we advertise per interface.  If the caller wants a
    ' different resolution they can advertise it and pre-scale here.
    Public Sub WritePacket(interfaceId As Integer,
                           timestampUtc As DateTime,
                           packetBytes As Byte(),
                           originalLength As Integer,
                           Optional direction As Byte = 0,
                           Optional packetId As ULong = 0UL,
                           Optional comment As String = Nothing)
        If _disposed Then Return
        If packetBytes Is Nothing Then packetBytes = Array.Empty(Of Byte)()

        Dim capturedLen As Integer = packetBytes.Length
        Dim origLen As Integer = If(originalLength > 0, originalLength, capturedLen)

        Dim usecs As Long = ToUnixMicroseconds(timestampUtc)
        Dim tsHi As UInteger = CUInt((usecs >> 32) And &HFFFFFFFFL)
        Dim tsLo As UInteger = CUInt(usecs And &HFFFFFFFFL)

        Using body As New MemoryStream()
            Using bw As New BinaryWriter(body, Encoding.UTF8, leaveOpen:=True)
                bw.Write(CUInt(interfaceId))
                bw.Write(tsHi)
                bw.Write(tsLo)
                bw.Write(CUInt(capturedLen))
                bw.Write(CUInt(origLen))
                bw.Write(packetBytes, 0, capturedLen)
                Dim pad = (4 - (capturedLen And 3)) And 3
                For i = 1 To pad
                    bw.Write(CByte(0))
                Next

                Dim hasOpts As Boolean = (direction <> 0) OrElse (packetId <> 0UL) OrElse
                                          Not String.IsNullOrEmpty(comment)
                If hasOpts Then
                    If Not String.IsNullOrEmpty(comment) Then
                        WriteOptString(bw, code:=1, s:=comment)    ' opt_comment
                    End If
                    If direction <> 0 Then
                        ' opt_flags (code 2, 4 bytes).  Low two bits = direction:
                        ' 1 = inbound, 2 = outbound (matches EPB reader parse).
                        bw.Write(CUShort(2)) : bw.Write(CUShort(4))
                        bw.Write(CUInt(direction And 3))
                    End If
                    If packetId <> 0UL Then
                        ' opt_packetid (code 5, 8 bytes little-endian).
                        bw.Write(CUShort(5)) : bw.Write(CUShort(8))
                        bw.Write(packetId)
                    End If
                    ' opt_endofopt
                    bw.Write(CUShort(0)) : bw.Write(CUShort(0))
                End If
            End Using

            EmitBlock(blockType:=6UI, body:=body.ToArray())
        End Using

        ' Flush every packet so a concurrent reader sees each EPB the
        ' moment it's written.  Cost: an extra kernel round-trip per
        ' packet — fine for the "look at this live" use case; if we ever
        ' want bulk-mode throughput, batch this behind a timer.
        _stream.Flush()
    End Sub

    Private Sub EmitBlock(blockType As UInteger, body As Byte())
        ' Total block length = 12 (fixed) + body length, must be multiple
        ' of 4 (we already padded packet data; IDB options are also aligned).
        Dim blockLen As UInteger = CUInt(12 + body.Length)
        Using bw As New BinaryWriter(_stream, Encoding.UTF8, leaveOpen:=True)
            bw.Write(blockType)
            bw.Write(blockLen)
            bw.Write(body)
            bw.Write(blockLen)
        End Using
    End Sub

    ' TLV option writer for a UTF-8 string.  Skipped entirely if the
    ' string is empty so the reader isn't handed a zero-length field it
    ' has to treat specially.
    Private Shared Sub WriteOptString(bw As BinaryWriter, code As UShort, s As String)
        If String.IsNullOrEmpty(s) Then Return
        Dim bytes = Encoding.UTF8.GetBytes(s)
        bw.Write(code)
        bw.Write(CUShort(bytes.Length))
        bw.Write(bytes)
        Dim pad = (4 - (bytes.Length And 3)) And 3
        For i = 1 To pad
            bw.Write(CByte(0))
        Next
    End Sub

    Private Shared Function ToUnixMicroseconds(t As DateTime) As Long
        Dim epoch = New DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)
        If t.Kind <> DateTimeKind.Utc Then t = t.ToUniversalTime()
        Return (t.Ticks - epoch.Ticks) \ 10L   ' 1 tick = 100 ns; /10 → us
    End Function

    Private _nextInterfaceId As Integer

    Public Sub Dispose() Implements IDisposable.Dispose
        If _disposed Then Return
        _disposed = True
        Try
            _stream.Flush()
        Catch
        End Try
        Try
            _stream.Dispose()
        Catch
        End Try
    End Sub
End Class
