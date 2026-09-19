Option Strict On
Option Infer On

Imports System.Diagnostics
Imports System.IO
Imports System.Net
Imports System.Text

' pktmon control: shell out to Windows' built-in packet monitor to turn
' the PktMon.sys driver on and off.  Actual packet consumption is done
' by PktMonRealtime (real-time ETW subscription to
' Microsoft-Windows-PktMon), so this module only exists to arm/disarm
' the driver — pktmon needs to be actively "capturing" for the ETW
' provider to fan out packet events.
'
' Why pktmon at all: pktmon is built into Windows 10 1809+, so users
' don't have to install a kernel-mode driver like Npcap.  We already
' run elevated for the NT Kernel Logger, so we already have the token
' pktmon needs.
'
' pktmon does NOT filter by PID at the wire level (packets don't carry
' that mapping and pktmon's filters are content-oriented — MAC/IP/port).
' PID input, if any, is only used to name the output file.

Public Module PktMon

    ' One row from `pktmon comp list`.  We surface Name and TypeName
    ' (roughly "Nic" / "Wfp" / "Tcpip" / …) so the form can distinguish
    ' physical adapters from filter/protocol layers when populating the
    ' selector.  Description is the friendly human name where pktmon
    ' provides one.
    Public Class Component
        Public Property Id As Integer
        Public Property Name As String = ""
        Public Property Description As String = ""
        Public Property TypeName As String = ""
        Public Property MacAddress As String = ""
    End Class

    Public Class Session
        Private ReadOnly _log As Action(Of String)
        Private _proc As Process

        Public Sub New(log As Action(Of String))
            _log = log
        End Sub

        ' Arm the pktmon driver so the PktMon ETW provider fans out
        ' packet events to any consuming session (including ours).  Any
        ' prior pktmon session is stopped first — only one can exist at
        ' a time, and a leftover from a crashed run would make Start
        ' silently succeed while emitting nothing.
        '
        ' We write to an ETL file even though we don't consume it — the
        ' pktmon CLI insists on a --file-name.  The ETL is a byproduct
        ' the user can discard; our own PcapNgWriter is the authoritative
        ' recording.  Kept in %TEMP% so it self-cleans on reboot.
        '
        ' Note: we deliberately do NOT pass --comp here.  Filtering at
        ' the pktmon session layer produces zero events on many setups
        ' (verified empirically across Wi-Fi and other adapters — the
        ' driver reports capture armed and then never fans a packet to
        ' the consumer), so component filtering is done in the ETW
        ' consumer instead — see PktMonCaptureForm.
        Public Sub Start()
            RunPktMonQuiet("stop")
            RunPktMonQuiet("filter remove")

            Dim throwaway = Path.Combine(Path.GetTempPath(),
                                         $"procAnalyzer_pktmon_scratch_{Process.GetCurrentProcess().Id}.etl")
            ' --capture      enable packet logging (default is drop counters only).
            ' --pkt-size 0   full packet, no truncation.
            Dim args = $"start --capture --pkt-size 0 --file-name ""{throwaway}"""
            Dim rc As Integer
            Dim errText As String = ""
            _proc = RunPktMonCaptured(args, rc, errText)
            If _proc Is Nothing OrElse rc <> 0 Then
                Throw New InvalidOperationException(
                    $"pktmon start failed (exit {rc}) with args:{Environment.NewLine}  {args}{Environment.NewLine}pktmon said:{Environment.NewLine}{errText}")
            End If
            Log("pktmon: driver armed (real-time consumer will receive events)")
        End Sub

        ' Disarm the driver.  No conversion step — the ETL is discarded.
        Public Sub [Stop]()
            RunPktMonQuiet("stop")
            Log("pktmon: driver disarmed")
        End Sub

        Private Sub Log(msg As String)
            _log?.Invoke(msg)
        End Sub
    End Class

    ' Resolve pktmon.exe once at load — we don't rely on PATH.  Some
    ' launch contexts (services, stripped-env shells) don't inherit the
    ' default System32 PATH entry, and users have hit "not found" errors
    ' even though pktmon.exe is sitting in System32 as usual.  On a
    ' 64-bit process Environment.SpecialFolder.System is the real
    ' System32, so no Sysnative dance is needed for our AnyCPU build.
    Private ReadOnly _pktmonPath As String = ResolvePktMonPath()

    Private Function ResolvePktMonPath() As String
        Try
            Dim sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System)
            Dim candidate = Path.Combine(sys32, "pktmon.exe")
            If File.Exists(candidate) Then Return candidate
        Catch
        End Try
        Return ""
    End Function

    Public Function IsAvailable() As Boolean
        Return Not String.IsNullOrEmpty(_pktmonPath)
    End Function

    ' Enumerate pktmon components — physical NICs, NDIS filter drivers,
    ' WFP callouts, TCPIP layer, etc.  Each returned Component has an id
    ' the caller can pass back into Session's componentIds parameter to
    ' restrict capture.
    '
    ' pktmon requires elevation for `comp list`.  If it fails (access
    ' denied, driver stopped, pktmon absent), we return an empty list
    ' rather than throw — the form uses that as the "just show 'All
    ' components' with a dimmed selector" signal.
    '
    ' Output format has drifted across Windows builds.  Two shapes seen
    ' in the wild:
    '   1) Tabular:   "Id  Type  Name  ..."  followed by dashed sep and
    '                 whitespace-separated rows.  Older builds.
    '   2) Key/value: "Component Id       : 5\nComponent Name : Wi-Fi..."
    '                 with blank lines between records.  Newer builds
    '                 with --verbose.
    ' Try both.
    Public Function ListComponents() As List(Of Component)
        Dim result As New List(Of Component)()
        If Not IsAvailable() Then Return result

        Dim rc As Integer
        Dim text As String = ""
        RunPktMonCaptured("comp list", rc, text)
        If rc <> 0 OrElse String.IsNullOrWhiteSpace(text) Then Return result

        ' Detect format by looking for the "Id" column header (tabular)
        ' or "Component Id" (key/value).
        If text.IndexOf("Component Id", StringComparison.OrdinalIgnoreCase) >= 0 Then
            ParseComponentsKeyValue(text, result)
        Else
            ParseComponentsTabular(text, result)
        End If
        Return result
    End Function

    ' Tabular parser: find the header line, use it to pick out column
    ' anchors, then slice each subsequent data row at those anchors.
    ' Robust to columns being reordered — we look up columns by header
    ' name rather than assuming a fixed position.
    Private Sub ParseComponentsTabular(text As String, sink As List(Of Component))
        Dim lines = text.Split({vbCrLf, vbLf}, StringSplitOptions.None)
        Dim headerIdx As Integer = -1
        For i = 0 To lines.Length - 1
            ' Header row: contains "Id" and either "Name" or "Type", not
            ' the dashed separator (which is all '-' and spaces).
            Dim l = lines(i)
            If l.IndexOf("Id", StringComparison.OrdinalIgnoreCase) >= 0 AndAlso
               (l.IndexOf("Name", StringComparison.OrdinalIgnoreCase) >= 0 OrElse
                l.IndexOf("Type", StringComparison.OrdinalIgnoreCase) >= 0) Then
                headerIdx = i
                Exit For
            End If
        Next
        If headerIdx < 0 Then Return

        Dim header = lines(headerIdx)
        Dim idCol = FindColStart(header, "Id")
        Dim typeCol = FindColStart(header, "Type")
        Dim macCol = FindColStart(header, "MAC")
        Dim nameCol = FindColStart(header, "Name")
        Dim descCol = FindColStart(header, "Description")

        ' Build a sorted list of column start positions so a slice can
        ' find its natural end (start of the next column).  -1 sentinels
        ' are filtered out.  Windows' pktmon puts columns in different
        ' orders across builds — this makes the parser reorder-tolerant.
        Dim colStarts As New List(Of Integer) From {idCol, typeCol, macCol, nameCol, descCol}
        colStarts.RemoveAll(Function(x) x < 0)
        colStarts.Sort()

        ' Skip header + separator (line of dashes).  Data starts at
        ' headerIdx + 2 usually; guard against a missing separator.
        Dim start = headerIdx + 1
        If start < lines.Length AndAlso lines(start).Trim().StartsWith("--") Then start += 1

        For i = start To lines.Length - 1
            Dim row = lines(i)
            If String.IsNullOrWhiteSpace(row) Then Continue For
            Dim c As New Component()
            c.Id = ParseIntAt(row, idCol)
            If c.Id <= 0 Then Continue For
            c.TypeName = SliceCol(row, typeCol, NextColAfter(colStarts, typeCol)).Trim()
            c.MacAddress = SliceCol(row, macCol, NextColAfter(colStarts, macCol)).Trim()
            c.Name = SliceCol(row, nameCol, NextColAfter(colStarts, nameCol)).Trim()
            c.Description = SliceCol(row, descCol, -1).Trim()
            sink.Add(c)
        Next
    End Sub

    ' Given the sorted column-start list and one column's start, return
    ' the next column's start (i.e., where this column ends) — or -1 to
    ' mean "to the end of the row".
    Private Function NextColAfter(sortedStarts As List(Of Integer), col As Integer) As Integer
        If col < 0 Then Return -1
        For Each s In sortedStarts
            If s > col Then Return s
        Next
        Return -1
    End Function

    ' Key/value parser: pktmon --verbose format.  Records are separated
    ' by a blank line; each record has "Component Id : N", "Component
    ' Name : X", "Component Type : Y" lines.
    Private Sub ParseComponentsKeyValue(text As String, sink As List(Of Component))
        Dim lines = text.Split({vbCrLf, vbLf}, StringSplitOptions.None)
        Dim cur As Component = Nothing
        For Each raw In lines
            Dim line = raw.Trim()
            If line.Length = 0 Then
                If cur IsNot Nothing AndAlso cur.Id > 0 Then sink.Add(cur)
                cur = Nothing
                Continue For
            End If
            Dim colon = line.IndexOf(":"c)
            If colon < 0 Then Continue For
            Dim key = line.Substring(0, colon).Trim()
            Dim val = line.Substring(colon + 1).Trim()
            If String.Equals(key, "Component Id", StringComparison.OrdinalIgnoreCase) Then
                cur = New Component()
                Dim n As Integer
                If Integer.TryParse(val, n) Then cur.Id = n
            ElseIf cur IsNot Nothing Then
                Select Case key.ToLowerInvariant()
                    Case "component name" : cur.Name = val
                    Case "component description" : cur.Description = val
                    Case "component type" : cur.TypeName = val
                End Select
            End If
        Next
        If cur IsNot Nothing AndAlso cur.Id > 0 Then sink.Add(cur)
    End Sub

    ' Column start index inside a header line, or -1 if not present.
    Private Function FindColStart(header As String, colName As String) As Integer
        Return header.IndexOf(colName, StringComparison.OrdinalIgnoreCase)
    End Function

    ' Slice row[startCol .. endCol-1], safely bounded.  endCol < 0 means
    ' "to end of line".  If startCol < 0 the column isn't present in the
    ' header, so return empty.
    Private Function SliceCol(row As String, startCol As Integer, endCol As Integer) As String
        If startCol < 0 Then Return ""
        If startCol >= row.Length Then Return ""
        Dim [end] = If(endCol < 0 OrElse endCol > row.Length, row.Length, endCol)
        If [end] <= startCol Then Return ""
        Return row.Substring(startCol, [end] - startCol)
    End Function

    ' Parse the integer starting at colStart (skipping leading spaces).
    ' Returns 0 on any failure so the caller can treat it as "not a
    ' data row" and skip.
    Private Function ParseIntAt(row As String, colStart As Integer) As Integer
        If colStart < 0 OrElse colStart >= row.Length Then Return 0
        Dim i = colStart
        While i < row.Length AndAlso Char.IsWhiteSpace(row(i))
            i += 1
        End While
        Dim start = i
        While i < row.Length AndAlso Char.IsDigit(row(i))
            i += 1
        End While
        If i = start Then Return 0
        Dim n As Integer
        Return If(Integer.TryParse(row.Substring(start, i - start), n), n, 0)
    End Function

    Private Function RunPktMon(args As String, waitForExit As Boolean) As Process
        If String.IsNullOrEmpty(_pktmonPath) Then Return Nothing
        Try
            Dim psi As New ProcessStartInfo(_pktmonPath, args) With {
                .UseShellExecute = False,
                .CreateNoWindow = True,
                .RedirectStandardOutput = True,
                .RedirectStandardError = True
            }
            Dim p = Process.Start(psi)
            If waitForExit AndAlso p IsNot Nothing Then
                p.WaitForExit(30000)
            End If
            Return p
        Catch
            Return Nothing
        End Try
    End Function

    ' Like RunPktMon but also returns the exit code and merged
    ' stdout+stderr text so callers can surface pktmon's own diagnostic
    ' rather than a bare Win32 code.
    Friend Function RunPktMonCaptured(args As String, ByRef exitCode As Integer, ByRef output As String) As Process
        exitCode = -1
        output = ""
        If String.IsNullOrEmpty(_pktmonPath) Then Return Nothing
        Try
            Dim psi As New ProcessStartInfo(_pktmonPath, args) With {
                .UseShellExecute = False,
                .CreateNoWindow = True,
                .RedirectStandardOutput = True,
                .RedirectStandardError = True
            }
            Dim p = Process.Start(psi)
            If p Is Nothing Then Return Nothing
            Dim sbOut As New Text.StringBuilder()
            AddHandler p.OutputDataReceived, Sub(s, a) If a.Data IsNot Nothing Then sbOut.AppendLine(a.Data)
            AddHandler p.ErrorDataReceived, Sub(s, a) If a.Data IsNot Nothing Then sbOut.AppendLine(a.Data)
            p.BeginOutputReadLine()
            p.BeginErrorReadLine()
            p.WaitForExit(30000)
            exitCode = p.ExitCode
            output = sbOut.ToString().Trim()
            Return p
        Catch ex As Exception
            output = ex.Message
            Return Nothing
        End Try
    End Function

    Private Sub RunPktMonQuiet(args As String)
        Try
            RunPktMon(args, waitForExit:=True)
        Catch
        End Try
    End Sub

End Module

' PCAPNG reader — enough of the format to enumerate Enhanced Packet Blocks
' and read raw packet bytes on demand.  We deliberately do NOT hold the
' packet payloads in memory: the file is the backing store (Wireshark
' pattern), the in-memory index is just a compact record per packet with
' the file offset of its bytes.  Random access via seek is fine for the
' hex/detail pane on selection.
Public Class PcapNgReader
    Implements IDisposable

    ' Per-interface metadata pulled from Interface Description Blocks.
    ' pktmon writes one IDB per "component" it monitored (physical NIC,
    ' NDIS filter, WFP, TCPIP, etc.) so the interface name is the fastest
    ' way to explain why a packet looks like non-Ethernet garbage.
    Public Class InterfaceInfo
        Public Property Id As Integer
        Public Property LinkType As Integer
        Public Property TsResol As Integer = 6
        Public Property Name As String = ""
        Public Property Description As String = ""
        Public Property Hardware As String = ""
        Public Property Os As String = ""
    End Class

    Public Class PacketIndex
        Public Property Number As Integer
        Public Property TimestampUtc As DateTime
        Public Property CapturedLen As Integer
        Public Property OriginalLen As Integer
        Public Property LinkType As Integer
        Public Property PayloadOffset As Long
        Public Property InterfaceId As Integer
        ' From EPB opt_flags — reception direction/type per PCAPNG spec.
        Public Property Direction As String = ""
        ' From EPB opt_comment — pktmon can annotate packets here.
        Public Property Comment As String = ""
        ' From EPB opt_packetid — 8-byte unique ID; correlates the same
        ' packet seen at multiple pktmon components.
        Public Property PacketId As ULong
        ' From EPB opt_dropcount — drops on this interface between the
        ' previous packet and this one.
        Public Property DropCount As ULong
        ' Cached column fields so we don't re-dissect on every DGV repaint.
        Public Property SrcText As String = ""
        Public Property DstText As String = ""
        Public Property SrcPort As Integer
        Public Property DstPort As Integer
        Public Property Protocol As String = ""
        Public Property Info As String = ""
        ' Live capture path only: raw packet bytes cached in memory so the
        ' detail pane doesn't need a reader for packets that were just
        ' streamed in from the ETW consumer.  Nothing for packets loaded
        ' from an on-disk PCAPNG — those use PayloadOffset + the reader.
        Public Property LiveBytes As Byte()
    End Class

    Private ReadOnly _stream As FileStream
    Private ReadOnly _interfaces As New Dictionary(Of Integer, InterfaceInfo)()
    Private _bigEndian As Boolean
    Private _nextInterfaceId As Integer

    Public ReadOnly Property Interfaces As IReadOnlyDictionary(Of Integer, InterfaceInfo)
        Get
            Return _interfaces
        End Get
    End Property

    Public ReadOnly Property FilePath As String

    Public Sub New(path As String)
        FilePath = path
        _stream = New FileStream(path, FileMode.Open, FileAccess.Read,
                                 FileShare.ReadWrite Or FileShare.Delete)
    End Sub

    Public Iterator Function EnumeratePackets() As IEnumerable(Of PacketIndex)
        _stream.Position = 0
        Dim number As Integer = 0
        Dim buf(11) As Byte
        While _stream.Position + 8 <= _stream.Length
            Dim blockStart = _stream.Position
            If _stream.Read(buf, 0, 8) <> 8 Then Exit While
            Dim blockTypeRaw As UInteger = ReadU32Le(buf, 0)

            If blockTypeRaw = &HA0D0D0AUI Then
                ' Section Header Block — establishes byte order for the section.
                Dim lenRaw As UInteger = ReadU32Le(buf, 4)
                Dim magicBuf(3) As Byte
                If _stream.Read(magicBuf, 0, 4) <> 4 Then Exit While
                Dim magic As UInteger = ReadU32Le(magicBuf, 0)
                If magic = &H1A2B3C4DUI Then
                    _bigEndian = False
                ElseIf magic = &H4D3C2B1AUI Then
                    _bigEndian = True
                Else
                    Exit While   ' bad magic — bail rather than march off into the file
                End If
                Dim blockLen As UInteger = If(_bigEndian, Swap32(lenRaw), lenRaw)
                _stream.Position = blockStart + blockLen
                Continue While
            End If

            Dim blockType As UInteger = If(_bigEndian, Swap32(blockTypeRaw), blockTypeRaw)
            Dim blockLenRaw As UInteger = ReadU32Le(buf, 4)
            Dim blockLength As UInteger = If(_bigEndian, Swap32(blockLenRaw), blockLenRaw)
            If blockLength < 12 OrElse blockStart + blockLength > _stream.Length Then Exit While

            Select Case blockType
                Case 1UI   ' Interface Description Block
                    HandleInterfaceBlock(blockStart, blockLength)
                Case 6UI   ' Enhanced Packet Block
                    Dim body(19) As Byte
                    If _stream.Read(body, 0, 20) = 20 Then
                        Dim ifaceId As Integer = CInt(ReadU32(body, 0))
                        Dim tsHi As UInteger = ReadU32(body, 4)
                        Dim tsLo As UInteger = ReadU32(body, 8)
                        Dim capLen As Integer = CInt(ReadU32(body, 12))
                        Dim origLen As Integer = CInt(ReadU32(body, 16))
                        Dim payloadOffset As Long = _stream.Position
                        number += 1
                        Dim ifi As InterfaceInfo = Nothing
                        _interfaces.TryGetValue(ifaceId, ifi)
                        Dim tsResol As Integer = If(ifi IsNot Nothing, ifi.TsResol, 6)
                        Dim linkType As Integer = If(ifi IsNot Nothing, ifi.LinkType, 1)

                        Dim idx As New PacketIndex With {
                            .Number = number,
                            .TimestampUtc = ToUtc(tsHi, tsLo, tsResol),
                            .CapturedLen = capLen,
                            .OriginalLen = origLen,
                            .LinkType = linkType,
                            .PayloadOffset = payloadOffset,
                            .InterfaceId = ifaceId
                        }

                        ' Options live after the packet data (4-byte
                        ' padded).  We're not going to seek and re-read;
                        ' peek at them here so the PacketIndex carries
                        ' Direction/Comment/PacketId inline.
                        Dim paddedCap As Long = (CLng(capLen) + 3L) And Not 3L
                        Dim optionsStart As Long = payloadOffset + paddedCap
                        Dim optionsEnd As Long = blockStart + blockLength - 4
                        If optionsStart < optionsEnd Then
                            ParseEpbOptions(idx, optionsStart, optionsEnd)
                        End If

                        Yield idx
                    End If
                    _stream.Position = blockStart + blockLength
                Case Else
                    _stream.Position = blockStart + blockLength
            End Select
        End While
    End Function

    Private Sub HandleInterfaceBlock(blockStart As Long, blockLength As UInteger)
        Dim ifaceId As Integer = _nextInterfaceId
        _nextInterfaceId += 1
        Dim info As New InterfaceInfo With {.Id = ifaceId}

        Dim header(7) As Byte
        If _stream.Read(header, 0, 8) <> 8 Then
            _interfaces(ifaceId) = info
            _stream.Position = blockStart + blockLength
            Return
        End If
        info.LinkType = ReadU16(header, 0)

        ' Options begin after the 8-byte fixed IDB fields; end 4 bytes
        ' before the block's trailing length copy.
        Dim optionsStart = blockStart + 8 + 8
        Dim optionsEnd = blockStart + CLng(blockLength) - 4
        Try
            _stream.Position = optionsStart
            Dim optBuf(3) As Byte
            While _stream.Position + 4 <= optionsEnd
                If _stream.Read(optBuf, 0, 4) <> 4 Then Exit While
                Dim optCode As Integer = ReadU16(optBuf, 0)
                Dim optLen As Integer = ReadU16(optBuf, 2)
                If optCode = 0 Then Exit While
                Dim padded = (optLen + 3) And Not 3
                Dim optPos = _stream.Position
                Select Case optCode
                    Case 2                                       ' if_name
                        info.Name = ReadOptString(optLen)
                    Case 3                                       ' if_description
                        info.Description = ReadOptString(optLen)
                    Case 9                                       ' if_tsresol
                        If optLen >= 1 Then
                            Dim r = _stream.ReadByte()
                            If r >= 0 AndAlso (r And &H80) = 0 Then info.TsResol = r
                        End If
                    Case 12                                      ' if_os
                        info.Os = ReadOptString(optLen)
                    Case 15                                      ' if_hardware
                        info.Hardware = ReadOptString(optLen)
                End Select
                _stream.Position = optPos + padded
            End While
        Catch
        End Try
        _interfaces(ifaceId) = info
        _stream.Position = blockStart + blockLength
    End Sub

    Private Function ReadOptString(optLen As Integer) As String
        If optLen <= 0 OrElse optLen > 4096 Then Return ""
        Dim buf(optLen - 1) As Byte
        If Not ReadExact(buf, optLen) Then Return ""
        Return System.Text.Encoding.UTF8.GetString(buf, 0, optLen).TrimEnd(ChrW(0))
    End Function

    ' Loop over Stream.Read until the requested byte count is filled — a
    ' single Read call is allowed to return short even for a local
    ' FileStream, and CA2022 flags any read whose return value we ignore.
    Private Function ReadExact(buf As Byte(), count As Integer) As Boolean
        Dim total As Integer = 0
        While total < count
            Dim n = _stream.Read(buf, total, count - total)
            If n <= 0 Then Return False
            total += n
        End While
        Return True
    End Function

    ' Parse EPB (Enhanced Packet Block) options into the PacketIndex.
    ' Options we care about:
    '   opt_comment  (1)  variable UTF-8 — pktmon may annotate here
    '   opt_flags    (2)  4 bytes; bits 0-1 = direction (0=?, 1=in, 2=out)
    '   opt_dropcount(4)  8 bytes uint64 — packets dropped since last EPB
    '   opt_packetid (5)  8 bytes uint64 — cross-component correlation ID
    Private Sub ParseEpbOptions(idx As PacketIndex, optionsStart As Long, optionsEnd As Long)
        Dim savedPos = _stream.Position
        Try
            _stream.Position = optionsStart
            Dim optBuf(3) As Byte
            While _stream.Position + 4 <= optionsEnd
                If _stream.Read(optBuf, 0, 4) <> 4 Then Exit While
                Dim optCode As Integer = ReadU16(optBuf, 0)
                Dim optLen As Integer = ReadU16(optBuf, 2)
                If optCode = 0 Then Exit While
                Dim padded = (optLen + 3) And Not 3
                Dim optPos = _stream.Position
                Select Case optCode
                    Case 1                                       ' opt_comment
                        idx.Comment = ReadOptString(optLen)
                    Case 2                                       ' opt_flags
                        Dim fbuf(3) As Byte
                        If optLen >= 4 AndAlso ReadExact(fbuf, 4) Then
                            Dim flags As UInteger = ReadU32(fbuf, 0)
                            Dim dir = flags And 3UI
                            idx.Direction = If(dir = 1UI, "inbound",
                                            If(dir = 2UI, "outbound", ""))
                        End If
                    Case 4                                       ' opt_dropcount
                        Dim dbuf(7) As Byte
                        If optLen >= 8 AndAlso ReadExact(dbuf, 8) Then
                            idx.DropCount = (CULng(ReadU32(dbuf, 4)) << 32) Or ReadU32(dbuf, 0)
                        End If
                    Case 5                                       ' opt_packetid
                        Dim pbuf(7) As Byte
                        If optLen >= 8 AndAlso ReadExact(pbuf, 8) Then
                            idx.PacketId = (CULng(ReadU32(pbuf, 4)) << 32) Or ReadU32(pbuf, 0)
                        End If
                End Select
                _stream.Position = optPos + padded
            End While
        Catch
        End Try
        _stream.Position = savedPos
    End Sub

    Public Function ReadPacketBytes(idx As PacketIndex) As Byte()
        _stream.Position = idx.PayloadOffset
        Dim buf(idx.CapturedLen - 1) As Byte
        Dim total = 0
        While total < buf.Length
            Dim n = _stream.Read(buf, total, buf.Length - total)
            If n <= 0 Then Exit While
            total += n
        End While
        Return buf
    End Function

    ' Convert (tsHi:tsLo, resolution 10^-n s) → DateTime.  DateTime ticks are
    ' 100ns; we scale up or down accordingly.  Bad interfaces (resolution
    ' outside a sane range) fall back to "now" rather than throwing.
    Private Shared Function ToUtc(tsHi As UInteger, tsLo As UInteger, resolPow As Integer) As DateTime
        Try
            Dim raw As Long = CLng((CULng(tsHi) << 32) Or CULng(tsLo))
            Dim diff = 7 - resolPow
            Dim scale As Long = 1
            If diff >= 0 Then
                For i = 1 To diff
                    scale *= 10
                Next
                Return New DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddTicks(raw * scale)
            Else
                For i = 1 To -diff
                    scale *= 10
                Next
                Return New DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddTicks(raw \ scale)
            End If
        Catch
            Return DateTime.UtcNow
        End Try
    End Function

    ' Byte-order-aware readers over a byte array (buffer-based so we can
    ' read once from the stream and pick fields without seeking).
    Private Function ReadU16(b As Byte(), off As Integer) As Integer
        Return If(_bigEndian,
            (CInt(b(off)) << 8) Or b(off + 1),
            (CInt(b(off + 1)) << 8) Or b(off))
    End Function

    Private Function ReadU32(b As Byte(), off As Integer) As UInteger
        If _bigEndian Then
            Return (CUInt(b(off)) << 24) Or (CUInt(b(off + 1)) << 16) Or (CUInt(b(off + 2)) << 8) Or b(off + 3)
        Else
            Return (CUInt(b(off + 3)) << 24) Or (CUInt(b(off + 2)) << 16) Or (CUInt(b(off + 1)) << 8) Or b(off)
        End If
    End Function

    Private Shared Function ReadU32Le(b As Byte(), off As Integer) As UInteger
        Return (CUInt(b(off + 3)) << 24) Or (CUInt(b(off + 2)) << 16) Or (CUInt(b(off + 1)) << 8) Or b(off)
    End Function

    Private Shared Function Swap32(v As UInteger) As UInteger
        Return ((v And &HFFUI) << 24) Or
               ((v And &HFF00UI) << 8) Or
               ((v And &HFF0000UI) >> 8) Or
               ((v And &HFF000000UI) >> 24)
    End Function

    Public Sub Dispose() Implements IDisposable.Dispose
        _stream.Dispose()
    End Sub
End Class

' Lightweight packet dissector: enough to fill the packet list row (Src,
' Dst, Protocol, Info) and produce a summary tree + hex dump for the
' detail pane.  Not a Wireshark-grade dissector — Ethernet + IPv4/IPv6 +
' TCP/UDP + best-effort TLS SNI sniff, which covers 95%+ of what a
' packet-capture UI needs to look useful.
Public Module PacketDissect

    Public Class DissectResult
        Public Property Src As String = ""
        Public Property Dst As String = ""
        Public Property Protocol As String = ""
        Public Property SrcPort As Integer
        Public Property DstPort As Integer
        Public Property Info As String = ""
        Public Property Lines As New List(Of String)
    End Class

    Public Function Dissect(bytes As Byte(), linkType As Integer) As DissectResult
        Dim r As New DissectResult
        Try
            If linkType = 1 Then
                DissectEthernet(bytes, r)
            ElseIf linkType = 101 Then
                DissectIp(bytes, 0, r)
            Else
                r.Protocol = $"LINKTYPE_{linkType}"
                r.Info = $"{bytes.Length} bytes"
            End If
        Catch
            r.Info = "(dissect failed)"
        End Try
        If String.IsNullOrEmpty(r.Info) Then
            r.Info = If(r.SrcPort > 0 OrElse r.DstPort > 0,
                        $"{r.Protocol} {r.SrcPort} → {r.DstPort} Len={bytes.Length}",
                        $"{r.Protocol} Len={bytes.Length}")
        End If
        Return r
    End Function

    Private Sub DissectEthernet(b As Byte(), r As DissectResult)
        If b.Length < 14 Then Return
        Dim dstMac = MacString(b, 0)
        Dim srcMac = MacString(b, 6)
        Dim etherType As Integer = ReadU16Be(b, 12)
        Dim off As Integer = 14

        ' Peel off any 802.1Q VLAN tags — each adds 4 bytes and a new
        ' inner EtherType.  Nested QinQ is rare but shows up on carrier
        ' equipment.
        Dim vlans As New List(Of Integer)()
        While etherType = &H8100 AndAlso b.Length >= off + 4
            Dim tci = ReadU16Be(b, off)
            vlans.Add(tci And &HFFF)
            etherType = ReadU16Be(b, off + 2)
            off += 4
        End While

        ' Values below 0x0600 (1536) aren't EtherTypes at all — the field
        ' is an IEEE 802.3 length, and LLC (DSAP/SSAP/Control) — optionally
        ' followed by SNAP — sits where an L3 header would in Ethernet II.
        If etherType < &H600 Then
            DissectIeee8023(b, off, etherType, dstMac, srcMac, vlans, r)
            Return
        End If

        r.Lines.Add($"Ethernet II")
        r.Lines.Add($"  Destination: {dstMac}")
        r.Lines.Add($"  Source: {srcMac}")
        r.Lines.Add($"  Type: {EtherTypeName(etherType)} (0x{etherType:X4})")
        For Each vid In vlans
            r.Lines.Add($"  802.1Q VLAN: {vid}")
        Next

        Select Case etherType
            Case &H800
                DissectIp(b, off, r)
            Case &H86DD
                DissectIpv6(b, off, r)
            Case &H806
                DissectArp(b, off, r)
            Case Else
                r.Protocol = $"Ether0x{etherType:X4}"
        End Select
    End Sub

    ' IEEE 802.3 with LLC (and optionally SNAP).  The frame's "type" field
    ' is really the payload length; the L3 protocol is either an LLC SAP
    ' (IPX, NetBIOS, STP) or, if DSAP=SSAP=0xAA, a SNAP-encapsulated
    ' EtherType at off+6.
    Private Sub DissectIeee8023(b As Byte(), off As Integer, length As Integer,
                                dstMac As String, srcMac As String,
                                vlans As List(Of Integer), r As DissectResult)
        r.Lines.Add($"IEEE 802.3 Ethernet")
        r.Lines.Add($"  Destination: {dstMac}")
        r.Lines.Add($"  Source: {srcMac}")
        r.Lines.Add($"  Length: {length}")
        For Each vid In vlans
            r.Lines.Add($"  802.1Q VLAN: {vid}")
        Next

        If b.Length < off + 3 Then
            r.Protocol = "IEEE 802.3"
            r.Info = $"IEEE 802.3 Len={length}"
            Return
        End If

        Dim dsap As Integer = b(off)
        Dim ssap As Integer = b(off + 1)
        Dim ctrl As Integer = b(off + 2)
        r.Lines.Add($"Logical-Link Control")
        r.Lines.Add($"  DSAP: 0x{dsap:X2} ({LlcSapName(dsap)})")
        r.Lines.Add($"  SSAP: 0x{ssap:X2} ({LlcSapName(ssap)})")
        r.Lines.Add($"  Control: 0x{ctrl:X2}")

        ' SNAP: DSAP=SSAP=0xAA, Control=0x03, then 3-byte OUI + 2-byte type.
        If dsap = &HAA AndAlso ssap = &HAA AndAlso ctrl = 3 AndAlso b.Length >= off + 8 Then
            Dim oui = $"{b(off + 3):X2}-{b(off + 4):X2}-{b(off + 5):X2}"
            Dim snapType = ReadU16Be(b, off + 6)
            r.Lines.Add($"Subnetwork Access Protocol")
            r.Lines.Add($"  OUI: {oui}")
            r.Lines.Add($"  Type: {EtherTypeName(snapType)} (0x{snapType:X4})")
            Dim payloadOff = off + 8
            Select Case snapType
                Case &H800
                    DissectIp(b, payloadOff, r)
                Case &H86DD
                    DissectIpv6(b, payloadOff, r)
                Case &H806
                    DissectArp(b, payloadOff, r)
                Case Else
                    r.Protocol = $"SNAP:{oui}/0x{snapType:X4}"
                    r.Info = $"IEEE 802.3 SNAP OUI={oui} type=0x{snapType:X4} Len={length}"
            End Select
            Return
        End If

        r.Protocol = LlcSapProtocol(dsap)
        r.Info = $"IEEE 802.3 LLC DSAP=0x{dsap:X2} SSAP=0x{ssap:X2} Ctrl=0x{ctrl:X2} Len={length}"
    End Sub

    Private Function LlcSapName(sap As Integer) As String
        Select Case sap
            Case &H0 : Return "Null"
            Case &H6 : Return "IP"
            Case &H42 : Return "STP"
            Case &HAA : Return "SNAP"
            Case &HE0 : Return "IPX"
            Case &HF0 : Return "NetBIOS"
            Case &HFE : Return "OSI"
            Case &HFF : Return "Global"
            Case Else : Return $"SAP{sap:X2}"
        End Select
    End Function

    Private Function LlcSapProtocol(dsap As Integer) As String
        Select Case dsap
            Case &H42 : Return "STP"
            Case &HE0 : Return "IPX"
            Case &HF0 : Return "NetBIOS"
            Case &HFE : Return "OSI"
            Case Else : Return $"LLC:0x{dsap:X2}"
        End Select
    End Function

    Private Sub DissectArp(b As Byte(), off As Integer, r As DissectResult)
        r.Protocol = "ARP"
        If b.Length < off + 8 Then
            r.Info = "ARP (truncated)"
            Return
        End If
        Dim hwType = ReadU16Be(b, off)
        Dim protoType = ReadU16Be(b, off + 2)
        Dim hwLen As Integer = b(off + 4)
        Dim protoLen As Integer = b(off + 5)
        Dim opcode = ReadU16Be(b, off + 6)
        Dim opName = If(opcode = 1, "request", If(opcode = 2, "reply", $"opcode {opcode}"))
        r.Lines.Add($"Address Resolution Protocol ({opName})")
        r.Lines.Add($"  Hardware type: {hwType}")
        r.Lines.Add($"  Protocol type: 0x{protoType:X4}")
        r.Lines.Add($"  Hardware size: {hwLen}")
        r.Lines.Add($"  Protocol size: {protoLen}")
        r.Lines.Add($"  Opcode: {opcode} ({opName})")
        If hwLen = 6 AndAlso protoLen = 4 AndAlso b.Length >= off + 28 Then
            Dim senderMac = MacString(b, off + 8)
            Dim senderIp = $"{b(off + 14)}.{b(off + 15)}.{b(off + 16)}.{b(off + 17)}"
            Dim targetMac = MacString(b, off + 18)
            Dim targetIp = $"{b(off + 24)}.{b(off + 25)}.{b(off + 26)}.{b(off + 27)}"
            r.Lines.Add($"  Sender MAC: {senderMac}")
            r.Lines.Add($"  Sender IP:  {senderIp}")
            r.Lines.Add($"  Target MAC: {targetMac}")
            r.Lines.Add($"  Target IP:  {targetIp}")
            r.Src = senderIp
            r.Dst = targetIp
            r.Info = If(opcode = 1,
                        $"Who has {targetIp}? Tell {senderIp}",
                        $"{senderIp} is at {senderMac}")
        End If
    End Sub

    Private Sub DissectIp(b As Byte(), off As Integer, r As DissectResult)
        If b.Length < off + 20 Then Return
        Dim vihl As Integer = b(off)
        Dim version As Integer = vihl >> 4
        If version = 4 Then
            Dim ihl As Integer = (vihl And &HF) * 4
            Dim tos As Integer = b(off + 1)
            Dim totalLen = ReadU16Be(b, off + 2)
            Dim ipId = ReadU16Be(b, off + 4)
            Dim flagsFrag = ReadU16Be(b, off + 6)
            Dim ipFlags = (flagsFrag >> 13) And 7
            Dim fragOff = flagsFrag And &H1FFF
            Dim ttl As Integer = b(off + 8)
            Dim proto As Integer = b(off + 9)
            Dim hdrChecksum = ReadU16Be(b, off + 10)
            Dim srcBytes As Byte() = {b(off + 12), b(off + 13), b(off + 14), b(off + 15)}
            Dim dstBytes As Byte() = {b(off + 16), b(off + 17), b(off + 18), b(off + 19)}
            r.Src = New IPAddress(srcBytes).ToString()
            r.Dst = New IPAddress(dstBytes).ToString()
            Dim flagStr As New StringBuilder()
            If (ipFlags And 4) <> 0 Then flagStr.Append("Reserved ")
            If (ipFlags And 2) <> 0 Then flagStr.Append("DF ")
            If (ipFlags And 1) <> 0 Then flagStr.Append("MF ")
            r.Lines.Add($"Internet Protocol Version 4")
            r.Lines.Add($"  Version: 4, Header Length: {ihl} bytes")
            r.Lines.Add($"  Differentiated Services: 0x{tos:X2}")
            r.Lines.Add($"  Total Length: {totalLen}")
            r.Lines.Add($"  Identification: 0x{ipId:X4} ({ipId})")
            r.Lines.Add($"  Flags: 0x{ipFlags:X}{If(flagStr.Length > 0, $" ({flagStr.ToString().Trim()})", "")}")
            r.Lines.Add($"  Fragment Offset: {fragOff}")
            r.Lines.Add($"  Time to Live: {ttl}")
            r.Lines.Add($"  Protocol: {ProtoName(proto)} ({proto})")
            r.Lines.Add($"  Header Checksum: 0x{hdrChecksum:X4}")
            r.Lines.Add($"  Source: {r.Src}")
            r.Lines.Add($"  Destination: {r.Dst}")
            DissectL4(b, off + ihl, proto, isV6:=False, r:=r)
        ElseIf version = 6 Then
            DissectIpv6(b, off, r)
        End If
    End Sub

    Private Sub DissectIpv6(b As Byte(), off As Integer, r As DissectResult)
        If b.Length < off + 40 Then Return
        Dim vtcfl As UInteger = ReadU32Be(b, off)
        Dim tc As Integer = CInt((vtcfl >> 20) And &HFFUI)
        Dim flowLabel As UInteger = vtcfl And &HFFFFFUI
        Dim payloadLen = ReadU16Be(b, off + 4)
        Dim nextHdr As Integer = b(off + 6)
        Dim hopLimit As Integer = b(off + 7)
        Dim srcBytes(15) As Byte, dstBytes(15) As Byte
        Array.Copy(b, off + 8, srcBytes, 0, 16)
        Array.Copy(b, off + 24, dstBytes, 0, 16)
        r.Src = New IPAddress(srcBytes).ToString()
        r.Dst = New IPAddress(dstBytes).ToString()
        r.Lines.Add($"Internet Protocol Version 6")
        r.Lines.Add($"  Version: 6")
        r.Lines.Add($"  Traffic Class: 0x{tc:X2}")
        r.Lines.Add($"  Flow Label: 0x{flowLabel:X5}")
        r.Lines.Add($"  Payload Length: {payloadLen}")
        r.Lines.Add($"  Next Header: {ProtoName(nextHdr)} ({nextHdr})")
        r.Lines.Add($"  Hop Limit: {hopLimit}")
        r.Lines.Add($"  Source: {r.Src}")
        r.Lines.Add($"  Destination: {r.Dst}")

        ' Walk IPv6 extension headers so the packet-list column shows the
        ' real upper-layer protocol (e.g. ICMPv6/MLDv2) instead of stopping
        ' at "IPv6 Proto0" for a Hop-by-Hop Options header.  Extension
        ' headers use a common {NextHeader, HdrExtLen} prologue; Fragment
        ' (44) is fixed 8 bytes and AH (51) counts in 4-byte units.
        Dim hdrOff As Integer = off + 40
        Dim guard As Integer = 0
        Dim fragmented As Boolean = False
        While guard < 8
            guard += 1
            Select Case nextHdr
                Case 0, 43, 60, 135                                  ' Hop-by-Hop, Routing, DstOpts, Mobility
                    If b.Length < hdrOff + 2 Then Exit While
                    Dim nh As Integer = b(hdrOff)
                    Dim extLen As Integer = (b(hdrOff + 1) + 1) * 8
                    r.Lines.Add($"IPv6 {Ipv6ExtHeaderName(nextHdr)}")
                    r.Lines.Add($"  Next Header: {ProtoName(nh)} ({nh})")
                    r.Lines.Add($"  Header Length: {extLen}")
                    hdrOff += extLen
                    nextHdr = nh
                Case 44                                              ' Fragment
                    If b.Length < hdrOff + 8 Then Exit While
                    Dim nh As Integer = b(hdrOff)
                    Dim fragField = ReadU16Be(b, hdrOff + 2)
                    Dim fragOffset = fragField >> 3
                    Dim moreFrag = (fragField And 1) <> 0
                    r.Lines.Add($"IPv6 Fragment")
                    r.Lines.Add($"  Next Header: {ProtoName(nh)} ({nh})")
                    r.Lines.Add($"  Fragment Offset: {fragOffset}")
                    r.Lines.Add($"  More Fragments: {moreFrag}")
                    hdrOff += 8
                    nextHdr = nh
                    fragmented = fragmented OrElse (fragOffset > 0)
                Case 51                                              ' Authentication Header
                    If b.Length < hdrOff + 2 Then Exit While
                    Dim nh As Integer = b(hdrOff)
                    Dim ahLen As Integer = (b(hdrOff + 1) + 2) * 4
                    r.Lines.Add($"IPv6 Authentication Header")
                    r.Lines.Add($"  Next Header: {ProtoName(nh)} ({nh})")
                    r.Lines.Add($"  Header Length: {ahLen}")
                    hdrOff += ahLen
                    nextHdr = nh
                Case Else
                    Exit While
            End Select
        End While

        ' A non-initial fragment carries no L4 header, so decoding past
        ' this point would misinterpret whatever bytes happen to be there.
        If fragmented Then
            r.Protocol = "IPv6 Fragment"
            r.Info = $"IPv6 Fragment {r.Src} → {r.Dst}"
            Return
        End If

        DissectL4(b, hdrOff, nextHdr, isV6:=True, r:=r)
    End Sub

    Private Function Ipv6ExtHeaderName(nh As Integer) As String
        Select Case nh
            Case 0 : Return "Hop-by-Hop Options"
            Case 43 : Return "Routing"
            Case 44 : Return "Fragment"
            Case 51 : Return "Authentication Header"
            Case 60 : Return "Destination Options"
            Case 135 : Return "Mobility"
            Case Else : Return $"ExtHdr{nh}"
        End Select
    End Function

    Private Sub DissectL4(b As Byte(), off As Integer, proto As Integer,
                          isV6 As Boolean, r As DissectResult)
        Select Case proto
            Case 6 : DissectTcp(b, off, isV6, r)
            Case 17 : DissectUdp(b, off, isV6, r)
            Case 1 : DissectIcmp(b, off, r, "ICMP")
            Case 58 : DissectIcmp(b, off, r, "ICMPv6")
            Case Else
                r.Protocol = If(isV6, $"IPv6 Proto{proto}", $"IPv4 Proto{proto}")
        End Select
    End Sub

    Private Sub DissectIcmp(b As Byte(), off As Integer, r As DissectResult, name As String)
        r.Protocol = name
        If b.Length < off + 4 Then
            r.Info = $"{name} (truncated)"
            Return
        End If
        Dim icmpType As Integer = b(off)
        Dim code As Integer = b(off + 1)
        Dim csum = ReadU16Be(b, off + 2)
        r.Lines.Add($"{name}")
        r.Lines.Add($"  Type: {icmpType} ({IcmpTypeName(icmpType, name = "ICMPv6")})")
        r.Lines.Add($"  Code: {code}")
        r.Lines.Add($"  Checksum: 0x{csum:X4}")
        r.Info = $"{name} type={icmpType} code={code} {r.Src} → {r.Dst}"
    End Sub

    Private Sub DissectTcp(b As Byte(), off As Integer, isV6 As Boolean, r As DissectResult)
        If b.Length < off + 20 Then Return
        r.SrcPort = ReadU16Be(b, off)
        r.DstPort = ReadU16Be(b, off + 2)
        Dim seq = ReadU32Be(b, off + 4)
        Dim ack = ReadU32Be(b, off + 8)
        Dim dataOff As Integer = (b(off + 12) >> 4) * 4
        Dim flags As Integer = b(off + 13)
        Dim window = ReadU16Be(b, off + 14)
        Dim checksum = ReadU16Be(b, off + 16)
        Dim urgentPtr = ReadU16Be(b, off + 18)
        Dim sb As New StringBuilder()
        If (flags And 2) <> 0 Then sb.Append("SYN ")
        If (flags And &H10) <> 0 Then sb.Append("ACK ")
        If (flags And 8) <> 0 Then sb.Append("PSH ")
        If (flags And 1) <> 0 Then sb.Append("FIN ")
        If (flags And 4) <> 0 Then sb.Append("RST ")
        If (flags And &H20) <> 0 Then sb.Append("URG ")
        If (flags And &H40) <> 0 Then sb.Append("ECE ")
        If (flags And &H80) <> 0 Then sb.Append("CWR ")
        Dim flagStr = sb.ToString().Trim()
        r.Protocol = If(isV6, "TCPv6", "TCPv4")
        r.Lines.Add($"Transmission Control Protocol")
        r.Lines.Add($"  Source Port: {r.SrcPort}")
        r.Lines.Add($"  Destination Port: {r.DstPort}")
        r.Lines.Add($"  Sequence Number: {seq}")
        r.Lines.Add($"  Acknowledgment Number: {ack}")
        r.Lines.Add($"  Header Length: {dataOff} bytes")
        r.Lines.Add($"  Flags: 0x{flags:X2} ({flagStr})")
        r.Lines.Add($"  Window: {window}")
        r.Lines.Add($"  Checksum: 0x{checksum:X4}")
        r.Lines.Add($"  Urgent Pointer: {urgentPtr}")

        ' TCP options live between the fixed 20-byte header and the payload.
        If dataOff > 20 AndAlso off + dataOff <= b.Length Then
            Dim optEnd = off + dataOff
            Dim p = off + 20
            Dim optCount = 0
            While p < optEnd AndAlso optCount < 32
                Dim kind As Integer = b(p)
                If kind = 0 Then Exit While                 ' EOL
                If kind = 1 Then p += 1 : optCount += 1 : Continue While   ' NOP
                If p + 1 >= optEnd Then Exit While
                Dim optLen As Integer = b(p + 1)
                If optLen < 2 OrElse p + optLen > optEnd Then Exit While
                Select Case kind
                    Case 2 : If optLen = 4 Then r.Lines.Add($"  Option MSS: {ReadU16Be(b, p + 2)}")
                    Case 3 : If optLen = 3 Then r.Lines.Add($"  Option Window Scale: {b(p + 2)}")
                    Case 4 : r.Lines.Add($"  Option SACK Permitted")
                    Case 5 : r.Lines.Add($"  Option SACK ({optLen - 2} bytes)")
                    Case 8
                        If optLen = 10 Then
                            Dim tsval = ReadU32Be(b, p + 2)
                            Dim tsecr = ReadU32Be(b, p + 6)
                            r.Lines.Add($"  Option Timestamps: TSVal={tsval}, TSecr={tsecr}")
                        End If
                    Case Else : r.Lines.Add($"  Option kind={kind} len={optLen}")
                End Select
                p += optLen
                optCount += 1
            End While
        End If

        Dim payloadOff = off + dataOff
        Dim payloadLen = Math.Max(0, b.Length - payloadOff)
        r.Info = $"{r.Protocol} {r.SrcPort} → {r.DstPort} [{flagStr}] Seq={seq} Ack={ack} Win={window} Len={payloadLen}"

        If payloadLen > 0 Then
            If Not TryDissectTls(b, payloadOff, r) Then
                If Not TryLabelTlsRecord(b, payloadOff, r) Then
                    TryDissectHttp(b, payloadOff, payloadLen, r)
                End If
            End If
        End If
    End Sub

    ' Non-handshake TLS records look like: 0x14/0x15/0x16/0x17, 0x03, minor,
    ' length_hi, length_lo.  Handshake is caught by TryDissectTls with
    ' ClientHello; here we walk through every record in the segment so the
    ' detail pane shows the same TLS structure for AppData/Alert/ServerHello
    ' etc. that TryDissectTls builds for ClientHello.  Returns True if the
    ' payload started with a plausible record.
    Private Function TryLabelTlsRecord(b As Byte(), off As Integer, r As DissectResult) As Boolean
        If b.Length < off + 5 Then Return False
        Dim rtype As Integer = b(off)
        If rtype < &H14 OrElse rtype > &H17 Then Return False
        If b(off + 1) <> 3 Then Return False

        Dim firstVer = TlsVerName(3, b(off + 2))
        Dim firstLabel = TlsRecordTypeName(rtype)
        r.Protocol = If(firstVer.StartsWith("TLS"), firstVer.Replace(" ", ""), "TLS")

        Dim p = off
        Dim recCount = 0
        Dim infoParts As New List(Of String)()
        While p + 5 <= b.Length AndAlso recCount < 8
            Dim rt As Integer = b(p)
            If rt < &H14 OrElse rt > &H17 Then Exit While
            If b(p + 1) <> 3 Then Exit While
            Dim ver = TlsVerName(3, b(p + 2))
            Dim recLen = ReadU16Be(b, p + 3)
            Dim lbl = TlsRecordTypeName(rt)

            Dim header = If(recCount = 0,
                            "Transport Layer Security",
                            "Transport Layer Security (record " & (recCount + 1) & ")")
            r.Lines.Add(header)
            r.Lines.Add($"  Content Type: {lbl} (0x{rt:X2})")
            r.Lines.Add($"  Version: {ver}")
            r.Lines.Add($"  Length: {recLen}")

            ' Handshake records that are not ClientHello (e.g. ServerHello,
            ' Certificate) still carry a 1-byte handshake type we can name.
            If rt = &H16 AndAlso p + 5 < b.Length Then
                Dim hsType As Integer = b(p + 5)
                r.Lines.Add($"  Handshake Type: {TlsHandshakeTypeName(hsType)} ({hsType})")
                infoParts.Add($"{ver} {TlsHandshakeTypeName(hsType)}")
            ElseIf rt = &H15 AndAlso p + 6 < b.Length Then
                Dim sev As Integer = b(p + 5)
                Dim desc As Integer = b(p + 6)
                Dim sevName = If(sev = 1, "warning", If(sev = 2, "fatal", $"level{sev}"))
                r.Lines.Add($"  Alert: {sevName} desc={desc}")
                infoParts.Add($"{ver} Alert {sevName}({desc})")
            Else
                infoParts.Add($"{ver} {lbl}")
            End If

            p += 5 + recLen
            recCount += 1
        End While

        r.Info = String.Join(", ", infoParts)
        Return True
    End Function

    Private Function TlsRecordTypeName(t As Integer) As String
        Select Case t
            Case &H14 : Return "ChangeCipherSpec"
            Case &H15 : Return "Alert"
            Case &H16 : Return "Handshake"
            Case &H17 : Return "AppData"
            Case Else : Return $"Type{t}"
        End Select
    End Function

    Private Function TlsHandshakeTypeName(t As Integer) As String
        Select Case t
            Case 0 : Return "HelloRequest"
            Case 1 : Return "ClientHello"
            Case 2 : Return "ServerHello"
            Case 4 : Return "NewSessionTicket"
            Case 8 : Return "EncryptedExtensions"
            Case 11 : Return "Certificate"
            Case 12 : Return "ServerKeyExchange"
            Case 13 : Return "CertificateRequest"
            Case 14 : Return "ServerHelloDone"
            Case 15 : Return "CertificateVerify"
            Case 16 : Return "ClientKeyExchange"
            Case 20 : Return "Finished"
            Case 24 : Return "KeyUpdate"
            Case Else : Return $"HS{t}"
        End Select
    End Function

    Private Sub DissectUdp(b As Byte(), off As Integer, isV6 As Boolean, r As DissectResult)
        If b.Length < off + 8 Then Return
        r.SrcPort = ReadU16Be(b, off)
        r.DstPort = ReadU16Be(b, off + 2)
        Dim udpLen = ReadU16Be(b, off + 4)
        Dim checksum = ReadU16Be(b, off + 6)
        r.Protocol = If(isV6, "UDPv6", "UDPv4")
        r.Lines.Add($"User Datagram Protocol")
        r.Lines.Add($"  Source Port: {r.SrcPort}")
        r.Lines.Add($"  Destination Port: {r.DstPort}")
        r.Lines.Add($"  Length: {udpLen}")
        r.Lines.Add($"  Checksum: 0x{checksum:X4}")

        Dim payloadOff = off + 8
        r.Info = $"{r.Protocol} {r.SrcPort} → {r.DstPort} Len={udpLen}"

        ' Well-known ports get dedicated protocol labels — good enough
        ' for the packet list column without a full-fat dissector each.
        Dim sp = r.SrcPort, dp = r.DstPort
        If sp = 53 OrElse dp = 53 Then
            TryDissectDns(b, payloadOff, r)
        ElseIf sp = 5353 OrElse dp = 5353 Then
            r.Protocol = "mDNS"
            TryDissectDns(b, payloadOff, r)
            r.Protocol = "mDNS"                                          ' TryDissectDns overwrites; restore
        ElseIf sp = 5355 OrElse dp = 5355 Then
            r.Protocol = "LLMNR"
            TryDissectDns(b, payloadOff, r)
            r.Protocol = "LLMNR"
        ElseIf sp = 443 OrElse dp = 443 Then
            r.Protocol = "QUIC"
            r.Info = $"QUIC {sp} → {dp} Len={udpLen - 8}"
        ElseIf sp = 67 OrElse dp = 67 OrElse sp = 68 OrElse dp = 68 Then
            r.Protocol = "DHCP"
            TryDissectDhcp(b, payloadOff, r)
        ElseIf sp = 123 OrElse dp = 123 Then
            r.Protocol = "NTP"
            TryDissectNtp(b, payloadOff, r)
        ElseIf sp = 137 OrElse dp = 137 Then
            r.Protocol = "NBNS"
        ElseIf sp = 138 OrElse dp = 138 Then
            r.Protocol = "NBDS"
        ElseIf sp = 500 OrElse dp = 500 OrElse sp = 4500 OrElse dp = 4500 Then
            r.Protocol = "ISAKMP"
        ElseIf sp = 1900 OrElse dp = 1900 Then
            r.Protocol = "SSDP"
        End If
    End Sub

    ' Minimum-viable DHCP peek — just the opcode + message type option.
    ' Enough to make the info column say "DHCPDISCOVER" / "OFFER" etc.
    Private Sub TryDissectDhcp(b As Byte(), off As Integer, r As DissectResult)
        Try
            If b.Length < off + 240 Then Return                          ' fixed BOOTP header + magic
            Dim opcode As Integer = b(off)                               ' 1=request, 2=reply
            ' Magic cookie 63 82 53 63 at offset +236 marks the DHCP options block.
            If b(off + 236) <> &H63 OrElse b(off + 237) <> &H82 OrElse
               b(off + 238) <> &H53 OrElse b(off + 239) <> &H63 Then
                r.Info = $"DHCP BOOTP op={opcode}"
                Return
            End If
            Dim p = off + 240
            Dim msgType As Integer = -1
            While p + 2 <= b.Length
                Dim optCode As Integer = b(p) : p += 1
                If optCode = 255 Then Exit While                         ' END
                If optCode = 0 Then Continue While                       ' PAD
                If p >= b.Length Then Exit While
                Dim optLen As Integer = b(p) : p += 1
                If p + optLen > b.Length Then Exit While
                If optCode = 53 AndAlso optLen >= 1 Then msgType = b(p)  ' DHCP Message Type
                p += optLen
            End While
            r.Info = $"DHCP {DhcpMessageTypeName(msgType)}"
        Catch
        End Try
    End Sub

    Private Function DhcpMessageTypeName(t As Integer) As String
        Select Case t
            Case 1 : Return "DISCOVER"
            Case 2 : Return "OFFER"
            Case 3 : Return "REQUEST"
            Case 4 : Return "DECLINE"
            Case 5 : Return "ACK"
            Case 6 : Return "NAK"
            Case 7 : Return "RELEASE"
            Case 8 : Return "INFORM"
            Case Else : Return $"type={t}"
        End Select
    End Function

    ' NTP first byte packs LI(2) + Version(3) + Mode(3).  Mode alone is
    ' what everyone actually reads to tell client from server responses.
    Private Sub TryDissectNtp(b As Byte(), off As Integer, r As DissectResult)
        Try
            If b.Length < off + 1 Then Return
            Dim flags As Integer = b(off)
            Dim mode = flags And 7
            Dim ver = (flags >> 3) And 7
            Dim modeName As String = Nothing
            Select Case mode
                Case 3 : modeName = "client"
                Case 4 : modeName = "server"
                Case 5 : modeName = "broadcast"
                Case 6 : modeName = "control"
                Case Else : modeName = $"mode{mode}"
            End Select
            r.Info = $"NTPv{ver} {modeName}"
        Catch
        End Try
    End Sub

    ' Simple DNS parser — decodes the QUESTION section only; response
    ' answers would need name-decompression for RDATA which we skip.
    ' Enough for the common "who did this process look up?" question.
    Private Sub TryDissectDns(b As Byte(), off As Integer, r As DissectResult)
        Try
            If b.Length < off + 12 Then Return
            Dim id = ReadU16Be(b, off)
            Dim flags = ReadU16Be(b, off + 2)
            Dim qr = (flags >> 15) And 1
            Dim opcode = (flags >> 11) And &HF
            Dim rcode = flags And &HF
            Dim qdcount = ReadU16Be(b, off + 4)
            Dim ancount = ReadU16Be(b, off + 6)
            Dim nscount = ReadU16Be(b, off + 8)
            Dim arcount = ReadU16Be(b, off + 10)
            r.Lines.Add($"Domain Name System ({If(qr = 0, "query", "response")})")
            r.Lines.Add($"  Transaction ID: 0x{id:X4}")
            r.Lines.Add($"  Flags: 0x{flags:X4} Opcode={opcode} RCode={DnsRcodeName(rcode)}")
            r.Lines.Add($"  Questions: {qdcount}, Answers: {ancount}, Authority: {nscount}, Additional: {arcount}")

            Dim p = off + 12
            Dim firstName As String = ""
            Dim firstType As Integer = 0
            For qi = 1 To Math.Min(qdcount, 8)
                Dim name = DecodeDnsName(b, off, p)
                If p + 4 > b.Length Then Exit For
                Dim qtype = ReadU16Be(b, p)
                Dim qclass = ReadU16Be(b, p + 2)
                p += 4
                If qi = 1 Then firstName = name : firstType = qtype
                r.Lines.Add($"  Query: {name}  Type={DnsTypeName(qtype)}  Class={qclass}")
            Next
            If Not String.IsNullOrEmpty(firstName) Then
                r.Protocol = "DNS"
                r.Info = $"DNS {If(qr = 0, "query", "response")} {DnsTypeName(firstType)} {firstName}"
            End If
        Catch
        End Try
    End Sub

    ' DNS name codec: labels are <len><bytes>… terminated by a 0-length
    ' label.  A leading two-bit "11" pattern (0xC0) marks a pointer into
    ' the message body — used for compression.  We follow pointers up to
    ' a guard limit to defend against pointer loops.
    Private Function DecodeDnsName(b As Byte(), msgStart As Integer, ByRef pos As Integer) As String
        Dim sb As New StringBuilder()
        Dim jumped As Boolean = False
        Dim savedPos As Integer = 0
        Dim guard As Integer = 0
        Do
            guard += 1
            If guard > 128 Then Exit Do
            If pos < 0 OrElse pos >= b.Length Then Exit Do
            Dim l As Integer = b(pos)
            If l = 0 Then
                pos += 1
                Exit Do
            End If
            If (l And &HC0) = &HC0 Then
                If pos + 1 >= b.Length Then Exit Do
                Dim ptr = ((l And &H3F) << 8) Or b(pos + 1)
                If Not jumped Then
                    savedPos = pos + 2
                    jumped = True
                End If
                pos = msgStart + ptr
                Continue Do
            End If
            If sb.Length > 0 Then sb.Append("."c)
            If pos + 1 + l > b.Length Then Exit Do
            For i = 1 To l
                sb.Append(ChrW(b(pos + i)))
            Next
            pos += l + 1
        Loop
        If jumped Then pos = savedPos
        Return sb.ToString()
    End Function

    ' Peek at a TCP payload for a TLS ClientHello record; extract SNI,
    ' ALPN list, and the negotiated version (real version lives in the
    ' supported_versions extension for TLS 1.3; the record version field
    ' just says 1.2 for compat).  Returns True if it looked like TLS so
    ' the caller knows to skip HTTP sniff.
    Private Function TryDissectTls(b As Byte(), off As Integer, r As DissectResult) As Boolean
        Try
            If b.Length < off + 5 Then Return False
            If b(off) <> &H16 Then Return False                ' record type = Handshake
            If b(off + 1) <> 3 Then Return False               ' TLS 1.x major
            Dim recVerMinor As Integer = b(off + 2)
            Dim recVer = TlsVerName(3, recVerMinor)
            Dim p As Integer = off + 5
            If b.Length < p + 4 Then Return False
            If b(p) <> 1 Then Return False                     ' ClientHello

            r.Lines.Add($"Transport Layer Security — ClientHello")
            r.Lines.Add($"  Record Version: {recVer}")
            p += 4                                              ' handshake header
            p += 34                                             ' client_version + random
            If b.Length <= p Then Return True
            Dim sidLen As Integer = b(p) : p += 1 + sidLen
            If b.Length <= p + 2 Then Return True
            Dim csLen As Integer = ReadU16Be(b, p) : p += 2 + csLen
            If b.Length <= p Then Return True
            Dim cmLen As Integer = b(p) : p += 1 + cmLen
            If b.Length <= p + 2 Then Return True
            Dim extTotal As Integer = ReadU16Be(b, p) : p += 2
            Dim extEnd As Integer = p + extTotal

            Dim sni As String = ""
            Dim alpn As New List(Of String)()
            Dim negotiatedVer As String = recVer
            While p + 4 <= extEnd AndAlso p + 4 <= b.Length
                Dim extType = ReadU16Be(b, p)
                Dim extLen = ReadU16Be(b, p + 2)
                p += 4
                Dim extBody = p
                Select Case extType
                    Case 0                                      ' server_name
                        If extBody + 5 <= b.Length Then
                            Dim listLen = ReadU16Be(b, extBody)
                            Dim nameType As Integer = b(extBody + 2)
                            Dim nameLen = ReadU16Be(b, extBody + 3)
                            If nameType = 0 AndAlso extBody + 5 + nameLen <= b.Length Then
                                sni = Encoding.ASCII.GetString(b, extBody + 5, nameLen)
                            End If
                        End If
                    Case 16                                     ' ALPN
                        If extBody + 2 <= b.Length Then
                            Dim listLen = ReadU16Be(b, extBody)
                            Dim q = extBody + 2
                            Dim listEnd = q + listLen
                            While q < listEnd AndAlso q < b.Length
                                Dim strLen As Integer = b(q) : q += 1
                                If q + strLen > b.Length Then Exit While
                                alpn.Add(Encoding.ASCII.GetString(b, q, strLen))
                                q += strLen
                            End While
                        End If
                    Case 43                                     ' supported_versions
                        If extBody + 1 <= b.Length Then
                            Dim listLen As Integer = b(extBody)
                            Dim q = extBody + 1
                            Dim listEnd = q + listLen
                            Dim best As Integer = 0
                            While q + 2 <= listEnd AndAlso q + 2 <= b.Length
                                Dim v = ReadU16Be(b, q)
                                q += 2
                                If v > best AndAlso v <= &H304 Then best = v   ' cap at TLS 1.3
                            End While
                            If best > 0 Then
                                negotiatedVer = TlsVerName((best >> 8) And &HFF, best And &HFF)
                            End If
                        End If
                End Select
                p = extBody + extLen
            End While

            If Not String.IsNullOrEmpty(sni) Then r.Lines.Add($"  SNI: {sni}")
            If alpn.Count > 0 Then r.Lines.Add($"  ALPN: {String.Join(", ", alpn)}")
            r.Lines.Add($"  Version: {negotiatedVer}")

            ' Overwrite the L4 protocol label so the packet-list column
            ' shows "TLS" / "TLSv1.3" instead of "TCPv4" for the handshake.
            ' We can't tell subsequent Application Data records apart from
            ' plain TCP payload without state tracking, so this only fires
            ' on the initial ClientHello — which is when it matters most.
            r.Protocol = negotiatedVer.Replace(" ", "")                  ' "TLS 1.3" → "TLS1.3"
            If r.Protocol = "TLS1.3" Then r.Protocol = "TLSv1.3"
            If r.Protocol = "TLS1.2" Then r.Protocol = "TLSv1.2"

            Dim parts As New List(Of String)() From {$"{negotiatedVer} ClientHello"}
            If Not String.IsNullOrEmpty(sni) Then parts.Add($"SNI={sni}")
            If alpn.Count > 0 Then parts.Add($"ALPN={String.Join(",", alpn)}")
            r.Info = String.Join(" ", parts)
            Return True
        Catch
            Return False
        End Try
    End Function

    ' Cheap HTTP request/response sniff — matches the first line only
    ' (VERB SP path SP HTTP/x.y  or  HTTP/x.y SP status ...).  Anything
    ' more elaborate belongs in a real dissector.
    Private Sub TryDissectHttp(b As Byte(), off As Integer, len As Integer, r As DissectResult)
        Try
            If len < 8 Then Return
            Dim scan = Math.Min(len, 200)
            Dim isReq As Boolean = LooksLikeHttpRequest(b, off)
            Dim isResp As Boolean = (b(off) = Asc("H") AndAlso b(off + 1) = Asc("T") AndAlso
                                     b(off + 2) = Asc("T") AndAlso b(off + 3) = Asc("P") AndAlso
                                     b(off + 4) = Asc("/"))
            If Not (isReq OrElse isResp) Then Return
            Dim eol = Array.IndexOf(b, CByte(13), off, scan)   ' first CR
            If eol < 0 Then eol = off + scan
            Dim line = Encoding.ASCII.GetString(b, off, eol - off)
            r.Lines.Add($"Hypertext Transfer Protocol")
            r.Lines.Add($"  {line}")
            r.Protocol = "HTTP"
            r.Info = line
        Catch
        End Try
    End Sub

    Private Function LooksLikeHttpRequest(b As Byte(), off As Integer) As Boolean
        Static verbs As String() = {"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "}
        For Each v In verbs
            If off + v.Length > b.Length Then Continue For
            Dim ok = True
            For i = 0 To v.Length - 1
                If b(off + i) <> Asc(v(i)) Then ok = False : Exit For
            Next
            If ok Then Return True
        Next
        Return False
    End Function

    Private Function MacString(b As Byte(), off As Integer) As String
        Return $"{b(off):X2}:{b(off + 1):X2}:{b(off + 2):X2}:{b(off + 3):X2}:{b(off + 4):X2}:{b(off + 5):X2}"
    End Function

    Private Function ReadU16Be(b As Byte(), off As Integer) As Integer
        Return (CInt(b(off)) << 8) Or b(off + 1)
    End Function

    Private Function ReadU32Be(b As Byte(), off As Integer) As UInteger
        Return (CUInt(b(off)) << 24) Or (CUInt(b(off + 1)) << 16) Or (CUInt(b(off + 2)) << 8) Or b(off + 3)
    End Function

    Private Function EtherTypeName(t As Integer) As String
        Select Case t
            Case &H800 : Return "IPv4"
            Case &H86DD : Return "IPv6"
            Case &H806 : Return "ARP"
            Case &H8100 : Return "802.1Q"
            Case &H8035 : Return "RARP"
            Case &H88CC : Return "LLDP"
            Case Else : Return "Unknown"
        End Select
    End Function

    Private Function ProtoName(p As Integer) As String
        Select Case p
            Case 1 : Return "ICMP"
            Case 2 : Return "IGMP"
            Case 6 : Return "TCP"
            Case 17 : Return "UDP"
            Case 41 : Return "IPv6"
            Case 47 : Return "GRE"
            Case 50 : Return "ESP"
            Case 51 : Return "AH"
            Case 58 : Return "ICMPv6"
            Case 89 : Return "OSPF"
            Case 132 : Return "SCTP"
            Case Else : Return "Unknown"
        End Select
    End Function

    Private Function IcmpTypeName(t As Integer, isV6 As Boolean) As String
        If isV6 Then
            Select Case t
                Case 1 : Return "Destination Unreachable"
                Case 2 : Return "Packet Too Big"
                Case 3 : Return "Time Exceeded"
                Case 128 : Return "Echo Request"
                Case 129 : Return "Echo Reply"
                Case 133 : Return "Router Solicitation"
                Case 134 : Return "Router Advertisement"
                Case 135 : Return "Neighbor Solicitation"
                Case 136 : Return "Neighbor Advertisement"
                Case 130 : Return "MLD Query"
                Case 131 : Return "MLD Report v1"
                Case 132 : Return "MLD Done"
                Case 143 : Return "MLD Report v2"
                Case Else : Return "Unknown"
            End Select
        Else
            Select Case t
                Case 0 : Return "Echo Reply"
                Case 3 : Return "Destination Unreachable"
                Case 5 : Return "Redirect"
                Case 8 : Return "Echo Request"
                Case 11 : Return "Time Exceeded"
                Case Else : Return "Unknown"
            End Select
        End If
    End Function

    Private Function DnsTypeName(t As Integer) As String
        Select Case t
            Case 1 : Return "A"
            Case 2 : Return "NS"
            Case 5 : Return "CNAME"
            Case 6 : Return "SOA"
            Case 12 : Return "PTR"
            Case 15 : Return "MX"
            Case 16 : Return "TXT"
            Case 28 : Return "AAAA"
            Case 33 : Return "SRV"
            Case 35 : Return "NAPTR"
            Case 41 : Return "OPT"
            Case 43 : Return "DS"
            Case 46 : Return "RRSIG"
            Case 48 : Return "DNSKEY"
            Case 65 : Return "HTTPS"
            Case 257 : Return "CAA"
            Case Else : Return $"Type{t}"
        End Select
    End Function

    Private Function DnsRcodeName(rc As Integer) As String
        Select Case rc
            Case 0 : Return "NoError"
            Case 1 : Return "FormErr"
            Case 2 : Return "ServFail"
            Case 3 : Return "NXDomain"
            Case 4 : Return "NotImp"
            Case 5 : Return "Refused"
            Case Else : Return $"RCode{rc}"
        End Select
    End Function

    Private Function TlsVerName(major As Integer, minor As Integer) As String
        If major = 3 Then
            Select Case minor
                Case 0 : Return "SSL 3.0"
                Case 1 : Return "TLS 1.0"
                Case 2 : Return "TLS 1.1"
                Case 3 : Return "TLS 1.2"
                Case 4 : Return "TLS 1.3"
            End Select
        End If
        Return $"{major}.{minor}"
    End Function

    ' Canonical 16-column hex dump for the detail pane.  Offset | hex |
    ' ASCII, with a mid-line gap after byte 8 — same layout Wireshark and
    ' `xxd` use, so it's what users' eyes are trained on.
    Public Function HexDump(bytes As Byte()) As String
        Dim sb As New StringBuilder(bytes.Length * 4)
        Dim i As Integer = 0
        While i < bytes.Length
            sb.AppendFormat("{0:X4}  ", i)
            Dim rowLen = Math.Min(16, bytes.Length - i)
            For j = 0 To rowLen - 1
                sb.AppendFormat("{0:X2} ", bytes(i + j))
                If j = 7 Then sb.Append(" "c)
            Next
            For j = rowLen To 15
                sb.Append("   ")
                If j = 7 Then sb.Append(" "c)
            Next
            sb.Append(" "c)
            For j = 0 To rowLen - 1
                Dim c As Byte = bytes(i + j)
                sb.Append(If(c >= 32 AndAlso c < 127, ChrW(c), "."c))
            Next
            sb.AppendLine()
            i += 16
        End While
        Return sb.ToString()
    End Function

End Module
