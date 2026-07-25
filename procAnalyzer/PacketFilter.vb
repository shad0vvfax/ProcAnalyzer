Option Strict On
Option Infer On

Imports System.Text

' Wireshark-lite display-filter parser.  Compiles a filter string into a
' Func(PacketIndex → Boolean) so the form can apply it as a plain
' predicate.  Empty/whitespace input compiles to a match-everything
' predicate.
'
' Grammar (recursive descent, left-associative):
'
'   filter     := or_expr
'   or_expr    := and_expr ('||' and_expr)*
'   and_expr   := unary    ('&&' unary)*
'   unary      := '!' unary | primary
'   primary    := '(' filter ')' | comparison | bare-ident | bare-number
'   comparison := field op value
'   op         := '==' | '=' | '!=' | 'eq' | 'ne' | 'contains'
'   field      := ip.src | ip.dst | ip.addr | src | dst |
'                 sport | srcport | tcp.srcport | udp.srcport |
'                 dport | dstport | tcp.dstport | udp.dstport |
'                 port  | tcp.port | udp.port |
'                 proto | protocol | info | len | length
'   value      := ident | number | string | ip-literal
'
' Shortcuts (bare tokens, no operator required):
'   bare identifier → protocol contains identifier   ("tls", "dns", "tcp")
'   bare number     → port == number OR port == number
'
' Value comparisons are case-insensitive for strings and are exact-match
' unless "contains" is used.  Numeric ("port", "length") fields require
' a numeric literal.
Public Module PacketFilter

    Public Class FilterException
        Inherits Exception
        Public Sub New(msg As String)
            MyBase.New(msg)
        End Sub
    End Class

    Public Function Compile(text As String) As Func(Of PcapNgReader.PacketIndex, Boolean)
        If String.IsNullOrWhiteSpace(text) Then
            Return Function(p) True
        End If
        Dim tokens = Tokenize(text)
        Dim parser As New Parser(tokens)
        Dim pred = parser.ParseExpr()
        parser.Expect(TokKind.Eof)
        Return pred
    End Function

    ' ─── Tokenizer ────────────────────────────────────────────────────

    Public Enum TokKind
        Ident
        Number
        Str
        LParen
        RParen
        Bang
        EqEq
        NeqEq
        Contains
        AndAnd
        OrOr
        Eof
    End Enum

    Public Class Tok
        Public ReadOnly Kind As TokKind
        Public ReadOnly Text As String
        Public ReadOnly Pos As Integer
        Public Sub New(k As TokKind, t As String, p As Integer)
            Kind = k : Text = t : Pos = p
        End Sub
    End Class

    Private Function Tokenize(s As String) As List(Of Tok)
        Dim out As New List(Of Tok)()
        Dim i As Integer = 0
        While i < s.Length
            Dim c = s(i)
            If Char.IsWhiteSpace(c) Then
                i += 1

            ElseIf c = "("c Then
                out.Add(New Tok(TokKind.LParen, "(", i)) : i += 1
            ElseIf c = ")"c Then
                out.Add(New Tok(TokKind.RParen, ")", i)) : i += 1

            ElseIf c = "!"c Then
                If i + 1 < s.Length AndAlso s(i + 1) = "="c Then
                    out.Add(New Tok(TokKind.NeqEq, "!=", i)) : i += 2
                Else
                    out.Add(New Tok(TokKind.Bang, "!", i)) : i += 1
                End If

            ElseIf c = "="c Then
                ' Accept both '==' and lone '=' — Wireshark accepts both.
                If i + 1 < s.Length AndAlso s(i + 1) = "="c Then
                    out.Add(New Tok(TokKind.EqEq, "==", i)) : i += 2
                Else
                    out.Add(New Tok(TokKind.EqEq, "=", i)) : i += 1
                End If

            ElseIf c = "&"c AndAlso i + 1 < s.Length AndAlso s(i + 1) = "&"c Then
                out.Add(New Tok(TokKind.AndAnd, "&&", i)) : i += 2
            ElseIf c = "|"c AndAlso i + 1 < s.Length AndAlso s(i + 1) = "|"c Then
                out.Add(New Tok(TokKind.OrOr, "||", i)) : i += 2

            ElseIf c = """"c OrElse c = "'"c Then
                Dim quote = c
                Dim start = i
                Dim sb As New StringBuilder()
                i += 1
                While i < s.Length AndAlso s(i) <> quote
                    sb.Append(s(i))
                    i += 1
                End While
                If i >= s.Length Then
                    Throw New FilterException($"Unterminated string literal at position {start}")
                End If
                i += 1                                             ' consume closing quote
                out.Add(New Tok(TokKind.Str, sb.ToString(), start))

            ElseIf Char.IsDigit(c) Then
                ' Number or dotted numeric (IP literal).  Consume digits
                ' and dots as one token; classify after.
                Dim start = i
                While i < s.Length AndAlso (Char.IsDigit(s(i)) OrElse s(i) = "."c)
                    i += 1
                End While
                Dim text = s.Substring(start, i - start)
                If text.Contains("."c) Then
                    out.Add(New Tok(TokKind.Str, text, start))     ' IP → string
                Else
                    out.Add(New Tok(TokKind.Number, text, start))
                End If

            ElseIf Char.IsLetter(c) OrElse c = "_"c Then
                Dim start = i
                While i < s.Length AndAlso (Char.IsLetterOrDigit(s(i)) OrElse s(i) = "_"c OrElse s(i) = "."c OrElse s(i) = "-"c)
                    i += 1
                End While
                Dim text = s.Substring(start, i - start)
                Select Case text.ToLowerInvariant()
                    Case "and" : out.Add(New Tok(TokKind.AndAnd, text, start))
                    Case "or" : out.Add(New Tok(TokKind.OrOr, text, start))
                    Case "not" : out.Add(New Tok(TokKind.Bang, text, start))
                    Case "eq" : out.Add(New Tok(TokKind.EqEq, text, start))
                    Case "ne" : out.Add(New Tok(TokKind.NeqEq, text, start))
                    Case "contains" : out.Add(New Tok(TokKind.Contains, text, start))
                    Case Else : out.Add(New Tok(TokKind.Ident, text, start))
                End Select

            Else
                Throw New FilterException($"Unexpected character '{c}' at position {i}")
            End If
        End While
        out.Add(New Tok(TokKind.Eof, "", s.Length))
        Return out
    End Function

    ' ─── Parser ───────────────────────────────────────────────────────

    Private Class Parser
        Private ReadOnly _t As List(Of Tok)
        Private _pos As Integer

        Public Sub New(t As List(Of Tok))
            _t = t
        End Sub

        Private Function Peek() As Tok
            Return _t(_pos)
        End Function

        Private Function Advance() As Tok
            Dim tk = _t(_pos)
            _pos += 1
            Return tk
        End Function

        Public Sub Expect(k As TokKind)
            If Peek().Kind <> k Then
                Dim got = Peek()
                Throw New FilterException(
                    $"Expected {k} but got '{got.Text}' at position {got.Pos}")
            End If
            Advance()
        End Sub

        Public Function ParseExpr() As Func(Of PcapNgReader.PacketIndex, Boolean)
            Return ParseOr()
        End Function

        Private Function ParseOr() As Func(Of PcapNgReader.PacketIndex, Boolean)
            Dim left = ParseAnd()
            While Peek().Kind = TokKind.OrOr
                Advance()
                Dim right = ParseAnd()
                Dim l = left, r = right
                left = Function(p) l(p) OrElse r(p)
            End While
            Return left
        End Function

        Private Function ParseAnd() As Func(Of PcapNgReader.PacketIndex, Boolean)
            Dim left = ParseUnary()
            While Peek().Kind = TokKind.AndAnd
                Advance()
                Dim right = ParseUnary()
                Dim l = left, r = right
                left = Function(p) l(p) AndAlso r(p)
            End While
            Return left
        End Function

        Private Function ParseUnary() As Func(Of PcapNgReader.PacketIndex, Boolean)
            If Peek().Kind = TokKind.Bang Then
                Advance()
                Dim inner = ParseUnary()
                Return Function(p) Not inner(p)
            End If
            Return ParsePrimary()
        End Function

        Private Function ParsePrimary() As Func(Of PcapNgReader.PacketIndex, Boolean)
            Dim tk = Peek()
            Select Case tk.Kind
                Case TokKind.LParen
                    Advance()
                    Dim inner = ParseExpr()
                    Expect(TokKind.RParen)
                    Return inner

                Case TokKind.Number
                    ' Bare number → port match on either side.
                    Advance()
                    Dim portVal As Integer
                    If Not Integer.TryParse(tk.Text, portVal) Then
                        Throw New FilterException($"Invalid number '{tk.Text}' at position {tk.Pos}")
                    End If
                    Return Function(p) p.SrcPort = portVal OrElse p.DstPort = portVal

                Case TokKind.Ident
                    Advance()
                    Select Case Peek().Kind
                        Case TokKind.EqEq, TokKind.NeqEq, TokKind.Contains
                            Dim opTk = Advance()
                            Dim rhs = Advance()
                            If rhs.Kind <> TokKind.Ident AndAlso rhs.Kind <> TokKind.Number AndAlso rhs.Kind <> TokKind.Str Then
                                Throw New FilterException($"Expected value after '{opTk.Text}' at position {opTk.Pos}, got '{rhs.Text}'")
                            End If
                            Return BuildComparison(tk.Text, opTk.Kind, rhs.Text)
                        Case Else
                            ' Bare identifier — protocol shortcut.
                            Return BuildProtoShortcut(tk.Text)
                    End Select

                Case Else
                    Throw New FilterException(
                        $"Unexpected token '{tk.Text}' at position {tk.Pos}")
            End Select
        End Function

        Private Shared Function BuildProtoShortcut(name As String) _
            As Func(Of PcapNgReader.PacketIndex, Boolean)
            Dim wanted = name
            Return Function(p)
                       Return p.Protocol IsNot Nothing AndAlso
                              p.Protocol.IndexOf(wanted, StringComparison.OrdinalIgnoreCase) >= 0
                   End Function
        End Function

        Private Shared Function BuildComparison(field As String, op As TokKind, value As String) _
            As Func(Of PcapNgReader.PacketIndex, Boolean)
            Select Case field.ToLowerInvariant()
                Case "ip.src", "src", "source"
                    Return StringCompare(op, value, Function(p) p.SrcText)
                Case "ip.dst", "dst", "dest", "destination"
                    Return StringCompare(op, value, Function(p) p.DstText)
                Case "ip.addr", "addr", "ip", "host"
                    Return EitherStringCompare(op, value,
                                               Function(p) p.SrcText,
                                               Function(p) p.DstText)
                Case "sport", "srcport", "src.port", "tcp.srcport", "udp.srcport"
                    Return PortCompare(op, value, Function(p) p.SrcPort)
                Case "dport", "dstport", "dst.port", "tcp.dstport", "udp.dstport"
                    Return PortCompare(op, value, Function(p) p.DstPort)
                Case "port", "tcp.port", "udp.port"
                    Return EitherPortCompare(op, value)
                Case "proto", "protocol"
                    Return StringCompare(op, value, Function(p) p.Protocol)
                Case "info"
                    Return StringCompare(op, value, Function(p) p.Info)
                Case "len", "length", "frame.len"
                    Return IntCompare(op, value, Function(p) p.OriginalLen)
                Case Else
                    Throw New FilterException($"Unknown field: {field}")
            End Select
        End Function

        Private Shared Function StringCompare(op As TokKind, value As String,
                                              getter As Func(Of PcapNgReader.PacketIndex, String)) _
            As Func(Of PcapNgReader.PacketIndex, Boolean)
            Dim v = value
            Select Case op
                Case TokKind.EqEq
                    Return Function(p)
                               Dim s = getter(p)
                               Return s IsNot Nothing AndAlso String.Equals(s, v, StringComparison.OrdinalIgnoreCase)
                           End Function
                Case TokKind.NeqEq
                    Return Function(p)
                               Dim s = getter(p)
                               Return s Is Nothing OrElse Not String.Equals(s, v, StringComparison.OrdinalIgnoreCase)
                           End Function
                Case TokKind.Contains
                    Return Function(p)
                               Dim s = getter(p)
                               Return s IsNot Nothing AndAlso s.IndexOf(v, StringComparison.OrdinalIgnoreCase) >= 0
                           End Function
                Case Else
                    Throw New FilterException($"Operator not valid for string fields")
            End Select
        End Function

        Private Shared Function EitherStringCompare(op As TokKind, value As String,
                                                    aGet As Func(Of PcapNgReader.PacketIndex, String),
                                                    bGet As Func(Of PcapNgReader.PacketIndex, String)) _
            As Func(Of PcapNgReader.PacketIndex, Boolean)
            Dim a = StringCompare(op, value, aGet)
            Dim b = StringCompare(op, value, bGet)
            ' For != on "either", the intuitive read is "at least one side
            ' differs".  That's the OR of two != comparisons, which matches
            ' Wireshark.  == is naturally "either side equals".
            Return Function(p) a(p) OrElse b(p)
        End Function

        Private Shared Function PortCompare(op As TokKind, value As String,
                                            getter As Func(Of PcapNgReader.PacketIndex, Integer)) _
            As Func(Of PcapNgReader.PacketIndex, Boolean)
            Dim n As Integer
            If Not Integer.TryParse(value, n) Then
                Throw New FilterException($"Port comparison needs a number, got '{value}'")
            End If
            Select Case op
                Case TokKind.EqEq : Return Function(p) getter(p) = n
                Case TokKind.NeqEq : Return Function(p) getter(p) <> n
                Case Else
                    Throw New FilterException("Port fields only support == and !=")
            End Select
        End Function

        Private Shared Function EitherPortCompare(op As TokKind, value As String) _
            As Func(Of PcapNgReader.PacketIndex, Boolean)
            Dim a = PortCompare(op, value, Function(p) p.SrcPort)
            Dim b = PortCompare(op, value, Function(p) p.DstPort)
            Return Function(p) a(p) OrElse b(p)
        End Function

        Private Shared Function IntCompare(op As TokKind, value As String,
                                           getter As Func(Of PcapNgReader.PacketIndex, Integer)) _
            As Func(Of PcapNgReader.PacketIndex, Boolean)
            Dim n As Integer
            If Not Integer.TryParse(value, n) Then
                Throw New FilterException($"Numeric comparison needs a number, got '{value}'")
            End If
            Select Case op
                Case TokKind.EqEq : Return Function(p) getter(p) = n
                Case TokKind.NeqEq : Return Function(p) getter(p) <> n
                Case Else
                    Throw New FilterException("Numeric fields only support == and !=")
            End Select
        End Function
    End Class

End Module
