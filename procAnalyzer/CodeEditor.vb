Option Strict Off
Option Infer On

Imports System.Drawing
Imports ScintillaNET

' Shared factory that returns a preconfigured ScintillaNET.Scintilla control
' set up as a read-only C-family code viewer.  DecompilerForm and
' NativeDecompilerForm both consume it so their code panes look and behave
' identically.
'
' Why a factory rather than a subclass:
'   * ScintillaNET's setup is all method calls on a Control instance —
'     there's no clean base-class hook, and inheritance would drag the
'     WinForms designer into every consumer with no upside.
'   * Both call sites just want "make me one" and then dock it into an
'     existing container.
'
' Keeping the styling minimal on purpose — a Notepad++-ish light theme
' that matches the previous white/black TextBox look but adds keyword
' color, folding, line numbers, and (crucially) the ability to display
' many-MB text without freezing the UI.
Public Module CodeEditor

    ' Standard C keywords plus the handful of MS-specific tokens that
    ' show up in real Windows code so preprocessor-hardened headers
    ' colour cleanly.
    Private Const CKeywords As String =
        "if else while for do switch case default break continue return goto " &
        "sizeof typedef struct union enum extern static const volatile register " &
        "inline restrict auto " &
        "__asm __inline __stdcall __cdecl __fastcall __vectorcall __forceinline"

    ' Type names — everything the C standard defines, plus the width-
    ' explicit set both Reko emits (word32, uint64, ...) and Windows
    ' headers use (BYTE, DWORD, HANDLE, ...).  These land in the Word2
    ' keyword set so we can colour them distinct from control-flow words.
    Private Const CTypes As String =
        "void bool char short int long float double signed unsigned wchar_t " &
        "size_t ssize_t ptrdiff_t intptr_t uintptr_t " &
        "int8 int16 int32 int64 uint8 uint16 uint32 uint64 " &
        "word8 word16 word32 word64 " &
        "__int8 __int16 __int32 __int64 " &
        "BYTE WORD DWORD QWORD UCHAR USHORT ULONG ULONGLONG LONGLONG " &
        "BOOL LONG SHORT INT UINT LPVOID PVOID LPCSTR LPCWSTR LPSTR LPWSTR " &
        "HANDLE HWND HINSTANCE HMODULE HKEY HDC HGDIOBJ HBITMAP HICON HCURSOR " &
        "NTSTATUS HRESULT " &
        "NULL TRUE FALSE"

    ' Optional flags:
    '   editable  — if True, the control is writable (default is
    '               read-only for the decompiler viewer path).
    '   darkTheme — if True, use a dark palette (matches the snippet
    '               editor's original TextBox look on SnippetCallForm).
    Public Function Create(Optional editable As Boolean = False,
                           Optional darkTheme As Boolean = False) As Scintilla
        Dim s As New Scintilla() With {
            .Dock = DockStyle.Fill,
            .ReadOnly = Not editable,
            .WrapMode = WrapMode.None,
            .BorderStyle = BorderStyle.None
        }

        ' Base font for every style — StyleClearAll copies Default's
        ' font/size to every other style so we only set it once.  Anything
        ' we tweak per-style below (colour, bold) applies on top.
        s.StyleResetDefault()
        s.Styles(Style.Default).Font = "Consolas"
        s.Styles(Style.Default).Size = 10
        If darkTheme Then
            s.Styles(Style.Default).ForeColor = Color.FromArgb(220, 220, 220)
            s.Styles(Style.Default).BackColor = Color.FromArgb(20, 20, 20)
        End If
        s.StyleClearAll()

        ' Scintilla 5 dropped the numeric Lexer enum setter in favour
        ' of the string-keyed Lexilla name.  "cpp" is the C/C++ lexer.
        s.LexerName = "cpp"

        If darkTheme Then
            ' Dark palette — VS Code "Dark+"-ish, tuned against the
            ' #141414 default background above.
            s.Styles(Style.Cpp.Default).ForeColor = Color.FromArgb(220, 220, 220)
            s.Styles(Style.Cpp.Comment).ForeColor = Color.FromArgb(106, 153, 85)
            s.Styles(Style.Cpp.CommentLine).ForeColor = Color.FromArgb(106, 153, 85)
            s.Styles(Style.Cpp.CommentDoc).ForeColor = Color.FromArgb(106, 153, 85)
            s.Styles(Style.Cpp.CommentLineDoc).ForeColor = Color.FromArgb(106, 153, 85)
            s.Styles(Style.Cpp.Number).ForeColor = Color.FromArgb(181, 206, 168)
            s.Styles(Style.Cpp.Word).ForeColor = Color.FromArgb(86, 156, 214)
            s.Styles(Style.Cpp.Word).Bold = True
            s.Styles(Style.Cpp.Word2).ForeColor = Color.FromArgb(78, 201, 176)
            s.Styles(Style.Cpp.String).ForeColor = Color.FromArgb(206, 145, 120)
            s.Styles(Style.Cpp.Character).ForeColor = Color.FromArgb(206, 145, 120)
            s.Styles(Style.Cpp.StringEol).ForeColor = Color.FromArgb(206, 145, 120)
            s.Styles(Style.Cpp.Preprocessor).ForeColor = Color.FromArgb(155, 155, 155)
            s.Styles(Style.Cpp.Operator).ForeColor = Color.FromArgb(212, 212, 212)
            s.Styles(Style.Cpp.Identifier).ForeColor = Color.FromArgb(220, 220, 220)
        Else
            ' Colour palette — mild "Visual Studio-y" light theme.
            s.Styles(Style.Cpp.Default).ForeColor = Color.Black
            s.Styles(Style.Cpp.Comment).ForeColor = Color.FromArgb(0, 128, 0)
            s.Styles(Style.Cpp.CommentLine).ForeColor = Color.FromArgb(0, 128, 0)
            s.Styles(Style.Cpp.CommentDoc).ForeColor = Color.FromArgb(0, 128, 0)
            s.Styles(Style.Cpp.CommentLineDoc).ForeColor = Color.FromArgb(0, 128, 0)
            s.Styles(Style.Cpp.Number).ForeColor = Color.FromArgb(200, 100, 0)
            s.Styles(Style.Cpp.Word).ForeColor = Color.FromArgb(0, 0, 200)
            s.Styles(Style.Cpp.Word).Bold = True
            s.Styles(Style.Cpp.Word2).ForeColor = Color.FromArgb(43, 145, 175)
            s.Styles(Style.Cpp.String).ForeColor = Color.FromArgb(163, 21, 21)
            s.Styles(Style.Cpp.Character).ForeColor = Color.FromArgb(163, 21, 21)
            s.Styles(Style.Cpp.StringEol).ForeColor = Color.FromArgb(163, 21, 21)
            s.Styles(Style.Cpp.Preprocessor).ForeColor = Color.FromArgb(128, 128, 128)
            s.Styles(Style.Cpp.Operator).ForeColor = Color.FromArgb(0, 0, 128)
            s.Styles(Style.Cpp.Identifier).ForeColor = Color.Black
        End If

        s.SetKeywords(0, CKeywords)
        s.SetKeywords(1, CTypes)

        ' ── Margins ────────────────────────────────────────────────────
        ' 0 = line numbers, 1 = symbols (bookmarks, breakpoints — unused
        ' for now but reserved so folding lives in margin 2 as everyone
        ' expects), 2 = folding markers.
        s.Margins(0).Type = MarginType.Number
        s.Margins(0).Width = 44
        s.Margins(0).Sensitive = False

        s.Margins(1).Type = MarginType.Symbol
        s.Margins(1).Width = 0

        ' Enable folding at the lexer level and hook the fold-marker
        ' margin.  Without SetProperty("fold","1") the Cpp lexer doesn't
        ' emit fold level info and the margin stays empty.
        s.SetProperty("fold", "1")
        s.SetProperty("fold.compact", "1")
        s.SetProperty("fold.preprocessor", "1")

        s.Margins(2).Type = MarginType.Symbol
        s.Margins(2).Mask = Marker.MaskFolders
        s.Margins(2).Sensitive = True
        s.Margins(2).Width = 14

        ' Standard fold marker glyphs (boxed plus/minus with T/L
        ' connectors).  Colours chosen to be visible without being loud.
        For Each idx In New Integer() {Marker.Folder, Marker.FolderOpen, Marker.FolderEnd,
                                       Marker.FolderOpenMid, Marker.FolderMidTail,
                                       Marker.FolderTail, Marker.FolderSub}
            s.Markers(idx).SetForeColor(Color.White)
            s.Markers(idx).SetBackColor(Color.FromArgb(96, 96, 96))
        Next
        s.Markers(Marker.Folder).Symbol = MarkerSymbol.BoxPlus
        s.Markers(Marker.FolderOpen).Symbol = MarkerSymbol.BoxMinus
        s.Markers(Marker.FolderEnd).Symbol = MarkerSymbol.BoxPlusConnected
        s.Markers(Marker.FolderOpenMid).Symbol = MarkerSymbol.BoxMinusConnected
        s.Markers(Marker.FolderMidTail).Symbol = MarkerSymbol.TCorner
        s.Markers(Marker.FolderTail).Symbol = MarkerSymbol.LCorner
        s.Markers(Marker.FolderSub).Symbol = MarkerSymbol.VLine

        ' Automatic fold expand on click in the fold margin — otherwise
        ' clicking a fold marker does nothing without extra event wiring.
        s.AutomaticFold = AutomaticFold.Click Or AutomaticFold.Show Or AutomaticFold.Change

        ' Indentation guides help readability of Reko's heavily-nested
        ' output and cost nothing.
        s.IndentationGuides = IndentView.LookBoth

        If darkTheme Then
            ' Line-number margin — dim glyphs on a nearly-black gutter
            ' so the strip reads as furniture, not content.
            s.Styles(Style.LineNumber).ForeColor = Color.FromArgb(140, 140, 140)
            s.Styles(Style.LineNumber).BackColor = Color.FromArgb(30, 30, 30)
            s.CaretForeColor = Color.FromArgb(220, 220, 220)
            s.SelectionBackColor = Color.FromArgb(60, 60, 90)
        Else
            ' Selection colours picked to match the WinForms default so the
            ' visual jump from TextBox → Scintilla isn't jarring.
            s.SelectionBackColor = SystemColors.Highlight
            s.SelectionTextColor = SystemColors.HighlightText
        End If

        Return s
    End Function

    ' Convenience for consumers that want to blit text into a Scintilla
    ' control the way they used to blit into a TextBox — resets the
    ' scroll position and clears the selection, both of which stick
    ' around otherwise and confuse a "loaded a new type" feel.
    Public Sub SetText(s As Scintilla, text As String)
        If s Is Nothing Then Return
        Dim wasReadOnly = s.ReadOnly
        s.ReadOnly = False
        Try
            s.Text = If(text, "")
        Finally
            s.ReadOnly = wasReadOnly
        End Try
        s.EmptyUndoBuffer()
        s.GotoPosition(0)
    End Sub

    ' Factory for an append-only "log pane" Scintilla — no lexer, no
    ' folding, just a fast monospace surface with line numbers.  Consumers
    ' that were driving multi-MB text through TextBox.AppendText (main
    ' app log, debugger event log, capture streams) get virtualized
    ' rendering here without giving up the AppendText call shape.
    '
    ' darkTheme flips the palette for the debugger-style dark surfaces
    ' (TxtLog on DebuggerForm) so the switch is visually transparent.
    Public Function CreateLogView(Optional darkTheme As Boolean = False) As Scintilla
        Dim s As New Scintilla() With {
            .Dock = DockStyle.Fill,
            .ReadOnly = True,
            .WrapMode = WrapMode.None,
            .BorderStyle = BorderStyle.None
        }

        Dim fg = If(darkTheme, Color.FromArgb(220, 220, 220), Color.Black)
        Dim bg = If(darkTheme, Color.FromArgb(20, 20, 20), Color.White)
        Dim marginFg = If(darkTheme, Color.FromArgb(140, 140, 140), Color.FromArgb(90, 90, 90))
        Dim marginBg = If(darkTheme, Color.FromArgb(30, 30, 30), Color.FromArgb(240, 240, 240))

        s.StyleResetDefault()
        s.Styles(Style.Default).Font = "Consolas"
        s.Styles(Style.Default).Size = 9
        s.Styles(Style.Default).ForeColor = fg
        s.Styles(Style.Default).BackColor = bg
        s.StyleClearAll()

        ' No syntax lexer — plain text.  StyleClearAll above already
        ' propagated the default palette so line-number margin styling
        ' below is the only per-style tweak we need.
        s.LexerName = ""

        s.Styles(Style.LineNumber).ForeColor = marginFg
        s.Styles(Style.LineNumber).BackColor = marginBg

        ' 60px fits ~6 digits — plenty for logs that grow into the
        ' hundreds of thousands of lines without margin resize churn.
        s.Margins(0).Type = MarginType.Number
        s.Margins(0).Width = 60
        s.Margins(0).Sensitive = False
        s.Margins(1).Width = 0
        s.Margins(2).Width = 0

        If darkTheme Then
            s.CaretForeColor = fg
            s.SelectionBackColor = Color.FromArgb(60, 60, 90)
        Else
            s.SelectionBackColor = SystemColors.Highlight
            s.SelectionTextColor = SystemColors.HighlightText
        End If

        Return s
    End Function

    ' Append text to a log-view Scintilla and scroll to the tail — the
    ' AppendText equivalent for callers that used to talk to TextBox.
    ' Caller supplies its own line terminator (matching existing
    ' TextBox.AppendText(msg & vbCrLf) call sites).
    Public Sub AppendLog(s As Scintilla, text As String)
        If s Is Nothing OrElse String.IsNullOrEmpty(text) Then Return
        Dim wasReadOnly = s.ReadOnly
        s.ReadOnly = False
        Try
            s.AppendText(text)
        Finally
            s.ReadOnly = wasReadOnly
        End Try
        s.GotoPosition(s.TextLength)
    End Sub

    ' Empty a log-view Scintilla — the equivalent of TextBox.Clear() when
    ' the control is running with ReadOnly = True (which our log views
    ' are).  Toggling ReadOnly is required; SCI_CLEARALL is rejected on
    ' a read-only document otherwise.
    Public Sub ClearLog(s As Scintilla)
        If s Is Nothing Then Return
        Dim wasReadOnly = s.ReadOnly
        s.ReadOnly = False
        Try
            s.ClearAll()
        Finally
            s.ReadOnly = wasReadOnly
        End Try
        s.EmptyUndoBuffer()
    End Sub

    ' Case-insensitive wrap-around substring search.  Returns True on
    ' hit and leaves the match selected (and scrolled to) in the
    ' control; returns False on miss and leaves the caret alone.
    Public Function FindNext(s As Scintilla, needle As String, forward As Boolean) As Boolean
        If s Is Nothing OrElse String.IsNullOrEmpty(needle) OrElse s.TextLength = 0 Then Return False

        s.SearchFlags = SearchFlags.None
        Dim total = s.TextLength

        Dim startPos As Integer, endPos As Integer
        If forward Then
            startPos = s.SelectionEnd
            endPos = total
        Else
            startPos = s.SelectionStart
            endPos = 0
        End If

        s.TargetStart = startPos
        s.TargetEnd = endPos
        Dim idx = s.SearchInTarget(needle)
        If idx < 0 Then
            ' Wrap around — try the other half.
            If forward Then
                s.TargetStart = 0
                s.TargetEnd = total
            Else
                s.TargetStart = total
                s.TargetEnd = 0
            End If
            idx = s.SearchInTarget(needle)
            If idx < 0 Then Return False
        End If

        s.SetSelection(s.TargetStart, s.TargetEnd)
        s.ScrollCaret()
        Return True
    End Function

End Module
