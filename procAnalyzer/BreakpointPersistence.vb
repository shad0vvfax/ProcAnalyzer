Option Strict On
Option Infer On

Imports System.IO
Imports System.Security.Cryptography
Imports System.Text
Imports System.Text.Json

' ---------------------------------------------------------------------------
' BreakpointPersistence — save and restore a debugger session's breakpoint
' set keyed by target-file SHA256.
'
' Storage:  %AppData%\ProcAnalyzer\bp_persist\<sha256>.json
'
' Addresses are recorded as (moduleShortName, offset) whenever the address
' falls inside a known loaded module — that way ASLR doesn't invalidate the
' saved set between runs.  Absolute VAs are only used as a fallback for
' orphan addresses (heap, non-module memory).  On restore, each entry is
' re-resolved against the currently-loaded module map; entries whose module
' isn't present are skipped with a warning rather than blindly poked at a
' random address that happens to fall at the same VA.
' ---------------------------------------------------------------------------
Public Module BreakpointPersistence

    Public Class SavedBp
        ' "" when the address is not inside any known module; then Abs is used.
        Public Property [Module] As String = ""
        Public Property Offset As ULong           ' offset within module (when Module set)
        Public Property Abs As ULong              ' absolute VA (when Module = "")
        Public Property Label As String = ""
        Public Property Kind As String = "sw"     ' "sw" | "hw"
        ' Hardware-BP only.  Software BPs ignore these two.
        Public Property BpType As String = ""     ' "exec" | "write" | "rw"
        Public Property BpLen As Integer = 0      ' 1/2/4/8
    End Class

    Public Class SavedBpFile
        Public Property File As String = ""
        Public Property Sha256 As String = ""
        Public Property SavedUtc As String = ""
        Public Property Breakpoints As New List(Of SavedBp)()
    End Class

    Public Function StorageDir() As String
        Dim d = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                              "ProcAnalyzer", "bp_persist")
        Directory.CreateDirectory(d)
        Return d
    End Function

    Public Function StoragePathForSha256(sha256 As String) As String
        Return Path.Combine(StorageDir(), sha256 & ".json")
    End Function

    Public Function ComputeFileSha256(path As String) As String
        If String.IsNullOrEmpty(path) OrElse Not File.Exists(path) Then Return ""
        Using sha = SHA256.Create()
            Using fs = File.OpenRead(path)
                Dim hash = sha.ComputeHash(fs)
                Return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant()
            End Using
        End Using
    End Function

    Public Sub Save(outPath As String, snap As SavedBpFile)
        Dim opts As New JsonSerializerOptions() With {.WriteIndented = True}
        File.WriteAllText(outPath, JsonSerializer.Serialize(snap, opts), Encoding.UTF8)
    End Sub

    Public Function Load(inPath As String) As SavedBpFile
        If Not File.Exists(inPath) Then Return Nothing
        Dim json = File.ReadAllText(inPath, Encoding.UTF8)
        Return JsonSerializer.Deserialize(Of SavedBpFile)(json)
    End Function

End Module
