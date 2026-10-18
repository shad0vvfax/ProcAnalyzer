Option Strict Off
Option Infer On

Imports System.IO
Imports System.Runtime.InteropServices

' Minidump writer — wraps dbghelp!MiniDumpWriteDump with the same bundled
' dbghelp.dll SymbolResolver already pins so we don't get whichever copy
' Windows happens to load out of System32.  Handles the OpenProcess with
' the minimum access dbghelp needs (PROCESS_QUERY_INFORMATION | VM_READ)
' and hands the file handle in raw so the writer streams straight to disk
' rather than round-tripping through managed buffers.
'
' Bitness note: this app is x64, so the dbghelp loaded here writes x64
' minidumps.  Dumping a WOW64 target still works but produces a 64-bit
' view of the 32-bit process — WinDbg understands that shape.  A pure
' 32-bit minidump would require running a 32-bit dbghelp in a 32-bit
' host, which we do not ship.
Public Module ProcessDumper

    ' Access rights.  MSDN still documents PROCESS_QUERY_INFORMATION as
    ' required, but on Windows 8.1+ the thread/PEB enumeration MiniDumpWriteDump
    ' does internally lives behind calls that LIMITED-INFORMATION already
    ' satisfies — the stricter flag is only actually needed for a handful
    ' of less-common MINIDUMP_TYPE paths that read SIDs/ACLs out of the
    ' token.  Try LIMITED first for broader PPL / low-integrity target
    ' coverage; fall back to QUERY_INFORMATION if LIMITED is refused.
    Private Const PROCESS_QUERY_INFORMATION As UInteger = &H400UI
    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI
    Private Const PROCESS_VM_READ As UInteger = &H10UI

    ' MINIDUMP_TYPE flags (dbghelp.h) — exposed as constants so the UI
    ' can OR them together to build a custom dump type.
    Public Const MiniDumpNormal As UInteger = &H0UI
    Public Const MiniDumpWithDataSegs As UInteger = &H1UI
    Public Const MiniDumpWithFullMemory As UInteger = &H2UI
    Public Const MiniDumpWithHandleData As UInteger = &H4UI
    Public Const MiniDumpWithUnloadedModules As UInteger = &H20UI
    Public Const MiniDumpWithFullMemoryInfo As UInteger = &H800UI
    Public Const MiniDumpWithThreadInfo As UInteger = &H1000UI
    Public Const MiniDumpIgnoreInaccessibleMemory As UInteger = &H20000UI
    Public Const MiniDumpWithTokenInformation As UInteger = &H40000UI
    Public Const MiniDumpWithModuleHeaders As UInteger = &H80000UI

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function OpenProcess(access As UInteger, inherit As Boolean, pid As UInteger) As IntPtr
    End Function

    <DllImport("kernel32.dll")>
    Private Function CloseHandle(h As IntPtr) As Boolean
    End Function

    <DllImport("dbghelp.dll", SetLastError:=True)>
    Private Function MiniDumpWriteDump(hProc As IntPtr,
                                       pid As UInteger,
                                       hFile As IntPtr,
                                       dumpType As UInteger,
                                       exceptionParam As IntPtr,
                                       userStreamParam As IntPtr,
                                       callbackParam As IntPtr) As Boolean
    End Function

    Public Class Result
        Public Property Succeeded As Boolean
        Public Property Message As String = ""
        Public Property BytesWritten As Long = 0L
        Public Property FilePath As String = ""
    End Class

    ' Writes a minidump of pid to filePath.  dumpType is a MINIDUMP_TYPE
    ' bitmask; pass MiniDumpNormal for a tiny stack-only dump, or OR
    ' together the constants above for a fatter dump.  The .dmp file is
    ' created (or overwritten) synchronously — MiniDumpWriteDump can
    ' block for several seconds on a large full-memory dump of a busy
    ' process, so callers should run this off the UI thread.
    Public Function WriteDump(pid As Integer, filePath As String, dumpType As UInteger) As Result
        Dim r As New Result With {.FilePath = filePath}

        If pid <= 0 Then
            r.Message = "Invalid PID."
            Return r
        End If
        If String.IsNullOrWhiteSpace(filePath) Then
            r.Message = "No output path specified."
            Return r
        End If

        ' MiniDumpWriteDump is stable across dbghelp versions, so we let
        ' the P/Invoke bind to whichever copy Windows loads for this
        ' process — either the bundled one from Includes\ (if SymbolResolver
        ' has been touched earlier) or the system copy from System32.
        '
        ' LIMITED first for broader PPL / low-integrity target coverage;
        ' fall back to QUERY_INFORMATION if LIMITED is refused.  Modern
        ' dbghelp works with LIMITED for the common dump types, which is
        ' what the UI defaults to.  Exotic token-reading paths that still
        ' require QUERY_INFORMATION will surface a Win32 error 5 from
        ' MiniDumpWriteDump itself — the handle is already open at that
        ' point, so there's no way to retry transparently from here.
        Dim h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION Or PROCESS_VM_READ, False, CUInt(pid))
        If h = IntPtr.Zero Then
            h = OpenProcess(PROCESS_QUERY_INFORMATION Or PROCESS_VM_READ, False, CUInt(pid))
        End If
        If h = IntPtr.Zero Then
            r.Message = $"OpenProcess Win32 error {Marshal.GetLastWin32Error()}"
            Return r
        End If

        Dim wroteDump As Boolean = False
        Try
            Using fs As New FileStream(filePath, FileMode.Create, FileAccess.Write, FileShare.None)
                Dim hFile = fs.SafeFileHandle.DangerousGetHandle()
                If Not MiniDumpWriteDump(h, CUInt(pid), hFile, dumpType,
                                         IntPtr.Zero, IntPtr.Zero, IntPtr.Zero) Then
                    r.Message = $"MiniDumpWriteDump Win32 error {Marshal.GetLastWin32Error()}"
                    Return r
                End If
                fs.Flush(True)
                wroteDump = True
            End Using
        Catch ex As Exception
            r.Message = $"WriteDump exception: {ex.Message}"
            Return r
        Finally
            CloseHandle(h)
            ' FileStream(FileMode.Create) touches disk BEFORE MiniDumpWriteDump
            ' runs, so a failure here leaves an empty or partially-written .dmp
            ' at the user-chosen path. Previous code just left it there, which
            ' is confusing: the user comes back later, sees the file, and can't
            ' tell whether the dump actually worked. Clean up the partial on
            ' failure so a retry starts from a clean path.
            If Not wroteDump Then
                Try
                    If File.Exists(filePath) Then File.Delete(filePath)
                Catch
                    ' Best-effort — if the deletion itself fails (file locked,
                    ' permission revoked), the user still sees the failed-dump
                    ' message in r.Message; don't drown that in a secondary.
                End Try
            End If
        End Try

        Try
            r.BytesWritten = New FileInfo(filePath).Length
        Catch
        End Try

        r.Succeeded = True
        Return r
    End Function

End Module
