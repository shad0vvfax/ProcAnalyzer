Option Strict On
Option Infer On

Imports System.IO
Imports System.Linq
Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Threading.Tasks

' System-wide named pipe server enumeration.
'
' Walks "\\.\pipe\" (the Win32 alias for the NamedPipe device directory) via
' System.IO.Directory, then queries each pipe for owner PID and instance
' stats using GetNamedPipeServerProcessId / GetNamedPipeInfo /
' GetNamedPipeHandleState.  Opens each pipe with FILE_READ_ATTRIBUTES only —
' same access Process Hacker uses — which does not disturb a listening
' server the way opening the pipe with GENERIC_READ would.
'
' Per-process pipe/ALPC listing lives in ShowProcHandles already (pipe
' handles come back as ObjectType="File" with "\Device\NamedPipe\..." names,
' ALPC as ObjectType="ALPC Port"), so there is no per-process entry point
' here.
Public Module PipeAlpcEnumerator

    ' ─────────────────────────────────────────────────────────────────────
    ' P/Invoke
    ' ─────────────────────────────────────────────────────────────────────
    Private Const FILE_READ_ATTRIBUTES As UInteger = &H80UI
    Private Const OPEN_EXISTING As UInteger = 3UI
    Private Const FILE_ATTRIBUTE_NORMAL As UInteger = &H80UI
    ' IntPtr isn't a compile-time constant type in VB, so this must be ReadOnly.
    Private ReadOnly INVALID_HANDLE_VALUE As IntPtr = New IntPtr(-1)
    Private Const ERROR_SUCCESS As Integer = 0

    <DllImport("kernel32.dll", SetLastError:=True, CharSet:=CharSet.Unicode)>
    Private Function CreateFileW(lpFileName As String,
                                 dwDesiredAccess As UInteger,
                                 dwShareMode As UInteger,
                                 lpSecurityAttributes As IntPtr,
                                 dwCreationDisposition As UInteger,
                                 dwFlagsAndAttributes As UInteger,
                                 hTemplateFile As IntPtr) As IntPtr
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function GetNamedPipeServerProcessId(hPipe As IntPtr, ByRef pid As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function GetNamedPipeInfo(hPipe As IntPtr,
                                      ByRef flags As UInteger,
                                      ByRef outBufSize As UInteger,
                                      ByRef inBufSize As UInteger,
                                      ByRef maxInstances As UInteger) As Boolean
    End Function

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function GetNamedPipeHandleStateW(hPipe As IntPtr,
                                              ByRef state As UInteger,
                                              ByRef curInstances As UInteger,
                                              ByRef maxCollectionCount As IntPtr,
                                              ByRef collectDataTimeout As IntPtr,
                                              userName As IntPtr,
                                              nMaxUserNameSize As UInteger) As Boolean
    End Function

    ' PIPE_UNLIMITED_INSTANCES sentinel used by named pipe APIs.
    Private Const PIPE_UNLIMITED_INSTANCES As UInteger = 255UI

    ' ─────────────────────────────────────────────────────────────────────
    ' Public result type
    ' ─────────────────────────────────────────────────────────────────────
    Public Class NamedPipeServerInfo
        Public Property Name As String = String.Empty        ' pipe name, without the \\.\pipe\ prefix
        Public Property OwnerPid As Integer = 0              ' 0 = unknown
        Public Property OwnerProcess As String = String.Empty
        Public Property CurrentInstances As Integer = -1     ' -1 = unknown
        Public Property MaxInstances As Integer = -1         ' -1 = unknown, 255 => "unlimited"
        Public Property InBufferSize As Integer = -1
        Public Property OutBufferSize As Integer = -1
        Public Property Note As String = String.Empty        ' e.g. "access denied" when we could not query
    End Class

    ' Directory.EnumerateFileSystemEntries("\\.\pipe\") is Microsoft's
    ' documented Win32 alias for the NamedPipe device directory — the same
    ' listing Process Hacker's "Named Pipes" tab shows.  For each pipe we
    ' open a query-only handle (FILE_READ_ATTRIBUTES) to read owner PID
    ' and buffer info; that access mode does not perform a client
    ' connect, so an idle server is not disturbed.
    Public Function EnumerateSystemNamedPipes(Optional debugAction As Action(Of String) = Nothing) As List(Of NamedPipeServerInfo)
        Dim result As New List(Of NamedPipeServerInfo)
        Const PipeRoot As String = "\\.\pipe\"

        Dim names As IEnumerable(Of String) = Nothing
        Try
            names = Directory.EnumerateFileSystemEntries(PipeRoot)
        Catch ex As Exception
            AppUtils.DebugLog($"EnumerateSystemNamedPipes: could not list pipe directory: {ex.Message}", debugAction)
            Return result
        End Try

        ' Cache PID→process name so we don't call Process.GetProcessById for
        ' every pipe (thousands of them on a busy machine).
        Dim pidNameCache As New Dictionary(Of Integer, String)

        For Each fullName In names
            Dim shortName As String = fullName
            Dim lastBackslash As Integer = fullName.LastIndexOf("\"c)
            If lastBackslash >= 0 AndAlso lastBackslash < fullName.Length - 1 Then
                shortName = fullName.Substring(lastBackslash + 1)
            End If

            Dim info As New NamedPipeServerInfo With {.Name = shortName}

            Dim hPipe As IntPtr = CreateFileW(fullName,
                                              FILE_READ_ATTRIBUTES,
                                              0UI, IntPtr.Zero,
                                              OPEN_EXISTING,
                                              FILE_ATTRIBUTE_NORMAL,
                                              IntPtr.Zero)
            If hPipe = INVALID_HANDLE_VALUE Then
                info.Note = $"open failed (err {Marshal.GetLastWin32Error()})"
                result.Add(info)
                Continue For
            End If

            Try
                Dim pid As UInteger = 0
                If GetNamedPipeServerProcessId(hPipe, pid) Then
                    info.OwnerPid = CInt(pid)
                    Dim procName As String = Nothing
                    If Not pidNameCache.TryGetValue(info.OwnerPid, procName) Then
                        Try
                            Using p = Process.GetProcessById(info.OwnerPid)
                                procName = p.ProcessName
                            End Using
                        Catch
                            procName = "(unknown)"
                        End Try
                        pidNameCache(info.OwnerPid) = procName
                    End If
                    info.OwnerProcess = procName
                End If

                Dim flags As UInteger, outBufSz As UInteger, inBufSz As UInteger, maxInst As UInteger
                If GetNamedPipeInfo(hPipe, flags, outBufSz, inBufSz, maxInst) Then
                    info.MaxInstances = CInt(maxInst)
                    info.InBufferSize = CInt(inBufSz)
                    info.OutBufferSize = CInt(outBufSz)
                End If

                Dim state As UInteger, curInst As UInteger
                Dim dummy1 As IntPtr, dummy2 As IntPtr
                If GetNamedPipeHandleStateW(hPipe, state, curInst,
                                            dummy1, dummy2,
                                            IntPtr.Zero, 0UI) Then
                    info.CurrentInstances = CInt(curInst)
                End If
            Finally
                CloseHandle(hPipe)
            End Try

            result.Add(info)
        Next

        Return result
    End Function

    ' Convenience: "unlimited" as a nicer display than 255.
    Public Function FormatMaxInstances(v As Integer) As String
        If v < 0 Then Return "?"
        If CUInt(v) = PIPE_UNLIMITED_INSTANCES Then Return "unlimited"
        Return v.ToString()
    End Function

End Module
