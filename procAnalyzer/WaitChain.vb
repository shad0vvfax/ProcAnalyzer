Option Strict On
Option Infer On

Imports System.ComponentModel
Imports System.Runtime.InteropServices

' Wait Chain Traversal (WCT) — the "why is this thread hung?" API.
'
' Given a TID, WCT walks the graph of "thread T is blocked on object O,
' which is owned by thread U, which is blocked on object P, which is
' owned by …" and returns each hop.  Detects cycles (deadlocks).
'
' Docs: https://learn.microsoft.com/windows/win32/debug/wait-chain-traversal
' Header: wct.h, implementation lives in advapi32.dll.
'
' Requires SeDebugPrivilege to walk into other processes (already enabled
' at MainAppForm.Load).  Cross-COM and cross-critical-section walks need
' WCT_OUT_OF_PROC_COM_FLAG / WCT_OUT_OF_PROC_CS_FLAG respectively — we
' pass all three so we see the full picture.
Public Module WaitChain

    ' ─────────────────────────────────────────────────────────────────────
    ' P/Invoke — advapi32 WCT
    ' ─────────────────────────────────────────────────────────────────────
    Private Const WCT_MAX_NODE_COUNT As Integer = 16
    Private Const WCT_OBJNAME_LENGTH As Integer = 128
    Private Const WCT_OUT_OF_PROC_FLAG As UInteger = &H1UI
    Private Const WCT_OUT_OF_PROC_COM_FLAG As UInteger = &H2UI
    Private Const WCT_OUT_OF_PROC_CS_FLAG As UInteger = &H4UI
    Private Const WCT_ALL_FLAGS As UInteger =
        WCT_OUT_OF_PROC_FLAG Or WCT_OUT_OF_PROC_COM_FLAG Or WCT_OUT_OF_PROC_CS_FLAG

    Public Enum WctObjectType As Integer
        CriticalSection = 1
        SendMessage = 2
        Mutex = 3
        Alpc = 4
        Com = 5
        ThreadWait = 6
        ProcessWait = 7
        Thread = 8
        ComActivation = 9
        Unknown = 10
        SocketIo = 11
        SmbIo = 12
    End Enum

    Public Enum WctObjectStatus As Integer
        NoAccess = 1
        Running = 2
        Blocked = 3
        PidOnly = 4
        PidOnlyRpcss = 5
        Owned = 6
        NotOwned = 7
        Abandoned = 8
        Unknown_ = 9
        [Error] = 10
    End Enum

    ' The native struct is a discriminated union.  The LockObject variant is
    ' the largest (WCHAR[128] + 8 + 4 = 268 bytes payload); the ThreadObject
    ' variant is tiny.  We declare the struct at the full size and interpret
    ' the trailing bytes as either variant based on ObjectType at read time.
    <StructLayout(LayoutKind.Sequential, CharSet:=CharSet.Unicode)>
    Private Structure WAITCHAIN_NODE_INFO
        Public ObjectType As Integer
        Public ObjectStatus As Integer
        ' Union payload (272 bytes).  Interpretation:
        '   Thread node  (ObjectType = Thread): ProcessId, ThreadId, WaitTime, ContextSwitches — 16 bytes, rest unused.
        '   Lock node    (all other types):     WCHAR ObjectName[128] (256 bytes), Int64 Timeout, Int32 Alertable.
        <MarshalAs(UnmanagedType.ByValArray, SizeConst:=272)>
        Public Payload As Byte()
    End Structure

    <DllImport("advapi32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function OpenThreadWaitChainSession(flags As UInteger, callback As IntPtr) As IntPtr
    End Function

    <DllImport("advapi32.dll", CharSet:=CharSet.Unicode, SetLastError:=True)>
    Private Function GetThreadWaitChain(waitChainSession As IntPtr,
                                        context As IntPtr,
                                        flags As UInteger,
                                        threadId As UInteger,
                                        ByRef nodeCount As Integer,
                                        <Out> nodeInfoArray As WAITCHAIN_NODE_INFO(),
                                        ByRef isCycle As Integer) As Boolean
    End Function

    <DllImport("advapi32.dll", SetLastError:=True)>
    Private Sub CloseThreadWaitChainSession(waitChainSession As IntPtr)
    End Sub

    ' ─────────────────────────────────────────────────────────────────────
    ' Public result types
    ' ─────────────────────────────────────────────────────────────────────
    Public Class WaitChainNode
        Public Property Index As Integer
        Public Property ObjectType As WctObjectType
        Public Property Status As WctObjectStatus
        ' Thread nodes populate these:
        Public Property Pid As Integer
        Public Property Tid As Integer
        Public Property WaitTimeMs As Integer      ' 0 when unknown
        Public Property ContextSwitches As Integer
        ' Lock nodes populate this:
        Public Property ObjectName As String = String.Empty
        Public Property TimeoutTicks As Long       ' native LARGE_INTEGER; 0 = infinite
        Public Property Alertable As Boolean

        Public ReadOnly Property IsThreadNode As Boolean
            Get
                Return ObjectType = WctObjectType.Thread OrElse
                       ObjectType = WctObjectType.ThreadWait OrElse
                       ObjectType = WctObjectType.ProcessWait
            End Get
        End Property
    End Class

    Public Class WaitChainResult
        Public Property Nodes As New List(Of WaitChainNode)
        Public Property IsDeadlock As Boolean       ' true = WCT detected a cycle
        Public Property Truncated As Boolean        ' true = hit WCT_MAX_NODE_COUNT
        Public Property ErrorMessage As String = String.Empty
    End Class

    ' ─────────────────────────────────────────────────────────────────────
    ' Public entry point
    ' ─────────────────────────────────────────────────────────────────────
    Public Function AnalyzeThread(tid As UInteger,
                                  Optional debugAction As Action(Of String) = Nothing) As WaitChainResult
        Dim result As New WaitChainResult()

        Dim session = OpenThreadWaitChainSession(0UI, IntPtr.Zero)   ' 0 = synchronous
        If session = IntPtr.Zero Then
            Dim err = Marshal.GetLastWin32Error()
            result.ErrorMessage = $"OpenThreadWaitChainSession failed (err {err}: {New Win32Exception(err).Message})"
            AppUtils.DebugLog("WaitChain", result.ErrorMessage, debugAction)
            Return result
        End If

        Try
            Dim nodes(WCT_MAX_NODE_COUNT - 1) As WAITCHAIN_NODE_INFO
            Dim count As Integer = WCT_MAX_NODE_COUNT
            Dim isCycle As Integer = 0

            Dim ok = GetThreadWaitChain(session, IntPtr.Zero, WCT_ALL_FLAGS,
                                        tid, count, nodes, isCycle)
            If Not ok Then
                Dim err = Marshal.GetLastWin32Error()
                result.ErrorMessage = $"GetThreadWaitChain failed (err {err}: {New Win32Exception(err).Message})"
                AppUtils.DebugLog("WaitChain", result.ErrorMessage, debugAction)
                Return result
            End If

            result.IsDeadlock = (isCycle <> 0)
            result.Truncated = (count = WCT_MAX_NODE_COUNT)

            For i As Integer = 0 To count - 1
                result.Nodes.Add(DecodeNode(nodes(i), i))
            Next
        Finally
            CloseThreadWaitChainSession(session)
        End Try

        Return result
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Union payload decode — thread nodes vs lock nodes
    ' ─────────────────────────────────────────────────────────────────────
    Private Function DecodeNode(raw As WAITCHAIN_NODE_INFO, index As Integer) As WaitChainNode
        Dim n As New WaitChainNode With {
            .Index = index,
            .ObjectType = CType(raw.ObjectType, WctObjectType),
            .Status = CType(raw.ObjectStatus, WctObjectStatus)
        }

        Dim payload = raw.Payload
        If payload Is Nothing OrElse payload.Length < 16 Then Return n

        If n.IsThreadNode Then
            ' ThreadObject layout: DWORD ProcessId, DWORD ThreadId, DWORD WaitTime, DWORD ContextSwitches.
            n.Pid = BitConverter.ToInt32(payload, 0)
            n.Tid = BitConverter.ToInt32(payload, 4)
            n.WaitTimeMs = BitConverter.ToInt32(payload, 8)
            n.ContextSwitches = BitConverter.ToInt32(payload, 12)
        Else
            ' LockObject layout: WCHAR ObjectName[128] (256 bytes), Int64 Timeout, Int32 Alertable.
            n.ObjectName = ReadInlineWide(payload, 0, WCT_OBJNAME_LENGTH)
            If payload.Length >= 256 + 8 Then n.TimeoutTicks = BitConverter.ToInt64(payload, 256)
            If payload.Length >= 256 + 8 + 4 Then n.Alertable = (BitConverter.ToInt32(payload, 264) <> 0)
        End If

        Return n
    End Function

    Private Function ReadInlineWide(bytes As Byte(), offset As Integer, maxChars As Integer) As String
        ' Walk to first NUL wchar, then decode.
        Dim byteLen As Integer = Math.Min(maxChars * 2, bytes.Length - offset)
        Dim endIdx As Integer = byteLen
        Dim i As Integer = 0
        While i < byteLen - 1
            If bytes(offset + i) = 0 AndAlso bytes(offset + i + 1) = 0 Then
                endIdx = i
                Exit While
            End If
            i += 2
        End While
        If endIdx = 0 Then Return String.Empty
        Return Text.Encoding.Unicode.GetString(bytes, offset, endIdx)
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Display helpers
    ' ─────────────────────────────────────────────────────────────────────
    Public Function ObjectTypeName(t As WctObjectType) As String
        Select Case t
            Case WctObjectType.CriticalSection : Return "CriticalSection"
            Case WctObjectType.SendMessage : Return "SendMessage"
            Case WctObjectType.Mutex : Return "Mutex"
            Case WctObjectType.Alpc : Return "ALPC"
            Case WctObjectType.Com : Return "COM"
            Case WctObjectType.ThreadWait : Return "ThreadWait"
            Case WctObjectType.ProcessWait : Return "ProcessWait"
            Case WctObjectType.Thread : Return "Thread"
            Case WctObjectType.ComActivation : Return "COM Activation"
            Case WctObjectType.SocketIo : Return "Socket I/O"
            Case WctObjectType.SmbIo : Return "SMB I/O"
            Case Else : Return "Unknown"
        End Select
    End Function

    Public Function StatusName(s As WctObjectStatus) As String
        Select Case s
            Case WctObjectStatus.NoAccess : Return "NoAccess"
            Case WctObjectStatus.Running : Return "Running"
            Case WctObjectStatus.Blocked : Return "Blocked"
            Case WctObjectStatus.PidOnly : Return "PidOnly"
            Case WctObjectStatus.PidOnlyRpcss : Return "PidOnly (RPCSS)"
            Case WctObjectStatus.Owned : Return "Owned"
            Case WctObjectStatus.NotOwned : Return "NotOwned"
            Case WctObjectStatus.Abandoned : Return "Abandoned"
            Case WctObjectStatus.Error : Return "Error"
            Case Else : Return "Unknown"
        End Select
    End Function

End Module
