Option Strict On
Option Infer On

Imports System.Runtime.InteropServices

' Phase-1 RPC introspection: a thin wrapper around the documented rpcrt4
' management APIs — RpcMgmtEpEltInq{Begin|Next|Done}, RpcMgmtInqIfIds,
' RpcMgmtInqServerPrincName, RpcMgmtInqStats.  Enumerates entries in the
' local endpoint mapper (rpcss, ncalrpc:[epmapper] / ncacn_ip_tcp:0.0.0.0[135])
' and lets the caller bind to any listener to ask what interfaces it exposes.
' No PDB symbols and no ReadProcessMemory into rpcrt4 internals — that is
' phase 2 and will live in a sibling module.
'
' All API surfaces are the wide-char (W) variants for clean Unicode handling;
' every RPC-allocated output string is freed via RpcStringFreeW and every
' binding via RpcBindingFree so callers don't have to.
Public Module RpcEnumerator

    ' ─────────────────────────────────────────────────────────────────────
    ' RPC status codes and small enums
    ' ─────────────────────────────────────────────────────────────────────
    Public Const RPC_S_OK As Integer = 0
    Public Const RPC_S_NO_MORE_ELEMENTS As Integer = 1772   ' &H6EC
    Public Const EPT_S_NOT_REGISTERED As Integer = 1753   ' &H6D9
    Public Const EPT_S_CANT_PERFORM_OP As Integer = 1752   ' &H6D8

    ' RpcMgmtEpEltInqBegin — inquiry types.
    Private Const RPC_C_EP_ALL_ELTS As UInteger = 0UI

    ' Version option for filtered enumeration (unused when IfId is NULL, but
    ' the parameter is required and must be a valid enum value).
    Private Const RPC_C_VERS_ALL As UInteger = 1UI

    ' Authentication services accepted by RpcMgmtInqServerPrincNameW.  Callers
    ' generally probe with GSS_NEGOTIATE, WINNT, and KERBEROS; NONE returns
    ' the (usually empty) unauthenticated princ name.  Exposed publicly so
    ' UI code can offer them without redefining the constants.
    Public Const RPC_C_AUTHN_NONE As UInteger = 0UI
    Public Const RPC_C_AUTHN_WINNT As UInteger = 10UI
    Public Const RPC_C_AUTHN_GSS_NEGOTIATE As UInteger = 9UI
    Public Const RPC_C_AUTHN_GSS_KERBEROS As UInteger = 16UI
    Public Const RPC_C_AUTHN_GSS_SCHANNEL As UInteger = 14UI

    ' ─────────────────────────────────────────────────────────────────────
    ' Native structs
    ' ─────────────────────────────────────────────────────────────────────

    ' RPC_IF_ID: 16-byte UUID + 2 unsigned shorts.  Default sequential layout
    ' with 4-byte pack matches the C struct (20 bytes total, no trailing pad
    ' because the largest member — the GUID — is aligned to 4).
    <StructLayout(LayoutKind.Sequential, Pack:=4)>
    Private Structure RPC_IF_ID
        Public Uuid As Guid
        Public VersMajor As UShort
        Public VersMinor As UShort
    End Structure

    ' ─────────────────────────────────────────────────────────────────────
    ' P/Invoke — endpoint-mapper inquiry
    ' ─────────────────────────────────────────────────────────────────────

    ' EpBinding=NULL → local host (ncalrpc:[epmapper]).  IfId / ObjectUuid
    ' both NULL with InquiryType=ALL_ELTS returns every registered entry.
    ' ExactSpelling:=True on every non-string function so the marshaller
    ' resolves to the exact export we named rather than probing for an "A"
    ' suffix first (rpcrt4 ships both variants for many of these).
    <DllImport("rpcrt4.dll", ExactSpelling:=True)>
    Private Function RpcMgmtEpEltInqBegin(EpBinding As IntPtr,
                                          InquiryType As UInteger,
                                          IfId As IntPtr,
                                          VersOption As UInteger,
                                          ObjectUuid As IntPtr,
                                          ByRef InquiryContext As IntPtr) As Integer
    End Function

    <DllImport("rpcrt4.dll", CharSet:=CharSet.Unicode, ExactSpelling:=True)>
    Private Function RpcMgmtEpEltInqNextW(InquiryContext As IntPtr,
                                          ByRef IfId As RPC_IF_ID,
                                          ByRef Binding As IntPtr,
                                          ByRef ObjectUuid As Guid,
                                          ByRef Annotation As IntPtr) As Integer
    End Function

    <DllImport("rpcrt4.dll", ExactSpelling:=True)>
    Private Function RpcMgmtEpEltInqDone(ByRef InquiryContext As IntPtr) As Integer
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' P/Invoke — binding / string binding plumbing
    ' ─────────────────────────────────────────────────────────────────────

    <DllImport("rpcrt4.dll", CharSet:=CharSet.Unicode, EntryPoint:="RpcStringBindingComposeW")>
    Private Function RpcStringBindingComposeW(<MarshalAs(UnmanagedType.LPWStr)> ObjUuid As String,
                                              <MarshalAs(UnmanagedType.LPWStr)> Protseq As String,
                                              <MarshalAs(UnmanagedType.LPWStr)> NetworkAddr As String,
                                              <MarshalAs(UnmanagedType.LPWStr)> Endpoint As String,
                                              <MarshalAs(UnmanagedType.LPWStr)> Options As String,
                                              ByRef StringBinding As IntPtr) As Integer
    End Function

    <DllImport("rpcrt4.dll", CharSet:=CharSet.Unicode, EntryPoint:="RpcBindingToStringBindingW")>
    Private Function RpcBindingToStringBindingW(Binding As IntPtr,
                                                ByRef StringBinding As IntPtr) As Integer
    End Function

    <DllImport("rpcrt4.dll", CharSet:=CharSet.Unicode, EntryPoint:="RpcStringBindingParseW")>
    Private Function RpcStringBindingParseW(StringBinding As IntPtr,
                                            ByRef ObjUuid As IntPtr,
                                            ByRef Protseq As IntPtr,
                                            ByRef NetworkAddr As IntPtr,
                                            ByRef Endpoint As IntPtr,
                                            ByRef NetworkOptions As IntPtr) As Integer
    End Function

    <DllImport("rpcrt4.dll", CharSet:=CharSet.Unicode, EntryPoint:="RpcBindingFromStringBindingW")>
    Private Function RpcBindingFromStringBindingW(<MarshalAs(UnmanagedType.LPWStr)> StringBinding As String,
                                                  ByRef Binding As IntPtr) As Integer
    End Function

    <DllImport("rpcrt4.dll", ExactSpelling:=True)>
    Private Function RpcBindingFree(ByRef Binding As IntPtr) As Integer
    End Function

    <DllImport("rpcrt4.dll", EntryPoint:="RpcStringFreeW", ExactSpelling:=True)>
    Private Function RpcStringFreeW(ByRef String_ As IntPtr) As Integer
    End Function

    ' Optional but useful: raise the RPC-level timeout on management calls so
    ' RpcMgmtInqIfIds / RpcMgmtInqServerPrincName over ncalrpc don't hang the
    ' UI when the server has crashed or is unresponsive.  RPC uses call
    ' timeout MIN(0)..MAX(9); 3 is documented as "reasonable" and matches
    ' RpcView.
    <DllImport("rpcrt4.dll", ExactSpelling:=True)>
    Private Function RpcMgmtSetComTimeout(Binding As IntPtr, Timeout As UInteger) As Integer
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' P/Invoke — per-binding management
    ' ─────────────────────────────────────────────────────────────────────

    <DllImport("rpcrt4.dll", ExactSpelling:=True)>
    Private Function RpcMgmtInqIfIds(Binding As IntPtr, ByRef IfIdVector As IntPtr) As Integer
    End Function

    <DllImport("rpcrt4.dll", ExactSpelling:=True)>
    Private Function RpcIfIdVectorFree(ByRef IfIdVector As IntPtr) As Integer
    End Function

    <DllImport("rpcrt4.dll", EntryPoint:="RpcMgmtInqServerPrincNameW", CharSet:=CharSet.Unicode, ExactSpelling:=True)>
    Private Function RpcMgmtInqServerPrincNameW(Binding As IntPtr,
                                                AuthnSvc As UInteger,
                                                ByRef ServerPrincName As IntPtr) As Integer
    End Function

    <DllImport("rpcrt4.dll", ExactSpelling:=True)>
    Private Function RpcMgmtInqStats(Binding As IntPtr, ByRef Statistics As IntPtr) As Integer
    End Function

    <DllImport("rpcrt4.dll", ExactSpelling:=True)>
    Private Function RpcMgmtStatsVectorFree(ByRef Statistics As IntPtr) As Integer
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Public model
    ' ─────────────────────────────────────────────────────────────────────

    ' One registered entry in the endpoint mapper.  StringBinding is the
    ' canonical rpcrt4 form (ObjUuid@Protseq:NetworkAddr[Endpoint]) and the
    ' parsed pieces beside it are supplied so the grid can sort/filter on
    ' individual columns without re-parsing.
    Public Class RpcEndpointEntry
        Public Property InterfaceUuid As Guid
        Public Property InterfaceVersMajor As UShort
        Public Property InterfaceVersMinor As UShort
        Public Property ObjectUuid As Guid
        Public Property Annotation As String = String.Empty
        Public Property StringBinding As String = String.Empty
        Public Property Protseq As String = String.Empty
        Public Property NetworkAddr As String = String.Empty
        Public Property Endpoint As String = String.Empty

        Public ReadOnly Property InterfaceVersion As String
            Get
                Return $"{InterfaceVersMajor}.{InterfaceVersMinor}"
            End Get
        End Property
    End Class

    ' RpcMgmtInqIfIds output.  UUIDs alone don't tell you what the interface
    ' does — RpcView keeps a large well-known-UUID database for its
    ' annotations column; we don't ship one, so callers just get the raw
    ' triple.  Annotation is filled in only if this UUID also appears in an
    ' endpoint-mapper entry (see RpcViewerForm.EnrichWithMapperAnnotations).
    Public Class RpcInterfaceId
        Public Property Uuid As Guid
        Public Property VersMajor As UShort
        Public Property VersMinor As UShort
        Public Property Annotation As String = String.Empty

        Public ReadOnly Property Version As String
            Get
                Return $"{VersMajor}.{VersMinor}"
            End Get
        End Property
    End Class

    ' RpcMgmtInqStats returns four counters, always in this order:
    '   0: total calls in                (server-side)
    '   1: total calls out               (client-side, from this process; 0 for
    '                                     a remotely-observed server)
    '   2: total packets in
    '   3: total packets out
    Public Class RpcServerStats
        Public Property CallsIn As UInteger
        Public Property CallsOut As UInteger
        Public Property PacketsIn As UInteger
        Public Property PacketsOut As UInteger
    End Class

    ' ─────────────────────────────────────────────────────────────────────
    ' Internal helpers used by the public API
    ' ─────────────────────────────────────────────────────────────────────

    ' Best-effort raise of the RPC call timeout.  Silently drops the return
    ' value in Release builds but logs a diagnostic when it fails so a wedge
    ' on a dead endpoint can be told apart from "just slow".
    Private Sub TrySetComTimeout(binding As IntPtr, timeout As UInteger)
        If binding = IntPtr.Zero Then Return
        Dim s = RpcMgmtSetComTimeout(binding, timeout)
        If s <> RPC_S_OK Then
            AppUtils.Log("RpcEnumerator", $"RpcMgmtSetComTimeout({timeout}) → {s} [{RpcStatusLabel(s)}]")
        End If
    End Sub

    ' Compose an ncacn_ip_tcp binding for a REMOTE endpoint mapper.  The
    ' local mapper is queried by passing NULL to RpcMgmtEpEltInqBegin — an
    ' explicit ncalrpc:[epmapper] binding gets rejected with
    ' EPT_S_CANT_PERFORM_OP (1752) on modern Windows, because the local
    ' endpoint mapper isn't advertised at that ALPC port name to unbound
    ' callers.  So local skips the compose step entirely.
    Private Function ComposeRemoteEpMapperBinding(host As String, ByRef binding As IntPtr, ByRef err As String) As Boolean
        binding = IntPtr.Zero
        err = Nothing
        Dim sbPtr As IntPtr = IntPtr.Zero
        Dim s = RpcStringBindingComposeW(Nothing, "ncacn_ip_tcp", host.Trim(), Nothing, Nothing, sbPtr)
        If s <> RPC_S_OK OrElse sbPtr = IntPtr.Zero Then
            err = FormatRpcStatus("RpcStringBindingComposeW", s)
            Return False
        End If
        Try
            Dim composed = Marshal.PtrToStringUni(sbPtr)
            s = RpcBindingFromStringBindingW(composed, binding)
            If s <> RPC_S_OK Then
                err = FormatRpcStatus("RpcBindingFromStringBindingW", s)
                Return False
            End If
            TrySetComTimeout(binding, 3UI)
            Return True
        Finally
            FreeRpcStr(sbPtr)
        End Try
    End Function

    ' Bind → set timeout → run body → free.  Consolidates the boilerplate
    ' shared by QueryInterfacesForStringBinding, QueryServerPrincName, and
    ' QueryStats.  `body` receives the live binding; whatever it returns
    ' bubbles up.  On bind failure, err is set and the fallback value is
    ' returned.
    Private Function WithBinding(Of T)(stringBinding As String,
                                        body As Func(Of IntPtr, T),
                                        ByRef err As String,
                                        Optional fallback As T = Nothing,
                                        Optional ByRef statusOut As Integer = 0) As T
        err = Nothing
        statusOut = RPC_S_OK
        If String.IsNullOrWhiteSpace(stringBinding) Then
            err = "empty string binding"
            Return fallback
        End If
        Dim binding As IntPtr = IntPtr.Zero
        Dim status = RpcBindingFromStringBindingW(stringBinding, binding)
        If status <> RPC_S_OK Then
            statusOut = status
            err = FormatRpcStatus("RpcBindingFromStringBindingW", status)
            Return fallback
        End If
        Try
            TrySetComTimeout(binding, 3UI)
            Return body(binding)
        Finally
            If binding <> IntPtr.Zero Then RpcBindingFree(binding)
        End Try
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Public API
    ' ─────────────────────────────────────────────────────────────────────

    ' Enumerate every entry registered with an endpoint mapper.  Host=Nothing
    ' or empty asks the local mapper via a NULL binding (RPC's documented way
    ' to reach local rpcss); any other value composes an ncacn_ip_tcp binding
    ' to that host — RPC will use the well-known epmapper port 135, so no
    ' endpoint needs to be supplied.
    '
    ' On setup failure (compose/bind/InqBegin) returns Nothing and sets err.
    ' If enumeration begins successfully but a later RpcMgmtEpEltInqNextW
    ' call fails, returns the entries collected so far AND sets err — the
    ' partial list is still useful for the UI, and the caller can surface
    ' err as a warning banner alongside it.
    Public Function EnumerateEndpointMapper(host As String, ByRef err As String) As List(Of RpcEndpointEntry)
        err = Nothing
        Dim results As New List(Of RpcEndpointEntry)()
        Dim inquiryCtx As IntPtr = IntPtr.Zero
        Dim epBinding As IntPtr = IntPtr.Zero

        ' Remote hosts get an explicit binding so we can set a timeout on it.
        ' Local uses NULL — Windows resolves it internally.  Local calls
        ' therefore have no bounded wait; if rpcss is wedged this can hang.
        If Not String.IsNullOrWhiteSpace(host) Then
            If Not ComposeRemoteEpMapperBinding(host, epBinding, err) Then Return Nothing
        End If

        Dim status = RpcMgmtEpEltInqBegin(epBinding,
                                          RPC_C_EP_ALL_ELTS,
                                          IntPtr.Zero, RPC_C_VERS_ALL,
                                          IntPtr.Zero,
                                          inquiryCtx)
        If status <> RPC_S_OK Then
            err = FormatRpcStatus("RpcMgmtEpEltInqBegin", status)
            If epBinding <> IntPtr.Zero Then RpcBindingFree(epBinding)
            Return Nothing
        End If

        Try
            Do
                Dim ifId As RPC_IF_ID = Nothing
                Dim binding As IntPtr = IntPtr.Zero
                Dim objUuid As Guid = Nothing
                Dim annotationPtr As IntPtr = IntPtr.Zero

                status = RpcMgmtEpEltInqNextW(inquiryCtx, ifId, binding, objUuid, annotationPtr)
                If status = RPC_S_NO_MORE_ELEMENTS Then Exit Do
                If status <> RPC_S_OK Then
                    err = FormatRpcStatus("RpcMgmtEpEltInqNextW", status)
                    Exit Do
                End If

                Try
                    Dim entry As New RpcEndpointEntry() With {
                        .InterfaceUuid = ifId.Uuid,
                        .InterfaceVersMajor = ifId.VersMajor,
                        .InterfaceVersMinor = ifId.VersMinor,
                        .ObjectUuid = objUuid,
                        .Annotation = SafeStr(annotationPtr)
                    }

                    ' Convert the binding handle back to a string and parse
                    ' out protseq/host/endpoint.  If either fails, still ship
                    ' the row — the mapper knows the interface even when the
                    ' listener has since gone away.
                    Dim sbPtr As IntPtr = IntPtr.Zero
                    Dim sbStatus = RpcBindingToStringBindingW(binding, sbPtr)
                    If sbStatus = RPC_S_OK AndAlso sbPtr <> IntPtr.Zero Then
                        Try
                            entry.StringBinding = If(Marshal.PtrToStringUni(sbPtr), String.Empty)
                            Dim pObj As IntPtr = IntPtr.Zero, pProt As IntPtr = IntPtr.Zero
                            Dim pAddr As IntPtr = IntPtr.Zero, pEp As IntPtr = IntPtr.Zero
                            Dim pOpt As IntPtr = IntPtr.Zero
                            If RpcStringBindingParseW(sbPtr, pObj, pProt, pAddr, pEp, pOpt) = RPC_S_OK Then
                                Try
                                    entry.Protseq = SafeStr(pProt)
                                    entry.NetworkAddr = SafeStr(pAddr)
                                    entry.Endpoint = SafeStr(pEp)
                                Finally
                                    FreeRpcStr(pObj) : FreeRpcStr(pProt) : FreeRpcStr(pAddr)
                                    FreeRpcStr(pEp) : FreeRpcStr(pOpt)
                                End Try
                            End If
                        Finally
                            FreeRpcStr(sbPtr)
                        End Try
                    End If

                    results.Add(entry)
                Finally
                    If annotationPtr <> IntPtr.Zero Then FreeRpcStr(annotationPtr)
                    If binding <> IntPtr.Zero Then RpcBindingFree(binding)
                End Try
            Loop
        Finally
            RpcMgmtEpEltInqDone(inquiryCtx)
            If epBinding <> IntPtr.Zero Then RpcBindingFree(epBinding)
        End Try

        Return results
    End Function

    ' Convenience wrapper — Nothing host = local mapper.  Kept so existing
    ' callers that predate remote-host support don't have to be edited.
    Public Function EnumerateLocalEndpointMapper(ByRef err As String) As List(Of RpcEndpointEntry)
        Return EnumerateEndpointMapper(Nothing, err)
    End Function

    ' Bind to a listener via its string binding and ask which interface IDs
    ' it has registered.  Works reliably for ncalrpc listeners on the local
    ' machine; ncacn_np and ncacn_ip_tcp usually work too, subject to the
    ' listener actually allowing the management interface (many hardened
    ' services disable it and will return RPC_S_ACCESS_DENIED).
    Public Function QueryInterfacesForStringBinding(stringBinding As String,
                                                    ByRef err As String) As List(Of RpcInterfaceId)
        Dim localErr As String = Nothing
        Dim result = WithBinding(Of List(Of RpcInterfaceId))(
            stringBinding,
            Function(binding)
                Dim vec As IntPtr = IntPtr.Zero
                Dim status = RpcMgmtInqIfIds(binding, vec)
                If status <> RPC_S_OK Then
                    localErr = FormatRpcStatus("RpcMgmtInqIfIds", status)
                    Return Nothing
                End If
                ' A server with zero registered interfaces returns success
                ' with a NULL vector — that's a legitimate empty result, not
                ' an error, so distinguish it from the failure above.
                If vec = IntPtr.Zero Then Return New List(Of RpcInterfaceId)()

                Try
                    ' RPC_IF_ID_VECTOR: DWORD Count then RPC_IF_ID*[Count].
                    ' The pointer array is aligned to IntPtr.Size, so on x64
                    ' there's 4 bytes of padding after Count → first pointer
                    ' at offset 8; on x86 it lands right at offset 4.
                    Dim count = Marshal.ReadInt32(vec, 0)
                    If count <= 0 Then Return New List(Of RpcInterfaceId)()

                    Dim firstPtrOffset = IntPtr.Size
                    Dim list As New List(Of RpcInterfaceId)(count)
                    For i As Integer = 0 To count - 1
                        Dim slot = IntPtr.Add(vec, firstPtrOffset + i * IntPtr.Size)
                        Dim ifIdPtr = Marshal.ReadIntPtr(slot)
                        If ifIdPtr = IntPtr.Zero Then Continue For
                        Dim ifId = Marshal.PtrToStructure(Of RPC_IF_ID)(ifIdPtr)
                        list.Add(New RpcInterfaceId With {
                            .Uuid = ifId.Uuid,
                            .VersMajor = ifId.VersMajor,
                            .VersMinor = ifId.VersMinor
                        })
                    Next
                    Return list
                Finally
                    RpcIfIdVectorFree(vec)
                End Try
            End Function,
            localErr)
        err = localErr
        Return result
    End Function

    Public Function QueryServerPrincName(stringBinding As String,
                                         authnSvc As UInteger,
                                         ByRef err As String,
                                         ByRef statusOut As Integer) As String
        Dim localErr As String = Nothing
        Dim localStatus As Integer = RPC_S_OK
        Dim result = WithBinding(Of String)(
            stringBinding,
            Function(binding)
                Dim pName As IntPtr = IntPtr.Zero
                Dim status = RpcMgmtInqServerPrincNameW(binding, authnSvc, pName)
                localStatus = status
                If status <> RPC_S_OK Then
                    localErr = FormatRpcStatus("RpcMgmtInqServerPrincNameW", status)
                    Return Nothing
                End If
                Try
                    Return SafeStr(pName)
                Finally
                    FreeRpcStr(pName)
                End Try
            End Function,
            localErr,
            Nothing,
            localStatus)
        err = localErr
        statusOut = localStatus
        Return result
    End Function

    ' Older overload — kept so any caller that doesn't care about the status
    ' code doesn't need to declare a throwaway variable.
    Public Function QueryServerPrincName(stringBinding As String,
                                         authnSvc As UInteger,
                                         ByRef err As String) As String
        Dim ignored As Integer = RPC_S_OK
        Return QueryServerPrincName(stringBinding, authnSvc, err, ignored)
    End Function

    Public Function QueryStats(stringBinding As String, ByRef err As String) As RpcServerStats
        Dim localErr As String = Nothing
        Dim result = WithBinding(Of RpcServerStats)(
            stringBinding,
            Function(binding)
                Dim vec As IntPtr = IntPtr.Zero
                Dim status = RpcMgmtInqStats(binding, vec)
                If status <> RPC_S_OK OrElse vec = IntPtr.Zero Then
                    localErr = FormatRpcStatus("RpcMgmtInqStats", status)
                    Return Nothing
                End If
                Try
                    ' RPC_STATS_VECTOR: DWORD Count, DWORD Stats[Count].  Both
                    ' fields align to 4 bytes on every architecture rpc runs
                    ' on, so there is no padding between them.  Windows has
                    ' historically returned exactly 4 counters but the vector
                    ' format allows more — read Count and take the first 4.
                    Dim count = Marshal.ReadInt32(vec, 0)
                    If count < 4 Then
                        localErr = $"RpcMgmtInqStats returned only {count} counters"
                        Return Nothing
                    End If
                    Return New RpcServerStats With {
                        .CallsIn = ReadDwordAsUInt(vec, 4),
                        .CallsOut = ReadDwordAsUInt(vec, 8),
                        .PacketsIn = ReadDwordAsUInt(vec, 12),
                        .PacketsOut = ReadDwordAsUInt(vec, 16)
                    }
                Finally
                    RpcMgmtStatsVectorFree(vec)
                End Try
            End Function,
            localErr)
        err = localErr
        Return result
    End Function

    ' Reinterpret a 32-bit little-endian value at (base + offset) as UInteger,
    ' widening through Long+mask so a high-bit-set counter (>= 2^31) doesn't
    ' trip VB's checked CUInt overflow.
    Private Function ReadDwordAsUInt(base As IntPtr, offset As Integer) As UInteger
        Return CUInt(CLng(Marshal.ReadInt32(base, offset)) And &HFFFFFFFFL)
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Small helpers
    ' ─────────────────────────────────────────────────────────────────────

    Private Function SafeStr(p As IntPtr) As String
        If p = IntPtr.Zero Then Return String.Empty
        Return If(Marshal.PtrToStringUni(p), String.Empty)
    End Function

    Private Sub FreeRpcStr(ByRef p As IntPtr)
        If p = IntPtr.Zero Then Return
        RpcStringFreeW(p)
        p = IntPtr.Zero
    End Sub

    ' RPC status codes come from winerror.h so FormatMessage would print
    ' the localised English string in most cases, but the common ones deserve
    ' short human labels here since they drive the status bar.
    Public Function FormatRpcStatus(fn As String, status As Integer) As String
        Return $"{fn} → {status} (0x{status:X4}) [{RpcStatusLabel(status)}]"
    End Function

    ' Human labels for the RPC status codes worth calling out.  Values match
    ' winerror.h — anything not listed falls back to "unknown" (the numeric
    ' code + hex still ships with FormatRpcStatus so the caller can look it
    ' up).
    Public Function RpcStatusLabel(status As Integer) As String
        Select Case status
            Case RPC_S_OK : Return "success"
            Case RPC_S_NO_MORE_ELEMENTS : Return "no more elements"
            Case EPT_S_NOT_REGISTERED : Return "endpoint not registered"
            Case EPT_S_CANT_PERFORM_OP : Return "endpoint mapper unavailable"
            Case 5 : Return "access denied"                                  ' RPC_S_ACCESS_DENIED (also E_ACCESSDENIED)
            Case 87 : Return "invalid parameter"                             ' ERROR_INVALID_PARAMETER
            Case 1700 : Return "invalid string binding"                      ' RPC_S_INVALID_STRING_BINDING
            Case 1701 : Return "wrong kind of binding"                       ' RPC_S_WRONG_KIND_OF_BINDING
            Case 1702 : Return "invalid binding"                             ' RPC_S_INVALID_BINDING
            Case 1703 : Return "protseq not supported"                       ' RPC_S_PROTSEQ_NOT_SUPPORTED
            Case 1706 : Return "invalid endpoint format"                     ' RPC_S_INVALID_ENDPOINT_FORMAT
            Case 1707 : Return "invalid net addr"                            ' RPC_S_INVALID_NET_ADDR
            Case 1708 : Return "no endpoint found"                           ' RPC_S_NO_ENDPOINT_FOUND
            Case 1715 : Return "not listening"                               ' RPC_S_NOT_LISTENING
            Case 1716 : Return "unknown manager type"                        ' RPC_S_UNKNOWN_MGR_TYPE
            Case 1717 : Return "unknown interface (mgmt disabled)"           ' RPC_S_UNKNOWN_IF — server didn't register the mgmt interface
            Case 1718 : Return "no bindings"                                 ' RPC_S_NO_BINDINGS
            Case 1721 : Return "out of resources"                            ' RPC_S_OUT_OF_RESOURCES
            Case 1722 : Return "server unavailable"                          ' RPC_S_SERVER_UNAVAILABLE
            Case 1723 : Return "server too busy"                             ' RPC_S_SERVER_TOO_BUSY
            Case 1725 : Return "no call active"                              ' RPC_S_NO_CALL_ACTIVE
            Case 1726 : Return "call failed"                                 ' RPC_S_CALL_FAILED
            Case 1727 : Return "call did not execute"                        ' RPC_S_CALL_FAILED_DNE
            Case 1728 : Return "protocol error"                              ' RPC_S_PROTOCOL_ERROR
            Case 1741 : Return "unknown authn type"                          ' RPC_S_UNKNOWN_AUTHN_TYPE
            Case 1745 : Return "procnum out of range"                        ' RPC_S_PROCNUM_OUT_OF_RANGE
            Case 1746 : Return "binding has no auth"                         ' RPC_S_BINDING_HAS_NO_AUTH
            Case 1747 : Return "authn service not registered"                ' RPC_S_UNKNOWN_AUTHN_SERVICE — server registered no SPN for this authn
            Case 1748 : Return "unknown authn level"                         ' RPC_S_UNKNOWN_AUTHN_LEVEL
            Case 1749 : Return "invalid auth identity"                       ' RPC_S_INVALID_AUTH_IDENTITY
            Case 1750 : Return "unknown authz service"                       ' RPC_S_UNKNOWN_AUTHZ_SERVICE
            Case 1783 : Return "stub received bad data"                      ' RPC_X_BAD_STUB_DATA
            Case Else : Return "unknown"
        End Select
    End Function

    ' Best-effort pretty printer for the UUID column — collapses the null
    ' UUID to blank so the eye focuses on the entries that carry object
    ' identity.
    Public Function FormatUuidForDisplay(g As Guid) As String
        If g = Guid.Empty Then Return ""
        Return g.ToString("D").ToUpperInvariant()
    End Function

End Module
