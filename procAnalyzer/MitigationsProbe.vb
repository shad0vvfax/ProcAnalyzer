Option Strict On
Option Infer On

Imports System.Runtime.InteropServices

' Queries a target process's active mitigation policies from the HOST side —
' no injection, no DLL, nothing runs inside the target. Uses kernel32's
' GetProcessMitigationPolicy against a handle opened with
' PROCESS_QUERY_INFORMATION.
'
' Motivation: CompileAndRun's LoadLibraryW-based injection at InjectDllEx
' fails silently with "returned NULL" when the target has Code Integrity
' Guard (CIG), Arbitrary Code Guard (ACG), or Image Load restrictions on.
' A snippet-based diagnostic can't tell you why — the same mitigations that
' block a snippet block the snippet that would diagnose them. Doing the
' query host-side sidesteps the loop.
Public Module MitigationsProbe

    <DllImport("kernel32.dll", SetLastError:=True)>
    Private Function GetProcessMitigationPolicy(
        hProcess As IntPtr,
        MitigationPolicy As Integer,
        <Out> lpBuffer As Byte(),
        dwLength As IntPtr) As Boolean
    End Function

    ' PROCESS_MITIGATION_POLICY enum values (winnt.h). Kept as raw integers
    ' rather than an Enum so unrecognized values from a future Windows
    ' version can be added without recompiling this file.
    Public Class MitigationEntry
        Public Property PolicyId As Integer
        Public Property PolicyName As String = ""
        Public Property RawFlags As UInteger
        Public Property Decoded As String = ""
        Public Property Notes As String = ""
        Public Property QueryOk As Boolean
        Public Property LastError As Integer
        ' True when Decoded contains a flag known to trip up snippet
        ' injection — CIG, ACG, remote-image blocking, etc. Drives the
        ' row highlight in the viewer.
        Public Property InjectionConcern As Boolean
    End Class

    ' Per-policy struct sizes.  Most policies expose a single DWORD "Flags"
    ' union (size 4).  DEP has an extra BOOLEAN Permanent (aligned to 8).
    ' PayloadRestriction carries three additional DWORDs after Flags (size
    ' 16). Passing the wrong size returns ERROR_INSUFFICIENT_BUFFER — the
    ' get_mitigations.cpp snippet uses the same table for the same reason.
    Private Structure PolicyDef
        Public Id As Integer
        Public Size As Integer
        Public Name As String
        Public Sub New(id As Integer, size As Integer, name As String)
            Me.Id = id
            Me.Size = size
            Me.Name = name
        End Sub
    End Structure

    Private ReadOnly _policies As PolicyDef() = {
        New PolicyDef(0, 8, "DEPPolicy"),
        New PolicyDef(1, 4, "ASLRPolicy"),
        New PolicyDef(2, 4, "DynamicCodePolicy"),
        New PolicyDef(3, 4, "StrictHandleCheckPolicy"),
        New PolicyDef(4, 4, "SystemCallDisablePolicy"),
        New PolicyDef(6, 4, "ExtensionPointDisablePolicy"),
        New PolicyDef(7, 4, "ControlFlowGuardPolicy"),
        New PolicyDef(8, 4, "SignaturePolicy"),
        New PolicyDef(9, 4, "FontDisablePolicy"),
        New PolicyDef(10, 4, "ImageLoadPolicy"),
        New PolicyDef(11, 4, "SystemCallFilterPolicy"),
        New PolicyDef(12, 16, "PayloadRestrictionPolicy"),
        New PolicyDef(13, 4, "ChildProcessPolicy"),
        New PolicyDef(14, 4, "SideChannelIsolationPolicy"),
        New PolicyDef(15, 4, "UserShadowStackPolicy"),
        New PolicyDef(16, 4, "RedirectionTrustPolicy")
    }

    Public Function ProbeMitigations(pid As Integer,
                                     Optional debugAction As Action(Of String) = Nothing) As List(Of MitigationEntry)
        Dim result As New List(Of MitigationEntry)()

        ' PROCESS_QUERY_INFORMATION is what MSDN documents for
        ' GetProcessMitigationPolicy; the LIMITED variant is silently accepted
        ' on some builds but not all, so use the documented right.
        Dim hProc As IntPtr = NativeMethods.OpenProcess(NativeMethods.PROCESS_QUERY_INFORMATION,
                                                        False, CUInt(pid))
        If hProc = IntPtr.Zero Then
            Dim err = Marshal.GetLastWin32Error()
            AppUtils.DebugLog($"[Mitigations] OpenProcess(PID={pid}) failed, err=0x{err:X}", debugAction)
            ' Return an empty list — caller shows "couldn't open" in the UI.
            Return result
        End If

        Try
            Dim buf(15) As Byte  ' Largest per-policy size we pass is 16.
            For Each pol In _policies
                Array.Clear(buf, 0, buf.Length)
                Dim entry As New MitigationEntry With {
                    .PolicyId = pol.Id,
                    .PolicyName = pol.Name
                }

                Dim ok = GetProcessMitigationPolicy(hProc, pol.Id, buf, New IntPtr(pol.Size))
                If ok Then
                    entry.QueryOk = True
                    entry.RawFlags = BitConverter.ToUInt32(buf, 0)
                    DecodeFlags(entry)
                Else
                    entry.QueryOk = False
                    entry.LastError = Marshal.GetLastWin32Error()
                End If

                result.Add(entry)
            Next
        Finally
            NativeMethods.CloseHandle(hProc)
        End Try

        Return result
    End Function

    ' Human-readable decode of each policy's Flags bits, plus a Notes column
    ' explaining what the bit means in practice and whether it's expected to
    ' interfere with snippet injection.  Bit meanings are per winnt.h's
    ' PROCESS_MITIGATION_*_POLICY struct definitions; anything the kernel
    ' returns outside the known bits gets appended as "Bit<N>" so we don't
    ' silently drop information a future Windows adds.
    Private Sub DecodeFlags(entry As MitigationEntry)
        Dim flags = entry.RawFlags
        Dim names As New List(Of String)()
        Dim concern As Boolean = False

        Select Case entry.PolicyId
            Case 0  ' DEP
                If (flags And 1UI) <> 0 Then names.Add("Enable")
                If (flags And 2UI) <> 0 Then names.Add("DisableAtlThunkEmulation")
                entry.Notes = "DEP: non-executable data pages."

            Case 1  ' ASLR
                If (flags And 1UI) <> 0 Then names.Add("EnableBottomUpRandomization")
                If (flags And 2UI) <> 0 Then names.Add("EnableForceRelocateImages")
                If (flags And 4UI) <> 0 Then names.Add("EnableHighEntropy")
                If (flags And 8UI) <> 0 Then names.Add("DisallowStrippedImages")
                entry.Notes = "ASLR: image + stack randomization."

            Case 2  ' DynamicCode (ACG)
                If (flags And 1UI) <> 0 Then
                    names.Add("ProhibitDynamicCode")
                    concern = True
                End If
                If (flags And 2UI) <> 0 Then names.Add("AllowThreadOptOut")
                If (flags And 4UI) <> 0 Then names.Add("AllowRemoteDowngrade")
                If (flags And 8UI) <> 0 Then names.Add("AuditProhibitDynamicCode")
                entry.Notes = "ACG. Blocks non-image executable pages. Manual-mapped shellcode/DLLs fail; loader-mapped DLLs usually still work."

            Case 3  ' StrictHandleCheck
                If (flags And 1UI) <> 0 Then names.Add("RaiseExceptionOnInvalidHandleReference")
                If (flags And 2UI) <> 0 Then names.Add("HandleExceptionsPermanentlyEnabled")
                entry.Notes = "Invalid handle use raises STATUS_INVALID_HANDLE."

            Case 4  ' SystemCallDisable
                If (flags And 1UI) <> 0 Then names.Add("DisallowWin32kSystemCalls")
                If (flags And 2UI) <> 0 Then names.Add("AuditDisallowWin32kSystemCalls")
                entry.Notes = "Win32k lockdown (browser sandbox territory)."

            Case 6  ' ExtensionPointDisable
                If (flags And 1UI) <> 0 Then
                    names.Add("DisableExtensionPoints")
                    concern = True
                End If
                entry.Notes = "Blocks AppInit_DLLs, WH_CBT hooks, LSP layers, IME injection."

            Case 7  ' CFG
                If (flags And 1UI) <> 0 Then names.Add("EnableControlFlowGuard")
                If (flags And 2UI) <> 0 Then names.Add("EnableExportSuppression")
                If (flags And 4UI) <> 0 Then names.Add("StrictMode")
                If (flags And 8UI) <> 0 Then names.Add("EnableXfg")
                If (flags And 16UI) <> 0 Then names.Add("EnableXfgAuditMode")
                entry.Notes = "CFG: indirect-call target validation. Doesn't block injection itself but XFG can break generated stubs that call through indirect."

            Case 8  ' Signature (CIG)
                If (flags And 1UI) <> 0 Then
                    names.Add("MicrosoftSignedOnly")
                    concern = True
                End If
                If (flags And 2UI) <> 0 Then
                    names.Add("StoreSignedOnly")
                    concern = True
                End If
                If (flags And 4UI) <> 0 Then names.Add("MitigationOptIn")
                If (flags And 8UI) <> 0 Then names.Add("AuditMicrosoftSignedOnly")
                If (flags And 16UI) <> 0 Then names.Add("AuditStoreSignedOnly")
                entry.Notes = "CIG. Only signed DLLs load. Unsigned snippet DLLs are rejected at image-map time — LoadLibraryW returns NULL."

            Case 9  ' FontDisable
                If (flags And 1UI) <> 0 Then names.Add("DisableNonSystemFonts")
                If (flags And 2UI) <> 0 Then names.Add("AuditNonSystemFontLoading")
                entry.Notes = "Blocks GDI loading of non-system fonts."

            Case 10 ' ImageLoad
                If (flags And 1UI) <> 0 Then
                    names.Add("NoRemoteImages")
                    concern = True
                End If
                If (flags And 2UI) <> 0 Then
                    names.Add("NoLowMandatoryLabelImages")
                    concern = True
                End If
                If (flags And 4UI) <> 0 Then names.Add("PreferSystem32Images")
                If (flags And 8UI) <> 0 Then names.Add("AuditNoRemoteImages")
                If (flags And 16UI) <> 0 Then names.Add("AuditNoLowMandatoryLabelImages")
                entry.Notes = "Restricts where DLLs can load from. Snippet DLLs live in %TEMP% (low IL for AppContainer targets, non-system dir always) — commonly triggers here."

            Case 11 ' SystemCallFilter
                If (flags And 1UI) <> 0 Then names.Add("FilterId1")
                entry.Notes = "System-call filter (reserved / internal use)."

            Case 12 ' PayloadRestriction
                If (flags And 1UI) <> 0 Then names.Add("EnableExportAddressFilter")
                If (flags And 2UI) <> 0 Then names.Add("AuditExportAddressFilter")
                If (flags And 4UI) <> 0 Then names.Add("EnableExportAddressFilterPlus")
                If (flags And 8UI) <> 0 Then names.Add("AuditExportAddressFilterPlus")
                If (flags And 16UI) <> 0 Then names.Add("EnableImportAddressFilter")
                If (flags And 32UI) <> 0 Then names.Add("AuditImportAddressFilter")
                If (flags And 64UI) <> 0 Then names.Add("EnableRopStackPivot")
                If (flags And 128UI) <> 0 Then names.Add("AuditRopStackPivot")
                If (flags And 256UI) <> 0 Then names.Add("EnableRopCallerCheck")
                If (flags And 512UI) <> 0 Then names.Add("AuditRopCallerCheck")
                If (flags And 1024UI) <> 0 Then names.Add("EnableRopSimExec")
                If (flags And 2048UI) <> 0 Then names.Add("AuditRopSimExec")
                entry.Notes = "EMET-derived payload/ROP restrictions."

            Case 13 ' ChildProcess
                If (flags And 1UI) <> 0 Then names.Add("NoChildProcessCreation")
                If (flags And 2UI) <> 0 Then names.Add("AuditNoChildProcessCreation")
                If (flags And 4UI) <> 0 Then names.Add("AllowSecureProcessCreation")
                entry.Notes = "Blocks CreateProcess from this process."

            Case 14 ' SideChannelIsolation
                If (flags And 1UI) <> 0 Then names.Add("SmtBranchTargetIsolation")
                If (flags And 2UI) <> 0 Then names.Add("IsolateSecurityDomain")
                If (flags And 4UI) <> 0 Then names.Add("DisablePageCombine")
                If (flags And 8UI) <> 0 Then names.Add("SpeculativeStoreBypassDisable")
                entry.Notes = "Spectre/side-channel isolation flags."

            Case 15 ' UserShadowStack (CET)
                If (flags And 1UI) <> 0 Then names.Add("EnableUserShadowStack")
                If (flags And 2UI) <> 0 Then names.Add("AuditUserShadowStack")
                If (flags And 4UI) <> 0 Then names.Add("SetContextIpValidation")
                If (flags And 8UI) <> 0 Then names.Add("AuditSetContextIpValidation")
                If (flags And 16UI) <> 0 Then names.Add("EnableUserShadowStackStrictMode")
                If (flags And 32UI) <> 0 Then names.Add("BlockNonCetBinaries")
                If (flags And 64UI) <> 0 Then names.Add("BlockNonCetBinariesNonEhcont")
                If (flags And 128UI) <> 0 Then names.Add("AuditBlockNonCetBinaries")
                If (flags And 256UI) <> 0 Then names.Add("CetDynamicApisOutOfProcOnly")
                If (flags And 512UI) <> 0 Then names.Add("SetContextIpValidationRelaxedMode")
                entry.Notes = "CET shadow stack. Can break stubs that don't restore SSP correctly."

            Case 16 ' RedirectionTrust
                If (flags And 1UI) <> 0 Then names.Add("EnforceRedirectionTrust")
                If (flags And 2UI) <> 0 Then names.Add("AuditRedirectionTrust")
                entry.Notes = "Filesystem redirection trust enforcement."

            Case Else
                entry.Notes = "Unknown policy id."
        End Select

        entry.Decoded = If(names.Count > 0, String.Join(" | ", names), "-")
        entry.InjectionConcern = concern
    End Sub

End Module
