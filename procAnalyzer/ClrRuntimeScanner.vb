Option Strict Off
Option Infer On

Imports Microsoft.Diagnostics.Runtime

' Managed-runtime inspector.  Attaches to the target passively (no
' suspend) via ClrMD, enumerates every CLR loaded in the target, walks
' its AppDomains, and reports every managed module.  Answers questions
' like:
'
'   • Is there more than one CLR in this process?  (Framework 4 +
'     CoreCLR side-by-side, common in mixed-mode hosts.)
'   • Which AppDomains exist?  (Framework's "SharedDomain" and
'     "SystemDomain" both surfaced explicitly since CoreCLR only has
'     a single Default domain.)
'   • Which assemblies are loaded in each domain, and where are they?
'   • Are any assemblies dynamic (Reflection.Emit, IL-only stubs)?
'     That's the tell for at-runtime code generation, including some
'     packer / obfuscator patterns.
'
' ClrMD is bitness-sensitive: an x64 host cannot introspect an x86
' target and vice versa.  We handle that with a clear error message
' rather than an ugly exception.  DAC (mscordacwks.dll / mscordaccore
' .dll) must also be locatable; ClrMD normally handles this via the
' loaded CLR image, but self-contained CoreCLR deployments occasionally
' need SDK-side DACs — reported cleanly if missing.
Public Module ClrRuntimeScanner

    Public Class AssemblyRow
        Public Property RuntimeVersion As String = ""
        Public Property RuntimeFlavor As String = ""
        Public Property DomainName As String = ""
        Public Property DomainId As Integer
        Public Property AssemblyName As String = ""
        Public Property ModulePath As String = ""
        Public Property ImageBase As ULong
        Public Property Size As ULong
        Public Property IsDynamic As Boolean
        Public Property IsPEFile As Boolean
    End Class

    Public Class Result
        Public Property Rows As New List(Of AssemblyRow)
        Public Property RuntimeCount As Integer
        Public Property DomainCount As Integer
        Public Property ErrorMessage As String = ""
    End Class

    Public Function Scan(pid As Integer) As Result
        Dim r As New Result
        If pid <= 0 Then
            r.ErrorMessage = "Invalid PID."
            Return r
        End If

        Try
            ' ClrMD refuses AttachToProcess when pid == our own PID (the
            ' DAC would be walking loader / GC state that we're actively
            ' mutating — inconsistent reads guaranteed).  The sanctioned
            ' path is CreateSnapshotAndAttach, which takes a PSS
            ' copy-on-write snapshot of our VA space and inspects that
            ' frozen copy instead.  Also useful for cross-process when
            ' the operator wants a stable view without suspending the
            ' target — snapshots don't suspend, they clone.
            Dim dt As DataTarget
            If pid = Process.GetCurrentProcess().Id Then
                dt = DataTarget.CreateSnapshotAndAttach(pid)
            Else
                ' Passive attach — does not suspend the target.  ClrMD
                ' walks the loader state via DAC in the target's memory;
                ' a suspend isn't needed and would be visible to the
                ' target.
                dt = DataTarget.AttachToProcess(pid, suspend:=False)
            End If
            Using dt
                If dt.ClrVersions.Length = 0 Then
                    r.ErrorMessage = "No CLR loaded in target process (native-only or hasn't initialized runtime yet)."
                    Return r
                End If

                For Each info In dt.ClrVersions
                    r.RuntimeCount += 1
                    Dim runtime As ClrRuntime = Nothing
                    Try
                        runtime = info.CreateRuntime()
                    Catch ex As Exception
                        ' DAC load / initialization failure — record and
                        ' move on so a second CLR in the same process (if
                        ' any) can still be inspected.
                        r.Rows.Add(New AssemblyRow With {
                            .RuntimeVersion = SafeVersion(info),
                            .RuntimeFlavor = info.Flavor.ToString(),
                            .DomainName = "(runtime init failed)",
                            .AssemblyName = ex.Message
                        })
                        Continue For
                    End Try

                    Try
                        Dim rtVer = SafeVersion(info)
                        Dim rtFlav = info.Flavor.ToString()

                        ' ClrRuntime.AppDomains is an ImmutableArray
                        ' (value type — no null check needed / possible).
                        ' Shared/System domains are reference types on
                        ' Desktop CLR and Nothing on CoreCLR.
                        Dim domains As New List(Of ClrAppDomain)
                        domains.AddRange(runtime.AppDomains)
                        If runtime.SharedDomain IsNot Nothing Then domains.Add(runtime.SharedDomain)
                        If runtime.SystemDomain IsNot Nothing Then domains.Add(runtime.SystemDomain)

                        For Each domain In domains
                            r.DomainCount += 1
                            For Each mod_ In domain.Modules
                                r.Rows.Add(New AssemblyRow With {
                                    .RuntimeVersion = rtVer,
                                    .RuntimeFlavor = rtFlav,
                                    .DomainName = If(String.IsNullOrEmpty(domain.Name), "(unnamed)", domain.Name),
                                    .DomainId = domain.Id,
                                    .AssemblyName = If(mod_.AssemblyName, ""),
                                    .ModulePath = If(mod_.Name, ""),
                                    .ImageBase = mod_.ImageBase,
                                    .Size = mod_.Size,
                                    .IsDynamic = mod_.IsDynamic,
                                    .IsPEFile = mod_.IsPEFile
                                })
                            Next
                        Next
                    Finally
                        Try
                            runtime.Dispose()
                        Catch
                        End Try
                    End Try
                Next
            End Using
        Catch ex As InvalidOperationException
            ' ClrMD raises InvalidOperationException for a handful of
            ' distinct attach failures — the classic one is a bitness
            ' mismatch (x64 host vs WOW64 target), but self-attach and
            ' "no DAC available" surface the same way.  Only append the
            ' bitness hint when the message actually looks like an
            ' architecture problem; otherwise the raw message is clearer
            ' on its own.
            Dim msg = If(ex.Message, "")
            Dim looksLikeBitness =
                msg.IndexOf("wow64", StringComparison.OrdinalIgnoreCase) >= 0 OrElse
                msg.IndexOf("architecture", StringComparison.OrdinalIgnoreCase) >= 0 OrElse
                msg.IndexOf("bitness", StringComparison.OrdinalIgnoreCase) >= 0 OrElse
                msg.IndexOf("x86", StringComparison.OrdinalIgnoreCase) >= 0 OrElse
                msg.IndexOf("x64", StringComparison.OrdinalIgnoreCase) >= 0
            If looksLikeBitness Then
                r.ErrorMessage = $"ClrMD attach failed: {msg}   (host is {If(IntPtr.Size = 8, "x64", "x86")})"
            Else
                r.ErrorMessage = $"ClrMD attach failed: {msg}"
            End If
        Catch ex As Exception
            r.ErrorMessage = $"Exception: {ex.GetType().Name}: {ex.Message}"
        End Try

        Return r
    End Function

    ' ClrInfo.Version is a System.Version, so Major/Minor/Build/Revision
    ' (not Patch — that was pre-4.x ClrMD's field name).  Guard the whole
    ' access with try/catch in case a future ClrMD swaps the type back.
    Private Function SafeVersion(info As ClrInfo) As String
        Try
            Dim v = info.Version
            Return $"{v.Major}.{v.Minor}.{v.Build}.{v.Revision}"
        Catch
            Return "?"
        End Try
    End Function

End Module
