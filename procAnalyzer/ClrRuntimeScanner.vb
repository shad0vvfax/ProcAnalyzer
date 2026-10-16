Option Strict On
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
        ' ClrModule.Address — the DAC-level identity of the module.  Set
        ' for every module; the only reason it exists on AssemblyRow is
        ' so the UI can disambiguate unnamed dynamic modules (which share
        ' AssemblyName="" and ImageBase=0 across the whole AppDomain).
        Public Property Address As ULong
        ' ECMA-335 metadata blob location in the target's VA space.  Set
        ' for both PE-backed and Reflection.Emit dynamic modules — in fact
        ' it's the ONLY stable identity for a dynamic module's contents
        ' since ImageBase/Size are zero there.  Context-menu actions use
        ' this pair to re-read raw metadata for ILSpy / Reflection.Metadata
        ' consumption without needing an on-disk file.
        Public Property MetadataAddress As ULong
        Public Property MetadataLength As ULong
    End Class

    Public Class Result
        Public Property Rows As New List(Of AssemblyRow)
        Public Property RuntimeCount As Integer
        Public Property DomainCount As Integer
        Public Property ErrorMessage As String = ""
        ' Per-runtime failures (DAC load failed, etc.).  ErrorMessage is
        ' reserved for fatal attach-level failures where no runtime was
        ' walked at all; anything that only breaks one runtime out of N
        ' goes here so the rest still render.
        Public Property Errors As New List(Of String)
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

                For Each info As ClrInfo In dt.ClrVersions
                    r.RuntimeCount += 1
                    Dim rtVer As String = SafeVersion(info)
                    Dim rtFlav As String = info.Flavor.ToString()

                    Dim runtime As ClrRuntime
                    Try
                        runtime = info.CreateRuntime()
                    Catch ex As Exception
                        ' DAC load / initialization failure — record and
                        ' move on so a second CLR in the same process (if
                        ' any) can still be inspected.
                        r.Errors.Add($"Runtime {rtVer} ({rtFlav}) init failed: {ex.Message}")
                        Continue For
                    End Try

                    Using runtime
                        ' ClrRuntime.AppDomains is an ImmutableArray
                        ' (value type — no null check needed / possible).
                        ' Shared/System domains are reference types on
                        ' Desktop CLR and Nothing on CoreCLR.
                        Dim domains As New List(Of ClrAppDomain)
                        domains.AddRange(runtime.AppDomains)
                        If runtime.SharedDomain IsNot Nothing Then domains.Add(runtime.SharedDomain)
                        If runtime.SystemDomain IsNot Nothing Then domains.Add(runtime.SystemDomain)

                        For Each domain As ClrAppDomain In domains
                            r.DomainCount += 1
                            For Each mod_ As ClrModule In domain.Modules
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
                                    .IsPEFile = mod_.IsPEFile,
                                    .Address = mod_.Address,
                                    .MetadataAddress = mod_.MetadataAddress,
                                    .MetadataLength = mod_.MetadataLength
                                })
                            Next
                        Next
                    End Using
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
            Dim msg As String = If(ex.Message, "")
            Dim looksLikeBitness As Boolean =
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

    ' ClrInfo.Version is a System.Version on ClrMD 4.x, so
    ' Major/Minor/Build/Revision all apply.  Guard the whole access with
    ' try/catch in case a future ClrMD swaps the type (ClrMD 3.x had a
    ' VersionInfo struct with "Patch" instead of "Build", so this is a
    ' real compatibility seam).
    Private Function SafeVersion(info As ClrInfo) As String
        Try
            Dim v = info.Version
            Return $"{v.Major}.{v.Minor}.{v.Build}.{v.Revision}"
        Catch
            Return "?"
        End Try
    End Function

    ' ===================================================================
    ' Context-menu helpers.  Each one re-attaches with the same snapshot
    ' vs AttachToProcess rule as Scan() — we do NOT keep ClrRuntime
    ' instances alive between calls because ClrMD caches DAC state and
    ' the operator might have waited minutes between right-clicks.  The
    ' scan is cheap compared to the time the operator will spend reading
    ' the result anyway.
    ' ===================================================================

    Private Function Attach(pid As Integer) As DataTarget
        If pid = Process.GetCurrentProcess().Id Then
            Return DataTarget.CreateSnapshotAndAttach(pid)
        End If
        Return DataTarget.AttachToProcess(pid, suspend:=False)
    End Function

    ' Walks every domain (incl. Shared/System) and returns the module
    ' whose Address matches.  Nothing on miss — the module may have been
    ' unloaded between the Scan and the context-menu click.
    Private Function FindModule(runtime As ClrRuntime, moduleAddress As ULong) As ClrModule
        For Each dom As ClrAppDomain In runtime.AppDomains
            For Each m As ClrModule In dom.Modules
                If m.Address = moduleAddress Then Return m
            Next
        Next
        If runtime.SharedDomain IsNot Nothing Then
            For Each m As ClrModule In runtime.SharedDomain.Modules
                If m.Address = moduleAddress Then Return m
            Next
        End If
        If runtime.SystemDomain IsNot Nothing Then
            For Each m As ClrModule In runtime.SystemDomain.Modules
                If m.Address = moduleAddress Then Return m
            Next
        End If
        Return Nothing
    End Function

    ' --- Dump raw metadata (ECMA-335 blob) ---------------------------
    ' Works for dynamic modules too — Reflection.Emit's modules carry a
    ' valid metadata blob in-process even without an on-disk image.  The
    ' returned bytes can be loaded directly by System.Reflection.Metadata
    ' .MetadataReader (ReadOnlyMemory ctor) or ILSpy's PEFile with the
    ' "metadata-only" flag — handy for proxy / Expression.Compile forensics.
    Public Function DumpMetadata(pid As Integer, moduleAddress As ULong,
                                 <Runtime.InteropServices.Out> ByRef err As String) As Byte()
        err = ""
        Try
            Using dt = Attach(pid)
                For Each info As ClrInfo In dt.ClrVersions
                    Dim runtime As ClrRuntime
                    Try
                        runtime = info.CreateRuntime()
                    Catch
                        Continue For
                    End Try
                    Using runtime
                        Dim m = FindModule(runtime, moduleAddress)
                        If m Is Nothing Then Continue For
                        If m.MetadataAddress = 0UL OrElse m.MetadataLength = 0UL Then
                            If m.IsDynamic Then
                                err = "Dynamic module exposes no raw metadata blob — Reflection.Emit modules created with AssemblyBuilderAccess.Run keep their metadata in a growable writer that the DAC cannot locate.  Try 'List Types in Module' instead."
                            Else
                                err = "Module reports no metadata address or length (DAC did not populate the fields)."
                            End If
                            Return Nothing
                        End If
                        Dim len As Integer = CInt(Math.Min(m.MetadataLength, CULng(Integer.MaxValue)))
                        Dim buf(len - 1) As Byte
                        Dim read As Integer = dt.DataReader.Read(m.MetadataAddress, buf.AsSpan())
                        If read <= 0 Then
                            err = $"Could not read metadata bytes at 0x{m.MetadataAddress:X}."
                            Return Nothing
                        End If
                        If read < len Then ReDim Preserve buf(read - 1)
                        Return buf
                    End Using
                Next
                err = "Module not found in any CLR runtime (may have been unloaded)."
                Return Nothing
            End Using
        Catch ex As Exception
            err = $"{ex.GetType().Name}: {ex.Message}"
            Return Nothing
        End Try
    End Function

    ' --- List types defined in a module ------------------------------
    ' Walks TypeDef→MethodTable, resolves each MT to a ClrType, and
    ' produces one line per type.  Shows the real content of dynamic
    ' modules — "Anonymously Hosted DynamicMethods Assembly" vs Castle
    ' proxies vs Expression.Compile scratch types.
    Public Function ListTypes(pid As Integer, moduleAddress As ULong,
                              <Runtime.InteropServices.Out> ByRef err As String) As String
        err = ""
        Dim sb As New Text.StringBuilder()
        Try
            Using dt = Attach(pid)
                For Each info As ClrInfo In dt.ClrVersions
                    Dim runtime As ClrRuntime
                    Try
                        runtime = info.CreateRuntime()
                    Catch
                        Continue For
                    End Try
                    Using runtime
                        Dim m = FindModule(runtime, moduleAddress)
                        If m Is Nothing Then Continue For

                        sb.AppendLine($"Module : 0x{m.Address:X}")
                        sb.AppendLine($"Name   : {If(m.Name, "(none)")}")
                        sb.AppendLine($"Assembly: {If(m.AssemblyName, "(none)")}")
                        sb.AppendLine($"Dynamic : {m.IsDynamic}")
                        sb.AppendLine()
                        sb.AppendLine("Token      MethodTable        Type")
                        sb.AppendLine("---------- ------------------ -----------------------------------------")

                        Dim count As Integer = 0
                        For Each entry In m.EnumerateTypeDefToMethodTableMap()
                            Dim mt As ULong = entry.MethodTable
                            Dim tok As Integer = entry.Token
                            Dim t As ClrType = Nothing
                            Try
                                t = runtime.Heap.GetTypeByMethodTable(mt)
                            Catch
                            End Try
                            Dim name As String = If(t Is Nothing, "(unresolved)", If(t.Name, "(no name)"))
                            sb.AppendLine($"0x{tok:X8} 0x{mt:X16} {name}")
                            count += 1
                        Next
                        sb.AppendLine()
                        sb.AppendLine($"Total: {count} type(s)")
                        Return sb.ToString()
                    End Using
                Next
                err = "Module not found in any CLR runtime (may have been unloaded)."
                Return ""
            End Using
        Catch ex As Exception
            err = $"{ex.GetType().Name}: {ex.Message}"
            Return ""
        End Try
    End Function

    ' --- GC heap instances of a module's types -----------------------
    ' Walks the whole heap once, bucketing object counts and sizes by
    ' type.  Only types whose Module.Address matches moduleAddress are
    ' kept.  Useful for "how much is this assembly actually using?" —
    ' particularly for dynamic modules where you want to know if a proxy
    ' family is leaking instances.
    Public Function EnumerateInstances(pid As Integer, moduleAddress As ULong,
                                       <Runtime.InteropServices.Out> ByRef err As String) As String
        err = ""
        Dim sb As New Text.StringBuilder()
        Try
            Using dt = Attach(pid)
                For Each info As ClrInfo In dt.ClrVersions
                    Dim runtime As ClrRuntime
                    Try
                        runtime = info.CreateRuntime()
                    Catch
                        Continue For
                    End Try
                    Using runtime
                        If Not runtime.Heap.CanWalkHeap Then
                            err = "Heap is not walkable (GC may be in progress)."
                            Return ""
                        End If
                        Dim m = FindModule(runtime, moduleAddress)
                        If m Is Nothing Then Continue For

                        ' Collapse by type name — multiple MTs can share a
                        ' Name under generics instantiations; the operator
                        ' almost always wants the aggregate.
                        Dim counts As New Dictionary(Of String, Long)()
                        Dim sizes As New Dictionary(Of String, ULong)()
                        For Each obj In runtime.Heap.EnumerateObjects()
                            Dim ty = obj.Type
                            If ty Is Nothing Then Continue For
                            If ty.Module Is Nothing Then Continue For
                            If ty.Module.Address <> moduleAddress Then Continue For
                            Dim nm = If(ty.Name, "(no name)")
                            If Not counts.ContainsKey(nm) Then
                                counts(nm) = 0
                                sizes(nm) = 0UL
                            End If
                            counts(nm) += 1
                            sizes(nm) += obj.Size
                        Next

                        sb.AppendLine($"Instances of types from module 0x{moduleAddress:X}")
                        sb.AppendLine($"  ({If(m.AssemblyName, m.Name)})")
                        sb.AppendLine()
                        sb.AppendLine("     Count         Bytes  Type")
                        sb.AppendLine("---------- -------------- -----------------------------------------")

                        Dim totalCount As Long = 0
                        Dim totalBytes As ULong = 0UL
                        For Each kvp In counts.OrderByDescending(Function(k) sizes(k.Key))
                            sb.AppendLine($"{kvp.Value,10} {sizes(kvp.Key),14}  {kvp.Key}")
                            totalCount += kvp.Value
                            totalBytes += sizes(kvp.Key)
                        Next
                        sb.AppendLine("---------- -------------- -----------------------------------------")
                        sb.AppendLine($"{totalCount,10} {totalBytes,14}  (total)")
                        Return sb.ToString()
                    End Using
                Next
                err = "Module not found in any CLR runtime."
                Return ""
            End Using
        Catch ex As Exception
            err = $"{ex.GetType().Name}: {ex.Message}"
            Return ""
        End Try
    End Function

    ' --- CLR heap summary --------------------------------------------
    ' Per-segment generation sizes, aggregated across all SubHeaps on
    ' server GC.  Reports LOH / POH / Frozen separately since those are
    ' independently tunable and the usual "is my LOH leaking?" question
    ' lives here.
    Public Function GetHeapSummary(pid As Integer,
                                   <Runtime.InteropServices.Out> ByRef err As String) As String
        err = ""
        Dim sb As New Text.StringBuilder()
        Try
            Using dt = Attach(pid)
                For Each info As ClrInfo In dt.ClrVersions
                    Dim runtime As ClrRuntime
                    Try
                        runtime = info.CreateRuntime()
                    Catch
                        Continue For
                    End Try
                    Using runtime
                        Dim h = runtime.Heap
                        sb.AppendLine($"CLR {SafeVersion(info)} ({info.Flavor})")
                        sb.AppendLine($"  Server GC    : {h.IsServer}")
                        sb.AppendLine($"  SubHeaps     : {h.SubHeaps.Length}")
                        sb.AppendLine($"  Segments     : {h.Segments.Length}")
                        sb.AppendLine()

                        Dim byKind As New Dictionary(Of String, ULong)()
                        For Each seg As ClrSegment In h.Segments
                            Dim k = seg.Kind.ToString()
                            If Not byKind.ContainsKey(k) Then byKind(k) = 0UL
                            byKind(k) += seg.Length
                        Next
                        sb.AppendLine("Committed bytes by segment kind")
                        sb.AppendLine("----------------------------------")
                        Dim total As ULong = 0UL
                        For Each kvp In byKind.OrderByDescending(Function(k) k.Value)
                            sb.AppendLine($"  {kvp.Key,-14} {kvp.Value,14:N0}")
                            total += kvp.Value
                        Next
                        sb.AppendLine($"  {"(total)",-14} {total,14:N0}")

                        If h.CanWalkHeap Then
                            sb.AppendLine()
                            sb.AppendLine("Walking heap for live-object totals...")
                            Dim liveCount As Long = 0
                            Dim liveBytes As ULong = 0UL
                            For Each obj In h.EnumerateObjects()
                                If obj.IsFree Then Continue For
                                liveCount += 1
                                liveBytes += obj.Size
                            Next
                            sb.AppendLine($"  Live objects : {liveCount:N0}")
                            sb.AppendLine($"  Live bytes   : {liveBytes:N0}")
                        Else
                            sb.AppendLine()
                            sb.AppendLine("(Heap is not walkable — skipping live-object scan.)")
                        End If

                        sb.AppendLine()
                    End Using
                Next
                Return sb.ToString()
            End Using
        Catch ex As Exception
            err = $"{ex.GetType().Name}: {ex.Message}"
            Return ""
        End Try
    End Function

    ' --- Pinned-root enumeration -------------------------------------
    ' Includes native-handle pins (GCHandle.Alloc(_, Pinned)), stack
    ' pins (fixed { }), and dependent-handle variants where applicable.
    ' A ballooning pinned set tends to correlate with native-interop code
    ' that forgets to Free its handles.
    Public Function EnumeratePinned(pid As Integer,
                                    <Runtime.InteropServices.Out> ByRef err As String) As String
        err = ""
        Dim sb As New Text.StringBuilder()
        Try
            Using dt = Attach(pid)
                For Each info As ClrInfo In dt.ClrVersions
                    Dim runtime As ClrRuntime
                    Try
                        runtime = info.CreateRuntime()
                    Catch
                        Continue For
                    End Try
                    Using runtime
                        sb.AppendLine($"Pinned roots — CLR {SafeVersion(info)}")
                        sb.AppendLine()
                        sb.AppendLine("Kind              Address            Object Type")
                        sb.AppendLine("----------------- ------------------ ----------------------------------")
                        Dim count As Integer = 0
                        For Each root In runtime.Heap.EnumerateRoots()
                            If Not root.IsPinned Then Continue For
                            Dim tyName = "(no type)"
                            Try
                                If root.Object.Type IsNot Nothing Then
                                    tyName = If(root.Object.Type.Name, tyName)
                                End If
                            Catch
                            End Try
                            sb.AppendLine($"{root.RootKind.ToString(),-17} 0x{root.Address:X16} {tyName}")
                            count += 1
                        Next
                        sb.AppendLine()
                        sb.AppendLine($"Total: {count} pinned root(s)")
                        sb.AppendLine()
                    End Using
                Next
                Return sb.ToString()
            End Using
        Catch ex As Exception
            err = $"{ex.GetType().Name}: {ex.Message}"
            Return ""
        End Try
    End Function

    ' --- Managed call stacks for every CLR thread --------------------
    ' Finalizer and GC threads called out explicitly; the rest get a full
    ' stack walk via ClrThread.EnumerateStackTrace().  Frames show
    ' module!type.method so operators can find managed code without
    ' needing PDBs loaded.
    Public Function GetManagedCallStacks(pid As Integer,
                                         <Runtime.InteropServices.Out> ByRef err As String) As String
        err = ""
        Dim sb As New Text.StringBuilder()
        Try
            Using dt = Attach(pid)
                For Each info As ClrInfo In dt.ClrVersions
                    Dim runtime As ClrRuntime
                    Try
                        runtime = info.CreateRuntime()
                    Catch
                        Continue For
                    End Try
                    Using runtime
                        sb.AppendLine($"Managed call stacks — CLR {SafeVersion(info)}  ({runtime.Threads.Length} thread(s))")
                        sb.AppendLine()
                        For Each th As ClrThread In runtime.Threads
                            If Not th.IsAlive Then Continue For
                            Dim tags As New List(Of String)
                            If th.IsFinalizer Then tags.Add("Finalizer")
                            If th.IsGc Then tags.Add("GC")
                            Dim tagStr = If(tags.Count = 0, "", " [" & String.Join(",", tags) & "]")
                            sb.AppendLine($"Thread OS={th.OSThreadId}  Managed={th.ManagedThreadId}  State={th.GCMode}{tagStr}")

                            Dim frameCount As Integer = 0
                            For Each frame As ClrStackFrame In th.EnumerateStackTrace()
                                Dim line As String
                                If frame.Method IsNot Nothing Then
                                    Dim modName = If(frame.Method.Type?.Module?.AssemblyName, "?")
                                    Dim typeName = If(frame.Method.Type?.Name, "?")
                                    Dim methName = If(frame.Method.Name, "?")
                                    line = $"  0x{frame.InstructionPointer:X16}  {modName}!{typeName}.{methName}"
                                Else
                                    line = $"  0x{frame.InstructionPointer:X16}  {If(frame.FrameName, frame.Kind.ToString())}"
                                End If
                                sb.AppendLine(line)
                                frameCount += 1
                                If frameCount >= 256 Then
                                    sb.AppendLine("  (truncated at 256 frames)")
                                    Exit For
                                End If
                            Next
                            If frameCount = 0 Then
                                sb.AppendLine("  (no managed frames)")
                            End If
                            sb.AppendLine()
                        Next
                    End Using
                Next
                Return sb.ToString()
            End Using
        Catch ex As Exception
            err = $"{ex.GetType().Name}: {ex.Message}"
            Return ""
        End Try
    End Function

End Module
