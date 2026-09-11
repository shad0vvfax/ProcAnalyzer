Imports System.Collections.Concurrent
Imports System.Collections.ObjectModel
Imports System.IO
Imports System.Text
Imports System.Threading
Imports System.Threading.Tasks

' API hash resolver.  Malware routinely stores API names as 32-bit hashes to
' avoid exposing readable strings in the binary; at runtime it walks each
' loaded DLL's export table, hashes every export name, and compares.  Reverse
' the process: hash every export in a candidate DLL set and look for
' collisions against a user-provided target hash.
'
' Why the name-variant matrix (case × encoding × terminator) is not optional:
' real samples differ on every one of these details, and iterating the
' permutations is cheap next to the actual hashing loop, so we do it for the
' user rather than making them pick.  A single "algorithm" entry in the UI
' expands to (variants × algo) attempts per export.
Public Module ApiHashResolver

    ' ── Algorithms ────────────────────────────────────────────────────────────

    ' Explicit numeric values so persisted settings survive future reorderings.
    Public Enum HashAlgo
        Djb2Shift = 1        ' h = h*33 + c   (shift-add form: h = (h<<5)+h+c)
        Djb2Xor = 2          ' h = h*33 XOR c (common metasploit-style variant)
        Ror13Add = 3         ' hashing-by-ROR13-then-ADD, the classic MSF
        Crc32Bzip = 4        ' reflected 0xEDB88320 CRC-32, standard zlib/bzip variant
        Fnv1a32 = 5          ' FNV-1a 32-bit
        Adler32 = 6          ' straightforward, sometimes seen in loaders
        Custom = 100         ' user-driven; see CustomHashSpec
    End Enum

    ' Small "shape" spec for the Custom algorithm.  Enough to cover the
    ' 90%-case of "seed, per-byte op, then rotate", which is what almost every
    ' hand-rolled loader hash boils down to.
    Public Class CustomHashSpec
        Public Property Seed As UInteger = 0UI
        Public Property RotateBits As Integer = 13
        Public Property RotateLeft As Boolean = False       ' True = ROL, False = ROR
        Public Property MixOp As MixOperation = MixOperation.AddThenRotate
        Public Property CombineOp As Combine = Combine.Add  ' how byte is combined
        Public Property UpperCaseBeforeHash As Boolean = True

        Public Enum MixOperation
            AddThenRotate    ' h = rot(h + c)   (uncommon)
            RotateThenAdd    ' h = rot(h) + c   (ror13 shape)
            RotateThenXor    ' h = rot(h) XOR c
        End Enum

        Public Enum Combine
            Add
            Xor_
        End Enum
    End Class

    ' ── Name-variant matrix ───────────────────────────────────────────────────

    <Flags>
    Public Enum NameVariant As Integer
        None = 0
        AsIs = 1
        UpperCase = 2
        LowerCase = 4
        WithNullTerminator = 8
        AsUtf16Le = 16
        All = AsIs Or UpperCase Or LowerCase Or WithNullTerminator Or AsUtf16Le
    End Enum

    ' ── Public API ────────────────────────────────────────────────────────────

    Public Class Match
        Public Property Dll As String = ""
        Public Property FunctionName As String = ""
        Public Property Ordinal As UShort
        Public Property Algorithm As HashAlgo
        Public Property VariantLabel As String = ""  ' human-readable "upper + null"
        Public Property Hash As UInteger
    End Class

    ' One parsed export entry.  Ordinal is preserved so callers that resolve
    ' by-ordinal (rather than by-name) can be shown the matching ordinal too.
    Public NotInheritable Class ExportEntry
        Public Property Name As String
        Public Property Ordinal As UShort
    End Class

    ' Runtime cache: parsed export lists per DLL path.  Keyed by the full path
    ' (canonicalized), so a repeat resolve against the same universe reuses
    ' the parsed exports rather than re-parsing every PE from disk.
    Private ReadOnly _exportCache As New Dictionary(Of String, IReadOnlyList(Of ExportEntry))(
        StringComparer.OrdinalIgnoreCase)
    ' In-flight parses.  Concurrent misses for the same path share one Lazy,
    ' so only one thread actually parses the PE while the rest await its
    ' value — no wasted duplicate parses under load.
    Private ReadOnly _pendingParses As New Dictionary(Of String, Lazy(Of IReadOnlyList(Of ExportEntry)))(
        StringComparer.OrdinalIgnoreCase)
    Private ReadOnly _cacheLock As New Object()

    ' Default DLL set is a compact list of "APIs malware actually resolves by
    ' hash" — kernel32/ntdll cover most loaders; the rest cover networking,
    ' registry, COM, and shell paths seen in real samples.  If a file doesn't
    ' exist it is silently skipped (SysWow64 vs System32 on x86, etc.).
    Private ReadOnly _defaultSystemDllNames As String() = {
        "kernel32.dll", "kernelbase.dll", "ntdll.dll", "user32.dll",
        "advapi32.dll", "ws2_32.dll", "wininet.dll", "urlmon.dll",
        "ole32.dll", "oleaut32.dll", "shell32.dll", "shlwapi.dll",
        "crypt32.dll", "bcrypt.dll", "psapi.dll", "iphlpapi.dll",
        "dnsapi.dll", "userenv.dll", "netapi32.dll", "wtsapi32.dll",
        "gdi32.dll", "msvcrt.dll"
    }

    ' Immutable view of the default DLL name list.  Backed by a private
    ' mutable array so callers can't rewrite entries out from under us.
    Public ReadOnly DefaultSystemDllNames As IReadOnlyList(Of String) =
        New ReadOnlyCollection(Of String)(_defaultSystemDllNames)

    ' Returns absolute paths for the default DLL set that actually exist on
    ' this system.  Uses System32 (matches the loader's search order for the
    ' 64-bit host process this app runs as).
    Public Function GetDefaultSystemDllPaths() As List(Of String)
        Dim sys32 As String = Environment.GetFolderPath(Environment.SpecialFolder.System)
        Dim paths As New List(Of String)()
        For Each name In DefaultSystemDllNames
            Dim full As String = Path.Combine(sys32, name)
            If File.Exists(full) Then paths.Add(full)
        Next
        Return paths
    End Function

    ' Returns absolute paths under SysWOW64 (the 32-bit system directory on
    ' 64-bit Windows) for the default DLL set that actually exist.  Used
    ' when the target being analyzed is a 32-bit process — its export
    ' tables come from SysWOW64\* even though the export NAMES are usually
    ' identical to their System32 counterparts.  On 32-bit Windows this
    ' returns the same paths as GetDefaultSystemDllPaths.
    Public Function GetSysWow64DllPaths() As List(Of String)
        Dim sysx86 As String = Environment.GetFolderPath(Environment.SpecialFolder.SystemX86)
        Dim paths As New List(Of String)()
        For Each name In DefaultSystemDllNames
            Dim full As String = Path.Combine(sysx86, name)
            If File.Exists(full) Then paths.Add(full)
        Next
        Return paths
    End Function

    ' True when SysWOW64 is a distinct directory from System32 (i.e. we're
    ' on 64-bit Windows).  UI uses this to decide whether to offer the
    ' SysWOW64 scope — on 32-bit Windows the scope would duplicate System32
    ' and just clutter the picker.
    Public Function HasDistinctSysWow64() As Boolean
        Dim sys32 As String = Environment.GetFolderPath(Environment.SpecialFolder.System)
        Dim sysx86 As String = Environment.GetFolderPath(Environment.SpecialFolder.SystemX86)
        Return Not String.Equals(sys32, sysx86, StringComparison.OrdinalIgnoreCase)
    End Function

    ' Load-and-cache one DLL's export names.  Runs the PE parser once per
    ' path per app session, then reuses.  Forwarders are kept (the forwarder
    ' string is not hashed; the exported name is what the target hashes).
    '
    ' Concurrency: concurrent callers for the same uncached path share one
    ' Lazy(Of ...), so only one thread parses the PE.  Failed or empty parses
    ' are NOT cached — a transient IO / permissions error won't stick for the
    ' rest of the session.
    Public Function GetExportsFor(dllPath As String) As IReadOnlyList(Of ExportEntry)
        If String.IsNullOrWhiteSpace(dllPath) Then Return Array.Empty(Of ExportEntry)()

        Dim canon As String
        Try
            canon = Path.GetFullPath(dllPath)
        Catch
            canon = dllPath
        End Try

        SyncLock _cacheLock
            Dim cached As IReadOnlyList(Of ExportEntry) = Nothing
            If _exportCache.TryGetValue(canon, cached) Then Return cached
        End SyncLock

        Dim lazy As Lazy(Of IReadOnlyList(Of ExportEntry)) = Nothing
        SyncLock _cacheLock
            Dim cached As IReadOnlyList(Of ExportEntry) = Nothing
            If _exportCache.TryGetValue(canon, cached) Then Return cached
            If Not _pendingParses.TryGetValue(canon, lazy) Then
                lazy = New Lazy(Of IReadOnlyList(Of ExportEntry))(
                    Function() ParseExportsFromDisk(canon),
                    LazyThreadSafetyMode.ExecutionAndPublication)
                _pendingParses(canon) = lazy
            End If
        End SyncLock

        Dim result As IReadOnlyList(Of ExportEntry)
        Try
            result = lazy.Value
        Catch ex As Exception
            AppUtils.Log("ApiHashResolver", $"failed to parse '{canon}': {ex.Message}")
            result = Array.Empty(Of ExportEntry)()
        End Try

        SyncLock _cacheLock
            _pendingParses.Remove(canon)
            ' Only cache successful, non-empty parses.  Failures stay retryable.
            If result IsNot Nothing AndAlso result.Count > 0 Then
                _exportCache(canon) = result
            End If
        End SyncLock
        Return If(result, DirectCast(Array.Empty(Of ExportEntry)(), IReadOnlyList(Of ExportEntry)))
    End Function

    Private Function ParseExportsFromDisk(canonPath As String) As IReadOnlyList(Of ExportEntry)
        Dim list As New List(Of ExportEntry)()
        Dim pe = PeInspector.ParsePe(canonPath)
        If pe IsNot Nothing AndAlso pe.ExportDirectory IsNot Nothing Then
            For Each fn In pe.ExportDirectory.Functions
                If Not String.IsNullOrEmpty(fn.Name) Then
                    list.Add(New ExportEntry With {.Name = fn.Name, .Ordinal = fn.Ordinal})
                End If
            Next
        End If
        Return list
    End Function

    Public Sub ClearCache()
        SyncLock _cacheLock
            _exportCache.Clear()
            _pendingParses.Clear()
        End SyncLock
    End Sub

    ' The core.  Given a target hash, an algorithm, a variant mask, and a set
    ' of DLL paths, hash every export in every allowed name variant and
    ' collect exact hits.  Returned list is sorted by DLL then function name.
    '
    ' Parallelized across DLLs — the hashing primitives are pure and the
    ' export cache's fast path is a lock-only-during-lookup read.
    '
    ' Runs synchronously; callers wrap in Task.Run for UI-thread responsiveness.
    Public Function Resolve(target As UInteger,
                            algo As HashAlgo,
                            variants As NameVariant,
                            dllPaths As IEnumerable(Of String),
                            Optional customSpec As CustomHashSpec = Nothing) As List(Of Match)

        Dim results As New List(Of Match)()
        If dllPaths Is Nothing Then Return results
        If variants = NameVariant.None Then variants = NameVariant.AsIs

        Dim paths = dllPaths.ToList()
        Dim bag As New ConcurrentBag(Of Match)()

        Parallel.ForEach(paths,
            Sub(dllPath)
                Dim exports = GetExportsFor(dllPath)
                If exports Is Nothing OrElse exports.Count = 0 Then Return

                Dim shortName As String = Path.GetFileNameWithoutExtension(dllPath)

                For Each entry In exports
                    Dim name = entry.Name
                    Dim ordinal = entry.Ordinal
                    For Each variantPair In EnumerateVariants(name, variants)
                        Dim variantLabel As String = variantPair.Item1
                        Dim data As Byte() = variantPair.Item2

                        Dim h As UInteger = HashBytes(data, algo, customSpec)
                        If h = target Then
                            bag.Add(New Match With {
                                .Dll = shortName,
                                .FunctionName = name,
                                .Ordinal = ordinal,
                                .Algorithm = algo,
                                .VariantLabel = variantLabel,
                                .Hash = h
                            })
                        End If
                    Next
                Next
            End Sub)

        results.AddRange(bag)
        results.Sort(Function(a, b)
                         Dim c As Integer = String.Compare(a.Dll, b.Dll, StringComparison.OrdinalIgnoreCase)
                         If c <> 0 Then Return c
                         Return String.Compare(a.FunctionName, b.FunctionName, StringComparison.OrdinalIgnoreCase)
                     End Function)
        Return results
    End Function

    ' Convenience overload: hash every export under every algorithm in every
    ' variant, all at once.  Useful for the "I don't know the algorithm" case
    ' where the user just wants to find the hash somewhere.  Expensive on
    ' large universes; callers should prefer the single-algo overload if they
    ' know which one to run.
    Public Function ResolveAllAlgorithms(target As UInteger,
                                          variants As NameVariant,
                                          dllPaths As IEnumerable(Of String),
                                          Optional customSpec As CustomHashSpec = Nothing) As List(Of Match)
        Dim all As New List(Of Match)()
        ' Enumerate every declared algorithm so new HashAlgo values are picked
        ' up automatically.  Custom is skipped unless the caller supplied a spec.
        For Each a As HashAlgo In [Enum].GetValues(GetType(HashAlgo))
            If a = HashAlgo.Custom Then Continue For
            all.AddRange(Resolve(target, a, variants, dllPaths, customSpec))
        Next
        If customSpec IsNot Nothing Then
            all.AddRange(Resolve(target, HashAlgo.Custom, variants, dllPaths, customSpec))
        End If
        Return all
    End Function

    ' ── Hashing primitives ────────────────────────────────────────────────────

    Public Function HashBytes(data As Byte(), algo As HashAlgo,
                              Optional customSpec As CustomHashSpec = Nothing) As UInteger
        ' Empty/Nothing is treated as a zero-length buffer.  Each primitive
        ' returns the algorithm-correct empty value naturally (5381 for djb2,
        ' 0x811C9DC5 for FNV-1a, 1 for Adler-32, 0 for CRC-32 / Ror13Add,
        ' spec.Seed for Custom).  Do NOT short-circuit to 0 — that lies about
        ' every algorithm except CRC-32 and Ror13Add.
        If data Is Nothing Then data = Array.Empty(Of Byte)()
        Select Case algo
            Case HashAlgo.Djb2Shift : Return Djb2Shift(data)
            Case HashAlgo.Djb2Xor : Return Djb2Xor(data)
            Case HashAlgo.Ror13Add : Return Ror13Add(data)
            Case HashAlgo.Crc32Bzip : Return Crc32(data)
            Case HashAlgo.Fnv1a32 : Return Fnv1a(data)
            Case HashAlgo.Adler32 : Return Adler32Bytes(data)
            Case HashAlgo.Custom
                If customSpec Is Nothing Then Return 0UI
                Return CustomHash(data, customSpec)
            Case Else : Return 0UI
        End Select
    End Function

    ' Note: VB.NET arithmetic is checked by default, so a bare `h*33 + c` on a
    ' UInteger throws OverflowException the moment the hash rolls past 2^32.
    ' Every hash below carries the running value in a ULong and masks to 32
    ' bits after each op — that's the standard "unsigned wrap" idiom, and it
    ' matches how the target algorithms behave in C/assembly.

    Private Const Mask32 As ULong = &HFFFFFFFFUL

    Private Function Djb2Shift(data As Byte()) As UInteger
        Dim h As ULong = 5381UL
        For Each b As Byte In data
            h = ((h << 5) + h + CULng(b)) And Mask32
        Next
        Return CUInt(h)
    End Function

    Private Function Djb2Xor(data As Byte()) As UInteger
        Dim h As ULong = 5381UL
        For Each b As Byte In data
            h = (((h << 5) + h) Xor CULng(b)) And Mask32
        Next
        Return CUInt(h)
    End Function

    Private Function Ror13Add(data As Byte()) As UInteger
        Dim h As ULong = 0UL
        For Each b As Byte In data
            h = CULng(Ror(CUInt(h), 13))
            h = (h + CULng(b)) And Mask32
        Next
        Return CUInt(h)
    End Function

    Private Function Fnv1a(data As Byte()) As UInteger
        Dim h As ULong = 2166136261UL         ' FNV-1a 32-bit offset basis
        For Each b As Byte In data
            h = h Xor CULng(b)
            h = (h * 16777619UL) And Mask32     ' FNV-1a 32-bit prime
        Next
        Return CUInt(h)
    End Function

    Private Function Adler32Bytes(data As Byte()) As UInteger
        Dim a As ULong = 1UL
        Dim b As ULong = 0UL
        For Each x As Byte In data
            a = (a + CULng(x)) Mod 65521UL
            b = (b + a) Mod 65521UL
        Next
        Return CUInt((b << 16) Or a)
    End Function

    ' Reflected CRC-32 with polynomial 0xEDB88320 (standard zlib/bzip form).
    Private ReadOnly _crc32Table As UInteger() = BuildCrc32Table()

    Private Function BuildCrc32Table() As UInteger()
        Dim tbl(255) As UInteger
        For i As Integer = 0 To 255
            Dim c As UInteger = CUInt(i)
            For k As Integer = 0 To 7
                If (c And 1UI) <> 0UI Then
                    c = (c >> 1) Xor &HEDB88320UI
                Else
                    c >>= 1
                End If
            Next
            tbl(i) = c
        Next
        Return tbl
    End Function

    Private Function Crc32(data As Byte()) As UInteger
        Dim c As UInteger = &HFFFFFFFFUI
        For Each b As Byte In data
            c = _crc32Table((c Xor CUInt(b)) And &HFFUI) Xor (c >> 8)
        Next
        Return c Xor &HFFFFFFFFUI
    End Function

    Private Function CustomHash(data As Byte(), spec As CustomHashSpec) As UInteger
        Dim h As UInteger = spec.Seed
        For Each b As Byte In data
            Dim c As UInteger = CUInt(b)
            Select Case spec.MixOp
                Case CustomHashSpec.MixOperation.RotateThenAdd
                    h = If(spec.RotateLeft, Rol(h, spec.RotateBits), Ror(h, spec.RotateBits))
                    h = Combine(h, c, spec.CombineOp)
                Case CustomHashSpec.MixOperation.RotateThenXor
                    h = If(spec.RotateLeft, Rol(h, spec.RotateBits), Ror(h, spec.RotateBits))
                    h = h Xor c
                Case CustomHashSpec.MixOperation.AddThenRotate
                    h = Combine(h, c, spec.CombineOp)
                    h = If(spec.RotateLeft, Rol(h, spec.RotateBits), Ror(h, spec.RotateBits))
            End Select
        Next
        Return h
    End Function

    Private Function Combine(h As UInteger, c As UInteger, op As CustomHashSpec.Combine) As UInteger
        Select Case op
            Case CustomHashSpec.Combine.Add
                ' Widen to ULong then mask so the add wraps modulo 2^32
                ' instead of tripping VB.NET's checked-arithmetic overflow.
                Return CUInt((CULng(h) + CULng(c)) And Mask32)
            Case CustomHashSpec.Combine.Xor_ : Return h Xor c
            Case Else : Return CUInt((CULng(h) + CULng(c)) And Mask32)
        End Select
    End Function

    Private Function Ror(v As UInteger, n As Integer) As UInteger
        n = ((n Mod 32) + 32) Mod 32
        If n = 0 Then Return v
        Return (v >> n) Or (v << (32 - n))
    End Function

    Private Function Rol(v As UInteger, n As Integer) As UInteger
        n = ((n Mod 32) + 32) Mod 32
        If n = 0 Then Return v
        Return (v << n) Or (v >> (32 - n))
    End Function

    ' ── Variant expansion ─────────────────────────────────────────────────────
    '
    ' Yields (label, bytes) tuples for every enabled variant.  The label is
    ' surfaced in the results grid so the user can see which permutation
    ' matched — that's the whole reason the matrix exists.

    Private Iterator Function EnumerateVariants(name As String, mask As NameVariant) _
        As IEnumerable(Of Tuple(Of String, Byte()))

        Dim caseForms As New List(Of Tuple(Of String, String))()
        If (mask And NameVariant.AsIs) <> 0 Then caseForms.Add(Tuple.Create("as-is", name))
        If (mask And NameVariant.UpperCase) <> 0 Then caseForms.Add(Tuple.Create("upper", name.ToUpperInvariant()))
        If (mask And NameVariant.LowerCase) <> 0 Then caseForms.Add(Tuple.Create("lower", name.ToLowerInvariant()))
        If caseForms.Count = 0 Then caseForms.Add(Tuple.Create("as-is", name))

        ' Drop case forms that produce the exact same bytes as an earlier one
        ' (e.g. "KERNEL32" upper == as-is).  Keeps the first label — "as-is"
        ' wins when it's the duplicate — so the reported VariantLabel matches
        ' the user's mental model of "what did the target actually hash".
        Dim seen As New HashSet(Of String)(StringComparer.Ordinal)
        Dim deduped As New List(Of Tuple(Of String, String))(caseForms.Count)
        For Each cf In caseForms
            If seen.Add(cf.Item2) Then deduped.Add(cf)
        Next
        caseForms = deduped

        Dim withNull As Boolean = (mask And NameVariant.WithNullTerminator) <> 0
        Dim asUtf16 As Boolean = (mask And NameVariant.AsUtf16Le) <> 0

        For Each cf In caseForms
            Dim caseLabel As String = cf.Item1
            Dim text As String = cf.Item2

            ' ASCII, no terminator
            Yield Tuple.Create($"{caseLabel} · ascii", Encoding.ASCII.GetBytes(text))

            If withNull Then
                Dim raw As Byte() = Encoding.ASCII.GetBytes(text)
                Dim padded(raw.Length) As Byte
                Buffer.BlockCopy(raw, 0, padded, 0, raw.Length)
                Yield Tuple.Create($"{caseLabel} · ascii+null", padded)
            End If

            If asUtf16 Then
                Yield Tuple.Create($"{caseLabel} · utf16le", Encoding.Unicode.GetBytes(text))
                If withNull Then
                    Dim raw As Byte() = Encoding.Unicode.GetBytes(text)
                    Dim padded(raw.Length + 1) As Byte
                    Buffer.BlockCopy(raw, 0, padded, 0, raw.Length)
                    Yield Tuple.Create($"{caseLabel} · utf16le+null", padded)
                End If
            End If
        Next
    End Function

    ' ── Human-readable ────────────────────────────────────────────────────────

    Public Function AlgorithmDisplayName(a As HashAlgo) As String
        Select Case a
            Case HashAlgo.Djb2Shift : Return "djb2 (h*33 + c)"
            Case HashAlgo.Djb2Xor : Return "djb2 (h*33 XOR c)"
            Case HashAlgo.Ror13Add : Return "ror13-add (MSF)"
            Case HashAlgo.Crc32Bzip : Return "CRC-32 (0xEDB88320)"
            Case HashAlgo.Fnv1a32 : Return "FNV-1a 32-bit"
            Case HashAlgo.Adler32 : Return "Adler-32"
            Case HashAlgo.Custom : Return "Custom"
            Case Else : Return a.ToString()
        End Select
    End Function

End Module
