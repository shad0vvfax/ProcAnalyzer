Option Strict On
Option Infer On

Imports System.Runtime.InteropServices
Imports System.Text
Imports System.Text.RegularExpressions

' Recovers as much of a manually-mapped DLL export's signature as we can
' without a PDB — for the "Reverse Params (Manual Mapped)" context menu on
' the Function view.  Two tiers, tried in order:
'
'   Tier 1 — Demangle.  MSVC-mangled names (leading "?") encode the entire
'     signature: return type, calling convention, and each parameter type.
'     UnDecorateSymbolName round-trips them into a printable form we then
'     parse into a ResolvedFunction.  Full types, high confidence, ~zero
'     cost.  Covers most C++ code shipped with default MSVC settings —
'     COM, ATL/WRL, DirectX, and virtually every non-`extern "C"` custom
'     DLL.
'
'   Tier 2 — Prologue analysis.  For extern "C" (unmangled) names, static-
'     decodes the target's first ~60 instructions in the target process's
'     memory via Iced, watching which of RCX/RDX/R8/R9 (int/pointer args)
'     and XMM0-3 (float args) are read before written, plus reads from
'     [rsp+28h..] for stack args >= arg 5.  Also tallies pointer-shaped
'     dereferences (`[rcx+N]` etc.) to distinguish "probably a pointer"
'     from "probably an integer" at each argument slot.  Yields an arg
'     COUNT with high confidence and coarse per-arg TYPE hints (void* /
'     LONG_PTR / double) — enough to prefill the RunTargetPtr template
'     with the right number of placeholders so the compiler stops
'     rejecting the call.
Public Module ExportReverser

    ' What produced the ResolvedFunction, for the UI to badge the result.
    Public Enum ReverseMethod
        None
        Demangle
        Prologue
    End Enum

    Public Class ReverseResult
        Public Property [Function] As SymbolResolver.ResolvedFunction
        Public Property Method As ReverseMethod = ReverseMethod.None
        Public Property Notes As String = ""
    End Class

    ' ─────────────────────────────────────────────────────────────────────
    ' Tier 1: demangle a MSVC-mangled export name into a ResolvedFunction.
    ' Returns Nothing for non-mangled inputs (bare C names) so the caller
    ' can fall back to Tier 2 without a second string test.
    ' ─────────────────────────────────────────────────────────────────────
    Public Function TryReverseByDemangling(rawName As String,
                                            rva As UInteger,
                                            paramParser As Func(Of String, List(Of SymbolResolver.ResolvedParameter)),
                                            debugAction As Action(Of String)) As ReverseResult
        If String.IsNullOrEmpty(rawName) OrElse Not rawName.StartsWith("?") Then Return Nothing

        Dim demangled = SymbolResolver.DemangleMsvc(rawName)
        ' DemangleMsvc returns the input unchanged on failure — if that's what
        ' we got back, UnDecorateSymbolName rejected it and there is nothing
        ' more we can extract from the mangled bytes alone.
        If demangled Is Nothing OrElse demangled = rawName Then
            AppUtils.DebugLog("ExportReverser", $"DemangleMsvc could not decode '{rawName}'.", debugAction)
            Return Nothing
        End If

        Dim rf As New SymbolResolver.ResolvedFunction With {.RVA = rva}
        SplitReturnAndName(demangled, rf)
        ' A paramParser returning Nothing (parse failure, unexpected shape)
        ' would NRE the debug log below and anyone reading rf.Parameters.Count
        ' downstream — fall back to an empty list so Tier 1 still delivers a
        ' usable return type + name even when args couldn't be split.
        rf.Parameters = If(paramParser(demangled), New List(Of SymbolResolver.ResolvedParameter)())

        AppUtils.DebugLog("ExportReverser",
            $"demangled '{rawName}' → {rf.ReturnType} {rf.Name}({rf.Parameters.Count} params)",
            debugAction)

        Return New ReverseResult With {
            .Function = rf,
            .Method = ReverseMethod.Demangle,
            .Notes = "Types recovered from the MSVC-mangled export name."
        }
    End Function

    ' Splits the head of a demangled signature (everything before the
    ' outermost "(") into return type + fully-qualified name, tolerating
    ' access specifiers, calling conventions, and cv-qualifiers.
    Private Sub SplitReturnAndName(demangled As String, rf As SymbolResolver.ResolvedFunction)
        Dim parenOpen As Integer = FindTopLevelParen(demangled)
        Dim head As String = If(parenOpen >= 0, demangled.Substring(0, parenOpen).Trim(), demangled.Trim())

        ' Tokenize while respecting template brackets.  "std::basic_string
        ' <char, struct std::char_traits<char>, class std::allocator<char>>"
        ' contains commas-with-spaces that a naive split-on-space shatters
        ' into pieces, so the LAST token lands in the middle of a template
        ' ("long>::Bar") and rf.Name comes out garbage.  Collapse any run of
        ' whitespace inside <...>, [...] or (...) into the current token.
        Dim tokens As New List(Of String)()
        Dim sb As New StringBuilder()
        Dim depth As Integer = 0
        For Each c In head
            Select Case c
                Case "<"c, "["c, "("c
                    depth += 1
                    sb.Append(c)
                Case ">"c, "]"c, ")"c
                    If depth > 0 Then depth -= 1
                    sb.Append(c)
                Case " "c, ChrW(9)
                    If depth = 0 Then
                        If sb.Length > 0 Then
                            tokens.Add(sb.ToString())
                            sb.Clear()
                        End If
                    Else
                        sb.Append(c)
                    End If
                Case Else
                    sb.Append(c)
            End Select
        Next
        If sb.Length > 0 Then tokens.Add(sb.ToString())

        ' Access specifiers ("public:", "private:", "protected:"), storage
        ' ("static", "virtual"), calling conventions ("__cdecl" etc.) and
        ' "class"/"struct"/"union"/"enum" tags carry no signal for the
        ' Result-struct / call-site generation the template does later.
        Dim filtered = tokens.Where(Function(t)
                                        If t.EndsWith(":") Then Return False               ' public: / private:
                                        If t.StartsWith("__") Then Return False            ' __cdecl / __stdcall / __fastcall / __thiscall
                                        Select Case t
                                            Case "static", "virtual", "class", "struct",
                                                 "union", "enum", "const", "volatile"
                                                Return False
                                        End Select
                                        Return True
                                    End Function).ToList()

        If filtered.Count = 0 Then
            rf.Name = head
            rf.ReturnType = "?"
            Return
        End If

        rf.Name = filtered(filtered.Count - 1)
        rf.ReturnType = If(filtered.Count >= 2,
                           String.Join(" ", filtered.Take(filtered.Count - 1)),
                           "?")
    End Sub

    ' Finds the "(" that opens the real argument list in a demangled
    ' signature.  A function-pointer return type like
    '     "void (__cdecl*)(int) __cdecl Foo(args)"
    ' puts the first two "(" INSIDE the return type.  Tracking only <> / []
    ' depth (the previous implementation) made this function pick the first
    ' of those inner parens and SplitReturnAndName then mis-identified the
    ' name and return type.  We now also track "(" depth, and only accept a
    ' top-level "(" whose preceding non-space character is an identifier
    ' character (letter/digit/_/>) — the parens inside "(__cdecl*)" and
    ' "(int)" are preceded by " " and ")" respectively, so they're skipped.
    ' Known limitation: an "operator()" method whose demangling collides
    ' with this heuristic may still be mis-split.
    Private Function FindTopLevelParen(s As String) As Integer
        Dim bracketDepth As Integer = 0
        Dim parenDepth As Integer = 0
        For i As Integer = 0 To s.Length - 1
            Select Case s(i)
                Case "<"c, "["c
                    bracketDepth += 1
                Case ">"c, "]"c
                    If bracketDepth > 0 Then bracketDepth -= 1
                Case "("c
                    If bracketDepth = 0 AndAlso parenDepth = 0 Then
                        Dim prev As Char = If(i > 0, s(i - 1), " "c)
                        If Char.IsLetterOrDigit(prev) OrElse prev = "_"c OrElse prev = ">"c Then
                            Return i
                        End If
                    End If
                    parenDepth += 1
                Case ")"c
                    If parenDepth > 0 Then parenDepth -= 1
            End Select
        Next
        Return -1
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Tier 2: prologue static analysis.  Both entry points (target-memory /
    ' on-disk file) build an RvaByteReader closure that answers "give me N
    ' bytes at RVA X" and hand it to the shared walker.  The walker can
    ' then follow direct near calls into other functions in the same
    ' module without caring where the bytes physically come from — the
    ' recursion handles thin trampoline / pass-through wrappers whose
    ' prologue never explicitly touches every arg register (the caller
    ' forwards them unchanged to an inner function that actually uses
    ' them).  See AnalyzePrologueX64 for the propagation logic.
    ' ─────────────────────────────────────────────────────────────────────
    Private Const PrologueBytes As Integer = 256
    Private Const MaxRecurseDepth As Integer = 2

    ' "Give me N bytes at module-relative RVA X" — abstracts over disk vs
    ' target-memory so the walker's recursion into direct near calls
    ' doesn't care where the bytes physically live.  Returns Nothing when
    ' the RVA doesn't map (past EOF for disk, unreadable page for memory)
    ' or when the read fails outright.
    Private Delegate Function RvaByteReader(rva As UInteger, length As Integer) As Byte()

    Public Function TryReverseByPrologue(processId As Integer,
                                          remoteBase As ULong,
                                          rva As UInteger,
                                          functionName As String,
                                          debugAction As Action(Of String)) As ReverseResult
        ' Hoist a single process handle for the whole Tier-2 walk.  The
        ' walker's recursion can invoke the reader closure many times (one
        ' per prologue, plus up to MaxRecurseDepth helper prologues), and
        ' opening/closing a handle per read is both slow and noisy — EDRs
        ' flag high-rate OpenProcess calls as RPM reconnaissance.
        Dim hProcess = NativeMethods.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION Or PROCESS_VM_READ, False, CUInt(processId))
        If hProcess = IntPtr.Zero Then
            AppUtils.DebugLog("ExportReverser",
                $"OpenProcess failed for PID {processId} (err {Marshal.GetLastWin32Error()})",
                debugAction)
            Return Nothing
        End If

        Try
            ' Read enough of the target's own PE headers to bound the module
            ' for in-range checks on call targets.
            Dim hdr As Byte() = ReadRemoteWithHandle(hProcess, remoteBase, 4096, debugAction)
            If hdr Is Nothing OrElse hdr.Length < &H80 Then
                AppUtils.DebugLog("ExportReverser",
                    $"could not read headers at 0x{remoteBase:X}", debugAction)
                Return Nothing
            End If
            Dim sizeOfImage As UInteger = ExtractSizeOfImage(hdr)
            If sizeOfImage = 0UI Then
                AppUtils.DebugLog("ExportReverser",
                    $"could not extract SizeOfImage at 0x{remoteBase:X}", debugAction)
                Return Nothing
            End If

            Dim reader As RvaByteReader =
                Function(r As UInteger, len As Integer) As Byte()
                    Return ReadRemoteWithHandle(hProcess, remoteBase + CULng(r), len, debugAction)
                End Function

            Return BuildResultFromReader(rva, functionName, "target memory", sizeOfImage, reader, debugAction)
        Finally
            NativeMethods.CloseHandle(hProcess)
        End Try
    End Function

    ' File-backed twin.  For regular (loader-mapped) DLLs where the on-disk
    ' file is available, disk bytes are preferable to remote-memory bytes:
    ' no possibility of EDR / hotpatch inline hooks having rewritten the
    ' prologue between load and now.  Same walker, same limits, same
    ' output shape, and — importantly — the same recursion behaviour on
    ' direct near calls into helpers within the same DLL.
    Public Function TryReverseByPrologueFromFile(dllPath As String,
                                                  rva As UInteger,
                                                  functionName As String,
                                                  debugAction As Action(Of String)) As ReverseResult
        If String.IsNullOrEmpty(dllPath) OrElse Not System.IO.File.Exists(dllPath) Then
            AppUtils.DebugLog("ExportReverser", $"DLL not found on disk: '{dllPath}'", debugAction)
            Return Nothing
        End If

        Dim pe = PeInspector.ParsePe(dllPath)
        If pe Is Nothing OrElse Not pe.IsValidPe Then
            AppUtils.DebugLog("ExportReverser", $"PE parse failed for '{dllPath}': {pe?.ParseError}", debugAction)
            Return Nothing
        End If

        Dim sizeOfImage As UInteger = pe.OptionalHeader.SizeOfImage

        ' Capture pe so the closure can be reused for follow-the-call reads.
        Dim peSnap = pe
        Dim headerSize As UInteger = peSnap.OptionalHeader.SizeOfHeaders
        Dim reader As RvaByteReader =
            Function(r As UInteger, len As Integer) As Byte()
                ' PeInspector.RvaToOffset(r) returns -1 for the header region
                ' (RVA 0 .. first section's VA) because the headers aren't a
                ' section.  But the file layout has `file_offset == RVA` for
                ' everything inside SizeOfHeaders, so treat that region as a
                ' pass-through.  TryBuildIatMap needs this to read the DOS +
                ' PE + data directory headers starting at RVA 0.
                Dim off As Integer
                If r < headerSize Then
                    off = CInt(r)
                Else
                    off = peSnap.RvaToOffset(r)
                    If off < 0 Then Return Nothing
                End If
                Dim actual As Integer = Math.Min(len, peSnap.FileBytes.Length - off)
                If actual <= 0 Then Return Nothing
                Dim buf(actual - 1) As Byte
                Array.Copy(peSnap.FileBytes, off, buf, 0, actual)
                Return buf
            End Function

        Return BuildResultFromReader(rva, functionName, "disk", sizeOfImage, reader, debugAction)
    End Function

    ' Pulls IMAGE_NT_HEADERS.OptionalHeader.SizeOfImage from a byte slice
    ' that starts at the DOS header.  Used for the target-memory path so
    ' AnalyzePrologueX64 knows the module's high boundary for the "call
    ' target still in this module?" check.
    Private Function ExtractSizeOfImage(hdr As Byte()) As UInteger
        Try
            If hdr Is Nothing OrElse hdr.Length < &H80 Then Return 0UI
            If hdr(0) <> &H4D OrElse hdr(1) <> &H5A Then Return 0UI      ' MZ
            Dim e_lfanew As Integer = BitConverter.ToInt32(hdr, &H3C)
            If e_lfanew <= 0 OrElse e_lfanew + &H58 > hdr.Length Then Return 0UI
            If hdr(e_lfanew) <> &H50 OrElse hdr(e_lfanew + 1) <> &H45 Then Return 0UI   ' PE
            ' Optional header's SizeOfImage lives at offset 0x50 (both PE32 and PE32+).
            Return BitConverter.ToUInt32(hdr, e_lfanew + &H50)
        Catch
            Return 0UI
        End Try
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Win32-API signature hints.  Used by the prologue walker when it
    ' resolves a `call qword ptr [rip+disp]` (or tail-call JMP) into an
    ' import table entry — the callee's arg types propagate back to the
    ' CURRENT function's RCX/RDX/R8/R9 via the argSource flow tracker.
    '
    ' Keep this small on purpose.  The payoff is overwhelmingly in the
    ' string/handle APIs that CRT-less wrappers like DllMsgBox !ShowMessageW
    ' forward to — covering 2000+ APIs would be a type-DB effort of its own.
    ' Nothing in a slot means "don't override whatever the prologue walker
    ' would have guessed on its own".
    Private ReadOnly WellKnownApis As New Dictionary(Of String, String()) From {
        {"MessageBoxA", New String() {"HWND", "LPCSTR", "LPCSTR", "UINT"}},
        {"MessageBoxW", New String() {"HWND", "LPCWSTR", "LPCWSTR", "UINT"}},
        {"MessageBoxExA", New String() {"HWND", "LPCSTR", "LPCSTR", "UINT"}},
        {"MessageBoxExW", New String() {"HWND", "LPCWSTR", "LPCWSTR", "UINT"}},
        {"OutputDebugStringA", New String() {"LPCSTR", Nothing, Nothing, Nothing}},
        {"OutputDebugStringW", New String() {"LPCWSTR", Nothing, Nothing, Nothing}},
        {"lstrlenA", New String() {"LPCSTR", Nothing, Nothing, Nothing}},
        {"lstrlenW", New String() {"LPCWSTR", Nothing, Nothing, Nothing}},
        {"lstrcpyA", New String() {"LPSTR", "LPCSTR", Nothing, Nothing}},
        {"lstrcpyW", New String() {"LPWSTR", "LPCWSTR", Nothing, Nothing}},
        {"lstrcatA", New String() {"LPSTR", "LPCSTR", Nothing, Nothing}},
        {"lstrcatW", New String() {"LPWSTR", "LPCWSTR", Nothing, Nothing}},
        {"lstrcmpA", New String() {"LPCSTR", "LPCSTR", Nothing, Nothing}},
        {"lstrcmpW", New String() {"LPCWSTR", "LPCWSTR", Nothing, Nothing}},
        {"lstrcmpiA", New String() {"LPCSTR", "LPCSTR", Nothing, Nothing}},
        {"lstrcmpiW", New String() {"LPCWSTR", "LPCWSTR", Nothing, Nothing}},
        {"CreateFileA", New String() {"LPCSTR", "DWORD", "DWORD", "LPVOID"}},
        {"CreateFileW", New String() {"LPCWSTR", "DWORD", "DWORD", "LPVOID"}},
        {"LoadLibraryA", New String() {"LPCSTR", Nothing, Nothing, Nothing}},
        {"LoadLibraryW", New String() {"LPCWSTR", Nothing, Nothing, Nothing}},
        {"LoadLibraryExA", New String() {"LPCSTR", "HANDLE", "DWORD", Nothing}},
        {"LoadLibraryExW", New String() {"LPCWSTR", "HANDLE", "DWORD", Nothing}},
        {"GetModuleHandleA", New String() {"LPCSTR", Nothing, Nothing, Nothing}},
        {"GetModuleHandleW", New String() {"LPCWSTR", Nothing, Nothing, Nothing}},
        {"GetProcAddress", New String() {"HMODULE", "LPCSTR", Nothing, Nothing}},
        {"GetModuleFileNameA", New String() {"HMODULE", "LPSTR", "DWORD", Nothing}},
        {"GetModuleFileNameW", New String() {"HMODULE", "LPWSTR", "DWORD", Nothing}},
        {"WriteFile", New String() {"HANDLE", "LPCVOID", "DWORD", "LPDWORD"}},
        {"ReadFile", New String() {"HANDLE", "LPVOID", "DWORD", "LPDWORD"}},
        {"CreateProcessA", New String() {"LPCSTR", "LPSTR", "LPVOID", "LPVOID"}},
        {"CreateProcessW", New String() {"LPCWSTR", "LPWSTR", "LPVOID", "LPVOID"}},
        {"MultiByteToWideChar", New String() {"UINT", "DWORD", "LPCSTR", "INT"}},
        {"WideCharToMultiByte", New String() {"UINT", "DWORD", "LPCWSTR", "INT"}},
        {"FormatMessageA", New String() {"DWORD", "LPCVOID", "DWORD", "DWORD"}},
        {"FormatMessageW", New String() {"DWORD", "LPCVOID", "DWORD", "DWORD"}},
        {"RegOpenKeyExA", New String() {"HKEY", "LPCSTR", "DWORD", "REGSAM"}},
        {"RegOpenKeyExW", New String() {"HKEY", "LPCWSTR", "DWORD", "REGSAM"}},
        {"SetDllDirectoryA", New String() {"LPCSTR", Nothing, Nothing, Nothing}},
        {"SetDllDirectoryW", New String() {"LPCWSTR", Nothing, Nothing, Nothing}},
        {"ShellExecuteA", New String() {"HWND", "LPCSTR", "LPCSTR", "LPCSTR"}},
        {"ShellExecuteW", New String() {"HWND", "LPCWSTR", "LPCWSTR", "LPCWSTR"}}
    }

    ' ─────────────────────────────────────────────────────────────────────
    ' IAT resolution.  Parses the module's import directory via the same
    ' RvaByteReader the walker already uses, returning a map from
    ' IAT_entry_RVA → imported function name.
    '
    ' The walker consults this map when it sees `call qword ptr [rip+disp]`
    ' or `jmp qword ptr [rip+disp]` (tail-call pattern) — if the target
    ' resolves to an IAT entry whose name is in WellKnownApis, the types of
    ' that function's arg slots propagate back to the CURRENT function's own
    ' args via the argSource flow tracker inside AnalyzePrologueX64.
    '
    ' Returns Nothing when the module has no import directory, when the
    ' reader can't deliver headers, or when the import directory is torn
    ' (truncated / nonsense).  Callers treat "no map" as "no signature
    ' propagation" — the walker's existing heuristics still run unchanged.
    Private Function TryBuildIatMap(reader As RvaByteReader,
                                     debugAction As Action(Of String)) As Dictionary(Of UInteger, String)
        Try
            Dim hdr = reader(0UI, 4096)
            If hdr Is Nothing OrElse hdr.Length < &H80 Then Return Nothing
            If hdr(0) <> &H4D OrElse hdr(1) <> &H5A Then Return Nothing

            Dim e_lfanew As Integer = BitConverter.ToInt32(hdr, &H3C)
            If e_lfanew <= 0 OrElse e_lfanew + &H108 > hdr.Length Then Return Nothing
            If hdr(e_lfanew) <> &H50 OrElse hdr(e_lfanew + 1) <> &H45 Then Return Nothing

            Dim optHdrOff As Integer = e_lfanew + 24
            Dim magic As UShort = BitConverter.ToUInt16(hdr, optHdrOff)
            Dim isPe32Plus As Boolean
            If magic = &H20BUS Then
                isPe32Plus = True
            ElseIf magic = &H10BUS Then
                isPe32Plus = False
            Else
                Return Nothing
            End If
            ' DataDirectory[1] (Import) RVA/Size offsets diverge by magic.
            Dim importDirRvaOff As Integer = If(isPe32Plus, optHdrOff + 120, optHdrOff + 104)
            If importDirRvaOff + 8 > hdr.Length Then Return Nothing
            Dim importRva As UInteger = BitConverter.ToUInt32(hdr, importDirRvaOff)
            Dim importSize As UInteger = BitConverter.ToUInt32(hdr, importDirRvaOff + 4)
            If importRva = 0UI OrElse importSize = 0UI Then Return Nothing

            Dim thunkSize As Integer = If(isPe32Plus, 8, 4)
            Dim ordinalFlag As ULong = If(isPe32Plus, &H8000000000000000UL, &H80000000UL)

            Dim map As New Dictionary(Of UInteger, String)()

            ' IMAGE_IMPORT_DESCRIPTOR is 20 bytes.  Null-terminated by an
            ' all-zero descriptor.  Cap the walk at importSize to avoid
            ' runaway iteration when the terminator is missing (corrupt PE).
            Dim walked As Integer = 0
            Dim maxDescriptors As Integer = CInt(importSize \ 20UI) + 1
            Dim descRva As UInteger = importRva
            While walked < maxDescriptors
                Dim desc = reader(descRva, 20)
                If desc Is Nothing OrElse desc.Length < 20 Then Exit While

                Dim origFirstThunk As UInteger = BitConverter.ToUInt32(desc, 0)
                ' +12 Name (DLL name RVA), +16 FirstThunk (IAT RVA)
                Dim firstThunk As UInteger = BitConverter.ToUInt32(desc, 16)
                If origFirstThunk = 0UI AndAlso firstThunk = 0UI Then Exit While     ' terminator

                ' Prefer OriginalFirstThunk (ILT) for the names — it survives
                ' the OS loader overwriting FirstThunk with resolved VAs when
                ' the DLL is actually loaded.  Fall back to FirstThunk when
                ' the file is pre-loader (the common case for Tier 2 running
                ' against the on-disk file, where both thunks still carry
                ' the hint/name RVAs).
                Dim nameThunkRva As UInteger = If(origFirstThunk <> 0UI, origFirstThunk, firstThunk)
                Dim iatThunkRva As UInteger = firstThunk

                Dim idx As Integer = 0
                While True
                    Dim thunkOffRva As UInteger = nameThunkRva + CUInt(idx * thunkSize)
                    Dim thunkBytes = reader(thunkOffRva, thunkSize)
                    If thunkBytes Is Nothing OrElse thunkBytes.Length < thunkSize Then Exit While

                    Dim thunkVal As ULong =
                        If(isPe32Plus,
                           BitConverter.ToUInt64(thunkBytes, 0),
                           CULng(BitConverter.ToUInt32(thunkBytes, 0)))
                    If thunkVal = 0UL Then Exit While

                    ' Ordinal import: no name to look up; skip but keep going.
                    If (thunkVal And ordinalFlag) = 0UL Then
                        ' IMAGE_IMPORT_BY_NAME: +0 Hint (WORD), +2 NUL-term ASCII name.
                        Dim nameRva As UInteger = CUInt(thunkVal And &HFFFFFFFFUL)
                        Dim ibn = reader(nameRva, 256)
                        If ibn IsNot Nothing AndAlso ibn.Length > 3 Then
                            Dim endIdx As Integer = 2
                            While endIdx < ibn.Length AndAlso ibn(endIdx) <> 0
                                endIdx += 1
                            End While
                            If endIdx > 2 Then
                                Dim name As String = System.Text.Encoding.ASCII.GetString(ibn, 2, endIdx - 2)
                                Dim iatEntryRva As UInteger = iatThunkRva + CUInt(idx * thunkSize)
                                map(iatEntryRva) = name
                            End If
                        End If
                    End If

                    idx += 1
                    If idx > 8192 Then Exit While     ' belt-and-suspenders runaway guard
                End While

                descRva += 20UI
                walked += 1
            End While

            AppUtils.DebugLog("ExportReverser",
                $"IAT map built: {map.Count} imported entries", debugAction)
            Return map
        Catch ex As Exception
            AppUtils.DebugLog("ExportReverser",
                $"TryBuildIatMap failed: {ex.GetType().Name}: {ex.Message}", debugAction)
            Return Nothing
        End Try
    End Function

    ' Shared post-read step: seed a visited set, run the recursive walker
    ' with depth 0, wrap the summary in a ReverseResult.  Split out so both
    ' prologue entry points (remote memory / on-disk file) end up with
    ' identical ResolvedFunction shapes and identical debug-log framing.
    Private Function BuildResultFromReader(rva As UInteger,
                                            functionName As String,
                                            source As String,
                                            sizeOfImage As UInteger,
                                            reader As RvaByteReader,
                                            debugAction As Action(Of String)) As ReverseResult
        Dim visited As New HashSet(Of UInteger)()
        visited.Add(rva)

        ' Build the IAT map once per Tier-2 run — it's shared across the
        ' recursive descents, and parsing the import directory more than
        ' once would duplicate every RpmMM / file-read in the import walk.
        Dim iatMap = TryBuildIatMap(reader, debugAction)

        Dim signals = AnalyzePrologueX64(rva, reader, sizeOfImage, iatMap, visited, 0, debugAction)
        If signals Is Nothing Then
            AppUtils.DebugLog("ExportReverser",
                $"could not read prologue at RVA 0x{rva:X} (from {source})", debugAction)
            Return Nothing
        End If

        Dim summary = SummarizeSignals(signals)

        ' Name-suffix fallback.  Windows convention: a function whose
        ' exported name ends in 'A' takes an LPCSTR; ending in 'W' takes an
        ' LPCWSTR.  Thin wrappers around a Win32 API that the signature DB
        ' didn't cover still carry the suffix, so upgrade the FIRST
        ' remaining "LONG_PTR" arg to the right string type.  Only touch
        ' LONG_PTR (never float/double/void*/signature-DB-set types) so a
        ' known-correct slot is never clobbered by the heuristic.
        If summary.ArgCount > 0 AndAlso Not String.IsNullOrEmpty(functionName) Then
            Dim lastCh = functionName(functionName.Length - 1)
            Dim suffixType As String = Nothing
            If lastCh = "W"c Then
                suffixType = "LPCWSTR"
            ElseIf lastCh = "A"c Then
                suffixType = "LPCSTR"
            End If
            If suffixType IsNot Nothing Then
                For i As Integer = 0 To summary.ArgCount - 1
                    If summary.ArgTypes(i) = "LONG_PTR" Then
                        summary.ArgTypes(i) = suffixType
                        AppUtils.DebugLog("ExportReverser",
                            $"name-suffix heuristic: '{functionName}' → param{i} upgraded " &
                            $"LONG_PTR → {suffixType}", debugAction)
                        Exit For
                    End If
                Next
            End If
        End If

        Dim rf As New SymbolResolver.ResolvedFunction With {
            .Name = functionName,
            .RVA = rva,
            .ReturnType = summary.ReturnHint,
            .CallingConvention = "__cdecl"      ' cosmetic; x64 collapses everything to MS ABI
        }

        For i As Integer = 0 To summary.ArgCount - 1
            rf.Parameters.Add(New SymbolResolver.ResolvedParameter With {
                .Ordinal = i,
                .Name = $"param{i}",
                .TypeName = summary.ArgTypes(i)
            })
        Next

        AppUtils.DebugLog("ExportReverser",
            $"prologue analysis for '{functionName}' at RVA 0x{rva:X} " &
            $"(from {source}) → {summary.ArgCount} args, hint '{summary.ReturnHint}'", debugAction)

        Dim notes As String
        If signals.IsSyscallStub Then
            ' Syscall stubs land here inevitably (1 arg detected, or 0), and
            ' the number is meaningless — the real arg count went to the
            ' kernel unread by the user-mode code.  Every Nt*/Zw*/Rtl*/Ldr*
            ' has a proper signature in phnt, so route the user there.
            AppUtils.DebugLog("ExportReverser",
                $"'{functionName}' is a SYSCALL stub — user-mode prologue " &
                "cannot reveal the real arg count; use Resolve This Function (phnt covers all Nt*/Zw*/Rtl*/Ldr*).",
                debugAction)
            notes = "SYSCALL stub — user-mode prologue can't reveal the real arg count. " &
                    "Use Resolve This Function (phnt has every Nt*/Zw*/Rtl*/Ldr*)."
        Else
            notes = "Argument COUNT is high-confidence; TYPES come from IAT-call signature matching, name-suffix heuristics (A/W), or prologue inference (void*/LONG_PTR/double). Edit them if you know better."
        End If

        Return New ReverseResult With {
            .Function = rf,
            .Method = ReverseMethod.Prologue,
            .Notes = notes
        }
    End Function

    ' Raw arg-register / stack-arg signals from one function's prologue —
    ' the shape returned by AnalyzePrologueX64 before final formatting.
    ' Kept as a class (not structure) so recursion can mutate and return
    ' by reference without VB's structure-value-copy semantics.
    Private Class ArgSignals
        Public ReadBeforeWrite As Boolean() = New Boolean(3) {}    ' RCX/RDX/R8/R9
        Public Written As Boolean() = New Boolean(3) {}
        Public XmmReadBeforeWrite As Boolean() = New Boolean(3) {} ' XMM0..3
        Public XmmWritten As Boolean() = New Boolean(3) {}
        Public PointerLike As Boolean() = New Boolean(3) {}
        ' Per-XMM-slot single-precision flag — true if we saw a `ss` variant
        ' (movss/addss/mulss/subss/divss/comiss/ucomiss/cvtsi2ss/cvtss2sd...)
        ' touching that slot, false otherwise.  SummarizeSignals surfaces
        ' this as "float" vs "double".
        Public XmmIsSingle As Boolean() = New Boolean(3) {}
        ' True for arg regs whose usage was contributed by a recursive
        ' pass into an inner function — i.e. the current function's own
        ' prologue never read the register, but a callee that received
        ' it did.  In real Windows code, pass-through args are more
        ' often pointer/handle than raw integer, so SummarizeSignals
        ' leans toward void* over LONG_PTR when this bit is set.
        Public RecursionOnly As Boolean() = New Boolean(3) {}
        Public MaxStackArgIdx As Integer = -1
        Public ReturnUsesRax As Boolean
        Public ReturnUsesXmm0 As Boolean
        ' True when the walker saw `syscall` or `int 2Eh` in the prologue.
        ' Nt*/Zw*/Rtl*/Ldr* stubs pass their args straight to the kernel
        ' without any user-mode register touch beyond `mov r10, rcx`, so
        ' the arg count coming out of the walker is structurally 1 no
        ' matter how many args the real syscall takes.  BuildResultFrom
        ' Reader surfaces a hint pointing the user at Resolve for these.
        Public IsSyscallStub As Boolean
        ' Instruction count the walker actually processed (hit MaxInstrs or
        ' terminated earlier at ret/jmp/call).  Used by the leaf-guard
        ' heuristic — a sub-10-instruction body that reads at most RCX and
        ' nothing else looks like __security_check_cookie / __CheckForDebugger
        ' JustMyCode and we don't want its RCX read to leak into the caller.
        Public InstructionsWalked As Integer
        Public EndedAtRet As Boolean
        ' True when this prologue matches the MSVC-style parameter-guard
        ' shape (small leaf body, at most RCX touched, no XMM / stack / arg
        ' propagation).  Callers skip merging the guard's incidental RCX
        ' read into their own signals.
        Public IsLeafGuardShape As Boolean
        ' Per-arg-slot type OVERRIDE, set when the walker resolves a call /
        ' tail-jmp through the IAT to a known Win32 API and the argSource
        ' flow tracker confirms which of OUR arg registers fed each of the
        ' callee's slots.  Nothing in a slot means "no override, use the
        ' prologue heuristic".  SummarizeSignals checks this array first.
        Public ArgTypeHint As String() = New String(3) {}
    End Class

    Private Structure PrologueSummary
        Public ArgCount As Integer
        Public ArgTypes As String()
        Public ReturnHint As String
    End Structure

    Private Function SummarizeSignals(sig As ArgSignals) As PrologueSummary
        Dim highestReg As Integer = -1
        For k As Integer = 0 To 3
            If sig.ReadBeforeWrite(k) OrElse sig.XmmReadBeforeWrite(k) Then highestReg = k
        Next

        ' Two independent lower bounds on the arg count.  MaxStackArgIdx == -1
        ' means "no stack arg reads observed" — treat that as contributing 0,
        ' NOT the sentinel + 5 = 4 phantom slots the naive formula produced.
        Dim stackArgLowerBound As Integer = If(sig.MaxStackArgIdx >= 0, sig.MaxStackArgIdx + 5, 0)
        Dim total As Integer = Math.Max(highestReg + 1, stackArgLowerBound)
        If total < 0 Then total = 0

        ' VB happily allows `Dim arr(-1) As T` as a zero-length array, so no
        ' Math.Max(total, 1) scaffolding is needed.
        Dim types(total - 1) As String
        For i As Integer = 0 To total - 1
            ' Signature-DB override first: when the IAT call-site resolution
            ' said "this slot is LPCWSTR / HANDLE / etc.", trust it over any
            ' prologue heuristic — the heuristic was already applied below
            ' but the DB has a real Win32 API signature behind it.
            If i < 4 AndAlso Not String.IsNullOrEmpty(sig.ArgTypeHint(i)) Then
                types(i) = sig.ArgTypeHint(i)
            ElseIf i < 4 Then
                If sig.XmmReadBeforeWrite(i) Then
                    types(i) = If(sig.XmmIsSingle(i), "float", "double")
                ElseIf sig.PointerLike(i) Then
                    types(i) = "void*"
                ElseIf sig.RecursionOnly(i) Then
                    ' Pass-through arg confirmed only via recursion.  In Windows
                    ' APIs these skew heavily to pointer/handle (contexts,
                    ' out-params, string ptrs), so bias toward void* instead
                    ' of the conservative LONG_PTR — user still edits if wrong.
                    types(i) = "void*"
                Else
                    types(i) = "LONG_PTR"
                End If
            Else
                types(i) = "LONG_PTR"
            End If
        Next

        Dim retHint As String =
            If(sig.ReturnUsesXmm0 AndAlso Not sig.ReturnUsesRax,
                If(sig.XmmIsSingle(0), "float", "double"),
            If(sig.ReturnUsesRax, "LONG_PTR", "LONG"))

        Return New PrologueSummary With {
            .ArgCount = total,
            .ArgTypes = types,
            .ReturnHint = retHint
        }
    End Function

    ' Static walker.  Iced's InstructionInfoFactory would give us clean
    ' Read/Write flags per operand, but its GetInfo() returns `ref readonly`
    ' which VB.NET can't consume.  Instead we classify each mnemonic into
    ' "op0-is-write" / "op0-is-readwrite" / "all-read", then walk the
    ' operands with instr.OpKind(i) / instr.OpRegister(i) / MemoryBase.
    '
    ' Recursion (depth ≤ MaxRecurseDepth) handles thin trampoline / pass-
    ' through wrappers.  If the walker hits a direct near `call` at a point
    ' where NO arg register has been clobbered yet (i.e. the caller's
    ' RCX/RDX/R8/R9 pass through unchanged), we jump the byte-reader to the
    ' target RVA and re-run the walker.  Whatever arg registers the callee
    ' reads-before-writes are, by construction, the ORIGINAL caller's args.
    ' We OR those signals back into the caller's state, but only for arg
    ' registers the caller hadn't already written itself.  Recursion is
    ' skipped whenever any arg register has been written, so patterns like
    ' `lea rcx, [rip+...]; call __CheckForDebuggerJustMyCode` (ShowMessageW-
    ' style debug guard) don't leak the guard function's arg reads into the
    ' caller's count.
    Private Function AnalyzePrologueX64(startRva As UInteger,
                                         readerFn As RvaByteReader,
                                         sizeOfImage As UInteger,
                                         iatMap As Dictionary(Of UInteger, String),
                                         visited As HashSet(Of UInteger),
                                         depth As Integer,
                                         debugAction As Action(Of String)) As ArgSignals

        Dim code As Byte() = readerFn(startRva, PrologueBytes)
        If code Is Nothing OrElse code.Length < 16 Then Return Nothing

        Dim sig As New ArgSignals()

        ' Register-flow tracker for IAT signature propagation.  Each entry
        ' records which of OUR input arg slots (0..3 = RCX/RDX/R8/R9) the
        ' CURRENT value in a register derives from.  Registers absent from
        ' the map are "unknown origin" (either never touched, or overwritten
        ' by a constant/memory load/anything we can't trace back).  Keyed
        ' by the full Iced register so tracking survives the common
        ' `mov rbx, rcx; ...; mov rdx, rbx` pattern that caches an arg
        ' across an in-module helper call.
        '
        ' Initialized to identity on the four arg regs — the Microsoft x64
        ' ABI starts the function with its args in exactly those registers.
        ' Only maintained at top level (depth = 0): inside a recursive
        ' descent the register state is stale from the caller's perspective
        ' and propagating types that way would be unsound.
        Dim argSource As New Dictionary(Of Iced.Intel.Register, Integer)() From {
            {Iced.Intel.Register.RCX, 0},
            {Iced.Intel.Register.RDX, 1},
            {Iced.Intel.Register.R8, 2},
            {Iced.Intel.Register.R9, 3}
        }

        Dim reader As New Iced.Intel.ByteArrayCodeReader(code)
        Dim decoder As Iced.Intel.Decoder = Iced.Intel.Decoder.Create(64, reader)
        decoder.IP = startRva   ' so instr.NearBranch64 comes back as target RVA

        Dim argRegs = New Iced.Intel.Register() {
            Iced.Intel.Register.RCX,
            Iced.Intel.Register.RDX,
            Iced.Intel.Register.R8,
            Iced.Intel.Register.R9
        }
        Dim xmmRegs = New Iced.Intel.Register() {
            Iced.Intel.Register.XMM0,
            Iced.Intel.Register.XMM1,
            Iced.Intel.Register.XMM2,
            Iced.Intel.Register.XMM3
        }

        ' Reuse ArgSignals' arrays directly so recursion's merge step sees
        ' the same underlying bool flags the walker mutates in place.
        Dim readBeforeWrite = sig.ReadBeforeWrite
        Dim written = sig.Written
        Dim xmmReadBeforeWrite = sig.XmmReadBeforeWrite
        Dim xmmWritten = sig.XmmWritten
        Dim pointerLike = sig.PointerLike
        Dim xmmIsSingle = sig.XmmIsSingle

        ' Cumulative RSP adjustment relative to function entry.  Positive
        ' means RSP has been decreased (stack grew).  Tracked so a read
        ' from [rsp + disp] can be interpreted in the frame's original
        ' terms: effectiveDisp = disp - rspAdjust.  Without this, a
        ' reload from a shadow-space spill after `sub rsp, 20h` shows up
        ' at [rsp+30h] and the naive analyzer thinks that's "stack arg 1"
        ' (idx (0x30-0x28)/8) which then triggers the phantom 4-slot floor
        ' below.  If any instruction modifies RSP in a way we can't decode
        ' (variable amount, `lea rsp, ...`, an exchange), we give up on
        ' stack tracking for the rest of the walk.
        Dim rspAdjust As Long = 0
        Dim rspUnknown As Boolean = False

        ' Frame-pointer tracking.  Compilers with /Oy- (and most hand-written
        ' assembly) emit `mov rbp, rsp` early and then address locals/args
        ' through [rbp+disp] instead of [rsp+disp].  Without mirroring that
        ' into the walker, every rbp-relative read goes untracked and we
        ' under-count stack args for frame-pointer-using functions.  Once a
        ' `mov rbp, rsp` is observed we remember the RSP adjustment at that
        ' point; later any write to RBP (sub rbp, …; lea rbp, …; pop rbp)
        ' invalidates the mirror.
        Dim rbpTracksRsp As Boolean = False
        Dim rspAdjustAtRbp As Long = 0

        Dim instr As Iced.Intel.Instruction
        Const MaxInstrs As Integer = 60
        Dim walked As Integer = 0
        Dim endedAtRet As Boolean = False
        For i As Integer = 0 To MaxInstrs - 1
            If Not reader.CanReadByte Then Exit For
            decoder.Decode(instr)
            If instr.IsInvalid OrElse instr.Length = 0 Then Exit For
            walked += 1

            ' Syscall stubs (Nt*/Zw*/Rtl*/Ldr* in ntdll) never touch their
            ' arg registers past `mov r10, rcx` — the SYSCALL / INT 2Eh
            ' instruction hands control to the kernel with the caller's
            ' RDX/R8/R9/stack args intact.  Flag it so the caller can
            ' surface a "use Resolve for these" hint; we don't try to
            ' fabricate an arg count from thin air.  Detect both encodings:
            ' `syscall` (0F 05) on modern OS, `int 2Eh` on the pre-SYSCALL
            ' or hypervisor fallback path.
            If instr.Mnemonic = Iced.Intel.Mnemonic.Syscall Then
                sig.IsSyscallStub = True
            ElseIf instr.Mnemonic = Iced.Intel.Mnemonic.Int AndAlso
                   instr.OpCount = 1 AndAlso
                   instr.GetOpKind(0) = Iced.Intel.OpKind.Immediate8 AndAlso
                   instr.Immediate8 = &H2E Then
                sig.IsSyscallStub = True
            End If

            ' Handle flow changes.  Before bailing on a `call`, try to
            ' follow it: if the target is a direct near call inside this
            ' module AND no arg register has been touched yet, the callee's
            ' arg-reg usage IS what the CURRENT function was handed by ITS
            ' caller.  Recurse (bounded) and merge the callee's signals in
            ' for arg registers we haven't already written.
            Dim mnemonic = instr.Mnemonic
            If mnemonic = Iced.Intel.Mnemonic.Ret OrElse
               mnemonic = Iced.Intel.Mnemonic.Retf Then
                endedAtRet = True
                Exit For
            End If
            If mnemonic = Iced.Intel.Mnemonic.Jmp Then
                ' Tail-call via IAT?  A pattern like `jmp qword ptr
                ' [__imp_MessageBoxW]` is a tail-call into the import; the
                ' same signature propagation applies as for a plain CALL.
                ' Only run at depth 0 since argSource is meaningful only for
                ' the function we were originally asked to analyze.
                If depth = 0 AndAlso iatMap IsNot Nothing Then
                    TryApplyIatSignature(instr, iatMap, argRegs, argSource,
                                          readBeforeWrite, written,
                                          pointerLike, sig, debugAction)
                End If
                Exit For
            End If

            If mnemonic = Iced.Intel.Mnemonic.Call Then
                ' IAT-call signature propagation runs first — independent of
                ' the in-module recursion below.  Common wrapper shape:
                '   mov rdx, rcx       ; forward string arg
                '   xor ecx, ecx       ; HWND = NULL
                '   lea r8, [...]      ; caption literal
                '   mov r9d, 0         ; MB_OK
                '   call [__imp_MessageBoxW]
                ' argSource at the call site says callee RDX came from our
                ' RCX; WellKnownApis says MessageBoxW's RDX is LPCWSTR;
                ' therefore our RCX is LPCWSTR.
                If depth = 0 AndAlso iatMap IsNot Nothing Then
                    TryApplyIatSignature(instr, iatMap, argRegs, argSource,
                                          readBeforeWrite, written,
                                          pointerLike, sig, debugAction)
                End If

                Dim anyArgWritten As Boolean = False
                For k As Integer = 0 To 3
                    If written(k) Then anyArgWritten = True : Exit For
                Next

                Dim exitAfterCall As Boolean = True

                If Not anyArgWritten AndAlso depth < MaxRecurseDepth Then
                    Dim targetRva As UInteger = 0UI
                    ' NOTE: visited.Add doubles as the cycle check — the
                    ' starting RVA is already seeded in BuildResultFromReader,
                    ' so a direct call back to the function entry won't recurse.
                    If TryGetInModuleCallTarget(instr, sizeOfImage, targetRva) AndAlso
                       visited.Add(targetRva) Then
                        AppUtils.DebugLog("ExportReverser",
                            $"recursing (depth {depth + 1}) into RVA 0x{targetRva:X} " &
                            $"from callsite at 0x{instr.IP:X}", debugAction)

                        ' Snapshot caller's own signals BEFORE the merge so we
                        ' can mark newly-True slots as "recursion-only".  Those
                        ' slots didn't get their read from the current function's
                        ' own prologue — they got it from the callee — and thus
                        ' represent a pass-through arg (usually a pointer/handle
                        ' in Windows-shaped code).
                        Dim priorRead = New Boolean() {readBeforeWrite(0), readBeforeWrite(1),
                                                         readBeforeWrite(2), readBeforeWrite(3)}
                        Dim priorPointerLike = New Boolean() {pointerLike(0), pointerLike(1),
                                                                pointerLike(2), pointerLike(3)}

                        Dim inner = AnalyzePrologueX64(targetRva, readerFn, sizeOfImage,
                                                        iatMap, visited, depth + 1, debugAction)
                        If inner IsNot Nothing Then
                            ' If the callee looks like an MSVC parameter guard
                            ' (__security_check_cookie / __CheckForDebugger
                            ' JustMyCode / _RTC_* / __stack_chk_fail): short
                            ' leaf body, at most RCX read, no XMM / stack / arg
                            ' propagation.  Those guards consume RCX incidentally
                            ' as part of the check — merging their signals here
                            ' would falsely credit the CURRENT function with an
                            ' RCX arg use it never performed.  Skip the merge
                            ' entirely and keep walking the caller's own code.
                            If inner.IsLeafGuardShape Then
                                AppUtils.DebugLog("ExportReverser",
                                    $"callee at 0x{targetRva:X} matches leaf-guard shape — " &
                                    "skipping merge and continuing past the call",
                                    debugAction)
                                exitAfterCall = False
                            Else
                                For k As Integer = 0 To 3
                                    ' Only propagate arg-reg reads for registers we
                                    ' haven't touched — those are the pass-through
                                    ' args.  Registers we already wrote (e.g. the
                                    ' callee's own arg setup) aren't inherited.
                                    If inner.ReadBeforeWrite(k) AndAlso Not written(k) Then
                                        readBeforeWrite(k) = True
                                    End If
                                    If inner.XmmReadBeforeWrite(k) AndAlso Not xmmWritten(k) Then
                                        xmmReadBeforeWrite(k) = True
                                        If inner.XmmIsSingle(k) Then xmmIsSingle(k) = True
                                    End If
                                    If inner.PointerLike(k) AndAlso Not written(k) Then
                                        pointerLike(k) = True
                                    End If

                                    ' Provenance: a slot that flipped True on this
                                    ' merge — or that the inner itself marked as
                                    ' recursion-only — is pass-through evidence, so
                                    ' remember it for the type-hint step.  Existing
                                    ' recursion-only bits are also preserved.
                                    If (readBeforeWrite(k) AndAlso Not priorRead(k)) OrElse
                                       inner.RecursionOnly(k) Then
                                        sig.RecursionOnly(k) = True
                                    End If
                                Next
                                ' If the inner function itself passed a stack arg
                                ' N through, that argument was sitting on our
                                ' stack too — the caller had to put it there.
                                If inner.MaxStackArgIdx > sig.MaxStackArgIdx Then
                                    sig.MaxStackArgIdx = inner.MaxStackArgIdx
                                End If
                            End If
                        End If
                    End If
                End If

                ' Walker continues past every call now — previously it bailed
                ' on the first call, which missed common wrapper shapes
                ' where the IAT call to a known Win32 API sits AFTER a
                ' local helper call (e.g. an OutputDebugStringW probe
                ' before the real MessageBoxW).  To keep subsequent
                ' instructions from re-reading the callee's register
                ' residue as arg uses, clobber the volatile scratch set
                ' per Microsoft x64 ABI: RCX/RDX/R8/R9 + XMM0-3.  A merge
                ' that already populated readBeforeWrite / pointerLike
                ' from a non-guard recursion is preserved — the clobber
                ' only sets the `written` latches going forward.
                If exitAfterCall Then
                    ' Non-guard, non-recursion case (either arg regs were
                    ' already clobbered or recursion was out of budget) —
                    ' still assume the callee follows the ABI and nuked
                    ' the volatile scratch set.  Per MS x64 ABI the
                    ' volatile GPRs are RAX / RCX / RDX / R8-R11; the rest
                    ' (RBX / RSI / RDI / R12-R15) are callee-saved and keep
                    ' their provenance across the call — which is exactly
                    ' the `mov rbx, rcx; ...; call helper; ...; mov rdx, rbx`
                    ' pattern that motivated adding wide-register argSource.
                    For k As Integer = 0 To 3
                        written(k) = True
                        xmmWritten(k) = True
                    Next
                    argSource.Remove(Iced.Intel.Register.RAX)
                    argSource.Remove(Iced.Intel.Register.RCX)
                    argSource.Remove(Iced.Intel.Register.RDX)
                    argSource.Remove(Iced.Intel.Register.R8)
                    argSource.Remove(Iced.Intel.Register.R9)
                    argSource.Remove(Iced.Intel.Register.R10)
                    argSource.Remove(Iced.Intel.Register.R11)
                Else
                    ' Leaf-guard path: historically only RCX was touched by
                    ' guards like __CheckForDebuggerJustMyCode, so we marked
                    ' only that.  Keep the same conservative stance since
                    ' guards reliably restore callee-saved regs and don't
                    ' cross-contaminate RDX/R8/R9.
                    written(0) = True
                    argSource.Remove(Iced.Intel.Register.RCX)
                End If
                Continue For
            End If

            ' ── RSP / RBP tracking ───────────────────────────────────
            ' Handle before the operand walk so subsequent memory-ref
            ' analysis in this same instruction can use the pre-op value.
            ' (An instruction that reads [rsp+X] AND modifies RSP is rare
            ' outside push/pop, and for push/pop the memory reference is
            ' the pushed/popped value at the OLD rsp.)
            Select Case mnemonic
                Case Iced.Intel.Mnemonic.Push
                    rspAdjust += 8
                Case Iced.Intel.Mnemonic.Pop
                    rspAdjust -= 8
                    ' `pop rbp` undoes the frame-pointer save.
                    If instr.OpCount >= 1 AndAlso
                       instr.GetOpKind(0) = Iced.Intel.OpKind.Register AndAlso
                       Iced.Intel.RegisterExtensions.GetFullRegister(instr.GetOpRegister(0)) =
                           Iced.Intel.Register.RBP Then
                        rbpTracksRsp = False
                    End If
                Case Iced.Intel.Mnemonic.Sub
                    If instr.OpCount >= 2 AndAlso
                       instr.GetOpKind(0) = Iced.Intel.OpKind.Register AndAlso
                       instr.GetOpRegister(0) = Iced.Intel.Register.RSP Then
                        Dim imm As Long = 0
                        If TryReadSignedImmediate(instr, 1, imm) Then
                            rspAdjust += imm
                        Else
                            rspUnknown = True   ' sub rsp, reg or something unexpected
                        End If
                    End If
                Case Iced.Intel.Mnemonic.Add
                    If instr.OpCount >= 2 AndAlso
                       instr.GetOpKind(0) = Iced.Intel.OpKind.Register AndAlso
                       instr.GetOpRegister(0) = Iced.Intel.Register.RSP Then
                        Dim imm As Long = 0
                        If TryReadSignedImmediate(instr, 1, imm) Then
                            rspAdjust -= imm
                        Else
                            rspUnknown = True
                        End If
                    End If
                Case Iced.Intel.Mnemonic.Mov
                    ' `mov rbp, rsp` installs the frame pointer; subsequent
                    ' reads via [rbp+disp] translate the same way [rsp+disp]
                    ' would at this point.
                    If instr.OpCount = 2 AndAlso
                       instr.GetOpKind(0) = Iced.Intel.OpKind.Register AndAlso
                       instr.GetOpKind(1) = Iced.Intel.OpKind.Register AndAlso
                       Iced.Intel.RegisterExtensions.GetFullRegister(instr.GetOpRegister(0)) =
                           Iced.Intel.Register.RBP AndAlso
                       Iced.Intel.RegisterExtensions.GetFullRegister(instr.GetOpRegister(1)) =
                           Iced.Intel.Register.RSP Then
                        rbpTracksRsp = True
                        rspAdjustAtRbp = rspAdjust
                    End If
            End Select

            ' Any write to RSP via a mnemonic we DON'T decode above (lea rsp,
            ' …; xchg rsp, reg; and rsp, imm for 16-byte alignment) silently
            ' breaks the rspAdjust accounting.  Detect the write generically
            ' and declare RSP unknown rather than keep interpreting stale
            ' offsets.  Likewise, any write to RBP that isn't the mov above
            ' invalidates the RBP mirror.
            If mnemonic <> Iced.Intel.Mnemonic.Push AndAlso
               mnemonic <> Iced.Intel.Mnemonic.Pop AndAlso
               mnemonic <> Iced.Intel.Mnemonic.Sub AndAlso
               mnemonic <> Iced.Intel.Mnemonic.Add Then
                If instr.OpCount >= 1 AndAlso
                   instr.GetOpKind(0) = Iced.Intel.OpKind.Register Then
                    Dim op0Full = Iced.Intel.RegisterExtensions.GetFullRegister(instr.GetOpRegister(0))
                    Dim op0Role = ClassifyOp0(mnemonic)
                    If op0Role = OperandRole.Write OrElse op0Role = OperandRole.ReadWrite Then
                        If op0Full = Iced.Intel.Register.RSP Then rspUnknown = True
                        If op0Full = Iced.Intel.Register.RBP AndAlso
                           mnemonic <> Iced.Intel.Mnemonic.Mov Then
                            rbpTracksRsp = False
                        End If
                    End If
                End If
            End If

            ' ── argSource tracker — IAT-signature propagation plumbing ──
            ' Only maintained at top level (depth = 0).  Tracks "which of
            ' our original input args 0..3 feeds the CURRENT value of each
            ' GPR" (or "unknown" if not in the map).  Every write to a GPR
            ' invalidates its entry unless the write is a direct
            ' `mov dst, src` (in which case the source's provenance is
            ' copied in).  Later, when a CALL/JMP through the IAT resolves
            ' to a known-signature API, TryApplyIatSignature pulls the
            ' types back along these mappings.
            If depth = 0 AndAlso iatMap IsNot Nothing Then
                UpdateArgSourceTracker(instr, mnemonic, argSource)
            End If

            ' ── Cdq / Cqo / Cwd — zero-operand sign-extension ───────
            ' Writes RDX (or DX / EDX) from the sign of RAX.  Iced reports
            ' these with OpCount = 0, so the normal operand walk never
            ' notices RDX got clobbered.  Mark it written so a later read
            ' of RDX isn't misclassified as an arg use.
            If mnemonic = Iced.Intel.Mnemonic.Cdq OrElse
               mnemonic = Iced.Intel.Mnemonic.Cqo OrElse
               mnemonic = Iced.Intel.Mnemonic.Cwd Then
                written(1) = True   ' argRegs(1) = RDX
                argSource.Remove(Iced.Intel.Register.RDX)   ' value now derives from RAX's sign
                Continue For
            End If

            ' ── xor reg, reg zeroing idiom ──────────────────────────
            ' `xor rax, rax` etc. is hardware-recognized as a zero-write:
            ' the register's prior value contributes nothing.  Skip the
            ' normal ReadWrite classification so it doesn't falsely mark
            ' RCX/RDX/R8/R9 as "read before written" when the prologue
            ' zeros them to pass NULL to the next call.
            If mnemonic = Iced.Intel.Mnemonic.Xor AndAlso
               instr.OpCount = 2 AndAlso
               instr.GetOpKind(0) = Iced.Intel.OpKind.Register AndAlso
               instr.GetOpKind(1) = Iced.Intel.OpKind.Register AndAlso
               Iced.Intel.RegisterExtensions.GetFullRegister(instr.GetOpRegister(0)) =
                   Iced.Intel.RegisterExtensions.GetFullRegister(instr.GetOpRegister(1)) Then
                Dim zeroedFull = Iced.Intel.RegisterExtensions.GetFullRegister(instr.GetOpRegister(0))
                For k As Integer = 0 To 3
                    If zeroedFull = argRegs(k) Then
                        written(k) = True
                        Exit For
                    End If
                    If zeroedFull = xmmRegs(k) Then xmmWritten(k) = True : Exit For
                Next
                argSource.Remove(zeroedFull)    ' zero is a constant, not a pass-through
                ' Zero IS a write — the `xor eax, eax; ret` pattern that returns
                ' 0 must still register as "RAX is used for the return" or the
                ' return-type hint defaults to LONG instead of LONG_PTR.  Same
                ' for `xorps xmm0, xmm0` on functions returning 0.0.
                If zeroedFull = Iced.Intel.Register.RAX Then sig.ReturnUsesRax = True
                If zeroedFull = Iced.Intel.Register.XMM0 Then sig.ReturnUsesXmm0 = True
                Continue For
            End If

            Dim op0Kind As OperandRole = ClassifyOp0(mnemonic)

            ' Imul has three distinct encodings sharing one mnemonic:
            '   1-op (`imul rcx`)       — op0 is read (implicit RDX:RAX written)
            '   2-op (`imul rcx, rdx`)  — op0 is read + written
            '   3-op (`imul rcx, rdx, imm`) — op0 is written only
            ' The classifier can't tell them apart; disambiguate here so we
            ' don't under-report writes on the 2-op form or falsely mark the
            ' 3-op destination as "read before written".
            If mnemonic = Iced.Intel.Mnemonic.Imul Then
                Select Case instr.OpCount
                    Case 3 : op0Kind = OperandRole.Write
                    Case 2 : op0Kind = OperandRole.ReadWrite
                    Case Else : op0Kind = OperandRole.Read
                End Select
            End If

            Dim singlePrec As Boolean = IsSinglePrecision(mnemonic)

            ' Walk each operand once.  For register operands, decide read/write
            ' by (opIdx == 0) × classifier; for memory operands, base and
            ' index registers are ALWAYS read, and the memory reference itself
            ' is read or written depending on the mnemonic class.
            For opIdx As Integer = 0 To instr.OpCount - 1
                Dim isWrite As Boolean = (opIdx = 0) AndAlso
                                          (op0Kind = OperandRole.Write OrElse op0Kind = OperandRole.ReadWrite)
                Dim isRead As Boolean = (opIdx <> 0) OrElse
                                         (op0Kind = OperandRole.Read OrElse op0Kind = OperandRole.ReadWrite)

                Select Case instr.GetOpKind(opIdx)
                    Case Iced.Intel.OpKind.Register
                        Dim reg = instr.GetOpRegister(opIdx)
                        Dim full = Iced.Intel.RegisterExtensions.GetFullRegister(reg)

                        For k As Integer = 0 To 3
                            If full = argRegs(k) Then
                                If isRead AndAlso Not written(k) Then readBeforeWrite(k) = True
                                If isWrite Then written(k) = True
                                Exit For
                            ElseIf full = xmmRegs(k) Then
                                If isRead AndAlso Not xmmWritten(k) Then
                                    xmmReadBeforeWrite(k) = True
                                    If singlePrec Then xmmIsSingle(k) = True
                                End If
                                If isWrite Then
                                    xmmWritten(k) = True
                                    If singlePrec Then xmmIsSingle(k) = True
                                End If
                                Exit For
                            End If
                        Next

                        If isWrite Then
                            If full = Iced.Intel.Register.RAX Then sig.ReturnUsesRax = True
                            If full = Iced.Intel.Register.XMM0 Then
                                sig.ReturnUsesXmm0 = True
                                If singlePrec Then xmmIsSingle(0) = True
                            End If
                        End If

                    Case Iced.Intel.OpKind.Memory
                        Dim baseReg = Iced.Intel.RegisterExtensions.GetFullRegister(instr.MemoryBase)
                        Dim indexReg = instr.MemoryIndex
                        Dim disp As Long = AsSignedLong(instr.MemoryDisplacement64)

                        ' Stack argument slot: [RSP + 28h + 8*N] in the frame's
                        ' ORIGINAL terms, adjusted for the prologue's SUB/PUSH.
                        ' Below-shadow (0..0x20) offsets are either the callee's
                        ' own spill slots for its args (a reload of arg 0..3) or
                        ' locals — not new stack args.  Above 0x28 = stack args.
                        ' RBP addressing: when the function has established a
                        ' frame pointer via `mov rbp, rsp`, [rbp+disp] translates
                        ' the same way [rsp+disp] would AT THAT POINT, i.e. with
                        ' the RSP adjustment captured when the mov happened.
                        Dim stackBaseAdjust As Long = 0
                        Dim stackBaseKnown As Boolean = False
                        If indexReg = Iced.Intel.Register.None Then
                            If baseReg = Iced.Intel.Register.RSP AndAlso Not rspUnknown Then
                                stackBaseAdjust = rspAdjust
                                stackBaseKnown = True
                            ElseIf baseReg = Iced.Intel.Register.RBP AndAlso rbpTracksRsp Then
                                stackBaseAdjust = rspAdjustAtRbp
                                stackBaseKnown = True
                            End If
                        End If

                        If stackBaseKnown AndAlso isRead Then
                            Dim effectiveDisp As Long = disp - stackBaseAdjust
                            If effectiveDisp >= &H28L Then
                                Dim stackIdx As Integer = CInt((effectiveDisp - &H28L) \ 8L)
                                If stackIdx > sig.MaxStackArgIdx Then sig.MaxStackArgIdx = stackIdx
                            ElseIf effectiveDisp >= 8L AndAlso effectiveDisp < &H28L Then
                                ' Reload from own shadow space at [rsp+8/10h/18h/20h]
                                ' before the sub — corresponds to arg reg
                                ' (effectiveDisp - 8) / 8.  MSVC Debug always spills
                                ' its declared args here; a later reload from the
                                ' same slot means the function actually uses that
                                ' arg past the prologue.  Mark it as a real read.
                                Dim argIdx As Integer = CInt((effectiveDisp - 8L) \ 8L)
                                If argIdx >= 0 AndAlso argIdx <= 3 AndAlso Not written(argIdx) Then
                                    readBeforeWrite(argIdx) = True
                                End If
                            End If
                        End If

                        ' Memory-reference float detection — e.g. `movss xmm0,
                        ' [rcx]` where op0 is the XMM dest (handled in the
                        ' register branch above) but the mnemonic context
                        ' alone also tells us this slot is single-precision.
                        If singlePrec Then
                            Dim op0Reg = instr.GetOpRegister(0)
                            If instr.GetOpKind(0) = Iced.Intel.OpKind.Register Then
                                Dim op0Full = Iced.Intel.RegisterExtensions.GetFullRegister(op0Reg)
                                For k As Integer = 0 To 3
                                    If op0Full = xmmRegs(k) Then xmmIsSingle(k) = True : Exit For
                                Next
                            End If
                        End If

                        ' Pointer-shaped use of an arg register: [rcx+N] etc. is
                        ' either a struct-member deref or a stored pointer walk.
                        ' Base and index registers are always read regardless of
                        ' whether the memory reference itself is a write target.
                        For k As Integer = 0 To 3
                            If (baseReg = argRegs(k) OrElse
                                Iced.Intel.RegisterExtensions.GetFullRegister(indexReg) = argRegs(k)) AndAlso
                               Not written(k) Then
                                pointerLike(k) = True
                                ' A base/index read is still a READ of that arg register.
                                readBeforeWrite(k) = True
                                Exit For
                            End If
                        Next
                End Select
            Next
        Next

        sig.InstructionsWalked = walked
        sig.EndedAtRet = endedAtRet

        ' Leaf-guard shape: a tiny leaf body (ended at ret within a handful of
        ' instructions) that touched at most RCX and nothing else matches the
        ' MSVC parameter-guard pattern (__security_check_cookie, _RTC_*,
        ' __CheckForDebuggerJustMyCode, __stack_chk_fail).  Callers use this
        ' bit to suppress merge of the guard's incidental RCX read.
        If endedAtRet AndAlso walked > 0 AndAlso walked <= 12 AndAlso
           sig.MaxStackArgIdx = -1 AndAlso Not sig.IsSyscallStub Then
            Dim extraArgsTouched As Boolean = False
            For k As Integer = 1 To 3    ' RDX, R8, R9
                If readBeforeWrite(k) OrElse written(k) Then extraArgsTouched = True : Exit For
            Next
            Dim xmmTouched As Boolean = False
            For k As Integer = 0 To 3
                If xmmReadBeforeWrite(k) OrElse xmmWritten(k) Then xmmTouched = True : Exit For
            Next
            Dim pointerTouched As Boolean = False
            For k As Integer = 0 To 3
                If pointerLike(k) Then pointerTouched = True : Exit For
            Next
            If Not extraArgsTouched AndAlso Not xmmTouched AndAlso Not pointerTouched Then
                sig.IsLeafGuardShape = True
            End If
        End If

        Return sig
    End Function

    ' One-step update of the argSource register-flow tracker.  Called once
    ' per decoded instruction at top-level.  Rules:
    '   mov dst, src                → argSource(dst) = argSource(src) when src is tracked
    '   any other write to dst reg  → argSource.Remove(dst)  (provenance broken)
    ' Everything else (reads, memory ops that don't target a GPR) leaves
    ' argSource alone.  Only FULL register names matter (RBX / R10 / ...);
    ' sub-register writes (EBX, BL, ...) still clobber the full register's
    ' provenance.  Covers every GPR because wrappers frequently cache an
    ' arg across a helper call via RBX / RSI / RDI / R12-R15.
    Private Sub UpdateArgSourceTracker(instr As Iced.Intel.Instruction,
                                        mnemonic As Iced.Intel.Mnemonic,
                                        argSource As Dictionary(Of Iced.Intel.Register, Integer))
        If instr.OpCount = 0 Then Return
        If instr.GetOpKind(0) <> Iced.Intel.OpKind.Register Then Return

        Dim dstFull = Iced.Intel.RegisterExtensions.GetFullRegister(instr.GetOpRegister(0))
        If Not IsTrackableGpr(dstFull) Then Return

        ' Only `mov dst, src` where both are tracked GPRs preserves provenance.
        ' Anything else (mov from memory / immediate / xmm, arithmetic, bitwise,
        ' lea with constant target, …) breaks the chain.
        If mnemonic = Iced.Intel.Mnemonic.Mov AndAlso instr.OpCount = 2 AndAlso
           instr.GetOpKind(1) = Iced.Intel.OpKind.Register Then
            Dim srcFull = Iced.Intel.RegisterExtensions.GetFullRegister(instr.GetOpRegister(1))
            Dim srcSlot As Integer
            If argSource.TryGetValue(srcFull, srcSlot) Then
                argSource(dstFull) = srcSlot
                Return
            End If
            argSource.Remove(dstFull)
            Return
        End If

        Dim role = ClassifyOp0(mnemonic)
        If role = OperandRole.Write OrElse role = OperandRole.ReadWrite Then
            argSource.Remove(dstFull)
        End If
    End Sub

    ' True for the 16 x86-64 GPRs we track in argSource.  Excludes RSP /
    ' RBP (special-cased by the walker's frame tracking), XMM, and segment
    ' regs — those aren't useful as pass-through carriers for arg values
    ' under the Microsoft x64 ABI.
    Private Function IsTrackableGpr(r As Iced.Intel.Register) As Boolean
        Select Case r
            Case Iced.Intel.Register.RAX, Iced.Intel.Register.RCX, Iced.Intel.Register.RDX,
                 Iced.Intel.Register.RBX, Iced.Intel.Register.RSI, Iced.Intel.Register.RDI,
                 Iced.Intel.Register.R8, Iced.Intel.Register.R9, Iced.Intel.Register.R10,
                 Iced.Intel.Register.R11, Iced.Intel.Register.R12, Iced.Intel.Register.R13,
                 Iced.Intel.Register.R14, Iced.Intel.Register.R15
                Return True
            Case Else
                Return False
        End Select
    End Function

    ' Checks whether `instr` is a `call` / `jmp` through a RIP-relative
    ' memory operand (`[__imp_Foo]`-style thunk) and the target resolves to
    ' an IAT entry in `iatMap` whose name is in WellKnownApis.  When it does,
    ' propagates the callee's per-slot type into sig.ArgTypeHint along the
    ' argSource chain, and marks the corresponding source slots as
    ' read-before-write so the final arg count includes them.
    Private Sub TryApplyIatSignature(instr As Iced.Intel.Instruction,
                                      iatMap As Dictionary(Of UInteger, String),
                                      argRegs As Iced.Intel.Register(),
                                      argSource As Dictionary(Of Iced.Intel.Register, Integer),
                                      readBeforeWrite As Boolean(),
                                      written As Boolean(),
                                      pointerLike As Boolean(),
                                      sig As ArgSignals,
                                      debugAction As Action(Of String))
        If instr.OpCount < 1 Then Return
        If instr.GetOpKind(0) <> Iced.Intel.OpKind.Memory Then Return
        If instr.MemoryBase <> Iced.Intel.Register.RIP Then Return
        If instr.MemoryIndex <> Iced.Intel.Register.None Then Return

        ' decoder.IP was set to startRva, so MemoryDisplacement64 gives the
        ' resolved target as RVA (low 32 bits — a 64-bit image can't have
        ' an IAT entry above 4 GB from its own base).
        Dim targetRva As UInteger
        Try
            targetRva = CUInt(instr.MemoryDisplacement64 And &HFFFFFFFFUL)
        Catch
            Return
        End Try

        Dim apiName As String = Nothing
        If Not iatMap.TryGetValue(targetRva, apiName) Then Return

        Dim apiSig As String() = Nothing
        If Not WellKnownApis.TryGetValue(apiName, apiSig) Then Return

        For k As Integer = 0 To 3
            Dim calleeType = apiSig(k)
            If String.IsNullOrEmpty(calleeType) Then Continue For

            ' Look at what feeds the callee's arg register k AT THIS CALL
            ' SITE.  The value may have been staged there directly from our
            ' arg (mov rdx, rcx) or routed via a nonvolatile cache (mov rbx,
            ' rcx; ...; mov rdx, rbx); argSource tracks both.
            Dim srcSlot As Integer
            If Not argSource.TryGetValue(argRegs(k), srcSlot) Then Continue For
            If srcSlot < 0 OrElse srcSlot > 3 Then Continue For

            ' Passing a slot to the IAT call counts as a real read, so the
            ' arg-count floor includes it.  written(srcSlot) might be True
            ' already (we zeroed RCX to NULL before forwarding the cached
            ' copy in RBX) but the ORIGINAL read happened at the `mov rbx,
            ' rcx` and was already recorded by the operand walker.
            readBeforeWrite(srcSlot) = True
            ' Any string / pointer type heavily implies "this slot is a
            ' pointer".  Kept as a safety net: even if ArgTypeHint is
            ' cleared later, the pointerLike bit still nudges the default
            ' from LONG_PTR → void*.
            If IsPointerLikeType(calleeType) Then pointerLike(srcSlot) = True

            ' First-call-wins — keeps the hint stable when the current
            ' function fans out to multiple IAT calls that forward the
            ' same arg.  Subsequent calls would either re-assert the same
            ' type or (rarely) disagree; the first is what the function
            ' is "really" doing with that argument.
            If String.IsNullOrEmpty(sig.ArgTypeHint(srcSlot)) Then
                sig.ArgTypeHint(srcSlot) = calleeType
                AppUtils.DebugLog("ExportReverser",
                    $"IAT propagation: our param{srcSlot} → {apiName} arg{k} ({calleeType})",
                    debugAction)
            End If
        Next
    End Sub

    ' True for any Win32-flavored type name that carries pointer semantics —
    ' used by TryApplyIatSignature's pointerLike nudge.  Covers string
    ' pointers, handle-like types, and plain void pointers.
    Private Function IsPointerLikeType(t As String) As Boolean
        If String.IsNullOrEmpty(t) Then Return False
        If t.StartsWith("LP") Then Return True
        If t.StartsWith("P") AndAlso t.Length > 1 AndAlso Char.IsUpper(t(1)) Then Return True
        Select Case t
            Case "HANDLE", "HMODULE", "HWND", "HKEY", "HINSTANCE", "HDC", "HBITMAP"
                Return True
        End Select
        Return False
    End Function

    ' Extracts the RVA of a direct near `call` (relative encoding) if the
    ' target lands inside the current module's [0, SizeOfImage).  Returns
    ' False for indirect calls (`call rax`, `call [mem]`) and for cross-
    ' module targets — neither is followable without dataflow beyond what
    ' the prologue walker holds.
    Private Function TryGetInModuleCallTarget(instr As Iced.Intel.Instruction,
                                                sizeOfImage As UInteger,
                                                ByRef targetRva As UInteger) As Boolean
        Dim kind = instr.GetOpKind(0)
        Select Case kind
            Case Iced.Intel.OpKind.NearBranch16,
                 Iced.Intel.OpKind.NearBranch32,
                 Iced.Intel.OpKind.NearBranch64
                Dim target As ULong = instr.NearBranch64  ' decoder.IP was set to startRva
                If target >= CULng(sizeOfImage) Then Return False
                targetRva = CUInt(target)
                Return True
        End Select
        Return False
    End Function

    ' Bit-cast an unsigned 64-bit value to signed Int64 without VB's range
    ' check.  Iced's MemoryDisplacement64 is a sign-extended displacement
    ' returned as UInt64, so a negative 32-bit displacement (e.g. [rsp-8]
    ' encoded as 0xFFFFFFF8) sign-extends to 0xFFFFFFFFFFFFFFF8 — bigger
    ' than Long.MaxValue.  CLng() on that throws OverflowException; a
    ' BitConverter round-trip is a plain reinterpretation and yields -8
    ' as expected.
    Private Function AsSignedLong(u As ULong) As Long
        Return BitConverter.ToInt64(BitConverter.GetBytes(u), 0)
    End Function

    ' Reads the signed immediate value of an instruction operand across every
    ' immediate OpKind Iced uses.  Needed because `sub rsp, 40h` compiles to
    ' `imm8` sign-extended-to-64 (OpKind.Immediate8to64), not `Immediate32` —
    ' matching only Immediate32 silently loses RSP tracking on virtually every
    ' hand-written NT stub prologue.  Returns False for anything that isn't a
    ' pure immediate (register, memory, RIP-relative branch target, etc.), so
    ' the caller can bail on unhandled operand shapes.
    Private Function TryReadSignedImmediate(instr As Iced.Intel.Instruction,
                                             opIdx As Integer,
                                             ByRef value As Long) As Boolean
        Select Case instr.GetOpKind(opIdx)
            Case Iced.Intel.OpKind.Immediate8
                Dim b As Byte = instr.Immediate8
                value = If(b >= 128, CLng(b) - 256L, CLng(b))
                Return True
            Case Iced.Intel.OpKind.Immediate8to16, Iced.Intel.OpKind.Immediate8to32,
                 Iced.Intel.OpKind.Immediate8to64
                ' Iced sign-extends these internally; Immediate8to64 already
                ' delivers a signed Long that matches the encoded intent.
                value = instr.Immediate8to64
                Return True
            Case Iced.Intel.OpKind.Immediate16
                Dim s As UShort = instr.Immediate16
                value = If(s >= 32768US, CLng(s) - 65536L, CLng(s))
                Return True
            Case Iced.Intel.OpKind.Immediate32
                value = CLng(BitConverter.ToInt32(BitConverter.GetBytes(instr.Immediate32), 0))
                Return True
            Case Iced.Intel.OpKind.Immediate32to64
                value = instr.Immediate32to64
                Return True
            Case Iced.Intel.OpKind.Immediate64
                value = AsSignedLong(instr.Immediate64)
                Return True
            Case Else
                value = 0
                Return False
        End Select
    End Function

    ' Op0 access classification per mnemonic.  Only the mnemonics an MSVC-x64
    ' prologue actually emits are enumerated; the "Unknown → Read" default
    ' is safe (may miss a write we should have tracked, but never invents
    ' args) and lets uncategorized instructions in the middle of a prologue
    ' pass through harmlessly.
    Private Enum OperandRole
        Read       ' every operand contributes only reads (test/cmp/push)
        Write      ' op0 is written, later ops are read (mov/lea/movzx family)
        ReadWrite  ' op0 is read AND written (arithmetic/bitwise)
    End Enum

    ' Op0 access classification per mnemonic — the Write cluster below also
    ' includes `setcc` (writes a 1/0 byte to op0); the ReadWrite cluster
    ' includes `cmovcc`, which is architecturally "op0 = cc ? op1 : op0" —
    ' the old op0 value is read regardless of whether the condition fires.
    Private Function ClassifyOp0(m As Iced.Intel.Mnemonic) As OperandRole
        Select Case m
            Case Iced.Intel.Mnemonic.Mov,
                 Iced.Intel.Mnemonic.Movzx,
                 Iced.Intel.Mnemonic.Movsx,
                 Iced.Intel.Mnemonic.Movsxd,
                 Iced.Intel.Mnemonic.Lea,
                 Iced.Intel.Mnemonic.Movss,
                 Iced.Intel.Mnemonic.Movsd,
                 Iced.Intel.Mnemonic.Movaps,
                 Iced.Intel.Mnemonic.Movups,
                 Iced.Intel.Mnemonic.Movapd,
                 Iced.Intel.Mnemonic.Movupd,
                 Iced.Intel.Mnemonic.Movdqa,
                 Iced.Intel.Mnemonic.Movdqu,
                 Iced.Intel.Mnemonic.Xorps,
                 Iced.Intel.Mnemonic.Xorpd,
                 Iced.Intel.Mnemonic.Seto,
                 Iced.Intel.Mnemonic.Setno,
                 Iced.Intel.Mnemonic.Setb,
                 Iced.Intel.Mnemonic.Setae,
                 Iced.Intel.Mnemonic.Sete,
                 Iced.Intel.Mnemonic.Setne,
                 Iced.Intel.Mnemonic.Setbe,
                 Iced.Intel.Mnemonic.Seta,
                 Iced.Intel.Mnemonic.Sets,
                 Iced.Intel.Mnemonic.Setns,
                 Iced.Intel.Mnemonic.Setp,
                 Iced.Intel.Mnemonic.Setnp,
                 Iced.Intel.Mnemonic.Setl,
                 Iced.Intel.Mnemonic.Setge,
                 Iced.Intel.Mnemonic.Setle,
                 Iced.Intel.Mnemonic.Setg
                Return OperandRole.Write

            Case Iced.Intel.Mnemonic.Xor,
                 Iced.Intel.Mnemonic.Add,
                 Iced.Intel.Mnemonic.Sub,
                 Iced.Intel.Mnemonic.And,
                 Iced.Intel.Mnemonic.Or,
                 Iced.Intel.Mnemonic.Shl,
                 Iced.Intel.Mnemonic.Shr,
                 Iced.Intel.Mnemonic.Sar,
                 Iced.Intel.Mnemonic.Inc,
                 Iced.Intel.Mnemonic.Dec,
                 Iced.Intel.Mnemonic.Neg,
                 Iced.Intel.Mnemonic.Not,
                 Iced.Intel.Mnemonic.Cmovo,
                 Iced.Intel.Mnemonic.Cmovno,
                 Iced.Intel.Mnemonic.Cmovb,
                 Iced.Intel.Mnemonic.Cmovae,
                 Iced.Intel.Mnemonic.Cmove,
                 Iced.Intel.Mnemonic.Cmovne,
                 Iced.Intel.Mnemonic.Cmovbe,
                 Iced.Intel.Mnemonic.Cmova,
                 Iced.Intel.Mnemonic.Cmovs,
                 Iced.Intel.Mnemonic.Cmovns,
                 Iced.Intel.Mnemonic.Cmovp,
                 Iced.Intel.Mnemonic.Cmovnp,
                 Iced.Intel.Mnemonic.Cmovl,
                 Iced.Intel.Mnemonic.Cmovge,
                 Iced.Intel.Mnemonic.Cmovle,
                 Iced.Intel.Mnemonic.Cmovg
                Return OperandRole.ReadWrite

            Case Else
                Return OperandRole.Read
        End Select
    End Function

    ' True for the SSE "scalar single" family — any match marks the involved
    ' XMM slot as float (instead of the default double) in the type hint.
    Private Function IsSinglePrecision(m As Iced.Intel.Mnemonic) As Boolean
        Select Case m
            Case Iced.Intel.Mnemonic.Movss,
                 Iced.Intel.Mnemonic.Addss,
                 Iced.Intel.Mnemonic.Subss,
                 Iced.Intel.Mnemonic.Mulss,
                 Iced.Intel.Mnemonic.Divss,
                 Iced.Intel.Mnemonic.Comiss,
                 Iced.Intel.Mnemonic.Ucomiss,
                 Iced.Intel.Mnemonic.Cvtsi2ss,
                 Iced.Intel.Mnemonic.Cvtss2sd,
                 Iced.Intel.Mnemonic.Cvtss2si,
                 Iced.Intel.Mnemonic.Cvttss2si,
                 Iced.Intel.Mnemonic.Sqrtss,
                 Iced.Intel.Mnemonic.Minss,
                 Iced.Intel.Mnemonic.Maxss,
                 Iced.Intel.Mnemonic.Rcpss,
                 Iced.Intel.Mnemonic.Rsqrtss
                Return True
            Case Else
                Return False
        End Select
    End Function

    ' ─────────────────────────────────────────────────────────────────────
    ' Remote-memory read helper.  Kept private to this module; if a second
    ' consumer needs it later, promote to HandleEnumerator alongside the
    ' existing ReadProcessMemory_HE.
    ' ─────────────────────────────────────────────────────────────────────
    Private Const PROCESS_QUERY_LIMITED_INFORMATION As UInteger = &H1000UI
    Private Const PROCESS_VM_READ As UInteger = &H10UI

    ' SIZE_T params use IntPtr so the native 8-byte write to the out-param
    ' lands in a correctly-sized managed slot — a `ByRef Integer` here would
    ' make the native kernel scribble 4 bytes past the slot, intermittently
    ' corrupting the adjacent stack and surfacing as ExecutionEngineException.
    <DllImport("kernel32.dll", SetLastError:=True, EntryPoint:="ReadProcessMemory")>
    Private Function ReadProcessMemory(hProcess As IntPtr,
                                        lpBaseAddress As IntPtr,
                                        lpBuffer As Byte(),
                                        nSize As IntPtr,
                                        ByRef lpNumberOfBytesRead As IntPtr) As Boolean
    End Function

    ' Handle-based read.  Callers that make many reads in a row should open
    ' one handle and keep calling this, rather than repeatedly going through
    ' the pid-based ReadRemote (which pays an OpenProcess/CloseHandle per
    ' call — slow, and EDR-visible as suspicious RPM reconnaissance).
    Private Function ReadRemoteWithHandle(hProcess As IntPtr,
                                           remoteAddr As ULong,
                                           length As Integer,
                                           debugAction As Action(Of String)) As Byte()
        ' Guard the common degenerate case explicitly — `Dim buf(length - 1)`
        ' with length == 0 produces `Dim buf(-1)` which VB allows as an empty
        ' array, but length < 0 overflows ReDim.  Return a defined empty slice
        ' either way so callers always see Byte() | Nothing semantics.
        If length <= 0 Then Return Array.Empty(Of Byte)()

        Dim buf(length - 1) As Byte
        Dim read As IntPtr = IntPtr.Zero
        ' AsSignedLong rather than CLng — remoteAddr is ULong and a kernel-space
        ' address (or an ASLR'd module above 0x8000_0000_0000_0000) overflows
        ' the range check CLng applies.  BitConverter is a pure reinterpret.
        If ReadProcessMemory(hProcess, New IntPtr(AsSignedLong(remoteAddr)), buf,
                             New IntPtr(length), read) AndAlso read.ToInt64() > 0 Then
            Dim readInt As Integer = CInt(Math.Min(CLng(length), read.ToInt64()))
            If readInt < length Then ReDim Preserve buf(readInt - 1)
            Return buf
        End If
        AppUtils.DebugLog("ExportReverser",
            $"ReadRemote: ReadProcessMemory failed at 0x{remoteAddr:X} " &
            $"(err {Marshal.GetLastWin32Error()})", debugAction)
        Return Nothing
    End Function

    ' Thin wrapper for one-shot reads.  TryReverseByPrologue holds its own
    ' handle for the duration of a Tier-2 walk and uses ReadRemoteWithHandle
    ' directly; this helper is kept for other callers that want a single read.
    Private Function ReadRemote(pid As Integer,
                                 remoteAddr As ULong,
                                 length As Integer,
                                 debugAction As Action(Of String)) As Byte()
        Dim h = NativeMethods.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION Or PROCESS_VM_READ, False, CUInt(pid))
        If h = IntPtr.Zero Then
            AppUtils.DebugLog("ExportReverser",
                $"ReadRemote: OpenProcess failed for PID {pid} " &
                $"(err {Marshal.GetLastWin32Error()})", debugAction)
            Return Nothing
        End If
        Try
            Return ReadRemoteWithHandle(h, remoteAddr, length, debugAction)
        Finally
            NativeMethods.CloseHandle(h)
        End Try
    End Function

End Module
