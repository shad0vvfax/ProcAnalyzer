Option Strict On
Option Infer On

Imports System.Linq
Imports System.Text
Imports System.Text.RegularExpressions

' Generates a starting-point C snippet for a resolved DLL!Function call —
' the function's real signature, one declared local per parameter (with a
' sensible default value or idiom already filled in), and a Result struct
' that automatically captures the return value plus every pointer-typed
' parameter's final contents. The analyst edits values, not structure.
' This replaces the entire old per-parameter UI pipeline: ClassifyType's
' literal-name dispatch, the ~35 hand-written BuildXxxSpec functions, the
' generic PDB-driven struct walker built to cover the rest, and the
' NativeFieldSpec/PackStructLocalWithPointers binary-packing engine
' underneath all of it. None of that is needed once tcc.exe is doing the
' real compiling against the real phnt/SDK headers — the compiler IS the
' authority on layout and calling convention now, not a hand-rolled VB
' re-implementation of one. The only thing this file still uses from that
' old machinery is the TypeTree model itself (InjectDLL.NativeTypeNode /
' SymbolResolver.ResolveTypeTree) — repurposed here for scaffolding
' helpful comments and idiom selection, not for building packable bytes.
' TryBuildIdiom() handles types that need real construction code
' (UNICODE_STRING, OBJECT_ATTRIBUTES, IO_STATUS_BLOCK, LARGE_INTEGER,
' SECURITY_ATTRIBUTES, HANDLE, raw string pointers). It runs the incoming
' TypeName through TryCanonicalize() to strip CONST/P/LP/PC/* wrappers
' down to a base name, then dispatches through the _idioms Dictionary.
' Adding a new idiom is ONE entry in BuildIdiomTable() — the helpers
' Output / InputLocal / ConstAware cover the common shapes; drop to
' a raw multi-line Sub lambda for the odd custom cases (HANDLE,
' OBJECT_ATTRIBUTES, CONTEXT, SECURITY_DESCRIPTOR, raw string ptrs). A wrong or missing entry
' only means slightly less convenient starter code, never a mis-packed
' struct.
' TryGetKnownPointerInnerScalar covers the P<Scalar> output-param
' pattern (PULONG, PHANDLE, PLUID, etc.) without needing a type tree.
' Every generated Result struct is followed by SNIPPET_ASSERT_FITS(Result)
' (see SnippetContract.h) — a compile-time check that fails the build
' instead of letting an oversized Result silently overflow the remote
' output buffer at runtime.
Public Module SnippetTemplateBuilder

    ' One parameter's scaffolding decision. Exactly one of LocalDecl /
    ' InlineLiteral is populated; CallArgExpr is always populated (what to
    ' write at this position in the actual call).
    Private Class ParamPlan
        Public Property Name As String
        Public Property LocalDeclLines As List(Of String) = New List(Of String)()
        Public Property InlineLiteral As String = Nothing
        Public Property CallArgExpr As String
        Public Property ResultFieldType As String = Nothing   ' Nothing unless this param became a Result field
        Public Property ResultFieldComment As String = Nothing
    End Class

    ' Builds a complete starting .c file for dllName!functionName, given
    ' its resolved parameter list (Name/TypeName/TypeTree — the exact same
    ' SymbolResolver.ResolvedParameter list the old per-parameter UI used
    ' to build textboxes from).
    Public Function BuildTemplate(dllName As String, functionName As String,
                                   parameters As List(Of SymbolResolver.ResolvedParameter),
                                   Optional resolvedSignature As String = Nothing,
                                   Optional isManualMapped As Boolean = False) As String
        Dim sb As New StringBuilder()
        Dim ordered = If(parameters, New List(Of SymbolResolver.ResolvedParameter)()).
                      OrderBy(Function(p) p.Ordinal).ToList()

        Dim plans As New List(Of ParamPlan)()
        For Each p In ordered
            plans.Add(PlanParameter(p))
        Next

        Dim voidRet As Boolean = IsVoidReturn(resolvedSignature)
        Dim noRet As Boolean = IsNoReturn(resolvedSignature)
        Dim hasOutputParams = plans.Any(Function(plan) plan.ResultFieldType IsNot Nothing)
        Dim needsResultStruct = Not voidRet OrElse hasOutputParams

        ' ── Header ───────────────────────────────────────────────────────
        sb.AppendLine("/*")
        sb.AppendLine($" * Auto-generated starting point for {dllName}!{functionName}.")
        sb.AppendLine(" * Declarations and default values below are a best guess from the")
        sb.AppendLine(" * resolved symbol info — check them, especially anything marked TODO,")
        sb.AppendLine(" * before relying on the result.")
        If isManualMapped Then
            sb.AppendLine(" *")
            sb.AppendLine(" * MANUAL-MAPPED TARGET: the loader has no record of this DLL (no PEB.Ldr")
            sb.AppendLine(" * entry, no import lib), so we resolve the export at runtime by walking")
            sb.AppendLine(" * process memory — SnippetResolveManualExport() finds the MEM_PRIVATE MZ")
            sb.AppendLine(" * region whose export directory Name matches, then looks up the export by")
            sb.AppendLine(" * name.  The snippet is self-contained: DLL name and export name live in")
            sb.AppendLine(" * the source, so calling this later gets the same behavior regardless of")
            sb.AppendLine(" * what's currently highlighted in the functions list.  If the resolved")
            sb.AppendLine(" * parameter list is wrong, edit the PFN_TARGET typedef — MSVC's x64 ABI")
            sb.AppendLine(" * ignores the declared calling convention, so parameter TYPES are what")
            sb.AppendLine(" * matter.")
        End If
        If noRet Then
            sb.AppendLine(" *")
            sb.AppendLine(" * WARNING: this function is DECLSPEC_NORETURN — calling it terminates")
            sb.AppendLine(" * the current thread or process. Run() will never return and the output")
            sb.AppendLine(" * buffer will not be read by the host.")
        End If
        sb.AppendLine(" */")
        sb.AppendLine("#include ""SnippetContract.h""")
        sb.AppendLine("#include <phnt_windows.h>")
        sb.AppendLine("#include <phnt.h>")
        If isManualMapped Then
            sb.AppendLine("#include ""SnippetManualMap.h""   /* SnippetResolveManualExport — must come after phnt_windows.h */")
        End If
        sb.AppendLine()

        ' Emit the resolved signature as a ready-to-uncomment fallback declaration.
        ' If the function postdates the bundled phnt snapshot the compiler will
        ' report it as undefined — the user just removes the leading // on the line.
        ' (If that then produces a redeclaration error it IS in phnt and the real
        ' problem is something else — a misspelling, wrong header, etc.)
        ' Skip for manual-mapped targets: there is no external declaration to fall
        ' back on, we're calling through a pointer we resolve at runtime.
        If Not isManualMapped AndAlso Not String.IsNullOrWhiteSpace(resolvedSignature) Then
            sb.AppendLine("/* If the compiler reports this function as undefined, uncomment:")
            sb.AppendLine($"// {resolvedSignature.Trim()};")
            sb.AppendLine("*/")
            sb.AppendLine()
        End If

        ' ── Function pointer typedef (manual-mapped only) ────────────────
        ' Constructed from the ordered plans so parameter types match the
        ' resolved signature.  If a parameter's TypeName didn't resolve,
        ' void* is used as a safe stand-in — on x64 that still passes the
        ' argument through the correct register (all types are 8 bytes wide
        ' in registers regardless of declared size).  Calling convention is
        ' intentionally omitted; MSVC collapses everything to the x64 ABI.
        ' Return type is LONG_PTR (not LONG) so pointer-returning APIs
        ' — LoadLibraryW, VirtualAllocEx, GetProcAddress, HeapAlloc, any
        ' HANDLE-returning call — survive on x64 without the upper 32 bits
        ' being truncated.
        If isManualMapped Then
            Dim pfnRet As String = If(voidRet, "void", "LONG_PTR")
            Dim pfnParams As String
            If ordered.Count = 0 Then
                pfnParams = "void"
            Else
                pfnParams = String.Join(", ",
                    ordered.Select(Function(p) If(String.IsNullOrWhiteSpace(p.TypeName), "void*", p.TypeName)))
            End If
            sb.AppendLine($"typedef {pfnRet} (*PFN_TARGET)({pfnParams});")
            sb.AppendLine()
        End If

        ' ── Result struct ────────────────────────────────────────────────
        ' Omit entirely when the function returns VOID and has no output params —
        ' an empty C struct is not valid standard C.
        If needsResultStruct Then
            sb.AppendLine("typedef struct {")
            If Not voidRet Then
                sb.AppendLine("    LONG_PTR returnValue;   /* the function's own return value — reinterpret as")
                sb.AppendLine("                               NTSTATUS/HRESULT/BOOL/HANDLE/PVOID as appropriate.")
                sb.AppendLine("                               Width matches the target's pointer size so HANDLE-")
                sb.AppendLine("                               and pointer-returning APIs are not truncated on x64. */")
            End If
            For Each plan In plans
                If plan.ResultFieldType IsNot Nothing Then
                    Dim comment = If(plan.ResultFieldComment IsNot Nothing, "   /* " & plan.ResultFieldComment & " */", "")
                    sb.AppendLine($"    {plan.ResultFieldType} {plan.Name};{comment}")
                End If
            Next
            sb.AppendLine("} Result;")
            sb.AppendLine("SNIPPET_ASSERT_FITS(Result); /* fails to compile if Result outgrows SNIPPET_OUTBUF_SIZE */")
            sb.AppendLine()
        End If

        ' ── Run() ────────────────────────────────────────────────────────
        sb.AppendLine("SNIPPET_EXPORT void Run(void* outBuf) {")
        If needsResultStruct Then
            sb.AppendLine("    Result* result = (Result*)outBuf;")
        Else
            sb.AppendLine("    (void)outBuf;")
        End If
        sb.AppendLine()

        ' Manual-mapped: resolve the export by name at runtime, bail if the
        ' module or export isn't present.  Ordinary loader-tracked path calls
        ' the function directly and lets the linker find it via import lib.
        If isManualMapped Then
            sb.AppendLine($"    PFN_TARGET fn = (PFN_TARGET)SnippetResolveManualExport(""{dllName}"", ""{functionName}"");")
            sb.AppendLine("    if (!fn) return;   /* module not mapped, or export not found */")
            sb.AppendLine()
        End If

        For Each plan In plans
            For Each line In plan.LocalDeclLines
                sb.AppendLine("    " & line)
            Next
        Next
        If plans.Any(Function(p) p.LocalDeclLines.Count > 0) Then sb.AppendLine()

        Dim argList = String.Join(", ", plans.Select(Function(p) p.CallArgExpr))
        Dim callExpr As String =
            If(isManualMapped, $"fn({argList})", $"{functionName}({argList})")
        If voidRet Then
            sb.AppendLine($"    {callExpr};")
        Else
            sb.AppendLine($"    result->returnValue = (LONG_PTR){callExpr};")
        End If
        sb.AppendLine("}")

        Return sb.ToString()
    End Function

    ' Returns True when the resolved signature declares a VOID return type.
    ' Finds the calling convention token and checks that the word immediately
    ' before it is VOID — reliable for all standard NT/Win32 signature formats.
    ' Fallback (no CC token) uses a leading-VOID regex rather than a raw
    ' Contains(" VOID ") — the latter would false-positive on a parameter
    ' named VOID or on annotations like _Out_ VOID appearing mid-signature.
    Private Function IsVoidReturn(sig As String) As Boolean
        If String.IsNullOrWhiteSpace(sig) Then Return False
        Dim upper = sig.Trim().ToUpperInvariant()
        For Each cc In {"__STDCALL", "__CDECL", "NTAPI", "WINAPI", "APIENTRY", "CALLBACK"}
            Dim token = " " & cc & " "
            Dim idx = upper.IndexOf(token)
            If idx > 0 Then
                Dim before = upper.Substring(0, idx).Trim()
                Dim lastSpace = before.LastIndexOf(" "c)
                Dim retType = If(lastSpace >= 0, before.Substring(lastSpace + 1), before)
                Return retType = "VOID"
            End If
        Next
        Return Regex.IsMatch(upper, "^\s*VOID\s+\w")
    End Function

    ' Returns True when the resolved signature is marked DECLSPEC_NORETURN or
    ' the SAL _Analysis_noreturn_ attribute — the function never returns to its caller.
    Private Function IsNoReturn(sig As String) As Boolean
        If String.IsNullOrWhiteSpace(sig) Then Return False
        Dim upper = sig.ToUpperInvariant()
        Return upper.Contains("DECLSPEC_NORETURN") OrElse upper.Contains("_ANALYSIS_NORETURN_")
    End Function

    Private Function PlanParameter(p As SymbolResolver.ResolvedParameter) As ParamPlan
        Dim plan As New ParamPlan With {.Name = SanitizeCName(p.Name)}
        Dim tree = p.TypeTree

        ' Special idioms take priority — these need real construction code,
        ' not just a zero-initialised local, so they always get a Local
        ' (never a bare Result field) even though most of them are also
        ' worth inspecting afterward.
        If TryBuildIdiom(p, plan) Then Return plan

        If tree Is Nothing Then
            ' No resolved type-tree — most commonly because this parameter
            ' came from the SDK/phnt header-text fallback rather than live
            ' PDB type info, which has no notion of struct layout at all.
            ' IsPointerKind still tells us whether it LOOKS like a pointer,
            ' and for well-known P* types we can infer the output pattern.
            If XExeAndXDll.IsPointerKind(p.TypeName) Then
                Dim innerScalar = TryGetKnownPointerInnerScalar(p.TypeName)
                If innerScalar IsNot Nothing Then
                    ' Pointer to a known scalar — almost always an output param.
                    plan.ResultFieldType = innerScalar
                    plan.ResultFieldComment = $"out: {p.Name}"
                    plan.CallArgExpr = $"&result->{plan.Name}"
                Else
                    plan.LocalDeclLines.Add($"{p.TypeName} {plan.Name} = NULL; /* TODO: pointer type, but its layout didn't resolve — verify */")
                    plan.CallArgExpr = plan.Name
                End If
            Else
                plan.LocalDeclLines.Add($"{p.TypeName} {plan.Name} = 0;")
                plan.CallArgExpr = plan.Name
            End If
            Return plan
        End If

        Select Case tree.Kind
            Case XExeAndXDll.NativeNodeKind.Pointer
                Dim pointee = tree.Pointee
                If pointee Is Nothing OrElse pointee.Kind = XExeAndXDll.NativeNodeKind.Unknown Then
                    plan.LocalDeclLines.Add($"{p.TypeName} {plan.Name} = NULL; /* TODO: unresolved pointee type */")
                    plan.CallArgExpr = plan.Name
                    Return plan
                End If

                Select Case pointee.Kind
                    Case XExeAndXDll.NativeNodeKind.BaseScalar, XExeAndXDll.NativeNodeKind.Enum_
                        ' PULONG / PHANDLE / PBOOLEAN-shaped — overwhelmingly an
                        ' output parameter in real NT/Win32 APIs. Make it a Result
                        ' field so the call result is captured automatically with
                        ' no extra work, instead of a throwaway local.
                        plan.ResultFieldType = pointee.TypeName
                        plan.ResultFieldComment = $"out: {p.Name}"
                        plan.CallArgExpr = $"&result->{plan.Name}"

                    Case XExeAndXDll.NativeNodeKind.Struct
                        ' Pointer to a struct, no idiom matched it above — make it
                        ' a Result field too (zero-initialised by virtue of outBuf
                        ' being zero-filled before Run() is called), and list its
                        ' real member names as a comment so you know what's there
                        ' to fill in or inspect, without guessing.
                        plan.ResultFieldType = pointee.TypeName
                        plan.ResultFieldComment = BuildMemberHint(pointee, p.Name)
                        plan.CallArgExpr = $"&result->{plan.Name}"

                    Case Else
                        plan.LocalDeclLines.Add($"{p.TypeName} {plan.Name} = NULL; /* TODO: {pointee.Kind} pointee not auto-scaffolded */")
                        plan.CallArgExpr = plan.Name
                End Select

            Case XExeAndXDll.NativeNodeKind.BaseScalar, XExeAndXDll.NativeNodeKind.Enum_
                plan.LocalDeclLines.Add($"{tree.TypeName} {plan.Name} = 0;")
                plan.CallArgExpr = plan.Name

            Case Else
                plan.LocalDeclLines.Add($"{p.TypeName} {plan.Name} = 0; /* TODO: {tree.Kind} not auto-scaffolded */")
                plan.CallArgExpr = plan.Name
        End Select

        Return plan
    End Function

    ' ---- Idiom dispatch --------------------------------------------------
    '
    ' TryBuildIdiom normalizes the incoming type name (strips CONST /
    ' trailing * / P|LP|PC pointer prefixes) and looks the canonical base
    ' name up in _idioms.  One entry per canonical base name; adding a new
    ' idiom is ONE Dictionary insertion in BuildIdiomTable().
    '
    ' Behavior split from the old two-Select design:
    '
    '   * Types the SDK/phnt headers wrap in typedef aliases (LPFILETIME,
    '     PSYSTEMTIME, POBJECT_ATTRIBUTES, ...) canonicalize down to their
    '     base names (FILETIME, SYSTEMTIME, OBJECT_ATTRIBUTES) via the
    '     prefix strip, so one entry covers every alias variant of a type.
    '   * Raw C syntax the PDB fallback path produces (`FILETIME*`,
    '     `CONST OBJECT_ATTRIBUTES*`) reaches the same base names after
    '     CONST / trailing-* strip, and the IsConst flag lets an entry
    '     branch input-local vs output-field where it matters.
    '   * String pointer aliases (PWSTR, LPCWSTR, PCSTR, ...) are folded
    '     to canonical WCHAR / CHAR by a small explicit alias table inside
    '     TryCanonicalize, since prefix stripping alone can't reduce them
    '     to a single base name.

    Private Class IdiomContext
        Public Property Plan As ParamPlan
        Public Property Param As SymbolResolver.ResolvedParameter
        Public Property IsConst As Boolean
    End Class

    Private Delegate Sub IdiomAction(ctx As IdiomContext)

    Private ReadOnly _idioms As Dictionary(Of String, IdiomAction) = BuildIdiomTable()

    ' Idiom keys allowed to fire on a bare (non-pointer, non-const) source
    ' form.  Every other entry is pointer-shaped — its code emits `&x` /
    ' `&result->x` / assumes an addressable local — and firing it on a
    ' by-value struct param would produce wrong C.
    Private ReadOnly _scalarShapedIdioms As New HashSet(Of String)(StringComparer.OrdinalIgnoreCase) From {"HANDLE", "ACCESS_MASK"}

    Private Function TryBuildIdiom(p As SymbolResolver.ResolvedParameter, plan As ParamPlan) As Boolean
        Dim canonical = TryCanonicalize(p.TypeName)
        If Not canonical.HasValue Then Return False

        Dim key = canonical.Value.BaseName
        ' Symmetric shape check: reject when the source form's pointer-ness
        ' doesn't match the entry's shape category.
        '   - bare `POINT`/`FILETIME` (by value) must not fire a pointer idiom
        '   - `PHANDLE`/`LPHANDLE` (pointer output) must not fire the scalar
        '     HANDLE idiom — PHANDLE falls through to the tree branch or to
        '     TryGetKnownPointerInnerScalar, which produce the right
        '     `&result->handle` output-field code.
        Dim isScalarIdiom = _scalarShapedIdioms.Contains(key)
        If canonical.Value.WasPointer = isScalarIdiom Then Return False

        Dim action As IdiomAction = Nothing
        If Not _idioms.TryGetValue(key, action) Then Return False

        action(New IdiomContext With {
            .Plan = plan,
            .Param = p,
            .IsConst = canonical.Value.IsConst
        })
        Return True
    End Function

    ' Reduces a raw or typedef'd type name to (BaseName, IsConst, WasPointer)
    ' suitable for _idioms lookup.  WasPointer says whether the source form
    ' expresses a pointer at all — set by any of `CONST X`, trailing `*`,
    ' `P`/`LP`/`PC`/`LPC` prefix strip, or a string-alias hit.  Returns
    ' Nothing when no canonicalization applies (bare scalars like "ULONG"
    ' — those fall through to PlanParameter's tree-based branches).
    Private Function TryCanonicalize(typeName As String) As (BaseName As String, IsConst As Boolean, WasPointer As Boolean)?
        If String.IsNullOrWhiteSpace(typeName) Then Return Nothing
        Dim upper = typeName.Trim().ToUpperInvariant()
        Dim isConst = False
        Dim wasPointer = False

        ' Leading CONST — raw C syntax like "CONST FILETIME*".  Only makes
        ' sense on pointer forms; the trailing `*` handles the pointer bit.
        If upper.StartsWith("CONST ") Then
            isConst = True
            upper = upper.Substring(6).Trim()
        End If

        ' Trailing * — raw C pointer syntax.  Typedef aliases don't have
        ' one; stripping is a no-op for them.
        If upper.EndsWith("*") Then
            wasPointer = True
            upper = upper.TrimEnd("*"c, " "c).Trim()
        End If

        ' Exact match on the base name — hits for raw syntax reduced to
        ' its struct name (FILETIME after "CONST FILETIME*" strip), and
        ' for names that came in bare (HANDLE, WCHAR).  WasPointer stays
        ' False for bare non-pointer forms — the caller filters those out.
        If _idioms.ContainsKey(upper) Then Return (upper, isConst, wasPointer)

        ' String-pointer aliases don't reduce to a single base name via
        ' prefix strip alone (PWSTR/PWCHAR/LPWSTR all mean the same thing
        ' but have different roots), so map them explicitly.  All string-
        ' pointer aliases are inherently pointer forms.
        Select Case upper
            Case "PWSTR", "PWCHAR", "LPWSTR" : Return ("WCHAR", isConst, True)
            Case "PCWSTR", "LPCWSTR", "PCWCHAR" : Return ("WCHAR", True, True)
            Case "PSTR", "PCHAR", "LPSTR" : Return ("CHAR", isConst, True)
            Case "PCSTR", "LPCSTR", "PCCHAR" : Return ("CHAR", True, True)
        End Select

        ' Strip a pointer prefix — longest first so "LPC"/"PC" (pointer to
        ' const) win over "LP"/"P".  Only accept the strip if it lands on
        ' a known base name; otherwise we'd wrongly canonicalize things
        ' like POINT ("OINT") or PROCESS_INFORMATION ("ROCESS_INFORMATION").
        Dim prefixes = {("LPC", True), ("PC", True), ("LP", False), ("P", False)}
        For Each prefix In prefixes
            If upper.Length > prefix.Item1.Length AndAlso upper.StartsWith(prefix.Item1) Then
                Dim stripped = upper.Substring(prefix.Item1.Length)
                If _idioms.ContainsKey(stripped) Then
                    Return (stripped, isConst OrElse prefix.Item2, True)
                End If
            End If
        Next

        Return Nothing
    End Function

    ' ---- Helper builders for the common idiom shapes ---------------------

    ' Output struct — call fills the field, we allocate nothing.
    Private Function Output(baseType As String, Optional memberHint As String = Nothing) As IdiomAction
        Return Sub(ctx)
                   ctx.Plan.ResultFieldType = baseType
                   ctx.Plan.ResultFieldComment = If(String.IsNullOrEmpty(memberHint),
                                                    $"out: {ctx.Param.Name}",
                                                    $"out: {ctx.Param.Name} ({memberHint})")
                   ctx.Plan.CallArgExpr = $"&result->{ctx.Plan.Name}"
               End Sub
    End Function

    ' Input struct — caller allocates a local, brace-initializes it, passes
    ' its address.  `initSuffix` is everything after the "=" (e.g. "{0}" or
    ' "{ sizeof(STARTUPINFOW) }").  `comment`, if given, is emitted as a
    ' /* … */ tail on the declaration line.
    Private Function InputLocal(baseType As String, initSuffix As String, Optional comment As String = Nothing) As IdiomAction
        Return Sub(ctx)
                   Dim tail = If(String.IsNullOrEmpty(comment), "", $" /* {comment} */")
                   ctx.Plan.LocalDeclLines.Add($"{baseType} {ctx.Plan.Name} = {initSuffix};{tail}")
                   ctx.Plan.CallArgExpr = $"&{ctx.Plan.Name}"
               End Sub
    End Function

    ' Const-aware struct — `const X*` is an input local; bare `X*` is an
    ' output Result field.  Used for the time/timestamp structs where both
    ' shapes appear across the Win32 surface.
    Private Function ConstAware(baseType As String, inputInit As String, Optional inputComment As String = Nothing) As IdiomAction
        Dim inputImpl = InputLocal(baseType, inputInit, inputComment)
        Dim outputImpl = Output(baseType)
        Return Sub(ctx)
                   If ctx.IsConst Then
                       inputImpl(ctx)
                   Else
                       outputImpl(ctx)
                   End If
               End Sub
    End Function

    ' Input struct whose first (or only) required-before-call field is
    ' `sizeof(struct)` — STARTUPINFOW, SECURITY_QUALITY_OF_SERVICE,
    ' DEVMODEW, etc.  Emits `X x = { sizeof(X) };`.
    Private Function InputCbSize(baseType As String, Optional comment As String = Nothing) As IdiomAction
        Return InputLocal(baseType, $"{{ sizeof({baseType}) }}", comment)
    End Function

    ' In-out struct where the caller sets a size field (cbSize / dwSize /
    ' length) before the call and the API fills the rest — WINDOWPLACEMENT,
    ' MONITORINFO, PROCESSENTRY32W, MODULEENTRY32W, ...  Lives in Result so
    ' the analyst inspects what came back.
    Private Function InOutCbSize(baseType As String, sizeField As String) As IdiomAction
        Return Sub(ctx)
                   ctx.Plan.ResultFieldType = baseType
                   ctx.Plan.ResultFieldComment = $"in/out: {ctx.Param.Name} — pre-call sets {sizeField}"
                   ctx.Plan.LocalDeclLines.Add($"result->{ctx.Plan.Name}.{sizeField} = sizeof({baseType});")
                   ctx.Plan.CallArgExpr = $"&result->{ctx.Plan.Name}"
               End Sub
    End Function

    ' ---- Table ------------------------------------------------------------

    Private Function BuildIdiomTable() As Dictionary(Of String, IdiomAction)
        Dim t As New Dictionary(Of String, IdiomAction)(StringComparer.OrdinalIgnoreCase)

        ' Output-only structs — call fills the Result field.
        t("IO_STATUS_BLOCK") = Output("IO_STATUS_BLOCK", "Status, Information")
        t("PROCESS_INFORMATION") = Output("PROCESS_INFORMATION", "hProcess, hThread, dwProcessId, dwThreadId")
        t("SYSTEM_INFO") = Output("SYSTEM_INFO")
        t("MEMORY_BASIC_INFORMATION") = Output("MEMORY_BASIC_INFORMATION", "BaseAddress, RegionSize, State, Protect, Type")
        t("WIN32_FIND_DATAW") = Output("WIN32_FIND_DATAW", "cFileName, nFileSizeLow/High, dwFileAttributes")
        t("WIN32_FIND_DATAA") = Output("WIN32_FIND_DATAA", "cFileName, nFileSizeLow/High, dwFileAttributes")

        ' Input-only structs — caller fills, passes address.
        t("OVERLAPPED") = InputLocal("OVERLAPPED", "{0}", "pass NULL instead for synchronous I/O")
        t("SECURITY_ATTRIBUTES") = InputLocal("SECURITY_ATTRIBUTES", "{ sizeof(SECURITY_ATTRIBUTES), NULL, FALSE }", "TODO")
        t("STARTUPINFOW") = InputCbSize("STARTUPINFOW", "TODO: fill in fields")
        t("STARTUPINFOA") = InputCbSize("STARTUPINFOA", "TODO: fill in fields")
        t("SECURITY_QUALITY_OF_SERVICE") = InputCbSize("SECURITY_QUALITY_OF_SERVICE",
            "TODO: set ImpersonationLevel (SecurityAnonymous..SecurityDelegation)")
        ' GENERIC_MAPPING is a required non-optional input — NULL crashes.
        t("GENERIC_MAPPING") = InputLocal("GENERIC_MAPPING",
            "{ FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_GENERIC_ALL }",
            "TODO: use the right _GENERIC_* constants for your object type")
        ' CLIENT_ID — {UniqueProcess, UniqueThread}, used by NtOpenProcess /
        ' NtOpenThread when passed alongside an OBJECT_ATTRIBUTES.
        t("CLIENT_ID") = InputLocal("CLIENT_ID", "{ 0, 0 }",
            "TODO: fill in UniqueProcess (HANDLE) and/or UniqueThread (HANDLE)")

        ' In-out cbSize / dwSize / length — caller stamps the size, API fills.
        t("WINDOWPLACEMENT") = InOutCbSize("WINDOWPLACEMENT", "length")
        t("MONITORINFO") = InOutCbSize("MONITORINFO", "cbSize")
        t("MONITORINFOEXW") = InOutCbSize("MONITORINFOEXW", "cbSize")
        t("MONITORINFOEXA") = InOutCbSize("MONITORINFOEXA", "cbSize")
        t("SCROLLINFO") = InOutCbSize("SCROLLINFO", "cbSize")
        t("DEVMODEW") = InOutCbSize("DEVMODEW", "dmSize")
        t("DEVMODEA") = InOutCbSize("DEVMODEA", "dmSize")
        t("PROCESSENTRY32W") = InOutCbSize("PROCESSENTRY32W", "dwSize")
        t("PROCESSENTRY32") = InOutCbSize("PROCESSENTRY32", "dwSize")
        t("MODULEENTRY32W") = InOutCbSize("MODULEENTRY32W", "dwSize")
        t("MODULEENTRY32") = InOutCbSize("MODULEENTRY32", "dwSize")
        t("THREADENTRY32") = InOutCbSize("THREADENTRY32", "dwSize")
        t("HEAPENTRY32") = InOutCbSize("HEAPENTRY32", "dwSize")
        t("HEAPLIST32") = InOutCbSize("HEAPLIST32", "dwSize")

        ' NT query-information outputs — every field is filled by the API.
        ' Analyst inspects the Result struct after the call returns.
        t("PROCESS_BASIC_INFORMATION") = Output("PROCESS_BASIC_INFORMATION",
            "ExitStatus, PebBaseAddress, AffinityMask, BasePriority, UniqueProcessId, InheritedFromUniqueProcessId")
        t("THREAD_BASIC_INFORMATION") = Output("THREAD_BASIC_INFORMATION",
            "ExitStatus, TebBaseAddress, ClientId, AffinityMask, Priority, BasePriority")
        t("SYSTEM_BASIC_INFORMATION") = Output("SYSTEM_BASIC_INFORMATION",
            "NumberOfProcessors, PageSize, NumberOfPhysicalPages, MinimumUserModeAddress, MaximumUserModeAddress")

        t("FILE_BASIC_INFORMATION") = Output("FILE_BASIC_INFORMATION",
            "CreationTime, LastAccessTime, LastWriteTime, ChangeTime, FileAttributes")
        t("FILE_STANDARD_INFORMATION") = Output("FILE_STANDARD_INFORMATION",
            "AllocationSize, EndOfFile, NumberOfLinks, DeletePending, Directory")
        t("FILE_INTERNAL_INFORMATION") = Output("FILE_INTERNAL_INFORMATION", "IndexNumber")
        t("FILE_POSITION_INFORMATION") = Output("FILE_POSITION_INFORMATION", "CurrentByteOffset")
        t("FILE_NETWORK_OPEN_INFORMATION") = Output("FILE_NETWORK_OPEN_INFORMATION",
            "CreationTime, LastAccessTime, LastWriteTime, ChangeTime, AllocationSize, EndOfFile, FileAttributes")
        t("FILE_ATTRIBUTE_TAG_INFORMATION") = Output("FILE_ATTRIBUTE_TAG_INFORMATION", "FileAttributes, ReparseTag")

        t("KEY_BASIC_INFORMATION") = Output("KEY_BASIC_INFORMATION",
            "LastWriteTime, TitleIndex, NameLength, Name")
        t("KEY_FULL_INFORMATION") = Output("KEY_FULL_INFORMATION",
            "LastWriteTime, TitleIndex, ClassOffset, ClassLength, SubKeys, MaxNameLen, MaxClassLen, Values, MaxValueNameLen, MaxValueDataLen")
        t("KEY_NODE_INFORMATION") = Output("KEY_NODE_INFORMATION",
            "LastWriteTime, TitleIndex, ClassOffset, ClassLength, NameLength, Name")
        t("KEY_VALUE_BASIC_INFORMATION") = Output("KEY_VALUE_BASIC_INFORMATION",
            "TitleIndex, Type, NameLength, Name")
        t("KEY_VALUE_PARTIAL_INFORMATION") = Output("KEY_VALUE_PARTIAL_INFORMATION",
            "TitleIndex, Type, DataLength, Data")
        t("KEY_VALUE_FULL_INFORMATION") = Output("KEY_VALUE_FULL_INFORMATION",
            "TitleIndex, Type, DataOffset, DataLength, NameLength, Name")

        t("OBJECT_BASIC_INFORMATION") = Output("OBJECT_BASIC_INFORMATION",
            "Attributes, GrantedAccess, HandleCount, PointerCount")
        t("OBJECT_TYPE_INFORMATION") = Output("OBJECT_TYPE_INFORMATION",
            "TypeName, TotalNumberOfObjects, TotalNumberOfHandles, ValidAccessMask")
        t("OBJECT_NAME_INFORMATION") = Output("OBJECT_NAME_INFORMATION", "Name")

        t("SECTION_BASIC_INFORMATION") = Output("SECTION_BASIC_INFORMATION",
            "BaseAddress, AllocationAttributes, MaximumSize")
        t("SECTION_IMAGE_INFORMATION") = Output("SECTION_IMAGE_INFORMATION",
            "TransferAddress, ZeroBits, MaximumStackSize, CommittedStackSize, SubSystemType, ImageCharacteristics, DllCharacteristics, Machine")

        ' Win32 general-purpose outputs.
        t("MSG") = Output("MSG", "hwnd, message, wParam, lParam, time, pt")
        t("BY_HANDLE_FILE_INFORMATION") = Output("BY_HANDLE_FILE_INFORMATION",
            "dwFileAttributes, ftCreationTime, ftLastAccessTime, ftLastWriteTime, nFileSizeLow/High, nNumberOfLinks, nFileIndexLow/High")
        t("WIN32_FILE_ATTRIBUTE_DATA") = Output("WIN32_FILE_ATTRIBUTE_DATA",
            "dwFileAttributes, ftCreationTime, ftLastAccessTime, ftLastWriteTime, nFileSizeLow/High")
        t("CONSOLE_SCREEN_BUFFER_INFO") = Output("CONSOLE_SCREEN_BUFFER_INFO",
            "dwSize, dwCursorPosition, wAttributes, srWindow, dwMaximumWindowSize")
        t("CONSOLE_CURSOR_INFO") = Output("CONSOLE_CURSOR_INFO", "dwSize, bVisible")
        t("INPUT_RECORD") = Output("INPUT_RECORD", "EventType, Event (KEY_EVENT/MOUSE_EVENT/...)")

        ' Advapi32 token outputs — GetTokenInformation with the matching class.
        ' Variable-length ones (TOKEN_USER, TOKEN_GROUPS, TOKEN_MANDATORY_LABEL)
        ' still work: SNIPPET_ASSERT_FITS(Result) fails the build if the
        ' concrete Result outgrows SNIPPET_OUTBUF_SIZE, prompting the
        ' analyst to size the buffer explicitly.
        t("TOKEN_USER") = Output("TOKEN_USER", "User.Sid, User.Attributes")
        t("TOKEN_GROUPS") = Output("TOKEN_GROUPS", "GroupCount, Groups[]")
        t("TOKEN_STATISTICS") = Output("TOKEN_STATISTICS",
            "TokenId, AuthenticationId, ExpirationTime, TokenType, ImpersonationLevel, DynamicCharged, DynamicAvailable, GroupCount, PrivilegeCount, ModifiedId")
        t("TOKEN_ELEVATION") = Output("TOKEN_ELEVATION", "TokenIsElevated")
        t("TOKEN_MANDATORY_LABEL") = Output("TOKEN_MANDATORY_LABEL", "Label.Sid, Label.Attributes")
        t("TOKEN_SOURCE") = Output("TOKEN_SOURCE", "SourceName, SourceIdentifier")
        t("TOKEN_OWNER") = Output("TOKEN_OWNER", "Owner (PSID)")
        t("TOKEN_PRIMARY_GROUP") = Output("TOKEN_PRIMARY_GROUP", "PrimaryGroup (PSID)")

        ' NT string structs — same shape as UNICODE_STRING but for ANSI/OEM.
        Dim ansiStringInit As IdiomAction =
            Sub(ctx)
                ctx.Plan.LocalDeclLines.Add($"ANSI_STRING {ctx.Plan.Name};")
                ctx.Plan.LocalDeclLines.Add($"RtlInitAnsiString(&{ctx.Plan.Name}, ""TODO""); /* TODO */")
                ctx.Plan.CallArgExpr = $"&{ctx.Plan.Name}"
            End Sub
        t("ANSI_STRING") = ansiStringInit
        t("STRING") = ansiStringInit   ' STRING is a typedef of ANSI_STRING in NT
        t("OEM_STRING") = ansiStringInit

        ' Const-aware: const pointer → input local, bare pointer → output field.
        t("FILETIME") = ConstAware("FILETIME", "{0}", "TODO: fill in dwLowDateTime, dwHighDateTime")
        t("SYSTEMTIME") = ConstAware("SYSTEMTIME", "{0}", "TODO: fill in wYear, wMonth, wDay, etc.")

        ' LARGE_INTEGER defaults to input regardless of constness — most
        ' ntdll uses (NtWaitFor*, NtDelayExecution, file offsets, timeouts)
        ' are input.  Rare out-LARGE_INTEGER callers (NtQueryPerformanceCounter,
        ' GetFileSizeEx) edit the generated snippet by hand.
        t("LARGE_INTEGER") = Sub(ctx)
                                 ctx.Plan.LocalDeclLines.Add($"LARGE_INTEGER {ctx.Plan.Name};")
                                 ctx.Plan.LocalDeclLines.Add($"{ctx.Plan.Name}.QuadPart = 0; /* TODO */")
                                 ctx.Plan.CallArgExpr = $"&{ctx.Plan.Name}"
                             End Sub

        ' Constructed structs — real multi-line setup, not a brace init.
        t("OBJECT_ATTRIBUTES") = Sub(ctx)
                                     Dim pathVar = ctx.Plan.Name & "Path"
                                     ctx.Plan.LocalDeclLines.Add($"UNICODE_STRING {pathVar};")
                                     ctx.Plan.LocalDeclLines.Add($"RtlInitUnicodeString(&{pathVar}, L""\\??\\C:\\TODO\\path""); /* TODO */")
                                     ctx.Plan.LocalDeclLines.Add($"OBJECT_ATTRIBUTES {ctx.Plan.Name};")
                                     ctx.Plan.LocalDeclLines.Add($"InitializeObjectAttributes(&{ctx.Plan.Name}, &{pathVar}, OBJ_CASE_INSENSITIVE, NULL, NULL);")
                                     ctx.Plan.CallArgExpr = $"&{ctx.Plan.Name}"
                                 End Sub

        t("UNICODE_STRING") = Sub(ctx)
                                  ctx.Plan.LocalDeclLines.Add($"UNICODE_STRING {ctx.Plan.Name};")
                                  ctx.Plan.LocalDeclLines.Add($"RtlInitUnicodeString(&{ctx.Plan.Name}, L""TODO""); /* TODO */")
                                  ctx.Plan.CallArgExpr = $"&{ctx.Plan.Name}"
                              End Sub

        ' CONTEXT is in-out; lives in Result so the analyst can inspect
        ' returned registers, plus a pre-call ContextFlags initialization.
        t("CONTEXT") = Sub(ctx)
                           ctx.Plan.ResultFieldType = "CONTEXT"
                           ctx.Plan.ResultFieldComment = $"out/in: {ctx.Param.Name}"
                           ctx.Plan.LocalDeclLines.Add($"result->{ctx.Plan.Name}.ContextFlags = CONTEXT_ALL; /* TODO: narrow flags; fill registers before NtSetContextThread */")
                           ctx.Plan.CallArgExpr = $"&result->{ctx.Plan.Name}"
                       End Sub

        ' SECURITY_DESCRIPTOR — the parameter is already a pointer type
        ' (opaque handle-shaped), so no & of a local: declare PSD, pass
        ' the pointer variable directly.
        t("SECURITY_DESCRIPTOR") = Sub(ctx)
                                       ctx.Plan.LocalDeclLines.Add($"PSECURITY_DESCRIPTOR {ctx.Plan.Name} = NULL; /* TODO: construct or pass NULL for default */")
                                       ctx.Plan.CallArgExpr = ctx.Plan.Name
                                   End Sub

        ' HANDLE scalar — exact-name allowlist to guess self-referencing
        ' handles.  Any other name gets a TODO so the analyst supplies a
        ' real handle explicitly (avoids the old false positive that
        ' matched SourceProcessHandle / TargetProcessHandle to the
        ' current process).
        Dim selfProcess = New HashSet(Of String)(StringComparer.OrdinalIgnoreCase) From {"HPROCESS", "PROCESSHANDLE", "PROCESS"}
        Dim selfThread = New HashSet(Of String)(StringComparer.OrdinalIgnoreCase) From {"HTHREAD", "THREADHANDLE", "THREAD"}
        t("HANDLE") = Sub(ctx)
                          Dim nameUp = ctx.Plan.Name.ToUpperInvariant()
                          If selfProcess.Contains(nameUp) Then
                              ctx.Plan.LocalDeclLines.Add($"HANDLE {ctx.Plan.Name} = NtCurrentProcess();")
                          ElseIf selfThread.Contains(nameUp) Then
                              ctx.Plan.LocalDeclLines.Add($"HANDLE {ctx.Plan.Name} = NtCurrentThread();")
                          Else
                              ctx.Plan.LocalDeclLines.Add($"HANDLE {ctx.Plan.Name} = 0; /* TODO: supply a valid handle */")
                          End If
                          ctx.Plan.CallArgExpr = ctx.Plan.Name
                      End Sub

        ' ACCESS_MASK scalar input — 0 is technically valid but fails almost
        ' every NT open (STATUS_ACCESS_DENIED / STATUS_INVALID_PARAMETER),
        ' so the TODO nudges the analyst toward the Flag Ref. dialog to
        ' compose a real mask (SECTION_ALL_ACCESS, PROCESS_QUERY_INFORMATION
        ' | READ_CONTROL, etc.).
        t("ACCESS_MASK") = Sub(ctx)
                               ctx.Plan.LocalDeclLines.Add($"ACCESS_MASK {ctx.Plan.Name} = 0; /* TODO: compose via Flag Ref. — 0 fails almost every NT open */")
                               ctx.Plan.CallArgExpr = ctx.Plan.Name
                           End Sub

        ' Raw string pointers — inline literal at the call site, no local.
        ' Canonicalized to WCHAR / CHAR by the string-alias table in
        ' TryCanonicalize (covers PWSTR/LPWSTR/PCWSTR/... and the ASCII
        ' equivalents).  Bare WCHAR* / CONST WCHAR* also land here after
        ' the CONST + * strip.
        t("WCHAR") = Sub(ctx) ctx.Plan.CallArgExpr = "L""TODO"""
        t("CHAR") = Sub(ctx) ctx.Plan.CallArgExpr = """TODO"""

        Return t
    End Function

    ' Maps well-known P*/LP* type names to their inner type so no-tree pointer
    ' params become Result fields instead of TODO comments. Covers both the NT
    ' (P prefix) and Win32 (LP prefix) naming conventions since they're identical
    ' at the pointer level on 32-bit and 64-bit Windows.
    ' Only genuine output scalars belong here — complex input structs go in TryBuildIdiom.
    Private Function TryGetKnownPointerInnerScalar(typeName As String) As String
        Select Case typeName.Trim().ToUpperInvariant()
            ' ── Unsigned integers (NT P* and Win32 LP* variants) ─────────────────
            Case "PULONG", "LPULONG" : Return "ULONG"
            Case "PDWORD", "LPDWORD" : Return "DWORD"
            Case "PULONG_PTR" : Return "ULONG_PTR"
            Case "PULONG64" : Return "ULONG64"
            Case "PULONGLONG" : Return "ULONGLONG"
            Case "PUINT", "LPUINT" : Return "UINT"
            Case "PUINT_PTR" : Return "UINT_PTR"
            Case "PSIZE_T" : Return "SIZE_T"
            Case "PDWORD_PTR" : Return "DWORD_PTR"
            Case "PUSHORT", "PWORD", "LPWORD" : Return "USHORT"
            Case "PBYTE", "PUCHAR", "LPBYTE" : Return "BYTE"
            ' ── Signed integers ───────────────────────────────────────────────────
            Case "PLONG", "LPLONG" : Return "LONG"
            Case "PLONG_PTR" : Return "LONG_PTR"
            Case "PLONGLONG" : Return "LONGLONG"
            Case "PINT", "LPINT" : Return "INT"
            Case "PSHORT" : Return "SHORT"
            Case "PKPRIORITY" : Return "KPRIORITY"   ' typedef LONG
            ' ── Booleans ──────────────────────────────────────────────────────────
            Case "PBOOLEAN" : Return "BOOLEAN"
            Case "PBOOL", "LPBOOL" : Return "BOOL"
            ' ── Status / error codes ──────────────────────────────────────────────
            Case "PNTSTATUS" : Return "NTSTATUS"
            Case "PHRESULT" : Return "HRESULT"
            ' ── Handles ───────────────────────────────────────────────────────────
            Case "PHANDLE", "LPHANDLE" : Return "HANDLE"
            Case "PHKEY" : Return "HKEY"    ' registry handle output
            Case "PPVOID" : Return "PVOID"   ' output address parameter
            ' ── Access rights ─────────────────────────────────────────────────────
            Case "PACCESS_MASK" : Return "ACCESS_MASK"
            Case "PREGSAM" : Return "REGSAM"
            ' ── Small fixed structs always used as outputs ────────────────────────
            Case "PLUID" : Return "LUID"    ' 8 bytes: LowPart + HighPart
            Case Else : Return Nothing
        End Select
    End Function

    ' "out: FieldName (members: A, B, C)" — lets the analyst see what's
    ' actually in an unfamiliar struct without guessing or looking it up.
    Private Function BuildMemberHint(structNode As XExeAndXDll.NativeTypeNode, paramName As String) As String
        If structNode.Members Is Nothing OrElse structNode.Members.Count = 0 Then
            Return $"out: {paramName}"
        End If
        Dim names = structNode.Members.Take(8).Select(Function(m) m.Name)
        Dim suffix = If(structNode.Members.Count > 8, ", ...", "")
        Return $"out: {paramName} (members: {String.Join(", ", names)}{suffix})"
    End Function

    Private Function SanitizeCName(name As String) As String
        If String.IsNullOrWhiteSpace(name) Then Return "param"
        Dim cleaned = New String(name.Select(Function(c) If(Char.IsLetterOrDigit(c) OrElse c = "_"c, c, "_"c)).ToArray())
        If cleaned.Length = 0 OrElse Char.IsDigit(cleaned(0)) Then cleaned = "p_" & cleaned
        Return cleaned
    End Function

End Module
