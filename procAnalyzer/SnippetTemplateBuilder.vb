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
' SECURITY_ATTRIBUTES, HANDLE, raw string pointers). Extend it as you
' hit new types — a wrong or missing entry only means slightly less
' convenient starter code, never a mis-packed struct.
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

    ' Returns True (and fully populates plan) when typeUpper matches a
    ' well-known idiom worth real construction code instead of a bare
    ' zero-initialised local. Extend this as you hit more of these.
    Private Function TryBuildIdiom(p As SymbolResolver.ResolvedParameter, plan As ParamPlan) As Boolean
        ' Guard against a Nothing TypeName — the PDB fallback path can hand
        ' us a parameter with no resolved type string at all, and every
        ' Select-Case below would NRE on .Trim().  Nothing → no idiom match;
        ' PlanParameter's tree-based branches take over from here.
        If String.IsNullOrWhiteSpace(p.TypeName) Then Return False
        Dim typeUpper = p.TypeName.Trim().ToUpperInvariant()

        Select Case typeUpper

            ' ── NT object path / attribute structs ───────────────────────────────────
            Case "POBJECT_ATTRIBUTES", "PCOBJECT_ATTRIBUTES"
                Dim pathVar = plan.Name & "Path"
                plan.LocalDeclLines.Add($"UNICODE_STRING {pathVar};")
                plan.LocalDeclLines.Add($"RtlInitUnicodeString(&{pathVar}, L""\\??\\C:\\TODO\\path""); /* TODO */")
                plan.LocalDeclLines.Add($"OBJECT_ATTRIBUTES {plan.Name};")
                plan.LocalDeclLines.Add($"InitializeObjectAttributes(&{plan.Name}, &{pathVar}, OBJ_CASE_INSENSITIVE, NULL, NULL);")
                plan.CallArgExpr = $"&{plan.Name}"
                Return True

            Case "PUNICODE_STRING", "PCUNICODE_STRING"
                plan.LocalDeclLines.Add($"UNICODE_STRING {plan.Name};")
                plan.LocalDeclLines.Add($"RtlInitUnicodeString(&{plan.Name}, L""TODO""); /* TODO */")
                plan.CallArgExpr = $"&{plan.Name}"
                Return True

            Case "PLARGE_INTEGER"
                plan.LocalDeclLines.Add($"LARGE_INTEGER {plan.Name};")
                plan.LocalDeclLines.Add($"{plan.Name}.QuadPart = 0; /* TODO */")
                plan.CallArgExpr = $"&{plan.Name}"
                Return True

            ' ── NT I/O ───────────────────────────────────────────────────────────────
            Case "PIO_STATUS_BLOCK"
                plan.ResultFieldType = "IO_STATUS_BLOCK"
                plan.ResultFieldComment = $"out: {p.Name} (Status, Information)"
                plan.CallArgExpr = $"&result->{plan.Name}"
                Return True

            ' ── Thread context — in-out; ContextFlags must be set before the call ───
            Case "PCONTEXT", "LPCONTEXT"
                plan.ResultFieldType = "CONTEXT"
                plan.ResultFieldComment = $"out/in: {p.Name}"
                plan.LocalDeclLines.Add($"result->{plan.Name}.ContextFlags = CONTEXT_ALL; /* TODO: narrow flags; fill registers before NtSetContextThread */")
                plan.CallArgExpr = $"&result->{plan.Name}"
                Return True

            ' ── Win32 process creation ───────────────────────────────────────────────
            Case "LPSTARTUPINFOW", "PSTARTUPINFOW"
                plan.LocalDeclLines.Add($"STARTUPINFOW {plan.Name} = {{ sizeof(STARTUPINFOW) }}; /* TODO: fill in fields */")
                plan.CallArgExpr = $"&{plan.Name}"
                Return True

            Case "LPSTARTUPINFOA", "PSTARTUPINFOA"
                plan.LocalDeclLines.Add($"STARTUPINFOA {plan.Name} = {{ sizeof(STARTUPINFOA) }}; /* TODO: fill in fields */")
                plan.CallArgExpr = $"&{plan.Name}"
                Return True

            Case "LPPROCESS_INFORMATION", "PPROCESS_INFORMATION"
                plan.ResultFieldType = "PROCESS_INFORMATION"
                plan.ResultFieldComment = $"out: {p.Name} (hProcess, hThread, dwProcessId, dwThreadId)"
                plan.CallArgExpr = $"&result->{plan.Name}"
                Return True

            ' ── Win32 async I/O ──────────────────────────────────────────────────────
            Case "LPOVERLAPPED", "POVERLAPPED"
                plan.LocalDeclLines.Add($"OVERLAPPED {plan.Name} = {{0}}; /* pass NULL instead for synchronous I/O */")
                plan.CallArgExpr = $"&{plan.Name}"
                Return True

            ' ── Win32 time structs (always output) ──────────────────────────────────
            Case "LPSYSTEMTIME", "PSYSTEMTIME"
                plan.ResultFieldType = "SYSTEMTIME"
                plan.ResultFieldComment = $"out: {p.Name}"
                plan.CallArgExpr = $"&result->{plan.Name}"
                Return True

            Case "LPFILETIME", "PFILETIME"
                plan.ResultFieldType = "FILETIME"
                plan.ResultFieldComment = $"out: {p.Name}"
                plan.CallArgExpr = $"&result->{plan.Name}"
                Return True

            ' ── Win32 system / memory info (always output) ──────────────────────────
            Case "LPSYSTEM_INFO", "PSYSTEM_INFO"
                plan.ResultFieldType = "SYSTEM_INFO"
                plan.ResultFieldComment = $"out: {p.Name}"
                plan.CallArgExpr = $"&result->{plan.Name}"
                Return True

            Case "LPMEMORY_BASIC_INFORMATION", "PMEMORY_BASIC_INFORMATION"
                plan.ResultFieldType = "MEMORY_BASIC_INFORMATION"
                plan.ResultFieldComment = $"out: {p.Name} (BaseAddress, RegionSize, State, Protect, Type)"
                plan.CallArgExpr = $"&result->{plan.Name}"
                Return True

            Case "LPWIN32_FIND_DATAW", "PWIN32_FIND_DATAW"
                plan.ResultFieldType = "WIN32_FIND_DATAW"
                plan.ResultFieldComment = $"out: {p.Name} (cFileName, nFileSizeLow/High, dwFileAttributes)"
                plan.CallArgExpr = $"&result->{plan.Name}"
                Return True

            Case "LPWIN32_FIND_DATAA", "PWIN32_FIND_DATAA"
                plan.ResultFieldType = "WIN32_FIND_DATAA"
                plan.ResultFieldComment = $"out: {p.Name} (cFileName, nFileSizeLow/High, dwFileAttributes)"
                plan.CallArgExpr = $"&result->{plan.Name}"
                Return True

            ' ── Security (complex; NULL is valid for most optional SD params) ────────
            Case "PSECURITY_ATTRIBUTES", "LPSECURITY_ATTRIBUTES"
                plan.LocalDeclLines.Add($"SECURITY_ATTRIBUTES {plan.Name} = {{ sizeof(SECURITY_ATTRIBUTES), NULL, FALSE }}; /* TODO */")
                plan.CallArgExpr = $"&{plan.Name}"
                Return True

            Case "PSECURITY_DESCRIPTOR", "LPSECURITY_DESCRIPTOR"
                plan.LocalDeclLines.Add($"PSECURITY_DESCRIPTOR {plan.Name} = NULL; /* TODO: construct or pass NULL for default */")
                plan.CallArgExpr = plan.Name
                Return True

            Case "PGENERIC_MAPPING"
                ' Required non-optional input — NULL crashes. Fill all four fields.
                plan.LocalDeclLines.Add($"GENERIC_MAPPING {plan.Name} = {{ FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_GENERIC_ALL }}; /* TODO: use the right _GENERIC_* constants for your object type */")
                plan.CallArgExpr = $"&{plan.Name}"
                Return True

            ' ── HANDLE scalar: guess self-referencing handle from param name ─────────
            ' Tightened to an exact-name allowlist — the old "contains PROCESS"
            ' rule fired for SourceProcessHandle / TargetProcessHandle (e.g.
            ' NtDuplicateObject), where the caller almost never wants the
            ' current process.  Unknown names get the TODO local so the
            ' analyst is prompted to supply a real handle explicitly.
            Case "HANDLE"
                Dim nameUp = plan.Name.ToUpperInvariant()
                Dim selfProcess = {"HPROCESS", "PROCESSHANDLE", "PROCESS"}
                Dim selfThread = {"HTHREAD", "THREADHANDLE", "THREAD"}
                If selfProcess.Contains(nameUp) Then
                    plan.LocalDeclLines.Add($"HANDLE {plan.Name} = NtCurrentProcess();")
                ElseIf selfThread.Contains(nameUp) Then
                    plan.LocalDeclLines.Add($"HANDLE {plan.Name} = NtCurrentThread();")
                Else
                    plan.LocalDeclLines.Add($"HANDLE {plan.Name} = 0; /* TODO: supply a valid handle */")
                End If
                plan.CallArgExpr = plan.Name
                Return True

            ' ── Raw string pointers — inline literal, no local needed ────────────────
            Case "PWSTR", "PWCHAR", "LPWSTR", "PCWSTR", "LPCWSTR", "WCHAR*", "CONST WCHAR*"
                plan.CallArgExpr = "L""TODO"""
                Return True

            Case "PSTR", "PCHAR", "LPSTR", "PCSTR", "LPCSTR", "CHAR*", "CONST CHAR*"
                plan.CallArgExpr = """TODO"""
                Return True

            Case Else
                ' No typedef match — fall through to raw-pointer normalization below.
        End Select

        ' Second pass: header-text resolver gives raw C syntax ("X*" / "CONST X*")
        ' instead of Win32 typedef names (LPFILETIME, PSYSTEMTIME, etc.).
        ' Strip CONST + trailing * to get the base struct name; use const-ness to
        ' pick input (local zero-init) vs output (Result field) where it matters.
        Dim isConst = typeUpper.StartsWith("CONST ")
        Dim baseName = If(isConst, typeUpper.Substring(6), typeUpper).TrimEnd("*"c, " "c).Trim()

        Select Case baseName
            Case "FILETIME"
                If isConst Then
                    plan.LocalDeclLines.Add($"FILETIME {plan.Name} = {{0}}; /* TODO: fill in dwLowDateTime, dwHighDateTime */")
                    plan.CallArgExpr = $"&{plan.Name}"
                Else
                    plan.ResultFieldType = "FILETIME"
                    plan.ResultFieldComment = $"out: {p.Name}"
                    plan.CallArgExpr = $"&result->{plan.Name}"
                End If
                Return True

            Case "SYSTEMTIME"
                If isConst Then
                    plan.LocalDeclLines.Add($"SYSTEMTIME {plan.Name} = {{0}}; /* TODO: fill in wYear, wMonth, wDay, etc. */")
                    plan.CallArgExpr = $"&{plan.Name}"
                Else
                    plan.ResultFieldType = "SYSTEMTIME"
                    plan.ResultFieldComment = $"out: {p.Name}"
                    plan.CallArgExpr = $"&result->{plan.Name}"
                End If
                Return True

            Case "LARGE_INTEGER"
                If isConst Then
                    plan.LocalDeclLines.Add($"LARGE_INTEGER {plan.Name};")
                    plan.LocalDeclLines.Add($"{plan.Name}.QuadPart = 0; /* TODO */")
                    plan.CallArgExpr = $"&{plan.Name}"
                Else
                    plan.ResultFieldType = "LARGE_INTEGER"
                    plan.ResultFieldComment = $"out: {p.Name}"
                    plan.CallArgExpr = $"&result->{plan.Name}"
                End If
                Return True

            Case "OBJECT_ATTRIBUTES"
                Dim pathVar = plan.Name & "Path"
                plan.LocalDeclLines.Add($"UNICODE_STRING {pathVar};")
                plan.LocalDeclLines.Add($"RtlInitUnicodeString(&{pathVar}, L""\\??\\C:\\TODO\\path""); /* TODO */")
                plan.LocalDeclLines.Add($"OBJECT_ATTRIBUTES {plan.Name};")
                plan.LocalDeclLines.Add($"InitializeObjectAttributes(&{plan.Name}, &{pathVar}, OBJ_CASE_INSENSITIVE, NULL, NULL);")
                plan.CallArgExpr = $"&{plan.Name}"
                Return True

            Case "UNICODE_STRING"
                plan.LocalDeclLines.Add($"UNICODE_STRING {plan.Name};")
                plan.LocalDeclLines.Add($"RtlInitUnicodeString(&{plan.Name}, L""TODO""); /* TODO */")
                plan.CallArgExpr = $"&{plan.Name}"
                Return True

            Case "IO_STATUS_BLOCK"
                plan.ResultFieldType = "IO_STATUS_BLOCK"
                plan.ResultFieldComment = $"out: {p.Name} (Status, Information)"
                plan.CallArgExpr = $"&result->{plan.Name}"
                Return True

            Case "CONTEXT"
                plan.ResultFieldType = "CONTEXT"
                plan.ResultFieldComment = $"out/in: {p.Name}"
                plan.LocalDeclLines.Add($"result->{plan.Name}.ContextFlags = CONTEXT_ALL; /* TODO: narrow flags; fill registers before NtSetContextThread */")
                plan.CallArgExpr = $"&result->{plan.Name}"
                Return True

            Case "OVERLAPPED"
                plan.LocalDeclLines.Add($"OVERLAPPED {plan.Name} = {{0}}; /* pass NULL instead for synchronous I/O */")
                plan.CallArgExpr = $"&{plan.Name}"
                Return True

            Case "SECURITY_ATTRIBUTES"
                plan.LocalDeclLines.Add($"SECURITY_ATTRIBUTES {plan.Name} = {{ sizeof(SECURITY_ATTRIBUTES), NULL, FALSE }}; /* TODO */")
                plan.CallArgExpr = $"&{plan.Name}"
                Return True

            Case "SECURITY_DESCRIPTOR"
                plan.LocalDeclLines.Add($"PSECURITY_DESCRIPTOR {plan.Name} = NULL; /* TODO: construct or pass NULL for default */")
                plan.CallArgExpr = plan.Name
                Return True

            Case "GENERIC_MAPPING"
                plan.LocalDeclLines.Add($"GENERIC_MAPPING {plan.Name} = {{ FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_GENERIC_ALL }}; /* TODO: use the right _GENERIC_* constants for your object type */")
                plan.CallArgExpr = $"&{plan.Name}"
                Return True

            Case "PROCESS_INFORMATION"
                plan.ResultFieldType = "PROCESS_INFORMATION"
                plan.ResultFieldComment = $"out: {p.Name} (hProcess, hThread, dwProcessId, dwThreadId)"
                plan.CallArgExpr = $"&result->{plan.Name}"
                Return True

            Case "STARTUPINFOW"
                plan.LocalDeclLines.Add($"STARTUPINFOW {plan.Name} = {{ sizeof(STARTUPINFOW) }}; /* TODO: fill in fields */")
                plan.CallArgExpr = $"&{plan.Name}"
                Return True

            Case "STARTUPINFOA"
                plan.LocalDeclLines.Add($"STARTUPINFOA {plan.Name} = {{ sizeof(STARTUPINFOA) }}; /* TODO: fill in fields */")
                plan.CallArgExpr = $"&{plan.Name}"
                Return True

            Case "SYSTEM_INFO"
                plan.ResultFieldType = "SYSTEM_INFO"
                plan.ResultFieldComment = $"out: {p.Name}"
                plan.CallArgExpr = $"&result->{plan.Name}"
                Return True

            Case "MEMORY_BASIC_INFORMATION"
                plan.ResultFieldType = "MEMORY_BASIC_INFORMATION"
                plan.ResultFieldComment = $"out: {p.Name} (BaseAddress, RegionSize, State, Protect, Type)"
                plan.CallArgExpr = $"&result->{plan.Name}"
                Return True

            Case "WIN32_FIND_DATAW"
                plan.ResultFieldType = "WIN32_FIND_DATAW"
                plan.ResultFieldComment = $"out: {p.Name} (cFileName, nFileSizeLow/High, dwFileAttributes)"
                plan.CallArgExpr = $"&result->{plan.Name}"
                Return True

            Case "WIN32_FIND_DATAA"
                plan.ResultFieldType = "WIN32_FIND_DATAA"
                plan.ResultFieldComment = $"out: {p.Name} (cFileName, nFileSizeLow/High, dwFileAttributes)"
                plan.CallArgExpr = $"&result->{plan.Name}"
                Return True

            Case Else
                Return False
        End Select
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
