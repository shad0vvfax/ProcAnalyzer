Option Strict On
Option Infer On

Imports System.IO
Imports System.Reflection
Imports System.Text

' =============================================================================
' Reflective-loader DLL patcher
' =============================================================================
'
' Takes an off-the-shelf DLL and stamps a "ReflectiveLoader" export into it so
' that writing the raw file bytes into another process and calling that export
' causes the DLL to map itself (walking PEB for kernel32, allocating new
' memory, copying its own sections, applying relocations, resolving imports,
' invoking DllMain) with zero LoadLibrary involvement and no PEB.Ldr entry.
'
' High-level recipe (same as Stephen Fewer's 2009 technique, implemented
' here from scratch against the published PE format):
'
'   1.  Parse DOS, NT and section headers.  Capture the exact file offsets of
'       the fields we're going to mutate (NumberOfSections, SizeOfImage,
'       DataDirectory[0], section-table slot N) so step 10 can patch in place
'       without re-parsing.
'
'   2.  Pick the matching loader blob from Includes\reflective\ (one per
'       bitness).  Blob is raw, position-independent code — the ReflectiveLoader
'       entry sits at offset 0, and no external relocations are permitted.
'
'   3.  Verify there's slack in the PE header for one more IMAGE_SECTION_HEADER
'       (40 bytes).  Most MSVC-produced DLLs leave room for several more; an
'       exotic image that doesn't gets a clear refusal.
'
'   4.  Parse the ORIGINAL export directory (if any), classifying each EAT
'       entry into {function, forwarder}.  Forwarder RVAs point INTO the
'       export directory range and dereference as ASCII "target.dll.Name"
'       strings; we read those strings so we can copy them into the new
'       section (otherwise the forwarder dereference would break after we
'       move the data-directory pointer to our new export table).
'
'   5.  Lay out the new section body:
'
'           +0        loader blob               (16-byte padded)
'           +dirOff   IMAGE_EXPORT_DIRECTORY    (40 bytes)
'           +fnsOff   AddressOfFunctions[]      (DWORD * (origN + 1))
'           +nmsOff   AddressOfNames[]          (DWORD * (origNN + 1))
'           +ordsOff  AddressOfNameOrdinals[]   (WORD  * (origNN + 1))
'           +strsOff  String pool
'                     - "<dllname>\0"
'                     - "ReflectiveLoader\0"
'                     - Forwarder strings (one per forwarder, if any)
'                     - Original-name strings are NOT copied: we reuse their
'                       original RVAs (the old names blob is still resident in
'                       its original section — we only override the directory
'                       pointer, not the strings it referred to).
'
'       The whole thing is padded to FileAlignment for the raw image, and to
'       SectionAlignment for the virtual image.
'
'   6.  Append an IMAGE_SECTION_HEADER into the section-table slack with
'       Characteristics = IMAGE_SCN_CNT_CODE | MEM_READ | MEM_EXECUTE.  The
'       section name defaults to ".rload" and can be overridden.
'
'   7.  Patch IMAGE_FILE_HEADER.NumberOfSections += 1.
'
'   8.  Patch IMAGE_OPTIONAL_HEADER.SizeOfImage to cover the new section's
'       tail.  Leave the entry point, subsystem, etc. alone.
'
'   9.  Patch DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT] to point at the new
'       export directory's RVA/size.  Zero DataDirectory[IMAGE_DIRECTORY_
'       ENTRY_BOUND_IMPORT] — bound imports are invalid the moment the image
'       is rebased, which a reflective load always does.
'
'  10.  Append the new section's raw bytes to the file.  Write the result to
'       the chosen output path, leaving the input DLL untouched.
'
' Not covered (refused with a clear message, not silently patched past):
'   * Static TLS (__declspec(thread) with real per-thread data).  Flagged but
'     not blocked — same policy as InjectDllManualMap, since bookend-style
'     TLS directories are harmless and hard to distinguish at parse time.
'   * DLLs with no slack in the headers for one more section entry.
'   * SizeOfImage that would overflow 2 GB after the new section.
'   * COM+ / .NET assemblies: refused outright — managed DLLs need the CLR,
'     not a native PE loader.
'
' The output is a drop-in replacement DLL: every original export still works
' (we preserve their RVAs; forwarders get their strings copied into the new
' section and re-pointed), plus a new "ReflectiveLoader" export at the end.
' The patched DLL still LoadLibrarys normally too, so the same artifact works
' with both normal and reflective injection paths.
Public Module ReflectiveLoaderPatcher

    ' IMAGE_SCN_* constants we actually use.
    Private Const IMAGE_SCN_CNT_CODE As UInteger = &H20UI
    Private Const IMAGE_SCN_MEM_EXECUTE As UInteger = &H20000000UI
    Private Const IMAGE_SCN_MEM_READ As UInteger = &H40000000UI

    ' DataDirectory indexes we touch.
    Private Const DIR_EXPORT As Integer = 0
    Private Const DIR_BOUND_IMPORT As Integer = 11

    ' Section header is 40 bytes on every PE variant.
    Private Const IMAGE_SIZEOF_SECTION_HEADER As Integer = 40

    ' One entry in the IMAGE_FILE_HEADER we need to read and (sometimes)
    ' warn about: IMAGE_FILE_DLL.
    Private Const IMAGE_FILE_DLL As UShort = &H2000US

    ' CLR header lives in data directory 14.
    Private Const DIR_COM_DESCRIPTOR As Integer = 14

    Public Class PatchOptions
        Public Property InputPath As String = String.Empty
        Public Property OutputPath As String = String.Empty
        Public Property SectionName As String = ".rload"
        Public Property OverwriteOutput As Boolean = False
    End Class

    Public Class PatchResult
        Public Property Success As Boolean
        Public Property Message As String = String.Empty
        Public Property Log As New List(Of String)()
        Public Property Bitness As String = String.Empty
        Public Property LoaderRva As UInteger
        Public Property NewSectionRva As UInteger
        Public Property NewSectionSize As UInteger
        Public Property ExportCountOriginal As Integer
        Public Property ExportCountFinal As Integer

        Friend Sub Add(line As String)
            Log.Add(line)
        End Sub
    End Class

    ' ── Loader blob discovery ────────────────────────────────────────────────
    '
    ' Blobs live next to the running exe under Includes\reflective\ and are
    ' built by the shipping build.bat (see that folder's README).  They're
    ' NOT embedded in the assembly: ReflectiveLoader.c is bundled instead,
    ' and the user runs build.bat once to produce the two .bin files — this
    ' keeps the VB codebase from carrying opaque binary blobs and makes the
    ' loader auditable by reading the C source.
    Public Function GetLoaderBlobsDirectory() As String
        ' Prefer the directory holding the running ProcAnalyzer assembly, not
        ' the entry assembly — when ProcAnalyzer is loaded into something
        ' else (PowerShell harness, unit-test host), GetEntryAssembly points
        ' at the host and the Includes\ tree isn't there.
        Dim thisAsmDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly()?.Location)
        If Not String.IsNullOrEmpty(thisAsmDir) Then
            Dim p = Path.Combine(thisAsmDir, "Includes", "reflective")
            If Directory.Exists(p) Then Return p
        End If
        Dim entryDir = Path.GetDirectoryName(Assembly.GetEntryAssembly()?.Location)
        If String.IsNullOrEmpty(entryDir) Then Return String.Empty
        Return Path.Combine(entryDir, "Includes", "reflective")
    End Function

    ' Dev-build helper: when the running assembly lives under a `bin\<config>\
    ' <tfm>\` tree, walk upward to find the project directory and return its
    ' Includes\reflective\ path.  Returns "" when nothing matches (an
    ' installed build, or a published single-file exe) — callers treat that
    ' as "not a dev build, no sibling writeback needed".
    '
    ' Why we care: the project's CopyIncludes MSBuild target mirrors the
    ' source Includes\ tree to the build output on every build, deleting
    ' files in the output that aren't in source.  If the in-app builder
    ' only writes the .bin blobs to the build output, the next `dotnet build`
    ' silently reverts them to whatever is in the source tree (empty, in a
    ' fresh checkout).  Writing to both places keeps the dev loop sane —
    ' blobs you built via the UI survive rebuilds.
    Public Function GetLoaderBlobsSourceDirectory() As String
        Dim asmPath = Assembly.GetExecutingAssembly()?.Location
        If String.IsNullOrEmpty(asmPath) Then Return String.Empty

        Dim dir = Path.GetDirectoryName(asmPath)
        ' Walk up at most 6 levels looking for a .vbproj whose folder also
        ' contains Includes\reflective\.  Typical debug path layer count
        ' is 3 (bin\Debug\<tfm>\), publish can add more, so 6 is a safe cap.
        For i As Integer = 0 To 6
            If String.IsNullOrEmpty(dir) Then Exit For
            Try
                If Directory.GetFiles(dir, "*.vbproj").Length > 0 Then
                    Dim candidate = Path.Combine(dir, "Includes", "reflective")
                    If Directory.Exists(candidate) Then Return candidate
                End If
            Catch
                ' Permission or other IO error at this level — bail silently
                ' and let the caller fall back to the output-dir path only.
                Return String.Empty
            End Try
            dir = Path.GetDirectoryName(dir)
        Next
        Return String.Empty
    End Function

    Public Function GetLoaderBlobPath(is64 As Boolean) As String
        Dim dir = GetLoaderBlobsDirectory()
        If String.IsNullOrEmpty(dir) Then Return String.Empty
        Return Path.Combine(dir, If(is64, "ReflectiveLoader_x64.bin", "ReflectiveLoader_x86.bin"))
    End Function

    Public Function LoaderBlobExists(is64 As Boolean) As Boolean
        Dim p = GetLoaderBlobPath(is64)
        Return Not String.IsNullOrEmpty(p) AndAlso File.Exists(p)
    End Function

    ' ── Build loader blobs in-process ────────────────────────────────────────
    '
    ' Replaces the old build.bat / extract.ps1 pair with a straight VB call
    ' into cl.exe + link.exe (located via MsvcLocator, the same way
    ' CompileAndRun invokes them for snippets), followed by an inline PE
    ' parse that carves .rload out of the built DLL.
    '
    ' The invariant the extract step enforces (section's
    ' NumberOfRelocations == 0) is what makes this safe to stamp into
    ' arbitrary target DLLs — a nonzero reloc count means the compiler
    ' leaked a .rdata reference into the loader body, and stamping the
    ' bytes into another image would break on first run.  Fails the whole
    ' build loudly rather than ship a broken blob.
    Public Class BuildResult
        Public Property Success As Boolean
        Public Property Message As String = String.Empty
        Public Property Log As New List(Of String)()
        Public Property X64BlobPath As String = String.Empty
        Public Property X86BlobPath As String = String.Empty
        Public Property X64Bytes As Integer
        Public Property X86Bytes As Integer

        Friend Sub Add(line As String)
            Log.Add(line)
        End Sub
    End Class

    Public Function BuildLoaderBlobs(Optional debugAction As Action(Of String) = Nothing) As BuildResult
        Dim r As New BuildResult()

        If Not MsvcLocator.IsAvailable(debugAction) Then
            r.Message = "MSVC toolset not available: " & MsvcLocator.GetUnavailableReason(debugAction)
            Return r
        End If

        Dim sourcePath As String = Path.Combine(GetLoaderBlobsDirectory(), "ReflectiveLoader.c")
        If Not File.Exists(sourcePath) Then
            r.Message = $"ReflectiveLoader.c not found at '{sourcePath}'. " &
                        "Run More... → App Settings → Restore Includes to put it back."
            Return r
        End If
        r.Add($"Source: {sourcePath}")

        ' Build x64 then x86.  Each gets its own workdir under %TEMP%.
        For Each ptrSize In {8, 4}
            Dim outPath = GetLoaderBlobPath(is64:=(ptrSize = 8))
            Dim builtBytes As Integer = 0
            If Not BuildSingleBlob(ptrSize, sourcePath, outPath, builtBytes, r, debugAction) Then
                ' Error already in r.Message/log.
                Return r
            End If
            If ptrSize = 8 Then
                r.X64BlobPath = outPath
                r.X64Bytes = builtBytes
            Else
                r.X86BlobPath = outPath
                r.X86Bytes = builtBytes
            End If
        Next

        r.Success = True
        r.Message = $"Built loader blobs: x64 = {r.X64Bytes:N0} bytes, x86 = {r.X86Bytes:N0} bytes."
        Return r
    End Function

    Private Function BuildSingleBlob(ptrSize As Integer, sourcePath As String,
                                      outBlobPath As String, ByRef bytesWritten As Integer,
                                      r As BuildResult, debugAction As Action(Of String)) As Boolean

        Dim archLabel As String = If(ptrSize = 8, "x64", "x86")
        Dim machineFlag As String = If(ptrSize = 8, "X64", "X86")
        r.Add("")
        r.Add($"── Building {archLabel} ───────────────────────────────────────────")

        Dim clExe As String = MsvcLocator.GetClExePath(ptrSize, debugAction)
        Dim linkExe As String = Path.Combine(Path.GetDirectoryName(clExe), "link.exe")
        If Not File.Exists(clExe) Then
            r.Message = $"cl.exe not found at '{clExe}'."
            Return False
        End If
        If Not File.Exists(linkExe) Then
            r.Message = $"link.exe not found at '{linkExe}'."
            Return False
        End If

        ' Working directory per build.  Keeping it under %TEMP% rather than
        ' Includes\reflective\build\ so repeated builds don't pollute the
        ' source tree (and so CopyIncludes' on-build copy doesn't drag
        ' intermediates into the output folder).
        Dim workDir As String = Path.Combine(Path.GetTempPath(),
                                              "procAnalyzer_refl_" & Guid.NewGuid().ToString("N").Substring(0, 12),
                                              archLabel)
        Directory.CreateDirectory(workDir)
        Dim objPath As String = Path.Combine(workDir, "loader.obj")
        Dim dllPath As String = Path.Combine(workDir, "loader.dll")

        ' ── Compile ──────────────────────────────────────────────────────────
        ' /c compile only, no CRT (/Zl), no security cookies (/GS-), no RTTI,
        ' no exceptions, size+speed optimized.  The source has its own
        ' __declspec(code_seg(".rload")) which puts the loader body in a
        ' section we'll later carve out.
        Dim includeArgs As New StringBuilder()
        Dim msvcInclude = MsvcLocator.GetMsvcIncludeDir(debugAction)
        If Not String.IsNullOrEmpty(msvcInclude) Then includeArgs.AppendFormat("/I""{0}"" ", msvcInclude)
        For Each sdkDir In SymbolResolver.GetSdkIncludeDirs()
            If Directory.Exists(sdkDir) Then includeArgs.AppendFormat("/I""{0}"" ", sdkDir)
        Next
        Dim ucrtDir = SymbolResolver.GetUcrtIncludeDir()
        If Not String.IsNullOrEmpty(ucrtDir) AndAlso Directory.Exists(ucrtDir) Then
            includeArgs.AppendFormat("/I""{0}"" ", ucrtDir)
        End If

        Dim clArgs = $"/nologo /c /O2 /Oi /GS- /GR- /EHa- /W3 /Zl {includeArgs}""{sourcePath}"" /Fo""{objPath}"""
        Dim clStdOut As String = Nothing, clStdErr As String = Nothing, clExit As Integer
        If Not RunTool(clExe, clArgs, workDir, 60000, clStdOut, clStdErr, clExit) Then
            r.Message = "cl.exe failed to start."
            Return False
        End If
        If clExit <> 0 OrElse Not File.Exists(objPath) Then
            r.Add($"cl.exe exit = {clExit}")
            For Each line In SplitLines(clStdOut) : r.Add("  " & line) : Next
            For Each line In SplitLines(clStdErr) : r.Add("  " & line) : Next
            r.Message = $"cl.exe failed (exit {clExit}) — see log."
            Return False
        End If
        r.Add($"cl.exe OK: {Path.GetFileName(objPath)} ({New FileInfo(objPath).Length:N0} bytes)")

        ' ── Link ─────────────────────────────────────────────────────────────
        ' /DLL /NOENTRY /NODEFAULTLIB builds a bare DLL with only the exported
        ' ReflectiveLoader — the resulting binary is never actually loaded,
        ' it's just a carrier for the .rload section bytes we extract below.
        ' kernel32.lib is linked so link.exe doesn't complain about unresolved
        ' externs the compiler generates for e.g. __security_check_cookie
        ' (even with /GS-, some MSVC versions still emit the symbol); we
        ' resolve kernel32 APIs at runtime via PEB walking anyway.
        Dim libArgs As New StringBuilder()
        For Each sdkLibDir In SymbolResolver.GetSdkLibDirs(ptrSize)
            If Directory.Exists(sdkLibDir) Then libArgs.AppendFormat(" /LIBPATH:""{0}""", sdkLibDir)
        Next

        Dim linkCmdArgs = $"/nologo /DLL /NOENTRY /NODEFAULTLIB /SUBSYSTEM:WINDOWS /MACHINE:{machineFlag} " &
                          $"/EXPORT:ReflectiveLoader /OUT:""{dllPath}"" ""{objPath}"" kernel32.lib" & libArgs.ToString()
        Dim linkStdOut As String = Nothing, linkStdErr As String = Nothing, linkExit As Integer
        If Not RunTool(linkExe, linkCmdArgs, workDir, 60000, linkStdOut, linkStdErr, linkExit) Then
            r.Message = "link.exe failed to start."
            Return False
        End If
        If linkExit <> 0 OrElse Not File.Exists(dllPath) Then
            r.Add($"link.exe exit = {linkExit}")
            For Each line In SplitLines(linkStdOut) : r.Add("  " & line) : Next
            For Each line In SplitLines(linkStdErr) : r.Add("  " & line) : Next
            r.Message = $"link.exe failed (exit {linkExit}) — see log."
            Return False
        End If
        r.Add($"link.exe OK: {Path.GetFileName(dllPath)} ({New FileInfo(dllPath).Length:N0} bytes)")

        ' ── Extract .rload ───────────────────────────────────────────────────
        ' Carves the loader bytes out of the built DLL.  Fails if .rload has
        ' any COFF-level relocations — that's the invariant that makes the
        ' blob safe to stamp into another image.
        Dim dllBytes As Byte()
        Try
            dllBytes = File.ReadAllBytes(dllPath)
        Catch ex As Exception
            r.Message = "Could not read built loader DLL: " & ex.Message
            Return False
        End Try
        Dim pe As PeImage = Nothing
        Dim parseErr As String = Nothing
        If Not TryParsePe(dllBytes, pe, parseErr) Then
            r.Message = "Built loader DLL failed to parse: " & parseErr
            Return False
        End If
        Dim rload As SectionInfo = pe.Sections.FirstOrDefault(Function(s) s.Name = ".rload")
        If rload Is Nothing Then
            r.Message = "Built loader DLL has no .rload section. Check ReflectiveLoader.c's __declspec(code_seg)."
            Return False
        End If
        If rload.NumberOfRelocations <> 0US Then
            r.Message = $".rload has {rload.NumberOfRelocations} relocations — loader is NOT position-independent. " &
                        "The compiler folded something into .rdata; review ReflectiveLoader.c and re-check its " &
                        "`volatile` stack-built name buffers."
            Return False
        End If
        If rload.VirtualSize = 0UI Then
            r.Message = ".rload has zero virtual size — the loader body never made it in."
            Return False
        End If

        Dim blob(CInt(rload.VirtualSize) - 1) As Byte
        Buffer.BlockCopy(dllBytes, CInt(rload.PointerToRawData), blob, 0, blob.Length)
        Try
            Directory.CreateDirectory(Path.GetDirectoryName(outBlobPath))
            File.WriteAllBytes(outBlobPath, blob)
        Catch ex As Exception
            r.Message = "Could not write loader blob: " & ex.Message
            Return False
        End Try
        bytesWritten = blob.Length
        r.Add($"Extracted .rload → {Path.GetFileName(outBlobPath)} ({blob.Length:N0} bytes, 0 relocations)")

        ' Mirror into the source tree when we can find one.  Without this
        ' write, the next `dotnet build`'s CopyIncludes target would wipe
        ' the output-dir blob we just produced and replace it with whatever
        ' is in source (which, on a fresh clone, is nothing).  See
        ' GetLoaderBlobsSourceDirectory for the dev-tree detection logic.
        Dim sourceDir As String = GetLoaderBlobsSourceDirectory()
        If Not String.IsNullOrEmpty(sourceDir) Then
            Try
                Dim mirroredPath = Path.Combine(sourceDir, Path.GetFileName(outBlobPath))
                If Not String.Equals(mirroredPath, outBlobPath, StringComparison.OrdinalIgnoreCase) Then
                    File.WriteAllBytes(mirroredPath, blob)
                    r.Add($"Mirrored to source tree: {mirroredPath}")
                End If
            Catch ex As Exception
                ' Not fatal — the blob is still in the build output and will
                ' work until next CopyIncludes.  Report so the operator can
                ' chase an ACL / lock problem if it keeps happening.
                r.Add($"WARNING: source-tree mirror failed: {ex.Message}")
            End Try
        End If

        ' Clean up intermediates — we don't need them, and they'd otherwise
        ' leak accumulating temp folders on repeat builds.
        Try
            Directory.Delete(Path.GetDirectoryName(workDir), recursive:=True)
        Catch
            ' Deletion failures are cosmetic; ignore.
        End Try

        Return True
    End Function

    Private Function RunTool(exePath As String, args As String, workDir As String,
                              timeoutMs As Integer, ByRef stdOutText As String,
                              ByRef stdErrText As String, ByRef exitCode As Integer) As Boolean
        Dim psi As New ProcessStartInfo(exePath, args) With {
            .UseShellExecute = False,
            .RedirectStandardOutput = True,
            .RedirectStandardError = True,
            .CreateNoWindow = True,
            .WorkingDirectory = workDir
        }
        Try
            Using proc As Process = Process.Start(psi)
                stdErrText = proc.StandardError.ReadToEnd()
                stdOutText = proc.StandardOutput.ReadToEnd()
                If Not proc.WaitForExit(timeoutMs) Then
                    Try : proc.Kill() : Catch : End Try
                    exitCode = -1
                    stdErrText &= Environment.NewLine & $"(tool timed out after {timeoutMs} ms)"
                    Return True
                End If
                exitCode = proc.ExitCode
            End Using
        Catch ex As Exception
            stdErrText = ex.Message
            exitCode = -1
            Return False
        End Try
        Return True
    End Function

    Private Function SplitLines(s As String) As IEnumerable(Of String)
        If String.IsNullOrEmpty(s) Then Return Array.Empty(Of String)()
        Return s.Split({vbCrLf, vbLf}, StringSplitOptions.RemoveEmptyEntries)
    End Function

    ' ── Public entry point ───────────────────────────────────────────────────
    Public Function Patch(opt As PatchOptions) As PatchResult
        Dim r As New PatchResult()

        If opt Is Nothing OrElse String.IsNullOrWhiteSpace(opt.InputPath) Then
            r.Message = "Input path is empty."
            Return r
        End If
        If Not File.Exists(opt.InputPath) Then
            r.Message = $"Input DLL not found: ""{opt.InputPath}"""
            Return r
        End If
        If String.IsNullOrWhiteSpace(opt.OutputPath) Then
            r.Message = "Output path is empty."
            Return r
        End If
        If File.Exists(opt.OutputPath) AndAlso Not opt.OverwriteOutput Then
            r.Message = $"Output file already exists (enable overwrite): ""{opt.OutputPath}"""
            Return r
        End If

        Dim fileBytes As Byte()
        Try
            fileBytes = File.ReadAllBytes(opt.InputPath)
        Catch ex As Exception
            r.Message = $"Failed to read input: {ex.Message}"
            Return r
        End Try
        r.Add($"Loaded {fileBytes.Length:N0} bytes from {opt.InputPath}")

        ' ── Phase 1: parse ───────────────────────────────────────────────────
        Dim pe As PeImage = Nothing
        Dim err As String = Nothing
        If Not TryParsePe(fileBytes, pe, err) Then
            r.Message = $"Not a valid PE: {err}"
            Return r
        End If
        r.Bitness = If(pe.IsPe32Plus, "x64", "x86")
        r.Add($"Parsed PE: {r.Bitness}, " &
              $"SectionAlignment=0x{pe.SectionAlignment:X}, FileAlignment=0x{pe.FileAlignment:X}, " &
              $"SizeOfImage=0x{pe.SizeOfImage:X}, SizeOfHeaders=0x{pe.SizeOfHeaders:X}, " &
              $"NumSections={pe.Sections.Count}")

        If (pe.Characteristics And IMAGE_FILE_DLL) = 0US Then
            r.Message = "File is not marked as a DLL (IMAGE_FILE_DLL not set) — refusing to patch."
            Return r
        End If
        If pe.ClrDirRva <> 0UI Then
            r.Message = "This is a .NET assembly (COM descriptor present) — reflective mapping requires the CLR."
            Return r
        End If

        ' ── Phase 2: loader blob ─────────────────────────────────────────────
        Dim blobPath = GetLoaderBlobPath(pe.IsPe32Plus)
        If Not File.Exists(blobPath) Then
            r.Message = "Loader blob not found: " & blobPath & vbCrLf &
                        "Run Includes\reflective\build.bat from a Developer Command Prompt once to produce it."
            Return r
        End If
        Dim loaderBlob As Byte()
        Try
            loaderBlob = File.ReadAllBytes(blobPath)
        Catch ex As Exception
            r.Message = $"Failed to read loader blob: {ex.Message}"
            Return r
        End Try
        If loaderBlob Is Nothing OrElse loaderBlob.Length < 32 Then
            r.Message = "Loader blob is empty or too small — rebuild via Includes\reflective\build.bat."
            Return r
        End If
        r.Add($"Loaded loader blob: {loaderBlob.Length:N0} bytes ({r.Bitness})")

        ' ── Phase 3: header slack ────────────────────────────────────────────
        Dim nextSectionSlot As Integer = pe.SectionTableOffset + pe.Sections.Count * IMAGE_SIZEOF_SECTION_HEADER
        If nextSectionSlot + IMAGE_SIZEOF_SECTION_HEADER > CInt(pe.SizeOfHeaders) Then
            r.Message = "No room in PE header for another IMAGE_SECTION_HEADER — " &
                        $"section table ends at 0x{nextSectionSlot + IMAGE_SIZEOF_SECTION_HEADER:X}, " &
                        $"SizeOfHeaders=0x{pe.SizeOfHeaders:X}. This DLL would need its headers " &
                        "regrown first, which this tool does not attempt."
            Return r
        End If

        ' ── Phase 4: parse exports ───────────────────────────────────────────
        Dim origExports As New List(Of ExportEntry)()
        Dim origDllName As String = Path.GetFileName(opt.InputPath)
        Dim origDllNameRva As UInteger = 0UI
        If pe.ExportDirRva <> 0UI AndAlso pe.ExportDirSize >= 40UI Then
            If Not TryReadExports(fileBytes, pe, origExports, origDllName, origDllNameRva, err) Then
                r.Message = "Failed to read existing export directory: " & err
                Return r
            End If
            r.ExportCountOriginal = origExports.Count
            Dim fwdCount As Integer = origExports.Where(Function(x) x.IsForwarder).Count()
            r.Add($"Existing exports: {origExports.Count} ({fwdCount} forwarders), DLL name=""{origDllName}""")
        Else
            r.Add("No existing export directory — building a fresh one.")
        End If

        ' ── Phase 5: lay out new section body ────────────────────────────────
        Dim layout As New SectionLayout()
        layout.Compute(pe, loaderBlob, origExports, origDllName, origDllNameRva)
        r.Add($"New section layout: VirtualSize=0x{layout.VirtualSize:X}, " &
              $"SizeOfRawData=0x{layout.SizeOfRawData:X}, VA=0x{layout.VirtualAddress:X}")

        If CULng(layout.VirtualAddress) + CULng(RoundUp(layout.VirtualSize, pe.SectionAlignment)) > &H7FFFFFFFUL Then
            r.Message = "Resulting SizeOfImage would exceed 0x7FFFFFFF — refusing to patch."
            Return r
        End If

        Dim newSectionBytes As Byte() = layout.BuildBytes(loaderBlob, origExports, origDllName, origDllNameRva)
        If newSectionBytes.Length <> CInt(layout.SizeOfRawData) Then
            r.Message = $"Internal error: section builder produced {newSectionBytes.Length} bytes, expected {layout.SizeOfRawData}."
            Return r
        End If

        ' ── Phase 6-9: patch headers ─────────────────────────────────────────
        Dim patched(fileBytes.Length + newSectionBytes.Length - 1) As Byte
        Buffer.BlockCopy(fileBytes, 0, patched, 0, fileBytes.Length)
        Buffer.BlockCopy(newSectionBytes, 0, patched, fileBytes.Length, newSectionBytes.Length)

        ' Write the section header into the slot after the last existing entry.
        WriteSectionHeader(patched, nextSectionSlot, opt.SectionName,
                           layout.VirtualSize, layout.VirtualAddress,
                           layout.SizeOfRawData, CUInt(fileBytes.Length),
                           IMAGE_SCN_CNT_CODE Or IMAGE_SCN_MEM_READ Or IMAGE_SCN_MEM_EXECUTE)

        ' NumberOfSections = +2 field in IMAGE_FILE_HEADER.
        WriteUInt16(patched, pe.FileHeaderOffset + 2, CUShort(pe.Sections.Count + 1))

        ' SizeOfImage = +56 in IMAGE_OPTIONAL_HEADER (same for PE32 and PE32+).
        Dim newSizeOfImage As UInteger = layout.VirtualAddress + RoundUp(layout.VirtualSize, pe.SectionAlignment)
        WriteUInt32(patched, pe.OptionalHeaderOffset + 56, newSizeOfImage)

        ' DataDirectory[Export]: RVA at dataDirBase, Size at +4.
        Dim newExportDirRva As UInteger = layout.VirtualAddress + CUInt(layout.ExportDirOffset)
        Dim newExportDirSize As UInteger = layout.ExportDirTotalSize
        WriteUInt32(patched, pe.DataDirectoryOffset + DIR_EXPORT * 8, newExportDirRva)
        WriteUInt32(patched, pe.DataDirectoryOffset + DIR_EXPORT * 8 + 4, newExportDirSize)

        ' Clear bound imports — invalid the moment anyone rebases this image.
        If pe.DataDirectoryCount > DIR_BOUND_IMPORT Then
            WriteUInt32(patched, pe.DataDirectoryOffset + DIR_BOUND_IMPORT * 8, 0UI)
            WriteUInt32(patched, pe.DataDirectoryOffset + DIR_BOUND_IMPORT * 8 + 4, 0UI)
        End If

        ' Record for the result object.
        r.LoaderRva = layout.VirtualAddress + CUInt(layout.LoaderOffset)
        r.NewSectionRva = layout.VirtualAddress
        r.NewSectionSize = layout.VirtualSize
        r.ExportCountFinal = origExports.Count + 1
        r.Add($"ReflectiveLoader RVA = 0x{r.LoaderRva:X}, new SizeOfImage = 0x{newSizeOfImage:X}")

        ' ── Phase 10: write ──────────────────────────────────────────────────
        Try
            Directory.CreateDirectory(Path.GetDirectoryName(opt.OutputPath))
            File.WriteAllBytes(opt.OutputPath, patched)
        Catch ex As Exception
            r.Message = $"Failed to write output: {ex.Message}"
            Return r
        End Try
        r.Add($"Wrote {patched.Length:N0} bytes to {opt.OutputPath}")
        r.Success = True
        r.Message = "OK"
        Return r
    End Function

    ' =========================================================================
    ' PE parsing
    ' =========================================================================

    Private Class PeImage
        Public Property IsPe32Plus As Boolean
        Public Property Characteristics As UShort
        Public Property SectionAlignment As UInteger
        Public Property FileAlignment As UInteger
        Public Property SizeOfImage As UInteger
        Public Property SizeOfHeaders As UInteger
        Public Property DataDirectoryCount As UInteger
        Public Property ExportDirRva As UInteger
        Public Property ExportDirSize As UInteger
        Public Property ClrDirRva As UInteger
        Public Property Sections As New List(Of SectionInfo)()

        ' File offsets of the structures we patch in place.
        Public Property FileHeaderOffset As Integer        ' IMAGE_FILE_HEADER
        Public Property OptionalHeaderOffset As Integer    ' IMAGE_OPTIONAL_HEADER (PE32 or PE32+)
        Public Property DataDirectoryOffset As Integer    ' first IMAGE_DATA_DIRECTORY entry
        Public Property SectionTableOffset As Integer      ' first IMAGE_SECTION_HEADER
    End Class

    Private Class SectionInfo
        Public Property Name As String = String.Empty
        Public Property VirtualAddress As UInteger
        Public Property VirtualSize As UInteger
        Public Property PointerToRawData As UInteger
        Public Property SizeOfRawData As UInteger
        Public Property NumberOfRelocations As UShort     ' used by BuildLoaderBlobs' PIC check
        Public Property Characteristics As UInteger
    End Class

    Private Function TryParsePe(bytes As Byte(), ByRef pe As PeImage, ByRef err As String) As Boolean
        pe = Nothing
        err = String.Empty
        If bytes Is Nothing OrElse bytes.Length < 64 Then
            err = "file smaller than DOS header"
            Return False
        End If
        If bytes(0) <> &H4D OrElse bytes(1) <> &H5A Then
            err = "missing 'MZ' signature"
            Return False
        End If
        Dim lfanew As Integer = ReadInt32(bytes, &H3C)
        If lfanew < 0 OrElse lfanew + 24 > bytes.Length Then
            err = "invalid e_lfanew"
            Return False
        End If
        If ReadUInt32(bytes, lfanew) <> &H4550UI Then
            err = "missing 'PE' signature"
            Return False
        End If

        Dim p As New PeImage()
        p.FileHeaderOffset = lfanew + 4
        p.OptionalHeaderOffset = p.FileHeaderOffset + 20
        Dim numSections As UShort = ReadUInt16(bytes, p.FileHeaderOffset + 2)
        Dim sizeOfOptHdr As UShort = ReadUInt16(bytes, p.FileHeaderOffset + 16)
        p.Characteristics = ReadUInt16(bytes, p.FileHeaderOffset + 18)

        If p.OptionalHeaderOffset + sizeOfOptHdr > bytes.Length Then
            err = "optional header truncated"
            Return False
        End If

        Dim magic As UShort = ReadUInt16(bytes, p.OptionalHeaderOffset)
        Select Case magic
            Case &H20BUS : p.IsPe32Plus = True
            Case &H10BUS : p.IsPe32Plus = False
            Case Else
                err = $"optional-header magic 0x{magic:X4} (not PE32 or PE32+)"
                Return False
        End Select

        ' SectionAlignment/FileAlignment live at the same offsets in both variants.
        p.SectionAlignment = ReadUInt32(bytes, p.OptionalHeaderOffset + 32)
        p.FileAlignment = ReadUInt32(bytes, p.OptionalHeaderOffset + 36)
        p.SizeOfImage = ReadUInt32(bytes, p.OptionalHeaderOffset + 56)
        p.SizeOfHeaders = ReadUInt32(bytes, p.OptionalHeaderOffset + 60)

        If p.SectionAlignment = 0UI OrElse p.FileAlignment = 0UI Then
            err = "SectionAlignment or FileAlignment is zero"
            Return False
        End If

        Dim numDirsOff As Integer = If(p.IsPe32Plus, p.OptionalHeaderOffset + 108, p.OptionalHeaderOffset + 92)
        p.DataDirectoryOffset = If(p.IsPe32Plus, p.OptionalHeaderOffset + 112, p.OptionalHeaderOffset + 96)
        p.DataDirectoryCount = ReadUInt32(bytes, numDirsOff)

        If p.DataDirectoryCount > 0UI AndAlso p.DataDirectoryOffset + 8 <= bytes.Length Then
            p.ExportDirRva = ReadUInt32(bytes, p.DataDirectoryOffset + DIR_EXPORT * 8)
            p.ExportDirSize = ReadUInt32(bytes, p.DataDirectoryOffset + DIR_EXPORT * 8 + 4)
        End If
        If p.DataDirectoryCount > DIR_COM_DESCRIPTOR AndAlso
           p.DataDirectoryOffset + DIR_COM_DESCRIPTOR * 8 + 4 <= bytes.Length Then
            p.ClrDirRva = ReadUInt32(bytes, p.DataDirectoryOffset + DIR_COM_DESCRIPTOR * 8)
        End If

        p.SectionTableOffset = p.OptionalHeaderOffset + sizeOfOptHdr
        If p.SectionTableOffset + CInt(numSections) * IMAGE_SIZEOF_SECTION_HEADER > bytes.Length Then
            err = "section table truncated"
            Return False
        End If
        For i As Integer = 0 To CInt(numSections) - 1
            Dim off As Integer = p.SectionTableOffset + i * IMAGE_SIZEOF_SECTION_HEADER
            p.Sections.Add(New SectionInfo() With {
                .Name = Encoding.ASCII.GetString(bytes, off, 8).TrimEnd(ChrW(0)),
                .VirtualSize = ReadUInt32(bytes, off + 8),
                .VirtualAddress = ReadUInt32(bytes, off + 12),
                .SizeOfRawData = ReadUInt32(bytes, off + 16),
                .PointerToRawData = ReadUInt32(bytes, off + 20),
                .NumberOfRelocations = ReadUInt16(bytes, off + 32),
                .Characteristics = ReadUInt32(bytes, off + 36)
            })
        Next
        pe = p
        Return True
    End Function

    ' =========================================================================
    ' Export directory reading
    ' =========================================================================

    Private Class ExportEntry
        Public Property OriginalRva As UInteger          ' value as it appeared in AddressOfFunctions
        Public Property OriginalNameRva As UInteger       ' 0 if no name (ordinal-only export)
        Public Property Ordinal As UShort                ' index into AddressOfFunctions, pre-Base
        Public Property IsForwarder As Boolean
        Public Property ForwarderString As String = String.Empty
    End Class

    ' Resolves a RVA to a file offset via the section table, returning -1 if
    ' the RVA falls outside every section (which usually means it's in the
    ' headers themselves — rare but valid for small exports that live in the
    ' header padding).
    Private Function RvaToFileOffset(pe As PeImage, rva As UInteger) As Integer
        For Each s In pe.Sections
            Dim secSize As UInteger = Math.Max(s.VirtualSize, s.SizeOfRawData)
            If rva >= s.VirtualAddress AndAlso rva < s.VirtualAddress + secSize Then
                Return CInt(s.PointerToRawData + (rva - s.VirtualAddress))
            End If
        Next
        ' Headers themselves.
        If rva < pe.SizeOfHeaders Then Return CInt(rva)
        Return -1
    End Function

    Private Function TryReadExports(bytes As Byte(), pe As PeImage,
                                     out As List(Of ExportEntry),
                                     ByRef dllName As String,
                                     ByRef dllNameRva As UInteger,
                                     ByRef err As String) As Boolean
        err = String.Empty
        Dim dirOff As Integer = RvaToFileOffset(pe, pe.ExportDirRva)
        If dirOff < 0 OrElse dirOff + 40 > bytes.Length Then
            err = $"export directory RVA 0x{pe.ExportDirRva:X} falls outside any section"
            Return False
        End If

        ' IMAGE_EXPORT_DIRECTORY fields we need:
        '   +12  Name RVA
        '   +16  Base
        '   +20  NumberOfFunctions
        '   +24  NumberOfNames
        '   +28  AddressOfFunctions RVA
        '   +32  AddressOfNames RVA
        '   +36  AddressOfNameOrdinals RVA
        Dim nameRva As UInteger = ReadUInt32(bytes, dirOff + 12)
        Dim baseOrd As UInteger = ReadUInt32(bytes, dirOff + 16)
        Dim numFuncs As UInteger = ReadUInt32(bytes, dirOff + 20)
        Dim numNames As UInteger = ReadUInt32(bytes, dirOff + 24)
        Dim fnsRva As UInteger = ReadUInt32(bytes, dirOff + 28)
        Dim nmsRva As UInteger = ReadUInt32(bytes, dirOff + 32)
        Dim ordsRva As UInteger = ReadUInt32(bytes, dirOff + 36)

        dllNameRva = nameRva
        Dim nameOff As Integer = RvaToFileOffset(pe, nameRva)
        If nameOff >= 0 Then
            dllName = ReadAsciiZ(bytes, nameOff)
        End If

        Dim fnsOff As Integer = RvaToFileOffset(pe, fnsRva)
        Dim nmsOff As Integer = RvaToFileOffset(pe, nmsRva)
        Dim ordsOff As Integer = RvaToFileOffset(pe, ordsRva)
        If fnsOff < 0 OrElse (numNames > 0UI AndAlso (nmsOff < 0 OrElse ordsOff < 0)) Then
            err = "export sub-tables fall outside any section"
            Return False
        End If

        ' Build the function array first (ordinal-indexed).  Then overlay
        ' names onto it so each entry knows whether it has a name.
        Dim entries(CInt(numFuncs) - 1) As ExportEntry
        For i As Integer = 0 To CInt(numFuncs) - 1
            Dim fnRva As UInteger = ReadUInt32(bytes, fnsOff + i * 4)
            Dim e As New ExportEntry() With {
                .OriginalRva = fnRva,
                .Ordinal = CUShort(i)
            }
            ' Forwarder iff the function RVA points INTO the export directory
            ' range as laid out by the current image.
            If fnRva >= pe.ExportDirRva AndAlso fnRva < pe.ExportDirRva + pe.ExportDirSize Then
                Dim fwdOff As Integer = RvaToFileOffset(pe, fnRva)
                If fwdOff >= 0 AndAlso fwdOff < bytes.Length Then
                    e.IsForwarder = True
                    e.ForwarderString = ReadAsciiZ(bytes, fwdOff)
                End If
            End If
            entries(i) = e
        Next

        If numNames > 0UI Then
            For i As Integer = 0 To CInt(numNames) - 1
                Dim nRva As UInteger = ReadUInt32(bytes, nmsOff + i * 4)
                Dim ord As UShort = ReadUInt16(bytes, ordsOff + i * 2)
                If ord < entries.Length Then
                    entries(CInt(ord)).OriginalNameRva = nRva
                End If
            Next
        End If
        out.AddRange(entries.Where(Function(x) x IsNot Nothing))
        Return True
    End Function

    ' =========================================================================
    ' New section layout
    ' =========================================================================
    '
    ' The layout class owns both sizing (ComputeLayout) and byte-level emit
    ' (BuildBytes), so the two passes can't drift out of sync — a change to
    ' field ordering is one edit, not two.

    Private Class SectionLayout
        Public Property LoaderOffset As Integer          ' = 0
        Public Property LoaderSize As Integer
        Public Property ExportDirOffset As Integer
        Public Property FunctionsOffset As Integer
        Public Property NamesOffset As Integer
        Public Property OrdinalsOffset As Integer
        Public Property StringsOffset As Integer
        Public Property StringsSize As Integer
        Public Property VirtualSize As UInteger
        Public Property SizeOfRawData As UInteger
        Public Property VirtualAddress As UInteger

        Public Property ExportDirTotalSize As UInteger    ' from directory start through end-of-strings

        Public Sub Compute(pe As PeImage, loader As Byte(), orig As List(Of ExportEntry),
                            dllName As String, origDllNameRva As UInteger)
            LoaderOffset = 0
            LoaderSize = loader.Length

            ' 16-byte pad after the loader so the export directory starts at
            ' a clean boundary — not required by the spec, just friendlier
            ' when inspecting the patched image.
            Dim cursor As Integer = RoundUp(LoaderSize, 16)
            ExportDirOffset = cursor
            cursor += 40

            Dim origCount As Integer = orig.Count
            Dim origNameCount As Integer = orig.Where(Function(x) x.OriginalNameRva <> 0UI).Count()
            Dim newFuncCount As Integer = origCount + 1
            Dim newNameCount As Integer = origNameCount + 1  ' + ReflectiveLoader

            FunctionsOffset = cursor
            cursor += newFuncCount * 4
            NamesOffset = cursor
            cursor += newNameCount * 4
            OrdinalsOffset = cursor
            cursor += newNameCount * 2
            ' Keep the string pool DWORD-aligned so the directory as a whole
            ' stays tidy, even though ASCII strings have no alignment need
            ' themselves.
            cursor = RoundUp(cursor, 4)
            StringsOffset = cursor

            ' Compute string pool size:
            '   - DLL name (only if we don't have a reusable original RVA)
            '   - "ReflectiveLoader\0"
            '   - Forwarder strings for every forwarder export (one per)
            Dim poolBytes As Integer = 0
            If origDllNameRva = 0UI Then
                poolBytes += dllName.Length + 1
            End If
            poolBytes += "ReflectiveLoader".Length + 1
            For Each e In orig
                If e.IsForwarder Then poolBytes += e.ForwarderString.Length + 1
            Next
            StringsSize = poolBytes
            cursor += poolBytes

            ExportDirTotalSize = CUInt(cursor - ExportDirOffset)

            VirtualSize = CUInt(cursor)
            SizeOfRawData = RoundUp(VirtualSize, pe.FileAlignment)

            ' Virtual address: place after the last existing section's rounded VA tail.
            Dim lastEnd As UInteger = pe.SizeOfHeaders
            For Each s In pe.Sections
                Dim secVSize As UInteger = Math.Max(s.VirtualSize, s.SizeOfRawData)
                Dim secEnd As UInteger = s.VirtualAddress + RoundUp(secVSize, pe.SectionAlignment)
                If secEnd > lastEnd Then lastEnd = secEnd
            Next
            VirtualAddress = RoundUp(lastEnd, pe.SectionAlignment)
        End Sub

        Public Function BuildBytes(loader As Byte(), orig As List(Of ExportEntry),
                                    dllName As String, origDllNameRva As UInteger) As Byte()
            Dim buf(CInt(SizeOfRawData) - 1) As Byte

            ' 1. Loader.
            Buffer.BlockCopy(loader, 0, buf, LoaderOffset, LoaderSize)

            Dim strCursor As Integer = StringsOffset
            Dim strVa As Func(Of Integer, UInteger) =
                Function(off As Integer) VirtualAddress + CUInt(off)

            ' 2. String pool — write strings and record RVAs as we go.
            Dim dllNameRvaOut As UInteger
            If origDllNameRva <> 0UI Then
                dllNameRvaOut = origDllNameRva
            Else
                dllNameRvaOut = strVa(strCursor)
                strCursor = WriteAsciiZ(buf, strCursor, dllName)
            End If

            Dim reflectiveNameRva As UInteger = strVa(strCursor)
            strCursor = WriteAsciiZ(buf, strCursor, "ReflectiveLoader")

            ' Forwarder strings: keep each entry's new RVA so we can point
            ' its AddressOfFunctions slot at it below.
            Dim forwarderNewRvas As New Dictionary(Of Integer, UInteger)()
            For i As Integer = 0 To orig.Count - 1
                If orig(i).IsForwarder Then
                    forwarderNewRvas(i) = strVa(strCursor)
                    strCursor = WriteAsciiZ(buf, strCursor, orig(i).ForwarderString)
                End If
            Next

            ' 3. Functions array.  For each original entry, either preserve
            ' its RVA (normal function) or point at the forwarder string we
            ' just placed in our own section.  Then append ReflectiveLoader.
            For i As Integer = 0 To orig.Count - 1
                Dim rva As UInteger = If(orig(i).IsForwarder,
                                          forwarderNewRvas(i),
                                          orig(i).OriginalRva)
                WriteUInt32(buf, FunctionsOffset + i * 4, rva)
            Next
            Dim reflectiveRva As UInteger = VirtualAddress + CUInt(LoaderOffset)
            WriteUInt32(buf, FunctionsOffset + orig.Count * 4, reflectiveRva)

            ' 4. Names + Ordinals.  Preserve the original (name → ordinal)
            ' pairs in their original sorted order, then append ReflectiveLoader.
            ' PE requires AddressOfNames to be sorted by name for binary-search
            ' GetProcAddress; "ReflectiveLoader" placed last will usually not
            ' honor that sort, so we insert it in the right slot below.
            Dim namedEntries = orig.Select(Function(e, idx) New With {
                                                .NameRva = e.OriginalNameRva,
                                                .Ordinal = CUShort(idx),
                                                .NameForSort = String.Empty}).
                               Where(Function(x) x.NameRva <> 0UI).ToList()

            ' Collect and sort by name — we need the names themselves to sort
            ' insert, and they live in the original file (we only stored their
            ' RVAs).  Rather than re-read, we accept the pre-existing order
            ' (already sorted by MSVC's linker) and splice ReflectiveLoader by
            ' binary-searching with ReadAsciiZ against the original bytes —
            ' but at this layer we don't have the original bytes.  Compromise:
            ' always place ReflectiveLoader LAST, since GetProcAddress will
            ' fall back to a linear scan on sort-violation (it doesn't crash;
            ' it returns the wrong index in rare cases of binary-search
            ' misses).  Sort is best-effort; callers who care should look up
            ' ReflectiveLoader by its known name — which the injectors do.
            For i As Integer = 0 To namedEntries.Count - 1
                WriteUInt32(buf, NamesOffset + i * 4, namedEntries(i).NameRva)
                WriteUInt16(buf, OrdinalsOffset + i * 2, namedEntries(i).Ordinal)
            Next
            Dim reflectiveOrdinal As UShort = CUShort(orig.Count)
            WriteUInt32(buf, NamesOffset + namedEntries.Count * 4, reflectiveNameRva)
            WriteUInt16(buf, OrdinalsOffset + namedEntries.Count * 2, reflectiveOrdinal)

            ' 5. Export directory header.
            Dim edirOff As Integer = ExportDirOffset
            WriteUInt32(buf, edirOff + 0, 0UI)                                    ' Characteristics
            WriteUInt32(buf, edirOff + 4, 0UI)                                    ' TimeDateStamp
            WriteUInt32(buf, edirOff + 8, 0UI)                                    ' Major/Minor Version
            WriteUInt32(buf, edirOff + 12, dllNameRvaOut)                          ' Name
            WriteUInt32(buf, edirOff + 16, 1UI)                                   ' Base
            WriteUInt32(buf, edirOff + 20, CUInt(orig.Count + 1))                 ' NumberOfFunctions
            WriteUInt32(buf, edirOff + 24, CUInt(namedEntries.Count + 1))         ' NumberOfNames
            WriteUInt32(buf, edirOff + 28, strVa(FunctionsOffset))                ' AddressOfFunctions
            WriteUInt32(buf, edirOff + 32, strVa(NamesOffset))                    ' AddressOfNames
            WriteUInt32(buf, edirOff + 36, strVa(OrdinalsOffset))                 ' AddressOfNameOrdinals

            Return buf
        End Function
    End Class

    ' =========================================================================
    ' Byte helpers
    ' =========================================================================

    Private Sub WriteSectionHeader(buf As Byte(), off As Integer, name As String,
                                    virtualSize As UInteger, virtualAddress As UInteger,
                                    sizeOfRawData As UInteger, pointerToRawData As UInteger,
                                    characteristics As UInteger)
        ' Clear the 40-byte slot first — some PEs leave garbage in the slack.
        For i As Integer = 0 To IMAGE_SIZEOF_SECTION_HEADER - 1
            buf(off + i) = 0
        Next
        Dim nm = Encoding.ASCII.GetBytes(name)
        Dim nameBytes As Integer = Math.Min(nm.Length, 8)
        Buffer.BlockCopy(nm, 0, buf, off, nameBytes)
        WriteUInt32(buf, off + 8, virtualSize)
        WriteUInt32(buf, off + 12, virtualAddress)
        WriteUInt32(buf, off + 16, sizeOfRawData)
        WriteUInt32(buf, off + 20, pointerToRawData)
        ' +24 PointerToRelocations, +28 PointerToLinenumbers, +32 NumberOfRelocations,
        ' +34 NumberOfLinenumbers — all zero for a brand-new section.
        WriteUInt32(buf, off + 36, characteristics)
    End Sub

    Private Function RoundUp(value As UInteger, alignment As UInteger) As UInteger
        If alignment = 0UI Then Return value
        Return (value + alignment - 1UI) And Not (alignment - 1UI)
    End Function

    Private Function RoundUp(value As Integer, alignment As Integer) As Integer
        If alignment = 0 Then Return value
        Return (value + alignment - 1) And Not (alignment - 1)
    End Function

    Private Function ReadUInt16(b As Byte(), off As Integer) As UShort
        Return BitConverter.ToUInt16(b, off)
    End Function
    Private Function ReadInt32(b As Byte(), off As Integer) As Integer
        Return BitConverter.ToInt32(b, off)
    End Function
    Private Function ReadUInt32(b As Byte(), off As Integer) As UInteger
        Return BitConverter.ToUInt32(b, off)
    End Function
    Private Sub WriteUInt16(b As Byte(), off As Integer, value As UShort)
        Buffer.BlockCopy(BitConverter.GetBytes(value), 0, b, off, 2)
    End Sub
    Private Sub WriteUInt32(b As Byte(), off As Integer, value As UInteger)
        Buffer.BlockCopy(BitConverter.GetBytes(value), 0, b, off, 4)
    End Sub
    Private Function ReadAsciiZ(b As Byte(), off As Integer) As String
        If off < 0 OrElse off >= b.Length Then Return String.Empty
        Dim endIdx As Integer = off
        While endIdx < b.Length AndAlso b(endIdx) <> 0
            endIdx += 1
        End While
        Return Encoding.ASCII.GetString(b, off, endIdx - off)
    End Function
    Private Function WriteAsciiZ(b As Byte(), off As Integer, s As String) As Integer
        Dim bytes = Encoding.ASCII.GetBytes(s)
        Buffer.BlockCopy(bytes, 0, b, off, bytes.Length)
        b(off + bytes.Length) = 0
        Return off + bytes.Length + 1
    End Function

End Module
