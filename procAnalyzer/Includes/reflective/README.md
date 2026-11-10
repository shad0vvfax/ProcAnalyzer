# Reflective loader

This folder ships the source for the reflective DLL loader used by
**More... → File Tools → Patch DLL (Reflective Loader)** in ProcAnalyzer.
The patcher stamps the compiled loader's raw bytes into an arbitrary DLL
as a new PE section named `.rload` and adds a `ReflectiveLoader` export
that points at it.

## What's in here

| File | Role |
| --- | --- |
| `ReflectiveLoader.c` | Position-independent loader source, one function, same source builds for x64 and x86. |
| `ReflectiveLoader_x64.bin` | **Build output** — raw loader bytes, consumed by `ReflectiveLoaderPatcher.vb`. |
| `ReflectiveLoader_x86.bin` | **Build output** — same, for 32-bit targets. |

## Building

The build is in-app: in **More... → File Tools → Patch DLL (Reflective
Loader)**, press **Build loader blobs**. That runs `cl.exe` + `link.exe`
(located via the same `MsvcLocator` the snippet compiler uses) and
extracts the `.rload` section into `ReflectiveLoader_<arch>.bin` next to
`ReflectiveLoader.c`. Needs a Visual Studio / Build Tools install with
the C++ workload.

The builder sanity-checks the result: if `.rload` comes back with even
one COFF relocation, the extraction aborts. That's the canary that
something leaked into `.rdata` and the loader is **not** position-
independent — stamping it into another DLL would crash on first run.
The loader is broken until that gets fixed in the C source and
re-built.

## Why it's structured this way

A reflective loader has to run **before** any OS loader fix-ups apply to
the bytes it lives in — the patcher just copies them into a new section
on the target, so there's no second chance to resolve imports, apply
relocations, or set up a jump table. Everything the loader needs must be
built-in or resolved at runtime by walking PEB.Ldr.

The `.c` source enforces this discipline by:

- declaring the loader inside `__declspec(code_seg(".rload"))`, so the
  function body lands in a known section the extractor can carve out,
- building every module and API name character-by-character on the stack
  (and marking the stack buffers `volatile`) so no string literal ends
  up in `.rdata` and the compiler can't fold the init into a
  `MOVDQA`/`MOVAPS` load from a `.rdata` constant pool,
- avoiding `switch`, floats, large `const` arrays, and anything else that
  normally compiles to a literal pool,
- resolving `LoadLibraryA` / `GetProcAddress` / `VirtualAlloc` /
  `NtFlushInstructionCache` at runtime via a rotate-right-13 hash walk
  of kernel32 and ntdll exports.

## Algorithm attribution

The reflective-loading algorithm (back-scan for 'MZ', PEB walk to find
kernel32, hash-based API resolution, in-place PE loader) was published by
Stephen Fewer in 2009. The code in `ReflectiveLoader.c` is written fresh
against the published algorithm; see the header comment in that file.
