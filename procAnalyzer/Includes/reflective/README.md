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
| `build.bat` | Driver script: runs `cl.exe` + `link.exe` for both arches, then invokes `extract.ps1`. Needs a VS Build Tools install (any C++ workload). |
| `extract.ps1` | Reads the built intermediate DLL, finds the `.rload` section, writes its raw bytes to `ReflectiveLoader_<arch>.bin`. Fails loudly if the section has any relocations (that would mean the loader is NOT position-independent and would crash when stamped into another DLL). |
| `ReflectiveLoader_x64.bin` | **Build output** — raw loader bytes, consumed by `ReflectiveLoaderPatcher.vb`. |
| `ReflectiveLoader_x86.bin` | **Build output** — same, for 32-bit targets. |

## Building

1. Open a **Visual Studio Developer Command Prompt** (any arch).
2. `cd` to this folder.
3. Run `build.bat`.

The `.bin` files land next to the script. The patcher UI reports whether
each blob is present at form-open time.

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
  so no string literal ends up in `.rdata`,
- avoiding `switch`, floats, large `const` arrays, and anything else that
  normally compiles to a literal pool,
- resolving `LoadLibraryA` / `GetProcAddress` / `VirtualAlloc` /
  `NtFlushInstructionCache` at runtime via a rotate-right-13 hash walk
  of kernel32 and ntdll exports.

`extract.ps1` sanity-checks all this: if `.rload` comes back with even one
relocation, the extraction aborts. The loader is broken until that gets
fixed and rebuilt.

## Algorithm attribution

The reflective-loading algorithm (back-scan for 'MZ', PEB walk to find
kernel32, hash-based API resolution, in-place PE loader) was published by
Stephen Fewer in 2009. The code in `ReflectiveLoader.c` is written fresh
against the published algorithm; see the header comment in that file.
