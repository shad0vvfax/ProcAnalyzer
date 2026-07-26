// SnippetManualMap.h
//
// Locate and resolve exports of manually-mapped DLLs from inside a snippet,
// without any host-side handoff.  Manually-mapped modules have no PEB.Ldr
// entry — GetProcAddress can't find them and no import lib links against
// them — so the snippet walks the target process's own memory to find the
// module, then walks its export directory to resolve the function by name.
// Everything the snippet needs is baked into the source ("call ShowMessageA
// in DllMsgBox.dll"); the host contributes nothing at runtime.
//
// Requires <windows.h> — pulled in transitively by <phnt_windows.h>.  This
// header MUST be included AFTER phnt_windows.h/windows.h; the diagnostic
// #error below turns a misordered include into a compile error rather than
// a wall of undefined-identifier noise.
//
// Detection follows the same heuristic HandleEnumerator.EnumerateManualMappedImages
// uses on the host: MEM_COMMIT + MEM_PRIVATE regions where BaseAddress ==
// AllocationBase (first region of each reservation), starting with 'MZ' and
// a valid PE header marked IMAGE_FILE_DLL, whose export directory declares
// a matching name.  __try/__except guards every poke so a garbage region
// can't fault the walker.

#pragma once

#ifndef _WINDOWS_
#error "Include <windows.h> (or <phnt_windows.h>) before SnippetManualMap.h."
#endif

// Case-insensitive ASCII compare; NULL-tolerant on both sides.  Compares
// module basenames without dragging _stricmp in from the CRT — snippets
// often build with /NODEFAULTLIB-style setups.
static int SnippetStrIEqAscii(const char* a, const char* b) {
    if (!a || !b) return 0;
    for (;;) {
        char ca = *a++, cb = *b++;
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb + 32);
        if (ca != cb) return 0;
        if (!ca) return 1;
    }
}

static int SnippetStrEq(const char* a, const char* b) {
    if (!a || !b) return 0;
    for (;;) {
        if (*a != *b) return 0;
        if (!*a) return 1;
        ++a; ++b;
    }
}

// Walks the process address space for a manually-mapped DLL whose export
// directory Name matches `dllBasename` (case-insensitive, e.g.
// "DllMsgBox.dll").  Returns the image base or NULL.
//
// Loader-mapped images are MEM_IMAGE and skipped; those are reachable via
// GetModuleHandleA and don't need this walker.
static void* SnippetFindManualMappedModule(const char* dllBasename) {
    if (!dllBasename) return NULL;

    unsigned char* addr = (unsigned char*)0x10000;   // skip low null-guard range
    MEMORY_BASIC_INFORMATION mbi;

    while (VirtualQuery(addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        unsigned char* next = (unsigned char*)mbi.BaseAddress + mbi.RegionSize;

        if (mbi.State == MEM_COMMIT &&
            mbi.Type  == MEM_PRIVATE &&
            mbi.BaseAddress == mbi.AllocationBase) {

            unsigned char* base = (unsigned char*)mbi.BaseAddress;
            __try {
                if (base[0] == 'M' && base[1] == 'Z') {
                    unsigned long lfanew = *(unsigned long*)(base + 0x3C);
                    if (lfanew + 24UL < mbi.RegionSize &&
                        *(unsigned long*)(base + lfanew) == 0x00004550UL) {   // "PE\0\0"

                        unsigned short characteristics =
                            *(unsigned short*)(base + lfanew + 4 + 18);
                        if (characteristics & 0x2000) {                        // IMAGE_FILE_DLL
                            unsigned long optHdr = lfanew + 4 + 20;
                            unsigned short magic = *(unsigned short*)(base + optHdr);
                            unsigned long dataDirBase =
                                (magic == 0x20B) ? optHdr + 112 : optHdr + 96;
                            unsigned long expDirRva =
                                *(unsigned long*)(base + dataDirBase);
                            if (expDirRva) {
                                unsigned long nameRva =
                                    *(unsigned long*)(base + expDirRva + 12);
                                if (nameRva) {
                                    const char* declaredName =
                                        (const char*)(base + nameRva);
                                    if (SnippetStrIEqAscii(declaredName, dllBasename)) {
                                        return base;
                                    }
                                }
                            }
                        }
                    }
                }
            } __except(EXCEPTION_EXECUTE_HANDLER) {
                /* garbage region — skip past it */
            }
        }

        if (next <= addr) break;    // wrap guard on high addresses
        addr = next;
    }
    return NULL;
}

// Walks moduleBase's IMAGE_EXPORT_DIRECTORY and returns the VA of the
// named export, or NULL.  Forwarders (RVA that falls inside the export
// directory range) are treated as unresolvable — snippets that need
// forwarder-chasing should call the target directly.
static void* SnippetResolveExportByName(void* moduleBase, const char* exportName) {
    if (!moduleBase || !exportName) return NULL;

    unsigned char* base = (unsigned char*)moduleBase;
    __try {
        unsigned long lfanew = *(unsigned long*)(base + 0x3C);
        unsigned long optHdr = lfanew + 4 + 20;
        unsigned short magic = *(unsigned short*)(base + optHdr);
        unsigned long dataDirBase =
            (magic == 0x20B) ? optHdr + 112 : optHdr + 96;
        unsigned long expDirRva  = *(unsigned long*)(base + dataDirBase);
        unsigned long expDirSize = *(unsigned long*)(base + dataDirBase + 4);
        if (!expDirRva) return NULL;

        unsigned char* expDir = base + expDirRva;
        unsigned long  numFuncs = *(unsigned long*)(expDir + 20);
        unsigned long  numNames = *(unsigned long*)(expDir + 24);
        unsigned long* funcs = (unsigned long*)(base + *(unsigned long*)(expDir + 28));
        unsigned long* names = (unsigned long*)(base + *(unsigned long*)(expDir + 32));
        unsigned short* ords = (unsigned short*)(base + *(unsigned long*)(expDir + 36));

        for (unsigned long i = 0; i < numNames; ++i) {
            const char* n = (const char*)(base + names[i]);
            if (SnippetStrEq(n, exportName)) {
                unsigned short ord = ords[i];
                if (ord >= numFuncs) return NULL;
                unsigned long fnRva = funcs[ord];
                if (fnRva >= expDirRva && fnRva < expDirRva + expDirSize) return NULL;
                return base + fnRva;
            }
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        /* corrupt export table — treat as unresolvable */
    }
    return NULL;
}

// Convenience: locate a manually-mapped module by its export-directory name
// and resolve one of its exports by name in a single call.  Returns NULL if
// either lookup fails; snippets should NULL-check before invoking.
static void* SnippetResolveManualExport(const char* dllBasename,
                                         const char* exportName) {
    void* base = SnippetFindManualMappedModule(dllBasename);
    if (!base) return NULL;
    return SnippetResolveExportByName(base, exportName);
}
