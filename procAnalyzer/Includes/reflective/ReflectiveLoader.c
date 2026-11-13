// ============================================================================
// ReflectiveLoader.c — position-independent DLL self-loader.
// ----------------------------------------------------------------------------
// Compiled to raw bytes by build.bat, extracted into ReflectiveLoader_x64.bin
// and ReflectiveLoader_x86.bin, and stamped into DLLs by
// ReflectiveLoaderPatcher.vb (see the big comment at the top of that file).
//
// Technique attribution: this is the public 2009 "reflective DLL injection"
// algorithm by Stephen Fewer (Harmony Security).  Code is rewritten from the
// published algorithm — walk PEB.Ldr to resolve kernel32/ntdll APIs by hash,
// locate self by scanning backward for 'MZ', then run a user-mode PE loader
// over our own image.  The algorithm is publicly documented; the shape of
// this particular implementation is ours.
//
// ─── Build constraints (enforced by build.bat / extract.ps1) ────────────────
// The patched DLL ends up with this loader's RAW BYTES copied verbatim into a
// new PE section (.rload) and executed in place.  That means every
// instruction here must be position-independent — no fixups applied, no
// imports resolved by the OS loader for THIS code.  Rules the source follows:
//
//   1. One function only (ReflectiveLoader).  Function calls across sections
//      would turn into REL32 relocations that the OS loader never applies
//      to our appended bytes.  Anything that would have been a helper is
//      inlined by hand.
//
//   2. No string literals.  Every module/API name is built character-by-
//      character on the stack with assignments, never a C-string or
//      wide-string literal, so nothing lands in .rdata.
//
//   3. No switch statements, no float/double constants, no large const
//      arrays.  Any of those would compile to a .rdata jump table or
//      constant pool.
//
//   4. No CRT.  Compiled with /Zl /GS- /NODEFAULTLIB; the one memory copy
//      we need is done with an inline byte loop.
//
//   5. The function body lives in its own PE section via
//      __declspec(code_seg(".rload")) so extract.ps1 can carve it out
//      cleanly from the built intermediate DLL.
//
// Return value: new image base (HMODULE) on success, 0 on any failure.  The
// injector's remote-thread exit code sees the low 32 bits, which is enough
// to distinguish "zero / first page" from a real image base.
//
// ============================================================================

#include <windows.h>
#include <winnt.h>
#include <winternl.h>   // PEB, PEB_LDR_DATA — tucked away since they're documented as "do not use" per MS, but the fields we touch (Ldr, InMemoryOrderModuleList) have been stable since XP.

// Rotate-right-13 hash, Fewer's canonical variant.  Case-folded by stripping
// bit 0x20 from ASCII letters so "Kernel32.dll" and "KERNEL32.DLL" hash the
// same — matches what LDR stores (upper-cased module BaseDllName) and what
// an export table stores (ASCII, exact case).  We upper-case both sides at
// hash time to make the two meet in the middle.
#define ROR13(h) (((h) >> 13) | ((h) << (32 - 13)))

#if defined(_M_X64)
    #define LDR_READ_PEB() ((PPEB)__readgsqword(0x60))
#elif defined(_M_IX86)
    #define LDR_READ_PEB() ((PPEB)__readfsdword(0x30))
#else
    #error "Unsupported architecture — only x86/x64 are implemented."
#endif

// The patcher stamps the ReflectiveLoader's function RVA into AddressOfFunctions.
// Section `.rload` is R-X in the patched image, which is what we need to
// execute these bytes in place without a VirtualProtect flip.
#pragma code_seg(push, ".rload")

// `_ReturnAddress()` used inside ReflectiveLoader returns the address of the
// CALLER's next instruction — for us that's inside RtlUserThreadStart (ntdll)
// because CreateRemoteThread's trampoline is what invoked us.  Back-scanning
// from THAT address finds ntdll/kernel32's 'MZ', NOT our image, and the
// loader then "maps" a Windows system DLL instead of the payload.  Wrapping
// the intrinsic in a noinline helper that lives in the SAME .rload section
// gives us an address inside ReflectiveLoader itself — the call sequence
// inside __get_ip stores the return address (which lands just after the
// call to __get_ip, i.e. inside ReflectiveLoader) and _ReturnAddress()
// reads it back.  The call is a REL32 within .rload, so no extra
// relocation leaks into the extracted blob.
__declspec(code_seg(".rload"))
__declspec(noinline) static ULONG_PTR __get_ip(void)
{
    return (ULONG_PTR)_ReturnAddress();
}

__declspec(code_seg(".rload"))
__declspec(dllexport) ULONG_PTR WINAPI ReflectiveLoader(LPVOID lpParameter)
{
    (void)lpParameter;

    // ── Step 1: find own base by scanning backward for 'MZ' ─────────────────
    // __get_ip() returns an address inside this function (see its comment).
    // The function lives inside the appended .rload section, so walking
    // backward byte-by-byte and verifying both the MZ signature and the
    // PE-signature reachable via e_lfanew eventually hits our own image's
    // headers at RVA 0 (Fewer's technique).
    ULONG_PTR uiLibraryAddress = __get_ip();
    while (TRUE) {
        if (((PIMAGE_DOS_HEADER)uiLibraryAddress)->e_magic == IMAGE_DOS_SIGNATURE) {
            LONG lfanew = ((PIMAGE_DOS_HEADER)uiLibraryAddress)->e_lfanew;
            // Sanity-bound e_lfanew: PE headers virtually always live in the
            // first 1 KB, and a wild lfanew would send us chasing random
            // memory for the "PE\0\0" signature.
            if (lfanew > 0 && lfanew < 0x400) {
                if (*(DWORD*)(uiLibraryAddress + (ULONG_PTR)lfanew) == IMAGE_NT_SIGNATURE) {
                    break;
                }
            }
        }
        uiLibraryAddress--;
    }
    ULONG_PTR uiHeaderValue = uiLibraryAddress;

    // ── Step 2: walk PEB.Ldr to find kernel32 and ntdll ─────────────────────
    // PEB.Ldr.InMemoryOrderModuleList is a doubly-linked list of
    // LDR_DATA_TABLE_ENTRY-like entries (threaded via InMemoryOrderLinks).
    // The offset from InMemoryOrderLinks back to BaseDllName differs between
    // bitnesses, but the structure is well-documented.  BaseDllName is a
    // UNICODE_STRING pointing at upper-cased WCHAR data.
    PPEB pPeb = LDR_READ_PEB();
    PPEB_LDR_DATA pLdr = pPeb->Ldr;
    PLIST_ENTRY pHead = &pLdr->InMemoryOrderModuleList;
    PLIST_ENTRY pEntry = pHead->Flink;

    // Target hashes — computed below at runtime from stack-built names so we
    // never emit a string literal.  Integer hash values are also avoided
    // (would land in a literal pool under /O2) by computing them in-line.

    // "KERNEL32.DLL" wide, upper case, stack-built.
    //
    // Every per-element store below is `volatile` so MSVC does NOT fold them
    // into a MOVDQA/MOVAPS load from a .rdata constant pool — which it very
    // eagerly will under /O2.  Without the volatile, the resulting blob
    // carries a RIP-relative (x64) or absolute (x86) reference to the
    // intermediate DLL's .rdata, and shatters the moment it's stamped into
    // another image.  See the "Design constraints" comment at the top.
    volatile WCHAR k32[13];
    k32[0] = L'K'; k32[1] = L'E'; k32[2] = L'R'; k32[3] = L'N';
    k32[4] = L'E'; k32[5] = L'L'; k32[6] = L'3'; k32[7] = L'2';
    k32[8] = L'.'; k32[9] = L'D'; k32[10] = L'L'; k32[11] = L'L'; k32[12] = 0;

    volatile WCHAR ntd[10];
    ntd[0] = L'N'; ntd[1] = L'T'; ntd[2] = L'D'; ntd[3] = L'L';
    ntd[4] = L'L'; ntd[5] = L'.'; ntd[6] = L'D'; ntd[7] = L'L';
    ntd[8] = L'L'; ntd[9] = 0;

    DWORD k32Hash = 0;
    for (int i = 0; i < 12; i++) {
        k32Hash = ROR13(k32Hash) + (DWORD)k32[i];
    }
    DWORD ntdHash = 0;
    for (int i = 0; i < 9; i++) {
        ntdHash = ROR13(ntdHash) + (DWORD)ntd[i];
    }

    ULONG_PTR hKernel32 = 0;
    ULONG_PTR hNtdll = 0;

    // LDR_DATA_TABLE_ENTRY layout (relevant fields):
    //   x64:  +0x00 InLoadOrderLinks (LIST_ENTRY)
    //         +0x10 InMemoryOrderLinks
    //         +0x58 BaseDllName (UNICODE_STRING: USHORT Length, USHORT Max, PWSTR Buffer)
    //         +0x30 DllBase
    //   x86:  +0x00 InLoadOrderLinks
    //         +0x08 InMemoryOrderLinks
    //         +0x2C BaseDllName
    //         +0x18 DllBase
    // The pEntry we have is at InMemoryOrderLinks, so we rebase.
    while (pEntry != pHead) {
#if defined(_M_X64)
        ULONG_PTR entryBase = (ULONG_PTR)pEntry - 0x10;
        PVOID dllBase = *(PVOID*)(entryBase + 0x30);
        USHORT nameLen = *(USHORT*)(entryBase + 0x58);
        PWSTR  nameBuf = *(PWSTR*)(entryBase + 0x60);
#else
        ULONG_PTR entryBase = (ULONG_PTR)pEntry - 0x08;
        PVOID dllBase = *(PVOID*)(entryBase + 0x18);
        USHORT nameLen = *(USHORT*)(entryBase + 0x2C);
        PWSTR  nameBuf = *(PWSTR*)(entryBase + 0x30);
#endif
        DWORD h = 0;
        USHORT chars = nameLen / 2;
        for (USHORT i = 0; i < chars; i++) {
            WCHAR c = nameBuf[i];
            if (c >= L'a' && c <= L'z') c = c - 0x20;  // fold case
            h = ROR13(h) + (DWORD)c;
        }
        if (h == k32Hash) hKernel32 = (ULONG_PTR)dllBase;
        else if (h == ntdHash) hNtdll = (ULONG_PTR)dllBase;
        if (hKernel32 && hNtdll) break;
        pEntry = pEntry->Flink;
    }
    if (!hKernel32 || !hNtdll) return 0;

    // ── Step 3: resolve APIs by walking exports ─────────────────────────────
    // LoadLibraryA, GetProcAddress, VirtualAlloc from kernel32;
    // NtFlushInstructionCache from ntdll.
    //
    // Hash each API name against the module's export name table.  We compute
    // the four target hashes inline from stack-built names to keep every
    // string off .rdata.
    volatile CHAR nLL[13];
    nLL[0]='L';nLL[1]='o';nLL[2]='a';nLL[3]='d';nLL[4]='L';nLL[5]='i';
    nLL[6]='b';nLL[7]='r';nLL[8]='a';nLL[9]='r';nLL[10]='y';nLL[11]='A';nLL[12]=0;

    volatile CHAR nGPA[15];
    nGPA[0]='G';nGPA[1]='e';nGPA[2]='t';nGPA[3]='P';nGPA[4]='r';nGPA[5]='o';
    nGPA[6]='c';nGPA[7]='A';nGPA[8]='d';nGPA[9]='d';nGPA[10]='r';nGPA[11]='e';
    nGPA[12]='s';nGPA[13]='s';nGPA[14]=0;

    volatile CHAR nVA[13];
    nVA[0]='V';nVA[1]='i';nVA[2]='r';nVA[3]='t';nVA[4]='u';nVA[5]='a';
    nVA[6]='l';nVA[7]='A';nVA[8]='l';nVA[9]='l';nVA[10]='o';nVA[11]='c';nVA[12]=0;

    volatile CHAR nFIC[24];
    nFIC[0]='N';nFIC[1]='t';nFIC[2]='F';nFIC[3]='l';nFIC[4]='u';nFIC[5]='s';
    nFIC[6]='h';nFIC[7]='I';nFIC[8]='n';nFIC[9]='s';nFIC[10]='t';nFIC[11]='r';
    nFIC[12]='u';nFIC[13]='c';nFIC[14]='t';nFIC[15]='i';nFIC[16]='o';nFIC[17]='n';
    nFIC[18]='C';nFIC[19]='a';nFIC[20]='c';nFIC[21]='h';nFIC[22]='e';nFIC[23]=0;

    DWORD hLL = 0, hGPA = 0, hVA = 0, hFIC = 0;
    for (int i = 0; nLL[i]; i++)  { CHAR c = nLL[i];  if (c >= 'a' && c <= 'z') c -= 0x20; hLL  = ROR13(hLL)  + (DWORD)c; }
    for (int i = 0; nGPA[i]; i++) { CHAR c = nGPA[i]; if (c >= 'a' && c <= 'z') c -= 0x20; hGPA = ROR13(hGPA) + (DWORD)c; }
    for (int i = 0; nVA[i]; i++)  { CHAR c = nVA[i];  if (c >= 'a' && c <= 'z') c -= 0x20; hVA  = ROR13(hVA)  + (DWORD)c; }
    for (int i = 0; nFIC[i]; i++) { CHAR c = nFIC[i]; if (c >= 'a' && c <= 'z') c -= 0x20; hFIC = ROR13(hFIC) + (DWORD)c; }

    ULONG_PTR pLoadLibraryA = 0;
    ULONG_PTR pGetProcAddress = 0;
    ULONG_PTR pVirtualAlloc = 0;
    ULONG_PTR pNtFlush = 0;

    // Helper flow inlined twice (once per module).  Each iteration scans the
    // module's export name table, hashes each name against the four targets,
    // and stores the resolved address when a hash matches.
    for (int m = 0; m < 2; m++) {
        ULONG_PTR hMod = (m == 0) ? hKernel32 : hNtdll;
        PIMAGE_NT_HEADERS pNt = (PIMAGE_NT_HEADERS)(hMod + ((PIMAGE_DOS_HEADER)hMod)->e_lfanew);
        DWORD expRva = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        if (!expRva) continue;
        PIMAGE_EXPORT_DIRECTORY pExp = (PIMAGE_EXPORT_DIRECTORY)(hMod + expRva);
        PDWORD pNames = (PDWORD)(hMod + pExp->AddressOfNames);
        PWORD  pOrds  = (PWORD) (hMod + pExp->AddressOfNameOrdinals);
        PDWORD pFns   = (PDWORD)(hMod + pExp->AddressOfFunctions);
        DWORD nn = pExp->NumberOfNames;
        for (DWORD i = 0; i < nn; i++) {
            LPCSTR nm = (LPCSTR)(hMod + pNames[i]);
            DWORD h = 0;
            for (int j = 0; nm[j]; j++) {
                CHAR c = nm[j];
                if (c >= 'a' && c <= 'z') c -= 0x20;
                h = ROR13(h) + (DWORD)c;
            }
            if (h == hLL  && m == 0) pLoadLibraryA   = hMod + pFns[pOrds[i]];
            if (h == hGPA && m == 0) pGetProcAddress = hMod + pFns[pOrds[i]];
            if (h == hVA  && m == 0) pVirtualAlloc   = hMod + pFns[pOrds[i]];
            if (h == hFIC && m == 1) pNtFlush        = hMod + pFns[pOrds[i]];
        }
    }
    if (!pLoadLibraryA || !pGetProcAddress || !pVirtualAlloc) return 0;

    typedef HMODULE (WINAPI *PFN_LLA)(LPCSTR);
    typedef FARPROC (WINAPI *PFN_GPA)(HMODULE, LPCSTR);
    typedef LPVOID  (WINAPI *PFN_VA) (LPVOID, SIZE_T, DWORD, DWORD);
    typedef NTSTATUS(NTAPI  *PFN_NFI)(HANDLE, PVOID, ULONG);
    PFN_LLA fnLoadLibraryA   = (PFN_LLA)pLoadLibraryA;
    PFN_GPA fnGetProcAddress = (PFN_GPA)pGetProcAddress;
    PFN_VA  fnVirtualAlloc   = (PFN_VA) pVirtualAlloc;
    PFN_NFI fnNtFlush        = (PFN_NFI)pNtFlush;

    // ── Step 4: parse own PE headers ────────────────────────────────────────
    PIMAGE_NT_HEADERS pSelfNt = (PIMAGE_NT_HEADERS)(uiHeaderValue + ((PIMAGE_DOS_HEADER)uiHeaderValue)->e_lfanew);
    DWORD sizeOfImage = pSelfNt->OptionalHeader.SizeOfImage;

    // ── Step 5: allocate target image ───────────────────────────────────────
    // Prefer our own PreferredImageBase; if that fails fall back to any
    // address.  Relocs run later either way, so a non-preferred base is fine.
    ULONG_PTR uiBaseAddress = (ULONG_PTR)fnVirtualAlloc(
        (LPVOID)pSelfNt->OptionalHeader.ImageBase,
        sizeOfImage, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!uiBaseAddress) {
        uiBaseAddress = (ULONG_PTR)fnVirtualAlloc(
            NULL, sizeOfImage, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    }
    if (!uiBaseAddress) return 0;

    // ── Step 6: copy headers ────────────────────────────────────────────────
    {
        DWORD sh = pSelfNt->OptionalHeader.SizeOfHeaders;
        BYTE* dst = (BYTE*)uiBaseAddress;
        BYTE* src = (BYTE*)uiHeaderValue;
        for (DWORD i = 0; i < sh; i++) dst[i] = src[i];
    }

    // ── Step 7: copy sections ───────────────────────────────────────────────
    {
        PIMAGE_SECTION_HEADER pSec = IMAGE_FIRST_SECTION(pSelfNt);
        WORD nSec = pSelfNt->FileHeader.NumberOfSections;
        for (WORD s = 0; s < nSec; s++) {
            BYTE* dst = (BYTE*)(uiBaseAddress + pSec[s].VirtualAddress);
            BYTE* src = (BYTE*)(uiHeaderValue + pSec[s].PointerToRawData);
            DWORD n = pSec[s].SizeOfRawData;
            for (DWORD i = 0; i < n; i++) dst[i] = src[i];
        }
    }

    // ── Step 8: process imports ─────────────────────────────────────────────
    {
        DWORD impRva = pSelfNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        if (impRva) {
            PIMAGE_IMPORT_DESCRIPTOR pImp = (PIMAGE_IMPORT_DESCRIPTOR)(uiBaseAddress + impRva);
            while (pImp->Name) {
                LPCSTR dllName = (LPCSTR)(uiBaseAddress + pImp->Name);
                HMODULE hDep = fnLoadLibraryA(dllName);
                if (!hDep) return 0;
                ULONG_PTR origFirst = pImp->OriginalFirstThunk ? pImp->OriginalFirstThunk : pImp->FirstThunk;
                ULONG_PTR* pOrig  = (ULONG_PTR*)(uiBaseAddress + origFirst);
                ULONG_PTR* pFirst = (ULONG_PTR*)(uiBaseAddress + pImp->FirstThunk);
                while (*pOrig) {
#if defined(_M_X64)
                    ULONG_PTR ordFlag = IMAGE_ORDINAL_FLAG64;
#else
                    ULONG_PTR ordFlag = IMAGE_ORDINAL_FLAG32;
#endif
                    if (*pOrig & ordFlag) {
                        *pFirst = (ULONG_PTR)fnGetProcAddress(hDep, (LPCSTR)(*pOrig & 0xFFFF));
                    } else {
                        PIMAGE_IMPORT_BY_NAME pIBN = (PIMAGE_IMPORT_BY_NAME)(uiBaseAddress + *pOrig);
                        *pFirst = (ULONG_PTR)fnGetProcAddress(hDep, (LPCSTR)pIBN->Name);
                    }
                    if (!*pFirst) return 0;
                    pOrig++;
                    pFirst++;
                }
                pImp++;
            }
        }
    }

    // ── Step 9: process base relocations ────────────────────────────────────
    {
        LONG_PTR delta = (LONG_PTR)(uiBaseAddress - pSelfNt->OptionalHeader.ImageBase);
        if (delta != 0) {
            DWORD relRva  = pSelfNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
            DWORD relSize = pSelfNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
            if (relRva && relSize) {
                PIMAGE_BASE_RELOCATION pReloc = (PIMAGE_BASE_RELOCATION)(uiBaseAddress + relRva);
                DWORD consumed = 0;
                while (consumed < relSize && pReloc->SizeOfBlock) {
                    DWORD count = (pReloc->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;
                    WORD* pEntries = (WORD*)((BYTE*)pReloc + sizeof(IMAGE_BASE_RELOCATION));
                    for (DWORD i = 0; i < count; i++) {
                        WORD e = pEntries[i];
                        WORD type = (WORD)(e >> 12);
                        WORD off  = (WORD)(e & 0x0FFF);
                        if (type == IMAGE_REL_BASED_DIR64) {
                            *(ULONGLONG*)(uiBaseAddress + pReloc->VirtualAddress + off) += (ULONGLONG)delta;
                        } else if (type == IMAGE_REL_BASED_HIGHLOW) {
                            *(DWORD*)(uiBaseAddress + pReloc->VirtualAddress + off) += (DWORD)delta;
                        }
                        // IMAGE_REL_BASED_ABSOLUTE (0) — padding, skip silently.
                    }
                    consumed += pReloc->SizeOfBlock;
                    pReloc = (PIMAGE_BASE_RELOCATION)((BYTE*)pReloc + pReloc->SizeOfBlock);
                }
            }
        }
    }

    // ── Step 10: flush I-cache before executing the new image ───────────────
    if (fnNtFlush) {
        fnNtFlush((HANDLE)(ULONG_PTR)-1, (PVOID)uiBaseAddress, sizeOfImage);
    }

    // ── Step 11: TLS callbacks ──────────────────────────────────────────────
    {
        DWORD tlsRva = pSelfNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
        if (tlsRva) {
            PIMAGE_TLS_DIRECTORY pTls = (PIMAGE_TLS_DIRECTORY)(uiBaseAddress + tlsRva);
            PIMAGE_TLS_CALLBACK* ppCb = (PIMAGE_TLS_CALLBACK*)pTls->AddressOfCallBacks;
            if (ppCb) {
                while (*ppCb) {
                    (*ppCb)((PVOID)uiBaseAddress, DLL_PROCESS_ATTACH, NULL);
                    ppCb++;
                }
            }
        }
    }

    // ── Step 12: call DllMain ───────────────────────────────────────────────
    DWORD ep = pSelfNt->OptionalHeader.AddressOfEntryPoint;
    if (ep) {
        typedef BOOL (WINAPI *PFN_DLLMAIN)(HINSTANCE, DWORD, LPVOID);
        PFN_DLLMAIN fnDllMain = (PFN_DLLMAIN)(uiBaseAddress + ep);
        // lpReserved = 1 (non-NULL) signals "reflectively loaded", which some
        // DLLs check to branch away from one-time init that assumes a normal
        // load (static-TLS fixups, CRT init).  Benign for DLLs that don't
        // care.
        fnDllMain((HINSTANCE)uiBaseAddress, DLL_PROCESS_ATTACH, (LPVOID)1);
    }

    return uiBaseAddress;
}

#pragma code_seg(pop)
