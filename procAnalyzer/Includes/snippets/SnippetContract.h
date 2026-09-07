// SnippetContract.h
//
// Every snippet compiled by SnippetCallForm's "write real C/C++" tier must
// #include this header and implement:
//
//     SNIPPET_EXPORT void Run(void* outBuf);
//
// The snippet is self-contained by contract: the host does not pass any
// per-selection state at runtime, so behavior follows the source alone and
// a loaded snippet does the same thing regardless of what's highlighted in
// the functions list.  When Run needs the address of an export the loader
// can't find by name — typically a manually-mapped DLL's export —
// #include "SnippetManualMap.h" and call SnippetResolveManualExport(dll,
// name); it walks the target's own memory to find the module and its export
// table.
//
// outBuf points to a fixed SNIPPET_OUTBUF_SIZE-byte scratch buffer that the
// host allocates in the target process and zero-fills before calling Run().
// Write whatever you want into it -- raw bytes, a struct, a string -- the
// host reads it back and hexdumps/interprets it afterward.
//
// Run() is invoked via CallRemoteFunctionMultiArg (the shellcode-stub path
// in InjectDLL.vb), which gives the host a real return value, GetLastError
// capture, a 30-second timeout, and cancellation support -- all without
// changing this signature. outBuf is passed as the single argument; the
// snippet uses it as both scratch input space and its output.
//
// Because Run() has no way to ask for outBuf's size at runtime, put
//
//     SNIPPET_ASSERT_FITS(Result);
//
// right after your Result struct definition. If sizeof(Result) is ever
// bigger than SNIPPET_OUTBUF_SIZE, that line fails to COMPILE instead of
// letting Run() silently write past the end of outBuf into whatever else is
// sitting in the target process's heap. SnippetTemplateBuilder.vb already
// emits this automatically for every generated template.
//
// #include whatever real Windows/NT headers you need below this line --
// the host points the compiler's include path at the same SDK + phnt
// directories SymbolResolver.vb already uses to resolve symbols, so
// anything resolvable there compiles here too.
//
// Compiled by MSVC (cl.exe), located via MsvcLocator.vb / vswhere.exe.
// Written as plain C so it also compiles as C++ unchanged if you rename
// the file to .cpp and want C++ features.

#pragma once

// wchar_t is a built-in keyword in C++, but only a typedef in C — pulled in
// via <wchar.h>/<stddef.h>.  IndirectSyscallInit below uses wchar_t and L"..."
// literals inline, and this header is included before any Windows/phnt header
// that would transitively define wchar_t. SnippetCallForm always writes the
// snippet to a .c file (even when the source was named .cpp), so we need this
// unconditionally rather than gating on __cplusplus.
#include <wchar.h>

#define SNIPPET_OUTBUF_SIZE 65536

#ifdef __cplusplus
  #define SNIPPET_EXPORT extern "C" __declspec(dllexport)
#else
  #define SNIPPET_EXPORT __declspec(dllexport)
#endif

// Classic "negative array size" compile-time assert -- works in any C
// compiler, including TinyCC, with no C11/_Static_assert dependency.
// SnippetTemplateBuilder.vb always emits SNIPPET_ASSERT_FITS(Result) right
// after the generated Result struct; add it yourself too if you hand-edit
// the struct afterward and make it bigger.
#define SNIPPET_ASSERT_FITS(ResultType) \
    typedef char SnippetResultSizeCheck[(sizeof(ResultType) <= SNIPPET_OUTBUF_SIZE) ? 1 : -1]

// ── Direct syscall dispatch ────────────────────────────────────────────────
//
// Bypasses any user-mode inline hook installed on ntdll's Nt* stub by issuing
// the syscall from inside the snippet's own image.  The kernel dispatches
// based on eax (SSN); ntdll's user-mode stub is never entered.
//
// Usage — works in both .c and .cpp snippets:
//
//     #include "ssn_ntdll.h"                        // per-run header from the syscall viewer
//     NTSTATUS s = DirectSyscall(NtClose_SSN, hHandle);
//     NTSTATUS s = DirectSyscall(NtOpenProcess_SSN, &hProc, PROCESS_ALL_ACCESS, &oa, &cid);
//
// Args are laid out by the compiler exactly as if you'd called the real Nt*
// function, so pointer-to-struct, pointer-to-buffer, and OBJECT_ATTRIBUTES
// all just work — MSVC handles the ABI, we just replace the last hop.
//
// LIMITATIONS:
//   * On x86/WoW64 the SYSCALL never actually lives in this DLL — the
//     dispatcher calls through TEB.WOW64_TIB[0xC0] into wow64cpu.dll's
//     transition thunk, which does the mode switch and the SYSCALL itself.
//     Bypasses IAT hooks + SysWOW64\ntdll.dll Nt* stub hooks, but not
//     hooks inside wow64cpu.dll.  (The old raw-retf Heaven's Gate path
//     is retired — Windows 11 24H2 fast-fails threads that cross modes
//     outside Wow64Transition, so that trick's dead as of 2024+.)
//   * Single-threaded.  __direct_syscall_ssn is a plain global, not TLS;
//     concurrent DirectSyscall() from multiple threads inside one snippet
//     will race.  Snippets today run in a single injected thread so this is
//     safe; grow to TLS if you spawn worker threads.
//   * Does NOT defeat kernel telemetry (ETW-Ti, process/thread notify
//     routines, callback objects), or EDRs that fingerprint the RIP at
//     SYSCALL time — the "syscall" instruction here lives in your DLL, not
//     ntdll, so origin-check EDRs will still see the anomaly.  For that you
//     want *indirect* syscall (jump to a stolen syscall;ret gadget inside
//     ntdll's .text), a future addition.
//
// C-vs-C++ note: the dispatch symbol is declared unprototyped in C (K&R-style
// "long f();" which MSVC treats as "any arg list, no type check") and variadic
// in C++ (bare "(...)" requires a named leading parameter under C89/C99/C11
// but is legal C++).  Both forms resolve to the same __direct_syscall_dispatch
// entry.  On x64 the dispatch is direct_syscall.obj (issues the SYSCALL
// opcode itself); on x86/WoW64 it's direct_syscall_x86.obj (routes through
// wow64cpu.dll's transition thunk via TEB.WOW64_TIB[0xC0], so 24H2's kernel
// hardening — which now kills the retired Heaven's Gate path — accepts it).
// __cdecl is the declared calling convention on BOTH bitnesses; on x64 the
// Windows calling convention is single, on x86 __cdecl matches the /Gd
// snippet-compiler default and keeps arg-cleanup the caller's problem.
#ifdef __cplusplus
extern "C" {
    extern unsigned long __direct_syscall_ssn;
    extern long __cdecl __direct_syscall_dispatch(...);
    extern unsigned long __indirect_syscall_ssn;
    extern void*         __indirect_syscall_gadget;
    extern long __cdecl __indirect_syscall_dispatch(...);
}
#else
    extern unsigned long __direct_syscall_ssn;
    extern long __cdecl __direct_syscall_dispatch();
    extern unsigned long __indirect_syscall_ssn;
    extern void*         __indirect_syscall_gadget;
    extern long __cdecl __indirect_syscall_dispatch();
#endif

#define DirectSyscall(ssn, ...) \
    (__direct_syscall_ssn = (unsigned long)(ssn), __direct_syscall_dispatch(__VA_ARGS__))

// ── Indirect syscall dispatch ──────────────────────────────────────────────
//
// Same SSN/args ergonomics as DirectSyscall(), but the actual syscall
// invocation runs from outside our DLL:
//
//   * On x64, the SYSCALL instruction lives inside ntdll.dll's own .text —
//     our DLL contains zero 0F 05 opcodes, defeating load-time EDR scanners
//     that fingerprint SYSCALL bytes outside ntdll.  IndirectSyscallInit
//     resolves the "syscall; ret" gadget's runtime VA by walking the PEB
//     Ldr and adding NTDLL_SYSCALL_GADGET_RVA (per-build value emitted by
//     the Syscall Viewer).
//   * On x86 (WoW64), the SYSCALL opcode already runs inside wow64cpu.dll's
//     transition thunk regardless of who initiated it — a snippet DLL can't
//     contain user-mode SYSCALL bytes here.  IndirectSyscallInit still
//     matters: it snapshots the transition thunk's address from TEB and
//     stashes it in __indirect_syscall_gadget, so the x86 dispatcher can
//     "call [gadget]" instead of the fingerprintable "call fs:[0xC0]".
//     `gadgetRva` is ignored on x86 (the TEB slot is authoritative).
//
// Typical use:
//     #include "SnippetContract.h"
//     #include "ssn_ntdll.h"                  // NtOpenProcess_SSN, etc.
//                                             //   (regenerate with the
//                                             //   correct ntdll (x64 or x86)
//                                             //   for the target bitness)
//
//     SNIPPET_EXPORT void Run(void* outBuf) {
//         IndirectSyscallInit(NTDLL_SYSCALL_GADGET_RVA);   // no-op-shaped on x86
//         NTSTATUS s = IndirectSyscall(NtClose_SSN, hHandle);
//         *(NTSTATUS*)outBuf = s;
//     }
//
// LIMITATIONS (in addition to DirectSyscall's):
//   * The RVA is per Windows build (x64 only).  Regenerate ssn_ntdll.h
//     from the target machine's ntdll before shipping a snippet with a
//     baked-in RVA.
//   * Doesn't defeat EDRs that hook SSDT entries directly, or ETW-Ti —
//     those see the syscall at the kernel boundary regardless of who
//     emitted the opcode.  Only defeats user-mode inline hooks +
//     DLL-scan detection.

#define IndirectSyscall(ssn, ...) \
    (__indirect_syscall_ssn = (unsigned long)(ssn), __indirect_syscall_dispatch(__VA_ARGS__))

#ifdef _M_X64
// __readgsqword is an MSVC intrinsic; declared here explicitly so this header
// stands alone without needing <intrin.h> (which some phnt configurations
// interact with poorly).  The intrinsic is x64-only.
unsigned __int64 __readgsqword(unsigned long Offset);
#pragma intrinsic(__readgsqword)

// Resolves ntdll's loaded base by walking the PEB → LDR_DATA (no LoadLibrary,
// no GetModuleHandle — either could go through a hooked import if the target
// is heavily instrumented) and stores base + gadgetRva in the dispatcher's
// gadget slot.  Idempotent; call again if you need to switch modules.
static __inline void IndirectSyscallInit(unsigned long gadgetRva) {
    // PEB @ GS:[0x60] on x64.  PEB->Ldr @ +0x18.
    // Ldr->InLoadOrderModuleList is the FIRST field, at +0x10.
    // The head's Flink is the FIRST loaded module (usually the .exe).
    // ntdll.dll is typically the 2nd or 3rd — walk until we find a module
    // whose BaseDllName ends with "ntdll.dll" (case-insensitive).
    //
    // LDR_DATA_TABLE_ENTRY layout on x64:
    //   +0x00 InLoadOrderLinks (LIST_ENTRY: Flink, Blink)
    //   +0x30 DllBase (void*)
    //   +0x58 BaseDllName (UNICODE_STRING: Length, MaxLength, Buffer)
    unsigned char* peb = (unsigned char*)__readgsqword(0x60);
    unsigned char* ldr = *(unsigned char**)(peb + 0x18);
    unsigned char* head = ldr + 0x10;                     // &InLoadOrderModuleList
    unsigned char* cur  = *(unsigned char**)head;         // head->Flink

    while (cur != head) {
        void* dllBase = *(void**)(cur + 0x30);
        unsigned short nameLen = *(unsigned short*)(cur + 0x58);
        wchar_t* namePtr = *(wchar_t**)(cur + 0x58 + 8);
        // Compare last 9 wchars against L"ntdll.dll" — 9 * 2 = 18 bytes.
        // We compare in-place without touching the CRT.
        if (nameLen >= 18) {
            wchar_t* tail = namePtr + (nameLen / 2) - 9;
            static const wchar_t needle[9] = { L'n', L't', L'd', L'l', L'l', L'.', L'd', L'l', L'l' };
            int match = 1;
            for (int i = 0; i < 9; ++i) {
                wchar_t a = tail[i], b = needle[i];
                if (a >= L'A' && a <= L'Z') a += 32;
                if (a != b) { match = 0; break; }
            }
            if (match) {
                __indirect_syscall_gadget = (void*)((unsigned char*)dllBase + gadgetRva);
                return;
            }
        }
        cur = *(unsigned char**)cur;                      // cur->Flink
    }
    // ntdll not found — leave gadget as NULL.  First IndirectSyscall() will
    // #GP when the dispatcher JMPs to null, which is a clear failure mode.
}
#endif // _M_X64

#ifdef _M_IX86
// __readfsdword is an MSVC intrinsic; declared here so this header stays
// self-contained (no <intrin.h>).  The intrinsic is x86-only.
unsigned long __readfsdword(unsigned long Offset);
#pragma intrinsic(__readfsdword)

// On WoW64, TEB.WOW64_TIB[0xC0] holds a pointer to wow64cpu.dll's
// transition thunk — the target of the "call dword ptr fs:[0C0h]" that
// every SysWOW64\ntdll.dll Nt* stub uses to enter x64 mode.  Snapshotting
// that pointer into __indirect_syscall_gadget lets our indirect dispatcher
// call through a data-driven pointer instead of the fixed FS-relative
// instruction (which some EDRs fingerprint in non-ntdll code).
//
// `gadgetRva` is accepted (so snippets that #include ssn_ntdll.h work
// unchanged on both bitnesses) but ignored — the TEB slot is authoritative
// and there's no per-build RVA to add on WoW64.
static __inline void IndirectSyscallInit(unsigned long gadgetRva) {
    (void)gadgetRva;
    __indirect_syscall_gadget = (void*)__readfsdword(0xC0);
}
#endif // _M_IX86
