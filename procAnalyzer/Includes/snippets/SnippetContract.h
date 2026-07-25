// SnippetContract.h
//
// Every snippet compiled by SnippetCallForm's "write real C/C++" tier must
// #include this header and implement exactly one of these exported functions:
//
//     SNIPPET_EXPORT void Run(void* outBuf);
//     SNIPPET_EXPORT void RunTargetPtr(void* outBuf, void* targetAddr);
//
// Use Run when the code you want to execute is spelled out in C source —
// SDK/phnt APIs, direct syscalls, arbitrary logic. This is the default; the
// template builder emits it whenever the target export is present in the
// loader's module list (import lib and header both available at compile
// time).
//
// Use RunTargetPtr when the function you want to call has no import lib —
// most importantly, exports of a manually-mapped DLL
// which the loader has no record of. The host resolves the
// export's remote VA (remoteBase + exportRva) and passes it as targetAddr;
// the snippet casts it to a typed function pointer and calls it. Nothing
// about outBuf changes — Result still sits at offset 0 — so read-back is
// identical to the Run() path.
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
//   * x64 only.  For Wow64 (x86) snippets use HeavensGateSyscall() further
//     down — same ergonomics, transitions to x64 mode via retf CS:0x33.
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
// entry in direct_syscall.obj.
#ifdef __cplusplus
extern "C" {
    extern unsigned long __direct_syscall_ssn;
    extern long __direct_syscall_dispatch(...);
    extern unsigned long __indirect_syscall_ssn;
    extern void*         __indirect_syscall_gadget;
    extern long __indirect_syscall_dispatch(...);
}
#else
    extern unsigned long __direct_syscall_ssn;
    extern long __direct_syscall_dispatch();
    extern unsigned long __indirect_syscall_ssn;
    extern void*         __indirect_syscall_gadget;
    extern long __indirect_syscall_dispatch();
#endif

#define DirectSyscall(ssn, ...) \
    (__direct_syscall_ssn = (unsigned long)(ssn), __direct_syscall_dispatch(__VA_ARGS__))

// ── Indirect syscall dispatch ──────────────────────────────────────────────
//
// Same SSN/args ergonomics as DirectSyscall(), but the SYSCALL instruction
// runs from inside ntdll.dll's own .text — the snippet DLL contains zero
// 0F 05 opcodes, defeating load-time EDR scanners that fingerprint syscall
// instructions outside ntdll.  The trick: JMP to a "syscall; ret" gadget
// inside ntdll instead of embedding one in this DLL.
//
// The gadget address is a runtime VA, so the snippet must call
// IndirectSyscallInit() once before the first IndirectSyscall().  Init walks
// the loaded ntdll's base + a compile-time RVA emitted by the syscall viewer
// as NTDLL_SYSCALL_GADGET_RVA.  The RVA is stable per Windows build (every
// Nt* stub has "0F 05 C3" at the same offset within the stub, so any clean
// stub's RVA + that offset gives you a working gadget).
//
// Typical use:
//     #include "SnippetContract.h"
//     #include "ssn_ntdll.h"                  // NtOpenProcess_SSN, etc.
//     #include "ntdll_gadget.h"               // NTDLL_SYSCALL_GADGET_RVA
//
//     SNIPPET_EXPORT void Run(void* outBuf) {
//         IndirectSyscallInit(NTDLL_SYSCALL_GADGET_RVA);
//         NTSTATUS s = IndirectSyscall(NtClose_SSN, hHandle);
//         *(NTSTATUS*)outBuf = s;
//     }
//
// LIMITATIONS (in addition to DirectSyscall's):
//   * The RVA is per Windows build.  Regenerate ntdll_gadget.h from the
//     target machine's ntdll before shipping a snippet with a baked-in RVA.
//   * Doesn't defeat EDRs that hook SSDT entries directly, or ETW-Ti — those
//     see the syscall at the kernel boundary regardless of who emitted the
//     opcode.  Only defeats user-mode inline hooks + DLL-scan detection.

#define IndirectSyscall(ssn, ...) \
    (__indirect_syscall_ssn = (unsigned long)(ssn), __indirect_syscall_dispatch(__VA_ARGS__))

#ifdef _M_X64
// __readgsqword is an MSVC intrinsic; declared here explicitly so this header
// stands alone without needing <intrin.h> (which some phnt configurations
// interact with poorly).  The intrinsic is x64-only, and the walker below
// is written for the x64 PEB layout — both are guarded so this header can
// still be included from a WoW64 (x86) snippet using HeavensGateSyscall.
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

// ── Heaven's Gate syscall dispatch ─────────────────────────────────────────
//
// The WoW64 counterpart to DirectSyscall(): from a 32-bit snippet DLL loaded
// into a WoW64 target, this raises a native x64 syscall by far-returning
// to CS:0x33 (the 64-bit code segment), issuing SYSCALL against the
// 64-bit ntdll's SSN table, then far-returning back to CS:0x23.
//
// Bypasses every hook the target's SysWOW64 ntdll / Wow64Transition
// layer might carry, because the syscall never enters any of them.
// The 64-bit SSN table is also a distinct index space from the 32-bit
// one the target's own code uses — grab SSNs from the Syscall Viewer's
// "ntdll.dll (x64)" selection to feed this macro.
//
// Usage — 32-bit (WoW64) snippets only:
//
//     #include "SnippetContract.h"
//     #include "ssn_ntdll.h"                // per-run x64 SSN header
//     SNIPPET_EXPORT void Run(void* outBuf) {
//         NTSTATUS s = HeavensGateSyscall(NtClose_SSN, hHandle);
//         *(NTSTATUS*)outBuf = s;
//     }
//
// Same C ergonomics as DirectSyscall — pointer-to-struct and OBJECT_ATTRIBUTES
// just work; the stub does the x86-__cdecl → x64-syscall marshaling.  Up to
// 12 args are supported (widest Nt* signature, NtCreateFile); extra slots on
// the stack are read but ignored by the kernel for syscalls that consume
// fewer.
//
// LIMITATIONS (in addition to DirectSyscall's):
//   * x86 only — a native x64 snippet has no gate to cross, use
//     DirectSyscall() there.
//   * Args are 32-bit values zero-extended into 64-bit slots.  Exact for
//     everything a WoW64 process can carry (all pointers live below 4 GB,
//     HANDLEs are 32-bit, ULONGs are 32-bit).
//   * The .obj contains a "syscall" opcode AND a "retf" pair — load-time
//     DLL scanners flagging either pattern will flag any DLL that keeps
//     this .obj.  As with DirectSyscall's .obj, the pipeline only links
//     it when the snippet actually references __heavens_gate_dispatch, so
//     unused = not linked = clean-scan DLL.
#ifdef _M_IX86
    #ifdef __cplusplus
    extern "C" {
        extern unsigned long __heavens_gate_ssn;
        extern long __cdecl __heavens_gate_dispatch(...);
    }
    #else
        extern unsigned long __heavens_gate_ssn;
        extern long __cdecl __heavens_gate_dispatch();
    #endif

    #define HeavensGateSyscall(ssn, ...) \
        (__heavens_gate_ssn = (unsigned long)(ssn), __heavens_gate_dispatch(__VA_ARGS__))
#endif // _M_IX86
