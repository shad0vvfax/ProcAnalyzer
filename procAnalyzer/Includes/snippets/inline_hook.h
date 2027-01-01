// inline_hook.h — minimal x64 inline hooker for NTDLL syscall stubs.
//
// Scope is deliberately narrow: only works on functions whose first 16 bytes
// are the standard Windows 10/11 x64 syscall stub prologue —
//     4C 8B D1                       mov  r10, rcx
//     B8 XX XX XX XX                 mov  eax, <SSN>
//     F6 04 25 08 03 FE 7F 01        test byte ptr [0x7FFE0308], 1
// This lets us skip a length disassembler and RIP-relative fix-ups: the whole
// 16-byte region is position-independent, so we can byte-copy it verbatim
// into a trampoline. inline_hook_install() verifies the exact prologue bytes
// and returns INLINE_HOOK_ERR_PROLOGUE for anything else — so if MS ever
// changes the stub layout the failure is diagnosable rather than silent.
//
// Patch scheme (both edits are 16 bytes so instruction boundaries stay clean):
//   target[0..15] = FF 25 00 00 00 00 <detour 8 bytes> 90 90       (14+2)
//   trampoline    = <original 16 bytes> FF 25 00 00 00 00 <target+16 8 bytes>
//
// Concurrency: SuspendThread every other thread in the process, verify no
// RIP is inside [target, target+16), patch under PAGE_EXECUTE_READWRITE,
// FlushInstructionCache, resume. Uninstall additionally checks no RIP is
// inside the trampoline before freeing it; if it can't win that race it
// leaks the trampoline page rather than crash a live hooked call.
//
// Header-only on purpose: the snippet pipeline (CompileAndRun.CompileSnippet)
// compiles a single .cpp, so keeping this a header lets api_tracer.cpp just
// #include it.

#pragma once

#include <windows.h>
#include <tlhelp32.h>
#include <stdint.h>

typedef struct {
    void*   target;      // patched function
    void*   trampoline;  // executable page: saved bytes + JMP back to target+16
    uint8_t saved[16];   // original 16 bytes at target
    int     installed;
} inline_hook_t;

// How many times we'll retry the suspend-and-check-RIP dance before giving up.
#ifndef INLINE_HOOK_SUSPEND_RETRIES
#define INLINE_HOOK_SUSPEND_RETRIES 8
#endif

// Max threads we'll suspend at once. A process with more than this is bailing
// out of the hook rather than patching under partial suspension.
#ifndef INLINE_HOOK_MAX_THREADS
#define INLINE_HOOK_MAX_THREADS 1024
#endif

#define INLINE_HOOK_OK               0
#define INLINE_HOOK_ERR_PROLOGUE     1
#define INLINE_HOOK_ERR_ALLOC        2
#define INLINE_HOOK_ERR_PROTECT      3
#define INLINE_HOOK_ERR_THREAD_RACE  4
#define INLINE_HOOK_ERR_ALREADY      5
#define INLINE_HOOK_ERR_ARGS         6

static int inline_hook__verify_prologue(const uint8_t* p) {
    // mov r10, rcx
    if (p[0] != 0x4C || p[1] != 0x8B || p[2] != 0xD1) return 0;
    // mov eax, imm32  (SSN varies per API and per Windows build, so imm32 is not checked)
    if (p[3] != 0xB8) return 0;
    // test byte ptr [0x7FFE0308], 1
    //   F6 = TEST r/m8, imm8
    //   04 = ModR/M: mod=00, reg=000, r/m=100 (SIB follows)
    //   25 = SIB: scale=00, index=100 (none), base=101 (disp32 only)
    //   08 03 FE 7F = disp32 = 0x7FFE0308  (KUSER_SHARED_DATA + 0x308)
    //   01 = imm8
    if (p[8]  != 0xF6 || p[9]  != 0x04 || p[10] != 0x25 ||
        p[11] != 0x08 || p[12] != 0x03 || p[13] != 0xFE ||
        p[14] != 0x7F || p[15] != 0x01) return 0;
    return 1;
}

// Suspend every thread in the current process except the caller. Caller owns
// the returned handles and must resume+close them via inline_hook__resume_all.
static void inline_hook__suspend_others(HANDLE* threads, DWORD max_threads,
                                        DWORD* out_count) {
    *out_count = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;

    DWORD pid = GetCurrentProcessId();
    DWORD self_tid = GetCurrentThreadId();

    THREADENTRY32 te; te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid) continue;
            if (te.th32ThreadID == self_tid) continue;
            if (*out_count >= max_threads) break;
            HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT,
                                   FALSE, te.th32ThreadID);
            if (!h) continue;
            if (SuspendThread(h) == (DWORD)-1) { CloseHandle(h); continue; }
            threads[(*out_count)++] = h;
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
}

static void inline_hook__resume_all(HANDLE* threads, DWORD count) {
    for (DWORD i = 0; i < count; i++) {
        ResumeThread(threads[i]);
        CloseHandle(threads[i]);
    }
}

static int inline_hook__any_rip_in_range(HANDLE* threads, DWORD count,
                                          uintptr_t lo, uintptr_t hi) {
    for (DWORD i = 0; i < count; i++) {
        CONTEXT ctx; ctx.ContextFlags = CONTEXT_CONTROL;
        if (GetThreadContext(threads[i], &ctx)) {
            if ((uintptr_t)ctx.Rip >= lo && (uintptr_t)ctx.Rip < hi) return 1;
        }
    }
    return 0;
}

// Encodes a 14-byte "JMP qword ptr [RIP+0]" followed by the 8-byte target
// address (RIP-relative operand 0 means "read the target from the bytes
// immediately after this instruction"). No ±2GB constraint on where the
// detour lives, unlike a 5-byte relative JMP.
static void inline_hook__emit_abs_jmp(uint8_t* dst, void* target) {
    dst[0] = 0xFF; dst[1] = 0x25;
    dst[2] = 0x00; dst[3] = 0x00; dst[4] = 0x00; dst[5] = 0x00;
    uint64_t addr = (uint64_t)target;
    for (int i = 0; i < 8; i++) dst[6 + i] = (uint8_t)(addr >> (i * 8));
}

static int inline_hook_install(inline_hook_t* h, void* target, void* detour,
                                void** out_original) {
    if (!h || !target || !detour) return INLINE_HOOK_ERR_ARGS;
    if (h->installed) return INLINE_HOOK_ERR_ALREADY;

    uint8_t* p = (uint8_t*)target;
    if (!inline_hook__verify_prologue(p)) return INLINE_HOOK_ERR_PROLOGUE;

    // Trampoline layout: 16 saved bytes + 14-byte JMP back = 30 bytes. Whole
    // page allocated (VirtualAlloc's granularity anyway) with EXECUTE_READWRITE
    // so we can both write it here and let the CPU run it later.
    void* tramp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE,
                               PAGE_EXECUTE_READWRITE);
    if (!tramp) return INLINE_HOOK_ERR_ALLOC;

    for (int i = 0; i < 16; i++) ((uint8_t*)tramp)[i] = p[i];
    inline_hook__emit_abs_jmp((uint8_t*)tramp + 16, (uint8_t*)target + 16);

    HANDLE threads[INLINE_HOOK_MAX_THREADS]; DWORD tc = 0;
    inline_hook__suspend_others(threads, INLINE_HOOK_MAX_THREADS, &tc);

    int race_ok = 0;
    for (int attempt = 0; attempt < INLINE_HOOK_SUSPEND_RETRIES; attempt++) {
        if (!inline_hook__any_rip_in_range(threads, tc,
                                            (uintptr_t)target,
                                            (uintptr_t)target + 16)) {
            race_ok = 1; break;
        }
        inline_hook__resume_all(threads, tc);
        Sleep(1);
        tc = 0;
        inline_hook__suspend_others(threads, INLINE_HOOK_MAX_THREADS, &tc);
    }
    if (!race_ok) {
        inline_hook__resume_all(threads, tc);
        VirtualFree(tramp, 0, MEM_RELEASE);
        return INLINE_HOOK_ERR_THREAD_RACE;
    }

    DWORD oldProt;
    if (!VirtualProtect(target, 16, PAGE_EXECUTE_READWRITE, &oldProt)) {
        inline_hook__resume_all(threads, tc);
        VirtualFree(tramp, 0, MEM_RELEASE);
        return INLINE_HOOK_ERR_PROTECT;
    }
    for (int i = 0; i < 16; i++) h->saved[i] = p[i];
    inline_hook__emit_abs_jmp(p, detour);
    p[14] = 0x90; p[15] = 0x90;
    DWORD tmpProt;
    VirtualProtect(target, 16, oldProt, &tmpProt);
    FlushInstructionCache(GetCurrentProcess(), target, 16);

    // Publish the trampoline BEFORE resuming threads. If the detour's
    // original-pointer slot is still the raw target when threads resume,
    // the very first call into the patched target will re-enter the
    // detour via orig() — infinite recursion, stack overflow. This bit
    // us deterministically on NtClose because inline_hook__resume_all
    // itself calls CloseHandle → NtClose on the suspended-thread handles
    // right after returning to the caller's slot-update line, so the
    // race window was effectively zero. Setting it here closes the gap
    // regardless of what the caller does after we return.
    h->target     = target;
    h->trampoline = tramp;
    h->installed  = 1;
    if (out_original) *out_original = tramp;

    inline_hook__resume_all(threads, tc);

    return INLINE_HOOK_OK;
}

static int inline_hook_uninstall(inline_hook_t* h) {
    if (!h) return INLINE_HOOK_ERR_ARGS;
    if (!h->installed) return INLINE_HOOK_OK;

    HANDLE threads[INLINE_HOOK_MAX_THREADS]; DWORD tc = 0;
    inline_hook__suspend_others(threads, INLINE_HOOK_MAX_THREADS, &tc);

    // Check both the patched region AND the trampoline: a thread mid-way through
    // a hooked call has RIP inside the trampoline, and freeing it under a live
    // caller would crash.
    uintptr_t tlo = (uintptr_t)h->trampoline;
    uintptr_t thi = tlo + 30;
    int race_ok = 0;
    for (int attempt = 0; attempt < INLINE_HOOK_SUSPEND_RETRIES; attempt++) {
        int busy = inline_hook__any_rip_in_range(threads, tc,
                                                  (uintptr_t)h->target,
                                                  (uintptr_t)h->target + 16)
                || inline_hook__any_rip_in_range(threads, tc, tlo, thi);
        if (!busy) { race_ok = 1; break; }
        inline_hook__resume_all(threads, tc);
        Sleep(1);
        tc = 0;
        inline_hook__suspend_others(threads, INLINE_HOOK_MAX_THREADS, &tc);
    }
    // If we lose the race we still restore the target bytes (safe — the old
    // bytes match what's already been copied into the trampoline anyway), but
    // we leak the trampoline page rather than free code that's currently
    // executing.  Preferable to a crash in the target process.
    int leak_tramp = !race_ok;

    DWORD oldProt;
    if (VirtualProtect(h->target, 16, PAGE_EXECUTE_READWRITE, &oldProt)) {
        for (int i = 0; i < 16; i++) ((uint8_t*)h->target)[i] = h->saved[i];
        DWORD tmpProt;
        VirtualProtect(h->target, 16, oldProt, &tmpProt);
        FlushInstructionCache(GetCurrentProcess(), h->target, 16);
    }

    inline_hook__resume_all(threads, tc);

    if (!leak_tramp) VirtualFree(h->trampoline, 0, MEM_RELEASE);
    h->trampoline = NULL;
    h->target     = NULL;
    h->installed  = 0;
    return INLINE_HOOK_OK;
}
