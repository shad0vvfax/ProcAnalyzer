; direct_syscall_x86.asm — x86 (WoW64) counterpart to direct_syscall.asm.
; Assembled with ml.exe (32-bit MASM), NOT ml64.
;
; Invokes an Nt* syscall from an x86 snippet DLL loaded into a WoW64 target
; WITHOUT going through the caller's IAT or the SysWOW64\ntdll.dll Nt* stub
; that the caller would normally reach.  The transition to x64 mode + the
; SYSCALL opcode itself happen inside wow64cpu.dll (the sanctioned WoW64
; transition thunk pointed at by TEB.WOW64_TIB[0xC0]), so the kernel accepts
; this path — unlike the retired Heaven's Gate approach, which crossed
; modes with a raw retf and is fast-failed by Windows 11 24H2.
;
; What this bypasses:
;   * IAT hooks on the caller's imports of Nt* / Zw* functions
;   * Inline hooks on SysWOW64\ntdll.dll's Nt* stubs (we never enter them —
;     our own dispatcher builds the WoW64 syscall convention directly)
;
; What it does NOT bypass:
;   * Hooks inside wow64cpu.dll's transition thunk (uncommon but possible)
;   * Kernel-side ETW-Ti / process-notify / callback-object telemetry
;
; SSN space is the 32-bit ntdll's (SysWOW64\ntdll.dll's), NOT the native
; 64-bit ntdll's — regenerate ssn_ntdll.h with the Syscall Viewer's
; "ntdll.dll (x86)" module selection before shipping a snippet that
; hardcodes SSN values.
;
; C-side wiring (in SnippetContract.h, x86 branch):
;   extern unsigned long __direct_syscall_ssn;
;   extern long __cdecl   __direct_syscall_dispatch();
;   #define DirectSyscall(ssn, ...) \
;       (__direct_syscall_ssn = (unsigned long)(ssn), \
;        __direct_syscall_dispatch(__VA_ARGS__))
;
; Calling convention: __cdecl.  Caller pushes args right-to-left, cleans
; its own stack after our ret.  We forward the args to Wow64Transition by
; setting EDX to the address of the first arg (esp+4 at entry, before we
; push anything).  EAX carries the SSN; the transition preserves EAX
; through the mode switch so it arrives at the 64-bit kernel's syscall
; handler as the service number.  Return value in EAX (NTSTATUS).

.686p
.model flat, C

.DATA
    PUBLIC ___direct_syscall_ssn
___direct_syscall_ssn DWORD 0

.CODE

PUBLIC ___direct_syscall_dispatch
___direct_syscall_dispatch PROC
    ; Preserve the caller's ebx/esi/edi (non-volatile per __cdecl).
    ; Wow64Transition is documented to save its own non-volatiles, but
    ; some Windows builds have been observed to briefly touch EBX inside
    ; the transition thunk — cheap insurance against that.
    push ebx
    push esi
    push edi

    ; Load the WoW64 syscall convention:
    ;   EAX = SSN
    ;   ECX = syscall table selector (0 = ntdll SSN table)
    ;   EDX = ptr to the caller's first arg on the stack
    ;
    ; The +16 offset on the LEA compensates for our own three pushes plus
    ; our return address, so EDX points at the CALLER's first pushed arg.
    mov  eax, ___direct_syscall_ssn
    xor  ecx, ecx
    lea  edx, [esp + 16]

    ; Call the WoW64 transition thunk in wow64cpu.dll.  This performs the
    ; retf-to-CS:0x33, executes SYSCALL against the 64-bit ntdll SSN table,
    ; and retfs back to CS:0x23 — all in vetted MS code, so 24H2 hardening
    ; accepts it.  Returns with EAX = NTSTATUS.
    call dword ptr fs:[0C0h]

    pop  edi
    pop  esi
    pop  ebx
    ret                                 ; __cdecl: caller cleans args
___direct_syscall_dispatch ENDP

END
