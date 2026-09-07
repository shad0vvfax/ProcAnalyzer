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
    PUBLIC __direct_syscall_ssn
__direct_syscall_ssn DWORD 0

.CODE

; ml.exe defaults FS to no assumption; without this directive the raw
; "fs:[0C0h]" operand syntax fails with A2108 ("use of register assumed
; to ERROR").  `assume fs:nothing` explicitly says "trust me, I know
; what I'm doing" and lets the segment override through.
assume fs:nothing

PUBLIC __direct_syscall_dispatch
__direct_syscall_dispatch PROC
    ; MUST match the exact stack layout an ntdll32 Nt* stub presents to
    ; Wow64Transition at the moment of the `call fs:[0xC0]`:
    ;
    ;   [esp+0] = return address into the stub itself
    ;   [esp+4] = caller's first arg
    ;   [esp+8] = caller's second arg
    ;   ...
    ;
    ; Any pre-pushes on our side would shift every arg offset the
    ; transition thunk computes, and the syscall would see garbage for
    ; anything past register-passed slots — STATUS_INVALID_PARAMETER on
    ; the OA/CID pointers, exactly the symptom we hit before this fix.
    ; We don't preserve ebx/esi/edi ourselves because the transition
    ; thunk is called by stdcall-convention ntdll stubs upstream, so it
    ; preserves them on Windows's own dime.
    ;
    ; ECX/EDX are set to what actual ntdll32 stubs pass on this build:
    ;   ECX = 0 (standard Nt* syscall table selector)
    ;   EDX = &caller's first arg (i.e. [esp+4] from OUR PROC entry)
    ;
    ; Returns with EAX = NTSTATUS.
    mov  eax, __direct_syscall_ssn
    xor  ecx, ecx
    lea  edx, [esp + 4]
    call dword ptr fs:[0C0h]
    ret                                 ; __cdecl: caller cleans args
__direct_syscall_dispatch ENDP

END
