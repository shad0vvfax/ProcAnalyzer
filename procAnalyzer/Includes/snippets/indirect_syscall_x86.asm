; indirect_syscall_x86.asm — x86 (WoW64) counterpart to indirect_syscall.asm.
; Assembled with ml.exe (32-bit MASM), NOT ml64.
;
; Same setup as direct_syscall_x86.asm (mov eax,SSN + xor ecx,ecx + lea edx,
; caller-args), but the transition call goes through a *runtime-resolved*
; pointer instead of through the fixed TEB slot at FS:[0xC0].  That extra
; layer of indirection is useful against EDRs that fingerprint the exact
; "call dword ptr fs:[0C0h]" byte pattern in non-ntdll code — using a
; pointer variable instead sidesteps the fingerprint while still landing
; at the same wow64cpu.dll thunk the real ntdll32 stubs jump to.
;
; The pointer variable __indirect_syscall_gadget is set by
; IndirectSyscallInit() at snippet startup — on x86 that's a NOP-shaped
; init that just reads *(void**)fs:[0xC0] and stashes it.
;
; NOTE: on x64 (see indirect_syscall.asm) the "indirect" variant means
; something stronger — the SYSCALL opcode is issued from ntdll's own
; .text so our DLL contains ZERO 0F 05 bytes.  That evasion doesn't
; apply on WoW64 because the SYSCALL never lives in user-mode code we
; author anyway — it always executes inside wow64cpu.dll's transition
; thunk.  The x86 "indirect" variant is therefore a narrower win.
;
; C-side wiring (in SnippetContract.h, x86 branch):
;   extern unsigned long __indirect_syscall_ssn;
;   extern void*         __indirect_syscall_gadget;
;   extern long __cdecl   __indirect_syscall_dispatch();
;   #define IndirectSyscall(ssn, ...) \
;       (__indirect_syscall_ssn = (unsigned long)(ssn), \
;        __indirect_syscall_dispatch(__VA_ARGS__))
;
; Calling convention: __cdecl.  Return value in EAX (NTSTATUS).

.686p
.model flat, C

.DATA
    PUBLIC __indirect_syscall_ssn
__indirect_syscall_ssn     DWORD 0

    PUBLIC __indirect_syscall_gadget
__indirect_syscall_gadget  DWORD 0     ; set by IndirectSyscallInit()

.CODE

; No FS-relative addressing in this dispatcher, but keep the assume
; directive for symmetry with direct_syscall_x86.asm (and in case the
; gadget resolution ever moves inline here).
assume fs:nothing

PUBLIC __indirect_syscall_dispatch
__indirect_syscall_dispatch PROC
    ; See direct_syscall_x86.asm for the ESP-layout rationale — the
    ; transition thunk reads arg pointers off the caller's stack based
    ; on a specific offset from ESP at the moment of the call, so we
    ; must not push anything on our side before the call.  ECX=0 /
    ; EDX=&args mirror what a real ntdll32 Nt* stub does.
    mov  eax, __indirect_syscall_ssn
    xor  ecx, ecx
    lea  edx, [esp + 4]

    ; Call through the resolved wow64cpu.dll transition thunk instead of
    ; the fixed fs:[0xC0] fetch, sidestepping EDR fingerprints on that
    ; exact byte pattern.  If IndirectSyscallInit wasn't called, this
    ; calls NULL and #GPs — a loud, obvious failure mode.
    call dword ptr [__indirect_syscall_gadget]
    ret
__indirect_syscall_dispatch ENDP

END
