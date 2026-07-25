; heavens_gate.asm — Heaven's Gate SSN-dispatch stub for the WoW64 snippet
; pipeline.  Assembled with ml.exe (32-bit MASM), NOT ml64.
;
; From an x86-compiled snippet DLL loaded into a WoW64 target, this
; dispatcher raises a native x64 syscall by far-returning to CS:0x33
; (the 64-bit code segment), issuing SYSCALL against the 64-bit ntdll's
; SSN table, then far-returning to CS:0x23 to end back in x86 mode.
;
; Bypasses every hook in the target's SysWOW64 ntdll / Wow64Transition
; layer because the syscall never enters any of them — the opcode is
; issued from OUR code with the x64 kernel SSN table (which is a
; different index space from the 32-bit one).
;
; Args come in as 32-bit values on the __cdecl stack.  The stub zero-
; extends each into a 64-bit slot per the Windows x64 syscall ABI.
; Under WoW64 every pointer already fits in 32 bits, so zero-extension
; is exact for HANDLEs, PVOIDs, ULONGs — the arg types Nt* signatures
; actually use.  Supports up to 12 args (the widest Nt* signature —
; NtCreateFile) baked directly by the stub; the kernel ignores extra
; slots for syscalls that consume fewer.
;
; Contains the 0F 05 (syscall) opcode + the 6A 33 / CB / CB mode-switch
; triplet — load-time DLL scanners fingerprinting either pattern will
; flag any DLL that keeps this .obj.  The pipeline links this only when
; the snippet actually references __heavens_gate_dispatch, so a snippet
; that doesn't call HeavensGateSyscall gets a clean-scan DLL.

.686p
.model flat, C

.DATA
    PUBLIC __heavens_gate_ssn
__heavens_gate_ssn DWORD 0

.CODE

; long __cdecl __heavens_gate_dispatch(...);
;
; SSN comes from the __heavens_gate_ssn global (set by the C-side macro
; right before this is called).  Args come from the caller's __cdecl
; stack frame — accessed via [rbp+8..+0x34] from x64 mode after RBP is
; zero-extended by the mode switch.
PUBLIC __heavens_gate_dispatch
__heavens_gate_dispatch PROC
    push ebp
    mov  ebp, esp
    push ebx
    push esi
    push edi

    ; Stash SSN in EBX.  EBX is non-volatile in both x86 __cdecl and x64
    ; Windows kernel conventions, so it survives the mode switches and
    ; the SYSCALL round-trip untouched.
    mov  ebx, __heavens_gate_ssn

    ; ── Ascent: retf to CS:0x33 → enter x64 long mode ─────────────
    ; push 0x33; call $+5; add [esp],5; retf
    ;   push 0x33               puts the new CS on the 32-bit stack
    ;   call $+5                puts return EIP on the stack (5 bytes ahead)
    ;   add dword [esp], 5      bumps EIP past the retf opcode
    ;   retf                    pops 4-byte EIP + 4-byte-slot CS → x64
    push 33h                                    ; 6A 33
    DB   0E8h, 0, 0, 0, 0                       ; call $+5
    DB   83h, 04h, 24h, 5                       ; add dword ptr [esp], 5
    DB   0CBh                                   ; retf

    ; ── x64 mode ──────────────────────────────────────────────────
    ; RBP holds the 32-bit frame pointer (zero-extended).
    ; RBX holds the SSN.
    ; Every write to a 32-bit register in x64 mode zero-extends its
    ; upper 32 bits, so a "mov ecx, [rbp+8]" gives us a full 64-bit
    ; RCX with the WoW64 arg value.

    ; Load the four register args
    DB   8Bh, 4Dh, 08h                          ; mov ecx, [rbp+0x08]   arg0
    DB   8Bh, 55h, 0Ch                          ; mov edx, [rbp+0x0C]   arg1
    DB   44h, 8Bh, 45h, 10h                     ; mov r8d, [rbp+0x10]   arg2
    DB   44h, 8Bh, 4Dh, 14h                     ; mov r9d, [rbp+0x14]   arg3

    ; Save the x86 RSP so we can restore it after syscall.  R15 is
    ; preserved by SYSCALL per Windows kernel convention.
    DB   49h, 89h, 0E7h                         ; mov r15, rsp

    ; Align RSP to 16 and allocate scratch:
    ;   0x00..0x20  shadow space (kernel scratch)
    ;   0x28..0x60  stack args 4..11 (8 QWORD slots)
    ;   +8          alignment pad
    DB   48h, 83h, 0E4h, 0F0h                   ; and rsp, -16
    DB   48h, 83h, 0ECh, 70h                    ; sub rsp, 0x70

    ; Marshal stack args (arg4..arg11) into the x64 slots.  Each pair:
    ;   mov eax, [rbp+n]        32-bit read, zero-extends into RAX
    ;   mov [rsp+m], rax        writes the full 8-byte slot
    ; If the caller passed fewer than 12 args, [rbp+n] reads into the
    ; caller's saved regs / locals — kernel ignores the slots for syscalls
    ; that consume fewer arg slots, so this is benign.
    DB   8Bh, 45h, 18h,  48h, 89h, 44h, 24h, 28h ; arg4  → [rsp+0x28]
    DB   8Bh, 45h, 1Ch,  48h, 89h, 44h, 24h, 30h ; arg5  → [rsp+0x30]
    DB   8Bh, 45h, 20h,  48h, 89h, 44h, 24h, 38h ; arg6  → [rsp+0x38]
    DB   8Bh, 45h, 24h,  48h, 89h, 44h, 24h, 40h ; arg7  → [rsp+0x40]
    DB   8Bh, 45h, 28h,  48h, 89h, 44h, 24h, 48h ; arg8  → [rsp+0x48]
    DB   8Bh, 45h, 2Ch,  48h, 89h, 44h, 24h, 50h ; arg9  → [rsp+0x50]
    DB   8Bh, 45h, 30h,  48h, 89h, 44h, 24h, 58h ; arg10 → [rsp+0x58]
    DB   8Bh, 45h, 34h,  48h, 89h, 44h, 24h, 60h ; arg11 → [rsp+0x60]

    ; SYSCALL
    DB   49h, 89h, 0CAh                         ; mov r10, rcx  (kernel arg1)
    DB   89h, 0D8h                              ; mov eax, ebx  (SSN → EAX)
    DB   0Fh, 05h                               ; syscall

    ; NTSTATUS is in EAX (low 32 of RAX).  Stash in EBX so we can
    ; return it in EAX after the descent — nothing else preserves
    ; across the far-return frame construction.
    DB   89h, 0C3h                              ; mov ebx, eax

    ; Restore the x86 RSP that we saved before scratch allocation.
    DB   4Ch, 89h, 0FCh                         ; mov rsp, r15

    ; ── Descent: retf to CS:0x23 → back to x86 compat mode ──────────
    ; Build the far-return frame on the 32-bit stack:
    ;   [rsp+0] = 32-bit target EIP (address of heavens_gate_x86_return)
    ;   [rsp+4] = 32-bit slot with CS=0x23 (low 16 = selector)
    ; The label's runtime VA is a 32-bit value — every WoW64 DLL loads
    ; below 4 GB — so imm32 with a linker relocation is exact.
    DB   48h, 83h, 0ECh, 8                      ; sub rsp, 8
    DB   0B8h                                   ; mov eax, imm32
    DD   OFFSET heavens_gate_x86_return         ;   (base relocation applied by loader)
    DB   89h, 04h, 24h                          ; mov [rsp], eax
    DB   0C7h, 44h, 24h, 04h, 23h, 00h, 00h, 00h ; mov dword ptr [rsp+4], 0x23
    DB   0CBh                                   ; retf → CS:0x23

    ; ── x86 mode ─────────────────────────────────────────────────────
heavens_gate_x86_return:
    mov  eax, ebx                               ; return NTSTATUS
    pop  edi
    pop  esi
    pop  ebx
    pop  ebp
    ret                                         ; __cdecl: caller cleans args
__heavens_gate_dispatch ENDP

END
