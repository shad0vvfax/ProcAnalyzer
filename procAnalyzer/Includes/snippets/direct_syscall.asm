; direct_syscall.asm — direct SSN-dispatch stub for the snippet pipeline.
;
; Contains the 0F 05 (syscall) opcode; load-time DLL scanners that flag raw
; syscall instructions outside ntdll will flag any DLL that keeps this .obj.
; Bundled with indirect_syscall.asm into syscall_dispatchers.lib — the linker
; only pulls this .obj in when the snippet actually references
; __direct_syscall_dispatch, so a snippet that uses only IndirectSyscall gets
; a clean-scan DLL.

.DATA
    PUBLIC __direct_syscall_ssn
    __direct_syscall_ssn DWORD 0

.CODE
    PUBLIC __direct_syscall_dispatch
__direct_syscall_dispatch PROC
    mov     eax, DWORD PTR [__direct_syscall_ssn]
    mov     r10, rcx
    syscall
    ret
__direct_syscall_dispatch ENDP

END
