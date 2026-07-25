; write_linux64.asm
BITS 64

_start:
    jmp     short call_msg

back:
    pop     rsi                 ; CALL pushed return addr = address of msg
    xor     rdi, rdi
    mov     dil, 1              ; fd = stdout
    xor     rdx, rdx
    mov     dl, msg_len
    xor     rax, rax
    mov     al, 1               ; sys_write
    syscall

    xor     rdi, rdi
    mov     al, 60              ; sys_exit
    syscall

call_msg:
    call    back
msg:    db 'Hello, shellcode!', 0x0a
msg_len equ $ - msg