; messagebox.asm
; Windows x64 shellcode — pops a MessageBoxA dialog in the target process.
; Visible outcome: a modal message box titled "ProcAnalyzer" saying
; "Hello from injected shellcode!".  Blocks the target thread until the
; user clicks OK.
;
; Assemble via ProcAnalyzer's Load File dialog, or manually:
;   nasm -f bin messagebox.asm -o messagebox.bin
;
; Technique
;   1. PEB walk → kernel32 base.
;   2. Resolve LoadLibraryA from kernel32 by name.
;   3. LoadLibraryA("user32.dll")            → user32 base.
;   4. Resolve MessageBoxA from user32 by name.
;   5. MessageBoxA(NULL, text, caption, MB_OK).
;
; Caveat: services running under session 0 (LocalSystem, etc.) have no
; interactive desktop, so the dialog is invisible and the target thread
; hangs forever waiting for input.  Inject only into interactive-session
; processes (Notepad, Explorer, calc, your own test app).

BITS 64

start:
    sub  rsp, 0x28              ; shadow + alignment

    call find_kernel32          ; rbx = kernel32 base

    lea  rsi, [rel s_LoadLibA]
    call find_export_by_name    ; rax = LoadLibraryA
    mov  r14, rax               ; stash LoadLibraryA in r14 (nonvolatile)

    ; LoadLibraryA("user32.dll") — brings user32 into the target's address
    ; space if it isn't already loaded, and returns its base either way.
    lea  rcx, [rel s_user32]
    call r14
    mov  rbx, rax               ; rbx = user32 base

    lea  rsi, [rel s_MsgBoxA]
    call find_export_by_name    ; rax = MessageBoxA

    ; MessageBoxA(NULL, text, caption, MB_OK)
    xor  rcx, rcx               ; hWnd = NULL
    lea  rdx, [rel s_text]
    lea  r8,  [rel s_caption]
    xor  r9,  r9                ; uType = MB_OK (0)
    call rax

    add  rsp, 0x28
    xor  eax, eax
    ret

; ---- helpers -------------------------------------------------------------
find_kernel32:
    mov  rbx, [gs:0x60]
    mov  rbx, [rbx+0x18]
    mov  rbx, [rbx+0x20]
    mov  rbx, [rbx]
    mov  rbx, [rbx]
    mov  rbx, [rbx+0x20]
    ret

find_export_by_name:
    mov  r10, rsi
    mov  eax, [rbx+0x3C]
    lea  rax, [rbx+rax]
    mov  eax, [rax+0x88]
    lea  r11, [rbx+rax]
    mov  ecx, [r11+0x18]
.next_name:
    test ecx, ecx
    jz   .not_found
    dec  ecx
    mov  eax, [r11+0x20]
    lea  rax, [rbx+rax]
    mov  eax, [rax+rcx*4]
    lea  rdi, [rbx+rax]
    mov  rsi, r10
.strcmp:
    mov  al, [rsi]
    cmp  al, [rdi]
    jne  .next_name
    test al, al
    jz   .match
    inc  rsi
    inc  rdi
    jmp  .strcmp
.match:
    mov  eax, [r11+0x24]
    lea  rax, [rbx+rax]
    movzx eax, word [rax+rcx*2]
    mov  ecx, eax
    mov  eax, [r11+0x1C]
    lea  rax, [rbx+rax]
    mov  eax, [rax+rcx*4]
    lea  rax, [rbx+rax]
    ret
.not_found:
    xor  eax, eax
    ret

; ---- strings -------------------------------------------------------------
s_LoadLibA: db 'LoadLibraryA', 0
s_user32:   db 'user32.dll', 0
s_MsgBoxA:  db 'MessageBoxA', 0
s_text:     db 'Hello from injected shellcode!', 0
s_caption:  db 'ProcAnalyzer', 0
