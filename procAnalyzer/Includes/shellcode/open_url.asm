; open_url.asm
; Windows x64 shellcode — opens a URL in the target user's default browser.
; Visible outcome: a new browser tab/window navigates to
; https://www.example.com in whatever the current user's default browser
; is (Edge, Chrome, Firefox, etc.).
;
; Assemble via ProcAnalyzer's Load File dialog, or manually:
;   nasm -f bin open_url.asm -o open_url.bin
;
; Technique
;   1. PEB walk → kernel32 base.
;   2. Resolve LoadLibraryA from kernel32 by name.
;   3. LoadLibraryA("shell32.dll")           → shell32 base.
;   4. Resolve ShellExecuteA from shell32 by name.
;   5. ShellExecuteA(NULL, "open", url, NULL, NULL, SW_SHOWNORMAL).
;
; ShellExecuteA takes six args, so the stack frame reserves two slots
; beyond the four register-passed ones ([rsp+0x20] and [rsp+0x28]).

BITS 64

start:
    sub  rsp, 0x38              ; 0x20 shadow + 0x10 stack args + 8 align

    call find_kernel32          ; rbx = kernel32 base

    lea  rsi, [rel s_LoadLibA]
    call find_export_by_name    ; rax = LoadLibraryA
    mov  r14, rax

    lea  rcx, [rel s_shell32]
    call r14                    ; LoadLibraryA("shell32.dll")
    mov  rbx, rax               ; rbx = shell32 base

    lea  rsi, [rel s_ShellExec]
    call find_export_by_name    ; rax = ShellExecuteA

    ; ShellExecuteA(NULL, "open", url, NULL, NULL, SW_SHOWNORMAL)
    xor  rcx, rcx               ; hwnd = NULL
    lea  rdx, [rel s_verb]      ; lpOperation = "open"
    lea  r8,  [rel s_url]       ; lpFile = URL
    xor  r9,  r9                ; lpParameters = NULL

    xor  r10, r10
    mov  [rsp+0x20], r10        ; lpDirectory = NULL
    mov  qword [rsp+0x28], 1    ; nShowCmd = SW_SHOWNORMAL

    call rax

    add  rsp, 0x38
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
s_LoadLibA:  db 'LoadLibraryA', 0
s_shell32:   db 'shell32.dll', 0
s_ShellExec: db 'ShellExecuteA', 0
s_verb:      db 'open', 0
s_url:       db 'https://www.example.com', 0
