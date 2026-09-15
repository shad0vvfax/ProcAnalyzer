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
;   2. Resolve LoadLibraryA from kernel32 by name (forwarder-aware).
;   3. LoadLibraryA("shell32.dll")           → shell32 base.
;   4. Resolve ShellExecuteA from shell32 by name.
;   5. ShellExecuteA(NULL, "open", url, NULL, NULL, SW_SHOWNORMAL).
;
; ShellExecuteA takes six args, so the stack frame reserves two slots
; beyond the four register-passed ones ([rsp+0x20] and [rsp+0x28]).
;
; Forwarder handling: see the header of messagebox.asm for the full
; story.  kernel32!LoadLibraryA on Win10/11 is a forwarder to KERNELBASE;
; find_export_by_name here detects that and chases it via
; find_module_by_name.  ShellExecuteA is real code in shell32.dll so the
; second lookup falls through the plain-export path.  API-Set forwarders
; (module names beginning "api-ms-win-") are NOT resolved — not an issue
; for LoadLibraryA / ShellExecuteA on Win10/11.

BITS 64

start:
    sub  rsp, 0x38              ; 0x20 shadow + 0x10 stack args + 8 align

    ; Look up shell32.dll directly in the target's already-loaded modules.
    ; Bypasses LoadLibraryA which is silently rejected on packaged /
    ; AppContainer targets when called from an RWX-hosted APC.  If the
    ; target hasn't loaded shell32 (e.g. a headless service), we bail
    ; cleanly at the null check below — no way to force-load it without
    ; the loader.
    lea  rsi, [rel s_shell32_name]
    mov  edi, 7                 ; strlen("shell32")
    call find_module_by_name
    test rax, rax
    jz   .exit
    mov  rbx, rax               ; rbx = shell32 base

    lea  rsi, [rel s_ShellExec]
    call find_export_by_name    ; rax = ShellExecuteA (forwarder-chased if needed)
    test rax, rax
    jz   .exit

    ; ShellExecuteA(NULL, "open", url, NULL, NULL, SW_SHOWNORMAL)
    xor  rcx, rcx               ; hwnd = NULL
    lea  rdx, [rel s_verb]      ; lpOperation = "open"
    lea  r8,  [rel s_url]       ; lpFile = URL
    xor  r9,  r9                ; lpParameters = NULL

    xor  r10, r10
    mov  [rsp+0x20], r10        ; lpDirectory = NULL
    mov  qword [rsp+0x28], 1    ; nShowCmd = SW_SHOWNORMAL

    call rax

.exit:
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
    mov  r8d, [rax+0x88]        ; export dir RVA
    mov  r9d, [rax+0x8C]        ; export dir size (bytes)
    add  r9d, r8d               ; end RVA (exclusive)
    lea  r11, [rbx+r8]          ; export dir VA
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
    mov  eax, [rax+rcx*4]       ; eax = function RVA
    ; Forwarder detection
    cmp  eax, r8d
    jb   .plain_export
    cmp  eax, r9d
    jae  .plain_export
    lea  r10, [rbx+rax]         ; forwarder string
    mov  rdi, r10
.find_dot:
    mov  al, [rdi]
    cmp  al, '.'
    je   .got_dot
    test al, al
    jz   .not_found
    inc  rdi
    jmp  .find_dot
.got_dot:
    lea  rsi, [rdi+1]           ; target function name
    sub  rdi, r10               ; module name length
    push rsi
    mov  rsi, r10
    call find_module_by_name
    pop  rsi
    test rax, rax
    jz   .not_found
    mov  rbx, rax
    jmp  find_export_by_name    ; tail-recurse
.plain_export:
    lea  rax, [rbx+rax]
    ret
.not_found:
    xor  eax, eax
    ret

find_module_by_name:
    mov  rax, [gs:0x60]
    mov  rax, [rax+0x18]
    lea  r8, [rax+0x20]
    mov  rax, [r8]
.ml_loop:
    cmp  rax, r8
    je   .ml_nf
    movzx rcx, word [rax+0x48]
    shr  rcx, 1
    sub  rcx, 4
    js   .ml_next
    cmp  rcx, rdi
    jne  .ml_next
    mov  r9, [rax+0x50]
    xor  r10, r10
.ml_cmp:
    cmp  r10, rdi
    je   .ml_match
    mov  cl, [rsi+r10]
    or   cl, 0x20
    mov  r11b, [r9+r10*2]
    or   r11b, 0x20
    cmp  cl, r11b
    jne  .ml_next
    inc  r10
    jmp  .ml_cmp
.ml_match:
    mov  rax, [rax+0x20]
    ret
.ml_next:
    mov  rax, [rax]
    jmp  .ml_loop
.ml_nf:
    xor  rax, rax
    ret

; ---- strings -------------------------------------------------------------
; s_shell32_name is NOT null-terminated — find_module_by_name uses an
; explicit length so we save a byte.
s_shell32_name: db 'shell32'
s_ShellExec:    db 'ShellExecuteA', 0
s_verb:         db 'open', 0
s_url:          db 'https://www.example.com', 0
