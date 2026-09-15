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
; Forwarder handling: on Win10/11, kernel32!LoadLibraryA is a forwarder to
; KERNELBASE!LoadLibraryA — the AddressOfFunctions entry for LoadLibraryA
; points *into the export directory* at a null-terminated "MODULE.FUNCTION"
; ASCII string rather than at real code.  find_export_by_name below
; detects this (RVA falls inside [export_dir_rva, +size)) and chases the
; forwarder via find_module_by_name.  Without this, calling the returned
; "address" executes the forwarder string's bytes as instructions and
; typically crashes the target inside our own resolver on the next lookup.
;
; API-Set forwarders (modules named "api-ms-win-*") are NOT resolved —
; they route through PEB.ApiSetMap which this resolver doesn't walk.
; Not an issue here because LoadLibraryA forwards straight to KERNELBASE
; and MessageBoxA is real code in user32.
;
; Caveat: services running under session 0 (LocalSystem, etc.) have no
; interactive desktop, so the dialog is invisible and the target thread
; hangs forever waiting for input.  Inject only into interactive-session
; processes (Notepad, Explorer, calc, your own test app).

BITS 64

start:
    sub  rsp, 0x28              ; shadow + alignment

    ; Look up user32.dll DIRECTLY in the target's already-loaded modules.
    ; We deliberately skip the LoadLibraryA path — on packaged / AppContainer
    ; targets (WindowsApps notepad and friends) the loader silently rejects
    ; LoadLibrary calls originating from an RWX-hosted APC even for well-
    ; known system DLLs.  user32 is guaranteed to be loaded in any process
    ; that owns HWNDs / pumps messages, so reading DllBase straight out of
    ; PEB.Ldr sidesteps the loader entirely.
    lea  rsi, [rel s_user32_name]
    mov  edi, 6                 ; strlen("user32")  (BaseDllName ".dll" strip is inside find_module_by_name)
    call find_module_by_name
    test rax, rax
    jz   .exit
    mov  rbx, rax               ; rbx = user32 base

    lea  rsi, [rel s_MsgBoxA]
    call find_export_by_name    ; rax = MessageBoxA (forwarder-chased if needed)
    test rax, rax
    jz   .exit

    ; MessageBoxA(NULL, text, caption, MB_OK)
    xor  rcx, rcx               ; hWnd = NULL
    lea  rdx, [rel s_text]
    lea  r8,  [rel s_caption]
    xor  r9,  r9                ; uType = MB_OK (0)
    call rax

.exit:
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

; find_export_by_name(rbx = module base, rsi = ASCII name)
; Returns real function VA in rax, or 0 if not found.  Chases forwarders
; by parsing the "MODULE.FUNCTION" string and tail-recursing into
; find_export_by_name against the target module.
find_export_by_name:
    mov  r10, rsi
    mov  eax, [rbx+0x3C]
    lea  rax, [rbx+rax]
    mov  r8d, [rax+0x88]        ; export dir RVA
    mov  r9d, [rax+0x8C]        ; export dir size (bytes)
    add  r9d, r8d               ; r9d = export dir end RVA (exclusive)
    lea  r11, [rbx+r8]          ; r11 = export dir VA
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
    ; Forwarder detection: RVA lands inside the export directory range.
    cmp  eax, r8d
    jb   .plain_export
    cmp  eax, r9d
    jae  .plain_export
    ; --- chase forwarder ---
    lea  r10, [rbx+rax]         ; r10 = "MODULE.FUNCTION\0"
    mov  rdi, r10
.find_dot:
    mov  al, [rdi]
    cmp  al, '.'
    je   .got_dot
    test al, al
    jz   .not_found             ; malformed forwarder — bail
    inc  rdi
    jmp  .find_dot
.got_dot:
    lea  rsi, [rdi+1]           ; rsi = function name to look up in target
    sub  rdi, r10               ; rdi = module name length (chars)
    push rsi
    mov  rsi, r10               ; rsi = module name (no null terminator)
    call find_module_by_name
    pop  rsi
    test rax, rax
    jz   .not_found
    mov  rbx, rax               ; new module base
    jmp  find_export_by_name    ; tail-recurse
.plain_export:
    lea  rax, [rbx+rax]
    ret
.not_found:
    xor  eax, eax
    ret

; find_module_by_name(rsi = ASCII name w/o terminator, rdi = length in chars)
; Walks PEB.Ldr.InMemoryOrderModuleList, matching BaseDllName case-
; insensitively.  Strips a trailing ".dll" off BaseDllName before
; comparing lengths.  Returns module base in rax, or 0.
find_module_by_name:
    mov  rax, [gs:0x60]
    mov  rax, [rax+0x18]
    lea  r8, [rax+0x20]         ; head of InMemoryOrderModuleList
    mov  rax, [r8]              ; first entry (head.Flink)
.ml_loop:
    cmp  rax, r8
    je   .ml_nf
    movzx rcx, word [rax+0x48]  ; BaseDllName.Length (bytes)
    shr  rcx, 1                  ; chars
    sub  rcx, 4                  ; strip trailing ".dll"
    js   .ml_next
    cmp  rcx, rdi
    jne  .ml_next
    mov  r9, [rax+0x50]         ; BaseDllName.Buffer (PWSTR)
    xor  r10, r10
.ml_cmp:
    cmp  r10, rdi
    je   .ml_match
    mov  cl, [rsi+r10]           ; forwarder module char
    or   cl, 0x20                ; ASCII lowercase
    mov  r11b, [r9+r10*2]       ; BaseDllName WORD low byte (ASCII path)
    or   r11b, 0x20
    cmp  cl, r11b
    jne  .ml_next
    inc  r10
    jmp  .ml_cmp
.ml_match:
    mov  rax, [rax+0x20]        ; LDR_DATA_TABLE_ENTRY.DllBase
    ret
.ml_next:
    mov  rax, [rax]
    jmp  .ml_loop
.ml_nf:
    xor  rax, rax
    ret

; ---- strings -------------------------------------------------------------
; s_user32_name is NOT null-terminated here — find_module_by_name takes an
; explicit length in rdi so we don't waste a byte on a terminator.
s_user32_name: db 'user32'
s_MsgBoxA:     db 'MessageBoxA', 0
s_text:        db 'Hello from injected shellcode!', 0
s_caption:     db 'ProcAnalyzer', 0
