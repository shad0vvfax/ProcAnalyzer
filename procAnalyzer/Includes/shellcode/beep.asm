; beep.asm
; Windows x64 shellcode — plays three ascending Beep tones.
; Visible/audible outcome: a rising three-note chirp on the target machine's
; audio device (Windows routes Beep through the audio driver on modern
; systems, so laptop speakers/headphones work — no PC speaker required).
;
; Assemble via ProcAnalyzer's Load File dialog, or manually:
;   nasm -f bin beep.asm -o beep.bin
;
; Technique
;   1. PEB walk to find kernel32.dll base.
;   2. Export-table lookup by name (no hash — visible source, easy to
;      verify) to resolve Beep — with forwarder chase.
;   3. Three Beep(freq, duration_ms) calls with rising frequency.
;
; Forwarder handling: kernel32!Beep on Win10/11 is a forwarder.  Depending
; on the OS build it may go to KERNELBASE (which find_module_by_name below
; can locate in the loaded-module list) or through an API Set like
; "api-ms-win-core-console-*" (which routes via PEB.ApiSetMap and is NOT
; resolved here).  If the direct chase fails, the shellcode returns 0 for
; Beep and the subsequent `call r15` faults at address 0 — that's better
; than the pre-fix behaviour (executing the forwarder ASCII bytes as
; instructions) because the failure mode is now diagnosable.  See the
; header of messagebox.asm for the full explanation of the forwarder
; problem.

BITS 64

start:
    sub  rsp, 0x28              ; 0x20 shadow + 8 alignment

    call find_kernel32          ; rbx = kernel32 base
    test rbx, rbx
    jz   .exit

    lea  rsi, [rel s_Beep]
    call find_export_by_name    ; rax = &Beep (forwarder-chased)
    test rax, rax
    jz   .exit                  ; couldn't resolve — bail cleanly (e.g. api-ms-* forwarder we don't chase)
    mov  r15, rax               ; stash in nonvolatile r15

    ; Beep(400, 200)
    mov  ecx, 400
    mov  edx, 200
    call r15

    ; Beep(600, 200)
    mov  ecx, 600
    mov  edx, 200
    call r15

    ; Beep(900, 300)
    mov  ecx, 900
    mov  edx, 300
    call r15

.exit:
    add  rsp, 0x28
    xor  eax, eax
    ret

; ---- find_kernel32 -------------------------------------------------------
; out: rbx = kernel32.dll base
; Walks PEB.Ldr.InMemoryOrderModuleList: [exe, ntdll, kernel32, ...]
find_kernel32:
    mov  rbx, [gs:0x60]
    mov  rbx, [rbx+0x18]
    mov  rbx, [rbx+0x20]
    mov  rbx, [rbx]
    mov  rbx, [rbx]
    mov  rbx, [rbx+0x20]
    ret

; ---- find_export_by_name -------------------------------------------------
; in:  rbx = module base, rsi = target function name (null-terminated ASCII)
; out: rax = real function VA, or 0 if not found (forwarder-aware)
find_export_by_name:
    mov  r10, rsi
    mov  eax, [rbx+0x3C]
    lea  rax, [rbx+rax]
    mov  r8d, [rax+0x88]        ; export dir RVA
    mov  r9d, [rax+0x8C]        ; export dir size (bytes)
    add  r9d, r8d               ; end RVA (exclusive)
    lea  r11, [rbx+r8]          ; export dir VA
    mov  ecx, [r11+0x18]        ; NumberOfNames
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
    lea  rsi, [rdi+1]
    sub  rdi, r10
    push rsi
    mov  rsi, r10
    call find_module_by_name
    pop  rsi
    test rax, rax
    jz   .not_found
    mov  rbx, rax
    jmp  find_export_by_name
.plain_export:
    lea  rax, [rbx+rax]
    ret
.not_found:
    xor  eax, eax
    ret

; ---- find_module_by_name -------------------------------------------------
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

s_Beep: db 'Beep', 0
