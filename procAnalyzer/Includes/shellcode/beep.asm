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
;      verify) to resolve Beep.
;   3. Three Beep(freq, duration_ms) calls with rising frequency.

BITS 64

start:
    sub  rsp, 0x28              ; 0x20 shadow + 8 alignment

    call find_kernel32          ; rbx = kernel32 base

    lea  rsi, [rel s_Beep]
    call find_export_by_name    ; rax = &Beep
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

    add  rsp, 0x28
    xor  eax, eax
    ret

; ---- find_kernel32 -------------------------------------------------------
; out: rbx = kernel32.dll base
; Walks PEB.Ldr.InMemoryOrderModuleList: [exe, ntdll, kernel32, ...]
find_kernel32:
    mov  rbx, [gs:0x60]         ; PEB
    mov  rbx, [rbx+0x18]        ; PEB.Ldr
    mov  rbx, [rbx+0x20]        ; exe's InMemoryOrderLinks
    mov  rbx, [rbx]             ; ntdll's InMemoryOrderLinks
    mov  rbx, [rbx]             ; kernel32's InMemoryOrderLinks
    mov  rbx, [rbx+0x20]        ; kernel32 DllBase
    ret

; ---- find_export_by_name -------------------------------------------------
; in:  rbx = module base, rsi = target function name (null-terminated ASCII)
; out: rax = function VA, or 0 if not found
; clobbers: rax, rcx, rdx, rsi, rdi, r10, r11
find_export_by_name:
    mov  r10, rsi               ; save target name pointer

    mov  eax, [rbx+0x3C]        ; e_lfanew
    lea  rax, [rbx+rax]         ; IMAGE_NT_HEADERS64
    mov  eax, [rax+0x88]        ; export dir RVA
    lea  r11, [rbx+rax]         ; r11 = export directory
    mov  ecx, [r11+0x18]        ; NumberOfNames

.next_name:
    test ecx, ecx
    jz   .not_found
    dec  ecx

    mov  eax, [r11+0x20]        ; AddressOfNames RVA
    lea  rax, [rbx+rax]
    mov  eax, [rax+rcx*4]       ; name RVA at index [ecx]
    lea  rdi, [rbx+rax]         ; rdi = candidate name string
    mov  rsi, r10               ; reset rsi to target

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
    mov  eax, [r11+0x24]        ; AddressOfNameOrdinals RVA
    lea  rax, [rbx+rax]
    movzx eax, word [rax+rcx*2] ; ordinal
    mov  ecx, eax
    mov  eax, [r11+0x1C]        ; AddressOfFunctions RVA
    lea  rax, [rbx+rax]
    mov  eax, [rax+rcx*4]       ; function RVA
    lea  rax, [rbx+rax]         ; function VA
    ret

.not_found:
    xor  eax, eax
    ret

s_Beep: db 'Beep', 0
