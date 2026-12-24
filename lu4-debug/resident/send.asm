; Отправитель LU4: Type1 (шифрует ядро через IOCTL 0x221ac4, шлёт send+5)
; и Type2 (plaintext через вход ws2_32!send, RC4 делает AC). Один шаблон,
; режим выбирается по ctx+0x000 (Type1) или ctx+0x00c (Type2) — как в herzbot.
;
; Ставится патчем в пролог Connection::Send:
;   ff 25 00 00 00 00 <&shellcode>   (14 байт)
; Хвост переигрывает оригинальный пролог (0x13 байт) и прыгает на hook+0x13.
;
; Контракт ctx (совместим с herzbot):
;   +0x000 u32 trigger Type1: 1 -> 2 забирает наш поток
;   +0x004 u32 длина фрейма
;   +0x008 u32 ack: 0 idle, 1 in-flight, 5 ошибка/таймаут
;   +0x00c u32 trigger Type2: 1 -> 2
;   +0x010 u64 Type1 send fn (ws2_32!send + 5)
;   +0x018 u64 -> qword со SOCKET
;   +0x050 u32 счётчик отправок
;   +0x054 u32 счётчик захватов триггера
;   +0x058 i32 результат send
;   +0x060 u64 Type2 send fn (ws2_32!send)
;   +0x070 u32 счётчик таймаутов
;   +0x074 u32 armed (1 = включено)
;   +0x078 u32 счётчик реентерабельности
;   +0x300     буфер фрейма
;   +0xd00     CRITICAL_SECTION
;   +0xd10 u64 tid-исключение
;   +0xd30 u64 EnterCriticalSection
;   +0xd38 u64 LeaveCriticalSection
;   +0xdc8 u32 фаза: 0 таймаут, 1 продлить, 2 send, 3 выход без send
;   +0xdcc u32 код ошибки фазы
;   +0xdd0 u64 выбранный send fn (копия +0x10 или +0x60)
;   +0xdd8 u64 -> активный триггер (ctx+0 или ctx+0xc)
;
; Патчится установщиком: movabs rbx, ctx (смещение 2, метка ctx_imm)
; и qword target в хвосте = hook+0x13.

BITS 64

CTX_T1         equ 0x000
CTX_LEN        equ 0x004
CTX_ACK        equ 0x008
CTX_T2         equ 0x00c
CTX_SEND_T1    equ 0x010
CTX_SOCKPTR    equ 0x018
CTX_CNT_OK     equ 0x050
CTX_CNT_PRE    equ 0x054
CTX_RET        equ 0x058
CTX_SEND_T2    equ 0x060
CTX_TIMEOUTS   equ 0x070
CTX_ARMED      equ 0x074
CTX_REENTER    equ 0x078
CTX_FRAME      equ 0x300
CTX_REALCONN   equ 0x7d8
CTX_TMPLEN     equ 0x7e0
CTX_LOCK       equ 0xd00
CTX_TID        equ 0xd10
CTX_LOCKFAIL   equ 0xd18
CTX_PHASE      equ 0xdc8
CTX_ERR        equ 0xdcc
CTX_SEL_FN     equ 0xdd0
CTX_SEL_TRIG   equ 0xdd8

CYCLES_SHORT   equ 0x11e1a300      ; ~0.1 s
CYCLES_LONG    equ 0xb2d05e00      ; ~1 s
MAX_FRAME      equ 0xa00

%define RVA_CTX    0x02
%define RVA_TARGET 0x00

start:
    push    rax
    push    rbx
    push    rcx
    push    rdx
    push    r8
    push    r9
    push    r10
    push    r11
    pushfq

    db      0x48, 0xBB            ; movabs rbx, imm64
ctx_imm:
    dq      0

    ; выбор режима: Type1 (ctx+0 == 1) иначе Type2 (ctx+0xc == 1)
    cmp     dword [rbx + CTX_T1], 1
    je      .type1
    cmp     dword [rbx + CTX_T2], 1
    je      .type2
    jmp     .exit

.type1:
    mov     rax, qword [rbx + CTX_SEND_T1]
    mov     qword [rbx + CTX_SEL_FN], rax
    lea     rax, [rbx + CTX_T1]
    mov     qword [rbx + CTX_SEL_TRIG], rax
    jmp     .common
.type2:
    mov     rax, qword [rbx + CTX_SEND_T2]
    mov     qword [rbx + CTX_SEL_FN], rax
    lea     rax, [rbx + CTX_T2]
    mov     qword [rbx + CTX_SEL_TRIG], rax

.common:
    cmp     dword [rbx + CTX_ARMED], 1
    jne     .exit

    mov     rax, qword [gs:0x48]
    cmp     rax, qword [rbx + CTX_TID]
    jne     .enter
    inc     dword [rbx + CTX_REENTER]
    jmp     .exit

.enter:
    ; спинлок: 0 -> 1
    mov     r11, 0x0BEBC200        ; ~0.2 s
.spin:
    xor     eax, eax
    mov     edx, 1
    lock cmpxchg dword [rbx + CTX_LOCK], edx
    je      .locked
    pause
    dec     r11
    jnz     .spin
    inc     dword [rbx + CTX_LOCKFAIL]
    jmp     .exit

.locked:
    mov     rax, qword [gs:0x48]
    mov     qword [rbx + CTX_TID], rax

    ; захват активного триггера (1 -> 2)
    mov     r10, qword [rbx + CTX_SEL_TRIG]
    mov     eax, 1
    mov     edx, 2
    lock cmpxchg dword [r10], edx
    jne     .leave
    inc     dword [rbx + CTX_CNT_PRE]

    mov     r8d, dword [rbx + CTX_LEN]
    cmp     r8d, 3
    jb      .bad
    cmp     r8d, MAX_FRAME
    ja      .bad
    mov     rax, qword [rbx + CTX_SEL_FN]
    test    rax, rax
    jz      .bad

    mov     dword [rbx + CTX_ERR], 0
    mov     dword [rbx + CTX_ACK], 1
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    mov     r10, rax
    mov     r9d, CYCLES_SHORT

.loop:
    pause
    mov     eax, dword [rbx + CTX_PHASE]
    cmp     eax, 2
    je      .send
    cmp     eax, 3
    je      .abort
    cmp     eax, 1
    jne     .check
    mov     r9d, CYCLES_LONG
.check:
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    sub     rax, r10
    cmp     rax, r9
    jb      .loop

    mov     dword [rbx + CTX_ERR], 1
    mfence
    cmp     dword [rbx + CTX_PHASE], 0
    jne     .retry
    inc     dword [rbx + CTX_TIMEOUTS]
    mov     dword [rbx + CTX_ACK], 5
    mov     rax, qword [rbx + CTX_SEL_TRIG]
    mov     dword [rax], 0
    jmp     .leave
.retry:
    mov     dword [rbx + CTX_ERR], 0
    jmp     .loop

.send:
    mov     rax, qword [rbx + CTX_SOCKPTR]
    test    rax, rax
    jz      .bad
    mov     rcx, qword [rax]       ; SOCKET
    test    rcx, rcx
    jz      .bad

    ; Type2: если задан Connection* и [conn+0x32]!=0, inner XOR делает encryptFn
    ; игры (как в старом type2.asm). Type1 шифрует драйвер (0x221ac4) до фазы 2.
    cmp     dword [rbx + CTX_T2], 2
    jne     .send_go
    mov     rax, qword [rbx + CTX_REALCONN]
    test    rax, rax
    jz      .send_go
    cmp     byte [rax + 0x32], 0
    je      .send_go
    mov     rcx, rax
    lea     rdx, [rbx + CTX_FRAME + 2]
    mov     eax, dword [rbx + CTX_LEN]
    sub     eax, 2
    mov     dword [rbx + CTX_TMPLEN], eax
    lea     r8, [rbx + CTX_TMPLEN]
    mov     rax, qword [rcx]
    sub     rsp, 0x20
    call    qword [rax + 0x40]
    add     rsp, 0x20
    test    al, al
    jz      .bad
    mov     rax, qword [rbx + CTX_SOCKPTR]
    mov     rcx, qword [rax]       ; SOCKET заново (encryptFn портит rcx)
.send_go:
    lea     rdx, [rbx + CTX_FRAME]
    mov     r8d, dword [rbx + CTX_LEN]
    xor     r9d, r9d
    mov     rax, qword [rbx + CTX_SEL_FN]
    sub     rsp, 0x20
    ; Type1 зовёт send+5 и пропускает первый 5-байтовый mov [rsp+8],rbx;
    ; send сохраняет rbx в [rsp_entry+8] = [rsp+0x20] до sub. Кладём ctx туда,
    ; иначе send вернёт мусор в rbx и упадёт на [rbx+0x58].
    mov     qword [rsp + 0x20], rbx
    call    rax
    add     rsp, 0x20
    mov     dword [rbx + CTX_RET], eax
    inc     dword [rbx + CTX_CNT_OK]
    jmp     .finish

.abort:
    inc     dword [rbx + CTX_TIMEOUTS]
.finish:
    mov     dword [rbx + CTX_ACK], 0
    mov     rax, qword [rbx + CTX_SEL_TRIG]
    mov     dword [rax], 0
    jmp     .leave

.bad:
    mov     dword [rbx + CTX_ERR], 2
    mov     dword [rbx + CTX_ACK], 5
    mov     rax, qword [rbx + CTX_SEL_TRIG]
    mov     dword [rax], 0

.leave:
    mov     qword [rbx + CTX_TID], 0
    mov     dword [rbx + CTX_LOCK], 0

.exit:
    popfq
    pop     r11
    pop     r10
    pop     r9
    pop     r8
    pop     rdx
    pop     rcx
    pop     rbx
    pop     rax

prologue_replay:
    db      0x40, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
    db      0x41, 0x56, 0x41, 0x57, 0x48, 0x81, 0xEC, 0x10
    db      0x01, 0x00, 0x00
    jmp     qword [rel target]

target:
    dq      0
