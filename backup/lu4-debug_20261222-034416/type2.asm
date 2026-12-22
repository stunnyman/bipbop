; Type2 отправитель LU4: наш собственный шеллкод (аналог herzbot, только Type2).
;
; Ставится патчем в пролог Connection::Send:
;   ff 25 00 00 00 00 <&shellcode>   (14 байт)
; Хвост переигрывает оригинальный пролог (0x13 байт) и прыгает на hook+0x13.
;
; Контракт ctx (совместим с herzbot, см. PACKET_SEND_ANALYSIS_RU.md §13.3):
;   +0x000 u32 must != 1 (0 = Type2)
;   +0x004 u32 длина фрейма
;   +0x008 u32 ack: 0 idle, 1 in-flight, 5 ошибка/таймаут
;   +0x00c u32 trigger: 1 -> 2 забирает наш поток
;   +0x018 u64 -> qword со SOCKET (обязателен; обновляется из resolve/ensure_socket)
;   +0x050 u32 счётчик отправок
;   +0x054 u32 счётчик захватов триггера
;   +0x058 i32 результат send
;   +0x060 u64 адрес ws2_32!send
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
;
; Патчится установщиком: movabs rbx, ctx (смещение 2 в начале кода, метка ctx_imm)
; и qword target в хвосте = hook+0x13.

BITS 64

CTX_TYPEFLAG   equ 0x000
CTX_LEN        equ 0x004
CTX_ACK        equ 0x008
CTX_TRIGGER    equ 0x00c
CTX_SOCKPTR    equ 0x018            ; -> qword со SOCKET (основной путь)
CTX_CONN       equ 0x7d0            ; rcx на входе (диагностика: rcx — не Connection*)
CTX_REALCONN   equ 0x7d8            ; настоящий Connection* (vtable RVA 0x72da6a0) или 0
CTX_TMPLEN     equ 0x7e0            ; u32 временная длина payload для encryptFn
CTX_CNT_OK     equ 0x050
CTX_CNT_PRE    equ 0x054
CTX_RET        equ 0x058
CTX_SENDFN     equ 0x060
CTX_TIMEOUTS   equ 0x070
CTX_ARMED      equ 0x074
CTX_REENTER    equ 0x078
CTX_FRAME      equ 0x300
CTX_LOCK       equ 0xd00            ; u32 спинлок: 0 свободен, 1 занят
CTX_TID        equ 0xd10            ; u64 tid текущего владельца
CTX_LOCKFAIL   equ 0xd18            ; u32 не смогли взять лок
CTX_PHASE      equ 0xdc8
CTX_ERR        equ 0xdcc

CYCLES_SHORT   equ 0x11e1a300      ; ~0.1 s
CYCLES_LONG    equ 0xb2d05e00      ; ~1 s (продление, фаза 1)

MAX_FRAME      equ 0xa00

%define RVA_START 0x00
%define RVA_CTX   0x02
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
    mov     qword [rbx + CTX_CONN], rcx
    cmp     dword [rbx + CTX_ARMED], 1
    jne     .exit

    ; тот же поток внутри -> только считаем и выходим
    mov     rax, qword [gs:0x48]
    cmp     rax, qword [rbx + CTX_TID]
    jne     .enter
    inc     dword [rbx + CTX_REENTER]
    jmp     .exit

.enter:
    ; спинлок с ограничением: держим только короткую секцию, но send может блокироваться
    mov     r11, 0x0BEBC200        ; ~0.2 s на ожидание лока
.spin:
    xor     eax, eax
    mov     edx, 1
    lock cmpxchg dword [rbx + CTX_LOCK], edx   ; 0 -> 1
    je      .locked
    pause
    dec     r11
    jnz     .spin
    inc     dword [rbx + CTX_LOCKFAIL]
    jmp     .exit                  ; триггер не трогаем, повторим на следующем вызове

.locked:
    mov     rax, qword [gs:0x48]
    mov     qword [rbx + CTX_TID], rax

    mov     eax, 1                 ; ожидаем 1 (cmpxchg сравнивает с EAX)
    mov     edx, 2                 ; ставим 2
    lock cmpxchg dword [rbx + CTX_TRIGGER], edx
    jne     .leave                 ; триггер забрал кто-то другой

    inc     dword [rbx + CTX_CNT_PRE]

    mov     r8d, dword [rbx + CTX_LEN]
    cmp     r8d, 3
    jb      .bad
    cmp     r8d, MAX_FRAME
    ja      .bad
    mov     rax, qword [rbx + CTX_SENDFN]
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

    ; таймаут: помечаем и перепроверяем фазу
    mov     dword [rbx + CTX_ERR], 1
    mfence
    cmp     dword [rbx + CTX_PHASE], 0
    jne     .retry
    inc     dword [rbx + CTX_TIMEOUTS]
    mov     dword [rbx + CTX_ACK], 5
    mov     dword [rbx + CTX_TRIGGER], 0
    jmp     .leave
.retry:
    mov     dword [rbx + CTX_ERR], 0
    jmp     .loop

.send:
    ; SOCKET: ctx+0x18 -> qword SOCKET (как в herzbot Type2); rcx здесь не Connection*
    mov     rax, qword [rbx + CTX_SOCKPTR]
    test    rax, rax
    jz      .bad
    mov     rcx, qword [rax]       ; SOCKET
    test    rcx, rcx
    jz      .bad

    ; внутренний слой игры (как отправитель RVA 0x4d17510):
    ; если задан настоящий Connection* и [conn+0x32]!=0, зовём encryptFn
    ; ([vtable+0x40]) над payload ctx+0x302 длиной frame_len-2; счётчик
    ; conn+0x60 шифратор сдвигает сам. Заголовок [u16 len] не шифруется.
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
    xor     r9d, r9d               ; flags
    mov     rax, qword [rbx + CTX_SENDFN]
    sub     rsp, 0x20
    call    rax
    add     rsp, 0x20
    mov     dword [rbx + CTX_RET], eax
    inc     dword [rbx + CTX_CNT_OK]
    jmp     .finish

.abort:
    inc     dword [rbx + CTX_TIMEOUTS]
.finish:
    mov     dword [rbx + CTX_ACK], 0
    mov     dword [rbx + CTX_TRIGGER], 0
    jmp     .leave

.bad:
    mov     dword [rbx + CTX_ERR], 2
    mov     dword [rbx + CTX_ACK], 5
    mov     dword [rbx + CTX_TRIGGER], 0

.leave:
    ; TID обнуляем вместе с локом: иначе после первого же Connection::Send
    ; его поток навсегда попадает в reenter-ветку и триггер не забирается
    ; (пауза после первой отправки).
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

    ; переигрываем оригинальный пролог байт-в-байт (0x13) и уходим за него
prologue_replay:
    db      0x40, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
    db      0x41, 0x56, 0x41, 0x57, 0x48, 0x81, 0xEC, 0x10
    db      0x01, 0x00, 0x00
    jmp     qword [rel target]

target:
    dq      0
