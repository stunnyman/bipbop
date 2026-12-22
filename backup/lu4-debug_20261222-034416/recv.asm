; Приёмник S2C LU4: хук на входе Connection::ProcessFrame.
;
; ProcessFrame(rcx=Connection*, rdx=payload, r8d=len):
;   rdx — сырой payload после `[u16 total]` (внутренний rolling-XOR ещё не снят),
;   r8d — длина payload (включая opcode).
; Шеллкод только копирует payload и счётчик conn+0x50 в ring-буфер в ctx.
; Ни блокировок, ни вызовов API: один писатель (сетевой поток игры), читатель
; в Python-процессе.
;
; Формат записи кольца (заголовок 16 байт, запись выровнена до 4):
;   +0x00 u32 seq       — номер записи (CTX_RX_FRAMES после инкремента)
;   +0x04 u16 len       — длина payload
;   +0x06 u16 0         — резерв
;   +0x08 u64 ctr       — conn+0x50 до вызова ProcessFrame (ключ inner-слоя)
;   +0x10 bytes[len]    — сырой payload
; Если запись не помещается до края кольца, в хвост кладётся маркер
; `[u32 seq][u16 0][u16 0]` (когда в хвосте есть хотя бы 16 байт), после чего
; head переводится на начало кольца. Не поместилась из-за невычитанных данных —
; инкремент CTX_RX_LOST, запись пропускается.
;
; Ставится патчем в пролог ProcessFrame:
;   ff 25 00 00 00 00 <&shellcode>   (14 байт)
; Хвост переигрывает 3 целых mov (15 байт) и прыгает на hook+0x0F.
;
; Контракт ctx приёмника (config.py, отдельный регион под CTX_RX_SIZE):
;   +0x1000 u32 head (монотонный байтовый указатель записи)
;   +0x1004 u32 tail (монотонный байтовый указатель чтения)
;   +0x1008 u32 lost (потеряно кадров)
;   +0x100c u32 frames (всего записано кадров)
;   +0x1010 u64 conn (Connection* последнего вызова)
;   +0x1018 u32 armed (1 = пишем)
;   +0x1200     кольцо (CTX_RX_RING_SIZE = 0x4000)
;
; Патчится установщиком: movabs rbx, ctx (метка ctx_imm) и qword target в
; хвосте = hook+0x0F.

BITS 64

CTX_HEAD       equ 0x1000
CTX_TAIL       equ 0x1004
CTX_LOST       equ 0x1008
CTX_FRAMES     equ 0x100c
CTX_CONN       equ 0x1010
CTX_ARMED      equ 0x1018
CTX_RING       equ 0x1200

RING_SIZE      equ 0x4000
RING_MASK      equ RING_SIZE - 1
REC_HDR        equ 16
CONN_RECV_CTR  equ 0x50
MAX_PAYLOAD    equ 0x9fe

start:
    push    rax
    push    rbx
    push    rcx
    push    rdx
    push    rsi
    push    rdi
    push    r8
    push    r9
    push    r10
    push    r11
    pushfq
    cld

    db      0x48, 0xBB            ; movabs rbx, imm64
ctx_imm:
    dq      0

    cmp     dword [rbx + CTX_ARMED], 1
    jne     .exit
    test    r8d, r8d
    jz      .exit
    cmp     r8d, MAX_PAYLOAD
    ja      .exit

    mov     qword [rbx + CTX_CONN], rcx

    ; r10d = head, r11d = позиция в кольце
    mov     r10d, dword [rbx + CTX_HEAD]
    mov     r11d, r10d
    and     r11d, RING_MASK

    ; r9d = need = align4(16 + len)
    mov     eax, r8d
    add     eax, REC_HDR + 3
    and     eax, 0xFFFFFFFC
    mov     r9d, eax

    ; eax = rem = RING_SIZE - pos; помещается ли запись до края?
    mov     eax, RING_SIZE
    sub     eax, r11d
    cmp     r9d, eax
    jbe     .fits

    ; не помещается: проверить свободное место после переноса до записи маркера,
    ; чтобы при полном кольце не затереть невычитанную запись
    add     eax, r10d             ; eax = head + rem = начало кольца
    mov     esi, eax
    sub     esi, dword [rbx + CTX_TAIL]   ; esi = занято после переноса
    cmp     esi, RING_SIZE
    jae     .lost
    mov     edi, RING_SIZE
    sub     edi, esi              ; edi = свободно после переноса
    cmp     r9d, edi
    ja      .lost
    mov     esi, eax
    sub     esi, r10d             ; esi = rem (снова)
    cmp     esi, REC_HDR
    jb      .no_marker
    mov     edi, dword [rbx + CTX_FRAMES]
    inc     edi
    lea     rsi, [rbx + CTX_RING]
    add     rsi, r11
    mov     dword [rsi], edi
    mov     dword [rsi + 4], 0
    mfence
.no_marker:
    mov     r11d, 0
    mov     r10d, eax             ; head -> начало кольца
    mov     dword [rbx + CTX_HEAD], r10d

.fits:
    ; свободно = RING_SIZE - (head - tail); мало — теряем кадр
    ; (rdx = payload, его не трогаем до rep movsb)
    mov     eax, dword [rbx + CTX_TAIL]
    mov     esi, r10d
    sub     esi, eax
    cmp     esi, RING_SIZE
    jae     .lost
    mov     eax, RING_SIZE
    sub     eax, esi
    cmp     r9d, eax
    ja      .lost

    ; seq = ++frames
    mov     eax, dword [rbx + CTX_FRAMES]
    inc     eax
    mov     dword [rbx + CTX_FRAMES], eax

    lea     rdi, [rbx + CTX_RING]
    add     rdi, r11
    mov     dword [rdi], eax
    mov     word [rdi + 4], r8w
    mov     word [rdi + 6], 0
    mov     rax, qword [rcx + CONN_RECV_CTR]
    mov     qword [rdi + 8], rax
    add     rdi, REC_HDR
    mov     rsi, rdx
    mov     ecx, r8d
    rep     movsb

    mfence
    add     r10d, r9d
    mov     dword [rbx + CTX_HEAD], r10d
    jmp     .exit

.lost:
    inc     dword [rbx + CTX_LOST]

.exit:
    popfq
    pop     r11
    pop     r10
    pop     r9
    pop     r8
    pop     rdi
    pop     rsi
    pop     rdx
    pop     rcx
    pop     rbx
    pop     rax

    ; переигрываем 3 целых mov пролога (0x0F байт) и уходим за них
prologue_replay:
    db      0x48, 0x89, 0x5C, 0x24, 0x08     ; mov [rsp+0x08], rbx
    db      0x48, 0x89, 0x6C, 0x24, 0x10     ; mov [rsp+0x10], rbp
    db      0x48, 0x89, 0x74, 0x24, 0x18     ; mov [rsp+0x18], rsi
    jmp     qword [rel target]

target:
    dq      0
