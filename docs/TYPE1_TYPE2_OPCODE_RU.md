# Type1 + Type2 по опкоду (как в herzbot)

Ветка: `feature/type1-type2`. Билд: `builds/type1-type2-20261224/`.

## Что сделано

Отправка теперь выбирает режим по opcode, как в herzbot (`SendPacket/Direct/LU4`):

- **auto → Type2** для `opcode ∈ {0x0C, 0x23, 0x42, 0x45}` и `0xD0:sub=0x63`;
- **иначе Type1** (в т.ч. `0x0E` чат, `0x0F` цель, `0x10` атака, `0x39` скилл).

Маска — `live::auto_mode(payload)` (`src/live.rs`), покрыта тестом `herzbot_auto_mask`.

## Type1 (как у herzbot)

1. Шеллкод `resident/send.asm` (nasm → `send.bin`, 662 байта) — один шаблон на оба режима,
   режим выбирается по `ctx+0x000 == 1` (Type1) / `ctx+0x00c == 1` (Type2).
   - Type1 берёт `send_fn` из `ctx+0x10` (`ws2_32!send + 5`, обход 5-байтового `E9`-хука AC)
     и триггер `ctx+0`.
   - Type2 берёт `send_fn` из `ctx+0x60` (вход `ws2_32!send`, AC шифрует сам) и триггер `ctx+0xc`.
2. `live::send_t1`: пишет фрейм `[u16 len][payload]` в `ctx+0x300`, ставит триггер `ctx+0 = 1`,
   ждёт `ack == 1`, затем шифрует payload (`ctx+0x302`, без 2-байтового префикса) через
   IOCTL `0x221ac4` (`HerzDrv::encrypt_t1`): inner XOR + RC4 state#1 + сдвиг `conn+0x60`.
   После шифрования ставит фазу 2 → шеллкод вызывает `send+5`.
3. `type1::find_state1`: слот `active64_base + 0x122e40 + i*0x54480` (`valid@+0x50`, `pid@+0x60`),
   fallback — скан образа `active64.sys` на RC4-состояния `0x108` (перестановка sbox),
   `state#1 = first_state - 0x240cc`.
4. `type1::encrypt_t1` / `HerzDrv::encrypt_t1`: IOCTL `0x221ac4`, запрос `0xc0` байт:
   `+0x08 payload`, `+0x10 len`, `+0x18 key17 (conn+0x57)`, `+0x20 state#1`, `+0x28 bias`;
   ответ `+0x30 status`, `+0x38 counter_after`.
5. `hooks::install_send` пишет `ctx+0x10 = send_fn + 5` и `ctx+0x60 = send_fn`.

## Type2

Прежний путь: `live::send_sealed` → `live::send` с триггером `ctx+0xc`, шифрование
inner XOR/RC4 делает игра/AC. Шеллкод Type2 по-прежнему зовёт `encryptFn` игры
(`conn+0x40`), если `conn+0x32 != 0` — как старый `type2.asm`.

## Диагностика

- `send-ctx` лог: `mode=type1|type2 ack= phase= err= ret=/len elapsed_ms ok=`.
- `send-mode: <mode> (opcode=0x..)` в лог GUI/воркера.
- Счётчик `ctx+0x50` (send OK), `ctx+0x54` (захваты), `ctx+0x58` (ret) — общие для режимов.

## Ограничения / что не проверено вживую

- На живом клиенте Type1 не прогнан: `\\.\intelkit449g` из нашего процесса отдаёт err 5
  (драйвер занят herzbot/другим владельцем), поэтому `find_state1`/`0x221ac4` не проверены
  на игре. Код собирается, юнит-тесты (42) проходят.
- В live-режиме `conn` должен быть найден (через recv-хук/`ensure_socket`), иначе
  `send_t1` вернёт ошибку IOCTL.
- Bias для `0x0E` пока 0 (штатный путь без `Lu4Key9`-таблиц); при необходимости
  добавить чтение `DAT_7ffa845f3360[tid]` из payload.
- Type1 всё ещё зависит от вызова `Connection::Send` (хук), как и herzbot; отдельный
  тип, шифрующий и отправляющий без окна/игры — следующий шаг.
