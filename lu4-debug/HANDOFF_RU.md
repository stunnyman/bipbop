# lu4-debug — передача состояния (2026-12-21)

## Цель
Rust-GUI для LU4: поднять стек драйверов herzbot, подключиться к живой игре,
отправить чат и каст скилла по ID, в реальном времени показывать расшифрованные
пакеты C2S/S2C (inner rolling XOR + RC4). Всё своё, по образцу `dzr/npy`.

## Что уже есть
- `L:\re\bipbop\lu4-debug` — собираемый крейт (eframe `=0.29.1`, windows-sys `=0.59.0`,
  манифест `requireAdministrator`, ресурсы как в `driver_loader`).
  `cargo build --release --offline` ок, `cargo test --offline` — 5 тестов OK.
- Только **каркас** (субагент): `frame.rs`, `packets.rs`, `parsers.rs`, `actions.rs`,
  `kinds.rs`, `backend.rs` (`RecordSource`/`Replay`/`Worker`), `main.rs` (GUI:
  2 панели по 500 записей, чат/скилл, кнопки «Отправить»/«Применить» disabled,
  статусы пока заглушки). `example.txt` — hex payload без заголовка длины.
- **Live-часть НЕ написана** — файлы `src/*.rs` под неё не менялись.

## Что осталось (план)
1. Новые Rust-модули живого бэкенда (порт `dzr/npy`):
   - SCM + DSE + транспорт `\\.\RTCore64` (`rtcore.py`) и `\\.\intelkit449g` (`herzdrv.py`, `loader.py`).
   - Игра: PID `lu4`, база модуля, PEB/Ldr/`sections`/`aob_scan`/`regions` (`mhyprot_reader.py`, `mhy.py`).
   - Резолв (`resolve.py`): hook, encryptFn, vtable, connection, socket_ptr, diagnose.
   - Установка хуков (`resident/install.py`, `recv_install.py`): пещеры, патч прологов,
     ctx отправки `0xE00`, ctx приёмника `0x5200` (кольцо `ctx+0x1200`, размер `0x4000`).
   - Шифры: `inner.py` (rolling XOR), `crypto.py` (RC4 active64 `conn+0x48`, `parse_state`).
   - Отправка `sender.py` (shell-режим через `encryptFn`; python-режим резерв) и
     приём `recv.py` (`poll`/`drain`/`stats`/`reset_reader`).
2. Встроить live-источник в `RecordSource`/`backend::worker`, кнопки и статусы
   (драйверы/подключение/счётчик пропусков), hex неизвестных, эхо C2S.
3. Собрать, запустить elevated, проверить на живой игре.
4. Обновить `README.md`, затем в `dzr/` прогнать
   `python -m unittest discover -s . -p "test_*.py"` + `compileall` и записать
   в `dzr/npy/docs/REPORT_RU.md` / `RUN_RU.md` / `SEND_PATH_RU.md`.

## Ключевые факты (проверены на живой игре 21.12.2026)
RVA только через AOB (в `config.py` устаревшие константы!):
- `SEND_HOOK_AOB` = `40 55 56 57 41 54 41 55 41 56 41 57 48 81 EC 10 01 00 00 48 8D 6C 24 30`
- `JMP_QWORD_PREFIX` = `FF 25 00 00 00 00`; `SEND_PROLOGUE_LEN=0x13`, `SEND_PATCH_LEN=0x0E`
- `RECV_HOOK_AOB` (35 байт) = `48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 48 89 7C 24 20 41 55 41 56 41 57 48 83 EC 20 80 79 32 00 4C`
  `RECV_PROLOGUE_LEN=0x0F`, `RECV_PATCH_LEN=0x0E`
- `find_encrypt_fn` AOB = `41 8B 00 45 32 D2 45 33 C9 4C 8B D9 85 C0 7E 28` (RVA ~0x4d00f80)
- Смещения Connection: `CONN_ENCRYPT_SLOT=0x40`, `CONN_WRAPPER=0x10`, `WRAPPER_SOCKET=0x28`,
  `CONN_RECV_KEY=0x48`, `CONN_RECV_CTR=0x50`, `CONN_RECV_DECRYPT=0x32`,
  `CONN_RECV_BUF_LEN=0x34`, `CONN_RECV_BUF=0x38`, `CONN_SEND_KEY=0x58`, `CONN_SEND_CTR=0x60`.
- `CTX_REALCONN=0x7D8`, `CTX_LOCK=0xD00`, `CTX_TID=0xD10`, `CTX_LOCKFAIL=0xD18`,
  `CTX_PHASE=0xDC8`, `CTX_PHASE2_ERR=0xDCC`.
- Шеллкоды: `include_bytes!("../../npy/resident/type2.bin")` (567 байт) и
  `recv.bin` (358 байт); карты `type2.map.json` (`ctx_patch=15`, `target_patch=559`,
  `prologue_patch=534`), `recv.map.json` (`ctx_patch=18`, `target_patch=350`,
  `prologue_patch=329`). Патчи: `ctx` — 8 байт по маркеру `48BB`; `target` — 8 байт
  по маркеру `FF2500000000`; `prologue` — байты пролога.
- Внутренний шифр: `p[i]=c[i]^key[i&15]^c[i-1]`, `c[-1]=0`; ключ фрейма = 8 байт
  `conn+0x48` + u64 ctr LE. После приёма `conn+0x50 += len(payload)`.
- Кольцо S2C: запись `<IHHQ>` seq/len/res/ctr (16 байт) + сырой inner-шифр payload,
  выравнивание 4, `len=0` — перенос, `rem<16` — пропуск хвоста, `tail` в `ctx+0x1004`.
- Отправка `send`: пишет `CTX_BUF_PTR=ctx+0x300`, `CTX_FRAME`, `CTX_LEN`, `CTX_ACK=0`,
  `CTX_PHASE2_ERR=0`, `CTX_SEND_RET=0`, `CTX_PHASE=2`, `CTX_TRIGGER=1`; ждёт до 5с
  (`ack==5` или `ack==0 && trig==0 && CTX_SEND_OK` изменился); ok только
  `ret==len && went`. В shell-режиме `send_sealed` пишет `conn` в `ctx+CTX_REALCONN`.
- `build_chat` = `0x0E` + UTF-16LE ≤15 байт (до 7 единиц); `build_use_skill(1011)` =
  `[12,0,57,243,3,0,0,0,0,0,0,0]`; `packets.py` возвращает готовый фрейм `[u16 len][payload]`.
- Драйверы: `RTCore64` IOCTL `0x80002048/4C`, запрос `0x30` `<QQIIII`, ответ `+0x1C`,
  только 1/2/4 байта (read-only kernel-VA без SEH → только валидные страницы ntoskrnl).
  `intelkit449g`: open retries 40×0.05с (err 5/32), whitelist-подмена `version.dll` →
  `%TEMP%\hbwl.dll` (PE-поля `+0x44/+0x46` = `0x1AFB`/`0xCC65`), IOCTL `0x221A58/5C/60/64/6C/70/74/78/88/A8`,
  AUTH `a71c4e93825db6f0186bcc4729e53a91d4702fb8559ce20673ab4d5f88116ec3`.
  DSE-обход: слот `SeCiCallbacks` (known RVA `0xC1D8C0` в ntoskrnl + fallback-скан),
  `ZwFlushInstructionCache` RVA `0x3F55A0`. Службы созданы: `hb_kvc`, `intelkit449g`.

## Открытые вопросы / риски
- Не найдено S2C-эхо своего чата (кандидаты `0x4A`, `0x4F`, `0x62`, `0x7B`) — нужен
  ручной ввод в игре при работающем поллере.
- `Game Files Modified` — модальный `#32770` после входа на персонажа; причина не выяснена.
- Не проверены гонки `CTX_LOCK`/`conn+0x60`/порядка TCP-фреймов.
- `ok=True send_ret=len` не гарантирует отображение в игре; антифлуд чата не подтверждён.
- Шелл не elevated: драйверы/сервисы — только через UAC (`Start-Process -Verb RunAs`).
  Драйверные CLI запускать по одному. `lu4.bin` не убивать. ASLR — без хардкода.
- В `dzr/npy/docs/REPORT_RU.md` последний прогон: `Ran 193 tests ... OK`, `compileall` exit=0.

## Живая часть (2026-12-22)
- Портировано в Rust: `config.rs`, `drivers.rs` (intelkit449g/RTCore64), `memory.rs` (SCM/DSE, PEB/Ldr, AOB-скан, VirtualQueryEx), `resolve.rs`, `hooks.rs` (send/recv хуки, state в `%LOCALAPPDATA%\PacketViewer\live`), `live.rs` (кольцо S2C, inner XOR, отправка), `live_worker.rs` (фоновый воркер GUI).
- GUI (`src/main.rs`): карточка «Живой режим» — статус hb_kvc/intelkit449g, «Проверить», «Поднять драйверы», «Найти lu4»/PID, «Подключиться»/«Отключиться», пауза приёма, чат (0x0E), скилл (0x39), произвольный hex; пакеты идут в те же панели S2C/C2S, C2S эхо — после успешной отправки. Манифест: `requireAdministrator`.
- Отладочная консоль: `target\release\live_smoke.exe status|load|doctor|connect [PID]` (тоже requireAdministrator; из Medium запускать через UAC).
- Проверено на живой машине: intelkit449g открывается/авторизуется (`info=(1, 0x243, "intelkit449g")`); `lu4.bin` на момент проверки не был запущен — doctor/connect на живой игре ещё не прогонялись.
- Отличие от Python: пещеры ищутся только по живой памяти (офлайн-дамп `IMAGE_DUMP` не используется); `_live_protect_ok` fail-closed (без VirtualQueryEx пещера отбраковывается).
### Исправления после первого запуска на живой игре (2026-12-22)
- `pick_region`: `live_protect_ok` теперь fail-open (как в Python) — при `VirtualQueryEx=None` кандидат не отбраковывается; в ошибке печатаются первые кандидаты с protect/zero для диагностики.
- `find_conn_vtable`: если литерал encryptFn в данных не найден (часть секций не прочиталась), fallback — скан всего модуля по указателю на encryptFn с проверкой слота +0x40, слотов vtable и конструктора.
- `Game::scan_range` использует `read_robust` (при неудачном крупном чтении уменьшает размер блока).
### Исправление поиска ctx-региона (2026-12-22, 00:40)
- `live_candidate_rvas` переписан: нулевые прогоны ищутся сканом (не `windows(need)`), с `read_robust`; `check_free` сверяет полную длину.
- Для ctx (writable) добавлен fallback: `intelkit449g` IOCTL `0x221A6C` (`alloc`) — `ZwAllocateVirtualMemory` в процессе игры, если в секциях нет окна нулей на `CTX_RX_SIZE+0x40` (0x5240).
### Исправления после живого теста (2026-12-22, 01:15)
- `read_robust`: при неудачном крупном чтении читает постранично (неудачные страницы = нули), чтобы не терять весь блок при дырах в регионе.
- `pick_region`: `check_free` больше не делает `probe_writable` (на RX-пещерах проба отклоняла валидных кандидатов) — проверяются только нули; `live_protect_ok` при выборе не используется (VirtualQueryEx даёт усреднённую защиту региона).
- `resolve_export`: если PE-заголовок DLL в процессе игры не читается драйвером (у ws2_32 читается только часть страниц), fallback — адрес экспорта из своей копии DLL (совпадает для системных DLL) с проверкой попадания в диапазон модуля игры.
- `LaunchClient`: ждём именно `lu4.bin`/`LU4-Win64-Shipping.exe` (не лаунчер `lu4.exe`), затем до 60 с ретраим `connect` пока грузится модуль.
- `pick_region`: сначала кандидаты из оффлайн-дампа `L:\re\dump\lu4_image_broker_open.bin` (как в Python), затем живой скан.
- Живая проверка (PID 6824, окно LU4 без персонажа): send-хук 0x7ff7edb88f20, recv-хук 0x7ff7f15de230, пещеры и ctx выбраны, ctx заполнен, ARMED=1. Connection=None до входа на персонажа; кадров 0 (трафика нет).
### Запуск клиента: фикс ожидания (2026-12-22, 01:25)
- `LaunchClient`: ищем новый процесс `lu4.bin`/`LU4-Win64-Shipping.exe` с уже загруженным модулем (`find_loaded_game`), ждём до 120 с; промежуточный процесс лаунчера (`base=0x140000000`, модуль не найден) больше не подключается.
- `connect`: если модуль ещё не загружен — ошибка «модуль игры ещё не загружен».
- Список процессов в GUI и `find_game_pid` фильтруют только `lu4.bin` / `lu4-win64-shipping.exe`.
### Фикс падения игры после подключения (2026-12-22, 01:35)
- `check_free` снова строгий: `read_strict` (все страницы диапазона реально читаются, без подстановки нулей) + проверка записи `probe_writable` (XOR 32 байта с восстановлением) + `live_protect_ok` по VirtualQueryEx.
- Причина: ctx recv попал на регион, где вторая страница не читалась (`read failed @ ctx+0x1000`); драйвер/игра падали при обращении к ctx.
### Живое подключение подтверждено (2026-12-22, 01:35+)
- Игра PID 20776 (персонаж cicd): `connect` установил send-хук 0x7ff7edb88f20 (cave 0x7ff7f5805390, ctx 0x7ff7f4a7f040) и recv-хук 0x7ff7f15de230 (cave 0x7ff7f5810430, ctx 0x259b0440000 - выделен драйвером через IOCTL alloc).
- После фикса `check_free` игра не падает, S2C-пакеты с сервера идут и расшифровываются в GUI.
- Connection/сокет на момент connect не найдены (до входа в мир) - разрешатся при отправке через `ensure_socket`; `encryptFn`/vtable резолвятся.
### Отправка C2S: «Сокет: объект Connection не найден» (2026-12-22, 01:45)
- Причина: на момент подключения (до входа в мир) `resolve::find_socket` не находит Connection (vtable-скан по образу/heap пуст), и `ensure_socket` при отправке падает с «объект Connection не найден».
- Фикс: `drain_records` берёт Connection из recv-хука (`ctx+CTX_RX_CONN`, `0x1010`), который туда пишет сам шеллкод ProcessFrame; при изменении conn обновляет `send_state` (conn/wrapper/sock_ptr) и пишет `ctx+CTX_SOCKET_PTR`.
- `send_frame`: если Connection уже известен — берёт wrapper/sock_ptr прямо из него (`conn+0x10` -> `wrapper+0x28` -> SOCKET), не вызывая `find_socket`; `ensure_socket` только если conn/sock_ptr всё ещё 0.
- Проверено на PID 20776: recv даёт `conn=0x25a12a38900`, `wrapper=0x25a12a4a070`, `sock_ptr=wrapper+0x28`, `sock=0x390` (912).
### Диагностика «отправлено, но в чате не видно» + серия 4×3с (2026-12-22)
- Найдено: успех `ok=true` означает только `ws2_32!send == len`; приём на сервере/отображение в чате не гарантируется. Возможные причины: гонка с штатными пакетами игры (`type2.asm` не берёт `RtlEnterCriticalSection` `conn+0xd30`/`d30`..), общий счётчик `conn+0x60` может уйти вперёд, антифлуд чата LU4, либо `[conn+0x32]`/счётчик не совпал.
- В `send_frame` добавлен лог `send-diag: ret=... dec=... ctr=...->... (+N) reenter=... lockfail=... timeouts=...` — по нему видно, сработал ли `encryptFn` (`dec`), сдвинулся ли счётчик ровно на len, были ли reenter/lockfail/таймауты.
- В GUI добавлена кнопка «Серия 4×3с»: отправляет `of`, `li`, `ne`, `ne` с интервалом 3 с (`Command::ChatBurst`, очередь в воркере).
- Сборка `cargo build --release --offline --bins` OK, 20 тестов OK.