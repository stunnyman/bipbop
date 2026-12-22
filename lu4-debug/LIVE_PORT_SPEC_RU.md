# LIVE_PORT_SPEC_RU — спецификация живого бэкенда для Rust-порта `dzr/npy`

Инженерная спецификация портирования Python-модулей `L:\re\dzr\npy\` в Rust-крейт
`L:\re\bipbop\lu4-debug\`. Источники: `npy/config.py`, `mhy.py`, `herzdrv.py`, `rtcore.py`,
`loader.py`, `resolve.py`, `resident/install.py`, `resident/recv_install.py`,
`resident/build.py`, `resident/type2.asm`, `resident/recv.asm`, `recv.py`, `inner.py`,
`sender.py`, `bot.py`, `frame.py`, `pe.py`, `npy/packets.py` (`build_chat`,
`build_use_skill`), `lu4-debug/HANDOFF_RU.md`. Все числа — как в коде; расхождения
Python ↔ уже существующий Rust-каркас (`src/frame.rs`, `src/packets.rs`) отмечены.

Общий принцип: **никаких хардкод-адресов игры** (ASLR). В рантайме всё находится
через AOB-сканы, PE-заголовок живого процесса и PEB/Ldr. Единственные зашитые RVA —
быстрый путь поиска слота DSE в конкретном билде ntoskrnl (§3), с обязательной
проверкой значения и fallback-сканом.

---

## 1. Константы и смещения

### 1.1. Транспорт, таймауты, скан

| Константа | Значение | Где |
|---|---|---|
| `GAME_EXE` | `lu4.bin` | config |
| `FRAME_HDR` / длина префикса | `2` (`[u16 LE total][payload]`, total включает префикс) | config, frame |
| `MAX_FRAME` | `0xA00` | config |
| `MAX_PAYLOAD` = `RX_MAX_PAYLOAD` | `0x9FE` | config |
| `ACK_TIMEOUT_S` (транзакция send) | `5.0` с | config |
| `PHASE2_TIMEOUT_S` | `1.0` с (в `sender.py` не используется; фаза 2 в шеллкоде — циклы TSC, §7) | config |
| `POLL_INTERVAL_S` | `0.002` с (опрос ack/trigger в `send`) | config |
| `SNAPSHOT_HOST:PORT` | `127.0.0.1:8777` (нужен только fallback-бэкенду mhyprot2) | config |
| `SCAN_CHUNK` / `SCAN_OVERLAP` (`mhy.py`) | `0x100000` / `0x100` | mhy |
| `LIVE_SCAN_CHUNK` (поиск пещер вживую) | `0x100000` | resident/install |
| `MAX_CAVE_RUN` / `MIN_CAVE` (оффлайн `pe.py`) | `0x1000` / `0x400` | pe |
| `OPEN_RETRIES` / `OPEN_RETRY_DELAY` (intelkit) | `40` / `0.05` с (~2 с), ретраи только при err `5`/`32` | herzdrv |
| Службы SCM | `hb_kvc`, `intelkit449g`; старт/стоп: опрос каждые `0.05` с, таймаут `15` с; `1056` = уже running, `1062` = уже stopped | loader |

Пути устройств/драйверов: `\\.\RTCore64`, `\\.\intelkit449g`;
`C:\Users\attaq\AppData\LocalLow\hb\hb_kvc_drv.sys`, `...\hb_intelkit449g.sys`.
Старые offline-RVA из `config.py` (`RVA_ENCRYPT_FN=0x4CF6C90`, `RVA_RECV_HOOK=0x4D14B60`,
`CONN_VTABLE_RVA=0x72DA6A0`) — **только для оффлайн-тестов**; к 21.12.2026 они уже
устарели, в рантайме не используются.

### 1.2. AOB-сигнатуры, длины прологов и патчей

| Сигнатура | Байты (hex) | Длина |
|---|---|---|
| `SEND_HOOK_AOB` | `40 55 56 57 41 54 41 55 41 56 41 57 48 81 EC 10 01 00 00 48 8D 6C 24 30` | 24 |
| `SEND_PROLOGUE_AOB` | те же, без последних `48 8D 6C 24 30` | 19 (`0x13`) |
| `SEND_PATCHED_TAIL_AOB` = `SEND_HOOK_AOB[0x0E:]` | `EC 10 01 00 00 48 8D 6C 24 30` | 10 |
| `RECV_HOOK_AOB` | `48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 48 89 7C 24 20 41 55 41 56 41 57 48 83 EC 20 80 79 32 00 4C` | 35 |
| `_ENCRYPT_AOB` (encryptFn) | `41 8B 00 45 32 D2 45 33 C9 4C 8B D9 85 C0 7E 28` | 16 |
| `JMP_QWORD_PREFIX` | `FF 25 00 00 00 00` (`jmp qword [rip+0]`) | 6 |

Длины: `PROLOGUE_LEN` (send) = `0x13`, `SEND_PATCH_LEN` = `0x0E` (6 байт jmp + 8 байт
адрес пещеры); `RECV_PROLOGUE_LEN` = `0x0F` (3 целых `mov [rsp+…]`), `RECV_PATCH_LEN` =
`0x0E`. Переигрываемые в шеллкодах прологи: send —
`40 55 56 57 41 54 41 55 41 56 41 57 48 81 EC 10 01 00 00`; recv —
`48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18`.

Шеллкоды (`include_bytes!` в Rust, nasm в рантайме не нужен):

| Бинарник | Длина | `ctx_patch` | `target_patch` | `prologue_patch` |
|---|---|---|---|---|
| `resident/type2.bin` | 567 | 15 | 559 | 534 |
| `resident/recv.bin` | 358 | 18 | 350 | 329 |

Маркеры для пересчёта офсетов (`resident/build.py`, `_find_unique` — ровно одно
вхождение): `ctx` — 8 байт LE по смещению маркера `48 BB` (`movabs rbx, imm64`) +2;
`target` — 8 байт по маркеру `FF 25 00 00 00 00` +6, значение = `hook + len(prologue)`;
`prologue` — байты пролога целиком по маркеру самого пролога.

### 1.3. Раскладка `ctx` отправителя (Type2, размер `CTX_SIZE=0xE00`)

| Смещение | Поле | Тип/значение |
|---|---|---|
| `0x000` | `CTX_TYPEFLAG` (= `CTX_ORIG_PROLOGUE`, `CTX_TRIGGER_TYPE1` — алиасы той же ячейки) | u32, `0` = Type2 (не `1`) |
| `0x004` | `CTX_LEN` | u32, длина фрейма с 2-байтовым префиксом |
| `0x008` | `CTX_ACK` | u32: 0 idle/готово, 1 in-flight, 5 ошибка/таймаут |
| `0x00C` | `CTX_TRIGGER` | u32: снаружи `1`, шеллкод забирает `1→2`, сбрасывает в `0` |
| `0x018` | `CTX_SOCKET_PTR` | u64 → qword со SOCKET (адрес слота `wrapper+0x28`) |
| `0x050` | `CTX_SEND_OK` | u32 счётчик завершённых `send` (шеллкод инкрементирует даже при `ret=-1`) |
| `0x054` | `CTX_SEND_OK2` / `CTX_CNT_PRE` | u32 зеркало/счётчик захватов триггера |
| `0x058` | `CTX_SEND_RET` | i32 результат `ws2_32!send` |
| `0x060` | `CTX_SEND_FN` | u64 адрес `ws2_32!send` |
| `0x070` | таймауты (только в `type2.asm`, в config нет) | u32 |
| `0x074` | `CTX_ARMED` | u32, `1` = хук работает |
| `0x078` | `CTX_REENTER` | u32 счётчик реэнтерабельных вызовов |
| `0x080` | `CTX_CODE` (справочно; код живёт в отдельной пещере) | — |
| `0x300` | `CTX_FRAME` | буфер `[u16 len][payload]`, лимит `0xA00` |
| `0x7D0` | rcx на входе хука (только asm, диагностика) | u64 |
| `0x7D8` | `CTX_REALCONN` | u64 настоящий `Connection*` для encryptFn в шеллкоде, или `0` |
| `0x7E0` | `CTX_SEAL_LEN` | u32 временная длина payload для encryptFn |
| `0xD00` | `CTX_LOCK` (= `CTX_CS`) | u32 спинлок: 0 свободен, 1 занят |
| `0xD10` | `CTX_TID` | u64 tid-исключение (`[gs:0x48]` текущего потока) |
| `0xD18` | `CTX_LOCKFAIL` | u32 не смогли взять лок |
| `0xD30` / `0xD38` | `CTX_ENTER_CS` / `CTX_LEAVE_CS` (наследие herzbot, нашим шеллкодом не используются) | u64 |
| `0xDC8` | `CTX_PHASE` | u32: 0 timeout, 1 продлить, 2 send, 3 abort |
| `0xDCC` | `CTX_PHASE2_ERR` | u32 код ошибки фазы-2 (0 ok, 1 таймаут TSC, 2 bad) |
| — | `CTX_CODE_MAX` | `0x270` (справочно) |

### 1.4. Раскладка `ctx` приёмника (`CTX_RX_*`, регион `CTX_RX_SIZE=0x5200`)

| Смещение | Поле | Тип |
|---|---|---|
| `0x1000` | `CTX_RX_HEAD` монотонный байтовый указатель записи | u32 |
| `0x1004` | `CTX_RX_TAIL` монотонный указатель чтения | u32 |
| `0x1008` | `CTX_RX_LOST` потеряно кадров | u32 |
| `0x100C` | `CTX_RX_FRAMES` всего записано | u32 |
| `0x1010` | `CTX_RX_CONN` Connection* последнего вызова | u64 |
| `0x1018` | `CTX_RX_ARMED` `1` = пишем в кольцо | u32 |
| `0x1200` | `CTX_RX_RING`, размер `CTX_RX_RING_SIZE=0x4000` (степень двойки, маска) | байты |

### 1.5. Поля `Connection`

| Смещение | Поле | Тип/коммент |
|---|---|---|
| `0x00` | `CONN_VTABLE` | u64 → vtable |
| `0x10` | `CONN_WRAPPER` | u64 → wrapper |
| `0x28` (`WRAPPER_SOCKET`) | в wrapper: → qword со SOCKET | u64 значение — валидный SOCKET |
| `0x32` | `CONN_RECV_DECRYPT` | u8: ProcessFrame снимает inner-слой; шеллкод send по этому байту решает, звать ли encryptFn |
| `0x34` | `CONN_RECV_BUF_LEN` | u32 (fallback B, не подтверждён вживую) |
| `0x38` | `CONN_RECV_BUF` | u64 → буфер потока `[u16 len][inner-шифр]` (fallback B) |
| `0x40` | `CONN_ENCRYPT_SLOT` | смещение слота encryptFn в vtable |
| `0x48` | `CONN_RECV_KEY` | 16 байт: 8 байт ключа + u64 ctr (LE) |
| `0x50` | `CONN_RECV_CTR` | u64, после ProcessFrame `+= len(payload)` |
| `0x58` | `CONN_SEND_KEY` | 16 байт: 8 байт ключа + u64 ctr |
| `0x60` | `CONN_SEND_CTR` | u64 |

### 1.6. IOCTL-коды

intelkit449g (§2.1): AUTH `0x221AA8`, INFO `0x221A64`, LOOKUP_PID `0x221A58`,
READ_USER `0x221A5C`, WRITE_USER `0x221A60`, ALLOC `0x221A6C`, PHYS `0x221A70`,
KREAD `0x221A74`, LOOKUP_MODULE `0x221A78`, CLEANUP `0x221A88` (в Python не
используется). RTCore64/hb_kvc (§2.2): READ `0x80002048`, WRITE `0x8000204C`,
MAP_PHYS `0x80002040`, UNMAP_PHYS `0x80002044` (последние две в обёртке не
используются).

### 1.7. Загрузчик и whitelist

| Константа | Значение |
|---|---|
| `NT_SECI_SLOT_RVA` (быстрый путь, билд ntoskrnl с timestamp `0x6a58a618`) | `0xC1D8C0` |
| `NT_ZWFIC_RVA` (fallback для `ZwFlushInstructionCache`) | `0x3F55A0` |
| `WHITELIST_IMAGE_VER` | `(0x1AFB, 0xCC65)` — u16 в поля Major/MinorImageVersion PE по смещению `e_lfanew+0x44` |
| `WHITELIST_DLL_SRC` / dst | `C:\Windows\System32\version.dll` → `%TEMP%\hbwl.dll` |
| SCM доступы | `SC_MANAGER_CONNECT=0x0001`, `SERVICE_QUERY_STATUS=0x0004`, `SERVICE_START=0x0010`, `SERVICE_STOP=0x0020`, `SERVICE_CONTROL_STOP=1` |
| Состояния службы (индекс 1 в `SERVICE_STATUS` из 7 DWORD) | 1 stopped, 2 start_pending, 3 stop_pending, 4 running, 5 continue_pending, 6 pause_pending, 7 paused |

State-файлы (рядом с Python-модулями; в Rust — рядом с exe или в рабочей папке):
`state.json` (send), `state_rx.json` (recv). Поля send: `pid, base, hook, cave, ctx,
code_len, orig` (hex, `0x13` байт), `patch` (hex, 14 байт), `send_fn, conn, wrapper,
sock_ptr, created` (float, unix). Поля recv: те же, кроме `send_fn/conn/wrapper/sock_ptr`.

C2S opcode (нужные здесь): `C2S_SAY=0x0E`, `C2S_USE_SKILL=0x39`, `C2S_BYPASS=0x23`;
полный список диалекта LU4 — в шапке `npy/packets.py`.

---

## 2. Раскладки IOCTL

### 2.0. Общий транспорт (`WinDevice`/`KvcDevice`)

`CreateFileW(path, GENERIC_READ_WRITE=0xC0000000, share=0, OPEN_EXISTING=3, flags=0)`,
METHOD_BUFFERED: **один и тот же буфер на вход и выход** (`DeviceIoControl(h, code,
buf, in_len, buf, out_len, &returned, NULL)`), размер буфера = `max(in_len, out_len, 1)`,
возвращаемые байты = `buf[..min(returned, cap)]`, ошибка = `0` при успехе иначе
`GetLastError`. В Rust: один `Vec<u8>` на вызов, `returned` клампить размером буфера.

### 2.1. intelkit449g (`herzdrv.py`), устройство `\\.\intelkit449g`

После открытия обязательна авторизация своего PID (ключ 32 байта), иначе драйвер
отдаёт `0xc0000022`; занятость — try-lock, `0xc00000a3`. Работа должна идти из одного
процесса последовательно (один воркер-поток/лок).

| Операция | Код | Запрос (in) | Ответ (out) | Проверка |
|---|---|---|---|---|
| auth | `0x221AA8` | первые 32 байта `AUTH_KEY` = `a71c4e93825db6f0186bcc4729e53a91d4702fb8559ce20673ab4d5f88116ec3`, `out_len=0` | не нужен | `ok` → authed |
| info | `0x221A64` | `0x2C` нулей | `0x2C` байт: `version` u8@0, `magic` u32@4 (ожид. `0x243`), имя ASCII@8..0x15 с NUL, `count` u32@0x28 | `ok && len>=0x2C` |
| lookup_pid | `0x221A58` | 0x28: `<5Q pid,0,0,0,0` | любой | `ok` |
| read | `0x221A5C` | 0x28: `<5Q pid, addr, local_buf_ptr, size, 0>` | 0x28: `copied` u64@0x20 | `ok && len>=0x28 && copied==size`; **данные — в локальном буфере, не в ответе** |
| write | `0x221A60` | `<5Q pid, addr, local_buf_ptr, len, 0>` | `transferred` u64@0x20 | `ok && len>=0x28 && transferred==len`; пустой буфер → `true` без IOCTL (умение писать в RX — на стороне драйвера) |
| kread | `0x221A74` | 0x10: `<QQ addr, size>` | `size` байт поверх буфера | `ok && len(out)==size` ровно |
| phys | `0x221A70` | `<5Q pid, addr, 0,0,0>` | физ. адрес u64@0x20 | `ok && len>=0x28` |
| lookup_module | `0x221A78` | UTF-16LE имя + `00 00` (длина плавает) | всегда `0x128`: `MajorFunction[idx]`@0x108 (u32 idx <=0x1B из запроса@0x100, в Python не используется), база u64@0x110, размер u64@0x118 | `ok && len>=0x128 && base!=0 && size!=0` |
| alloc | `0x221A6C` | 0x28 нулей: pid@0, size u64@0x18 | база u64@8, state u64@0x10, размер региона u64@0x20 | `ok && len>=0x28 && state==3 && base!=0` |

`lookup_module` на стороне драйвера: сначала `ObReferenceObjectByName` (путь вида
`\Driver\xxx`), затем `PsLoadedModuleList` без учёта регистра, сравнивается полное имя
и часть после последнего `\` (годится `lu4.bin`, `ntoskrnl.exe`). `size==0` в read
возвращает пустой буфер без IOCTL; частичное чтение (`copied != size`) → `None`.

Порядок открытия в `HerzDrv`: `open()` одна попытка; при ошибке `5`/`32` и успешном
`ensure_whitelisted()` — повторный `open(retries=40, delay=0.05)`; затем auth, при
неудаче — ошибка инициализации.

### 2.2. RTCore64 / hb_kvc (`rtcore.py`), устройство `\\.\RTCore64`

Запрос фиксированный, размер `KVC_REQ_SIZE=0x30`: `<QQIIII 0, addr, 0, off, size, value>`
+ нули до 0x30. Ответ (`out_len=0x30`): значение u32@**0x1C**.

| Операция | Код | Проверка ответа |
|---|---|---|
| read | `0x80002048` (`value=0`) | `size ∈ {1,2,4}` иначе ошибка аргумента; `ok && len(out)>=0x20` → `unpack u32@0x1C` |
| write | `0x8000204C` | `size ∈ {1,2,4}`; успех = только `ok` (эхо не проверяется) |

`read64` = два `read32` (lo, затем hi); `write64` = `write32(addr, lo) && write32(addr+4,
hi)` (короткое замыкание, неатомарно). `read_bytes(addr, size)`: dword-чанки, затем
word, затем byte; **не выходит за запрошенный диапазон**; любая неудача → `None`.
Обработчик драйвера — сырой доступ без SEH: чтение незамапленного kernel-адреса =
BSOD. Допустимы только заведомо валидные страницы (образы `ntoskrnl.exe`/`ci.dll`
внутри `SizeOfImage`); для произвольных адресов — `kread` intelkit (§2.1) или вообще
не ходить в ядро. Открытие устройства — одна попытка, без ретраев.

### 2.3. Бэкенд игры (`mhy.py`, в Python методы делегируются в `mhyprot_reader.py`)

Выбор: `herz` (intelkit) по умолчанию; при неудаче — fallback `mhyprot2` с остановкой
snapshot-сервера на `:8777` (только для этого бэкенда; intelkit устройству не мешает,
в Rust-порте с одним herz-бэкендом этап пропускается). Семантика интерфейса —
`read -> Option<Vec<u8>>`, `write -> bool`, `must_read -> Result<_, _>`, `u32/u64 ->
Result<u32/u64, _>` (LE).

PEB/Ldr (нужно переписать в Rust, логика — `mhyprot_reader.py:290-363`):

- `get_peb`: `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION=0x1000)` +
  `NtQueryInformationProcess(h, 0, &PBI, …)` → `PebBaseAddress` (PBI: ExitStatus,
  PebBaseAddress, AffinityMask с отступами по указателям).
- `get_image_base`: `u64@[peb+0x10]`.
- `enum_modules_ldr(pid, max=200)`: `Ldr = u64@[peb+0x18]`; старт =
  `u64@[Ldr+0x10]` (InLoadOrderModuleList.Flink); запись `LDR_DATA_TABLE_ENTRY`
  (чтение 0x70): Flink@0x00, `DllBase` u64@0x30, `SizeOfImage` u32@0x40, имя —
  `UNICODE_STRING` BaseDllName: длина u16@0x58, буфер u64@0x60 (UTF-16LE, длина <520
  байт); выход — `(name, base, size)`, защита от циклов (`seen`).
- `module()`: первое совпадение `basename(name).lower() == "lu4.bin"`, иначе подстрока
  с исключением имён с `loader`. `module_base(substr)` — первое подстрочное совпадение.
- `regions()`: быстрый путь — полный обход `VirtualQueryEx` по QUERY_LIMITED-хэндлу
  (лимит адреса `0x7FF000000000`, только `State==MEM_COMMIT`), фильтрация
  `Type==MEM_PRIVATE (0x20000)`, исключение пересечений с образом модуля; fallback —
  пробы драйвером (`enum_regions_driver`, шаг `0x10000`, уточнение по страницам).
- `region_info(addr)` = один `VirtualQueryEx`: `(base, size, protect, type)` или
  `None` (запрос не прошёл / не MEM_COMMIT / размер 0).
- `pid_alive`: `OpenProcess(0x1000)`; живой — если хэндл открыт **или** err==5 (PRProt).

---

## 3. Пайплайн загрузки служб `hb_kvc` → DSE-обход → `intelkit449g` (`loader.py`)

Службы должны уже существовать (Python их не создаёт — только `state/start/stop`,
нужны права администратора). Шаги `load_intelkit`:

1. Если `hb_kvc` не running — `start` (таймаут 15 с); открыть `RTCore` (`\\.\RTCore64`).
2. `module_bases()` — `EnumDeviceDrivers` из psapi: первый вызов с `NULL` ради
   требуемого размера, второй в массив; `GetDeviceDriverBaseNameW(base, buf, 260)`;
   результат `{имя в нижнем регистре: база}`. Требуются `ntoskrnl.exe` и `ci.dll`.
3. Если `intelkit449g` уже running — DSE-обход **пропускается целиком**. Иначе:
   `disable_dse(rd, nt_base, ci_base)` (ниже), `start("intelkit449g")`, и в `finally` —
   восстановление слота (`DsePatch.restore`); неудача восстановления = ошибка загрузки
   (в Python перебивает исходную ошибку старта).
4. Свой `RTCore` закрывается в `finally`. Возвращается отчёт `{nt_base, ci_base,
   dse_used, slot, orig, replacement?}`.

`parse_pe(rd, base)`: чтение `0x40` байт — проверка `MZ`, `e_lfanew = u32@0x3C`;
чтение `0x108` от `base+e_lfanew` — сигнатура `PE\0\0`, `magic=0x20B` (PE32+)@+0x18,
`nsec` u16@+6, `opt_size` u16@+0x14, `opt=+0x18` относительно начала NT-заголовка:
`SizeOfImage` u32@opt+0x38, `ImageBase` u64@opt+0x18, `SizeOfHeaders` u32@opt+0x3C,
`NumRvaAndSizes` u32@opt+0x6C; при `>=1` экспорт: RVA@opt+0x70, размер@opt+0x74.
Секции — с `e_lfanew+opt+opt_size`, запись 40 байт: имя@0 (8), vsize@8, va@0xC,
raw_size@0x10, chars@0x24.

`export_lookup(rd, base, info, name) -> Option<RVA>`: каталог экспорта (40 байт):
`nfunc`@0x14, `nnames`@0x18, `funcs`@0x1C, `names`@0x20, `ords`@0x24; таблицы имён и
ордиалов читаются целиком; **бинарный поиск** по сортированным именам; чтение имени —
`_read_cstr(max_len = max(32, len(name)+1))` (подстраховка: сравнение обрезается,
см. §8); `idx >= nfunc` → `None`; forwarder (RVA внутри диапазона экспорта) → `None`.

Поиск слота `SeCiCallbacks` (`find_seci_slot`): в текущем билде `ci.dll` не экспортирует
`CiValidateImageHeader` по имени, поэтому слот ищется структурно:

- Быстрый путь: RVA `0xC1D8C0` в ntoskrnl принимается, только если (а) qword по нему
  указывает внутрь образа ci.dll и (б) `_looks_like_seci`: среди соседей на
  `±8, ±0x10, ±0x18` не менее **3** указателей в ci.dll.
- Fallback: по секциям nt, где имя == `.data` или `chars & 0x80000000`, ищется серия
  из **≥8 подряд** qword-указателей в образ ci.dll; слот = `run_start + 0x18`
  (первый указатель серии — это `SeCiCallbacks+8`, сам слот — `+0x20` от начала
  таблицы); кандидат проверяется теми же признаками.

`disable_dse`: `zw_rva = export_lookup(..., "ZwFlushInstructionCache")` или fallback
`0x3F55A0`; `replacement = nt_base + zw_rva`; читается оригинал слота (u64),
`write64(slot, replacement)`, перечитывание; при расхождении — восстановить оригинал и
ошибка. `DsePatch.restore()` идемпотентен: `write64(original)` + проверка чтением.

Whitelist-приём (`herzdrv.ensure_whitelisted`, вызывается из конструктора `HerzDrv`
при занятом открытии, §2.1): драйвер в CREATE перебирает модули процесса и пускает,
если у какого-то модуля поля `MajorImageVersion/MinorImageVersion` равны
`0x1AFB/0xCC65`. Если `%TEMP%\hbwl.dll` уже загружена (`GetModuleHandleW`) — готово.
Иначе: копия `C:\Windows\System32\version.dll` в память, `lf = u32@0x3C`, запись
`<HH (0x1AFB, 0xCC65)` по `lf+0x44`, запись во временный файл, `LoadLibraryW(dst)`;
ошибка IO чтения/записи копии → `false` (системную DLL не трогать).

---

## 4. Резолвер (`resolve.py`, `pe.py`, `mhy.py`)

### 4.1. AOB-скан

`pe.aob_scan(data, pattern, mask=None, limit=32)`: линейный поиск по первому байту
(`find`), шаг `idx+1` (перекрывающиеся хиты возможны), маска: `0x00` = wildcard.
`Game.scan_range(base, size, pattern, mask, limit)`: чанки по `SCAN_CHUNK=0x100000`,
каждый раз читается `chunk + SCAN_OVERLAP (0x100)` байт, хиты дедуплицируются по
адресу, `off += chunk` даже при неудачном чтении (паттерны здесь ≤35 байт, перекрытия
хватает с запасом).

### 4.2. Точка хука send — `find_send_hook(game, force=false)`

1. Строгая `SEND_HOOK_AOB` (limit 4): ровно 1 хит → он; >1 и не `force` → ошибка.
2. Уже пропатченная функция: скан `SEND_PATCHED_TAIL_AOB` (limit 8); кандидат
   `h - SEND_PATCH_LEN` принимается, только если по нему байты `FF 25 00 00 00 00`;
   ровно 1 → он; >1 и не `force` → ошибка.
3. Исходный пролог `SEND_PROLOGUE_AOB` (limit 4): берётся **первый** хит (как herzbot),
   при >1 — предупреждение, не ошибка; нет хитов → ошибка.

### 4.3. encryptFn и vtable Connection

`find_encrypt_fn`: скан `_ENCRYPT_AOB` (limit 4), требуется ровно 1 хит.

`find_conn_vtable`:

1. Паттерн = `pack("<Q", encryptFn)`; литералы ищутся **только в не-exec секциях**
   образа (`scan_range` по каждой, limit 8 на секцию); литералов должно быть ровно 1.
2. `vtable = literal - CONN_ENCRYPT_SLOT (0x40)`; проверки: vtable внутри data-сеций,
   не внутри exec, кратна 8.
3. Читаются первые 16 слотов: слот `[8]` == encryptFn; не менее **8 из 16** слотов
   указывают в exec-диапазоны.
4. Хотя бы один из слотов в exec проходит `_stores_vptr` (конструктор, §4.4).

### 4.4. Проверка конструктора `_stores_vptr(game, func, vtable)`

Читается `0x80` байт по `func`; ищется `lea reg,[rip+disp32]`: REX ∈ {`0x48`,`0x4C`},
opcode `0x8D`, ModRM ∈ {`05,0D,15,1D,25,2D,35,3D`} (mod=00, rm=101), и
`func + i + 7 + disp == vtable` (disp — i32@i+3). Регистр lea:
`reg = ((rex&4)<<1) | ((modrm>>3)&7)`. В следующих 16 байтах ищется
`mov [rcx], reg`: REX ∈ {`0x48`,`0x4C`}, `0x89`, `(modrm & 0xC7) == 0x01` и тот же
регистр. Найдено → true.

### 4.5. Connection и сокет

`_ranges(game, executable)`: диапазоны секций живого образа по флагам
`IMAGE_SCN_MEM_EXECUTE=0x20000000` (таблица секций — §4.6).

`find_connection(game, vtable=None, limit=64, heap=False)`: паттерн = qword vtable;
области = не-exec секции образа, при `heap=true` дополнительно `game.regions()`
(MEM_PRIVATE куча вне образа, §2.3; именно там лежит объект). По каждому кандидату
`_conn_ok`: `wrapper = u64@[conn+0x10]` (ненулевой, кратен 8) и
`_plausible_socket(u64@[wrapper+0x28])`, где правдоподобность =
`0 < ptr < 0x1000000 && ptr % 4 == 0`. Ошибки чтения по кандидату глушатся (continue);
первый прошедший возвращается, иначе `None`.

`find_socket_ptr(game, conn) -> slot`: `wrapper = u64@[conn+0x10]` (проверки выше),
`slot = wrapper + 0x28`, значение обязано быть правдоподобным SOCKET, иначе ошибка.

`resolve_export(game, dll, func)` — адрес экспорта живого модуля без LoadLibrary:
база из Ldr (`module_base` подстрокой), `lfanew`@base+0x3C, `opt = base+lfanew+24`,
`exp_rva`@opt+0x70; в каталоге: `n_names`@+0x18, `names`@+0x20, `ords`@+0x24,
`funcs`@+0x1C; перебор `min(n_names, 4096)`: имя — 64 байта от `base+name_rva` до NUL
(ASCII, точное сравнение), ординал u16, `func_rva` u32 → `base+func_rva`. Проверки
forwarder здесь **нет** (в отличие от §3). Этим резолвится `ws2_32.dll!send`.

### 4.6. Таблица секций живого образа

`sections(game) -> [(rva, vsize, chars)]`: `lfanew` u32@base+0x3C; `nt = base+lfanew`;
`nsec` u16@nt+6; `opt_size` u16@nt+20; `opt = nt+24`; запись i: адрес `opt+opt_size+i*40`,
`vsize,rva = <II`@+8, `chars` u32@+36.

`diagnose(game, heap=False)` — порядок `hook → encrypt_fn → vtable → connection →
sock_ptr` с RVA и текстами ошибок по шагам (для CLI `doctor`).

---

## 5. Установка хуков send/recv (`resident/install.py`, `recv_install.py`)

### 5.1. Выбор места (пещера кода и ctx) — общая логика

`pick_region(game, need, executable, writable, skip=0, probe=true)`:

1. **Оффлайн-кандидаты** из дампа образа (`pe.find_zero_runs`, `linear=True`,
   минимальный прогон `need+0x40`, флаги секции точно совпадают с запрошенными),
   выравнивание начала на `0x10`; перебор с `skip`.
2. **Живой поиск** (`_live_candidate_rvas`): секции живого образа с совпадающими
   флагами exec/write, чтение чанками `0x100000` + перекрытие `need-1`, поиск прогонов
   нулей ≥ `need` (прогон продлевается до конца прочитанного буфера — длина может
   урезаться границей чтения), сортировка по уменьшению длины, выравнивание на `0x10`.
3. Каждый кандидат: `_live_protect_ok` + `_check_free`.

`_live_protect_ok(game, addr, need, executable)` через `region_info` (VirtualQueryEx,
§2.3): если запрос не прошёл или метода нет — **пропускает** (fail-open); иначе
`protect & 0xFF` обязан входить в разрешённый набор и весь `[addr, addr+need)` должен
лежать в **одном** регионе. Наборы: exec = `{0x10,0x20,0x40,0x80}`
(PAGE_EXECUTE/_READ/_READWRITE/_WRITECOPY); write = `{0x04,0x08,0x40,0x80}`
(PAGE_READWRITE/_WRITECOPY/_EXECUTE_READWRITE/_EXECUTE_WRITECOPY). Причина проверки:
секционные флаги врут (секция в живом процессе может быть разбита на X/RW/X куски).

`_check_free(game, addr, size, probe)`: живая область полностью нулевая; при
`probe=true` — `probe_writable(addr, 32)`: прочитать 32 байта, записать XOR-паттерн
`0x5A`, перечитать и сравнить, восстановить оригинал (байт-в-байт).

Запрашиваемые размеры: код — `code_len + 0x40` (exec, не writable); ctx send —
`CTX_SIZE + 0x40` (не exec, writable); ctx recv — `CTX_RX_SIZE + 0x40`.

### 5.2. Установка send-хука (`install`), порядок операций

1. `hook = resolve_hook` (= `find_send_hook`, §4.2). Читается `0x18` байт по хуку:
   если начинается с `FF 25 00 00 00 00` и не `force` → ошибка «уже стоит jmp-патч»
   (**до** подбора мест; с `force` — перестановка на новую пещеру/ctx).
2. `send_fn = resolve_export("ws2_32.dll","send")`; попытка `find_socket` (vtable →
   `find_connection` сначала по образу, затем по куче → `conn, wrapper, sock_ptr`);
   неудача допустима (до логина сокета ещё нет — допишет `ensure_socket`).
3. ctx: обнулить `CTX_SIZE` байт; записать `TYPEFLAG=0`, `SEND_FN`, при наличии —
   `SOCKET_PTR`, `ARMED=0`, `TID=0` (u64).
4. Код: `blob = shellcode.bind(ctx, hook)` (длина обязана совпасть); запись в пещеру;
   перечитывание байт-в-байт, иначе ошибка.
5. Патч: `orig` = `PROLOGUE_LEN` байт по хуку; одна запись 14 байт
   `FF 25 00 00 00 00 + <Q cave>`; перечитывание; при расхождении — восстановить
   `orig`, ошибка.
6. `_alive`: пауза `0.3` с + чтение 8 байт по хуку; не отвечает → восстановить
   `orig`, ошибка. Иначе `ARMED=1`.
7. Сохранить state (поля §1.7) в `state.json`; вернуть `{hook, cave, ctx, code_len}`.

### 5.3. Установка recv-хука (`recv_install.install`)

Аналогично: `resolve_recv_hook` — скан `RECV_HOOK_AOB` (limit 8), ровно 1 хит
(при `force` — первый); та же проверка уже стоящего патча; пещера exec и ctx recv
по §5.1; ctx — обнулить `CTX_RX_SIZE`, `CTX_RX_ARMED=0`; `bind(ctx, hook)` (target =
`hook+0x0F`, пролог `0x0F`); патч 14 байт одной записью; проверка удержания
(`RECV_PATCH_LEN`); `_alive`; `CTX_RX_ARMED=1`; state в `state_rx.json`.

### 5.4. Снятие и статус

Send (`uninstall(state)`): проверка только `pid` совпадает с игрой (base не
проверяется!); `ARMED=0`; ожидание до 2 с (опрос 0.02 с) условия `ACK==0 &&
TRIGGER ∈ {0,1}`; `TRIGGER=0`; вернуть `orig` из state по хуку, проверка байт-в-байт;
обнулить по 4 байта: `LOCK, LOCKFAIL, TID, REENTER, PHASE, TRIGGER, ACK, SEND_RET,
LEN` и 8 байт `SOCKET_PTR`; удалить `state.json`. (Код в пещере не затирается.)

Recv (`uninstall`): `_validate` — совпадение `pid` **и** `base`; `ARMED=0`; текущий
патч по хуку обязан совпасть с `FF25+cave` из state, иначе ошибка без отката;
`len(orig)` обязан быть `0x0F`; записать и сверить; обнулить `HEAD/TAIL/LOST/FRAMES`
(4б), `CONN` (8б), `ARMED` (4б); удалить `state_rx.json`.

`ensure_socket(game, ctx, state, force=false)` — перед отправкой: при валидном кэше
из state (тот же pid; `u64@[conn]==свежая vtable`, `u64@[conn+0x10]==wrapper`,
`sock_ptr==wrapper+0x28`, значение правдоподобно) — только переписать `ctx+0x18` при
расхождении; иначе полный `find_socket` (образ → куча), запись `ctx+0x18`, обновление
state на диске. Работает при пересоздании Connection после релога.

---

## 6. Кольцо S2C (`resident/recv.asm`, `recv.py`) и inner-слой (`inner.py`)

### 6.1. Формат записи кольца (заголовок 16 байт, запись выровнена до 4)

| Смещение | Поле |
|---|---|
| `+0x00` | u32 `seq` — номер записи (значение `CTX_RX_FRAMES` после инкремента) |
| `+0x04` | u16 `len` — длина payload; `0` = маркер переноса на начало кольца |
| `+0x06` | u16 резерв = 0 |
| `+0x08` | u64 `ctr` — `conn+0x50` **до** вызова ProcessFrame |
| `+0x10` | `bytes[len]` — сырой payload (inner-шифр ещё не снят) |

Указатели `HEAD`/`TAIL` — монотонные u32; занято = `(head-tail) & 0xFFFFFFFF`;
позиция в кольце = `ptr & 0x3FFF`. Запись никогда не переносится через край: если
`need = align4(16+len)` не помещается до конца, писатель сначала проверяет, что после
переноса свободного места хватит; если в хвосте осталось ≥16 байт — пишет маркер
`[u32 seq][u16 0][u16 0]`, где seq = `FRAMES+1` (счётчик при этом **не**
инкрементируется — инкремент только у настоящей записи), затем `HEAD += остаток`
(начало кольца, pos=0). Если и после переноса места нет (`used >= 0x4000` или
`need > свободно`) — `LOST++`, запись пропускается (frames не трогается). Писатель
молча выходит, если `armed != 1`, `len == 0` или `len > 0x9FE`. Порядок записи:
заголовок+payload (`rep movsb` из rdx, длина r8d), `mfence`, только потом `HEAD +=
need`. Блокировок нет: один писатель (сетевой поток игры), читатель — внешний процесс.

### 6.2. Алгоритм `poll(game, ctx, limit=1024)`

```
head = u32(ctx+HEAD); tail = u32(ctx+TAIL); ring = ctx+0x1200
while tail != head and len(out) < limit:
    pos = tail & 0x3FFF; rem = 0x4000 - pos
    if rem < 16: tail = (tail + rem) & 0xFFFFFFFF; continue      # пропуск хвоста
    seq, ln, res, ctr = unpack("<IHHQ", ring+pos)
    if ln == 0: tail = (tail + rem) & 0xFFFFFFFF; continue       # маркер переноса
    if ln > 0x9FE: raise                                          # битая длина
    need = ((16 + ln + 3) & ~3)
    if need > rem: raise                                          # запись через край
    out.push(RxFrame(seq, ctr, read(ring+pos+16, ln)))
    tail = (tail + need) & 0xFFFFFFFF
if out: write(ctx+TAIL, tail)   # единственный момент записи tail; при ошибке — raise
```

`drain` = `poll` до пустого чанка (до 4096 раундов). `stats` — head/tail/used/lost/
frames/armed/conn. `reset_reader` — `TAIL = HEAD`. `RxReader` — обёртка с счётчиком
`seen`. Fallback B `peek_buffer(conn)`: длина u32@conn+0x34 (допустимо `4..=0xA00`),
указатель u64@conn+0x38 (≥`0x10000`), чтение ровно `len` байт; иначе пусто.
Раскладка не подтверждена вживую.

### 6.3. Inner rolling XOR

`key16 = key8 (8 байт) ++ ctr (u64 LE)`; расшифровка: `p[i] = c[i] ^ key16[i&15] ^
c[i-1]`, `c[-1] = 0`, `prev` = предыдущий **шифротекстный** байт. Шифрование —
та же рекурсия с `prev` = только что полученный шифротекст. Откуда брать:
`key8` = первые 8 байт `conn+0x48` (читается живым чтением в момент разбора, как в
`bot.py cmd_recv`), `ctr` = поле записи кольца (`conn+0x50` на момент ProcessFrame).
После приёма игра сама делает `conn+0x50 += len(payload)` — следующий фрейм идёт с
новым ctr. `conn` для чтения ключа — `CTX_RX_CONN` (последний писавший ProcessFrame).

---

## 7. Отправка (`sender.py`, `frame.py`, `packets.py`, `type2.asm`)

### 7.1. Транспортный фрейм и строители

Фрейм: `[u16 LE total][payload]`, `total = 2 + len(payload)`, payload непустой и
≤ `0x9FE` (`build_frame`); `parse_frames` строго: `total` вне `2..=0xA00`, усечение
заголовка/фрейма — ошибка (Rust-каркас жёстче: требует `total>=3`, см. §8).

- `build_chat(message, opcode=0x0E, size=15)`: payload = `[0x0E][UTF-16LE текст]
  [нули до 15 байт]`; проверки: непустая строка, `3<=size<=255`, байты UTF-16
  ≤ `size-1` (при size=15 — до 7 кодовых единиц). Пример «1234»:
  payload `0e 31 00 32 00 33 00 34 00 00 00 00 00 00 00`, фрейм 17 байт.
- `build_use_skill(skill_id, flag1=0, flag2=0, opcode=0x39)`: payload (10 байт) =
  `[0x39][u32 skill LE][flag1][00][00][00][flag2]`; пример 1011:
  фрейм `[12,0, 57,243,3,0, 0,0,0,0,0,0]`. Семантика флагов живой отправкой не
  подтверждена; herzbot-строитель возвращает длину 12 при 10 значимых байтах — здесь
  ровно 10.
- `build_bypass(cmd)`: payload `[0x23][UTF-16LE cmd][00 00]`.
- `build_extended(sub)` : `[0xD0][u16 sub][…]`.

### 7.2. Транзакция `send(game, ctx, frame, timeout=5.0)`

Порядок записей (каждая — проверка успеха, иначе `SendError`):

1. `len(frame) > 0xA00` → ошибка (минимальную длину проверяет только шеллкод: `<3` — bad).
2. `[ctx+CTX_BUF_PTR] = ctx + CTX_FRAME` (`0x300`).
3. `before = u32(ctx+CTX_SEND_OK)` (снимок счётчика).
4. `[ctx+CTX_FRAME] = frame`; `[ctx+CTX_LEN] = len(frame)`.
5. `[ctx+CTX_ACK]=0`, `[ctx+CTX_PHASE2_ERR]=0`, `[ctx+CTX_SEND_RET]=0` (i32).
6. `[ctx+CTX_PHASE]=2`; `t0 = now`; `[ctx+CTX_TRIGGER]=1`.

Опрос каждые `0.002` с до таймаута: выход при `ack==5`, или `ack==0 && trig==0 &&
SEND_OK != before`. Итог: `ret = i32(ctx+CTX_SEND_RET)`, `went = (SEND_OK != before)`,
`ok = (ret == len(frame) && went)`; `ack/phase/err` перечитываются в конце. В
`Result{ok, send_ret, dt, ack, phase, err, went}`. Предварительного ожидания
свободного ctx (idle) нет — начатое предыдущее выполнение можно перезаписать (риск §8).

Со стороны шеллкода (`type2.asm`): сохранение регистров; `movabs rbx, ctx`;
`[ctx+0x7D0]=rcx`; `armed!=1` → выход; тот же поток (`[gs:0x48]==TID`) → `REENTER++`,
выход; спинлок `cmpxchg LOCK 0→1` с бюджетом `0x0BEBC200` итераций (`pause`), провал →
`LOCKFAIL++`, выход (триггер не тронут); `TID = текущий`; `cmpxchg TRIGGER 1→2`, иначе
выход; `CNT_PRE++`; проверка `3<=LEN<=0xA00` и `SENDFN!=0`, иначе `bad` (ERR=2,
ACK=5, TRIGGER=0); `ERR=0, ACK=1`; TSC-цикл ожидания фазы с бюджетом
`CYCLES_SHORT=0x11E1A300` (~0.1 с), фаза 1 продлевает до `CYCLES_LONG=0xB2D05E00`
(~1 с), фаза 3 — abort (`TIMEOUTS++`), таймаут при фазе 0 — ERR=1, `TIMEOUTS++`,
ACK=5. Фаза 2 (send): `SOCKET = **[ctx+0x18]` (нулевой → bad); если
`REALCONN != 0 && byte[conn+0x32] != 0` — вызов encryptFn: `rcx=conn`,
`rdx=ctx+0x302`, `r8=&[ctx+0x7E0]` (= `LEN-2`), `call [vtable+0x40]`, `al==0` → bad,
сокет перечитывается; затем `send(sock, ctx+0x300, LEN, flags=0)`,
`[CTX_SEND_RET]=eax`, `CNT_OK++` (безусловно). Finish/bad: `ACK=0`/`5`, `TRIGGER=0`;
на выходе всегда `TID=0, LOCK=0`; восстановить регистры, переиграть пролог `0x13`,
`jmp [target]` = `hook+0x13`. Если `REALCONN==0` или `[conn+0x32]==0` — payload уходит
**без inner-слоя** (`send_go` напрямую).

### 7.3. `send_sealed` — два режима

- `mode="shell"` (основной): при наличии `conn` — `[ctx+CTX_REALCONN]=conn`, затем
  обычный `send` (шифрует шеллкод через encryptFn игры, §7.2). При `conn=None`
  `REALCONN` **не очищается** (в Rust писать всегда, включая 0 — см. §8).
- `mode="python"` (резерв): `seal_python` — проверка `len>=3` и `u16@[0]==len(frame)`;
  payload = `frame[2:]`; ключ 16 байт с `conn+0x58` (key8 + ctr в `conn+0x60`);
  до 5 попыток: `cipher = encrypt_payload(payload, key16)`, перечитать ключ — если
  изменился, повторить; нестабилен после 5 — ошибка; записать
  `conn+0x60 = ctr + len(payload)`; вернуть `frame[:2] + cipher`. Заголовок `[u16 len]`
  не шифруется ни в одном режиме.

Маршрутизация CLI (`bot.py cmd_send`): чат → `build_chat` + `send_sealed` (нужен
`conn` из state); `--hex-body` → `build_frame(payload из hex)` + `send`;
`--string` → `build_bypass` + `send`. Перед отправкой — `ensure_socket` (§5.4).

---

## 8. Подводные камни Rust-порта

1. **Буфер METHOD_BUFFERED один на вход/выход**; данные read берутся из локального
   буфера, на который указывает запрос, а не из ответа. Пороги длин ответов в §2.1 —
   часть контракта (kread требует ровно `size`, info — `>=0x2C` и т.д.).
2. **RTCore64 без SEH**: любой невалидный kernel-адрес = BSOD. Ходить только по
   образам `ntoskrnl.exe`/`ci.dll` внутри `SizeOfImage`; `read64/write64` неатомарны
   (2 IOCTL), `write64` при ошибке второй половины оставляет первую записанной.
3. **Один клиент на устройство и сериализация**: intelkit авторизует PID; параллельные
   CLI/процессы получают busy (`0xc00000a3`, open err 5/32). Все IOCTL — из одного
   воркера с мьютексом над устройством.
4. **Whitelist**: сначала проверка «уже загружено» (`GetModuleHandleW` по полному
   пути), иначе перезапись `hbwl.dll` может упереться в загруженный старый образ.
   Порядок в конструкторе важен: одна попытка open → при err 5/32 whitelist → 40
   ретраев × 50 мс → auth.
5. **Службы предсозданы** (CreateService в Python нет), нужен elevated (манифест
   `requireAdministrator` уже есть). DSE-патч обязан восстанавливаться на **всех**
   путях (в Python `finally` может замаскировать исходную ошибку старта — в Rust
   делать через Drop-guard без маскировки). Смерть процесса между патчем и
   восстановлением оставляет слот подменённым.
6. **Быстрый RVA слота `0xC1D8C0`** специфичен билду ntoskrnl; слепо писать по нему
   нельзя — только с проверками §3 (указатель в ci + ≥3 соседа). Fallback-скан читает
   qword за qword через RTCore (медленно, только валидные страницы).
7. **State-файлы с абсолютными адресами** протухают при рестарте игры: recv-хук
   валидирует `pid+base`, send — только `pid` (слабее; в Rust добавить проверку base
   и байт патча перед uninstall в обоих случаях).
8. **Уже пропатченный хук**: `find_send_hook` находит его по хвосту (§4.2), но
   `install` без `force` откажет. С `force` — новая пара пещера/ctx, старый ctx
   остаётся мусором в образе.
9. **Fail-open в `_live_protect_ok`**: при неудачном VirtualQueryEx кандидат
   пропускается — пещера может оказаться неexec и уронить игру execute-AV. Для
   кодовой пещеры в Rust осознанно выбрать fail-closed (или хотя бы логировать).
10. **Оффлайн-дамп `IMAGE_DUMP`** (`L:\re\dump\lu4_image_broker_open.bin`) может
    отсутствовать/устареть: оффлайн-кандидаты проверяются вживую (нули+probe+protect),
    пустые отсекаются, дальше идёт живой поиск. В Rust живой поиск можно сделать
    основным, оставив оффлайн как ускорение только при наличии файла.
11. **Ключ inner-слоя читается вживую** в момент разбора (Python так делает): если за
    время в кольце Connection пересоздался, расшифровка старых записей по новому
    ключу даст мусор. Надёжнее: снимать key8 при poll по `conn` из кольца на тот
    момент и/или валидировать opcode после расшифровки; смена `CTX_RX_CONN` между
    poll и decode — красный флаг.
12. **Кольцо**: `tail` пишется в игру только при непустом результате poll и одним
    вызовом; ошибка посреди poll (битая длина) теряет локальный прогресс, игровой
    tail не сдвигается — записи прочитаются снова. Маркер переноса пишет
    `seq = FRAMES+1`, не инкрементируя счётчик. Все указатели — u32 с врап-арифметикой.
13. **`seal_python`**: заголовок не шифруется; стабильность ctr проверяется 5
    перечитываниями `conn+0x58..0x68`; запись `conn+0x60` происходит после шифрования
    (при её неудаче шифротекст выбрасывается, счётчик игры остаётся согласованным).
14. **Shell-режим без conn**: `send_sealed(shell, conn=None)` не затирает
    `CTX_REALCONN` — в Rust всегда писать актуальный conn (или 0; тогда шеллкод
    отправит payload без inner-слоя — только если это осознанно).
15. **`send` не ждёт idle**: нет проверки, что предыдущая транзакция завершена
    (`ACK==0 && TRIGGER==0`), и нет сброса `CTX_ARMED`/`REALCONN`. Гонка с предыдущей
    отправкой перезапишет фрейм. Минимум — дождаться idle перед записью фрейма;
    проверить гонки с `CTX_LOCK` живьём (открытый вопрос из HANDOFF).
16. **`ok=True` ≠ «показано в игре»**: `CNT_OK` инкрементируется и при `send()==-1`;
    критерий только `ret==len && went`. Антифлуд чата не подтверждён.
17. **Счётчик `CTX_SEND_OK`** может переполниться/совпасть при нескольких транзакциях
    за опрос (2 мс) — для GUI-сценария (ручные отправки) приемлемо.
18. **Расхождения с имеющимся Rust-каркасом**: `frame::parse_frames` требует
    `total>=3` (Python допускает пустой payload при `total==2`); `packets::build_chat`
    дополнительно запрещает встроенный `'\0'` (Python — нет) и считает кодовые
    единицы UTF-16 (Python — байты UTF-16LE, по сути то же). Синхронизировать
    осознанно при подключении живого бэкенда.
19. **Snapshot-сервер** (`127.0.0.1:8777`): логика остановки/восстановления в
    `mhy.opened` нужна только fallback-бэкенду mhyprot2. Для herz-only порта не
    портируется; `\\.\mhyprot2` и `\\.\intelkit449g` не конфликтуют.
20. **windows-sys**: в `Cargo.toml` сейчас минимум фич; для порта понадобятся
    kernel32 (CreateFileW/DeviceIoControl/VirtualQueryEx/Toolhelp/OpenProcess),
    advapi32 (SCM), psapi (EnumDeviceDrivers), ntdll (NtQueryInformationProcess) —
    добавить соответствующие features к `windows-sys =0.59`.

---

## 9. Предлагаемые Rust-модули (`lu4-debug/src/`)

Существующие `frame.rs`, `packets.rs`, `parsers.rs`, `kinds.rs`, `actions.rs`,
`backend.rs` (RecordSource/Worker) сохраняются; `frame`/`packets` дополняются
параметрами §7.1. Транспорт абстрагируется трейтом ради фейков в тестах (как
`WinDevice`/`KvcDevice` в Python).

```rust
// config.rs — все константы §1 (pub const), без логики
pub const MAX_FRAME: usize = 0xA00;
pub const CTX_SOCKET_PTR: usize = 0x018; /* …все CTX_*/CTX_RX_*/CONN_*… */

// win_device.rs — CreateFileW/DeviceIoControl, Drop=CloseHandle
pub trait IoctlDevice {
    fn ioctl(&mut self, code: u32, in_buf: &[u8], out_len: usize)
        -> Result<(Vec<u8>, u32), DevError>; // (bytes, win_err last_error)
}
pub struct WinDevice { /* HANDLE, path */ }
impl WinDevice { pub fn open(path: &str) -> Result<Self, DevError>; }

// herzdrv.rs — intelkit449g (§2.1)
pub struct HerzDrv<D: IoctlDevice> { dev: D, authed: bool, last_error: u32 }
impl<D: IoctlDevice> HerzDrv<D> {
    pub fn auth(&mut self) -> bool;
    pub fn info(&mut self) -> Option<IntelkitInfo>;
    pub fn lookup_pid(&mut self, pid: u32) -> bool;
    pub fn read(&mut self, pid: u32, addr: u64, size: usize) -> Option<Vec<u8>>;
    pub fn write(&mut self, pid: u32, addr: u64, data: &[u8]) -> bool;
    pub fn kread(&mut self, addr: u64, size: usize) -> Option<Vec<u8>>;
    pub fn phys(&mut self, pid: u32, addr: u64) -> Option<u64>;
    pub fn lookup_module(&mut self, name: &str) -> Option<(u64, u64)>; // (base,size)
    pub fn alloc(&mut self, pid: u32, size: u64) -> Option<(u64, u64)>;
}
pub fn ensure_whitelisted() -> bool; // %TEMP%\hbwl.dll, §3

// rtcore.rs — RTCore64 (§2.2), только kernel-VA по валидным страницам
pub struct RTCore<D: IoctlDevice> { dev: D, last_error: u32 }
impl<D: IoctlDevice> RTCore<D> {
    pub fn read(&mut self, addr: u64, size: u32) -> Option<u32>;  // size 1|2|4
    pub fn write(&mut self, addr: u64, value: u32, size: u32) -> bool;
    pub fn read32/read16/read8, write32/write16/write8(&mut self, …);
    pub fn read64(&mut self, addr: u64) -> Option<u64>;
    pub fn write64(&mut self, addr: u64, value: u64) -> bool;
    pub fn read_bytes(&mut self, addr: u64, size: usize) -> Option<Vec<u8>>;
}

// loader.rs — SCM + DSE (§3); KernelMem абстрагирует RTCore для тестов
pub trait KernelMem { fn read_bytes(&mut self, a: u64, n: usize) -> Option<Vec<u8>>;
                      fn read64(&mut self, a: u64) -> Option<u64>;
                      fn write64(&mut self, a: u64, v: u64) -> bool; }
pub struct WinServices; // state/start/stop(name, timeout) -> Result<_, LoaderError>
pub fn module_bases() -> HashMap<String, u64>;            // EnumDeviceDrivers
pub struct PeInfo { base: u64, size_of_image: u32, sections: Vec<KernelSection>,
                    export_rva: u32, export_size: u32, /* … */ }
pub fn parse_pe(rd: &mut dyn KernelMem, base: u64) -> Result<PeInfo, LoaderError>;
pub fn export_lookup(rd: &mut dyn KernelMem, base: u64, info: &PeInfo,
                     name: &str) -> Option<u32>;           // RVA
pub fn find_seci_slot(rd: &mut dyn KernelMem, nt_base: u64, ci_base: u64,
                      nt: &PeInfo, ci: &PeInfo) -> Result<u32, LoaderError>;
pub struct DsePatch { /* guard: restore в Drop */ }
pub fn disable_dse(rd: &mut dyn KernelMem, nt_base: u64, ci_base: u64)
    -> Result<(u64 /*slot*/, u64 /*orig*/), LoaderError>;
pub fn load_intelkit(rd: Option<&mut RTCore<WinDevice>>, services: &WinServices)
    -> Result<LoadReport, LoaderError>;

// game.rs — процесс игры поверх HerzDrv (§2.3, mhy.Game без snapshot-логики)
pub struct Game<D: IoctlDevice> { pub pid: u32, backend: HerzDrv<D> }
impl<D: IoctlDevice> Game<D> {
    pub fn image_base(&self) -> Result<u64, MhyError>;
    pub fn module(&mut self) -> Option<(u64, u64)>;                 // lu4.bin из Ldr
    pub fn read(&mut self, addr: u64, size: usize) -> Option<Vec<u8>>;
    pub fn must_read(&mut self, addr: u64, size: usize) -> Result<Vec<u8>, MhyError>;
    pub fn write(&mut self, addr: u64, data: &[u8]) -> bool;
    pub fn u32(&mut self, addr: u64) -> Result<u32, MhyError>;
    pub fn u64(&mut self, addr: u64) -> Result<u64, MhyError>;
    pub fn aob_scan(&mut self, pat: &[u8], mask: Option<&[u8]>, limit: usize)
        -> Result<Vec<u64>, MhyError>;
    pub fn scan_range(&mut self, base: u64, size: u64, pat: &[u8],
                      mask: Option<&[u8]>, limit: usize) -> Vec<u64>;
    pub fn region_info(&self, addr: u64) -> Option<(u64, u64, u32, u32)>; // (base,size,prot,type)
    pub fn regions(&mut self) -> Vec<(u64, u64)>;                    // MEM_PRIVATE вне модуля
    pub fn probe_writable(&mut self, addr: u64, size: usize) -> bool;
    pub fn resolve_export(&mut self, dll: &str, func: &str) -> Result<u64, MhyError>;
}
pub fn find_game_pid() -> Option<(u32, String)>;
pub fn pid_alive(pid: u32) -> bool;
// внутри: get_peb / get_image_base / enum_modules_ldr (§2.3)

// pe.rs — оффлайн образ (пещеры из дампа, тесты)
pub fn aob_scan(data: &[u8], pat: &[u8], mask: Option<&[u8]>, limit: usize) -> Vec<usize>;
pub struct Image { /* data, sections, linear */ }
impl Image { pub fn load(path: &Path, linear: bool) -> Result<Self, PeError>;
             pub fn find_zero_runs(&self, min_len: usize, executable: Option<bool>,
                                   writable: Option<bool>) -> Vec<(u32, usize, String)>; }

// resolve.rs — §4 (только чтение)
pub fn sections(g: &mut Game<impl IoctlDevice>) -> Result<Vec<(u32, u32, u32)>, ResolveError>;
pub fn find_send_hook(g: &mut Game<impl IoctlDevice>, force: bool) -> Result<u64, ResolveError>;
pub fn find_encrypt_fn(g: &mut Game<impl IoctlDevice>) -> Result<u64, ResolveError>;
pub fn find_conn_vtable(g: &mut Game<impl IoctlDevice>) -> Result<u64, ResolveError>;
pub fn find_connection(g: &mut Game<impl IoctlDevice>, vtable: Option<u64>,
                       limit: usize, heap: bool) -> Option<u64>;
pub fn find_socket_ptr(g: &mut Game<impl IoctlDevice>, conn: u64) -> Result<u64, ResolveError>;
pub struct Diagnose { image_base: u64, hook: Option<u64>, encrypt_fn: Option<u64>,
                      vtable: Option<u64>, connection: Option<u64>, sock_ptr: Option<u64>, /* + ошибки */ }
pub fn diagnose(g: &mut Game<impl IoctlDevice>, heap: bool) -> Diagnose;

// shellcode.rs — resident/build.py (§1.2, §5): include_bytes! + bind
pub struct Shellcode { code: &'static [u8], ctx_patch: usize, target_patch: usize,
                       prologue_patch: usize, prologue: &'static [u8] }
impl Shellcode {
    pub fn type2() -> Shellcode;  // маркеры пересчитываются и проверяются на уникальность
    pub fn recv() -> Shellcode;
    pub fn bind(&self, ctx: u64, hook: u64) -> Vec<u8>;
}

// hooks.rs — resident/install.py + recv_install.py (§5)
pub struct SendLayout { pub hook: u64, pub cave: u64, pub ctx: u64, pub code_len: usize }
pub struct RxLayout { /* то же */ }
pub struct SendState { pid: u32, base: u64, hook: u64, cave: u64, ctx: u64, code_len: usize,
                       orig: String, patch: String, send_fn: u64, conn: u64,
                       wrapper: u64, sock_ptr: u64, created: f64 }        // serde(JSON)
pub struct RxState { pid: u32, base: u64, hook: u64, cave: u64, ctx: u64,
                     code_len: usize, orig: String, patch: String, created: f64 }
pub fn pick_region(g: &mut Game<impl IoctlDevice>, need: usize, executable: bool,
                   writable: bool, probe: bool) -> Result<u64, InstallError>;
pub fn install_send(g: &mut Game<impl IoctlDevice>, force: bool) -> Result<SendLayout, InstallError>;
pub fn install_recv(g: &mut Game<impl IoctlDevice>, force: bool) -> Result<RxLayout, InstallError>;
pub fn uninstall_send(g: &mut Game<impl IoctlDevice>, st: &SendState) -> Result<(), InstallError>;
pub fn uninstall_recv(g: &mut Game<impl IoctlDevice>, st: &RxState) -> Result<(), InstallError>;
pub fn ensure_socket(g: &mut Game<impl IoctlDevice>, ctx: u64,
                     st: Option<&mut SendState>) -> Result<u64, InstallError>;
pub fn find_socket(g: &mut Game<impl IoctlDevice>) -> Result<(u64, u64, u64), InstallError>;

// recv.rs — §6
pub struct RxFrame { pub seq: u32, pub ctr: u64, pub data: Vec<u8> }
pub fn poll(g: &mut Game<impl IoctlDevice>, ctx: u64, limit: usize) -> Result<Vec<RxFrame>, RecvError>;
pub fn drain(g: &mut Game<impl IoctlDevice>, ctx: u64) -> Result<Vec<RxFrame>, RecvError>;
pub fn stats(g: &mut Game<impl IoctlDevice>, ctx: u64) -> Result<RxStats, RecvError>;
pub fn reset_reader(g: &mut Game<impl IoctlDevice>, ctx: u64) -> Result<(), RecvError>;
pub fn peek_buffer(g: &mut Game<impl IoctlDevice>, conn: u64) -> Vec<u8>; // fallback B

// inner.rs — §6.3
pub fn frame_key(key8: &[u8; 8], ctr: u64) -> [u8; 16];
pub fn decrypt_payload(cipher: &[u8], key16: &[u8; 16]) -> Vec<u8>;
pub fn encrypt_payload(plain: &[u8], key16: &[u8; 16]) -> Vec<u8>;
pub fn decrypt_with_key8(cipher: &[u8], key8: &[u8; 8], ctr: u64) -> Vec<u8>;

// sender.rs — §7
pub struct SendResult { pub ok: bool, pub send_ret: i32, pub dt_ms: f64,
                        pub ack: u32, pub phase: u32, pub err: u32, pub went: bool }
pub enum SealMode { Shell, Python }
pub fn send(g: &mut Game<impl IoctlDevice>, ctx: u64, frame: &[u8]) -> Result<SendResult, SendError>;
pub fn seal_python(g: &mut Game<impl IoctlDevice>, conn: u64, frame: &[u8]) -> Result<Vec<u8>, SendError>;
pub fn send_sealed(g: &mut Game<impl IoctlDevice>, ctx: u64, frame: &[u8],
                   conn: Option<u64>, mode: SealMode) -> Result<SendResult, SendError>;
pub fn counters(g: &mut Game<impl IoctlDevice>, ctx: u64) -> Result<Counters, SendError>;

// live_worker.rs — интеграция с backend::RecordSource (GUI):
// отдельный поток владеет Game+устройствами; install_send/install_recv при старте
// (или reuse валидного state), цикл drain -> inner::decrypt_with_key8(payload,
// key8 из conn+0x48, frame.ctr) -> RecordSource(Server, plain_payload);
// успешный send -> локальное эхо Record(Client, frame[2..]) в UI (в Python npy эха нет).
```

Порядок внедрения: `config → win_device/herzdrv/rtcore → loader → game/pe →
resolve → shellcode/hooks → recv/inner → sender → live_worker`, с фейковыми
`IoctlDevice`/`KernelMem` в юнит-тестах по образцу Python `fakes.py`.
