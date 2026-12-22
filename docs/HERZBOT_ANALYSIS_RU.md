# HERZBOT — полный разбор механизма работы
### (реверс-отчёт, 2026-12-18, v1.0.55 → внутри лежит билд v1.0.79)

Все данные получены из живого дампа payload-DLL бота, снятого из памяти
процесса-носителя через ring0-драйвер mhyprot2.

---

## 1. Что такое herzbot (архитектура одной картинкой)

```
herzbot.exe  (33.5 МБ, упакован, секции .herz0/.herz1/.herz2)
   │  launcher-фаза:
   │  EnumSuitableProcesses → выбирает "безобидный" процесс (notepad)
   │  ExtractPayloadDll  → распаковывает payload (28.6 МБ) в cache\*.dll
   │  SpawnElevatedNotepad / DoInject → LoadLibraryW в чужой процесс
   ▼
cache\<случайное_имя>.dll   ← payload, нативная x64 C++ DLL (53 МБ в памяти)
   экспорт: StartBot
   инжектится в notepad.exe (и другие жертвы), чтобы GUI жил вне игры
   │
   ├── kvc.sys   (свой драйвер)   ← чтение/запись kernel + user памяти, DSE-bypass
   ├── herz.sys  (свой драйвер)   ← основной бот-драйвер (bootkit-функции)
   ├── logi_joy_*.sys (Logitech)  ← легитимные драйверы для инжекта инпута
   │
   ▼ attach к игре (lu4.bin / Scryde / RebornLegacy / TheBattleClub)
   │
   ├── PRProt / active64.sys      ← античит Scryde (ActiveAnticheat) — БОТ ЕГО ЧИТАЕТ
   │
   ├── резолв игровых функций через AOB-сигнатуры (не статические оффсеты!)
   │      Lu4ResolveEncryptFn / Lu4ResolveConnVtable / Lu4ResolveSendAddr
   │
   ├── ставит inline-хуки в .text игры:
   │      Lu4SendHook, Lu4ReadHook, Lu4BufferHook, Lu4CsLeaveHook, GFM-iat
   │
   ├── перехват сетевых пакетов на уровне ПАМЯТИ ИГРЫ (send/recv буферов):
   │      Lu4PacketParser / ScrydePacketParser / RebornLegacyPacketParser
   │
   └── бот-логика: FarmingLoop, AttackProcess, Assist, Loot, Teleport,
          Party, Buff, Rest, Captcha, Telegram-уведомления, Lua-скрипты
```

**Ключевой вывод:** herzbot НЕ сканирует структуры игры по оффсетам (как CE/ReClass).
Он работает на уровне **сетевого протокола L2**: перехватывает исходящие/входящие
пакеты, расшифровывает их (RC4), парсит (`NpcInfo`, `UserInfo`, `StatusUpdate`,
`InventoryUpdate`, `MoveToLocation`...) и сам формирует/отправляет пакеты
(`SendPacket`, `FirePacketAsync`, `UseMagicSkill`, `AttackRequest`).
Мир для бота — это **снапшот из пакетов**, а не память игры.

---

## 2. Жизненный цикл запуска (по launcher-логу)

```
[23:54:54] ---- launcher start (pid=6024, admin=1)
[23:54:54] EnumSuitableProcesses: total=235, kept=90
[23:55:17] ExtractPayloadDll: cache\net_drv_5305.dll (28 615 168 bytes)
[23:55:17] SpawnElevatedNotepad: OK pid=15576
[23:55:17] DoInject: LoadLibraryW → 0xA7980000
[23:55:19] DoInject: OK
```

- `herzbot.exe` сам себя не оставляет в памяти надолго: payload живёт в
  **чужом процессе** (notepad), GUI — через D3D11-оверлей (см. импорты
  `D3D11CreateDeviceAndSwapChain`, `D3DCompile`, ImGui-строки).
- Имя DLL рандомизируется при каждом запуске (`ux_gfx_0e54`, `net_drv_5305`,
  `log_api_500d`, `drv_win_17b3`, `clr_crypt_6980`, `api_tel_095a`...) —
  антивирус по имени не найдёт.
- Внутри payload — **одна и та же DLL** (тот же размер/структура), имена
  меняются только на диске.

## 3. Как бот обходит защиту

### 3.1 Свой драйвер kvc.sys + DSE-bypass

Сообщения из дампа (подсистема `kvc_*`):

```
[kvc_dse] kernelBase=...
[kvc_dse] offline scanner did not find offsets — falling back to PDB
[kvc_dse] target(CiValidateImageHeader slot)=...
[kvc_dse] replacement(ZwFlushInstructionCache)=...
[kvc_dse] DSE OFF: CiValidateImageHeader → ZwFlushInstructionCache
[kvc_dse] WARN: failed to persist original callback; proceeding anyway
[kvc_dse] verification failed after write — HVCI blocking?
```

Что делает:
1. Достаёт **базу ntoskrnl** (через `EnumDeviceDrivers` + SeDebugPrivilege,
   либо офлайн-сканом, либо PDB с symbol-server).
2. Находит в `.data` ядра **`SeCiCallbacks`** — массив указателей на
   функции проверки подписи драйверов.
3. Подменяет слот `CiValidateImageHeader` на `ZwFlushInstructionCache`
   (безобидная функция, у которой тот же прототип вызова в этом контексте).
4. После этого DSE фактически **отключён** — можно `StartService` для
   своего неподписанного `kvc.sys`. (Есть restore — `[kvc_dse] DSE restored`.)
5. Патчит реестр: `VulnerableDriverBlocklistEnable = 0`.

Затем:
- **[kvc_ofs]** — офлайн-эвристика поиска оффсетов структур ядра.
- **[kvc_sym]** — качает PDB с Microsoft symbol server (WinHttp), кэширует,
  резолвит `SeCiCallbacks`, `ZwFlushInstructionCache` через `SymFromNameW`.

### 3.2 Чтение/запись памяти

```
[kvc_drv] CreateFile(\\.\...) failed, err=
[kvc_drv] DeviceIoControl(READ) failed at 0x
[kvc_drv] REFUSE READ non-kernel address 0x    ← защита от BSOD
[kvc_drv] REFUSE WRITE non-kernel address 0x
[DrvInit] CreateFile ok handle=0x...
[DrvInit] primary open failed err=2; retry via GLOBALROOT
```

Драйвер открывает `\\.\...` устройство и даёт операции:
- чтение любого user/kernel VA (через `MmCopyVirtualMemory` —
  в импортах payload есть `MmCopyVirtualMemory`, `ZwQueryVirtualMemory`,
  `PsGetProcessWow64Process`, `PsGetProcessImageFileName`, `ObReferenceObjectByName`,
  `IoCreateDriver` — всё это импортируется **самим kvc.sys**).
- **AOBScan прямо в ядре**: `[AOBScan] kernel scan empty, fallthrough...`,
  `[DiscoverUserState2] KernelAOBScan IOCTL failed` — значит IOCTL для
  скана памяти есть у самого драйвера.

### 3.3 Отношение с античитом (Scryde / ActiveAnticheat / PRProt)

Anti-cheat Scryde — это `PRProt` (драйвер `active64.sys`, сейчас RUNNING в системе).
Бот не «выключает» его, а **читает его память**:

```
[active64.sys resolved base=0x%llX size=0x%llX]
[active64-watch] перезагружен: было 0x...
active64.sys .data — читает ~18 МБ .data античита
active64 slots — таблица "слотов" (структур соединений, которые AC мониторит)
RC4 state#1/#2/#3 — сессионные RC4-ключи, которые AC хранит у себя
```

Бот находит в памяти active64.sys **RC4-состояния**, которые античит использует
для шифрования трафика, и **использует их же** для своих отправок — поэтому
античит видит пакеты бота как легитимные от клиента.

```
[DiscoverUserState2] FOUND user state#2 @0x...
[Lu4DirectHook][v2] DIAG FindAllStates: ... state#...
[Lu4CtrTrack] РАССИНХРОН RC4 state#1 — отслеживание счётчика пакетов
```

### 3.4 Инпут через Logitech

`logi_joy_bus_enum.sys`, `logi_joy_xlcore.sys`, `logi_joy_vir_hid.sys` —
легитимные подписанные драйверы Logitech G HUB, извлекаются из ресурсов бота
(`Logitech drivers from resources...`). Через их виртуальный HID-буст бот
генерирует **аппаратно-легитимные** события мыши/клавиатуры (не SendInput!),
которые античит считает реальным вводом. Требует, чтобы был запущен
«Logitech G Hub» с F12-биндом (см. строки).

---

## 4. Механизм инжекта в игру (самое интересное)

### 4.1 Резолв игровых функций через AOB (не оффсеты!)

Подсистема `Lu4DirectHook[v2]` работает так:

```
1. Lu4ResolveEncryptFn    — AOB-поиск функции шифрования lu4
2. Lu4ResolveConnVtable   — xref от encryptFn → vtable Connection
3. Lu4ResolveSendAddr     — xref от vtable → адрес Connection::Send
4. ws2_32!send            — резолв экспорта winsock
5. Проверка пролога send  — «пролог winsock!send чистый — хук AC не обнаружен»
```

Всё по **байтовым сигнатурам**, которые переживают обновления игры.
Статических оффсетов `image+0xNNNNN` у бота НЕТ — только AOB.

### 4.2 Инжект-хуки, которые ставит бот

| Хук | Что делает |
|---|---|
| `Lu4BufferHook` | AOB-поиск внутреннего сетевого буфера; шеллкод-трамплин |
| `Lu4SendHook` | перехват отправки пакета |
| `Lu4ReadHook` | перехват приёма |
| `Lu4DirectHook` | полный контроль `Connection::Send` (NtSuspendProcess для «заморозки» игры на момент патча!) |
| `Lu4CsLeaveHook` | хук выхода из CriticalSection (ntdll!RtlLeaveCriticalSection) — чтобы не ловить дедлоки при патче |
| `Lu4KernelSubmit` | отправка пакетов через **kernel-mode** (шёл пользовательский socket, но код шифрования работает в kernel через драйвер) |
| `Lu4BootkitRecv` / `BootkitRecvDecrypt` | расшифровка входящих через **bootkit** (herz.sys) |
| `GFM-iat` | патч IAT в lu4: подмена `MessageBoxA` на свой стаб (молчаливые алерты) |
| `GFM-guard` | «страж», следящий за своим же патчем (если античит откатил — перепатчивает) |
| `BohDirectHook` / `BohApcDH` | то же самое для **Boh** (другой сервер — RebornLegacy) через APC-инжект |

### 4.3 Шеллкод-транзакции (уникальный механизм)

```
[Lu4DirectHook][v2] install: шеллкод @ 0x...
[Lu4DirectHook][v2] phase1: шеллкод ушёл по спину через ...
[Lu4DirectHook][v2] phase1 TIMEOUT: shellcode did not fire in ...
[Lu4DirectHook][v2] NtSuspendProcess=0x...
[Lu4DirectHook][v2] OpenProcess(SUSPEND_RESUME, pid=...
```

Бот **замораживает** игру (`NtSuspendProcess`), пишет в её память шеллкод,
ждёт его исполнения (фаза 1), затем делает своё дело (фаза 2) и размораживает.
Это защищает от гонок с античитом: AC не видит «полусостояний».

---

## 5. Модель данных бота (пакеты → мир)

Строки-теги в дампе — парсеры пакетов:

```
[L3_ERASE] id=%d name='%s' npc=%d attackable=%d
[NpcInfoGate] отклонено протечек NpcInfo(0x01): +
attackable=%d dist=%.0f silence_ms=%lld pos=(%d,%d)
attackable=%d summoned=%d hidden=%d reason=%s
```

Мир бота — это **кэш сущностей**, наполняемый пакетами:

| Пакет | Что даёт |
|---|---|
| `NpcInfo` (0x01) | появление моба/NPC: id, имя, npc-id, attackable, координаты |
| `UserInfo` | данные своего персонажа |
| `StatusUpdate` | HP/MP/CP (свои и цели) |
| `MoveToLocation`, `MoveToPawn` | движение сущностей |
| `TargetSelected` | цель |
| `InventoryUpdate` | инвентарь |
| `AbnormalStatusUpdate`, `PartySpelled` | баффы |
| `PartySmallWindow*` | пати |
| `MagicSkillLaunched`, `UseMagicSkill` | касты |
| `SystemMessage` | события (смерть, дроп и т.д.) |

Бот знает и **клиентские** пакеты:
`MoveBackwardToLocation`, `RequestItemList`, `UseItem`, `CharacterCreate`,
`ProtocolVersion`, `EnterWorld`, `CharacterSelect`, `RequestUnEquipItem`,
`RequestDropItem`, `TradeRequest`, `SendTradeRequest`...

---

## 6. Криптография

| Компонент | Алгоритм | Где |
|---|---|---|
| Трафик L2 | **RC4** (3 состояния: state#1/2/3 — tx, rx, handshake) | из памяти active64.sys |
| `Lu4Key9` | 9-й байт ключа отслеживается отдельно | `key9=0x..`, `sbox=...` в логе |
| Лицензия | BCrypt (RSA/ECDSA?) | `BCryptVerifySignature`, `BCryptHash` |
| Гарантия отправки | `Lu4L2Verify` — прогон шифрования **дважды** (у клиента и у бота) и сверка | `[Lu4L2Verify] MISMATCH #` |
| Счётчик пакетов | `Lu4CtrTrack` — рация counter'а RC4 | `РАССИНХРОН RC4 state#1` |

Лог `log/lu4_say_sbox.log` (реальный, из прошлой сессии) показывает:
```
SAY ts=0x... sends=642 len=15 key=970861d6... key9=46 counter=97316ca101935c46
    i=7a j=b1 sbox=94c0fb533309... payload=0e3100310032003300000000000000
```
`payload` = `0E 31 00 31 00 32 00 33 00 00...` — это UTF-16LE "123" (chat say).
Бот перехватил **исходящий** чат-пакет и залогировал sbox-состояние RC4.

---

## 7. Версии и поддерживаемые серверы

| Поле | Значение |
|---|---|
| Билд payload | **v1.0.79** (свежее, чем папка v1.0.55) |
| Языки UI | EN / RU / ES (`VulnerableDriverBlocklist no encontrado...`) |
| Серверы | **Scryde (Lu4)**, **RebornLegacy**, **TheBattleClub** — 4 бекенда |
| Папка установки | `L:\re\herzbot\herz\v1.0.55\` |

Пакетные парсеры отдельно для каждой игры: `Lu4PacketParser`,
`ScrydePacketParser`, `RebornLegacyPacketParser`, `TheBattleClubPacketParser`.

---

## 8. Извлечённые AOB-сигнатуры

(полный список — `../reference/herzbot/herzbot_aob_sigs.json`; это байтовые паттерны из дампа,
часть — легитимные прологи, часть — паттерны хуков)

```
48 8B 59 40 48 89 6C 24 50 4C 89 74 24 58 0F 84      ← Connection vtable deref
41 8B 00 45 32 D2 45 33 C9 4C 8B D9 85 C0 7E 28      ← RC4 sbox access
48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 41 56 41 57 48 81 EC 80 00 00 00 48 8B
4C 8B 74 24 58 48 8B 6C 24 50 48 85 DB 74 1A
40 55 56 57 41 54 41 55 41 56 41 57 48 81 EC 10 01 00 00
48 8D B3 00 00 01 00 8B 0E 83 C1 FE 89 4C 24 40 85 C9 0F 8E
```

Только 20 AOB-строк в текстовом виде. Остальные сигнатуры — **бинарные**,
зашиты в код (массивы байтов), из дампа их вытащить сложнее — нужно
смотреть код, который передаёт их в `AOBScan`.

---

## 9. Артефакты на диске (L:\re\dzr)

| Файл | Размер | Что это |
|---|---|---|
| `../reference/herzbot/herzbot_payload_ghidra.bin` | 53.3 МБ | **готовый для Ghidra PE** (raw=VA; дамп из памяти notepad) |
| `../reference/herzbot/herzbot_aob_sigs.json` | 1 КБ | извлечённые AOB-сигнатуры |
| `watch_hooks.py` | — | snap/diff + разбор хуков через capstone |
| `seedmap_kernel.json` | — | seedmap mhyprot2 (валидна до ребута) |

> Примечание (2026-12-18): сырой `herzbot_payload_memdump.bin`, `lu4_baseline.bin`,
> `lu4_now.bin`, `lu4_baseline_meta.json` удалены при чистке — baseline был привязан
> к мёртвому PID 16048, переснимается через `watch_hooks.py snap`.

Путь до игры: `L:\l2\lu4\Liberta Ultimata 4\lu4\binaries\win64\lu4.bin`
Сам lu4.bin на диске тоже **упакован** (raw .text = 0) — статический анализ
невозможен без дампа.

---

## 10. Как вытащить «готовые оффсеты» из herzbot — вывод

1. **Готовой таблицы `game.exe + 0xNNNN` у бота НЕТ.** Он ищет всё через
   AOB при каждом запуске. Это защита от «протухания» оффсетов.
2. Но: после установки хуков в памяти lu4 лежат **живые адреса**:
   - `E9 rel32` патчи в `.text` — точки хуков;
   - шеллкоды-трамплины в выделенной памяти;
   - изменённые слоты в `.data` (connection, RC4 state, socket).
3. Метод получения: **дифф образа lu4 до/после запуска бота**
   (`watch_hooks.py snap` → запустить бота → `watch_hooks.py diff`).
   Каждый diff — это точный RVA, куда бот поставил хук = искомый оффсет.
4. Привязка к функциям: дизасм (capstone в `watch_hooks.py`) покажет,
   какая функция пропатчена (`Connection::Send`, encrypt fn и т.д.)
5. Сам набор AOB-сигнатур бота (что именно он ищет) — в коде дампа,
   достаётся через Ghidra: искать вызовы `AOBScan`/`KernelAOBScan`
   и анализировать массивы байтов перед вызовом.

---

## 11. Риски/ограничения анализа

- Дамп payload — снимок ОДНОГО запуска; имена/адреса DLL меняются,
  но код одинаковый.
- ~~`lu4_baseline.bin`~~ был привязан к PID 16048 и базе `0x7FF6C3050000`; удалён,
  после рестарта игры нужно переснимать (`watch_hooks.py snap --out ...`).
- Драйвер `mhyprot2` — тоже BYOVD (уязвимый драйвер Gigabyte); после
  перезагрузки ПК нужно переснять seedmap (`mhyprot_reader.py --save-seedmap`).
- `active64.sys` (PRProt) работает в системе прямо сейчас — бот может
  обнаружить наш ридер так же, как мы читаем его.

---

*Составлено на основе: launcher-лога, дампа payload v1.0.79, анализа
импортов, строк логов, kvc-подсистемы, крэш-дампов 11/16 декабря,
Frida-логов сентября (0 NtReadVirtualMemory / 0 MiniDumpWriteDump —
подтверждает kernel-путь), и живого состояния системы.*
