# HERZBOT — ИНДЕКС АРТЕФАКТОВ РАЗБОРА

Начало: `HERZBOT_ANALYSIS_RU.md` — полный текстовый разбор механизма.

## Файлы (в L:\re\dzr)

### Документация
- **`HERZBOT_ANALYSIS_RU.md`** — ПОЛНЫЙ разбор: архитектура, inject, DSE-bypass,
  хуки, RC4, парсеры пакетов, античит, версии, выводы. ← читать первым
- **`HERZBOT_INDEX_RU.md`** — этот файл

### Бинарные артефакты
- `../reference/herzbot/herzbot_payload_ghidra.bin` (53.3 МБ) — дамп payload-DLL из памяти notepad,
  поправлены raw-указатели секций (raw=VA) → **грузится в Ghidra как обычный PE**,
  база `0x180000000`
- ~~`herzbot_payload_memdump.bin`~~ — удалён 2026-12-18 (копия ghidra-версии без правок PE)
- ~~`lu4_baseline.bin` / `lu4_now.bin`~~ — удалены (были привязаны к мёртвому PID 16048;
  переснимаются заново: `watch_hooks.py snap`)

### Данные
- `../reference/herzbot/herzbot_aob_sigs.json` — извлечённые AOB-сигнатуры (20 текстовых)
- `../reference/herzbot/herzbot_strings_ru.json` — 157 375 строк из дампа, сгруппированы по 227 тегам логов
- `seedmap_kernel.json` — seedmap драйвера mhyprot2

### Инструменты
- `watch_hooks.py` — **снять образ lu4 / найти хуки**:
  ```
  python watch_hooks.py snap --out lu4_now.bin   # снять "после" (текущий PID)
  python watch_hooks.py diff --a lu4_a.bin --b lu4_b.bin   # файлы переснимаются заново
  ```
  Дизассемблирует изменения через capstone (уже установлен).
- `mhyprot_reader.py` — ring0-ридер (драйвер mhyprot2)

## Восстановление окружения после ребута
1. `sc start mhyprot2` (нужен UAC)  — или PowerShell Start-Process ... -Verb RunAs
2. `python mhyprot_reader.py --save-seedmap` — пересоздать seedmap
   (автоматически всё сразу: `L:\re\dzr\price_searcher_v1\hot_start.cmd`, см. `price_searcher_v1\START_AFTER_REBOOT_RU.md`)
3. `python watch_hooks.py snap` — снять свежий baseline lu4 (PID и база меняются!)

## Ключевые факты (кратко)
- herzbot — **сетевой L2-бот**, не сканер структур по оффсетам.
- Инжектит payload (28.6→53 МБ DLL) в чужой процесс (notepad).
- Свой драйвер kvc.sys + DSE-bypass (подмена SeCiCallbacks::CiValidateImageHeader
  на ZwFlushInstructionCache) + logi_joy драйверы для инпута.
- Читает память античита active64.sys (PRProt), забирает его RC4-состояния,
  шлёт пакеты с тем же шифрованием → AC видит «легитимный» клиент.
- Игровые функции находит **AOB-сигнатурами** (Lu4ResolveEncryptFn/ConnVtable/SendAddr),
  ставит inline-хуки в .text (Lu4SendHook/ReadHook/BufferHook/DirectHook/CsLeaveHook, GFM-iat).
- Поддержка: Scryde(Lu4), RebornLegacy, TheBattleClub. Билд payload v1.0.79.
- Готовой таблицы оффсетов НЕТ — только AOB; живые RVA получаются диффом памяти.
