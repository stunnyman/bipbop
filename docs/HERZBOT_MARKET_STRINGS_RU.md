# Рынок/витрины herzbot и LU4: файловая разведка

Область проверки: только локальные файлы; Ghidra/игра недоступны. Строки JSON нумеруются как `группа[индекс с нуля]`, с указанием номера строки самого JSON. JSON содержит `total_strings: 157375` и объект `groups` (227 групп; файл: строки 1–4, 1351–1352). В нём у строк нет адресов/opcode.

## 1. Строки herzbot, связанные с рынком/пакетами

Критерий: регистронезависимый поиск подстрок по пользовательскому перечню; сюда включены все его совпадения. Большинство совпадений — случайные общие слова (`restore`, `popup` и т.п.), это не свидетельство функционала рынка.

| Строка JSON | Группа[индекс] | Точный текст |
|---:|---|---|
| 224 | InstallHooks[4] | `[InstallHooks] Restored RECV ring from marker: 0x` |
| 225 | InstallHooks[5] | `[InstallHooks] Restored SEND ring from marker: 0x` |
| 297 | kvc_dse[16] | `[kvc_dse] Restore: driver not open` |
| 298 | kvc_dse[17] | `[kvc_dse] already restored` |
| 299 | kvc_dse[18] | `[kvc_dse] cannot restore: no saved original in registry (only reboot helps)` |
| 301 | kvc_dse[20] | `[kvc_dse] restore verification failed` |
| 302 | kvc_dse[21] | `[kvc_dse] DSE restored` |
| 469 | SWEEP[4] | `[SWEEP] SKIP: npcTypeId=0 (entity likely despawned)` |
| 662 | popup[3] | `[popup] ClosePopupToLevel(%d), restore_under=%d` |
| 716 | TalkToNpc[0] | `[TalkToNpc] ForceChangeTarget failed` |
| 717 | TalkToNpc[1] | `[TalkToNpc] timeout (` |
| 718 | TalkToNpc[2] | `[TalkToNpc] NpcHtmlMessage received in ` |
| 719 | TalkToNpc[3] | `[TalkToNpc] NpcHtmlMessage ignored (wrong target: 0x` |
| 728 | PruneStale[0] | `[PruneStale] L3_ERASE id=%d name='%s' npc=%d attackable=%d hidden_ms=%lld silence_ms=%lld pos=(%d,%d) pl=(%.0f,%.0f)` |
| 729 | PruneStale[1] | `[PruneStale] L1_HIDE id=%d name='%s' npc=%d attackable=%d dist=%.0f silence_ms=%lld pos=(%d,%d) pl=(%.0f,%.0f)` |
| 730 | PruneStale[2] | `[PruneStale] L2_HIDE id=%d name='%s' npc=%d attackable=%d silence_ms=%lld dist=%.0f pos=(%d,%d) pl=(%.0f,%.0f)` |
| 760 | focus[2] | `[focus] NavRestoreLayer: from "%s" to SetNavWindow("%s")` |
| 767 | selection[2] | `[selection] EndMultiSelect: Reset RangeSrcItem.` |
| 768 | selection[3] | `[selection] EndMultiSelect: Reset NavIdItem.` |
| 781 | CollectLoot[1] | `[CollectLoot] Picking itemId=` |
| 790 | MarkPhantom[0] | `[MarkPhantom] SKIP id=%d name='%s' npc=%d attackable=%d summoned=%d hidden=%d reason=%s` |
| 792 | MarkPhantom[2] | `[MarkPhantom] MARKED id=%d name='%s' npc=%d attackable=%d pos=(%d,%d)` |
| 796 | WriteDamageAggro[1] | `[WriteDamageAggro] attacker=%d name='%s' npc=%d attackable=%d summoned=%d hidden=%d dmg=%d` |
| 782 | CollectLoot[1] | `[CollectLoot] Picking itemId=` |
| 877 | PickupItem[0] | `[PickupItem] Server refused pickup objId=` |
| 878 | PickupItem[1] | `[PickupItem] Timeout picking objId=` |
| 881 | CollectLootInCombat[0] | `[CollectLootInCombat] Picking itemId=` |
| 885 | ClickHtmlLinkByText[0] | `[ClickHtmlLinkByText] link not found: ` |
| 886 | ClickHtmlLinkByText[1] | `[ClickHtmlLinkByText] bypass=` |
| 890 | getEntity[1] | `[getEntity] PHANTOM_CLEAR id=%d name='%s' npc=%d attackable=%d` |
| 898 | writeDeleteObject[1] | `[writeDeleteObject] id=%d name='%s' npc=%d attackable=%d hidden=%d wasTarget=%d` |
| 1011 | UseItemByTemplateId[0] | `[UseItemByTemplateId] Item with templateId=` |
| 1041 | writeNpcInfo[0] | `[writeNpcInfo] REJECT id=` |
| 1053 | writeMyTargetSelected[0] | `[writeMyTargetSelected] confirmed_target=%d in_entities=%d prev_target=%d` |
| 1056 | World[0] | `[World] NPC: ` |
| 1266 | lua_dialog_find[0] | `[lua_dialog_find] string.find error: ` |

Примечание: поиск по каждой строке JSON дал 32 совпадения, выше перечислены совпадения без искусственного удаления общих слов (совпадение `item` в `itemId` и `restore` в любом регистре тоже засчитывается; повторный `CollectLoot` в выводе команды был дубликатом, здесь указан один раз). Важные лог/пакетные строки, хотя они не попали в подстрочный фильтр, находятся в JSON: `TalkToNpc` выше; `[PktRecv] op=0x` (JSON строка 965, группа PktRecv[0]); `[PktRecv][EX] op=0x` (966, PktRecv[1]); `[AC/diag] op=0x%02X len=%u ...` (949, AC/diag[0]) и вариант `b24=n/a` (950); `[BOT/plain] op=0x%02X len=%u ` (1086); `[CLIENT/plain] op=0x%02X len=%u ` (1191); `[SERVER/plain] op=0x%02X len=%u ` (1221). Данные форматы показывают логирование opcode/длины, но не дают кодов торговых сообщений или схемы payload.

В точных ключевых строках JSON нет `PrivateStore`, `SellList`, `BuyList`, `RequestBuyList`, `MultiSell`, `WTS`, `WTB`, `auction` или торговых шаблонов. Это только отсутствие совпадения в извлечённых строках, не доказательство отсутствия парсера.

## 2. Файлы packets*.txt и поиск по деревьям

В `L:\re\ghidra-mcp` обнаружены `packets.txt`, `packets11000.txt`, `packets11000_2.txt`, `packets2106_1.txt`; размеры соответственно 10402, 10402, 10402, 10251 байт. Это текстовые hexdump-списки: например `packets.txt:1` — `00000000  0D 00 45 C2 06 00 00 01  00 00 00 7D AB 12 00`, строки 3–5 — аналогичные короткие байтовые блоки, далее блоки с offset `00000000`, `00000010` и т.д. Это не имена сообщений и не декодированные таблицы opcode. У первых трёх совпадают размер и содержимое по структуре/префиксу; простое текстовое сканирование четырёх файлов на `PrivateStore|SellList|BuyList|RequestBuyList|store list|0x1B|0x0F` не нашло ни одной строки. Следовательно, по этим hexdump нельзя приписать Interlude/LU4 opcode `PrivateStoreListSell/Buy`; совпадение байта внутри сырого потока само по себе не устанавливает opcode (возможно шифрование/фрагментация).

Поиск по `*.md, *.json, *.py, *.txt` под `L:\re\ghidra-mcp` и `L:\re\dzr` нашёл прямые упоминания в `../bipbop/docs/HERZBOT_LU4_PARSER_RU.md:27`, `market_db.py:6`, `MARKET_HANDOFF_RU.md:106,128,184`, `probe_trader.py:5`. Существенные фрагменты:

* `../bipbop/docs/HERZBOT_LU4_PARSER_RU.md:27`: прошлый поиск строк в payload не нашёл `BuyList`, `SellList`, `PrivateStore`, `WTS`, `WTB`; это оговорено как отрицательный результат string-search, не доказательство отсутствия бинарного парсера.
* `market_db.py:6`: `store_kind: 'sell' - ... (RequestBuyList / BuyList)` — терминология модели данных/комментария, не подтверждение LU4 opcode.
* `MARKET_HANDOFF_RU.md:106`: открытие магазина → клиент шлёт `RequestBuyList`, получает `BuyList`; `:128` описывает предлагаемый сетевой путь — самому посылать RequestBuyList и ловить BuyList recv-хуком.
* `MARKET_HANDOFF_RU.md:184`: `BuyList (0x1B/0x0F?)` прямо отмечен как предположение и требует проверки.
* `probe_trader.py:5`: комментарий о том, что BuyList приходит при открытии окна (формулировка в файле; не opcode proof).

Важный найденный дополнительный документ `../bipbop/docs/HERZBOT_LU4_PARSER_RU.md` даёт точные ограничения: строки 5, 9–23 указывают, что Ghidra не предоставила decompile/switch; частичная карта opcode: `0x0c -> writeNpcInfo` (стр. 13), `0x18 -> writeStatusUpdate` (14), `0x23 -> writeTargetSelected` (16), `0xb9 -> writeMyTargetSelected` (19), `0x2f` — путь MoveToLocation без точного handler (17). Торговые opcode не установлены (стр. 21, 25–27). Запрошенные следующие шаги — декомпиляция parser/switch и writer-ов (стр. 45–50).

## 3. Уже зафиксированное и пробелы в документах

`HERZBOT_ANALYSIS_RU.md`:

* Строки 36–48: заявлены `Lu4PacketParser` и другие парсеры; модель — перехват/расшифровка входящих и исходящих пакетов; перечислены `InventoryUpdate` и `TradeRequest/SendTradeRequest` (232–235). Это высокоуровневый обзор, не таблица LU4 торговых opcode.
* 160–188: описание AOB-resolve и хуков `Lu4SendHook`, `Lu4ReadHook`, `Lu4BufferHook`, `Lu4DirectHook`, `Lu4KernelSubmit`, `Lu4BootkitRecv`.
* 206–235: список общих packet handlers/types и assertion, что видимый мир строится из пакетного snapshot; торговые списки в перечне отсутствуют.
* 268–269: перечислены отдельные парсеры по серверным backend.

`MARKET_HANDOFF_RU.md`:

* 102–113: согласно текущему исследованию, появления `NpcInfo/UserInfo` дают актор/имя/координаты/вывеску, цены — только в открытом окне после RequestBuyList/BuyList. Это наблюдение/модель из handoff, не подтверждение opcode.
* 115–128: locality эксперимент отрицателен; лоты не соседствуют с акторами, предлагаются harvest кликами или сетевой путь.
* 164–176: незавершённые вопросы: тест nearby/grab вывесок оборвался; связь имени продавца с лотами по памяти не работает; buy/craft не различены; формат FText заголовка не разобран.
* 180–189: фаза 3C формулирует гипотезу о BuyList при появлении торговца и явно требует проверить, шлёт ли сервер его заранее; упоминание `0x1B/0x0F?` не является фактом.

Пробелы/неподтверждённое: нет подтверждённых LU4 opcode `PrivateStoreListSell/Buy`, `RequestBuyList`/`BuyList`; нет схемы полей, длины/количества записей и parser case; не доказано получение витрин превентивно без открытия окна; payload strings не содержат явных торговых имён; стандартные Interlude opcode нельзя переносить на LU4 без анализа dispatcher. В `../bipbop/docs/HERZBOT_LU4_PARSER_RU.md:41` есть расхождение общего обзора (NpcInfo 0x01) с LU4 binding 0x0c, и документ предписывает сверить исходный switch.

## 4. Практический вывод

Готовый парсер витрин по доступным строкам/документам подтвердить нельзя. Возможность его наличия в бинарном payload не исключена: строки сообщений могли отсутствовать, а `../bipbop/docs/HERZBOT_LU4_PARSER_RU.md:27` специально предупреждает об этом. Наиболее пригодные точки интеграции для собственного исследовательского парсера:

1. Сетевой capture на `Lu4ReadHook`/`Lu4BufferHook` и `PktRecv`/`SERVER/plain` — сырые/расшифрованные opcode и payload; JSON содержит соответствующие logging templates на строках 965–966, 1221.
2. Полный dispatcher `FUN_7ffa843452c0`, вызываемый из `PktRecv FUN_7ffa8434dfa0` (parser doc: строки 9, 47–50): извлечь switch/jump-table, затем проследить неизвестный case и packet cursor. Это основной путь выяснить BuyList структуру, не гадать по хроникам.
3. HTML-диалог: JSON фиксирует `[TalkToNpc] NpcHtmlMessage received in ` (718) и `[ClickHtmlLinkByText] bypass=` (886), а также ошибку поиска ссылки (885). Это может пригодиться для навигации NPC-диалогами/открытия торговых окон, но само по себе не является парсером списка лотов.
4. Имена предметов/NPC: проектные артефакты `item_names.json` и `npc_merchants.csv` упомянуты в `MARKET_HANDOFF_RU.md:66–70,193–200`; их можно использовать как внешние справочники при декодировании itemId/NPC, но не дают сетевую схему.
5. Для actor/NPC идентификации пригодны `writeNpcInfo` (LU4 `0x0c` — `../bipbop/docs/HERZBOT_LU4_PARSER_RU.md:13`) и логи `World/NPC`, `TalkToNpc`; поля writer-а и формат NpcInfo остаются неизвестными.

### Источники

`L:\re\dzr\herzbot_strings_ru.json`; `L:\re\dzr\HERZBOT_ANALYSIS_RU.md`; `L:\re\dzr\../bipbop/docs/HERZBOT_LU4_PARSER_RU.md`; `L:\re\dzr\MARKET_HANDOFF_RU.md`; `L:\re\dzr\market_db.py`; `L:\re\dzr\probe_trader.py`; `L:\re\ghidra-mcp\packets*.txt`.
