# Активное окно: сводный ресёрч (lu4.bin + herzbot)

Дата: 2026-12-25. Ветка: `research/active-window`.

Проблема: Type2/Type1-хук на `Connection::Send` срабатывает только когда игра сама
вызывает `Connection::Send`. При неактивном/свёрнутом окне игра перестаёт его
вызывать, триггер висит до таймаута 5 с. Прошлый вариант (`SetForegroundWindow` /
`ShowWindow(SW_RESTORE)`) возвращал фокус окну игры и **забирал фокус у
пользователя** — нельзя работать в других окнах.

Цель: заставить игру **думать**, что она активна/на переднем плане, не забирая
реальный фокус.

## 1. Что найдено в дампе `lu4_image_broker_open.bin`

Дамп от 2026-12-19 (билд игры 2026-12-22), смещения могут немного отличаться;
адреса искать AOB-сканом, не хардкодить RVA.

### 1.1 `Connection::Send` — это RVA `0x12c8c60`

AOB пролога `40 55 56 57 41 54 41 55 41 56 41 57 48 81 EC 10 01 00 00`
встречается дважды:

- `0x12c8c60` — настоящий `Connection::Send` (3047 ссылок из таблиц/viable);
- `0x2747ce0` — не сеть: рядом строка `r.PSOPrecache.PrecacheAlphaColorChannel`
  (PSO precache), совпал только общий UE-пролог.

Прямой вызывающий `Connection::Send` один: `0x324a8bd` внутри обёртки
`0x324a850` (виртуальный метод, 181 ссылка из таблиц).

Логика обёртки `0x324a850` (что должно выполниться перед вызовом `0x12c8c60`):

```
test dword [rdx+0xb0], 0x400   ; или
cmp  dword [rdx+0x68], 0       ; если оба 0 -> return (не шлём)
movzx esi, byte [0x812f112]    ; глобальный байт-флаг
call 0x3243c10                 ; получить объект (world/net?)
  if rax != 0: call 0x3d218c0(rax)  ; проверка (local/net ready)
  если true ИЛИ sil != 0 -> идём на отправку
иначе: eax = [rdi+8] >> 4; if !(al&1) -> return
cmp byte [0x822aca0], 0        ; если != 0 -> return (не шлём)
call 0x12c8c60
```

- `0x812f112` — глобальный bool с getter/setter `0x12c5a40`/`0x12c5a60`
  (в дампе 0), ещё читается в `0x34695b8`, `0x347a0b0`, `0x37b2ada`.
- `0x822aca0` — глобальный байт-флаг (14 ссылок): пишется в `0x11ea580`,
  `0x11ea6dd` (функция `0x11e9ef0` — тик/цикл Slate/движка: читает старый
  флаг, ставит 1, восстанавливает — похоже на реентерабельность/«tick идёт»).
  При `!= 0` отправка пропускается.

### 1.2 `FWindowsPlatformApplicationMisc::IsThisApplicationForeground`

RVA `0x1353b60`:

```
sub rsp, 0x28
call [GetForegroundWindow]
mov rcx, rax
lea rdx, [rsp+0x30]
call [GetWindowThreadProcessId]
call [GetCurrentProcessId]
cmp dword [rsp+0x30], eax
sete al
add rsp, 0x28
ret
```

- Единственный прямой вызов — `0x484024a` внутри функции `0x483fed0`
  (цикл сообщений Windows / tick: строки `bForceMessageLoop`,
  `MinMessageLoopHertz`, `MaxForcedMessageLoopHertz`).
- Результат сохраняется в `[rbp+0x132]`; далее
  `al = ([rbp+0xf0] > 0 && [rbp+0x132])`, и если `!r15 && !bl && al` —
  выполняется обработка/тик окон. Т.е. при не-foreground цикл сообщений/Slate
  перестаёт нормально тикать → игра реже/перестаёт вызывать `Connection::Send`.
- Адрес `0x1353b60` также кладётся в таблицу указателей `0x81247a0` через
  `0x1359930`.

### 1.3 `FWindowsWindow::IsForegroundWindow`

RVA `0x136a540`: `GetForegroundWindow()` сравнивает с `[rbx+0x28]` (HWND окна).
Прямых E8-вызовов нет — вызывается виртуально через vtable (таблица
`0x64cf7e0`, слот +8). Рядом:
- `0x136a590` — `IsZoomed` (через `GetWindowPlacement`/thunk `0x63f61f8`);
- `0x136a5b0` — `IsIconic` (thunk `0x63f6250`).

### 1.4 Прочие ссылки на оконные API

- `GetForegroundWindow` (thunk `0x63f6190` / IAT `0xa29fbb0`): `0x1353b66`,
  `0x136a54b`, `0x6146662`, `0x6146dbb`, `0x6147004` (цикл сообщений/обработчик
  окон `0x6146xxx`).
- `IsIconic` (`0x63f6250` / `0xa29fc70`): `0x135c60e`, `0x1367b89`,
  `0x136a5ba`, `0x28acdc1`, `0x28ad30d`, `0x2928322`, `0x292957c`,
  `0x2929623`, `0x61466ab`, `0x6146e04`, `0x614705f`.
- `GetActiveWindow` (`0x63f6230`), `GetWindowPlacement` (`0x63f6258`),
  `IsWindowVisible` (`0x63f6410`), `GetWindowInfo` (`0x63f5fe8`) — в оконном
  коде Slate/WindowsApplication.

### 1.5 Вывод по причине

Игра перестаёт вызывать `Connection::Send` из-за UE-логики «фон/не foreground»:
цикл сообщений/Slate (`0x483fed0`) проверяет
`FWindowsPlatformApplicationMisc::IsThisApplicationForeground` (`0x1353b60`) и
при не-foreground уходит в throttle/idle; обёртка отправки `0x324a850` также
имеет глобальные флаги (`0x822aca0`, `0x812f112`), но прямой проверки
`GetForegroundWindow` в ней нет.

## 2. Что найдено в herzbot payload

- `ensureActive` — большая функция `0x2df740..0x2e0cd2` (RVA payload):
  логирует `[herz][diag] ensureActive #`, `before_fg=`, `after_fg=`,
  `after_fg_pid=`, `match=YES/NO`; вызывает `GetForegroundWindow`
  (`0x2dfb20`, таблица user32 `0x681d60`), `GetWindowThreadProcessId`
  (`0x2dfb58`), `SetForegroundWindow`, `ShowWindow`, `AttachThreadInput`,
  `BringWindowToTop`, `SetWindowPos` и т.д.
- «Первая активация окна» — функция `0x2df759` (`0x7ffa840cf759`): лог
  `=== Первая активация окна ===`, вызов `0x7ffa840d1a50`.
- Область `0x110000..0x112000` — собственная GUI/overlay-часть herzbot
  (ImGui, `CreateWindowExW`/`PostMessageW`), не `ensureActive`.
- Модель herzbot: **держать окно игры активным** (вернуть фокус/развернуть),
  без возврата фокуса прежнему окну; `check_active_window` — это guard ввода
  (`PressOnce/MouseClick/... заблокирован - активно неверное окно!`).
- Альтернативный путь herzbot — `KERNEL AFD` (`Lu4KernelSubmit`/`SendOnSocket`):
  отправка готового фрейма через kernel-socket, не зависит от `Connection::Send`
  и фокуса, но нужен kernel-exec/драйвер.

## 3. Рекомендация (минимальный патч без перехвата фокуса)

1. **Основной вариант:** в процессе игры пропатчить
   `FWindowsPlatformApplicationMisc::IsThisApplicationForeground` (`0x1353b60`
   в дампе) на `B0 01 C3` (`mov al, 1; ret`) — функция всегда возвращает
   `true`. Игра думает, что она foreground, цикл сообщений/Slate не уходит в
   фон, `Connection::Send` вызывается; реальный фокус Windows не трогается,
   окно можно свободно сворачивать и переключать приложения.
   - Адрес искать AOB-сканом по прологу
     `48 83 EC 28 FF 15 ?? ?? ?? ?? 48 8B C8 48 8D 54 24 30 FF 15`
     (или по RVA `0x1353b60` + база модуля; в текущем билде проверить
     смещение).
   - Ставить патч при подключении, восстанавливать исходные байты при
     отключении/выходе. `user_write` через `intelkit449g` (IOCTL `0x221A60`).
2. **Если недостаточно:** дополнительно пропатчить `FWindowsWindow::IsForegroundWindow`
   (`0x136a540`, `mov al,1; ret`) и/или обёртки `IsIconic` (`0x136a5b0`).
   Но начинать с `0x1353b60` — у него один вызывающий в цикле сообщений.
3. **Проверка:** свернуть/увести окно игры в фон → отправить чат `0x0E`
   (Type2) → в логе `send-ctx` `claimed/returned` растут, `ret=len`, окно
   не активируется, фатала нет. Фокус остаётся у пользователя.
4. Убрать из `live_worker.rs` постоянный `ensure_active`/`SetForegroundWindow`
   (оставить только как fallback/опцию), чтобы окно не воровало фокус.
5. Type1 пока отложить (билд `_1` даёт фатал на `lu4+c42eed` при отправке) —
   сначала фоновый Type2.

## 4. Почему сабагенты задублировались

- Два первых сабагента (22:48) упали в 23:47 с `provider.no-route:
  Model unavailable: tensoroute/deepseek-v4.1-flash-abliterated` (рестарт
  сервера/провайдера). После восстановления модели старые сессии
  **автоматически продолжились** (synthetic-сообщение «The server restarted
  while you were working…»), а я в 23:54 запустил ещё одну пару — итого 4
  сессии с одинаковыми задачами. Позже новые были отменены, старые
  продолжили и тоже были прерваны.
- ChatGPT-сабагенты (3 запуска) падали с `ChatGPT sign-in has expired or was
  revoked`; затем openai-модели пропали из каталога (`models` вернул 0).
  После возврата подписки нужно перелогиниться/перезапустить ChatGPT-сабагента.

## 5. Что сделано в этой сборке (build _2)

- `lu4-debug/src/active.rs`: `patch_foreground(g)` ищет AOB
  `48 83 EC 28 FF 15 ... 48 8B C8 48 8D 54 24 30 FF` и пишет `B0 01 C3`
  (`mov al,1; ret`) в `IsThisApplicationForeground`; `restore` возвращает
  исходные байты.
- `live_worker.rs`: при подключении патч ставится, при отключении/выходе
  снимается; постоянный `ensure_active`/`SetForegroundWindow` убран, перед
  отправкой окно больше не активируется.
- Сборка: `lu4-debug_2.exe` (`builds/active-window-patch-20261225_2`),
  коммит `ec35d1b`.

## 6. build _3 — фикс Type1 (rbx в send+5)

Причина фатала при Type1 (и в _1, и в _2): шеллкод вызывает ws2_32!send+5, пропуская
первый 5-байтовый mov [rsp+8], rbx (в Type2 AC-хук сам кладёт туда bx). Поэтому
send не сохранял bx, возвращал в нём случайное значение, и шеллкод падал на
mov [rbx+0x58], eax (или на call rax) — отсюда критический фолт клиента и
et=0/eturned=0 в логе.

Фикс в esident/send.asm: перед call rax пишем mov qword [rsp+0x20], rbx
(слот [rsp_entry+8], куда send кладёт bx при входе). Пересобран send.bin
(667 байт), в config.rs обновлены SEND_TARGET_PATCH=659, SEND_PROLOGUE_PATCH=634.

## 7. build _4 — исправлен слот rbx (send+5)

В _3 слот был посчитан неверно ([rsp+0x20] после sub rsp,0x20 = на 0x20 выше
нужного), поэтому фатал остался. Правильно: после sub rsp,0x20 пишем
mov qword [rsp], rbx — после call это ровно [rsp_entry+8], куда send
сохраняет bx на входе и откуда читает его на выходе.

send.bin = 666 байт, SEND_TARGET_PATCH=658, SEND_PROLOGUE_PATCH=633.
