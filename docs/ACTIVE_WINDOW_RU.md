# Псевдо-активное окно игры (как `ensureActive` в herzbot)

Ветка: `research/active-window`. Дата: 2026-12-24.

Цель: чтобы `Connection::Send` вызывался игрой и пакеты уходили, даже когда окно
игры не на переднем плане или свёрнуто.

## Как это устроено у herzbot

По строкам и дизасму payload (`reference/herzbot/herzbot_payload_ghidra.bin`):

- `ensureActive #` (строки `0x68ff38`, `0x68ff60`, `0x68ffe0`) — функция проверки
  активного окна игры. Логирует `before_fg=0x... | after_fg=0x... |
  after_fg_pid=... | match=YES/NO`, а также `окно найдено, но фокус не
  удерживается (HWND=0x...)` и `фокус ушёл с окна игры — ...`.
- Дамп окон PID: `[herz][diag] Все окна PID=`, строки `hwnd=0x`, `class="`,
  `title="`, `size=`, `pid=`, `topmost=`, `tool=`, `child=`, `iconic=`,
  `visible=`, `count=` (`0x68fc98..0x68fcd8`). В логе — окна PID, у которых
  проверяются видимость, свёрнутость и размер.
- Первая активация: `=== Первая активация окна ===` (`0x68fe00`), `gamePid=`,
  `launchedPid=`, `match=YES/NO`; если `launchedPid != gamePid` — дамп окон
  лаунчера.
- Импорты user32 в payload: `EnumWindows`, `GetWindowThreadProcessId`, `IsIconic`,
  `IsWindowVisible`, `GetForegroundWindow`, `SetForegroundWindow`, `ShowWindow`,
  `BringWindowToTop`, `AttachThreadInput`, `SetWindowPos`, `SetFocus`,
  `SwitchToThisWindow`, `GetWindowRect`, `GetClientRect`, `GetWindowLongW`.
- Настройка `check_active_window` (`0x69fec8`) — проверка активного окна; при
  неверном активном окне ввод блокируется (`[Control] PressOnce/MouseClick/
  MoveCursor/ComboPress заблокирован - активно неверное окно!`).

Модель herzbot: **окно игры держится активным** (вернуть фокус / развернуть, если
свёрнуто), без возврата фокуса прежнему окну. Проверка `check_active_window`
перед вводом и `ensureActive` по необходимости.

## Что сделано в lu4-debug

- `lu4-debug/src/window.rs` (порт `ensureActive`):
  - `enum_pid_windows(pid)` — `EnumWindows` по PID, `WinInfo` (`hwnd`, `class`,
    `title`, `w/h`, `visible`, `iconic`, `pid`);
  - `find_game_window(pid)` — видимое окно PID с максимальной площадью;
  - `ensure_active(pid)` — если `IsIconic` → `ShowWindow(SW_RESTORE)`, иначе при
    не-фокусе `SW_SHOW`; `AttachThreadInput` к потоку текущего foreground-окна,
    `BringWindowToTop`, `SetForegroundWindow`, мягкий
    `SetWindowPos(HWND_TOPMOST)` → `HWND_NOTOPMOST` (без смены размера/позиции),
    затем `AttachThreadInput(..., 0)`; возвращает `WindowState` с
    `before_fg/after_fg/after_fg_pid/now_foreground` (как `match=YES/NO`);
  - `is_active(pid)`, `ensure_active_log(pid)` (строка с `before_fg/after_fg/
    match`), `dump_windows_log(pid)` (дамп окон как в herzbot), `describe(hwnd)`.
- `live_worker.rs`:
  - **периодически** (раз в ~200 мс, пока подключено и не пауза): если
    `window::is_active(pid)` = false — `ensure_active` и лог
    `window: hwnd=... was_iconic=... was_foreground=... now_foreground=... |
    before_fg=0x... after_fg=0x... after_fg_pid=... match=YES/NO`. Т.е. фокус
    удерживается на окне игры, как в herzbot;
  - **перед отправкой** (`send_frame_inner`) тоже вызывается `ensure_active_log`
    (страховка, если фокус успели забрать между проверками).
- `lu4-debug/src/bin/live_win.rs` (`live_win.exe`):
  `win <PID>` (активировать и показать), `dump <PID>` (дамп окон PID),
  `watch <PID> <SEC>` (держать активным N сек), `fg` (окно на переднем плане).
  Лог — `%TEMP%\live_win.log`.
- `Cargo.toml`: фича `Win32_UI_WindowsAndMessaging`.

## Проверка

На живом процессе (Notepad++, PID 19332; Chrome, PID 5940):

- свёрнутое окно (`ShowWindow(hwnd, 6)`):
  `#0 window: hwnd=0x206f8 was_iconic=true was_foreground=false
  now_foreground=true | before_fg=0x4a0588 after_fg=0x206f8 after_fg_pid=19332
  match=YES`, `watch done: checks=30 active=true`;
- переключение фокуса с Chrome на Notepad++: `was_foreground=false
  now_foreground=true`, `after_fg_pid=19332`;
- `dump`: показывает все окна PID (`Notepad++`, `tooltips_class32`, `MSCTFIME UI`,
  `IME` и т.д.) — как дамп окон в herzbot.

На игре не проверено вживую (lu4.bin не запущен). Ожидаемый результат: при
неактивном/свёрнутом окне фокус возвращается окну игры (удерживается), игра
вызывает `Connection::Send`, Type1/Type2-хук отправляет пакет. Если игра всё
равно не вызывает `Connection::Send` в фоне — переходить к варианту `KERNEL AFD`
(`Lu4KernelSubmit`/`SendOnSocket`) или прямому `ws2_32!send+5` из своего потока.

## Ограничения

- `SetForegroundWindow` может не сработать, если наш процесс не вправе менять
  foreground (Windows foreground lock); `AttachThreadInput` + topmost-toggle
  смягчают это, но не гарантируют 100% на всех системах.
- Фокус удерживается постоянно (как в herzbot), т.е. окно игры забирает фокус у
  пользователя/бота; при желании можно ограничить проверку только перед отправкой
  или возвращать фокус прежнему окну после отправки.
- `ensure_active` вызывается синхронно в воркере; проверка раз в 200 мс добавляет
  минимальную нагрузку.
