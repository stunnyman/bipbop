# Псевдо-активное окно игры (фокус/свёрнутое окно)

Ветка: `research/active-window`. Дата: 2026-12-24.

Цель: чтобы `Connection::Send` вызывался игрой и пакеты уходили, даже когда окно
игры не на переднем плане или свёрнуто.

## Что выяснено про herzbot

По строкам payload (`reference/herzbot/herzbot_payload_ghidra.bin`) у herzbot есть
собственный механизм удержания активного окна:

- настройка `check_active_window` (строка `0x69fec8`) — проверка активного окна;
- диагностика `[herz][diag] ensureActive #`, `iconic=`, `visible=`, `size=`, `pid=`,
  `hwnd=0x...`, `count=` (район `0x68fc98..0x68ffa8`);
- строки `окно найдено, но фокус не удерживается (HWND=0x...)`,
  `фокус ушёл с окна игры — ...`, `| ActivateWindow=`, `| before_fg=0x...`,
  `after_fg=0x...`, `after_fg_pid=`, `match=YES/NO`;
- первая активация: `[herz][diag] === Первая активация окна ===`,
  `game_type=`, `launchedPid=`, `gamePid=`, дамп окон лаунчера при расхождении PID;
- импорты user32 в payload: `EnumWindows`, `GetWindowThreadProcessId`, `IsIconic`,
  `IsWindowVisible`, `GetForegroundWindow`, `SetForegroundWindow`, `ShowWindow`,
  `BringWindowToTop`, `AttachThreadInput`, `SetWindowPos`, `SetFocus`,
  `SwitchToThisWindow`, `GetWindowRect`, `GetClientRect`, `GetWindowLongW`.
  Т.е. herzbot перечисляет окна PID игры, выбирает главное, разворачивает
  (`IsIconic`/`ShowWindow`), возвращает фокус (`SetForegroundWindow` через
  `AttachThreadInput`/`BringWindowToTop`) и логирует `before_fg`/`after_fg`.
- Есть также `KERNEL AFD` (`Lu4KernelSubmit`/`SendOnSocket`) — отправка мимо
  `Connection::Send` через kernel-socket; требует kernel-exec (у нас пока нет).
  Это альтернатива, если активация окна не поможет.

## Что сделано в lu4-debug

- `lu4-debug/src/window.rs`:
  - `find_game_window(pid)` — `EnumWindows`, фильтр по PID + `IsWindowVisible`,
    выбирает самое большое по площади окно (`GetWindowRect`);
  - `ensure_active(pid)` — если `IsIconic` → `ShowWindow(SW_RESTORE)`, иначе
    `SW_SHOW`; если окно не на переднем плане — `AttachThreadInput` к потоку
    текущего foreground-окна, `BringWindowToTop`, `SetForegroundWindow`, мягкий
    `SetWindowPos(HWND_TOPMOST)` → `HWND_NOTOPMOST` (без смены размера/позиции),
    затем `AttachThreadInput(..., 0)`; возвращает `WindowState` (`hwnd`,
    `was_iconic`, `was_foreground`, `now_foreground`);
  - `ensure_active_log(pid)` — строка для лога.
- `live_worker.rs::send_frame_inner`: перед отправкой вызывается
  `window::ensure_active_log(pid)` и пишется в лог `window: hwnd=... was_iconic=...
  was_foreground=... now_foreground=...`. Т.е. каждый исходящий пакет (чат, скилл,
  цель, атака, движение) сначала возвращает фокус окну игры.
- `live-debug/Cargo.toml`: добавлена фича `Win32_UI_WindowsAndMessaging`
  (и `AttachThreadInput` берётся из `Win32_System_Threading`).
- `src/bin/live_win.rs` (бинарь `live_win.exe`): ручная проверка —
  `live_win win <PID>`, `live_win wintest <PID> <N>`, `live_win fg`; пишет в
  `%TEMP%\live_win.log`.

## Проверка

На живом процессе (Notepad++, PID 19332; Chrome, PID 5940):

- свёрнутое окно (`ShowWindow(hwnd, 6)`): `was_iconic=true was_foreground=false
  now_foreground=true`, после — `IsIconic=false`, `fg_pid` = PID цели;
- переключение фокуса с Chrome на Notepad++: `was_foreground=false
  now_foreground=true fg_pid=19332`.

На игре не проверено вживую (lu4.bin не запущен). Ожидаемый результат: при
неактивном/свёрнутом окне `send_frame_inner` активирует окно игры, игра вызывает
`Connection::Send`, Type1/Type2-хук отправляет пакет. Если игра всё равно не
вызывает `Connection::Send` в фоне — переходить к варианту `KERNEL AFD`
(`SendOnSocket`) или прямому `ws2_32!send+5` из своего потока.

## Ограничения

- `SetForegroundWindow` может не сработать, если наш процесс не вправе менять
  foreground (Windows foreground lock); `AttachThreadInput` + topmost-toggle
  смягчают это, но не гарантируют 100% на всех системах.
- `ensure_active` вызывается синхронно в воркере перед отправкой; при частых
  пакетах (троттлинг действий 200 мс) это добавляет небольшую задержку.
- Активация окна забирает фокус у пользователя/бота — для бота, работающего
  в фоне, это может быть заметно; при необходимости делать «мягкий» вариант
  (только `ShowWindow(SW_SHOWNOACTIVATE)`/`SetWindowPos` без `SetForegroundWindow`).
