//! Живой фоновый воркер: драйверы -> игра -> хуки -> приём S2C / отправка C2S.
//! Общается с GUI через каналы (не блокирует интерфейс).
use crate::{
    config::*,
    drivers::{HerzDrv, RTCore},
    hooks::{self, RxState, SendState},
    live::{self, RxFrame, SendResult},
    memory::{self, Game, LoadReport, WinServices},
    packets, resolve,
    send_log::{Attempt, SendLog},
};
use std::{
    sync::mpsc::{self, Receiver, Sender},
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Debug)]
pub enum DriverState {
    NotChecked,
    Running,
    Stopped,
    NotFound(String),
}

#[derive(Clone, Debug)]
pub struct LiveStatus {
    pub elevated: bool,
    pub kvc: DriverState,
    pub intelkit: DriverState,
    pub logitech: Result<u32, String>,
    pub intelkit_info: String,
    pub dse_used: bool,
}

#[derive(Debug)]
pub enum Event {
    Status(LiveStatus),
    Log(bool, String),
    Connected {
        pid: u32,
        base: u64,
        hook: u64,
        encrypt_fn: Option<u64>,
        conn: Option<u64>,
        sock_ptr: Option<u64>,
    },
    Records(Vec<(bool, Vec<u8>)>), // (is_server, plain payload)
    Sent(SendResult),
    Error(String),
}

pub enum Command {
    RefreshStatus,
    LoadDrivers,
    Connect(u32),
    LaunchClient(String),
    Disconnect,
    Pause(bool),
    Chat(String),
    ChatBurst(Vec<String>),
    Skill(u32),
    Target { target_id: u32, x: i32, y: i32, z: i32 },
    Attack { target_id: u32, x: i32, y: i32, z: i32 },
    /// Каст по цели: сначала выбор цели (0x0F), затем скилл (0x39).
    CastAt { skill_id: u32, target_id: u32, x: i32, y: i32, z: i32 },
    Move { x: i32, y: i32, z: i32, ox: i32, oy: i32, oz: i32 },
    Raw(Vec<u8>), // готовый payload без длины
    Shutdown,
}

pub struct LiveHandle {
    pub tx: Sender<Command>,
    pub rx: Receiver<Event>,
    join: Option<thread::JoinHandle<()>>,
}

impl LiveHandle {
    pub fn spawn() -> Self {
        let (tx, cmd_rx) = mpsc::channel();
        let (ev_tx, rx) = mpsc::channel();
        let join = thread::spawn(move || worker(cmd_rx, ev_tx));
        Self { tx, rx, join: Some(join) }
    }
}
impl Drop for LiveHandle {
    fn drop(&mut self) {
        let _ = self.tx.send(Command::Shutdown);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn service_driver_state(name: &str) -> DriverState {
    match memory::service_state(name) {
        Ok(4) => DriverState::Running,
        Ok(1) => DriverState::Stopped,
        Ok(_) => DriverState::Stopped,
        Err(e) => DriverState::NotFound(e),
    }
}

fn status() -> LiveStatus {
    let kvc = service_driver_state(KVC_SERVICE);
    let intelkit = service_driver_state(INTELKIT_SERVICE);
    LiveStatus {
        elevated: is_elevated(),
        kvc,
        intelkit,
        logitech: memory::service_state("logi_joy_bus_enum"),
        intelkit_info: String::new(),
        dse_used: false,
    }
}

fn is_elevated() -> bool {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

struct Connection {
    game: Game,
    send: Option<SendState>,
    recv: Option<RxState>,
    conn: Option<u64>,
    paused: bool,
    fg_patch: Option<(u64, Vec<u8>)>,
}

fn worker(cmd_rx: Receiver<Command>, ev: Sender<Event>) {
    let mut send_log = match SendLog::open() {
        Ok((log, path)) => {
            let _ = ev.send(Event::Log(false, format!("Type2 send log: {}", path.display())));
            Some(log)
        }
        Err(err) => {
            let _ = ev.send(Event::Log(true, format!("Type2 send log: {err}")));
            None
        }
    };
    let mut live: Option<Connection> = None;
    let mut last_status = Instant::now() - Duration::from_secs(10);
    let last_focus = Instant::now() - Duration::from_secs(10);
    let mut cached_status = status();
    let mut burst: Option<(std::collections::VecDeque<String>, Instant)> = None;
    // Очередь действий (цель/атака/каст/движение) с общим троттлингом.
    let mut actions: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();
    let mut throttle = packets::Throttle::new(packets::ACTION_INTERVAL);
    let _ = ev.send(Event::Status(cached_status.clone()));

    loop {
        let timeout = if live.is_some() { Duration::from_millis(20) } else { Duration::from_millis(200) };
        let cmd = cmd_rx.recv_timeout(timeout);
        let mut quit = false;
        match cmd {
            Ok(Command::Shutdown) | Err(mpsc::RecvTimeoutError::Disconnected) => quit = true,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Ok(Command::RefreshStatus) => {
                cached_status = status();
                let _ = ev.send(Event::Status(cached_status.clone()));
            }
            Ok(Command::LoadDrivers) => {
                let _ = ev.send(Event::Log(false, "Загрузка драйверов".into()));
                let svc = WinServices;
                match memory::load_intelkit(&svc) {
                    Ok(rep) => {
                        cached_status = status();
                        cached_status.dse_used = rep.dse_used;
                        if let Ok(mut d) = HerzDrv::open() {
                            if let Some((_, _, name)) = d.info() {
                                cached_status.intelkit_info = name;
                            }
                        }
                        let msg = if rep.dse_used { "Драйверы подняты (DSE)" } else { "Драйверы уже работают" };
                        let _ = ev.send(Event::Status(cached_status.clone()));
                        let _ = ev.send(Event::Log(false, msg.into()));
                    }
                    Err(e) => {
                        cached_status = status();
                        let _ = ev.send(Event::Status(cached_status.clone()));
                        let _ = ev.send(Event::Error(format!("Драйверы: {e}")));
                    }
                }
            }
            Ok(Command::Connect(pid)) => {
                if live.is_some() {
                    let _ = ev.send(Event::Log(false, "Уже подключено".into()));
                } else {
                    match connect(pid, &ev) {
                        Ok(mut c) => {
                            let encrypt_fn = None;
        let _ = ev.send(Event::Connected {
                                pid: c.game.pid,
                                base: c.game.image_base().unwrap_or(0),
                                hook: c.send.as_ref().map(|s| s.hook).unwrap_or(0),
                                encrypt_fn,
                                conn: c.conn,
                                sock_ptr: c.send.as_ref().map(|s| s.sock_ptr),
                            });
                            live = Some(c);
                        }
                        Err(e) => {
                            let _ = ev.send(Event::Error(format!("Подключение: {e}")));
                        }
                    }
                }
            }
            Ok(Command::LaunchClient(path)) => {
                if live.is_some() {
                    let _ = ev.send(Event::Log(false, "Уже подключено".into()));
                } else {
                    let _ = ev.send(Event::Log(false, format!("Запуск клиента: {path}")));
                    let before: std::collections::HashSet<u32> = memory::list_processes()
                        .into_iter()
                        .filter(|(_, exe)| exe.to_lowercase().contains("lu4"))
                        .map(|(pid, _)| pid)
                        .collect();
                    let p = std::path::Path::new(&path);
                    let mut cmd = std::process::Command::new(p);
                    if let Some(dir) = p.parent() {
                        cmd.current_dir(dir);
                    }
                    match cmd.spawn() {
                        Ok(child) => {
                            let _ = ev.send(Event::Log(false, format!("Клиент запущен (PID {}), ждём процесс lu4…", child.id())));
                            // если драйверы не Running — поднимаем
                            if !matches!(status().intelkit, DriverState::Running) {
                                let _ = ev.send(Event::Log(false, "Подъём драйверов…".into()));
                                let _ = memory::load_intelkit(&WinServices);
                                cached_status = status();
                                let _ = ev.send(Event::Status(cached_status.clone()));
                            }
    // игра может ещё грузиться: ждём, пока прочитается ImageBaseAddress (модуль загружен)
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if let Some((pid, _, _)) = find_loaded_game(&before) {
            if let Ok(mut g) = memory::Game::open(pid) {
                if g.image_base().is_ok() {
                    let _ = ev.send(Event::Log(false, format!("Найден PID {pid} с загруженным модулем игры")));
                    let _ = ev.send(Event::Log(false, format!("Подключение к PID {pid}…")));
                    match connect(pid, &ev) {
                        Ok(mut c) => {
                            let encrypt_fn = None;
                            let _ = ev.send(Event::Connected {
                                pid: c.game.pid,
                                base: c.game.image_base().unwrap_or(0),
                                hook: c.send.as_ref().map(|s| s.hook).unwrap_or(0),
                                encrypt_fn,
                                conn: c.conn,
                                sock_ptr: c.send.as_ref().map(|s| s.sock_ptr),
                            });
                            live = Some(c);
                        }
                        Err(e) => {
                            let _ = ev.send(Event::Error(format!("Подключение: {e}")));
                        }
                    }
                    break;
                }
            }
        }
        if Instant::now() >= deadline {
            let _ = ev.send(Event::Error("Процесс lu4.bin с модулем не появился за 120 с".into()));
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }
                        }
                        Err(e) => {
                            let _ = ev.send(Event::Error(format!("Запуск клиента: {e}")));
                        }
                    }
                }
            }
            Ok(Command::Disconnect) => {
                if let Some(mut c) = live.take() {
                    if let Some((addr, orig)) = c.fg_patch.take() {
                        crate::active::restore(&mut c.game, addr, &orig);
                    }
                    if let Some(st) = &c.send {
                        if let Err(e) = hooks::uninstall_send(&mut c.game, st) {
                            let _ = ev.send(Event::Log(true, format!("Снятие send-хука: {e}")));
                        }
                    }
                    if let Some(st) = &c.recv {
                        if let Err(e) = hooks::uninstall_recv(&mut c.game, st) {
                            let _ = ev.send(Event::Log(true, format!("Снятие recv-хука: {e}")));
                        }
                    }
                    let _ = ev.send(Event::Log(false, "Отключено, хуки сняты".into()));
                }
            }
            Ok(Command::Pause(p)) => {
                if let Some(c) = live.as_mut() {
                    c.paused = p;
                }
            }
            Ok(Command::ChatBurst(msgs)) => {
                if live.is_none() {
                    let _ = ev.send(Event::Error("Нет подключения".into()));
                } else if msgs.is_empty() {
                    let _ = ev.send(Event::Error("Пакет пуст".into()));
                } else {
                    let mut q = std::collections::VecDeque::from(msgs);
                    let first = q.pop_front().unwrap();
                    burst = Some((q, Instant::now()));
                    if let Some(c) = live.as_mut() {
                        match packets::build_chat(&first) {
                            Ok(frame) => send_frame(c, &frame[2..], &ev, &mut send_log),
                            Err(e) => {
                                let _ = ev.send(Event::Error(format!("Чат: {e}")));
                            }
                        }
                    }
                }
            }
            Ok(Command::Chat(text)) => {
                if let Some(c) = live.as_mut() {
                    match packets::build_chat(&text) {
                        Ok(frame) => send_frame(c, &frame[2..], &ev, &mut send_log),
                        Err(e) => {
                            let _ = ev.send(Event::Error(format!("Чат: {e}")));
                        }
                    }
                }
            }
            Ok(Command::Skill(id)) => {
                if live.is_some() {
                    match packets::build_use_skill_checked(id) {
                        Ok(frame) => actions.push_back(frame[2..].to_vec()),
                        Err(e) => {
                            let _ = ev.send(Event::Error(format!("Скилл: {e}")));
                        }
                    }
                } else {
                    let _ = ev.send(Event::Error("Нет подключения".into()));
                }
            }
            Ok(Command::Target { target_id, x, y, z }) => {
                if live.is_some() {
                    match packets::build_target(target_id, x as i64, y as i64, z as i64) {
                        Ok(frame) => actions.push_back(frame[2..].to_vec()),
                        Err(e) => {
                            let _ = ev.send(Event::Error(format!("Цель: {e}")));
                        }
                    }
                } else {
                    let _ = ev.send(Event::Error("Нет подключения".into()));
                }
            }
            Ok(Command::Attack { target_id, x, y, z }) => {
                if live.is_some() {
                    match packets::build_attack(target_id, x as i64, y as i64, z as i64) {
                        Ok(frame) => actions.push_back(frame[2..].to_vec()),
                        Err(e) => {
                            let _ = ev.send(Event::Error(format!("Атака: {e}")));
                        }
                    }
                } else {
                    let _ = ev.send(Event::Error("Нет подключения".into()));
                }
            }
            Ok(Command::CastAt { skill_id, target_id, x, y, z }) => {
                if live.is_some() {
                    let built = packets::build_target(target_id, x as i64, y as i64, z as i64)
                        .and_then(|t| packets::build_use_skill_checked(skill_id).map(|s| (t, s)));
                    match built {
                        Ok((target, skill)) => {
                            actions.push_back(target[2..].to_vec());
                            actions.push_back(skill[2..].to_vec());
                        }
                        Err(e) => {
                            let _ = ev.send(Event::Error(format!("Каст: {e}")));
                        }
                    }
                } else {
                    let _ = ev.send(Event::Error("Нет подключения".into()));
                }
            }
            Ok(Command::Move { x, y, z, ox, oy, oz }) => {
                if live.is_some() {
                    match packets::build_move(x as i64, y as i64, z as i64, (ox as i64, oy as i64, oz as i64)) {
                        Ok(frame) => actions.push_back(frame[2..].to_vec()),
                        Err(e) => {
                            let _ = ev.send(Event::Error(format!("Движение: {e}")));
                        }
                    }
                } else {
                    let _ = ev.send(Event::Error("Нет подключения".into()));
                }
            }
            Ok(Command::Raw(payload)) => {
                if let Some(c) = live.as_mut() {
                    send_frame(c, &payload, &ev, &mut send_log);
                }
            }
        }
        if quit {
            break;
        }
        // Троттлинг очереди действий: не чаще одного пакета за ACTION_INTERVAL.
        if !actions.is_empty() {
            let now = Instant::now();
            let delay = throttle.delay(now);
            if delay.is_zero() {
                if let Some(c) = live.as_mut() {
                    let payload = actions.pop_front().unwrap();
                    let _ = throttle.schedule(now);
                    send_frame(c, &payload, &ev, &mut send_log);
                } else {
                    actions.clear();
                    throttle.reset();
                }
            } else {
                thread::sleep(delay.min(Duration::from_millis(10)));
            }
        }
        // периодическое обновление статуса служб
        if last_status.elapsed() > Duration::from_secs(1) {
            last_status = Instant::now();
            let s = status();
            if format!("{:?}", s.kvc) != format!("{:?}", cached_status.kvc)
                || format!("{:?}", s.intelkit) != format!("{:?}", cached_status.intelkit)
                || s.logitech != cached_status.logitech
            {
                cached_status.kvc = s.kvc;
                cached_status.intelkit = s.intelkit;
                cached_status.logitech = s.logitech;
                let _ = ev.send(Event::Status(cached_status.clone()));
            }
        }
        // активное окно: игру считаем foreground патчем IsThisApplicationForeground
        // (src/active.rs), реальный фокус не трогаем и окно не активируем.
        let _ = &last_focus;
        // приём S2C
        if let Some(c) = live.as_mut() {
            if !c.paused {
                match drain_records(c) {
                    Ok(records) if !records.is_empty() => {
                        let _ = ev.send(Event::Records(records));
                    }
                    Ok(_) => {}
                    Err(e) => {
                        let _ = ev.send(Event::Error(format!("Приём: {e}")));
                        c.paused = true;
                    }
                }
            }
        }
        // серия: 4 сообщения с интервалом 3 с
        if let Some((q, last)) = burst.as_mut() {
            if q.is_empty() {
                burst = None;
            } else if last.elapsed() >= Duration::from_secs(3) {
                *last = Instant::now();
                let msg = q.pop_front().unwrap();
                if let Some(c) = live.as_mut() {
                    match packets::build_chat(&msg) {
                        Ok(frame) => send_frame(c, &frame[2..], &ev, &mut send_log),
                        Err(e) => {
                            let _ = ev.send(Event::Error(format!("Чат: {e}")));
                        }
                    }
                }
                if q.is_empty() {
                    burst = None;
                }
            }
        }
    }
    // при выходе аккуратно снимаем хуки
    if let Some(mut c) = live.take() {
        if let Some((addr, orig)) = c.fg_patch.take() {
            crate::active::restore(&mut c.game, addr, &orig);
        }
        if let Some(st) = &c.send {
            let _ = hooks::uninstall_send(&mut c.game, st);
        }
        if let Some(st) = &c.recv {
            let _ = hooks::uninstall_recv(&mut c.game, st);
        }
    }
}

/// Найти новый процесс игры (lu4.bin / LU4-Win64-Shipping.exe) с уже загруженным модулем.
fn find_loaded_game(before: &std::collections::HashSet<u32>) -> Option<(u32, u64, (u64, u64))> {
    let mut procs: Vec<(u32, String)> = memory::list_processes()
        .into_iter()
        .filter(|(pid, exe)| {
            !before.contains(pid) && {
                let e = exe.to_lowercase();
                e == GAME_EXE || e == "lu4-win64-shipping.exe"
            }
        })
        .collect();
    // самый свежий процесс — обычно настоящая игра (промежуточный лаунчер-процесс отмирает)
    procs.sort_by_key(|(pid, _)| std::cmp::Reverse(*pid));
    for (pid, _) in procs {
        if let Ok(mut g) = memory::Game::open(pid) {
            if let Ok(base) = g.image_base() {
                if let Some((mb, ms)) = g.module() {
                    if mb != 0 {
                        return Some((pid, base, (mb, ms)));
                    }
                }
            }
        }
    }
    None
}

fn connect(pid: u32, ev: &Sender<Event>) -> Result<Connection, String> {
    let _ = ev.send(Event::Log(false, format!("Подключение к PID {pid}…")));
    let mut game = Game::open(pid)?;
    let base = game.image_base()?;
    let module = game.module();
    if module.is_none() {
        return Err("модуль игры ещё не загружен (войдите в игру и нажмите «Подключиться»)".into());
    }
    let _ = ev.send(Event::Log(
        false,
        format!(
            "Игра PID {pid}: base={base:#x}, модуль={}",
            module.map(|(b, s)| format!("{b:#x}+{s:#x}")).unwrap_or_else(|| "не найден".into())
        ),
    ));
    let _ = ev.send(Event::Log(false, "Поиск Connection и сокета…".into()));
    let socket = resolve::find_socket(&mut game);
    match &socket {
        Ok((sock_ptr, conn, _)) => {
            let _ = ev.send(Event::Log(false, format!("Connection={conn:#x}, sock_ptr={sock_ptr:#x}")));
        }
        Err(e) => {
            let _ = ev.send(Event::Log(false, format!("Connection пока не найден: {e} (хук send поставится, сокет обновится при отправке)")));
        }
    }
    let _ = ev.send(Event::Log(false, "Установка send-хука…".into()));
    let send = hooks::install_send(&mut game, false)?;
    let _ = ev.send(Event::Log(
        false,
        format!("send-хук: hook={:#x} cave={:#x} ctx={:#x}", send.hook, send.cave, send.ctx),
    ));
    let fg_patch = match crate::active::patch_foreground(&mut game) {
        Ok((addr, orig)) => {
            let _ = ev.send(Event::Log(
                false,
                format!("active-window: IsThisApplicationForeground @ {addr:#x} -> mov al,1; ret (фокус не трогаем)"),
            ));
            Some((addr, orig))
        }
        Err(e) => {
            let _ = ev.send(Event::Log(true, format!("active-window: {e} (окно не активируем)")));
            None
        }
    };
    let _ = ev.send(Event::Log(false, "Установка recv-хука…".into()));
    let recv = hooks::install_recv(&mut game, false)?;
    let _ = ev.send(Event::Log(
        false,
        format!("recv-хук: hook={:#x} cave={:#x} ctx={:#x}", recv.hook, recv.cave, recv.ctx),
    ));
    let conn = socket.ok().map(|(_, c, _)| c).or_else(|| hooks::load_send_state().map(|s| s.conn).filter(|&c| c != 0));
    Ok(Connection { game, send: Some(send), recv: Some(recv), conn, paused: false, fg_patch })
}

fn drain_records(c: &mut Connection) -> Result<Vec<(bool, Vec<u8>)>, String> {
    let Some(rx) = &c.recv else { return Ok(Vec::new()) };
    let ctx = rx.ctx;
    let frames: Vec<RxFrame> = live::drain(&mut c.game, ctx)?;
    if frames.is_empty() {
        return Ok(Vec::new());
    }
    // ключ inner-слоя: conn из кольца или сохранённый
    let conn = live::rx_conn(&mut c.game, ctx).or(c.conn);
    // conn из recv-хука (ctx+CTX_RX_CONN) — самый надёжный источник Connection:
    // подставляем его в send-state и пишем socket ptr в ctx, чтобы send-хук знал сокет.
    if let Some(conn) = conn {
        c.conn = Some(conn);
        if let Some(st) = c.send.as_mut() {
            if st.conn != conn {
                if let Ok(wrapper) = c.game.u64(conn + CONN_WRAPPER as u64) {
                    if let Ok(sock_ptr) = resolve::find_socket_ptr(&mut c.game, conn) {
                        let _ = c.game.write(st.ctx + CTX_SOCKET_PTR as u64, &sock_ptr.to_le_bytes());
                        st.conn = conn;
                        st.wrapper = wrapper;
                        st.sock_ptr = sock_ptr;
                        let _ = hooks::save_send_state(st);
                    }
                }
            }
        }
    }
    let key8 = conn.and_then(|conn| live::recv_key8(&mut c.game, conn));
    let mut out = Vec::with_capacity(frames.len());
    for f in frames {
        let plain = match key8 {
            Some(k) => live::decrypt_with_key8(&f.data, &k, f.ctr),
            None => f.data.clone(),
        };
        if !plain.is_empty() {
            out.push((true, plain));
        }
    }
    Ok(out)
}

fn send_frame(c: &mut Connection, payload: &[u8], ev: &Sender<Event>, log: &mut Option<SendLog>) {
    let start = Instant::now();
    let mut attempt = Attempt::new(payload);
    let result = send_frame_inner(c, payload, ev, &mut attempt);
    if let Err(err) = &result {
        attempt.dt_ms = start.elapsed().as_secs_f64() * 1000.0;
        attempt.failed(err);
    }
    if let Some(log) = log {
        if let Err(err) = log.write(attempt) {
            let _ = ev.send(Event::Log(true, format!("Type2 send log write failed: {err}")));
        }
    }
    match result {
        Ok(res) => {
            let _ = ev.send(Event::Log(
                false,
                format!("send-mode: {} (opcode=0x{:02x})", res.mode, payload.first().copied().unwrap_or(0)),
            ));
            // эхо C2S в ленту
            let _ = ev.send(Event::Records(vec![(false, payload.to_vec())]));
            let _ = ev.send(Event::Sent(res));
        }
        Err(err) => {
            let _ = ev.send(Event::Error(err));
        }
    }
}

fn send_frame_inner(
    c: &mut Connection,
    payload: &[u8],
    ev: &Sender<Event>,
    attempt: &mut Attempt,
) -> Result<SendResult, String> {
    let frame = crate::frame::build_frame(payload).map_err(|e| format!("Фрейм: {e}"))?;
    attempt.frame_len = Some(frame.len());
    let mut st = c.send.clone().ok_or("send-хук не установлен")?;
    // Если Connection уже известен (из recv-хука) — берём сокет прямо из него,
    // не полагаясь на поиск по vtable в образе/heap.
    if st.conn == 0 || st.sock_ptr == 0 {
        if let Some(conn) = c.conn {
            if let (Ok(wrapper), Ok(sock_ptr)) = (
                c.game.u64(conn + CONN_WRAPPER as u64),
                resolve::find_socket_ptr(&mut c.game, conn),
            ) {
                if c.game.write(st.ctx + CTX_SOCKET_PTR as u64, &sock_ptr.to_le_bytes()) {
                    st.conn = conn;
                    st.wrapper = wrapper;
                    st.sock_ptr = sock_ptr;
                    let _ = hooks::save_send_state(&st);
                }
            }
        }
    }
    if st.conn == 0 || st.sock_ptr == 0 {
        hooks::ensure_socket(&mut c.game, st.ctx, Some(&mut st), false)
            .map_err(|e| format!("Сокет: {e}"))?;
    }
    c.send = Some(st.clone());
    if st.conn != 0 {
        c.conn = Some(st.conn);
    }
    let conn = c.conn;
    let diag = conn.map(|conn| {
        let dec = c.game.read(conn + CONN_RECV_DECRYPT as u64, 1).and_then(|b| b.first().copied());
        let ctr0 = c.game.u64(conn + CONN_SEND_CTR as u64).ok();
        (conn, dec, ctr0)
    });
    let mode = live::auto_mode(payload);
    let claimed_before = c.game.u32(st.ctx + CTX_SEND_OK2 as u64).ok();
    let returned_before = c.game.u32(st.ctx + CTX_SEND_OK as u64).ok();
    let result = if mode == "type1" {
        live::send_t1(&mut c.game, st.ctx, &frame, conn.unwrap_or(0), 0)
    } else {
        live::send_sealed(&mut c.game, st.ctx, &frame, conn, false)
    };
    let claimed_after = c.game.u32(st.ctx + CTX_SEND_OK2 as u64).ok();
    let returned_after = c.game.u32(st.ctx + CTX_SEND_OK as u64).ok();
    let trigger = c.game.u32(st.ctx + if mode == "type1" { CTX_TYPEFLAG } else { CTX_TRIGGER } as u64).ok();
    let timeout_count = c.game.u32(st.ctx + CTX_TIMEOUTS as u64).ok();
    attempt.claimed_before = claimed_before;
    attempt.claimed_after = claimed_after;
    attempt.returned_before = returned_before;
    attempt.returned_after = returned_after;
    attempt.trigger = trigger;
    attempt.hook_timeouts = timeout_count;
    attempt.reenter = c.game.u32(st.ctx + CTX_REENTER as u64).ok();
    attempt.lockfail = c.game.u32(st.ctx + CTX_LOCKFAIL as u64).ok();
    let outcome = match &result {
        Ok(res) => format!(
            "mode={} ack={} phase={} err={} ret={}/{} elapsed_ms={:.1} ok={}",
            res.mode, res.ack, res.phase, res.err, res.send_ret, frame.len(), res.dt_ms, res.ok
        ),
        Err(err) => format!("error={err}"),
    };
    let _ = ev.send(Event::Log(
        false,
        format!(
            "send-ctx: {outcome} trigger={trigger:?} claimed={claimed_before:?}->{claimed_after:?} returned={returned_before:?}->{returned_after:?} hook_timeouts={timeout_count:?}"
        ),
    ));
    match result {
        Ok(res) => {
            attempt.finish(&res);
            if let Some((conn, dec, ctr0)) = diag {
                let ctr1 = c.game.u64(conn + CONN_SEND_CTR as u64).ok();
                let reenter = attempt.reenter.unwrap_or(0);
                let lockfail = attempt.lockfail.unwrap_or(0);
                let timeouts = timeout_count.unwrap_or(0);
                let _ = ev.send(Event::Log(
                    false,
                    format!(
                        "send-diag: ret={} dec={:?} ctr={:?}->{:?} (+{}) reenter={} lockfail={} timeouts={}",
                        res.send_ret,
                        dec,
                        ctr0,
                        ctr1,
                        ctr1.zip(ctr0).map(|(a, b)| a.wrapping_sub(b)).unwrap_or(0),
                        reenter,
                        lockfail,
                        timeouts
                    ),
                ));
            }
            Ok(res)
        }
        Err(e) => Err(format!("Отправка: {e}")),
    }
}

/// Диагностика для кнопки «Проверить»: базовый статус без подключения.
pub fn quick_status() -> LiveStatus {
    status()
}

pub fn open_rtcore() -> Result<RTCore, String> {
    RTCore::open()
}

pub fn load_report() -> Result<LoadReport, String> {
    memory::load_intelkit(&WinServices)
}
