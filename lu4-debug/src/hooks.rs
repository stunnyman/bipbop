//! Установка/снятие хуков send (Type2) и recv (ProcessFrame), состояние в `%LOCALAPPDATA%\PacketViewer\live`.
use crate::{config::*, memory::Game, resolve};
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

fn state_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("PacketViewer")
        .join("live")
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SendState {
    pub pid: u32,
    pub base: u64,
    pub hook: u64,
    pub cave: u64,
    pub ctx: u64,
    pub code_len: usize,
    pub orig: String,
    pub patch: String,
    pub send_fn: u64,
    pub conn: u64,
    pub wrapper: u64,
    pub sock_ptr: u64,
    pub created: f64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RxState {
    pub pid: u32,
    pub base: u64,
    pub hook: u64,
    pub cave: u64,
    pub ctx: u64,
    pub code_len: usize,
    pub orig: String,
    pub patch: String,
    pub created: f64,
}

fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

pub fn load_send_state() -> Option<SendState> {
    let raw = std::fs::read_to_string(state_dir().join("send_state.json")).ok()?;
    serde_json::from_str(&raw).ok()
}
pub fn save_send_state(st: &SendState) -> Result<(), String> {
    let dir = state_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let raw = serde_json::to_string_pretty(st).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("send_state.json"), raw).map_err(|e| e.to_string())
}
pub fn load_rx_state() -> Option<RxState> {
    let raw = std::fs::read_to_string(state_dir().join("rx_state.json")).ok()?;
    serde_json::from_str(&raw).ok()
}
pub fn save_rx_state(st: &RxState) -> Result<(), String> {
    let dir = state_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let raw = serde_json::to_string_pretty(st).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("rx_state.json"), raw).map_err(|e| e.to_string())
}
pub fn clear_send_state() {
    let _ = std::fs::remove_file(state_dir().join("send_state.json"));
}
pub fn clear_rx_state() {
    let _ = std::fs::remove_file(state_dir().join("rx_state.json"));
}

fn align_up(v: u64, a: u64) -> u64 {
    (v + a - 1) & !(a - 1)
}

fn live_protect_ok(g: &Game, addr: u64, need: usize, executable: bool) -> bool {
    let Some((base, size, protect, _)) = g.region_info(addr) else {
        // как в Python: если VirtualQueryEx не ответил — не отбраковываем кандидата
        return true;
    };
    let prot = protect & 0xFF;
    let allowed = if executable { &EXEC_PROTECTS[..] } else { &WRITE_PROTECTS[..] };
    if !allowed.contains(&prot) {
        return false;
    }
    addr >= base && addr + need as u64 <= base + size
}

/// Отладка: кандидаты пещер (адрес, длина нулевого прогона).
pub fn debug_candidates(g: &mut Game, need: usize, executable: bool) -> Vec<(u64, u64)> {
    let base = match g.image_base() {
        Ok(b) => b,
        Err(_) => return Vec::new(),
    };
    let writable = !executable;
    live_candidate_rvas(g, need, executable, writable)
        .into_iter()
        .map(|rva| (base + rva, 0))
        .collect()
}

/// Строгое чтение: все страницы диапазона должны реально прочитаться (без подстановки нулей).
/// Использует Game::read (user_read + постраничный fallback на kread, как в Python).
fn read_strict(g: &mut Game, addr: u64, size: usize) -> Option<Vec<u8>> {
    let d = g.read(addr, size)?;
    (d.len() == size).then_some(d)
}

/// Свободный регион: нули или (для кода) 0xCC-заполнение, как в Python _check_free.
fn check_free(g: &mut Game, addr: u64, size: usize, probe: bool, executable: bool) -> bool {
    if size == 0 {
        return false;
    }
    // 1. все байты должны реально читаться и быть нулевыми (или 0xCC для кода)
    let Some(data) = read_strict(g, addr, size) else { return false };
    if data.len() != size {
        return false;
    }
    let zero = data.iter().all(|&b| b == 0);
    let int3 = executable && data.iter().all(|&b| b == 0xCC);
    if !(zero || int3) {
        return false;
    }
    // 2. страница(ы) должны быть реально записываемыми (проверка записью с восстановлением),
    //    иначе шеллкод/игра упадут при записи в ctx или в пещеру.
    //    Для executable RX-пещер probe не обязателен: драйвер пишет в RX через user_write
    //    (как в Python npy/resident/install.py), а провал пробной записи на RX не должен
    //    отбраковывать валидного кандидата.
    if probe && !(g.region_info(addr).map(|(_, _, p, _)| (p & 0xFF) == 0x20).unwrap_or(false)) {
        let n = size.min(32);
        let Some(orig) = read_strict(g, addr, n) else { return false };
        let pattern: Vec<u8> = orig.iter().map(|b| b ^ 0x5A).collect();
        if !g.write(addr, &pattern) {
            return false;
        }
        let back = read_strict(g, addr, n);
        let _ = g.write(addr, &orig);
        if back != Some(pattern) {
            return false;
        }
    }
    true
}

fn live_candidate_rvas(g: &mut Game, need: usize, executable: bool, writable: bool) -> Vec<u64> {
    let Ok(base) = g.image_base() else { return Vec::new() };
    let Ok(secs) = resolve::sections(g) else { return Vec::new() };
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for (rva, vsize, chars) in secs {
        let is_exec = chars & 0x2000_0000 != 0;
        let is_write = chars & 0x8000_0000 != 0;
        if executable && !is_exec {
            continue;
        }
        if !executable && is_exec {
            continue;
        }
        if is_write != writable {
            continue;
        }
        let lo = base + rva as u64;
        let mut off = 0u64;
        while off < vsize as u64 {
            let chunk = LIVE_SCAN_CHUNK.min(vsize as u64 - off);
            let want = chunk as usize + need - 1;
            let Some(data) = g.read_robust(lo + off, want) else {
                off += chunk;
                continue;
            };
            let limit = data.len();
            let mut i = 0usize;
            while i < limit {
                let b = data[i];
                if b != 0 && !(executable && b == 0xCC) {
                    i += 1;
                    continue;
                }
                let s = i;
                while i < limit && data[i] == b {
                    i += 1;
                }
                let len = (i - s) as u64;
                if len >= need as u64 {
                    runs.push((rva as u64 + off + s as u64, len));
                }
            }
            off += chunk;
        }
    }
    runs.sort_by_key(|t| std::cmp::Reverse(t.1));
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (start_rva, length) in runs {
        let aligned = align_up(start_rva, 0x10);
        if aligned + need as u64 > start_rva + length || !seen.insert(aligned) {
            continue;
        }
        out.push(aligned);
    }
    out
}

/// Оффлайн-кандидаты пещер из дампа образа (как в Python: IMAGE_DUMP), RVA.
fn offline_candidates(g: &mut Game, need: usize, executable: bool, writable: bool) -> Vec<u64> {
    use std::io::{Read, Seek, SeekFrom};
    let path = std::path::Path::new(r"L:\re\dump\lu4_image_broker_open.bin");
    let Ok(mut file) = std::fs::File::open(path) else { return Vec::new() };
    let Ok(secs) = resolve::sections(g) else { return Vec::new() };
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for (rva, vsize, chars) in secs {
        let is_exec = chars & 0x2000_0000 != 0;
        let is_write = chars & 0x8000_0000 != 0;
        if executable && !is_exec {
            continue;
        }
        if !executable && is_exec {
            continue;
        }
        if is_write != writable {
            continue;
        }
        let span = vsize as u64;
        let mut off = 0u64;
        let chunk = 0x100000u64;
        while off < span {
            let size = chunk.min(span - off);
            if file.seek(SeekFrom::Start(rva as u64 + off)).is_err() {
                break;
            }
            let mut buf = vec![0u8; size as usize];
            if file.read_exact(&mut buf).is_err() {
                break;
            }
            let mut i = 0usize;
            while i < buf.len() {
                let b = buf[i];
                if b != 0 && !(executable && b == 0xCC) {
                    i += 1;
                    continue;
                }
                let s = i;
                while i < buf.len() && buf[i] == b {
                    i += 1;
                }
                let len = (i - s) as u64;
                if len >= need as u64 {
                    runs.push((rva as u64 + off + s as u64, len));
                }
            }
            off += size;
        }
    }
    runs.sort_by_key(|t| std::cmp::Reverse(t.1));
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (start_rva, length) in runs {
        let aligned = align_up(start_rva, 0x10);
        if aligned + need as u64 > start_rva + length || !seen.insert(aligned) {
            continue;
        }
        out.push(aligned);
    }
    out
}

pub fn pick_region(g: &mut Game, need: usize, executable: bool, writable: bool, probe: bool) -> Result<u64, String> {
    let base = g.image_base()?;
    // 1. кандидаты из оффлайн-дампа (быстрый путь Python), проверяются в живом процессе
    for rva in offline_candidates(g, need, executable, writable) {
        let addr = base + rva;
        if !live_protect_ok(g, addr, need, executable) {
            continue;
        }
        if check_free(g, addr, need, probe, executable) {
            return Ok(addr);
        }
    }
    for rva in live_candidate_rvas(g, need, executable, writable) {
        let addr = base + rva;
        if !live_protect_ok(g, addr, need, executable) {
            continue;
        }
        if check_free(g, addr, need, probe, executable) {
            return Ok(addr);
        }
    }
    // диагностика: почему не подошёл ни один кандидат
    let kind = if executable { "код" } else { "ctx" };
    let mut diag: Vec<String> = Vec::new();
    let cands = live_candidate_rvas(g, need, executable, writable);
    for rva in cands.iter().take(8) {
        let addr = base + rva;
        let prot = g
            .region_info(addr)
            .map(|(b, s, p, _)| format!("base={b:#x} size={s:#x} prot={p:#x}"))
            .unwrap_or_else(|| "region_info=None".into());
        let strict = read_strict(g, addr, need);
        let (read_ok, zero, int3) = match &strict {
            Some(d) => (
                true,
                d.iter().all(|&b| b == 0),
                executable && d.iter().all(|&b| b == 0xCC),
            ),
            None => (false, false, false),
        };
        let first_nonzero = strict
            .as_ref()
            .and_then(|d| {
                d.iter()
                    .position(|&b| b != 0 && !(executable && b == 0xCC))
            })
            .map(|i| format!("{i:#x}"))
            .unwrap_or_else(|| "—".into());
        let p = g.region_info(addr).map(|(_, _, p, _)| p & 0xFF).unwrap_or(0);
        diag.push(format!(
            "{addr:#x} ({prot}, read_ok={read_ok}, zero={zero}, int3={int3}, first_nonzero={first_nonzero}, probe_skipped={})",
            p == 0x20
        ));
    }
    if !executable && writable {
        // ctx: если в секциях нет подходящего окна нулей — выделяем память в процессе игры
        if let Some((addr, region)) = g.drv.alloc(g.pid, need as u64) {
            if region >= need as u64 && g.read_robust(addr, 16).map(|d| d.iter().all(|&b| b == 0)).unwrap_or(false) {
                return Ok(addr);
            }
        }
    }
    if diag.is_empty() {
        diag.push("нулевых прогонов не найдено в секциях".into());
    }
    Err(format!(
        "не нашёл свободный {kind}-регион на {need:#x} байт; кандидаты: {}",
        diag.join("; ")
    ))
}

fn put(g: &mut Game, addr: u64, data: &[u8]) -> Result<(), String> {
    if g.write(addr, data) {
        Ok(())
    } else {
        Err(format!("запись не прошла @ {addr:#x}"))
    }
}

fn put_u32(g: &mut Game, addr: u64, v: u32) -> Result<(), String> {
    put(g, addr, &v.to_le_bytes())
}
fn put_u64(g: &mut Game, addr: u64, v: u64) -> Result<(), String> {
    put(g, addr, &v.to_le_bytes())
}

fn patch_bytes(cave: u64) -> Vec<u8> {
    let mut p = JMP_QWORD_PREFIX.to_vec();
    p.extend_from_slice(&cave.to_le_bytes());
    p
}

fn alive(g: &mut Game, hook: u64) -> bool {
    thread::sleep(Duration::from_millis(300));
    g.read(hook, 8).is_some()
}

fn valid_send_state(g: &mut Game, st: &SendState) -> bool {
    if st.pid != g.pid {
        return false;
    }
    let Ok(base) = g.image_base() else { return false };
    if st.base != base {
        return false;
    }
    g.read(st.hook, JMP_QWORD_PREFIX.len()) == Some(JMP_QWORD_PREFIX.to_vec())
        && g.read(st.hook + JMP_QWORD_PREFIX.len() as u64, 8) == Some(st.cave.to_le_bytes().to_vec())
}

fn valid_rx_state(g: &mut Game, st: &RxState) -> bool {
    if st.pid != g.pid {
        return false;
    }
    let Ok(base) = g.image_base() else { return false };
    if st.base != base {
        return false;
    }
    g.read(st.hook, JMP_QWORD_PREFIX.len()) == Some(JMP_QWORD_PREFIX.to_vec())
        && g.read(st.hook + JMP_QWORD_PREFIX.len() as u64, 8) == Some(st.cave.to_le_bytes().to_vec())
}

pub fn install_send(g: &mut Game, force: bool) -> Result<SendState, String> {
    if !force {
        if let Some(st) = load_send_state() {
            if valid_send_state(g, &st) {
                return Ok(st);
            }
        }
    }
    // уже стоящий (валидный) хук send мог остаться от Python npy — снимаем его перед переустановкой
    if !force {
        if let Some(old) = load_send_state() {
            if valid_send_state(g, &old) {
                let _ = uninstall_send(g, &old);
            }
        }
    }
    let base = g.image_base()?;
    let hook = resolve::find_send_hook(g, force)?;
    let cur = g.must_read(hook, 0x18)?;
    if cur.len() >= 6 && &cur[..6] == JMP_QWORD_PREFIX && !force {
        return Err(format!("по {hook:#x} уже стоит jmp-патч: {}", hex(&cur)));
    }
    let code_len = SEND_BIN.len();
    let cave = pick_region(g, code_len + 0x40, true, false, true)?;
    let ctx = pick_region(g, CTX_SIZE + 0x40, false, true, true)?;
    let send_fn = g.resolve_export("ws2_32.dll", "send")?;
    let found = resolve::find_socket(g).ok();

    put(g, ctx, &vec![0u8; CTX_SIZE])?;
    put_u32(g, ctx + CTX_TYPEFLAG as u64, 0)?;
    put_u64(g, ctx + CTX_SEND_FN as u64, send_fn)?;
    // Type1: send+5 — прыжок за 5-байтовый E9-хук AC (как в herzbot)
    put_u64(g, ctx + CTX_SEND_T1 as u64, send_fn + 5)?;
    let (sock_ptr, conn, wrapper) = match found {
        Some((s, c, w)) => {
            put_u64(g, ctx + CTX_SOCKET_PTR as u64, s)?;
            (s, c, w)
        }
        None => (0, 0, 0),
    };
    put_u32(g, ctx + CTX_ARMED as u64, 0)?;
    put_u64(g, ctx + CTX_TID as u64, 0)?;

    let blob = bind(SEND_BIN, SEND_CTX_PATCH, SEND_TARGET_PATCH, SEND_PROLOGUE_PATCH, TYPE2_PROLOGUE, ctx, hook);
    put(g, cave, &blob)?;
    if g.must_read(cave, code_len)? != blob {
        return Err("шеллкод не прочитался обратно байт-в-байт".into());
    }
    let orig = g.must_read(hook, SEND_PROLOGUE_LEN)?;
    let patch = patch_bytes(cave);
    if !g.write(hook, &patch) {
        return Err("не удалось записать патч".into());
    }
    if g.must_read(hook, patch.len())? != patch {
        let _ = g.write(hook, &orig);
        return Err("патч не удержался".into());
    }
    if !alive(g, hook) {
        let _ = g.write(hook, &orig);
        return Err("процесс не отвечает после патча (восстановил пролог)".into());
    }
    put_u32(g, ctx + CTX_ARMED as u64, 1)?;
    let st = SendState {
        pid: g.pid,
        base,
        hook,
        cave,
        ctx,
        code_len,
        orig: hex(&orig),
        patch: hex(&patch),
        send_fn,
        conn,
        wrapper,
        sock_ptr,
        created: now_secs(),
    };
    save_send_state(&st)?;
    Ok(st)
}

pub fn uninstall_send(g: &mut Game, st: &SendState) -> Result<(), String> {
    if st.pid != g.pid {
        return Err(format!("state от pid {}, а игра {}", st.pid, g.pid));
    }
    put_u32(g, st.ctx + CTX_ARMED as u64, 0)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let ack = g.u32(st.ctx + CTX_ACK as u64)?;
        let trig = g.u32(st.ctx + CTX_TRIGGER as u64)?;
        if ack == 0 && (trig == 0 || trig == 1) {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    put_u32(g, st.ctx + CTX_TRIGGER as u64, 0)?;
    let orig = hex_decode(&st.orig)?;
    if !g.write(st.hook, &orig) {
        return Err("не удалось восстановить пролог".into());
    }
    // снимаем возможный незавершённый триггер Type1/Type2
    put_u32(g, st.ctx + CTX_TYPEFLAG as u64, 0)?;
    put_u32(g, st.ctx + CTX_TRIGGER as u64, 0)?;
    if g.must_read(st.hook, orig.len())? != orig {
        return Err("пролог не восстановился байт-в-байт".into());
    }
    for off in [CTX_LOCK, CTX_LOCKFAIL, CTX_TID, CTX_REENTER, CTX_PHASE, CTX_TRIGGER, CTX_TYPEFLAG, CTX_ACK, CTX_SEND_RET, CTX_LEN] {
        put(g, st.ctx + off as u64, &[0u8; 4])?;
    }
    put(g, st.ctx + CTX_SOCKET_PTR as u64, &[0u8; 8])?;
    clear_send_state();
    Ok(())
}

pub fn install_recv(g: &mut Game, force: bool) -> Result<RxState, String> {
    if !force {
        if let Some(st) = load_rx_state() {
            if valid_rx_state(g, &st) {
                return Ok(st);
            }
        }
    }
    if !force {
        if let Some(old) = load_rx_state() {
            if valid_rx_state(g, &old) {
                let _ = uninstall_recv(g, &old);
            }
        }
    }
    let base = g.image_base()?;
    let hook = resolve::find_recv_hook(g, force)?;
    let cur = g.must_read(hook, 0x18)?;
    if cur.len() >= 6 && &cur[..6] == JMP_QWORD_PREFIX && !force {
        return Err(format!("по {hook:#x} уже стоит jmp-патч: {}", hex(&cur)));
    }
    let code_len = RECV_BIN.len();
    let cave = pick_region(g, code_len + 0x40, true, false, true)?;
    let ctx = pick_region(g, CTX_RX_SIZE + 0x40, false, true, true)?;

    put(g, ctx, &vec![0u8; CTX_RX_SIZE])?;
    put_u32(g, ctx + CTX_RX_ARMED as u64, 0)?;
    let blob = bind(RECV_BIN, RECV_CTX_PATCH, RECV_TARGET_PATCH, RECV_PROLOGUE_PATCH, RECV_PROLOGUE, ctx, hook);
    put(g, cave, &blob)?;
    if g.must_read(cave, code_len)? != blob {
        return Err("шеллкод не прочитался обратно байт-в-байт".into());
    }
    let orig = g.must_read(hook, RECV_PROLOGUE_LEN)?;
    let patch = patch_bytes(cave);
    if !g.write(hook, &patch) {
        return Err("не удалось записать патч".into());
    }
    if g.must_read(hook, RECV_PATCH_LEN)? != patch {
        let _ = g.write(hook, &orig);
        return Err("патч не удержался".into());
    }
    if !alive(g, hook) {
        let _ = g.write(hook, &orig);
        return Err("процесс не отвечает после патча (восстановил пролог)".into());
    }
    put_u32(g, ctx + CTX_RX_ARMED as u64, 1)?;
    let st = RxState {
        pid: g.pid,
        base,
        hook,
        cave,
        ctx,
        code_len,
        orig: hex(&orig),
        patch: hex(&patch),
        created: now_secs(),
    };
    save_rx_state(&st)?;
    Ok(st)
}

pub fn uninstall_recv(g: &mut Game, st: &RxState) -> Result<(), String> {
    if st.pid != g.pid {
        return Err(format!("state от pid {}, а игра {}", st.pid, g.pid));
    }
    if st.base != g.image_base()? {
        return Err(format!("state от base {:#x}", st.base));
    }
    put_u32(g, st.ctx + CTX_RX_ARMED as u64, 0)?;
    let patch = patch_bytes(st.cave);
    let cur = g.must_read(st.hook, RECV_PATCH_LEN)?;
    if cur != patch {
        return Err(format!("по {:#x} не наш патч: {}", st.hook, hex(&cur)));
    }
    let orig = hex_decode(&st.orig)?;
    if orig.len() != RECV_PROLOGUE_LEN {
        return Err(format!("в state пролог {} байт", orig.len()));
    }
    if !g.write(st.hook, &orig) {
        return Err("не удалось восстановить пролог".into());
    }
    if g.must_read(st.hook, orig.len())? != orig {
        return Err("пролог не восстановился байт-в-байт".into());
    }
    for (off, size) in [(CTX_RX_HEAD, 4), (CTX_RX_TAIL, 4), (CTX_RX_LOST, 4), (CTX_RX_FRAMES, 4), (CTX_RX_CONN, 8), (CTX_RX_ARMED, 4)] {
        put(g, st.ctx + off as u64, &vec![0u8; size])?;
    }
    clear_rx_state();
    Ok(())
}

/// Гарантировать актуальный `ctx+0x18` -> qword со SOCKET перед отправкой.
pub fn ensure_socket(g: &mut Game, ctx: u64, st: Option<&mut SendState>, force: bool) -> Result<u64, String> {
    let vt = resolve::find_conn_vtable(g).ok();
    if !force {
        if let Some(st) = st.as_ref() {
            let (conn, wrapper, sock_ptr) = (st.conn, st.wrapper, st.sock_ptr);
            if conn != 0 && wrapper != 0 && sock_ptr != 0 {
                let fresh = match vt {
                    Some(vt) => {
                        g.u64(conn).ok() == Some(vt)
                            && g.u64(conn + CONN_WRAPPER as u64).ok() == Some(wrapper)
                            && sock_ptr == wrapper + WRAPPER_SOCKET as u64
                            && g.u64(sock_ptr).map(resolve::plausible_socket).unwrap_or(false)
                    }
                    None => false,
                };
                if fresh {
                    if g.u64(ctx + CTX_SOCKET_PTR as u64).ok() != Some(sock_ptr) {
                        put_u64(g, ctx + CTX_SOCKET_PTR as u64, sock_ptr)?;
                    }
                    return Ok(sock_ptr);
                }
            }
        }
    }
    let (sock_ptr, conn, wrapper) = resolve::find_socket(g)?;
    put_u64(g, ctx + CTX_SOCKET_PTR as u64, sock_ptr)?;
    if let Some(st) = st {
        st.conn = conn;
        st.wrapper = wrapper;
        st.sock_ptr = sock_ptr;
        let _ = save_send_state(st);
    }
    Ok(sock_ptr)
}

pub fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("нечётная hex-строка".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}
