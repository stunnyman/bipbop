//! Резолвер адресов игры: точка хука, encryptFn, vtable Connection, соединение, сокет.
use crate::{config::*, memory::Game};

fn rd_u32(g: &mut Game, addr: u64) -> Result<u32, String> {
    g.u32(addr)
}
fn rd_u64(g: &mut Game, addr: u64) -> Result<u64, String> {
    g.u64(addr)
}

pub fn sections(g: &mut Game) -> Result<Vec<(u32, u32, u32)>, String> {
    let base = g.image_base()?;
    let lfanew = rd_u32(g, base + 0x3C)? as u64;
    let nt = base + lfanew;
    let nsec = u16::from_le_bytes(g.must_read(nt + 6, 2)?.try_into().unwrap()) as usize;
    let opt_size = u16::from_le_bytes(g.must_read(nt + 20, 2)?.try_into().unwrap()) as usize;
    let opt = nt + 24;
    let mut out = Vec::with_capacity(nsec);
    for i in 0..nsec {
        let ent = opt + opt_size as u64 + (i * 40) as u64;
        let raw = g.must_read(ent + 8, 8)?;
        let vsize = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let rva = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let chars = rd_u32(g, ent + 36)?;
        out.push((rva, vsize, chars));
    }
    Ok(out)
}

fn ranges(g: &mut Game, executable: bool) -> Result<Vec<(u64, u64)>, String> {
    let base = g.image_base()?;
    let mut out = Vec::new();
    for (rva, vsize, chars) in sections(g)? {
        if (chars & 0x2000_0000 != 0) != executable {
            continue;
        }
        let lo = base + rva as u64;
        out.push((lo, lo + vsize as u64));
    }
    Ok(out)
}

fn in_ranges(addr: u64, ranges: &[(u64, u64)]) -> bool {
    ranges.iter().any(|&(lo, hi)| addr >= lo && addr < hi)
}

pub fn find_send_hook(g: &mut Game, force: bool) -> Result<u64, String> {
    let hits = g.aob_scan(SEND_HOOK_AOB, 4)?;
    if hits.len() == 1 {
        return Ok(hits[0]);
    }
    if hits.len() > 1 {
        if !force {
            return Err(format!("строгая сигнатура нашлась {} раз: {:x?}", hits.len(), hits));
        }
        return Ok(hits[0]);
    }
    let tail_aob = &SEND_HOOK_AOB[SEND_PATCH_LEN..];
    let tail = g.aob_scan(tail_aob, 8)?;
    let patched: Vec<u64> = tail
        .into_iter()
        .filter(|&h| {
            let start = h - SEND_PATCH_LEN as u64;
            g.read(start, JMP_QWORD_PREFIX.len()) == Some(JMP_QWORD_PREFIX.to_vec())
        })
        .collect();
    if patched.len() == 1 {
        return Ok(patched[0]);
    }
    if patched.len() > 1 {
        if !force {
            return Err(format!("пропатченных кандидатов {}: {:x?}", patched.len(), patched));
        }
        return Ok(patched[0]);
    }
    let hits = g.aob_scan(&SEND_HOOK_AOB[..SEND_PROLOGUE_LEN], 4)?;
    if hits.is_empty() {
        return Err("пролог Connection::Send не найден".into());
    }
    Ok(hits[0])
}

pub fn find_recv_hook(g: &mut Game, force: bool) -> Result<u64, String> {
    let hits = g.aob_scan(RECV_HOOK_AOB, 8)?;
    if hits.len() == 1 {
        return Ok(hits[0]);
    }
    if hits.is_empty() {
        return Err("сигнатура Connection::ProcessFrame не найдена".into());
    }
    if !force {
        return Err(format!("сигнатура ProcessFrame нашлась {} раз: {:x?}", hits.len(), hits));
    }
    Ok(hits[0])
}

pub fn find_encrypt_fn(g: &mut Game) -> Result<u64, String> {
    let hits = g.aob_scan(ENCRYPT_FN_AOB, 4)?;
    if hits.len() != 1 {
        return Err(format!("сигнатура encryptFn дала {} хитов: {:x?}", hits.len(), hits));
    }
    Ok(hits[0])
}

fn stores_vptr(g: &mut Game, func: u64, vtable: u64) -> bool {
    let Some(code) = g.read(func, CTOR_SCAN_BYTES) else { return false };
    if code.len() < 8 {
        return false;
    }
    for i in 0..code.len().saturating_sub(7) {
        let (rex, op, modrm) = (code[i], code[i + 1], code[i + 2]);
        if !(rex == 0x48 || rex == 0x4C)
            || op != 0x8D
            || !(modrm & 0xC7 == 0x05)
        {
            continue;
        }
        let disp = i32::from_le_bytes(code[i + 3..i + 7].try_into().unwrap());
        let target = (func + i as u64 + 7).wrapping_add(disp as i64 as u64);
        if target != vtable {
            continue;
        }
        let reg = ((rex & 0x04) << 1) | ((modrm >> 3) & 0x07);
        let tail = &code[i + 7..code.len().min(i + 7 + 16)];
        for j in 0..tail.len().saturating_sub(3) {
            let (srex, sop, smodrm) = (tail[j], tail[j + 1], tail[j + 2]);
            if (srex == 0x48 || srex == 0x4C) && sop == 0x89 && (smodrm & 0xC7) == 0x01 {
                let sreg = ((srex & 0x04) << 1) | ((smodrm >> 3) & 0x07);
                if sreg == reg {
                    return true;
                }
            }
        }
    }
    false
}

pub fn find_conn_vtable(g: &mut Game) -> Result<u64, String> {
    let enc = find_encrypt_fn(g)?;
    let exec_ranges = ranges(g, true)?;
    let data_ranges = ranges(g, false)?;
    let pattern = enc.to_le_bytes();
    let mut literals = Vec::new();
    for &(lo, hi) in &data_ranges {
        literals.extend(g.scan_range(lo, hi - lo, &pattern, 8));
    }
    if literals.len() != 1 {
        // быстрый путь не сработал (часть данных не прочиталась) — ищем слот
        // vtable+0x40 с указателем на encryptFn по всему модулю
        let (base, size) = g.module().ok_or("модуль игры не найден")?;
        let hits = g.scan_range(base, size, &pattern, 64);
        let mut vtables: Vec<u64> = hits
            .into_iter()
            .map(|h| h.wrapping_sub(CONN_ENCRYPT_SLOT as u64))
            .filter(|&vt| vt % 8 == 0 && in_ranges(vt, &data_ranges))
            .collect();
        vtables.sort_unstable();
        vtables.dedup();
        let valid: Vec<u64> = vtables
            .into_iter()
            .filter(|&vt| {
                g.must_read(vt, VTABLE_SLOTS_CHECK * 8)
                    .map(|raw| {
                        let slots: Vec<u64> = raw
                            .chunks_exact(8)
                            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
                            .collect();
                        slots.len() >= 8
                            && slots[CONN_ENCRYPT_SLOT / 8] == enc
                            && slots.iter().filter(|&&s| in_ranges(s, &exec_ranges)).count() >= 8
                            && slots
                                .iter()
                                .any(|&s| in_ranges(s, &exec_ranges) && stores_vptr(g, s, vt))
                    })
                    .unwrap_or(false)
            })
            .collect();
        if valid.len() == 1 {
            return Ok(valid[0]);
        }
        return Err(format!(
            "литералов encryptFn в данных {}: {:x?}; по модулю найдено {} кандидатов vtable",
            literals.len(),
            literals,
            valid.len()
        ));
    }
    let vtable = literals[0].wrapping_sub(CONN_ENCRYPT_SLOT as u64);
    if !in_ranges(vtable, &data_ranges) || in_ranges(vtable, &exec_ranges) || vtable % 8 != 0 {
        return Err(format!("начало vtable вне данных: {vtable:#x}"));
    }
    let slots = g.must_read(vtable, VTABLE_SLOTS_CHECK * 8)?;
    let slots: Vec<u64> = slots.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect();
    if slots.len() < 8 || slots[CONN_ENCRYPT_SLOT / 8] != enc {
        return Err("слот encryptFn не подтвердился".into());
    }
    let in_exec = slots.iter().filter(|&&s| in_ranges(s, &exec_ranges)).count();
    if in_exec < 8 {
        return Err("vtable не похожа на таблицу функций".into());
    }
    if !slots.iter().any(|&s| in_ranges(s, &exec_ranges) && stores_vptr(g, s, vtable)) {
        return Err("конструктор, кладущий vptr в [rcx], не найден".into());
    }
    Ok(vtable)
}

pub fn plausible_socket(ptr: u64) -> bool {
    ptr > 0 && ptr < 0x100_0000 && ptr % 4 == 0
}

fn conn_ok(g: &mut Game, conn: u64) -> bool {
    let Ok(wrapper) = rd_u64(g, conn + CONN_WRAPPER as u64) else { return false };
    if wrapper == 0 || wrapper % 8 != 0 {
        return false;
    }
    match rd_u64(g, wrapper + WRAPPER_SOCKET as u64) {
        Ok(sock) => plausible_socket(sock),
        Err(_) => false,
    }
}

pub fn find_connection(g: &mut Game, vtable: u64, heap: bool, limit: usize) -> Option<u64> {
    let pattern = vtable.to_le_bytes();
    let mut areas = ranges(g, false).unwrap_or_default();
    if heap {
        areas.extend(g.regions());
    }
    for (lo, hi) in areas {
        if hi <= lo {
            continue;
        }
        for addr in g.scan_range(lo, hi - lo, &pattern, limit) {
            if conn_ok(g, addr) {
                return Some(addr);
            }
        }
    }
    None
}

pub fn find_socket_ptr(g: &mut Game, conn: u64) -> Result<u64, String> {
    let wrapper = rd_u64(g, conn + CONN_WRAPPER as u64)?;
    if wrapper == 0 || wrapper % 8 != 0 {
        return Err(format!("wrapper негодный: {wrapper:#x}"));
    }
    let slot = wrapper + WRAPPER_SOCKET as u64;
    let sock = rd_u64(g, slot)?;
    if !plausible_socket(sock) {
        return Err(format!("в {slot:#x} не SOCKET: {sock:#x}"));
    }
    Ok(slot)
}

/// Найти живой сокет: (sock_ptr, connection, wrapper).
pub fn find_socket(g: &mut Game) -> Result<(u64, u64, u64), String> {
    let vt = find_conn_vtable(g)?;
    let conn = find_connection(g, vt, false, 64)
        .or_else(|| find_connection(g, vt, true, 64))
        .ok_or("объект Connection не найден")?;
    let sock_ptr = find_socket_ptr(g, conn)?;
    let wrapper = rd_u64(g, conn + CONN_WRAPPER as u64)?;
    Ok((sock_ptr, conn, wrapper))
}

pub struct Diagnose {
    pub image_base: u64,
    pub hook: Option<u64>,
    pub hook_err: Option<String>,
    pub encrypt_fn: Option<u64>,
    pub vtable: Option<u64>,
    pub connection: Option<u64>,
    pub sock_ptr: Option<u64>,
    pub send_fn: Option<u64>,
}

pub fn diagnose(g: &mut Game) -> Diagnose {
    let base = g.image_base().unwrap_or(0);
    let mut d = Diagnose {
        image_base: base,
        hook: None,
        hook_err: None,
        encrypt_fn: None,
        vtable: None,
        connection: None,
        sock_ptr: None,
        send_fn: None,
    };
    match find_send_hook(g, false) {
        Ok(v) => d.hook = Some(v),
        Err(e) => d.hook_err = Some(e),
    }
    d.encrypt_fn = find_encrypt_fn(g).ok();
    d.send_fn = g.resolve_export("ws2_32.dll", "send").ok();
    if let Ok(vt) = find_conn_vtable(g) {
        d.vtable = Some(vt);
        if let Some(conn) = find_connection(g, vt, false, 64).or_else(|| find_connection(g, vt, true, 64)) {
            d.connection = Some(conn);
            d.sock_ptr = find_socket_ptr(g, conn).ok();
        }
    }
    d
}
