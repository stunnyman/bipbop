//! Type1-шифрование (IOCTL 0x221ac4) + поиск RC4 state#1 в active64.sys.

use crate::memory::Game;

/// Найти слот active64 для PID игры и вернуть kernel VA state#1 (`slot+0x240cc`).
/// Сначала таблица слотов, затем fallback-скан образа active64 (FindAllStates).
pub fn find_state1(g: &mut Game) -> Result<u64, String> {
    let (base, size) = g
        .drv
        .lookup_module("active64.sys")
        .ok_or("active64.sys не найден в ядре")?;
    // 1. таблица слотов
    for i in 0..0x32u64 {
        let slot = base + 0x122e40 + i * 0x54480;
        let Some(hdr) = g.drv.kread(slot, 0x70) else { break };
        if hdr.len() < 0x64 || hdr[0x50] == 0 {
            continue;
        }
        let pid = u32::from_le_bytes(hdr[0x60..0x64].try_into().unwrap());
        if pid == g.pid {
            return Ok(slot + 0x240cc);
        }
    }
    // 2. fallback: скан образа active64 на состояния RC4 (0x108, sbox — перестановка)
    let mut states = Vec::new();
    let mut off = 0u64;
    while off + 0x108 <= size {
        let n = (size - off).min(0x100000) as usize;
        let Some(chunk) = g.drv.kread(base + off, n) else { break };
        let mut i = 0usize;
        while i + 0x108 <= chunk.len() {
            if is_state(&chunk[i..i + 0x108]) {
                states.push(base + off + i as u64);
                i += 0x108;
            } else {
                i += 1;
            }
        }
        off += n.saturating_sub(0x107) as u64;
    }
    // берём первую из самой длинной цепочки с шагом 0x108
    let mut best: Option<(u64, usize)> = None;
    let mut run_start = 0usize;
    for i in 1..=states.len() {
        if i == states.len() || states[i] != states[i - 1] + 0x108 {
            let len = i - run_start;
            if best.map(|(_, l)| len > l).unwrap_or(true) {
                best = Some((states[run_start], len));
            }
            run_start = i;
        }
    }
    let (first, _) = best.ok_or("state#1 в active64.sys не найден")?;
    let slot = first - 0x240cc;
    let hdr = g.drv.kread(slot, 0x70).ok_or("слот state#1 не читается")?;
    if hdr.len() < 0x64 || hdr[0x50] == 0 {
        return Err("слот state#1 невалиден".into());
    }
    let pid = u32::from_le_bytes(hdr[0x60..0x64].try_into().unwrap());
    if pid != g.pid {
        return Err(format!("PID слота {pid} != {}", g.pid));
    }
    Ok(first)
}

fn is_state(s: &[u8]) -> bool {
    let i = u32::from_le_bytes(s[0..4].try_into().unwrap());
    let j = u32::from_le_bytes(s[4..8].try_into().unwrap());
    if i >= 0x100 || j >= 0x100 {
        return false;
    }
    let mut seen = [false; 256];
    for &b in &s[8..0x108] {
        if seen[b as usize] {
            return false;
        }
        seen[b as usize] = true;
    }
    true
}

/// Снимок state#1 (i,j) для диагностики рассинхрона.
pub fn state_ij(g: &mut Game, state1: u64) -> Option<(u32, u32)> {
    let s = g.drv.kread(state1, 8)?;
    if s.len() < 8 {
        return None;
    }
    Some((
        u32::from_le_bytes(s[0..4].try_into().ok()?),
        u32::from_le_bytes(s[4..8].try_into().ok()?),
    ))
}

/// Type1-шифрование payload (без 2-байтового префикса) на месте:
/// IOCTL 0x221ac4 (inner XOR + RC4 state#1 + сдвиг conn+0x60).
/// `payload` — user VA буфера (ctx+0x302), `key17` — conn+0x57.
/// Возвращает (state1_va, counter_after).
pub fn encrypt_t1(
    g: &mut Game,
    payload: u64,
    len: u32,
    key17: u64,
    bias: i64,
) -> Result<(u64, u64), String> {
    let state1 = find_state1(g)?;
    let after = g
        .drv
        .encrypt_t1(g.pid, payload, len, key17, state1, bias)
        .ok_or("IOCTL 0x221ac4 (Type1 encrypt) не прошёл")?;
    Ok((state1, after))
}

#[cfg(test)]
mod tests {
    use super::is_state;

    #[test]
    fn state_validation() {
        let mut s = vec![0u8; 0x108];
        s[0..4].copy_from_slice(&1u32.to_le_bytes());
        s[4..8].copy_from_slice(&2u32.to_le_bytes());
        for (i, b) in s[8..0x108].iter_mut().enumerate() {
            *b = i as u8;
        }
        assert!(is_state(&s));
        s[8] = s[9];
        assert!(!is_state(&s));
        s[8] = 0;
        s[0..4].copy_from_slice(&0x100u32.to_le_bytes());
        assert!(!is_state(&s));
    }
}
