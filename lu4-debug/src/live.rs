//! Приём S2C: чтение кольца `ctx+CTX_RX_RING`, inner rolling XOR, отправка фреймов.
use crate::{config::*, memory::Game};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct RxFrame {
    pub seq: u32,
    pub ctr: u64,
    pub data: Vec<u8>,
}

fn u32_at(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(data[off..off + 4].try_into().unwrap())
}

pub fn poll(g: &mut Game, ctx: u64, limit: usize) -> Result<Vec<RxFrame>, String> {
    let head = g.u32(ctx + CTX_RX_HEAD as u64)?;
    let mut tail = g.u32(ctx + CTX_RX_TAIL as u64)?;
    let ring = ctx + CTX_RX_RING as u64;
    let mask = (CTX_RX_RING_SIZE - 1) as u32;
    let mut out = Vec::new();
    while tail != head && out.len() < limit {
        let pos = (tail & mask) as usize;
        let rem = CTX_RX_RING_SIZE - pos;
        if rem < RX_REC_HDR {
            tail = tail.wrapping_add(rem as u32);
            continue;
        }
        let hdr = g.must_read(ring + pos as u64, RX_REC_HDR)?;
        let seq = u32_at(&hdr, 0);
        let ln = u16::from_le_bytes([hdr[4], hdr[5]]) as usize;
        let ctr = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        if ln == 0 {
            tail = tail.wrapping_add(rem as u32);
            continue;
        }
        if ln > RX_MAX_PAYLOAD {
            return Err(format!("битая длина записи кольца: {ln:#x} @ tail={tail:#x}"));
        }
        let need = (RX_REC_HDR + ln + RX_REC_ALIGN - 1) & !(RX_REC_ALIGN - 1);
        if need > rem {
            return Err(format!("запись не помещается до края кольца: {need:#x} > {rem:#x}"));
        }
        let data = g.must_read(ring + (pos + RX_REC_HDR) as u64, ln)?;
        out.push(RxFrame { seq, ctr, data });
        tail = tail.wrapping_add(need as u32);
    }
    if !out.is_empty() {
        if !g.write(ctx + CTX_RX_TAIL as u64, &tail.to_le_bytes()) {
            return Err(format!("не записался tail @ {:#x}", ctx + CTX_RX_TAIL as u64));
        }
    }
    Ok(out)
}

pub fn drain(g: &mut Game, ctx: u64) -> Result<Vec<RxFrame>, String> {
    let mut out = Vec::new();
    for _ in 0..4096 {
        let chunk = poll(g, ctx, 1024)?;
        if chunk.is_empty() {
            break;
        }
        out.extend(chunk);
    }
    Ok(out)
}

pub fn rx_conn(g: &mut Game, ctx: u64) -> Option<u64> {
    let v = g.u64(ctx + CTX_RX_CONN as u64).ok()?;
    (v != 0).then_some(v)
}

pub fn recv_key8(g: &mut Game, conn: u64) -> Option<[u8; 8]> {
    let raw = g.read(conn + CONN_RECV_KEY as u64, 8)?;
    raw.try_into().ok()
}

// --- inner rolling XOR ----------------------------------------------------------
pub fn frame_key(key8: &[u8; 8], ctr: u64) -> [u8; 16] {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(key8);
    key[8..].copy_from_slice(&ctr.to_le_bytes());
    key
}

pub fn decrypt_payload(cipher: &[u8], key16: &[u8; 16]) -> Vec<u8> {
    let mut out = vec![0u8; cipher.len()];
    let mut prev = 0u8;
    for (k, &b) in cipher.iter().enumerate() {
        out[k] = b ^ key16[k & 15] ^ prev;
        prev = b;
    }
    out
}

pub fn encrypt_payload(plain: &[u8], key16: &[u8; 16]) -> Vec<u8> {
    let mut out = vec![0u8; plain.len()];
    let mut prev = 0u8;
    for (k, &b) in plain.iter().enumerate() {
        let c = b ^ key16[k & 15] ^ prev;
        out[k] = c;
        prev = c;
    }
    out
}

pub fn decrypt_with_key8(cipher: &[u8], key8: &[u8; 8], ctr: u64) -> Vec<u8> {
    decrypt_payload(cipher, &frame_key(key8, ctr))
}

// --- отправка (sender.py) ---------------------------------------------------------
#[derive(Clone, Debug, Default)]
pub struct SendResult {
    pub ok: bool,
    pub send_ret: i32,
    pub dt_ms: f64,
    pub ack: u32,
    pub phase: u32,
    pub err: u32,
    pub went: bool,
    pub mode: &'static str,
}

fn put_u32(g: &mut Game, addr: u64, v: u32) -> Result<(), String> {
    if g.write(addr, &v.to_le_bytes()) {
        Ok(())
    } else {
        Err(format!("запись не прошла @ {addr:#x}"))
    }
}
fn put_u64(g: &mut Game, addr: u64, v: u64) -> Result<(), String> {
    if g.write(addr, &v.to_le_bytes()) {
        Ok(())
    } else {
        Err(format!("запись не прошла @ {addr:#x}"))
    }
}

pub fn send(
    g: &mut Game,
    ctx: u64,
    frame: &[u8],
    mode: &'static str,
    trig_off: usize,
) -> Result<SendResult, String> {
    if frame.len() > MAX_FRAME {
        return Err(format!("фрейм {} больше предела", frame.len()));
    }
    put_u64(g, ctx + CTX_BUF_PTR as u64, ctx + CTX_FRAME as u64)?;
    let before = g.u32(ctx + CTX_SEND_OK as u64)?;
    if !g.write(ctx + CTX_FRAME as u64, frame) {
        return Err(format!("запись фрейма не прошла @ {:#x}", ctx + CTX_FRAME as u64));
    }
    put_u32(g, ctx + CTX_LEN as u64, frame.len() as u32)?;
    put_u32(g, ctx + CTX_ACK as u64, 0)?;
    put_u32(g, ctx + CTX_PHASE2_ERR as u64, 0)?;
    put_u32(g, ctx + CTX_SEND_RET as u64, 0)?;
    put_u32(g, ctx + CTX_PHASE as u64, 2)?;
    let t0 = Instant::now();
    put_u32(g, ctx + trig_off as u64, 1)?;
    while t0.elapsed().as_secs_f64() < ACK_TIMEOUT_S {
        let ack = g.u32(ctx + CTX_ACK as u64)?;
        let trig = g.u32(ctx + CTX_TRIGGER as u64)?;
        if ack == 5 {
            break;
        }
        if ack == 0 && trig == 0 && g.u32(ctx + CTX_SEND_OK as u64)? != before {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let dt = t0.elapsed().as_secs_f64();
    let ret = i32::from_le_bytes(g.must_read(ctx + CTX_SEND_RET as u64, 4)?.try_into().unwrap());
    let went = g.u32(ctx + CTX_SEND_OK as u64)? != before;
    Ok(SendResult {
        ok: ret == frame.len() as i32 && went,
        send_ret: ret,
        dt_ms: dt * 1000.0,
        ack: g.u32(ctx + CTX_ACK as u64)?,
        phase: g.u32(ctx + CTX_PHASE as u64)?,
        err: g.u32(ctx + CTX_PHASE2_ERR as u64)?,
        went,
        mode,
    })
}

pub fn seal_python(g: &mut Game, conn: u64, frame: &[u8]) -> Result<Vec<u8>, String> {
    if frame.len() < 3 {
        return Err(format!("фрейм {} байт слишком короткий", frame.len()));
    }
    let total = u16::from_le_bytes([frame[0], frame[1]]) as usize;
    if total != frame.len() {
        return Err(format!("len в заголовке {total} != длине фрейма {}", frame.len()));
    }
    let payload = &frame[2..];
    let mut k = g.must_read(conn + CONN_SEND_KEY as u64, 16)?;
    for _ in 0..5 {
        let ctr = u64::from_le_bytes(k[8..16].try_into().unwrap());
        let cipher = encrypt_payload(payload, &k[..16].try_into().unwrap());
        let k2 = g.must_read(conn + CONN_SEND_KEY as u64, 16)?;
        if k2 == k {
            let new_ctr = ctr.wrapping_add(payload.len() as u64);
            if !g.write(conn + CONN_SEND_CTR as u64, &new_ctr.to_le_bytes()) {
                return Err(format!("запись счётчика не прошла @ {:#x}", conn + CONN_SEND_CTR as u64));
            }
            let mut out = frame[..2].to_vec();
            out.extend_from_slice(&cipher);
            return Ok(out);
        }
        k = k2;
    }
    Err("счётчик conn+0x60 не стабилен".into())
}

/// Режим отправки как у herzbot: auto → Type2 для {0x0C,0x23,0x42,0x45} и 0xD0:sub=0x63,
/// остальные — Type1.
pub fn auto_mode(payload: &[u8]) -> &'static str {
    let op = payload.first().copied().unwrap_or(0);
    let type2 = matches!(op, 0x0C | 0x23 | 0x42 | 0x45)
        || (op == 0xD0 && payload.len() >= 3 && u16::from_le_bytes([payload[1], payload[2]]) == 0x63);
    if type2 { "type2" } else { "type1" }
}

/// Type1: payload шифрует ядро (IOCTL 0x221ac4: inner XOR + RC4 state#1 + сдвиг conn+0x60),
/// затем шеллкод шлёт фрейм через send+5 (в обход AC-хука). Триггер — ctx+0.
pub fn send_t1(
    g: &mut Game,
    ctx: u64,
    frame: &[u8],
    conn: u64,
    bias: i64,
) -> Result<SendResult, String> {
    if frame.len() > MAX_FRAME {
        return Err(format!("фрейм {} больше предела", frame.len()));
    }
    let payload_len = frame.len() - 2;
    put_u64(g, ctx + CTX_BUF_PTR as u64, ctx + CTX_FRAME as u64)?;
    let before = g.u32(ctx + CTX_SEND_OK as u64)?;
    if !g.write(ctx + CTX_FRAME as u64, frame) {
        return Err(format!("запись фрейма не прошла @ {:#x}", ctx + CTX_FRAME as u64));
    }
    put_u32(g, ctx + CTX_LEN as u64, frame.len() as u32)?;
    put_u32(g, ctx + CTX_ACK as u64, 0)?;
    put_u32(g, ctx + CTX_PHASE2_ERR as u64, 0)?;
    put_u32(g, ctx + CTX_SEND_RET as u64, 0)?;
    put_u32(g, ctx + CTX_PHASE as u64, 0)?;
    let t0 = Instant::now();
    put_u32(g, ctx + CTX_TYPEFLAG as u64, 1)?; // Type1 trigger
    // фаза 1: ждём ack==1 (шеллкод забрал триггер)
    while t0.elapsed().as_secs_f64() < ACK_TIMEOUT_S {
        let ack = g.u32(ctx + CTX_ACK as u64)?;
        if ack == 5 {
            break;
        }
        if ack == 1 {
            break;
        }
        if g.u32(ctx + CTX_TYPEFLAG as u64)? == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let ack1 = g.u32(ctx + CTX_ACK as u64)?;
    if ack1 == 1 {
        // продлеваем ожидание в шеллкоде, пока шифруем
        put_u32(g, ctx + CTX_PHASE as u64, 1)?;
        // шифруем payload (ctx+0x302) длиной payload_len, key-блок conn+0x57
        crate::type1::encrypt_t1(
            g,
            ctx + CTX_FRAME as u64 + 2,
            payload_len as u32,
            conn + CONN_SEND_KEY as u64 - 1, // conn+0x57
            bias,
        )?;
        put_u32(g, ctx + CTX_PHASE as u64, 2)?;
        // фаза 2: ждём завершения send
        let t1 = Instant::now();
        while t1.elapsed().as_secs_f64() < ACK_TIMEOUT_S {
            let ack = g.u32(ctx + CTX_ACK as u64)?;
            let trig = g.u32(ctx + CTX_TYPEFLAG as u64)?;
            if ack == 0 && trig == 0 && g.u32(ctx + CTX_SEND_OK as u64)? != before {
                break;
            }
            if ack == 0 && trig == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    let dt = t0.elapsed().as_secs_f64();
    let ret = i32::from_le_bytes(g.must_read(ctx + CTX_SEND_RET as u64, 4)?.try_into().unwrap());
    let went = g.u32(ctx + CTX_SEND_OK as u64)? != before;
    Ok(SendResult {
        ok: ret == frame.len() as i32 && went,
        send_ret: ret,
        dt_ms: dt * 1000.0,
        ack: g.u32(ctx + CTX_ACK as u64)?,
        phase: g.u32(ctx + CTX_PHASE as u64)?,
        err: g.u32(ctx + CTX_PHASE2_ERR as u64)?,
        went,
        mode: "type1",
    })
}

/// shell-режим: шеллкод сам зовёт encryptFn игры (conn пишется в ctx+CTX_REALCONN).
pub fn send_sealed(g: &mut Game, ctx: u64, frame: &[u8], conn: Option<u64>, python_mode: bool) -> Result<SendResult, String> {
    if python_mode {
        let conn = conn.ok_or("для python-режима нужен conn")?;
        let sealed = seal_python(g, conn, frame)?;
        return send(g, ctx, &sealed, "type2", CTX_TRIGGER);
    }
    if let Some(conn) = conn {
        if conn != 0 {
            put_u64(g, ctx + CTX_REALCONN as u64, conn)?;
        }
    }
    send(g, ctx, frame, "type2", CTX_TRIGGER)
}

#[cfg(test)]
mod mode_tests {
    use super::auto_mode;

    #[test]
    fn herzbot_auto_mask() {
        for op in [0x0C, 0x23, 0x42, 0x45] {
            assert_eq!(auto_mode(&[op, 0, 0]), "type2", "op {op:#x}");
        }
        assert_eq!(auto_mode(&[0xD0, 0x63, 0x00]), "type2");
        assert_eq!(auto_mode(&[0xD0, 0x64, 0x00]), "type1");
        assert_eq!(auto_mode(&[0xD0]), "type1");
        for op in [0x0E, 0x0F, 0x10, 0x39] {
            assert_eq!(auto_mode(&[op]), "type1", "op {op:#x}");
        }
    }
}
