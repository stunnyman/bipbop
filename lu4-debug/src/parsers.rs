pub use crate::kinds::S2C_KINDS;


use std::fmt::Write;

pub fn hex(p: &[u8]) -> String {
    let mut s = String::with_capacity(p.len() * 3);
    for (i, x) in p.iter().enumerate() {
        if i != 0 {
            s.push(' ');
        }
        write!(s, "{x:02X}").unwrap();
    }
    s
}

fn utf16z(p: &[u8], start: usize) -> Option<(String, usize, bool)> {
    if start >= p.len() {
        return None;
    }
    let mut pos = start;
    while pos + 2 <= p.len() {
        if p[pos] == 0 && p[pos + 1] == 0 {
            let words: Vec<u16> = p[start..pos]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            return Some((String::from_utf16_lossy(&words), pos + 2, true));
        }
        pos += 2;
    }
    let words: Vec<u16> = p[start..pos]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some((String::from_utf16_lossy(&words), pos, false))
}

pub fn s2c(p: &[u8]) -> String {
    let Some((op, _)) = p.split_first() else {
        return "Пустая запись".into();
    };
    let Some((_, kind)) = S2C_KINDS.iter().find(|(n, _)| n == op) else {
        return hex(p);
    };
    let word = |i| u32::from_le_bytes(p[i..i + 4].try_into().unwrap());
    match *op {
        0x18 if p.len() >= 9 => {
            let count = word(5) as usize;
            let mut s = format!("{kind} · объект {} · записей {count}", word(1));
            if count > 100 {
                return format!("{s} · неверный счётчик");
            }
            for i in 0..count {
                let pos = 9 + 8 * i;
                if pos + 6 > p.len() {
                    s.push_str(" · неполная запись");
                    break;
                }
                let value = if pos + 8 <= p.len() {
                    word(pos + 4)
                } else {
                    u16::from_le_bytes([p[pos + 4], p[pos + 5]]) as u32
                };
                write!(s, " · {}={value}", word(pos)).unwrap();
            }
            s
        }
        0x25 | 0x26 | 0x28 | 0x29 | 0x49 | 0x51 if p.len() >= 5 => {
            format!("{kind} · значение {}", word(1))
        }
        0x62 if p.len() >= 5 => format!("{kind} · ID сообщения {}", word(1)),
        0x4a if p.len() >= 0x0e => {
            let (s1, mut pos, ok1) = utf16z(p, 0x0e).unwrap_or_default();
            if ok1 && pos + 4 <= p.len() {
                pos += 4;
            }
            let (s2, _pos, _ok2) = if ok1 {
                utf16z(p, pos).unwrap_or_default()
            } else {
                (String::new(), pos, false)
            };
            let mut s = if s1.is_empty() {
                format!("{kind} · Чат")
            } else {
                format!("{kind} · Чат · {s1}")
            };
            if !s2.is_empty() {
                write!(s, ": {s2}").unwrap();
            }
            s
        }
        0xb9 if p.len() >= 5 => format!("{kind} · цель {}", word(1)),
        0x11 if p.len() >= 4 => format!("{kind} · записей {}", u16::from_le_bytes([p[2], p[3]])),
        0x21 | 0x5f | 0xce if p.len() >= 5 => format!("{kind} · записей {}", word(1)),
        0x72 if p.len() >= 33 => {
            let coord = |i| i32::from_le_bytes(p[i..i + 4].try_into().unwrap());
            format!("{kind} · ({}, {}, {})", coord(21), coord(25), coord(29))
        }
        0x27 if p.len() >= 8 => format!(
            "{kind} · {}",
            u32::from_le_bytes(p[1..5].try_into().unwrap())
        ),
        _ => format!("{kind} · {}", hex(p)),
    }
}

#[test]
fn table() {
    assert_eq!(S2C_KINDS.len(), 56);
    assert_eq!(s2c(&[0xff, 1]), "FF 01");
    assert_eq!(s2c(&[0x27, 3, 0, 0, 0, 0, 0, 0]), "value_event · 3");

    // 0x4A: UTF-16LE строки (эхо чата: имя + текст)
    let mut p = vec![0x4A];
    p.extend_from_slice(&[0x44, 0x68, 0x40, 0x4E]);
    p.extend_from_slice(&[0x1A, 0, 0, 0]);
    p.extend_from_slice(&[0, 0, 0, 0]);
    p.push(0); // байт на 0x0D, строка начинается с 0x0E
    p.extend_from_slice(&[0x79, 0, 0x65, 0, 0x61, 0, 0, 0]);
    p.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
    p.extend_from_slice(&[0x31, 0, 0x31, 0, 0, 0]);
    let text = s2c(&p);
    assert!(text.contains("strings_4a"), "{text}");
    assert!(text.contains("Чат · yea: 11"), "{text}");

    // Кириллица во второй строке (пример из чата)
    let mut cyr = vec![0x4A];
    cyr.extend_from_slice(&[0x18, 0x3D, 0xE0, 0x4A, 0x4A, 0x1A, 0x6E, 0x00]);
    cyr.extend_from_slice(&[0x00, 0x14, 0, 0]);
    cyr.push(0); // строка начинается с 0x0E
    cyr.extend_from_slice(&[0x4F, 0, 0x6C, 0, 0x69, 0, 0x76, 0, 0x6B, 0, 0x69, 0, 0x6E, 0, 0, 0]);
    cyr.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
    for ch in "Привет".encode_utf16() {
        cyr.extend_from_slice(&ch.to_le_bytes());
    }
    cyr.extend_from_slice(&[0, 0]);
    let cyr_text = s2c(&cyr);
    assert!(cyr_text.contains("Чат · Olivkin: Привет"), "{cyr_text}");

    // Пример 2: ник Leafsong + текст WTB
    let mut leaf = vec![0x4A];
    leaf.extend_from_slice(&[0x8B, 0xD4, 0x60, 0x4C, 0x4B, 0xCF, 0x5A, 0x00]);
    leaf.extend_from_slice(&[0x00, 0x14, 0, 0]);
    leaf.push(0);
    leaf.extend_from_slice(&[0x4C, 0, 0x65, 0, 0x61, 0, 0x66, 0, 0x73, 0, 0x6F, 0, 0x6E, 0, 0x67, 0, 0, 0]);
    leaf.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
    for ch in "WTB Vallhala Sword R".encode_utf16() {
        leaf.extend_from_slice(&ch.to_le_bytes());
    }
    leaf.extend_from_slice(&[0, 0]);
    let leaf_text = s2c(&leaf);
    assert!(leaf_text.contains("Чат · Leafsong: WTB Vallhala Sword R"), "{leaf_text}");
}
