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
}
