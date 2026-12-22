use crate::parsers::hex;

fn u32_at(p: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(p[i..i + 4].try_into().unwrap())
}

fn i32_at(p: &[u8], i: usize) -> i32 {
    i32::from_le_bytes(p[i..i + 4].try_into().unwrap())
}

pub fn c2s(p: &[u8]) -> String {
    match p {
        [0x39, a, b, c, d, f1, 0, 0, 0, f2] => format!(
            "Навык {} · флаги {f1}/{f2}",
            u32::from_le_bytes([*a, *b, *c, *d])
        ),
        [0x0e, text @ ..] if text.len() == 14 => {
            let w: Vec<_> = text
                .chunks_exact(2)
                .map(|s| u16::from_le_bytes([s[0], s[1]]))
                .take_while(|&w| w != 0)
                .collect();
            format!("Чат: {}", String::from_utf16_lossy(&w))
        }
        [0x0f, rest @ ..] if rest.len() == 17 => format!(
            "Цель: {} · ({}, {}, {}) · действие {}",
            u32_at(rest, 0),
            i32_at(rest, 4),
            i32_at(rest, 8),
            i32_at(rest, 12),
            rest[16]
        ),
        [0x10, rest @ ..] if rest.len() == 17 => format!(
            "Атака: {} · ({}, {}, {}) · действие {}",
            u32_at(rest, 0),
            i32_at(rest, 4),
            i32_at(rest, 8),
            i32_at(rest, 12),
            rest[16]
        ),
        [0x0c, 0x01, rest @ ..] if rest.len() == 24 => format!(
            "Движение: ({}, {}, {}) от ({}, {}, {})",
            i32_at(rest, 0),
            i32_at(rest, 4),
            i32_at(rest, 8),
            i32_at(rest, 12),
            i32_at(rest, 16),
            i32_at(rest, 20)
        ),
        _ => hex(p),
    }
}

#[test]
fn formats_actions() {
    let target = crate::packets::build_target(0x4B811D18, -14128, 123290, -3124).unwrap();
    assert_eq!(
        c2s(&target[2..]),
        "Цель: 1266752792 · (-14128, 123290, -3124) · действие 0"
    );
    let attack = crate::packets::build_attack(42, 1, -2, 3).unwrap();
    assert_eq!(c2s(&attack[2..]), "Атака: 42 · (1, -2, 3) · действие 0");
    let mv = crate::packets::build_move(10, 20, 30, (1, 2, 3)).unwrap();
    assert_eq!(c2s(&mv[2..]), "Движение: (10, 20, 30) от (1, 2, 3)");
    // неверная длина/флаги — сырой hex, без паники
    assert_eq!(c2s(&[0x0f, 1, 2]), "0F 01 02");
    assert_eq!(c2s(&[0x0c, 0x02]), "0C 02");
}
