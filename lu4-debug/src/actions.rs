use crate::parsers::hex;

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
        _ => hex(p),
    }
}
