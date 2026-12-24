//! Патч «игра думает, что она foreground»: `FWindowsPlatformApplicationMisc::IsThisApplicationForeground`
//! -> `mov al, 1; ret` (B0 01 C3). Реальный фокус Windows не трогается.
use crate::memory::Game;

/// Пролог `sub rsp,0x28; call [rip+...]` (GetForegroundWindow).
const AOB: &[u8] = &[0x48, 0x83, 0xEC, 0x28, 0xFF, 0x15];
const PATCH: &[u8] = &[0xB0, 0x01, 0xC3];

/// Найти `IsThisApplicationForeground` и пропатчить на `mov al,1; ret`.
/// Возвращает (адрес, исходные 3 байта) или None, если уже пропатчено.
pub fn patch_foreground(g: &mut Game) -> Result<(u64, Vec<u8>), String> {
    let hits = g.aob_scan(AOB, 32)?;
    for h in hits {
        let Ok(b) = g.must_read(h, 0x20) else { continue };
        // sub rsp,0x28; call [rip+..]; mov rcx,rax; lea rdx,[rsp+0x30]; call [rip+..]
        if b.len() < 0x18
            || &b[0..6] != AOB
            || b[10..16] != [0x48, 0x8B, 0xC8, 0x48, 0x8D, 0x54]
            || b[16..19] != [0x24, 0x30, 0xFF]
        {
            continue;
        }
        if b[0..3] == *PATCH {
            return Ok((h, Vec::new()));
        }
        let orig = b[0..3].to_vec();
        if !g.write(h, PATCH) {
            return Err(format!("не записался патч foreground @ {h:#x}"));
        }
        if g.must_read(h, 3).ok().as_deref() != Some(PATCH) {
            return Err(format!("патч foreground не удержался @ {h:#x}"));
        }
        return Ok((h, orig));
    }
    Err("IsThisApplicationForeground (AOB 48 83 EC 28 FF 15) не найден".into())
}

/// Вернуть исходные байты (если патч ставили мы).
pub fn restore(g: &mut Game, addr: u64, orig: &[u8]) {
    if orig.len() == 3 {
        let _ = g.write(addr, orig);
    }
}
