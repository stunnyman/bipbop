//! Модель мира LU4 из S2C-пакетов (Задача 1).
//!
//! Форматы пакетов — `docs/HERZBOT_LU4_PARSER_RU.md`, Python-эталон
//! `L:\re\dzr\npy\packets.py` / `parsers.py`. Все чтения проверяют границы,
//! короткие/битые пакеты просто игнорируются (без паники).
use std::collections::HashMap;

#[derive(Clone, Debug, Default)]
pub struct Entity {
    pub object_id: u32,
    pub template_id: u32,
    pub x: i32,
    pub y: i32,
    pub z: i32,
    pub heading: i32,
    pub hp: Option<u32>,
    pub max_hp: Option<u32>,
    pub attackable: bool,
    pub last_seen: u64,
}

#[derive(Clone, Debug, Default)]
pub struct World {
    pub self_id: u32,
    pub self_pos: Option<(i32, i32, i32)>,
    pub self_hp: Option<u32>,
    pub self_max_hp: Option<u32>,
    pub self_mp: Option<u32>,
    pub self_max_mp: Option<u32>,
    pub self_cp: Option<u32>,
    pub self_max_cp: Option<u32>,
    pub target_id: u32,
    pub entities: HashMap<u32, Entity>,
}

// ---------------------------------------------------------------------------
// Безопасные little-endian читатели
// ---------------------------------------------------------------------------

fn u8_at(d: &[u8], off: usize) -> Option<u8> {
    d.get(off).copied()
}

fn u16_at(d: &[u8], off: usize) -> Option<u16> {
    let b = d.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(d: &[u8], off: usize) -> Option<u32> {
    let b = d.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn i32_at(d: &[u8], off: usize) -> Option<i32> {
    u32_at(d, off).map(|v| v as i32)
}

/// UTF-16LE строка до нулевого H (или конца буфера).
/// Возвращает `(следующий offset, был ли терминатор)`. Нечётный хвост не
/// потребляется. Само содержимое строки нам не нужно (имён в модели нет).
fn skip_utf16z(d: &[u8], start: usize) -> Option<(usize, bool)> {
    if start > d.len() {
        return None;
    }
    let mut pos = start;
    while pos + 2 <= d.len() {
        if d[pos] == 0 && d[pos + 1] == 0 {
            return Some((pos + 2, true));
        }
        pos += 2;
    }
    Some((pos, false))
}

impl World {
    pub fn new() -> Self {
        Self::default()
    }

    /// Применить входящий S2C payload (первый байт — opcode). Возвращает true, если мир изменился.
    pub fn apply_s2c(&mut self, payload: &[u8], now_ms: u64) -> bool {
        let Some((&op, _)) = payload.split_first() else {
            return false;
        };
        match op {
            0x0C => self.apply_npc_info(payload, now_ms),
            0x32 => self.apply_user_info(payload, now_ms),
            0x2F => self.apply_move_to_location(payload, now_ms),
            0x23 => self.apply_target_selected(payload),
            0xB9 => self.apply_target_confirmed(payload),
            0x18 => self.apply_status_update(payload, now_ms),
            // Удаление сущности: main-switch `0x08` → блок `0x53f5` → `0x1327f0`
            // (функция с логами `[writeDeleteObject]`), аргумент — D1 (object id).
            // В docs/HERZBOT_LU4_PARSER_RU.md это строка `08 | 53f5 | 1327f0 | D1`.
            0x08 => self.apply_delete_object(payload),
            _ => false,
        }
    }

    /// `0x0C` NpcInfo.
    fn apply_npc_info(&mut self, p: &[u8], now_ms: u64) -> bool {
        let n = p.len().saturating_sub(1);
        // Writer (0x136640) требует N>=0x32 и template в [1000000, 2000000).
        if n < 0x32 {
            return false;
        }
        let Some(object_id) = u32_at(p, 1) else {
            return false;
        };
        let Some(b5) = u8_at(p, 5) else {
            return false;
        };
        let Some(template_raw) = u32_at(p, 0x13) else {
            return false;
        };
        if !(1_000_000..2_000_000).contains(&template_raw) {
            return false;
        }
        let (Some(x), Some(y), Some(z)) = (i32_at(p, 0x17), i32_at(p, 0x1B), i32_at(p, 0x1F))
        else {
            return false;
        };
        let heading = i32_at(p, 0x23).unwrap_or(0);

        // H33..H41 — восемь u16; writer расширяет их в восемь D. Точное
        // назначение протоколом не установлено; как рабочую гипотезу берём
        // H33/H35 как hp/max_hp (0 трактуем как «неизвестно»).
        let (mut hp, mut max_hp) = (None, None);
        if n >= 0x42 {
            let h0 = u16_at(p, 0x33).unwrap_or(0) as u32;
            let h1 = u16_at(p, 0x35).unwrap_or(0) as u32;
            if h0 > 0 {
                hp = Some(h0);
            }
            if h1 > 0 {
                max_hp = Some(h1);
            }
        }

        // B5: `byte != 1` — аргумент 29 writer-а; используем как кандидат
        // флага attackable (B6 — отдельный флаг E+CC, его не смешиваем).
        let attackable = b5 != 1;
        let template_id = template_raw - 1_000_000;

        let mut changed = false;
        let e = self.entities.entry(object_id).or_insert_with(|| {
            changed = true;
            Entity {
                object_id,
                ..Default::default()
            }
        });
        if e.template_id != template_id {
            e.template_id = template_id;
            changed = true;
        }
        if e.x != x || e.y != y || e.z != z {
            e.x = x;
            e.y = y;
            e.z = z;
            changed = true;
        }
        if e.heading != heading {
            e.heading = heading;
            changed = true;
        }
        if hp.is_some() && e.hp != hp {
            e.hp = hp;
            changed = true;
        }
        if max_hp.is_some() && e.max_hp != max_hp {
            e.max_hp = max_hp;
            changed = true;
        }
        if e.attackable != attackable {
            e.attackable = attackable;
            changed = true;
        }
        if e.last_seen != now_ms {
            e.last_seen = now_ms;
            changed = true;
        }
        changed
    }

    /// `0x32` UserInfo: D1 id, две UTF-16LE строки с +9, затем блок K=A+0xB;
    /// XYZ по K+0x9A/9E/A2 только при наличии >=0xAA байт от K.
    fn apply_user_info(&mut self, p: &[u8], now_ms: u64) -> bool {
        let Some(id) = u32_at(p, 1) else {
            return false;
        };
        // Обе строки должны корректно завершиться, иначе координаты не читаем.
        let Some((after_s1, true)) = skip_utf16z(p, 9) else {
            return false;
        };
        let Some((a, true)) = skip_utf16z(p, after_s1) else {
            return false;
        };
        let Some(k) = a.checked_add(0x0B) else {
            return false;
        };
        let xyz = if p.len().saturating_sub(k) >= 0xAA {
            match (i32_at(p, k + 0x9A), i32_at(p, k + 0x9E), i32_at(p, k + 0xA2)) {
                (Some(x), Some(y), Some(z)) => Some((x, y, z)),
                _ => None,
            }
        } else {
            None
        };

        let mut changed = false;
        // Свой персонаж: если self_id ещё 0 — считаем этот UserInfo своим.
        if self.self_id == 0 || self.self_id == id {
            if self.self_id != id {
                self.self_id = id;
                changed = true;
            }
            if let Some(pos) = xyz {
                if self.self_pos != Some(pos) {
                    self.self_pos = Some(pos);
                    changed = true;
                }
            }
            if let Some(e) = self.entities.get_mut(&id) {
                if let Some((x, y, z)) = xyz {
                    if (e.x, e.y, e.z) != (x, y, z) {
                        e.x = x;
                        e.y = y;
                        e.z = z;
                        changed = true;
                    }
                }
                if e.last_seen != now_ms {
                    e.last_seen = now_ms;
                    changed = true;
                }
            }
        } else if let Some(e) = self.entities.get_mut(&id) {
            if let Some((x, y, z)) = xyz {
                if (e.x, e.y, e.z) != (x, y, z) {
                    e.x = x;
                    e.y = y;
                    e.z = z;
                    changed = true;
                }
            }
            if e.last_seen != now_ms {
                e.last_seen = now_ms;
                changed = true;
            }
        }
        changed
    }

    /// `0x2F` MoveToLocation: D1 id, D5/9/D — координаты назначения.
    fn apply_move_to_location(&mut self, p: &[u8], now_ms: u64) -> bool {
        let Some(id) = u32_at(p, 1) else {
            return false;
        };
        let (Some(x), Some(y), Some(z)) = (i32_at(p, 5), i32_at(p, 9), i32_at(p, 0xD)) else {
            return false;
        };
        let mut changed = false;

        if self.self_id != 0 && id == self.self_id {
            let pos = (x, y, z);
            if self.self_pos != Some(pos) {
                self.self_pos = Some(pos);
                changed = true;
            }
            if let Some(e) = self.entities.get_mut(&id) {
                if (e.x, e.y, e.z) != pos {
                    e.x = x;
                    e.y = y;
                    e.z = z;
                    changed = true;
                }
                if e.last_seen != now_ms {
                    e.last_seen = now_ms;
                    changed = true;
                }
            }
            return changed;
        }

        let e = self.entities.entry(id).or_insert_with(|| {
            changed = true;
            Entity {
                object_id: id,
                ..Default::default()
            }
        });
        if (e.x, e.y, e.z) != (x, y, z) {
            e.x = x;
            e.y = y;
            e.z = z;
            changed = true;
        }
        if e.last_seen != now_ms {
            e.last_seen = now_ms;
            changed = true;
        }
        changed
    }

    /// `0x23` TargetSelected: D1 subject, D5 target. Меняем цель, только если
    /// субъект — наш персонаж (или self_id ещё неизвестен).
    fn apply_target_selected(&mut self, p: &[u8]) -> bool {
        let (Some(subject), Some(target)) = (u32_at(p, 1), u32_at(p, 5)) else {
            return false;
        };
        if self.self_id == 0 || subject == self.self_id {
            if self.target_id != target {
                self.target_id = target;
                return true;
            }
        }
        false
    }

    /// `0xB9` TargetConfirmed: D1 → target_id.
    fn apply_target_confirmed(&mut self, p: &[u8]) -> bool {
        let Some(target) = u32_at(p, 1) else {
            return false;
        };
        if self.target_id != target {
            self.target_id = target;
            true
        } else {
            false
        }
    }

    /// `0x18` StatusUpdate: D1 id, D5 count (0..=100), пары D key/D value с +9
    /// шагом 8; при коротком хвосте допускается H значения.
    ///
    /// Ключи HP протоколом официально не закреплены; в herzbot writer
    /// (`0x1392b0`) key 9 пишет E+0x20, key 10 — E+0x24 (соседняя пара полей
    /// сущности). Берём стандартную L2-гипотезу 9=CUR_HP, 10=MAX_HP.
    fn apply_status_update(&mut self, p: &[u8], now_ms: u64) -> bool {
        const KEY_HP: u32 = 9;
        const KEY_MAX_HP: u32 = 10;
        let Some(id) = u32_at(p, 1) else {
            return false;
        };
        let Some(count) = u32_at(p, 5) else {
            return false;
        };
        if count > 100 {
            return false;
        }

        let mut entries: Vec<(u32, u32)> = Vec::with_capacity(count as usize);
        for i in 0..count as usize {
            let Some(pos) = i.checked_mul(8).and_then(|v| v.checked_add(9)) else {
                break;
            };
            let Some(key) = u32_at(p, pos) else {
                break;
            };
            let value = match u32_at(p, pos + 4) {
                Some(v) => v,
                None => match u16_at(p, pos + 4) {
                    Some(v) => v as u32,
                    None => break,
                },
            };
            entries.push((key, value));
        }

        let mut changed = false;
        for (key, value) in entries {
            if id != 0 && id == self.self_id {
                // Hypothesized L2 mapping for current and maximum HP, MP, and CP.
                let stat = match key {
                    KEY_HP => Some(&mut self.self_hp),
                    KEY_MAX_HP => Some(&mut self.self_max_hp),
                    11 => Some(&mut self.self_mp),
                    12 => Some(&mut self.self_max_mp),
                    13 => Some(&mut self.self_cp),
                    14 => Some(&mut self.self_max_cp),
                    _ => None,
                };
                if let Some(stat) = stat {
                    changed |= stat.replace(value) != Some(value);
                }
            }
            if let Some(e) = self.entities.get_mut(&id) {
                let stat = match key {
                    KEY_HP => Some(&mut e.hp),
                    KEY_MAX_HP => Some(&mut e.max_hp),
                    _ => None,
                };
                if let Some(stat) = stat {
                    changed |= stat.replace(value) != Some(value);
                }
            }
        }
        if let Some(e) = self.entities.get_mut(&id) {
            if e.last_seen != now_ms {
                e.last_seen = now_ms;
                changed = true;
            }
        }
        changed
    }

    /// `0x08` DeleteObject: D1 — object_id удаляемой сущности.
    fn apply_delete_object(&mut self, p: &[u8]) -> bool {
        let Some(id) = u32_at(p, 1) else {
            return false;
        };
        let mut changed = false;
        if self.entities.remove(&id).is_some() {
            changed = true;
        }
        if self.target_id == id && id != 0 {
            self.target_id = 0;
            changed = true;
        }
        changed
    }

    /// Сущности в радиусе от своего персонажа, отсортированные по расстоянию.
    pub fn nearby(&self, radius: f32) -> Vec<&Entity> {
        let Some((sx, sy, sz)) = self.self_pos else {
            return Vec::new();
        };
        if !(radius >= 0.0) {
            return Vec::new();
        }
        let r2 = (radius as f64) * (radius as f64);
        let mut out: Vec<(f64, &Entity)> = self
            .entities
            .values()
            .filter_map(|e| {
                let dx = (e.x as f64) - (sx as f64);
                let dy = (e.y as f64) - (sy as f64);
                let dz = (e.z as f64) - (sz as f64);
                let d2 = dx * dx + dy * dy + dz * dz;
                (d2 <= r2).then_some((d2, e))
            })
            .collect();
        out.sort_by(|a, b| {
            a.0.partial_cmp(&b.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.1.object_id.cmp(&b.1.object_id))
        });
        out.into_iter().map(|(_, e)| e).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d32(v: u32) -> [u8; 4] {
        v.to_le_bytes()
    }
    fn i32b(v: i32) -> [u8; 4] {
        v.to_le_bytes()
    }
    fn u16b(v: u16) -> [u8; 2] {
        v.to_le_bytes()
    }
    fn utf16z(s: &str) -> Vec<u8> {
        let mut v: Vec<u8> = s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        v.extend_from_slice(&[0, 0]);
        v
    }

    /// Синтетический NpcInfo 0x0C достаточной длины (>= 0x63 байт).
    fn npc_info(id: u32, template_raw: u32, xyz: (i32, i32, i32), b5: u8) -> Vec<u8> {
        let mut p = vec![0u8; 0x63];
        p[0] = 0x0C;
        p[1..5].copy_from_slice(&d32(id));
        p[5] = b5;
        p[6] = 0;
        p[0x13..0x17].copy_from_slice(&d32(template_raw));
        p[0x17..0x1B].copy_from_slice(&i32b(xyz.0));
        p[0x1B..0x1F].copy_from_slice(&i32b(xyz.1));
        p[0x1F..0x23].copy_from_slice(&i32b(xyz.2));
        p[0x23..0x27].copy_from_slice(&i32b(1234));
        p[0x33..0x35].copy_from_slice(&u16b(100));
        p[0x35..0x37].copy_from_slice(&u16b(250));
        p
    }

    /// UserInfo 0x32 с двумя строками и блоком K длиной >= 0xAA.
    fn user_info(id: u32, xyz: (i32, i32, i32)) -> Vec<u8> {
        let mut p = vec![0x32];
        p.extend_from_slice(&d32(id));
        p.extend_from_slice(&[0u8; 4]); // +5..8 пропущены
        p.extend_from_slice(&utf16z("Hero"));
        p.extend_from_slice(&utf16z("Title"));
        let k = p.len() + 0x0B;
        p.resize(k + 0xAA, 0);
        p[k + 0x9A..k + 0x9E].copy_from_slice(&i32b(xyz.0));
        p[k + 0x9E..k + 0xA2].copy_from_slice(&i32b(xyz.1));
        p[k + 0xA2..k + 0xA6].copy_from_slice(&i32b(xyz.2));
        p
    }

    fn move_pkt(id: u32, xyz: (i32, i32, i32)) -> Vec<u8> {
        let mut p = vec![0u8; 0x1B];
        p[0] = 0x2F;
        p[1..5].copy_from_slice(&d32(id));
        p[5..9].copy_from_slice(&i32b(xyz.0));
        p[9..13].copy_from_slice(&i32b(xyz.1));
        p[13..17].copy_from_slice(&i32b(xyz.2));
        p
    }

    #[test]
    fn npc_info_parses_and_updates() {
        let mut w = World::new();
        assert!(w.apply_s2c(&npc_info(100, 1_000_001, (10, 20, 30), 0), 1000));
        let e = w.entities.get(&100).unwrap();
        assert_eq!(e.object_id, 100);
        assert_eq!(e.template_id, 1);
        assert_eq!((e.x, e.y, e.z), (10, 20, 30));
        assert_eq!(e.heading, 1234);
        assert_eq!(e.hp, Some(100));
        assert_eq!(e.max_hp, Some(250));
        assert!(e.attackable);
        assert_eq!(e.last_seen, 1000);

        // Повторное применение с теми же данными и тем же временем — без изменений.
        assert!(!w.apply_s2c(&npc_info(100, 1_000_001, (10, 20, 30), 0), 1000));
        // Новое время — last_seen меняется.
        assert!(w.apply_s2c(&npc_info(100, 1_000_001, (10, 20, 30), 0), 2000));
        assert_eq!(w.entities[&100].last_seen, 2000);
    }

    #[test]
    fn npc_info_rejects_bad_template_and_short() {
        let mut w = World::new();
        // Короткий пакет
        assert!(!w.apply_s2c(&[0x0C, 1, 0, 0, 0], 1));
        // template вне [1000000, 2000000)
        let mut p = npc_info(100, 999_999, (0, 0, 0), 0);
        assert!(!w.apply_s2c(&p, 1));
        p[0x13..0x17].copy_from_slice(&d32(2_000_000));
        assert!(!w.apply_s2c(&p, 1));
        assert!(w.entities.is_empty());
    }

    #[test]
    fn user_info_sets_self_and_position() {
        let mut w = World::new();
        let p = user_info(42, (100, -200, 300));
        assert!(w.apply_s2c(&p, 500));
        assert_eq!(w.self_id, 42);
        assert_eq!(w.self_pos, Some((100, -200, 300)));
        // Повтор без изменений
        assert!(!w.apply_s2c(&p, 500));

        // UserInfo без полного блока XYZ: self_id запоминается, позиция не трогается.
        let mut short = vec![0x32];
        short.extend_from_slice(&d32(42));
        short.extend_from_slice(&[0u8; 4]);
        short.extend_from_slice(&utf16z("Hero"));
        short.extend_from_slice(&utf16z("Title"));
        short.extend_from_slice(&[0u8; 0x20]);
        assert!(!w.apply_s2c(&short, 600));
        assert_eq!(w.self_id, 42);
        assert_eq!(w.self_pos, Some((100, -200, 300)));
    }

    #[test]
    fn user_info_other_player_does_not_replace_self() {
        let mut w = World::new();
        assert!(w.apply_s2c(&user_info(1, (0, 0, 0)), 10));
        assert_eq!(w.self_id, 1);
        // Другой игрок (сущности нет) — self не меняется.
        assert!(!w.apply_s2c(&user_info(2, (5, 5, 5)), 20));
        assert_eq!(w.self_id, 1);
        assert_eq!(w.self_pos, Some((0, 0, 0)));
    }

    #[test]
    fn move_updates_existing_and_creates_missing() {
        let mut w = World::new();
        // Движение неизвестной сущности создаёт её.
        assert!(w.apply_s2c(&move_pkt(7, (1, 2, 3)), 100));
        let e = w.entities.get(&7).unwrap();
        assert_eq!((e.x, e.y, e.z), (1, 2, 3));
        assert_eq!(e.last_seen, 100);
        // Обновление существующей.
        assert!(w.apply_s2c(&move_pkt(7, (4, 5, 6)), 200));
        let e = w.entities.get(&7).unwrap();
        assert_eq!((e.x, e.y, e.z), (4, 5, 6));
        assert_eq!(e.last_seen, 200);
        // Повтор тех же координат в тот же timestamp — false.
        assert!(!w.apply_s2c(&move_pkt(7, (4, 5, 6)), 200));
        // Слишком короткий пакет.
        assert!(!w.apply_s2c(&[0x2F, 7, 0, 0, 0, 1, 2], 300));
    }

    #[test]
    fn move_for_self_updates_self_pos() {
        let mut w = World::new();
        w.apply_s2c(&user_info(5, (0, 0, 0)), 1);
        assert!(w.apply_s2c(&move_pkt(5, (50, 60, 70)), 2));
        assert_eq!(w.self_pos, Some((50, 60, 70)));
        assert!(w.entities.is_empty());
    }

    #[test]
    fn target_selected_and_confirmed() {
        let mut w = World::new();
        w.self_id = 10;
        let mut p = vec![0u8; 25];
        p[0] = 0x23;
        p[1..5].copy_from_slice(&d32(10));
        p[5..9].copy_from_slice(&d32(77));
        assert!(w.apply_s2c(&p, 1));
        assert_eq!(w.target_id, 77);
        assert!(!w.apply_s2c(&p, 1));

        // Чужой субъект не меняет цель.
        p[1..5].copy_from_slice(&d32(11));
        p[5..9].copy_from_slice(&d32(88));
        assert!(!w.apply_s2c(&p, 1));
        assert_eq!(w.target_id, 77);

        // Подтверждение 0xB9.
        let mut c = vec![0xB9];
        c.extend_from_slice(&d32(99));
        assert!(w.apply_s2c(&c, 1));
        assert_eq!(w.target_id, 99);
        assert!(!w.apply_s2c(&c, 1));
        // Короткий 0xB9.
        assert!(!w.apply_s2c(&[0xB9, 1, 2], 1));
    }

    #[test]
    fn target_selected_when_self_unknown() {
        let mut w = World::new();
        let mut p = vec![0u8; 25];
        p[0] = 0x23;
        p[1..5].copy_from_slice(&d32(10));
        p[5..9].copy_from_slice(&d32(55));
        assert!(w.apply_s2c(&p, 1));
        assert_eq!(w.target_id, 55);
    }

    #[test]
    fn status_update_sets_self_stats_without_entity() {
        let mut w = World::new();
        assert!(w.apply_s2c(&user_info(42, (10, -20, 30)), 1));
        assert_eq!(w.self_pos, Some((10, -20, 30)));
        assert!(w.apply_s2c(&move_pkt(42, (-40, 50, 60)), 2));
        assert_eq!(w.self_pos, Some((-40, 50, 60)));
        assert!(w.entities.is_empty());

        let mut packet = vec![0x18];
        packet.extend_from_slice(&d32(42));
        packet.extend_from_slice(&d32(6));
        for (key, value) in [(9, 80), (10, 100), (11, 60), (12, 70), (13, 0), (14, 50)] {
            packet.extend_from_slice(&d32(key));
            packet.extend_from_slice(&d32(value));
        }

        for short in [&packet[..13], &[0x32, 42][..], &[0x2F, 42][..]] {
            assert!(!w.apply_s2c(short, 3));
        }
        assert_eq!(w.self_hp, None);
        assert_eq!(w.self_pos, Some((-40, 50, 60)));
        assert!(w.apply_s2c(&packet, 4));
        assert_eq!((w.self_hp, w.self_max_hp), (Some(80), Some(100)));
        assert_eq!((w.self_mp, w.self_max_mp), (Some(60), Some(70)));
        assert_eq!((w.self_cp, w.self_max_cp), (Some(0), Some(50)));
        assert!(!w.apply_s2c(&packet, 5));
    }

    #[test]
    fn status_update_sets_hp_and_handles_short_tail() {
        let mut w = World::new();
        w.apply_s2c(&npc_info(100, 1_000_001, (0, 0, 0), 0), 1);

        // key 9 -> hp, key 10 -> max_hp, key 11 -> игнорируется.
        let mut p = vec![0x18];
        p.extend_from_slice(&d32(100));
        p.extend_from_slice(&d32(3));
        for (k, v) in [(9u32, 80u32), (10, 200), (11, 50)] {
            p.extend_from_slice(&d32(k));
            p.extend_from_slice(&d32(v));
        }
        assert!(w.apply_s2c(&p, 500));
        let e = w.entities.get(&100).unwrap();
        assert_eq!(e.hp, Some(80));
        assert_eq!(e.max_hp, Some(200));
        assert_eq!(e.last_seen, 500);
        assert!(!w.apply_s2c(&p, 500));

        // Короткий хвост: значение как H (2 байта).
        let mut short = vec![0x18];
        short.extend_from_slice(&d32(100));
        short.extend_from_slice(&d32(1));
        short.extend_from_slice(&d32(9));
        short.extend_from_slice(&u16b(77));
        assert!(w.apply_s2c(&short, 600));
        assert_eq!(w.entities[&100].hp, Some(77));

        // Битые/короткие пакеты не паникуют.
        assert!(!w.apply_s2c(&[0x18], 1));
        assert!(!w.apply_s2c(&[0x18, 100, 0, 0, 0, 1, 0], 1));
        assert!(!w.apply_s2c(&[0x18, 100, 0, 0, 0, 200, 0, 0, 0], 1));
        // Неизвестный id — false.
        let mut unknown = vec![0x18];
        unknown.extend_from_slice(&d32(999));
        unknown.extend_from_slice(&d32(1));
        unknown.extend_from_slice(&d32(9));
        unknown.extend_from_slice(&d32(1));
        assert!(!w.apply_s2c(&unknown, 1));
    }

    #[test]
    fn delete_object_removes_entity_and_clears_target() {
        let mut w = World::new();
        w.apply_s2c(&npc_info(100, 1_000_001, (0, 0, 0), 0), 1);
        w.target_id = 100;
        let mut del = vec![0x08];
        del.extend_from_slice(&d32(100));
        assert!(w.apply_s2c(&del, 2));
        assert!(!w.entities.contains_key(&100));
        assert_eq!(w.target_id, 0);
        // Повторное удаление — false.
        assert!(!w.apply_s2c(&del, 3));
        assert!(!w.apply_s2c(&[0x08, 1], 3));
    }

    #[test]
    fn short_and_empty_packets_do_not_panic() {
        let mut w = World::new();
        assert!(!w.apply_s2c(&[], 0));
        for op in [0x08u8, 0x0C, 0x18, 0x23, 0x2F, 0x32, 0xB9] {
            for len in 1..=20usize {
                let mut p = vec![0u8; len];
                p[0] = op;
                let _ = w.apply_s2c(&p, len as u64);
            }
        }
    }

    #[test]
    fn nearby_sorts_filters_and_respects_radius() {
        let mut w = World::new();
        w.self_pos = Some((0, 0, 0));
        w.apply_s2c(&npc_info(1, 1_000_001, (30, 40, 0), 0), 1); // dist 50
        w.apply_s2c(&npc_info(2, 1_000_001, (3, 4, 0), 0), 1); // dist 5
        w.apply_s2c(&npc_info(3, 1_000_001, (300, 400, 0), 0), 1); // dist 500
        w.apply_s2c(&npc_info(4, 1_000_001, (-6, 8, 0), 0), 1); // dist 10
        w.apply_s2c(&npc_info(5, 1_000_001, (0, 0, 20), 0), 1); // dist 20

        let ids: Vec<u32> = w.nearby(60.0).iter().map(|e| e.object_id).collect();
        assert_eq!(ids, vec![2, 4, 5, 1]);

        let ids2: Vec<u32> = w.nearby(10.0).iter().map(|e| e.object_id).collect();
        assert_eq!(ids2, vec![2, 4]);

        assert!(w.nearby(0.0).is_empty());
        assert!(w.nearby(-1.0).is_empty());
        assert!(w.nearby(1000.0).len() == 5);

        // Без self_pos — пусто.
        let w2 = World::new();
        assert!(w2.nearby(1000.0).is_empty());
    }

    #[test]
    fn full_scenario_radar() {
        let mut w = World::new();
        assert!(w.apply_s2c(&user_info(1, (1000, 1000, 0)), 1));
        assert!(w.apply_s2c(&npc_info(200, 1_000_042, (1010, 1000, 0), 0), 2));
        assert!(w.apply_s2c(&npc_info(201, 1_000_043, (1050, 1000, 0), 1), 2));

        let near = w.nearby(100.0);
        assert_eq!(near.len(), 2);
        assert_eq!(near[0].object_id, 200);
        assert_eq!(near[0].template_id, 42);
        assert_eq!(near[1].object_id, 201);
        assert_eq!(near[1].template_id, 43);

        // Цель и статус цели.
        let mut ts = vec![0u8; 21];
        ts[0] = 0x23;
        ts[1..5].copy_from_slice(&d32(1));
        ts[5..9].copy_from_slice(&d32(200));
        assert!(w.apply_s2c(&ts, 3));
        assert_eq!(w.target_id, 200);

        let mut st = vec![0x18];
        st.extend_from_slice(&d32(200));
        st.extend_from_slice(&d32(2));
        st.extend_from_slice(&d32(10));
        st.extend_from_slice(&d32(500));
        st.extend_from_slice(&d32(9));
        st.extend_from_slice(&d32(123));
        assert!(w.apply_s2c(&st, 4));
        assert_eq!(w.entities[&200].hp, Some(123));
        assert_eq!(w.entities[&200].max_hp, Some(500));

        // Удаление цели.
        let mut del = vec![0x08];
        del.extend_from_slice(&d32(200));
        assert!(w.apply_s2c(&del, 5));
        assert_eq!(w.target_id, 0);
        assert_eq!(w.nearby(100.0).len(), 1);
    }
}
