use crate::frame::build_frame;
use std::time::{Duration, Instant};

pub const C2S_MOVE: u8 = 0x0C;
pub const C2S_SAY: u8 = 0x0E;
pub const C2S_TARGET: u8 = 0x0F;
pub const C2S_ATTACK: u8 = 0x10;
pub const C2S_USE_SKILL: u8 = 0x39;

pub fn build_chat(message: &str) -> Result<Vec<u8>, &'static str> {
    let mut data = [0; 15];
    data[0] = C2S_SAY;
    if message.is_empty() {
        return Err("пустое сообщение");
    }
    if message.contains('\0') {
        return Err("нулевой символ завершает сообщение");
    }
    for (i, c) in message.encode_utf16().enumerate() {
        if i >= 7 {
            return Err("допустимо не более 7 кодовых единиц UTF-16");
        }
        data[1 + 2 * i..3 + 2 * i].copy_from_slice(&c.to_le_bytes());
    }
    build_frame(&data)
}

pub fn build_use_skill(id: u32) -> Vec<u8> {
    let mut data = [0; 10];
    data[0] = C2S_USE_SKILL;
    data[1..5].copy_from_slice(&id.to_le_bytes());
    build_frame(&data).expect("фиксированный размер")
}

/// UseMagicSkill (0x39) с явной проверкой skill_id (0 — невалидный ID).
pub fn build_use_skill_checked(id: u32) -> Result<Vec<u8>, &'static str> {
    if id == 0 {
        return Err("нулевой ID скилла");
    }
    let mut data = [0; 10];
    data[0] = C2S_USE_SKILL;
    data[1..5].copy_from_slice(&id.to_le_bytes());
    build_frame(&data)
}

/// Координата в C2S-пакетах: Python-контракт принимает i32/u32 диапазон
/// (`-0x80000000..=0xFFFFFFFF`) и пишет младшие 32 бита little-endian.
fn coord(value: i64) -> Result<[u8; 4], &'static str> {
    if !(-0x8000_0000..=0xFFFF_FFFF).contains(&value) {
        return Err("координата вне диапазона i32/u32");
    }
    Ok((value as u32).to_le_bytes())
}

fn build_target_like(
    opcode: u8,
    target_id: u32,
    x: impl Into<i64>,
    y: impl Into<i64>,
    z: impl Into<i64>,
) -> Result<Vec<u8>, &'static str> {
    let mut data = [0u8; 18];
    data[0] = opcode;
    data[1..5].copy_from_slice(&target_id.to_le_bytes());
    data[5..9].copy_from_slice(&coord(x.into())?);
    data[9..13].copy_from_slice(&coord(y.into())?);
    data[13..17].copy_from_slice(&coord(z.into())?);
    // data[17] — action_id = 0
    build_frame(&data)
}

/// Выбор цели (ForceChangeTarget, 0x0F):
/// `[0x0F][u32 target_id][i32 x,y,z][u8 action_id=0]` — payload 18 байт.
pub fn build_target(
    target_id: u32,
    x: impl Into<i64>,
    y: impl Into<i64>,
    z: impl Into<i64>,
) -> Result<Vec<u8>, &'static str> {
    build_target_like(C2S_TARGET, target_id, x, y, z)
}

/// Атака цели (AttackRequest, 0x10): та же раскладка, что у `build_target`.
pub fn build_attack(
    target_id: u32,
    x: impl Into<i64>,
    y: impl Into<i64>,
    z: impl Into<i64>,
) -> Result<Vec<u8>, &'static str> {
    build_target_like(C2S_ATTACK, target_id, x, y, z)
}

/// Движение (MoveToLocation, 0x0C):
/// `[0x0C][0x01][i32 dst x,y,z][i32 src x,y,z]` — payload 26 байт.
pub fn build_move(
    x: impl Into<i64>,
    y: impl Into<i64>,
    z: impl Into<i64>,
    origin: (i64, i64, i64),
) -> Result<Vec<u8>, &'static str> {
    let mut data = [0u8; 26];
    data[0] = C2S_MOVE;
    data[1] = 0x01;
    let dst = [coord(x.into())?, coord(y.into())?, coord(z.into())?];
    let src = [coord(origin.0)?, coord(origin.1)?, coord(origin.2)?];
    for (i, c) in dst.iter().chain(src.iter()).enumerate() {
        data[2 + 4 * i..6 + 4 * i].copy_from_slice(c);
    }
    build_frame(&data)
}

/// Минимальный интервал между исходящими действиями (цель/атака/скилл/движение):
/// «человеческий» темп, чтобы не бить пакетами в одном кадре.
pub const ACTION_INTERVAL: Duration = Duration::from_millis(200);

/// Планировщик троттлинга без блокировки: выдаёт момент, когда пакет можно отправить.
#[derive(Debug, Clone)]
pub struct Throttle {
    interval: Duration,
    next: Option<Instant>,
}

impl Throttle {
    pub fn new(interval: Duration) -> Self {
        Self { interval, next: None }
    }

    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// Забронировать ближайший слот `>= now` и вернуть его время.
    pub fn schedule(&mut self, now: Instant) -> Instant {
        let at = match self.next {
            Some(t) if t > now => t,
            _ => now,
        };
        self.next = Some(at + self.interval);
        at
    }

    pub fn delay(&self, now: Instant) -> Duration {
        self.next
            .filter(|&t| t > now)
            .map(|t| t - now)
            .unwrap_or(Duration::ZERO)
    }

    pub fn ready(&self, now: Instant) -> bool {
        self.delay(now).is_zero()
    }

    pub fn reset(&mut self) {
        self.next = None;
    }
}

#[test]
fn throttle_spaces_packets() {
    let t0 = Instant::now();
    let mut th = Throttle::new(Duration::from_millis(200));
    assert!(th.ready(t0));
    assert_eq!(th.schedule(t0), t0);
    assert_eq!(th.delay(t0), Duration::from_millis(200));
    assert!(!th.ready(t0 + Duration::from_millis(199)));
    let t1 = t0 + Duration::from_millis(50);
    assert_eq!(th.schedule(t1), t0 + Duration::from_millis(200));
    assert_eq!(th.schedule(t1), t0 + Duration::from_millis(400));
    assert!(!th.ready(t0 + Duration::from_millis(599)));
    assert!(th.ready(t0 + Duration::from_millis(600)));
    th.reset();
    assert!(th.ready(t0));
}

#[test]
fn fixtures() {
    assert_eq!(
        build_use_skill(1011),
        [12, 0, 57, 243, 3, 0, 0, 0, 0, 0, 0, 0]
    );
    assert!(build_use_skill_checked(0).is_err());
    assert!(build_use_skill_checked(1011).is_ok());
    assert_eq!(&build_chat("Я").unwrap()[..5], &[17, 0, 14, 47, 4]);
    assert!(build_chat("123456😀").is_err());
    assert!(build_chat("a\0b").is_err());
    let chat = build_chat("12345😀").unwrap();
    assert_eq!(crate::actions::c2s(&chat[2..]), "Чат: 12345😀");
}

#[test]
fn target_and_attack_fixtures() {
    let target = build_target(0x12345678, -1, 2, -3).unwrap();
    let expected = [
        20, 0, 0x0F, 0x78, 0x56, 0x34, 0x12, 0xFF, 0xFF, 0xFF, 0xFF, 2, 0, 0, 0, 0xFD, 0xFF,
        0xFF, 0xFF, 0,
    ];
    assert_eq!(target, expected);
    assert_eq!(target.len(), 20);
    assert_eq!(target[2..].len(), 18);

    let attack = build_attack(0x12345678, -1, 2, -3).unwrap();
    let mut expected_attack = expected;
    expected_attack[2] = 0x10;
    assert_eq!(attack, expected_attack);

    let captured = build_target(0x4B811D18, -14128, 123290, -3124).unwrap();
    assert_eq!(
        captured,
        [
            0x14, 0x00, 0x0F, 0x18, 0x1D, 0x81, 0x4B, 0xD0, 0xC8, 0xFF, 0xFF, 0x9A, 0xE1, 0x01,
            0x00, 0xCC, 0xF3, 0xFF, 0xFF, 0x00,
        ]
    );

    // Верхняя граница u32-координаты допустима (как в Python-билдере).
    assert!(build_target(1, 0xFFFF_FFFFi64, 0, 0).is_ok());
    assert!(build_target(1, -0x8000_0000i64, 0, 0).is_ok());
    assert!(build_target(1, 1i64 << 40, 0, 0).is_err());
    assert!(build_target(1, -0x8000_0001i64, 0, 0).is_err());
    assert!(build_attack(1, 0, 0, 1i64 << 40).is_err());
}

#[test]
fn move_fixtures() {
    let frame = build_move(10, 20, 30, (1, 2, 3)).unwrap();
    assert_eq!(frame.len(), 28);
    let p = &frame[2..];
    assert_eq!(p.len(), 26);
    assert_eq!(&p[..2], &[0x0C, 0x01]);
    let words: Vec<u32> = p[2..]
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    assert_eq!(words, [10, 20, 30, 1, 2, 3]);
    assert!(build_move(0, 0, 0, (0, 0, 1i64 << 40)).is_err());
}
