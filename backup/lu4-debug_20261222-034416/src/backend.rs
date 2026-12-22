use crate::{actions, frame, parsers};
use std::{
    fs::File,
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    path::Path,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Server,
    Client,
}
pub struct Record(pub Direction, pub Vec<u8>);
/// Источник уже декодированных записей. Интерфейс только для чтения.
pub trait RecordSource {
    fn next_record(&mut self) -> io::Result<Option<Record>>;
}
struct Replay<R>(R, usize);
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "ожидается S2C/C2S и непустой hex полезной нагрузки",
    )
}
fn line(s: &str) -> io::Result<Record> {
    let mut parts = s.split_ascii_whitespace();
    let dir = match parts.next() {
        Some("S2C") => Direction::Server,
        Some("C2S") => Direction::Client,
        _ => return Err(invalid()),
    };
    let mut data = Vec::new();
    for token in parts {
        if !token.bytes().all(|b| b.is_ascii_hexdigit()) || token.len() % 2 != 0 {
            return Err(invalid());
        }
        for i in (0..token.len()).step_by(2) {
            if data.len() == frame::MAX - 2 {
                return Err(invalid());
            }
            data.push(u8::from_str_radix(&token[i..i + 2], 16).map_err(|_| invalid())?);
        }
    }
    if data.is_empty() {
        return Err(invalid());
    }
    Ok(Record(dir, data))
}
impl<R: BufRead> RecordSource for Replay<R> {
    fn next_record(&mut self) -> io::Result<Option<Record>> {
        loop {
            let mut text = String::new();
            let line_no = self.1 + 1;
            let at_line = |e: io::Error| io::Error::new(e.kind(), format!("Строка {line_no}: {e}"));
            let n = (&mut self.0)
                .take(8193)
                .read_line(&mut text)
                .map_err(at_line)?;
            if n == 0 {
                return Ok(None);
            }
            self.1 = line_no;
            let text = text.trim_start_matches('\u{feff}').trim();
            if n <= 8192 && (text.is_empty() || text.starts_with('#')) {
                continue;
            }
            return (if n > 8192 { Err(invalid()) } else { line(text) })
                .map(Some)
                .map_err(at_line);
        }
    }
}
impl Direction {
    pub fn index(self) -> usize {
        usize::from(self == Self::Client)
    }

    pub fn tag(self) -> &'static str {
        match self {
            Self::Server => "S2C",
            Self::Client => "C2S",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum Format {
    #[default]
    Text,
    Hex,
    Bits,
}

#[derive(Clone)]
pub struct Packet {
    pub direction: Direction,
    pub bytes: Vec<u8>,
    pub text: String,
}

impl Packet {
    pub fn display(&self, mode: Format) -> std::borrow::Cow<'_, str> {
        match mode {
            Format::Text => self.text.as_str().into(),
            Format::Hex => parsers::hex(&self.bytes).into(),
            Format::Bits => {
                use std::fmt::Write;
                let mut bits = String::with_capacity(self.bytes.len() * 9);
                for b in &self.bytes {
                    if !bits.is_empty() {
                        bits.push(' ');
                    }
                    write!(bits, "{b:08b}").unwrap();
                }
                bits.into()
            }
        }
    }
}

#[derive(Default, Clone)]
pub struct Session {
    pub packets: Vec<Packet>,
    pub error: Option<String>,
    pub opcodes: [std::collections::BTreeSet<u8>; 2],
}

impl Session {
    pub fn load(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        Ok(Self::read(&mut Replay(BufReader::new(file), 0)))
    }

    fn read(source: &mut dyn RecordSource) -> Self {
        let mut session = Self::default();
        let mut budget = 256 * 1024 * 1024usize;
        loop {
            let Record(direction, bytes) = match source.next_record() {
                Ok(Some(record)) => record,
                Ok(None) => break,
                Err(e) => {
                    session.error = Some(e.to_string());
                    break;
                }
            };
            let text = match direction {
                Direction::Server => parsers::s2c(&bytes),
                Direction::Client => actions::c2s(&bytes),
            };
            let cost = bytes.capacity() + text.capacity() + std::mem::size_of::<Packet>();
            if cost > budget {
                session.error = Some("Достигнут лимит памяти сессии (256 МиБ)".into());
                break;
            }
            budget -= cost;
            session.opcodes[direction.index()].insert(bytes[0]);
            session.packets.push(Packet {
                direction,
                bytes,
                text,
            });
        }
        session
    }

    fn matching<'a>(&'a self, filter: Option<&'a Filter>) -> impl Iterator<Item = &'a Packet> {
        self.packets
            .iter()
            .filter(move |p| filter.is_none_or(|f| f.matches(p)))
    }

    fn write<'a>(
        mut out: impl Write,
        packets: impl Iterator<Item = &'a Packet>,
    ) -> io::Result<usize> {
        let mut count = 0;
        for packet in packets {
            writeln!(
                out,
                "{} {}",
                packet.direction.tag(),
                parsers::hex(&packet.bytes)
            )?;
            count += 1;
        }
        out.flush()?;
        Ok(count)
    }

    pub fn save(&self, path: &Path, filter: Option<&Filter>) -> io::Result<usize> {
        let mut packets = self.matching(filter).peekable();
        if filter.is_some() && packets.peek().is_none() {
            return Err(io::Error::other("Ни одна запись не подходит под фильтр"));
        }
        let file = File::options().write(true).create_new(true).open(path)?;
        let result = Self::write(BufWriter::new(file), packets);
        if result.is_err() {
            let _ = std::fs::remove_file(path);
        }
        result
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Filter {
    query: String,
    mode: Format,
    excluded: [std::collections::BTreeSet<u8>; 2],
    only: [std::collections::BTreeSet<u8>; 2],
    dirs: [bool; 2],
}

impl Default for Filter {
    fn default() -> Self {
        Self {
            query: String::new(),
            mode: Format::default(),
            excluded: Default::default(),
            only: Default::default(),
            dirs: [true, true],
        }
    }
}

impl Filter {
    pub fn new(query: &str, mode: Format, excluded: [std::collections::BTreeSet<u8>; 2]) -> Self {
        Self {
            query: query.trim().to_lowercase(),
            mode,
            excluded,
            only: Default::default(),
            dirs: [true, true],
        }
    }

    pub fn with_only(
        query: &str,
        mode: Format,
        excluded: [std::collections::BTreeSet<u8>; 2],
        only: [std::collections::BTreeSet<u8>; 2],
        dirs: [bool; 2],
    ) -> Self {
        Self {
            query: query.trim().to_lowercase(),
            mode,
            excluded,
            only,
            dirs,
        }
    }

    pub fn matches(&self, packet: &Packet) -> bool {
        let i = packet.direction.index();
        let op = packet.bytes[0];
        self.dirs[i]
            && (self.only[i].is_empty() || self.only[i].contains(&op))
            && !self.excluded[i].contains(&op)
            && (self.query.is_empty()
                || format!("0x{op:02x}").contains(&self.query)
                || packet.text.to_lowercase().contains(&self.query)
                || (self.mode != Format::Text
                    && packet
                        .display(self.mode)
                        .to_lowercase()
                        .contains(&self.query)))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    Same,
    Changed,
    Added,
    Removed,
}

pub fn change(a: Option<u8>, b: Option<u8>) -> Change {
    match (a, b) {
        (None, Some(_)) => Change::Added,
        (Some(_), None) => Change::Removed,
        (Some(a), Some(b)) if a != b => Change::Changed,
        _ => Change::Same,
    }
}

/// Indices into the original sequence. Filtering never changes export order.
#[derive(Default)]
pub struct View {
    pub shown: usize,
    pub rows: [Vec<usize>; 2],
    pub counts: [usize; 2],
    filter: Filter,
}

impl View {
    pub fn update(&mut self, session: &Session, end: usize, filter: Filter) {
        if filter != self.filter || end < self.shown {
            *self = Self {
                filter,
                ..Self::default()
            };
        }
        let end = end.min(session.packets.len());
        for n in self.shown..end {
            let packet = &session.packets[n];
            let i = packet.direction.index();
            self.counts[i] += 1;
            if self.filter.matches(packet) {
                self.rows[i].push(n);
            }
        }
        self.shown = end;
    }
}

#[test]
fn replay() {
    let mut r = Replay(&b"# x\nS2C FF 01\nC2S 3901\nS2C g0\n"[..], 0);
    assert_eq!(r.next_record().unwrap().unwrap().1, [255, 1]);
    assert_eq!(r.next_record().unwrap().unwrap().1, [57, 1]);
    assert!(r.next_record().is_err());
}
#[test]
fn replay_invalid_utf8_reports_physical_line() {
    let mut r = Replay(&b"# comment\n\nS2C \xff\n"[..], 0);
    let err = r.next_record().err().expect("invalid UTF-8");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().starts_with("Строка 3:"));
}
#[test]
fn full_export_preserves_order_even_with_a_paused_filtered_view() {
    let mut input = String::new();
    for n in 0..1400 {
        let tag = if n % 2 == 0 { "S2C" } else { "C2S" };
        input.push_str(&format!("{tag} FF{n:04X}\n"));
    }
    input.push_str(&format!("S2C {}\n", "00".repeat(frame::MAX - 2)));
    let session = Session::read(&mut Replay(input.as_bytes(), 0));
    assert!(session.error.is_none());
    let mut view = View::default();
    view.update(
        &session,
        300,
        Filter::new("FF 00 01", Format::Hex, Default::default()),
    );
    assert_eq!(view.rows[1], [1]);
    let mut out = Vec::new();
    Session::write(&mut out, session.matching(None)).unwrap();
    let loaded = Session::read(&mut Replay(out.as_slice(), 0));
    assert!(loaded.error.is_none());
    assert_eq!(loaded.packets.len(), 1401);
    for (a, b) in loaded.packets.iter().zip(&session.packets) {
        assert_eq!(a.direction, b.direction);
        assert_eq!(a.bytes, b.bytes);
    }
    view.update(&session, 1401, Filter::default());
    assert_eq!(view.counts, [701, 700]);
    assert_eq!(view.rows[0].last(), Some(&1400));
}

#[test]
fn save_to_disk_reopens_and_refuses_overwrite() {
    let path = std::env::temp_dir().join(format!(
        "запись-{}-{}.txt",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let original = Session::read(&mut Replay(&b"C2S 0A 00\nS2C FF 01\n"[..], 0));
    original.save(&path, None).unwrap();
    let err = Session::default().save(&path, None).unwrap_err();
    let restored = Session::load(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    assert!(restored.error.is_none());
    assert_eq!(restored.packets.len(), 2);
    assert_eq!(restored.packets[0].direction, Direction::Client);
    assert_eq!(restored.packets[0].bytes, [10, 0]);
    assert_eq!(restored.packets[1].direction, Direction::Server);
    assert_eq!(restored.packets[1].bytes, [255, 1]);
}

#[test]
fn modes_preserve_leading_zeroes_and_selection_indices() {
    let s = Session::read(&mut Replay(&b"C2S 03\nS2C FF 01 00\n"[..], 0));
    let p = &s.packets[1];
    assert_eq!(p.display(Format::Bits), "11111111 00000001 00000000");
    assert_eq!(p.display(Format::Hex), "FF 01 00");
    let mut v = View::default();
    v.update(&s, 1, Filter::new("0xFF", Format::Text, Default::default()));
    assert!(v.rows[0].is_empty());
    v.update(&s, 2, Filter::new("0xFF", Format::Text, Default::default()));
    assert_eq!(v.rows[0], [1]);
    v.update(
        &s,
        2,
        Filter::new("00000001", Format::Bits, Default::default()),
    );
    assert_eq!(v.rows[0], [1]);
    assert!(v.rows[1].is_empty());
}

#[test]
fn filtered_export_combines_search_and_direction_without_respecting_pause() {
    let s = Session::read(&mut Replay(
        &b"S2C 02 11\nC2S 02 11\nS2C 03 11\nC2S 02 FF\nC2S 02 11 00\n"[..],
        0,
    ));
    let filter = || Filter::new("02 11", Format::Hex, [[2].into(), Default::default()]);
    let mut view = View::default();
    view.update(&s, 2, filter());
    assert!(view.rows[0].is_empty());
    assert_eq!(view.rows[1], [1]);
    let mut saved = Vec::new();
    assert_eq!(
        Session::write(&mut saved, s.matching(Some(&filter()))).unwrap(),
        2
    );
    assert_eq!(saved, b"C2S 02 11\nC2S 02 11 00\n");
    view.update(&s, 2, Filter::default());
    assert_eq!(view.rows, [vec![0], vec![1]]);
}

#[test]
fn comparison_identifies_changed_and_missing_bytes() {
    assert_eq!(change(Some(0), Some(0)), Change::Same);
    assert_eq!(change(Some(0), Some(42)), Change::Changed);
    assert_eq!(change(None, Some(0)), Change::Added);
    assert_eq!(change(Some(0), None), Change::Removed);
    assert_eq!(change(None, None), Change::Same);
}

#[test]
fn replay_windows_file_with_unterminated_last_line() {
    let input = "\u{feff}S2C\t0aBC 00\r\n  # комментарий\r\n\r\nC2S ff";
    let mut r = Replay(input.as_bytes(), 0);
    let Record(dir, data) = r.next_record().unwrap().unwrap();
    assert!(matches!(dir, Direction::Server));
    assert_eq!(data, [10, 188, 0]);
    let Record(dir, data) = r.next_record().unwrap().unwrap();
    assert!(matches!(dir, Direction::Client));
    assert_eq!(data, [255]);
    assert!(r.next_record().unwrap().is_none());
}

#[test]
fn replay_rejects_malformed_tokens_on_the_correct_line() {
    for bad in ["ABC 00", "S2C", "C2S 0 1", "S2C 00 0x01", "C2S １２"] {
        let input = format!("# comment\n\n{bad}\n");
        let mut r = Replay(input.as_bytes(), 0);
        let err = r.next_record().err().expect(bad);
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{bad}");
        assert!(err.to_string().starts_with("Строка 3:"), "{bad}");
    }
}

#[test]
fn replay_line_limit_includes_newline() {
    let input = format!("S2C 00{}\nS2C 01{}\n", " ".repeat(8185), " ".repeat(8186));
    let mut r = Replay(input.as_bytes(), 0);
    assert_eq!(r.next_record().unwrap().unwrap().1, [0]);
    let err = r.next_record().err().expect("8193 bytes");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().starts_with("Строка 2:"));
}

#[test]
fn replay_payload_limit_counts_bytes_across_tokens() {
    let mut input = format!("S2C {}", "ab".repeat(frame::MAX - 2));
    assert_eq!(line(&input).unwrap().1, vec![0xab; frame::MAX - 2]);
    input.push_str(" 00");
    assert!(line(&input).is_err());
}

#[test]
fn stream_stops_at_first_error_and_keeps_prior_rows() {
    let mut r = Replay(&b"S2C FF 01\nC2S zz\nS2C FF 02\n"[..], 0);
    let session = Session::read(&mut r);
    assert!(session.error.unwrap().starts_with("Строка 2:"));
    assert_eq!(session.packets.len(), 1);
    assert_eq!(session.packets[0].text, "FF 01");
}
