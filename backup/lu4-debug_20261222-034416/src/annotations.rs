use crate::{frame, parsers};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, BufReader, BufWriter, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Encoding {
    #[default]
    Hex,
    LittleEndian,
    BigEndian,
    Utf8,
    Utf16Le,
}

impl Encoding {
    pub fn label(self) -> &'static str {
        match self {
            Self::Hex => "HEX",
            Self::LittleEndian => "Число LE",
            Self::BigEndian => "Число BE",
            Self::Utf8 => "UTF-8",
            Self::Utf16Le => "UTF-16LE",
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Field {
    pub label: String,
    pub offset: usize,
    pub len: usize,
    pub color: [u8; 3],
    pub encoding: Encoding,
}

impl Field {
    pub fn contains(&self, offset: usize) -> bool {
        offset >= self.offset && offset - self.offset < self.len
    }

    pub fn value(&self, bytes: &[u8]) -> String {
        // Fields use frame offsets; replay records omit the first two bytes.
        let Some(start) = self.offset.checked_sub(2) else {
            return "—".into();
        };
        let Some(data) = bytes.get(start..start.saturating_add(self.len)) else {
            return "Недостаточно байтов".into();
        };
        match self.encoding {
            Encoding::Hex => parsers::hex(data),
            Encoding::LittleEndian | Encoding::BigEndian => {
                let mut raw = [0; 8];
                if data.len() > raw.len() {
                    return "Число длиннее 8 байтов".into();
                }
                if self.encoding == Encoding::LittleEndian {
                    raw[..data.len()].copy_from_slice(data);
                    u64::from_le_bytes(raw).to_string()
                } else {
                    raw[8 - data.len()..].copy_from_slice(data);
                    u64::from_be_bytes(raw).to_string()
                }
            }
            Encoding::Utf8 => String::from_utf8_lossy(data)
                .trim_end_matches('\0')
                .escape_debug()
                .to_string(),
            Encoding::Utf16Le => {
                if data.len() % 2 != 0 {
                    return "Нечётная длина UTF-16LE".into();
                }
                let words: Vec<_> = data
                    .chunks_exact(2)
                    .map(|b| u16::from_le_bytes([b[0], b[1]]))
                    .collect();
                String::from_utf16_lossy(&words)
                    .trim_end_matches('\0')
                    .escape_debug()
                    .to_string()
            }
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Note {
    pub text: String,
    pub color: Option<[u8; 3]>,
    pub fields: Vec<Field>,
}

impl Note {
    pub fn validate(&self) -> Result<(), &'static str> {
        for (i, f) in self.fields.iter().enumerate() {
            let end = f.offset.saturating_add(f.len);
            if f.offset < 3 || f.len == 0 || end > frame::MAX {
                return Err(
                    "Смещение поля должно быть от 3, длина — больше 0, конец — не дальше 2560.",
                );
            }
            if matches!(f.encoding, Encoding::LittleEndian | Encoding::BigEndian) && f.len > 8 {
                return Err("Для числа укажите от 1 до 8 байтов.");
            }
            if f.encoding == Encoding::Utf16Le && f.len % 2 != 0 {
                return Err("Для UTF-16LE нужна чётная длина.");
            }
            if self.fields[..i]
                .iter()
                .any(|p| p.contains(f.offset) || f.contains(p.offset))
            {
                return Err("Поля не должны пересекаться.");
            }
        }
        Ok(())
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FilterPreset {
    pub query: String,
    pub excluded: [BTreeSet<u8>; 2],
    pub only: [BTreeSet<u8>; 2],
    #[serde(default = "default_dirs")]
    pub dirs: [bool; 2],
    pub mode: crate::backend::Format,
}

fn default_dirs() -> [bool; 2] {
    [true, true]
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub notes: [BTreeMap<u8, Note>; 2],
    pub filters: FilterPreset,
}

impl Settings {
    pub fn path() -> PathBuf {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("PacketViewer")
            .join("settings.json")
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        let file = match File::open(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            result => result?,
        };
        let settings: Self =
            serde_json::from_reader(BufReader::new(file)).map_err(io::Error::other)?;
        for note in settings.notes.iter().flat_map(|notes| notes.values()) {
            note.validate()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        }
        Ok(settings)
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let temp = parent.join(format!(".settings-{}-{now}.tmp", std::process::id()));
        let file = File::options().write(true).create_new(true).open(&temp)?;
        let result = (|| {
            let mut writer = BufWriter::new(file);
            serde_json::to_writer_pretty(&mut writer, &self).map_err(io::Error::other)?;
            writer.flush()?;
            writer.get_ref().sync_all()?;
            drop(writer);
            fs::rename(&temp, path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Format;

    #[test]
    fn fields_use_frame_offsets_and_respect_encoding_and_bounds() {
        let mut field = Field {
            label: "Количество".into(),
            offset: 3,
            len: 2,
            color: [1, 2, 3],
            encoding: Encoding::LittleEndian,
        };
        let payload = [0xff, 2, 1];
        assert_eq!(field.value(&payload), "258");
        field.encoding = Encoding::BigEndian;
        assert_eq!(field.value(&payload), "513");
        field.offset = 4;
        assert_eq!(field.value(&payload), "Недостаточно байтов");
        assert!(Note {
            fields: vec![field.clone(), field],
            ..Note::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn settings_round_trip_preserves_direction_and_updates_profile() {
        let id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("viewer-settings-{}-{id}", std::process::id()));
        let path = dir.join("settings.json");
        let mut settings = Settings::load(&path).unwrap();
        settings.notes[0].insert(
            2,
            Note {
                text: "Только сервер".into(),
                ..Note::default()
            },
        );
        settings.save(&path).unwrap();
        settings.filters = FilterPreset {
            query: "0x02".into(),
            excluded: [BTreeSet::new(), [0x02].into()],
            only: [BTreeSet::new(), [0x03].into()],
            dirs: [true, false],
            mode: Format::Hex,
        };
        settings.save(&path).unwrap();
        let loaded = Settings::load(&path).unwrap();
        assert_eq!(loaded.notes[0][&2].text, "Только сервер");
        assert!(!loaded.notes[1].contains_key(&2));
        assert_eq!(loaded.filters.query, "0x02");
        assert_eq!(loaded.filters.excluded, [BTreeSet::new(), [0x02].into()]);
        assert_eq!(loaded.filters.only, [BTreeSet::new(), [0x03].into()]);
        assert_eq!(loaded.filters.dirs, [true, false]);
        assert!(loaded.filters.mode == Format::Hex);
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
