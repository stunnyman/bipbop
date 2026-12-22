use std::{
    collections::VecDeque,
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};
use windows_sys::Win32::{Foundation::SYSTEMTIME, System::SystemInformation::GetLocalTime};

pub(crate) fn timestamp() -> String {
    let mut t = std::mem::MaybeUninit::<SYSTEMTIME>::uninit();
    // GetLocalTime initializes the entire SYSTEMTIME in the supplied buffer.
    let t = unsafe {
        GetLocalTime(t.as_mut_ptr());
        t.assume_init()
    };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds
    )
}

fn create(dir: &Path, start: &str) -> io::Result<(PathBuf, File)> {
    fs::create_dir_all(dir)?;
    let stem = start.replace(':', "-").replace(' ', "_");
    for n in 0.. {
        let suffix = if n == 0 {
            String::new()
        } else {
            format!("_{n}")
        };
        let path = dir.join(format!("session_{stem}{suffix}.txt"));
        match File::options().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

pub struct SessionLog {
    file: Option<File>,
    pub location: String,
    pub lines: VecDeque<(bool, String)>,
    pub failed: bool,
}

impl SessionLog {
    pub fn start() -> Self {
        let root = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        Self::in_dir(&root.join("PacketViewer").join("logs"))
    }

    fn in_dir(dir: &Path) -> Self {
        let start = timestamp();
        let (file, location) = match create(dir, &start) {
            Ok((path, file)) => (Some(file), path.display().to_string()),
            Err(e) => (
                None,
                format!("Не удалось создать лог в {}: {e}", dir.display()),
            ),
        };
        let mut log = Self {
            failed: file.is_none(),
            file,
            location,
            lines: VecDeque::new(),
        };
        if log.failed {
            log.push(true, format!("{start}  ERROR  {}", log.location));
        }
        log.record(false, "Программа запущена · офлайн-просмотр");
        log
    }

    fn push(&mut self, error: bool, line: String) {
        if self.lines.len() == 500 {
            self.lines.pop_front();
        }
        self.lines.push_back((error, line));
    }

    pub fn record(&mut self, error: bool, message: &str) {
        let level = if error { "ERROR" } else { "INFO " };
        let now = timestamp();
        let line = format!("{now}  {level}  {}", message.replace(['\r', '\n'], " "));
        let result = self.file.as_mut().map(|f| writeln!(f, "{line}"));
        self.push(error, line);
        if let Some(Err(e)) = result {
            self.file = None;
            self.failed = true;
            self.push(true, format!("{now}  ERROR  Запись лога остановлена: {e}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simultaneous_starts_do_not_overwrite_logs() {
        let dir = std::env::temp_dir().join(format!("viewer-log-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let start = "2026-12-21 12:00:00.000";
        let (a, mut first) = create(&dir, start).unwrap();
        first.write_all(b"first").unwrap();
        let (b, second) = create(&dir, start).unwrap();
        drop((first, second));
        assert_ne!(a, b);
        assert_eq!(fs::read(&a).unwrap(), b"first");
        let mut log = SessionLog::in_dir(&dir);
        log.record(true, "Ошибка чтения");
        let saved = fs::read_to_string(&log.location).unwrap();
        assert!(saved.contains("ERROR  Ошибка чтения"));
        assert_eq!(
            saved.lines().last(),
            Some(log.lines.back().unwrap().1.as_str())
        );
        let fallback = SessionLog::in_dir(&a);
        assert!(fallback.failed && fallback.lines.front().unwrap().0);
        drop(log);
        fs::remove_dir_all(dir).unwrap();
    }
}
