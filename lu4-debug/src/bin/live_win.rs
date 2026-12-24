//! Диагностика псевдо-активного окна (как herzbot `ensureActive`):
//!   live_win win <PID>          - показать/активировать окно игры
//!   live_win dump <PID>         - дамп всех окон PID
//!   live_win watch <PID> <SEC>  - держать окно активным SEC секунд (лог в %TEMP%\live_win.log)
//!   live_win fg                 - PID окна на переднем плане
use lu4_debug::window;
use std::{io::Write, time::{Duration, Instant}};

fn log_line(s: &str) {
    println!("{s}");
    let p = std::env::temp_dir().join("live_win.log");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
        let _ = writeln!(f, "{s}");
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("win");
    let pid: u32 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
    match cmd {
        "win" => {
            if let Some(h) = window::find_game_window(pid) {
                log_line(&format!("found {}", window::describe(h)));
                log_line(&window::ensure_active_log(pid));
                log_line(&format!("active={}", window::is_active(pid)));
            } else {
                log_line(&format!("окно PID {pid} не найдено"));
            }
        }
        "dump" => log_line(&window::dump_windows_log(pid)),
        "watch" => {
            let sec: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(5);
            let t0 = Instant::now();
            let mut n = 0u32;
            while t0.elapsed() < Duration::from_secs(sec) {
                if !window::is_active(pid) {
                    log_line(&format!("#{n} {}", window::ensure_active_log(pid)));
                }
                n += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
            log_line(&format!("watch done: checks={n} active={}", window::is_active(pid)));
        }
        "fg" => {
            // pid переднего плана через describe(NULL)
            let h = unsafe { windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow() };
            log_line(&format!("fg: {}", window::describe(h)));
        }
        _ => println!("usage: live_win win|dump|watch|fg <PID> [SEC]"),
    }
}
