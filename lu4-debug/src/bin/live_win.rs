//! Тест/диагностика псевдо-активного окна:
//!   live_win win <PID>         - показать окно игры и вернуть фокус (ensure_active)
//!   live_win wintest <PID> <N> - N раз вернуть фокус окну PID, вывод в %TEMP%\live_win.log
//!   live_win fg                - какой PID сейчас на переднем плане
use lu4_debug::window;
use std::{io::Write, time::Duration};

fn log_line(s: &str) {
    println!("{s}");
    let p = std::env::temp_dir().join("live_win.log");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
        let _ = writeln!(f, "{s}");
    }
}

fn fg_pid() -> u32 {
    unsafe {
        use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
        let h = GetForegroundWindow();
        if h.is_null() {
            return 0;
        }
        let mut pid = 0u32;
        windows_sys::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId(h, &mut pid);
        pid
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
                let st = window::ensure_active(pid);
                log_line(&format!(
                    "ensure_active: hwnd=0x{:x} was_iconic={} was_foreground={} now_foreground={} fg_pid={}",
                    st.hwnd, st.was_iconic, st.was_foreground, st.now_foreground, fg_pid()
                ));
            } else {
                log_line(&format!("окно PID {pid} не найдено"));
            }
        }
        "wintest" => {
            let n: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(3);
            for i in 0..n {
                let st = window::ensure_active(pid);
                log_line(&format!(
                    "#{i}: {} fg_pid={}",
                    window::ensure_active_log(pid),
                    fg_pid()
                ));
                log_line(&format!(
                    "   st hwnd=0x{:x} now_fg={} was_iconic={}",
                    st.hwnd, st.now_foreground, st.was_iconic
                ));
                std::thread::sleep(Duration::from_millis(300));
            }
        }
        "fg" => log_line(&format!("fg_pid={}", fg_pid())),
        _ => println!("usage: live_win win|wintest|fg <PID> [N]"),
    }
}
