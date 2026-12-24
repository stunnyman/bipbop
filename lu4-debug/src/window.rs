//! Псевдо-активное окно игры (как `ensureActive` в herzbot): найти главное окно
//! процесса игры, развернуть свёрнутое, вернуть фокус и удерживать его активным.

use std::{mem::zeroed, ptr::null_mut};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, RECT},
    System::Threading::{AttachThreadInput, GetCurrentThreadId},
    UI::WindowsAndMessaging::{
        BringWindowToTop, EnumWindows, GetClassNameW, GetForegroundWindow, GetWindowRect,
        GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindowVisible, SetForegroundWindow,
        SetWindowPos, ShowWindow, HWND_NOTOPMOST, HWND_TOPMOST, SWP_NOMOVE, SWP_NOSIZE,
        SWP_NOZORDER, SW_RESTORE, SW_SHOW,
    },
};

#[derive(Clone, Debug)]
pub struct WinInfo {
    pub hwnd: usize,
    pub pid: u32,
    pub class: String,
    pub title: String,
    pub w: i32,
    pub h: i32,
    pub visible: bool,
    pub iconic: bool,
}

impl WinInfo {
    pub fn area(&self) -> i64 {
        self.w as i64 * self.h as i64
    }
}

#[derive(Clone, Debug, Default)]
pub struct WindowState {
    pub hwnd: usize,
    pub was_iconic: bool,
    pub was_foreground: bool,
    pub now_foreground: bool,
    pub before_fg: usize,
    pub after_fg: usize,
    pub after_fg_pid: u32,
}

fn fg_hwnd() -> HWND {
    unsafe { GetForegroundWindow() }
}

fn hwnd_pid(hwnd: HWND) -> u32 {
    if hwnd.is_null() {
        return 0;
    }
    let mut pid = 0u32;
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut pid);
    }
    pid
}

fn info_of(hwnd: HWND) -> WinInfo {
    unsafe {
        let mut cls = [0u16; 128];
        let mut title = [0u16; 128];
        let n = GetClassNameW(hwnd, cls.as_mut_ptr(), cls.len() as i32);
        let t = GetWindowTextW(hwnd, title.as_mut_ptr(), title.len() as i32);
        let mut r: RECT = zeroed();
        GetWindowRect(hwnd, &mut r);
        WinInfo {
            hwnd: hwnd as usize,
            pid: hwnd_pid(hwnd),
            class: String::from_utf16_lossy(&cls[..n.max(0) as usize]),
            title: String::from_utf16_lossy(&title[..t.max(0) as usize]),
            w: r.right - r.left,
            h: r.bottom - r.top,
            visible: IsWindowVisible(hwnd) != 0,
            iconic: IsIconic(hwnd) != 0,
        }
    }
}

struct EnumCtx {
    pid: u32,
    all: Vec<WinInfo>,
}

unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> i32 {
    let ctx = &mut *(lparam as *mut EnumCtx);
    if hwnd_pid(hwnd) == ctx.pid {
        ctx.all.push(info_of(hwnd));
    }
    1
}

/// Все окна процесса игры (для диагностики, как дамп окон в herzbot).
pub fn enum_pid_windows(pid: u32) -> Vec<WinInfo> {
    let mut ctx = EnumCtx { pid, all: Vec::new() };
    unsafe {
        EnumWindows(Some(enum_proc), &mut ctx as *mut EnumCtx as LPARAM);
    }
    ctx.all
}

/// Главное окно игры: видимое, самое большое по площади (учитывая свёрнутые).
pub fn find_game_window(pid: u32) -> Option<HWND> {
    let mut best: Option<(HWND, i64)> = None;
    for w in enum_pid_windows(pid) {
        if !w.visible {
            continue;
        }
        let a = w.area();
        if a > best.map(|(_, v)| v).unwrap_or(0) {
            best = Some((w.hwnd as HWND, a));
        }
    }
    best.map(|(h, _)| h)
}

/// Сделать окно игры активным: восстановить свёрнутое и вернуть фокус.
/// Возвращает состояние до/после (для лога `before_fg`/`after_fg`/`match`).
pub fn ensure_active(pid: u32) -> WindowState {
    let Some(hwnd) = find_game_window(pid) else {
        return WindowState::default();
    };
    unsafe {
        let fg = fg_hwnd();
        let was_foreground = fg == hwnd;
        let was_iconic = IsIconic(hwnd) != 0;
        if was_iconic {
            ShowWindow(hwnd, SW_RESTORE);
        } else if !was_foreground {
            ShowWindow(hwnd, SW_SHOW);
        }
        if !was_foreground {
            let cur = GetCurrentThreadId();
            let fg_tid = if fg.is_null() { 0 } else { GetWindowThreadProcessId(fg, null_mut()) };
            if fg_tid != 0 && fg_tid != cur {
                AttachThreadInput(cur, fg_tid, 1);
            }
            BringWindowToTop(hwnd);
            SetForegroundWindow(hwnd);
            // мягкий topmost toggle: поднять окно поверх, не меняя размер/позицию
            SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
            SetWindowPos(hwnd, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER);
            if fg_tid != 0 && fg_tid != cur {
                AttachThreadInput(cur, fg_tid, 0);
            }
        }
        let after = fg_hwnd();
        WindowState {
            hwnd: hwnd as usize,
            was_iconic,
            was_foreground,
            now_foreground: after == hwnd,
            before_fg: fg as usize,
            after_fg: after as usize,
            after_fg_pid: hwnd_pid(after),
        }
    }
}

/// Активно ли сейчас окно процесса игры.
pub fn is_active(pid: u32) -> bool {
    let Some(hwnd) = find_game_window(pid) else { return false };
    fg_hwnd() == hwnd
}

/// Диагностика: класс/заголовок окна для лога.
pub fn describe(hwnd: HWND) -> String {
    if hwnd.is_null() {
        return "hwnd=NULL".into();
    }
    let i = info_of(hwnd);
    format!(
        "hwnd=0x{:x} class=\"{}\" title=\"{}\" size={}x{} visible={} iconic={} pid={}",
        i.hwnd, i.class, i.title, i.w, i.h, i.visible, i.iconic, i.pid
    )
}

/// Строка лога в стиле herzbot `ensureActive #`: before_fg / after_fg / match.
pub fn ensure_active_log(pid: u32) -> String {
    let st = ensure_active(pid);
    if st.hwnd == 0 {
        return format!("window: окно PID {pid} не найдено");
    }
    format!(
        "window: hwnd=0x{:x} was_iconic={} was_foreground={} now_foreground={} | before_fg=0x{:x} after_fg=0x{:x} after_fg_pid={} match={}",
        st.hwnd,
        st.was_iconic,
        st.was_foreground,
        st.now_foreground,
        st.before_fg,
        st.after_fg,
        st.after_fg_pid,
        if st.now_foreground { "YES" } else { "NO" }
    )
}

/// Подробный дамп окон PID (как `[herz][diag] Все окна PID=`).
pub fn dump_windows_log(pid: u32) -> String {
    let wins = enum_pid_windows(pid);
    let mut out = format!("window: окон PID {pid}: {}", wins.len());
    for w in wins {
        out.push_str(&format!(
            "\n  hwnd=0x{:x} class=\"{}\" title=\"{}\" size={}x{} visible={} iconic={}",
            w.hwnd, w.class, w.title, w.w, w.h, w.visible, w.iconic
        ));
    }
    out
}
