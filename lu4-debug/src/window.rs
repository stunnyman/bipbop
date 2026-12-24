//! Псевдо-активное окно игры: возврат фокуса/восстановление свёрнутого окна,
//! чтобы игра продолжала вызывать `Connection::Send` и пакеты уходили в фоне.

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

#[derive(Clone, Debug, Default)]
pub struct WindowState {
    pub hwnd: usize,
    pub was_iconic: bool,
    pub was_foreground: bool,
    pub now_foreground: bool,
}

struct EnumCtx {
    pid: u32,
    best: Option<(HWND, i64)>,
}

fn area(hwnd: HWND) -> i64 {
    unsafe {
        let mut r: RECT = zeroed();
        if GetWindowRect(hwnd, &mut r) == 0 {
            return 0;
        }
        (r.right - r.left) as i64 * (r.bottom - r.top) as i64
    }
}

unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> i32 {
    let ctx = &mut *(lparam as *mut EnumCtx);
    let mut pid = 0u32;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if pid != ctx.pid || IsWindowVisible(hwnd) == 0 {
        return 1;
    }
    let a = area(hwnd);
    if a > ctx.best.map(|(_, v)| v).unwrap_or(0) {
        ctx.best = Some((hwnd, a));
    }
    1
}

/// Найти главное видимое окно процесса игры (самое большое по площади).
pub fn find_game_window(pid: u32) -> Option<HWND> {
    let mut ctx = EnumCtx { pid, best: None };
    unsafe {
        EnumWindows(Some(enum_proc), &mut ctx as *mut EnumCtx as LPARAM);
    }
    ctx.best.map(|(h, _)| h)
}

/// Сделать окно игры активным: восстановить, если свёрнуто, и вернуть фокус.
pub fn ensure_active(pid: u32) -> WindowState {
    let Some(hwnd) = find_game_window(pid) else {
        return WindowState::default();
    };
    unsafe {
        let fg = GetForegroundWindow();
        let was_foreground = fg == hwnd;
        let was_iconic = IsIconic(hwnd) != 0;
        if was_iconic {
            ShowWindow(hwnd, SW_RESTORE);
        } else {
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
        WindowState {
            hwnd: hwnd as usize,
            was_iconic,
            was_foreground,
            now_foreground: GetForegroundWindow() == hwnd,
        }
    }
}

/// Диагностика: класс/заголовок окна для лога.
pub fn describe(hwnd: HWND) -> String {
    if hwnd.is_null() {
        return "hwnd=NULL".into();
    }
    unsafe {
        let mut cls = [0u16; 128];
        let mut title = [0u16; 128];
        let n = GetClassNameW(hwnd, cls.as_mut_ptr(), cls.len() as i32);
        let t = GetWindowTextW(hwnd, title.as_mut_ptr(), title.len() as i32);
        let cls = String::from_utf16_lossy(&cls[..n.max(0) as usize]);
        let title = String::from_utf16_lossy(&title[..t.max(0) as usize]);
        format!("hwnd=0x{:x} class=\"{cls}\" title=\"{title}\"", hwnd as usize)
    }
}

/// Для лога `ensure_active`.
pub fn ensure_active_log(pid: u32) -> String {
    let st = ensure_active(pid);
    if st.hwnd == 0 {
        return format!("window: окно PID {pid} не найдено");
    }
    format!(
        "window: hwnd=0x{:x} was_iconic={} was_foreground={} now_foreground={}",
        st.hwnd, st.was_iconic, st.was_foreground, st.now_foreground
    )
}
