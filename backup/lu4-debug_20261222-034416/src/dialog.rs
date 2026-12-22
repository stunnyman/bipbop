use std::{ffi::OsString, io, os::windows::ffi::OsStringExt, path::PathBuf};
use windows_sys::Win32::UI::Controls::Dialogs::*;

pub fn choose(save: bool) -> io::Result<Option<PathBuf>> {
    let mut path = vec![0u16; 32768];
    let filter: Vec<_> = "Записи (*.txt)\0*.txt\0Все файлы\0*.*\0\0"
        .encode_utf16()
        .collect();
    let extension: Vec<_> = "txt\0".encode_utf16().collect();
    let title: Vec<_> = if save {
        "Сохранить в новый файл\0"
    } else {
        "Открыть запись\0"
    }
    .encode_utf16()
    .collect();
    // The dialog is synchronous; all buffers live until it returns.
    let mut params: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    params.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    params.lpstrFilter = filter.as_ptr();
    params.nFilterIndex = 1;
    params.lpstrFile = path.as_mut_ptr();
    params.nMaxFile = path.len() as u32;
    params.lpstrTitle = title.as_ptr();
    params.Flags = OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | OFN_EXPLORER;
    let ok = unsafe {
        if save {
            params.lpstrDefExt = extension.as_ptr();
            GetSaveFileNameW(&mut params)
        } else {
            params.Flags |= OFN_FILEMUSTEXIST;
            GetOpenFileNameW(&mut params)
        }
    };
    if ok == 0 {
        let code = unsafe { CommDlgExtendedError() };
        return if code == 0 {
            Ok(None)
        } else {
            Err(io::Error::other(format!("Ошибка диалога: 0x{code:X}")))
        };
    }
    let len = path.iter().position(|&c| c == 0).unwrap_or(path.len());
    Ok(Some(OsString::from_wide(&path[..len]).into()))
}
