//! Транспорт Windows: CreateFileW/DeviceIoControl + драйверы `intelkit449g` и `RTCore64`.
use crate::config::*;
use std::{ffi::OsStr, os::windows::ffi::OsStrExt, ptr::null_mut, thread, time::Duration};
use windows_sys::Win32::{
    Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING},
    System::{
        IO::DeviceIoControl,
        LibraryLoader::{GetModuleHandleW, LoadLibraryW},
    },
};

pub fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub trait IoctlDevice {
    /// (успех, буфер ответа, win32-ошибка).
    fn ioctl(&mut self, code: u32, input: &[u8], out_len: usize) -> Result<(Vec<u8>, u32), u32>;
}

pub struct WinDevice {
    handle: HANDLE,
    path: String,
}

impl WinDevice {
    pub fn open(path: &str) -> Result<Self, u32> {
        let w = wide(path);
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                0xC000_0000,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null_mut(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return Err(unsafe { GetLastError() });
        }
        Ok(Self { handle: h, path: path.to_string() })
    }
    pub fn path(&self) -> &str {
        &self.path
    }
}

impl Drop for WinDevice {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.handle) };
    }
}

impl IoctlDevice for WinDevice {
    fn ioctl(&mut self, code: u32, input: &[u8], out_len: usize) -> Result<(Vec<u8>, u32), u32> {
        let size = input.len().max(out_len).max(1);
        let mut buf = vec![0u8; size];
        buf[..input.len()].copy_from_slice(input);
        let mut returned: u32 = 0;
        let ok = unsafe {
            DeviceIoControl(
                self.handle,
                code,
                buf.as_ptr().cast(),
                input.len() as u32,
                buf.as_mut_ptr().cast(),
                out_len as u32,
                &mut returned,
                null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(err);
        }
        let n = (returned as usize).min(buf.len());
        buf.truncate(n);
        Ok((buf, 0))
    }
}

/// intelkit449g: авторизация PID + чтение/запись памяти.
pub struct HerzDrv {
    dev: WinDevice,
    pub last_error: u32,
    pub info_name: String,
}

impl HerzDrv {
    pub fn open() -> Result<Self, String> {
        let dev = match WinDevice::open(INTELKIT_DEVICE) {
            Ok(d) => d,
            Err(e) if e == 5 || e == 32 => {
                if ensure_whitelisted() {
                    // переждать занятость параллельным CLI
                    let mut last = e;
                    let mut opened = None;
                    for _ in 0..40 {
                        match WinDevice::open(INTELKIT_DEVICE) {
                            Ok(d) => {
                                opened = Some(d);
                                break;
                            }
                            Err(err) => last = err,
                        }
                        thread::sleep(Duration::from_millis(50));
                    }
                    opened.ok_or_else(|| format!("не открыть {INTELKIT_DEVICE} (err {last})"))?
                } else {
                    return Err(format!("не открыть {INTELKIT_DEVICE} (err {e})"));
                }
            }
            Err(e) => return Err(format!("не открыть {INTELKIT_DEVICE} (err {e})")),
        };
        let mut drv = Self { dev, last_error: 0, info_name: String::new() };
        if !drv.auth() {
            return Err(format!("intelkit auth failed (err {})", drv.last_error));
        }
        if let Some((version, magic, name)) = drv.info() {
            drv.info_name = format!("{name} v{version} magic {magic:#x}");
        }
        Ok(drv)
    }

    pub fn auth(&mut self) -> bool {
        match self.dev.ioctl(IOCTL_AUTH, &AUTH_KEY, 0) {
            Ok(_) => {
                self.last_error = 0;
                true
            }
            Err(e) => {
                self.last_error = e;
                false
            }
        }
    }

    pub fn info(&mut self) -> Option<(u8, u32, String)> {
        let (out, _) = self.dev.ioctl(IOCTL_INFO, &[0u8; INTELKIT_INFO_SIZE], INTELKIT_INFO_SIZE).ok()?;
        if out.len() < INTELKIT_INFO_SIZE {
            return None;
        }
        let name = out[8..0x15].split(|&b| b == 0).next().unwrap_or(&[]);
        let name = String::from_utf8_lossy(name).to_string();
        Some((out[0], u32::from_le_bytes(out[4..8].try_into().ok()?), name))
    }

    pub fn lookup_pid(&mut self, pid: u32) -> bool {
        let mut req = [0u8; INTELKIT_REQ_SIZE];
        req[..8].copy_from_slice(&(pid as u64).to_le_bytes());
        self.dev.ioctl(IOCTL_LOOKUP_PID, &req, INTELKIT_REQ_SIZE).is_ok()
    }

    pub fn read(&mut self, pid: u32, addr: u64, size: usize) -> Option<Vec<u8>> {
        if size == 0 {
            return Some(Vec::new());
        }
        let mut local = vec![0u8; size];
        let mut req = [0u8; INTELKIT_REQ_SIZE];
        req[0..8].copy_from_slice(&(pid as u64).to_le_bytes());
        req[8..16].copy_from_slice(&addr.to_le_bytes());
        req[16..24].copy_from_slice(&(local.as_ptr() as u64).to_le_bytes());
        req[24..32].copy_from_slice(&(size as u64).to_le_bytes());
        let (out, _) = self.dev.ioctl(IOCTL_READ_USER, &req, INTELKIT_REQ_SIZE).ok()?;
        if out.len() < INTELKIT_REQ_SIZE {
            return None;
        }
        let copied = u64::from_le_bytes(out[0x20..0x28].try_into().ok()?);
        if copied != size as u64 {
            return None;
        }
        Some(local)
    }

    pub fn write(&mut self, pid: u32, addr: u64, data: &[u8]) -> bool {
        if data.is_empty() {
            return true;
        }
        let local = data.to_vec();
        let mut req = [0u8; INTELKIT_REQ_SIZE];
        req[0..8].copy_from_slice(&(pid as u64).to_le_bytes());
        req[8..16].copy_from_slice(&addr.to_le_bytes());
        req[16..24].copy_from_slice(&(local.as_ptr() as u64).to_le_bytes());
        req[24..32].copy_from_slice(&(local.len() as u64).to_le_bytes());
        match self.dev.ioctl(IOCTL_WRITE_USER, &req, INTELKIT_REQ_SIZE) {
            Ok((out, _)) if out.len() >= INTELKIT_REQ_SIZE => {
                u64::from_le_bytes(out[0x20..0x28].try_into().unwrap_or([0; 8])) == local.len() as u64
            }
            _ => false,
        }
    }

    /// `ZwAllocateVirtualMemory` в процессе-цели (IOCTL 0x221A6C).
    pub fn alloc(&mut self, pid: u32, size: u64) -> Option<(u64, u64)> {
        let mut req = [0u8; INTELKIT_REQ_SIZE];
        req[0..8].copy_from_slice(&(pid as u64).to_le_bytes());
        req[0x18..0x20].copy_from_slice(&size.to_le_bytes());
        let (out, _) = self.dev.ioctl(IOCTL_ALLOC, &req, INTELKIT_REQ_SIZE).ok()?;
        if out.len() < INTELKIT_REQ_SIZE {
            return None;
        }
        let base = u64::from_le_bytes(out[8..16].try_into().ok()?);
        let state = u64::from_le_bytes(out[0x10..0x18].try_into().ok()?);
        let region_size = u64::from_le_bytes(out[0x20..0x28].try_into().ok()?);
        (state == 3 && base != 0).then_some((base, region_size))
    }

    pub fn kread(&mut self, addr: u64, size: usize) -> Option<Vec<u8>> {
        if size == 0 {
            return Some(Vec::new());
        }
        let mut req = [0u8; 16];
        req[..8].copy_from_slice(&addr.to_le_bytes());
        req[8..16].copy_from_slice(&(size as u64).to_le_bytes());
        let (out, _) = self.dev.ioctl(IOCTL_KREAD, &req, size).ok()?;
        (out.len() == size).then_some(out)
    }

    pub fn lookup_module(&mut self, name: &str) -> Option<(u64, u64)> {
        let mut raw: Vec<u8> = name.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        raw.extend_from_slice(&[0, 0]);
        let (out, _) = self.dev.ioctl(IOCTL_LOOKUP_MODULE, &raw, INTELKIT_MODULE_RESP_SIZE).ok()?;
        if out.len() < INTELKIT_MODULE_RESP_SIZE {
            return None;
        }
        let base = u64::from_le_bytes(out[INTELKIT_MODULE_BASE_OFF..INTELKIT_MODULE_BASE_OFF + 8].try_into().ok()?);
        let size = u64::from_le_bytes(out[INTELKIT_MODULE_SIZE_OFF..INTELKIT_MODULE_SIZE_OFF + 8].try_into().ok()?);
        (base != 0 && size != 0).then_some((base, size))
    }

    /// Type1: in-place inner XOR + RC4 state#1 + сдвиг conn+0x60 (IOCTL 0x221ac4).
    /// `key17` — указатель на key-блок (conn+0x57) в процессе игры,
    /// `state1` — kernel VA состояния RC4 state#1.
    pub fn encrypt_t1(
        &mut self,
        pid: u32,
        payload: u64,
        len: u32,
        key17: u64,
        state1: u64,
        bias: i64,
    ) -> Option<u64> {
        let mut req = [0u8; 0xc0];
        req[0..8].copy_from_slice(&(pid as u64).to_le_bytes());
        req[8..16].copy_from_slice(&payload.to_le_bytes());
        req[16..20].copy_from_slice(&len.to_le_bytes());
        req[0x18..0x20].copy_from_slice(&key17.to_le_bytes());
        req[0x20..0x28].copy_from_slice(&state1.to_le_bytes());
        req[0x28..0x30].copy_from_slice(&bias.to_le_bytes());
        // +0x34 = 0 доп. состояний
        let (out, _) = self.dev.ioctl(IOCTL_ENCRYPT_T1, &req, 0xc0).ok()?;
        if out.len() < 0x40 || out[0x30] == 0 {
            return None;
        }
        Some(u64::from_le_bytes(out[0x38..0x40].try_into().ok()?))
    }
}

/// Подмена version.dll -> %TEMP%\hbwl.dll с нужными полями PE (whitelist intelkit).
pub fn ensure_whitelisted() -> bool {
    let dst = std::env::temp_dir().join("hbwl.dll");
    let w = wide(dst.to_string_lossy().as_ref());
    unsafe {
        if !GetModuleHandleW(w.as_ptr()).is_null() {
            return true;
        }
    }
    let data = match std::fs::read(WHITELIST_DLL_SRC) {
        Ok(d) => d,
        Err(_) => return false,
    };
    let mut data = data;
    let lf = u32::from_le_bytes(data.get(0x3C..0x40).unwrap_or(&[0; 4]).try_into().unwrap()) as usize;
    if lf + 0x48 > data.len() {
        return false;
    }
    data[lf + 0x44..lf + 0x46].copy_from_slice(&WHITELIST_IMAGE_VER.0.to_le_bytes());
    data[lf + 0x46..lf + 0x48].copy_from_slice(&WHITELIST_IMAGE_VER.1.to_le_bytes());
    if std::fs::write(&dst, &data).is_err() {
        return false;
    }
    unsafe { !LoadLibraryW(w.as_ptr()).is_null() }
}

/// RTCore64 (hb_kvc): 1/2/4 байта по kernel-VA. Только валидные страницы ntoskrnl/ci.
pub struct RTCore {
    dev: WinDevice,
}

impl RTCore {
    pub fn open() -> Result<Self, String> {
        WinDevice::open(KVC_DEVICE)
            .map(|dev| Self { dev })
            .map_err(|e| format!("не открыть {KVC_DEVICE} (err {e})"))
    }

    fn req(&mut self, code: u32, addr: u64, size: u32, off: u32, value: u32) -> Option<Vec<u8>> {
        let mut buf = [0u8; KVC_REQ_SIZE];
        buf[0..8].copy_from_slice(&0u64.to_le_bytes());
        buf[8..16].copy_from_slice(&addr.to_le_bytes());
        buf[16..20].copy_from_slice(&0u32.to_le_bytes());
        buf[20..24].copy_from_slice(&off.to_le_bytes());
        buf[24..28].copy_from_slice(&size.to_le_bytes());
        buf[28..32].copy_from_slice(&value.to_le_bytes());
        let (out, _) = self.dev.ioctl(code, &buf, KVC_REQ_SIZE).ok()?;
        (out.len() >= 0x20).then_some(out)
    }

    pub fn read(&mut self, addr: u64, size: u32) -> Option<u32> {
        let out = self.req(IOCTL_KVC_READ, addr, size, 0, 0)?;
        Some(u32::from_le_bytes(out[0x1C..0x20].try_into().ok()?))
    }
    pub fn write(&mut self, addr: u64, value: u32, size: u32) -> bool {
        self.req(IOCTL_KVC_WRITE, addr, size, 0, value).is_some()
    }
    pub fn read64(&mut self, addr: u64) -> Option<u64> {
        let lo = self.read(addr, 4)? as u64;
        let hi = self.read(addr + 4, 4)? as u64;
        Some((hi << 32) | lo)
    }
    pub fn write64(&mut self, addr: u64, value: u64) -> bool {
        self.write(addr, value as u32, 4) && self.write(addr + 4, (value >> 32) as u32, 4)
    }
    pub fn read_bytes(&mut self, addr: u64, size: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(size);
        let mut cur = addr;
        let mut left = size;
        while left >= 4 {
            out.extend_from_slice(&self.read(cur, 4)?.to_le_bytes());
            cur += 4;
            left -= 4;
        }
        if left >= 2 {
            out.extend_from_slice(&(self.read(cur, 2)? as u16).to_le_bytes());
            cur += 2;
            left -= 2;
        }
        if left > 0 {
            out.push(self.read(cur, 1)? as u8);
        }
        Some(out)
    }
}
