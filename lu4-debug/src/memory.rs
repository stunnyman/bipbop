//! Загрузка стека драйверов (SCM + DSE + intelkit449g) и доступ к памяти игры.
use crate::{config::*, drivers::{HerzDrv, RTCore}};
use std::{
    collections::HashMap,
    ffi::c_void,
    ptr::null_mut,
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, GetLastError, INVALID_HANDLE_VALUE},
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        },
        Memory::{VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE},
        ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverBaseNameW},
        Services::{
            CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
            StartServiceW, SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_CONTROL_STOP,
            SERVICE_QUERY_STATUS, SERVICE_START, SERVICE_STATUS,
        },
        Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    },
};
use windows_sys::Wdk::System::Threading::NtQueryInformationProcess;

pub const SERVICE_RUNNING: u32 = 4;
pub const SERVICE_STOPPED: u32 = 1;
pub const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
pub const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;

fn wide(s: &str) -> Vec<u16> {
    crate::drivers::wide(s)
}

// --- службы -------------------------------------------------------------------
pub struct WinServices;

impl WinServices {
    fn with_service<T>(&self, name: &str, access: u32, f: impl FnOnce(SC_HANDLE) -> Result<T, String>) -> Result<T, String> {
        unsafe {
            let scm = OpenSCManagerW(null_mut(), null_mut(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return Err(format!("OpenSCManager failed (err {})", GetLastError()));
            }
            let w = wide(name);
            let svc = OpenServiceW(scm, w.as_ptr(), access);
            if svc.is_null() {
                let err = GetLastError();
                CloseServiceHandle(scm);
                return Err(format!("OpenService {name} failed (err {err})"));
            }
            let res = f(svc);
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            res
        }
    }

    fn status_code(svc: SC_HANDLE) -> u32 {
        let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        if unsafe { QueryServiceStatus(svc, &mut st) } == 0 {
            0
        } else {
            st.dwCurrentState
        }
    }

    pub fn state(&self, name: &str) -> Result<u32, String> {
        self.with_service(name, SERVICE_QUERY_STATUS, |svc| Ok(Self::status_code(svc)))
    }

    pub fn start(&self, name: &str, timeout: f64) -> Result<bool, String> {
        self.with_service(name, SERVICE_QUERY_STATUS | SERVICE_START, |svc| unsafe {
            let ok = StartServiceW(svc, 0, null_mut());
            let err = GetLastError();
            if ok == 0 && err != ERROR_SERVICE_ALREADY_RUNNING {
                return Err(format!("StartService {name} failed (err {err})"));
            }
            let deadline = Instant::now() + Duration::from_secs_f64(timeout);
            while Instant::now() < deadline {
                if Self::status_code(svc) == SERVICE_RUNNING {
                    return Ok(true);
                }
                thread::sleep(Duration::from_millis(50));
            }
            Ok(false)
        })
    }

    pub fn stop(&self, name: &str, timeout: f64) -> Result<bool, String> {
        self.with_service(name, SERVICE_QUERY_STATUS | 0x20, |svc| unsafe {
            let mut st: SERVICE_STATUS = std::mem::zeroed();
            let ok = ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
            if ok == 0 {
                let err = GetLastError();
                if err != ERROR_SERVICE_NOT_ACTIVE {
                    return Err(format!("ControlService {name} failed (err {err})"));
                }
            }
            let deadline = Instant::now() + Duration::from_secs_f64(timeout);
            while Instant::now() < deadline {
                if Self::status_code(svc) == SERVICE_STOPPED {
                    return Ok(true);
                }
                thread::sleep(Duration::from_millis(50));
            }
            Ok(false)
        })
    }
}

pub fn service_state(name: &str) -> Result<u32, String> {
    WinServices.state(name)
}

// --- список модулей ядра ----------------------------------------------------------
pub fn module_bases() -> HashMap<String, u64> {
    let mut need: u32 = 0;
    unsafe {
        EnumDeviceDrivers(null_mut(), 0, &mut need);
    }
    let n = need as usize / std::mem::size_of::<*mut c_void>();
    if n == 0 {
        return HashMap::new();
    }
    let mut arr = vec![null_mut::<c_void>(); n];
    let ok = unsafe {
        EnumDeviceDrivers(arr.as_mut_ptr(), (n * std::mem::size_of::<*mut c_void>()) as u32, &mut need)
    };
    if ok == 0 {
        return HashMap::new();
    }
    let mut out = HashMap::new();
    for p in arr {
        let mut name = [0u16; 260];
        unsafe {
            GetDeviceDriverBaseNameW(p, name.as_mut_ptr(), 260);
        }
        let len = name.iter().position(|&c| c == 0).unwrap_or(0);
        let nm = String::from_utf16_lossy(&name[..len]).to_lowercase();
        if !nm.is_empty() {
            out.insert(nm, p as u64);
        }
    }
    out
}

// --- PE в памяти ядра ---------------------------------------------------------------
#[derive(Clone)]
pub struct KernelSection {
    pub name: String,
    pub va: u32,
    pub vsize: u32,
    pub chars: u32,
}
pub struct PeInfo {
    pub size_of_image: u32,
    pub sections: Vec<KernelSection>,
    pub export_rva: u32,
    pub export_size: u32,
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

pub trait KernelMem {
    fn read_bytes(&mut self, addr: u64, size: usize) -> Option<Vec<u8>>;
    fn read64(&mut self, addr: u64) -> Option<u64>;
    fn write64(&mut self, addr: u64, value: u64) -> bool;
}
impl KernelMem for RTCore {
    fn read_bytes(&mut self, addr: u64, size: usize) -> Option<Vec<u8>> {
        RTCore::read_bytes(self, addr, size)
    }
    fn read64(&mut self, addr: u64) -> Option<u64> {
        RTCore::read64(self, addr)
    }
    fn write64(&mut self, addr: u64, value: u64) -> bool {
        RTCore::write64(self, addr, value)
    }
}

pub fn parse_pe(rd: &mut dyn KernelMem, base: u64) -> Result<PeInfo, String> {
    let dos = rd.read_bytes(base, 0x40).ok_or("PE: не читается DOS-заголовок")?;
    if dos.len() < 0x40 || &dos[..2] != b"MZ" {
        return Err(format!("PE: нет MZ по {base:#x}"));
    }
    let lf = u32_at(&dos, 0x3C) as usize;
    let nt = rd.read_bytes(base + lf as u64, 0x108).ok_or("PE: не читается NT-заголовок")?;
    if nt.len() < 0x108 || &nt[..4] != b"PE\0\0" {
        return Err(format!("PE: нет PE-сигнатуры по {:#x}", base + lf as u64));
    }
    if u16_at(&nt, 0x18) != 0x20B {
        return Err("PE: ожидается PE32+".into());
    }
    let nsec = u16_at(&nt, 6) as usize;
    let opt_size = u16_at(&nt, 0x14) as usize;
    let opt = 0x18;
    let size_of_image = u32_at(&nt, opt + 0x38);
    let num_dd = u32_at(&nt, opt + 0x6C);
    let (export_rva, export_size) = if num_dd >= 1 {
        (u32_at(&nt, opt + 0x70), u32_at(&nt, opt + 0x74))
    } else {
        (0, 0)
    };
    let sec_off = lf + opt + opt_size;
    let raw = rd.read_bytes(base + sec_off as u64, nsec * 40).ok_or("PE: не читается таблица секций")?;
    if raw.len() < nsec * 40 {
        return Err("PE: не читается таблица секций".into());
    }
    let mut sections = Vec::with_capacity(nsec);
    for i in 0..nsec {
        let o = i * 40;
        let nm = String::from_utf8_lossy(&raw[o..o + 8].split(|&b| b == 0).next().unwrap_or(&[])).to_string();
        sections.push(KernelSection {
            name: nm,
            vsize: u32_at(&raw, o + 8),
            va: u32_at(&raw, o + 0x0C),
            chars: u32_at(&raw, o + 0x24),
        });
    }
    Ok(PeInfo { size_of_image, sections, export_rva, export_size })
}

fn read_cstr(rd: &mut dyn KernelMem, addr: u64, maxlen: usize) -> String {
    let data = match rd.read_bytes(addr, maxlen) {
        Some(d) => d,
        None => return String::new(),
    };
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    String::from_utf8_lossy(&data[..end]).to_string()
}

pub fn export_lookup(rd: &mut dyn KernelMem, base: u64, info: &PeInfo, name: &str) -> Option<u32> {
    if info.export_rva == 0 {
        return None;
    }
    let ed = rd.read_bytes(base + info.export_rva as u64, 40)?;
    if ed.len() < 40 {
        return None;
    }
    let nfunc = u32_at(&ed, 0x14);
    let nnames = u32_at(&ed, 0x18);
    let funcs_rva = u32_at(&ed, 0x1C);
    let names_rva = u32_at(&ed, 0x20);
    let ords_rva = u32_at(&ed, 0x24);
    if nnames == 0 || nfunc == 0 {
        return None;
    }
    let names = rd.read_bytes(base + names_rva as u64, 4 * nnames as usize)?;
    let ords = rd.read_bytes(base + ords_rva as u64, 2 * nnames as usize)?;
    if names.len() < 4 * nnames as usize || ords.len() < 2 * nnames as usize {
        return None;
    }
    let (mut lo, mut hi) = (0usize, nnames as usize - 1);
    while lo <= hi {
        let mid = (lo + hi) / 2;
        let nrva = u32_at(&names, 4 * mid);
        let cur = read_cstr(rd, base + nrva as u64, (name.len() + 1).max(32));
        match cur.as_str().cmp(name) {
            std::cmp::Ordering::Equal => {
                let idx = u16_at(&ords, 2 * mid) as usize;
                if idx >= nfunc as usize {
                    return None;
                }
                let frva = rd.read_bytes(base + funcs_rva as u64 + 4 * idx as u64, 4)?;
                let frva = u32_at(&frva, 0);
                if info.export_size != 0
                    && frva >= info.export_rva
                    && frva < info.export_rva + info.export_size
                {
                    return None;
                }
                return Some(frva);
            }
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => {
                if mid == 0 {
                    break;
                }
                hi = mid - 1;
            }
        }
    }
    None
}

fn in_image(addr: u64, base: u64, info: &PeInfo) -> bool {
    addr >= base && addr < base + info.size_of_image as u64
}
fn ci_pointer(v: Option<u64>, ci_base: u64, ci: &PeInfo) -> bool {
    v.is_some_and(|v| in_image(v, ci_base, ci))
}
fn looks_like_seci(rd: &mut dyn KernelMem, cand: u64, ci_base: u64, ci: &PeInfo) -> bool {
    let mut hits = 0;
    for off in [8i64, 0x10, -8, -0x10, 0x18, -0x18] {
        let a = (cand as i64 + off) as u64;
        if ci_pointer(rd.read64(a), ci_base, ci) {
            hits += 1;
        }
    }
    hits >= 3
}

pub fn find_seci_slot(rd: &mut dyn KernelMem, nt_base: u64, ci_base: u64, nt: &PeInfo, ci: &PeInfo) -> Result<u32, String> {
    let known = nt_base + NT_SECI_SLOT_RVA;
    if ci_pointer(rd.read64(known), ci_base, ci) && looks_like_seci(rd, known, ci_base, ci) {
        return Ok(NT_SECI_SLOT_RVA as u32);
    }
    for sec in &nt.sections {
        if !(sec.name == ".data" || sec.chars & 0x8000_0000 != 0) {
            continue;
        }
        let start = nt_base + sec.va as u64;
        let size = sec.vsize as usize;
        if size < 64 {
            continue;
        }
        let mut off = 0usize;
        while off + 8 <= size {
            if !ci_pointer(rd.read64(start + off as u64), ci_base, ci) {
                off += 8;
                continue;
            }
            let run_start = off;
            let mut n = 0;
            while off + 8 <= size && ci_pointer(rd.read64(start + off as u64), ci_base, ci) {
                n += 1;
                off += 8;
            }
            let slot = run_start + 0x18;
            if n >= 8 && slot + 8 <= size {
                let cand = start + slot as u64;
                if ci_pointer(rd.read64(cand), ci_base, ci) && looks_like_seci(rd, cand, ci_base, ci) {
                    return Ok(sec.va + slot as u32);
                }
            }
        }
    }
    Err("ntoskrnl: слот SeCiCallbacks не найден".into())
}

pub struct DsePatch<'a> {
    rd: &'a mut dyn KernelMem,
    target: u64,
    original: u64,
    pub replacement: u64,
    pub restored: bool,
}

impl<'a> DsePatch<'a> {
    pub fn restore(&mut self) -> bool {
        if self.restored {
            return true;
        }
        let ok = self.rd.write64(self.target, self.original);
        let back = self.rd.read64(self.target);
        self.restored = ok && back == Some(self.original);
        self.restored
    }
}
impl Drop for DsePatch<'_> {
    fn drop(&mut self) {
        self.restore();
    }
}

pub fn disable_dse<'a>(rd: &'a mut dyn KernelMem, nt_base: u64, ci_base: u64) -> Result<DsePatch<'a>, String> {
    let nt = parse_pe(rd, nt_base)?;
    let ci = parse_pe(rd, ci_base)?;
    let slot_rva = find_seci_slot(rd, nt_base, ci_base, &nt, &ci)?;
    let zw_rva = export_lookup(rd, nt_base, &nt, "ZwFlushInstructionCache")
        .map(|v| v as u64)
        .unwrap_or(NT_ZWFIC_RVA);
    let target = nt_base + slot_rva as u64;
    let replacement = nt_base + zw_rva;
    let original = rd.read64(target).ok_or("не читается слот SeCiCallbacks")?;
    if !rd.write64(target, replacement) {
        return Err("не записывается слот SeCiCallbacks".into());
    }
    let back = rd.read64(target);
    if back != Some(replacement) {
        rd.write64(target, original);
        return Err(format!("слот SeCiCallbacks не изменился ({back:#x?})"));
    }
    Ok(DsePatch { rd, target, original, replacement, restored: false })
}

#[derive(Default)]
pub struct LoadReport {
    pub nt_base: u64,
    pub ci_base: u64,
    pub dse_used: bool,
    pub slot: u64,
    pub orig: u64,
    pub replacement: u64,
    pub kvc_started: bool,
    pub intelkit_started: bool,
}

/// Поднять `intelkit449g` при необходимости (с DSE-обходом через kvc).
pub fn load_intelkit(svc: &WinServices) -> Result<LoadReport, String> {
    let mut rep = LoadReport::default();
    let kvc_state = svc.state(KVC_SERVICE)?;
    if kvc_state != SERVICE_RUNNING {
        if !svc.start(KVC_SERVICE, 15.0)? {
            return Err(format!("служба {KVC_SERVICE} не запустилась"));
        }
        rep.kvc_started = true;
    }
    let need_intel = svc.state(INTELKIT_SERVICE)? != SERVICE_RUNNING;
    let mut rd = RTCore::open()?;
    let bases = module_bases();
    let nt_base = *bases.get("ntoskrnl.exe").ok_or("не найден ntoskrnl.exe")?;
    let ci_base = *bases.get("ci.dll").ok_or("не найден ci.dll")?;
    rep.nt_base = nt_base;
    rep.ci_base = ci_base;
    if need_intel {
        let mut patch = disable_dse(&mut rd, nt_base, ci_base)?;
        rep.dse_used = true;
        rep.slot = patch.target;
        rep.orig = patch.original;
        rep.replacement = patch.replacement;
        let started = svc.start(INTELKIT_SERVICE, 15.0);
        let restored = patch.restore();
        drop(patch);
        let started = started?;
        if !restored {
            return Err("не восстановлен слот SeCiCallbacks".into());
        }
        if !started {
            return Err(format!("служба {INTELKIT_SERVICE} не запустилась"));
        }
        rep.intelkit_started = true;
    }
    Ok(rep)
}

// --- процессы ----------------------------------------------------------------------
pub fn find_game_pid() -> Option<(u32, String)> {
    let hits = list_processes();
    let mut cand: Vec<(u32, String)> = hits
        .into_iter()
        .filter(|(_, exe)| {
            let e = exe.to_lowercase();
            e == GAME_EXE || e == "lu4-win64-shipping.exe"
        })
        .collect();
    cand.sort_by_key(|(_, exe)| if exe.eq_ignore_ascii_case(GAME_EXE) { 0 } else { 1 });
    cand.into_iter().next()
}

pub fn list_processes() -> Vec<(u32, String)> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return out;
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                let len = pe.szExeFile.iter().position(|&c| c == 0).unwrap_or(0);
                let name = String::from_utf16_lossy(&pe.szExeFile[..len]);
                out.push((pe.th32ProcessID, name));
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

pub fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if !h.is_null() {
            CloseHandle(h);
            return true;
        }
        GetLastError() == 5
    }
}

pub fn query_region(pid: u32, addr: u64) -> Option<(u64, u64, u32, u32)> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        let ok = VirtualQueryEx(h, addr as *const c_void, &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>());
        CloseHandle(h);
        if ok == 0 || mbi.State != MEM_COMMIT || mbi.RegionSize == 0 {
            return None;
        }
        Some((mbi.BaseAddress as u64, mbi.RegionSize as u64, mbi.Protect, mbi.Type))
    }
}

pub fn private_regions(pid: u32) -> Option<Vec<(u64, u64)>> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut out = Vec::new();
        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        let mut addr: u64 = 0;
        let limit: u64 = 0x7FF0_0000_0000;
        while addr < limit {
            let ok = VirtualQueryEx(h, addr as *const c_void, &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>());
            if ok == 0 {
                break;
            }
            let base = mbi.BaseAddress as u64;
            if base < addr {
                break;
            }
            if mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE {
                out.push((base, mbi.RegionSize as u64));
            }
            let next = base.saturating_add(mbi.RegionSize as u64);
            if next <= addr {
                break;
            }
            addr = next;
        }
        CloseHandle(h);
        Some(out)
    }
}

// --- доступ к памяти игры -------------------------------------------------------------
pub struct Game {
    pub pid: u32,
    pub drv: HerzDrv,
}

impl Game {
    pub fn open(pid: u32) -> Result<Self, String> {
        if !pid_alive(pid) {
            return Err(format!("процесс {pid} не найден"));
        }
        Ok(Self { pid, drv: HerzDrv::open()? })
    }

    pub fn get_peb(&mut self) -> Option<u64> {
        // во время загрузки процесса PEB может быть ещё не готов — несколько попыток
        for _ in 0..5 {
            let peb = unsafe {
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, self.pid);
                if h.is_null() {
                    None
                } else {
                    let mut pbi: windows_sys::Win32::System::Threading::PROCESS_BASIC_INFORMATION = std::mem::zeroed();
                    let mut ret: u32 = 0;
                    let st = NtQueryInformationProcess(
                        h,
                        0,
                        (&mut pbi as *mut windows_sys::Win32::System::Threading::PROCESS_BASIC_INFORMATION).cast(),
                        std::mem::size_of::<windows_sys::Win32::System::Threading::PROCESS_BASIC_INFORMATION>() as u32,
                        &mut ret,
                    );
                    CloseHandle(h);
                    if st != 0 { None } else { let p = pbi.PebBaseAddress as u64; (p != 0).then_some(p) }
                }
            };
            if let Some(p) = peb {
                return Some(p);
            }
            thread::sleep(Duration::from_millis(100));
        }
        None
    }

    pub fn image_base(&mut self) -> Result<u64, String> {
        let peb = self.get_peb().ok_or("PEB не получен")?;
        let d = self.read(peb + 0x10, 8).ok_or("не читается ImageBaseAddress")?;
        Ok(u64::from_le_bytes(d.try_into().unwrap()))
    }

    pub fn modules_ldr(&mut self) -> Vec<(String, u64, u64)> {
        let mut out = Vec::new();
        let Some(peb) = self.get_peb() else { return out };
        let Some(d) = self.read(peb, 0x30) else { return out };
        let ldr = u64::from_le_bytes(d[0x18..0x20].try_into().unwrap());
        if ldr == 0 {
            return out;
        }
        let Some(links) = self.read(ldr + 0x10, 8) else { return out };
        let mut cur = u64::from_le_bytes(links.try_into().unwrap());
        let mut seen = std::collections::HashSet::new();
        for _ in 0..200 {
            if cur == 0 || !seen.insert(cur) {
                break;
            }
            let Some(e) = self.read(cur, 0x70) else { break };
            let flink = u64::from_le_bytes(e[0..8].try_into().unwrap());
            let dll_base = u64::from_le_bytes(e[0x30..0x38].try_into().unwrap());
            let size = u32::from_le_bytes(e[0x40..0x44].try_into().unwrap()) as u64;
            let name_len = u16::from_le_bytes(e[0x58..0x5A].try_into().unwrap()) as usize;
            let name_ptr = u64::from_le_bytes(e[0x60..0x68].try_into().unwrap());
            let mut name = String::new();
            if name_len > 0 && name_len < 520 && name_ptr != 0 {
                if let Some(nb) = self.read(name_ptr, name_len) {
                    let words: Vec<u16> = nb.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                    name = String::from_utf16_lossy(&words);
                }
            }
            out.push((name, dll_base, size));
            cur = flink;
        }
        out
    }

    pub fn module(&mut self) -> Option<(u64, u64)> {
        let mods = self.modules_ldr();
        for (name, base, size) in &mods {
            let file = name.rsplit(['\\', '/']).next().unwrap_or(name).to_lowercase();
            if file == GAME_EXE {
                return Some((*base, *size));
            }
        }
        for (name, base, size) in &mods {
            let l = name.to_lowercase();
            if l.contains(GAME_EXE) && !l.contains("loader") {
                return Some((*base, *size));
            }
        }
        None
    }

    pub fn module_base(&mut self, sub: &str) -> Option<(u64, u64)> {
        let l = sub.to_lowercase();
        self.modules_ldr()
            .into_iter()
            .find(|(name, _, _)| name.to_lowercase().contains(&l))
            .map(|(_, base, size)| (base, size))
    }

    pub fn read(&mut self, addr: u64, size: usize) -> Option<Vec<u8>> {
        if let Some(d) = self.drv.read(self.pid, addr, size) {
            return Some(d);
        }
        // Как в Python mhy.Game.read: user_read мог не пройти на части страниц —
        // читаем постранично, с запасным путём через kread (MmCopyMemory).
        let page = 0x1000usize;
        let mut out = Vec::with_capacity(size);
        let mut cur = addr;
        let mut left = size;
        while left > 0 {
            let n = (page - (cur as usize % page)).min(left);
            let chunk = self
                .drv
                .read(self.pid, cur, n)
                .or_else(|| self.drv.kread(cur, n));
            let d = chunk?;
            if d.len() != n {
                return None;
            }
            out.extend_from_slice(&d);
            cur += n as u64;
            left -= n;
        }
        Some(out)
    }
    pub fn must_read(&mut self, addr: u64, size: usize) -> Result<Vec<u8>, String> {
        self.read(addr, size).ok_or_else(|| format!("read failed @ {addr:#x} ({size:#x})"))
    }
    pub fn write(&mut self, addr: u64, data: &[u8]) -> bool {
        self.drv.write(self.pid, addr, data)
    }
    pub fn u32(&mut self, addr: u64) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.must_read(addr, 4)?.try_into().unwrap()))
    }
    pub fn u64(&mut self, addr: u64) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.must_read(addr, 8)?.try_into().unwrap()))
    }

    pub fn scan_range(&mut self, base: u64, size: u64, pat: &[u8], limit: usize) -> Vec<u64> {
        let mut hits = Vec::new();
        let mut off = 0u64;
        while off < size && hits.len() < limit {
            let chunk = SCAN_CHUNK.min(size - off);
            let want = (chunk as usize) + SCAN_OVERLAP;
            let data = self.read_robust(base + off, want);
            let Some(data) = data else {
                off += chunk;
                continue;
            };
            for h in aob_scan(&data, pat, limit - hits.len()) {
                let addr = base + off + h as u64;
                if !hits.contains(&addr) {
                    hits.push(addr);
                }
            }
            off += chunk;
        }
        hits
    }

    /// Чтение с уменьшением размера, если крупный кусок не скопировался (граница страниц).
    pub fn read_robust(&mut self, addr: u64, size: usize) -> Option<Vec<u8>> {
        if let Some(d) = self.read(addr, size) {
            return Some(d);
        }
        // постраничное чтение: неудачные страницы пропускаются (нули), чтобы не терять весь блок
        let page = 0x1000usize;
        let mut out = Vec::with_capacity(size);
        let mut cur = addr;
        let mut left = size;
        while left > 0 {
            let n = page.min(left);
            match self.read(cur, n) {
                Some(d) => out.extend_from_slice(&d),
                None => out.extend(std::iter::repeat_n(0u8, n)),
            }
            cur += n as u64;
            left -= n;
        }
        Some(out)
    }

    pub fn aob_scan(&mut self, pat: &[u8], limit: usize) -> Result<Vec<u64>, String> {
        let (base, size) = self.module().ok_or("модуль игры не найден")?;
        Ok(self.scan_range(base, size, pat, limit))
    }

    pub fn region_info(&self, addr: u64) -> Option<(u64, u64, u32, u32)> {
        query_region(self.pid, addr)
    }

    pub fn regions(&mut self) -> Vec<(u64, u64)> {
        let modr = self.module();
        let mut out = Vec::new();
        if let Some(list) = private_regions(self.pid) {
            for (lo, size) in list {
                if let Some((mb, ms)) = modr {
                    if lo < mb + ms && lo + size > mb {
                        continue;
                    }
                }
                out.push((lo, size));
            }
        }
        out
    }

    pub fn probe_writable(&mut self, addr: u64, size: usize) -> bool {
        let Some(orig) = self.read(addr, size) else { return false };
        let pattern: Vec<u8> = orig.iter().map(|b| b ^ 0x5A).collect();
        if !self.write(addr, &pattern) {
            return false;
        }
        let back = self.read(addr, size);
        self.write(addr, &orig);
        back == Some(pattern)
    }

    pub fn resolve_export(&mut self, dll: &str, func: &str) -> Result<u64, String> {
        match self.resolve_export_via_memory(dll, func) {
            Ok(addr) => Ok(addr),
            Err(e) => {
                // fallback: системная DLL загружена по тому же адресу во всех процессах —
                // берём адрес экспорта из своего процесса и проверяем, что он в диапазоне модуля игры
                if let Some(local) = local_export(dll, func) {
                    if let Some((base, size)) = self.module_base(dll) {
                        if local >= base && local < base + size {
                            return Ok(local);
                        }
                    }
                }
                Err(e)
            }
        }
    }

    fn resolve_export_via_memory(&mut self, dll: &str, func: &str) -> Result<u64, String> {
        let (base, _) = self.module_base(dll).ok_or_else(|| format!("модуль {dll} не найден в процессе"))?;
        fn rd(g: &mut Game, addr: u64, size: usize) -> Result<Vec<u8>, String> {
            g.read(addr, size)
                .or_else(|| g.drv.kread(addr, size))
                .ok_or_else(|| format!("read failed @ {addr:#x} ({size:#x})"))
        }
        let lfanew = u32::from_le_bytes(rd(self, base + 0x3C, 4)?.try_into().unwrap()) as u64;
        let opt = base + lfanew + 24;
        let exp_rva = u32::from_le_bytes(rd(self, opt + 0x70, 4)?.try_into().unwrap()) as u64;
        if exp_rva == 0 {
            return Err(format!("у {dll} нет таблицы экспорта"));
        }
        let exp = base + exp_rva;
        let n_names = u32::from_le_bytes(rd(self, exp + 0x18, 4)?.try_into().unwrap()) as usize;
        let names_rva = u32::from_le_bytes(rd(self, exp + 0x20, 4)?.try_into().unwrap()) as u64;
        let ords_rva = u32::from_le_bytes(rd(self, exp + 0x24, 4)?.try_into().unwrap()) as u64;
        let funcs_rva = u32::from_le_bytes(rd(self, exp + 0x1C, 4)?.try_into().unwrap()) as u64;
        for i in 0..n_names.min(4096) {
            let name_rva = u32::from_le_bytes(rd(self, base + names_rva + 4 * i as u64, 4)?.try_into().unwrap()) as u64;
            let raw = rd(self, base + name_rva, 64)?;
            let raw = raw.split(|&b| b == 0).next().unwrap_or(&[]);
            if raw != func.as_bytes() {
                continue;
            }
            let ord = u16::from_le_bytes(rd(self, base + ords_rva + 2 * i as u64, 2)?.try_into().unwrap()) as u64;
            let func_rva = u32::from_le_bytes(rd(self, base + funcs_rva + 4 * ord, 4)?.try_into().unwrap()) as u64;
            return Ok(base + func_rva);
        }
        Err(format!("экспорт {dll}!{func} не найден"))
    }
}

/// Экспорт из DLL, загруженной в наш процесс (адрес совпадает с игрой для системных DLL).
fn local_export(dll: &str, func: &str) -> Option<u64> {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
    let w = wide(dll);
    let mut h = unsafe { GetModuleHandleW(w.as_ptr()) };
    if h.is_null() {
        h = unsafe { LoadLibraryW(w.as_ptr()) };
    }
    if h.is_null() {
        return None;
    }
    let mut name = func.as_bytes().to_vec();
    name.push(0);
    let p = unsafe { GetProcAddress(h, name.as_ptr()) };
    p.map(|f| f as usize as u64)
}

/// Поиск байтовой сигнатуры (без масок).
pub fn aob_scan(data: &[u8], pat: &[u8], limit: usize) -> Vec<usize> {
    let mut hits = Vec::new();
    if pat.is_empty() || pat.len() > data.len() {
        return hits;
    }
    let first = pat[0];
    let mut pos = 0;
    while hits.len() < limit {
        let Some(idx) = data[pos..].iter().position(|&b| b == first) else { break };
        let idx = pos + idx;
        if idx + pat.len() > data.len() {
            break;
        }
        if &data[idx..idx + pat.len()] == pat {
            hits.push(idx);
        }
        pos = idx + 1;
    }
    hits
}

