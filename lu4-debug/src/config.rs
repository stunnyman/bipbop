//! Константы и смещения живого бэкенда (порт `dzr/npy/config.py`).
//! Никаких ASLR-зависимых адресов — только RVA/смещения и AOB-сигнатуры.

pub const GAME_EXE: &str = "lu4.bin";
pub const KVC_DEVICE: &str = r"\\.\RTCore64";
pub const INTELKIT_DEVICE: &str = r"\\.\intelkit449g";
pub const KVC_SERVICE: &str = "hb_kvc";
pub const INTELKIT_SERVICE: &str = "intelkit449g";
pub const KVC_DRIVER: &str = r"C:\Users\attaq\AppData\LocalLow\hb\hb_kvc_drv.sys";
pub const INTELKIT_DRIVER: &str = r"C:\Users\attaq\AppData\LocalLow\hb\hb_intelkit449g.sys";

pub const FRAME_HDR: usize = 2;
pub const MAX_FRAME: usize = 0xA00;
pub const MAX_PAYLOAD: usize = MAX_FRAME - FRAME_HDR;
pub const ACK_TIMEOUT_S: f64 = 5.0;
pub const POLL_INTERVAL_S: f64 = 0.002;

// --- AOB-сигнатуры и длины прологов ----------------------------------------
pub const SEND_HOOK_AOB: &[u8] = &[
    0x40, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x81, 0xEC,
    0x10, 0x01, 0x00, 0x00, 0x48, 0x8D, 0x6C, 0x24, 0x30,
];
pub const SEND_PROLOGUE_LEN: usize = 0x13;
pub const SEND_PATCH_LEN: usize = 0x0E;
pub const JMP_QWORD_PREFIX: &[u8] = &[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00];
pub const RECV_HOOK_AOB: &[u8] = &[
    0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18,
    0x48, 0x89, 0x7C, 0x24, 0x20, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x20,
    0x80, 0x79, 0x32, 0x00, 0x4C,
];
pub const RECV_PROLOGUE_LEN: usize = 0x0F;
pub const RECV_PATCH_LEN: usize = 0x0E;
pub const ENCRYPT_FN_AOB: &[u8] = &[
    0x41, 0x8B, 0x00, 0x45, 0x32, 0xD2, 0x45, 0x33, 0xC9, 0x4C, 0x8B, 0xD9, 0x85, 0xC0, 0x7E,
    0x28,
];

// --- Connection --------------------------------------------------------------
pub const CONN_VTABLE: usize = 0x00;
pub const CONN_WRAPPER: usize = 0x10;
pub const WRAPPER_SOCKET: usize = 0x28;
pub const CONN_ENCRYPT_SLOT: usize = 0x40;
pub const CONN_RECV_KEY: usize = 0x48;
pub const CONN_RECV_CTR: usize = 0x50;
pub const CONN_SEND_KEY: usize = 0x58;
pub const CONN_SEND_CTR: usize = 0x60;
pub const CONN_RECV_DECRYPT: usize = 0x32;
pub const CONN_RECV_BUF_LEN: usize = 0x34;
pub const CONN_RECV_BUF: usize = 0x38;

// --- ctx отправки (Type2) ----------------------------------------------------
pub const CTX_TYPEFLAG: usize = 0x000;
pub const CTX_LEN: usize = 0x004;
pub const CTX_ACK: usize = 0x008;
pub const CTX_TRIGGER: usize = 0x00C;
pub const CTX_SEND_T1: usize = 0x010;
pub const CTX_SOCKET_PTR: usize = 0x018;
pub const CTX_BUF_PTR: usize = 0x020;
pub const CTX_SEND_OK: usize = 0x050;
pub const CTX_SEND_OK2: usize = 0x054;
pub const CTX_SEND_RET: usize = 0x058;
pub const CTX_SEND_FN: usize = 0x060;
pub const CTX_TIMEOUTS: usize = 0x070;
pub const CTX_ARMED: usize = 0x074;
pub const CTX_REENTER: usize = 0x078;
pub const CTX_FRAME: usize = 0x300;
pub const CTX_SEL_FN: usize = 0xDD0;
pub const CTX_SEL_TRIG: usize = 0xDD8;
pub const CTX_REALCONN: usize = 0x7D8;
pub const CTX_SEAL_LEN: usize = 0x7E0;
pub const CTX_LOCK: usize = 0xD00;
pub const CTX_TID: usize = 0xD10;
pub const CTX_LOCKFAIL: usize = 0xD18;
pub const CTX_PHASE: usize = 0xDC8;
pub const CTX_PHASE2_ERR: usize = 0xDCC;
pub const CTX_SIZE: usize = 0xE00;

// --- ctx приёмника (S2C) -----------------------------------------------------
pub const CTX_RX_HEAD: usize = 0x1000;
pub const CTX_RX_TAIL: usize = 0x1004;
pub const CTX_RX_LOST: usize = 0x1008;
pub const CTX_RX_FRAMES: usize = 0x100C;
pub const CTX_RX_CONN: usize = 0x1010;
pub const CTX_RX_ARMED: usize = 0x1018;
pub const CTX_RX_RING: usize = 0x1200;
pub const CTX_RX_RING_SIZE: usize = 0x4000;
pub const CTX_RX_SIZE: usize = CTX_RX_RING + CTX_RX_RING_SIZE;
pub const RX_MAX_PAYLOAD: usize = MAX_PAYLOAD;
pub const RX_REC_HDR: usize = 16;
pub const RX_REC_ALIGN: usize = 4;

// --- драйверы -----------------------------------------------------------------
pub const IOCTL_KVC_READ: u32 = 0x80002048;
pub const IOCTL_KVC_WRITE: u32 = 0x8000204C;
pub const KVC_REQ_SIZE: usize = 0x30;

pub const IOCTL_LOOKUP_PID: u32 = 0x221A58;
pub const IOCTL_READ_USER: u32 = 0x221A5C;
pub const IOCTL_WRITE_USER: u32 = 0x221A60;
pub const IOCTL_INFO: u32 = 0x221A64;
pub const IOCTL_ALLOC: u32 = 0x221A6C;
pub const IOCTL_PHYS: u32 = 0x221A70;
pub const IOCTL_KREAD: u32 = 0x221A74;
pub const IOCTL_LOOKUP_MODULE: u32 = 0x221A78;
pub const IOCTL_ENCRYPT_T1: u32 = 0x221AC4;
pub const IOCTL_AUTH: u32 = 0x221AA8;
pub const AUTH_KEY: [u8; 32] = [
    0xa7, 0x1c, 0x4e, 0x93, 0x82, 0x5d, 0xb6, 0xf0, 0x18, 0x6b, 0xcc, 0x47, 0x29, 0xe5, 0x3a,
    0x91, 0xd4, 0x70, 0x2f, 0xb8, 0x55, 0x9c, 0xe2, 0x06, 0x73, 0xab, 0x4d, 0x5f, 0x88, 0x11,
    0x6e, 0xc3,
];
pub const INTELKIT_REQ_SIZE: usize = 0x28;
pub const INTELKIT_INFO_SIZE: usize = 0x2C;
pub const INTELKIT_INFO_MAGIC: u32 = 0x243;
pub const INTELKIT_MODULE_RESP_SIZE: usize = 0x128;
pub const INTELKIT_MODULE_BASE_OFF: usize = 0x110;
pub const INTELKIT_MODULE_SIZE_OFF: usize = 0x118;

// --- DSE ------------------------------------------------------------------------
pub const NT_SECI_SLOT_RVA: u64 = 0xC1D8C0;
pub const NT_ZWFIC_RVA: u64 = 0x3F55A0;
pub const WHITELIST_DLL_SRC: &str = r"C:\Windows\System32\version.dll";
pub const WHITELIST_IMAGE_VER: (u16, u16) = (0x1AFB, 0xCC65);

// --- сканы ------------------------------------------------------------------------
pub const SCAN_CHUNK: u64 = 0x100000;
pub const SCAN_OVERLAP: usize = 0x100;
pub const LIVE_SCAN_CHUNK: u64 = 0x100000;
pub const CTOR_SCAN_BYTES: usize = 0x80;
pub const VTABLE_SLOTS_CHECK: usize = 16;

pub const EXEC_PROTECTS: [u32; 4] = [0x10, 0x20, 0x40, 0x80];
pub const WRITE_PROTECTS: [u32; 4] = [0x04, 0x08, 0x40, 0x80];

// --- шеллкоды (уже собраны nasm в dzr/npy/resident) --------------------------
pub const TYPE2_BIN: &[u8] = include_bytes!("../../npy/resident/type2.bin");
pub const SEND_BIN: &[u8] = include_bytes!("../resident/send.bin");
pub const SEND_CTX_PATCH: usize = 15;
pub const SEND_TARGET_PATCH: usize = 654;
pub const SEND_PROLOGUE_PATCH: usize = 629;
pub const TYPE2_CTX_PATCH: usize = 15;
pub const TYPE2_TARGET_PATCH: usize = 559;
pub const TYPE2_PROLOGUE_PATCH: usize = 534;
pub const TYPE2_PROLOGUE: &[u8] = &[
    0x40, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x81, 0xEC,
    0x10, 0x01, 0x00, 0x00,
];
pub const RECV_BIN: &[u8] = include_bytes!("../../npy/resident/recv.bin");
pub const RECV_CTX_PATCH: usize = 18;
pub const RECV_TARGET_PATCH: usize = 350;
pub const RECV_PROLOGUE_PATCH: usize = 329;
pub const RECV_PROLOGUE: &[u8] = &[
    0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18,
];

/// Готовый блок шеллкода с адресом ctx и точкой возврата.
pub fn bind(code: &[u8], ctx_patch: usize, target_patch: usize, prologue_patch: usize,
            prologue: &[u8], ctx: u64, hook: u64) -> Vec<u8> {
    let mut buf = code.to_vec();
    buf[ctx_patch..ctx_patch + 8].copy_from_slice(&ctx.to_le_bytes());
    let target = hook + prologue.len() as u64;
    buf[target_patch..target_patch + 8].copy_from_slice(&target.to_le_bytes());
    buf[prologue_patch..prologue_patch + prologue.len()].copy_from_slice(prologue);
    buf
}
