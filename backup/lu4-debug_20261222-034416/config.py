"""Константы и пути проекта npy. Никаких хардкод-адресов (только RVA/смещения)."""
from __future__ import annotations

import os
from pathlib import Path

GAME_EXE = "lu4.bin"
GAME_DIR = Path(r"L:\l2\lu4\Liberta Ultimata 4\lu4\binaries\win64")
GAME_BIN = GAME_DIR / GAME_EXE

DEVICE = r"\\.\mhyprot2"
# Новый (herzbot) стек драйверов: kvc (клон RTCore64) для DSE-обхода и
# intelkit449g для чтения/записи памяти процесса-цели.
KVC_DEVICE = r"\\.\RTCore64"
INTELKIT_DEVICE = r"\\.\intelkit449g"
KVC_DRIVER = Path(r"C:\Users\attaq\AppData\LocalLow\hb\hb_kvc_drv.sys")
INTELKIT_DRIVER = Path(r"C:\Users\attaq\AppData\LocalLow\hb\hb_intelkit449g.sys")
DZR_DIR = Path(__file__).resolve().parent.parent
SEEDMAP_JSON = DZR_DIR / "seedmap_kernel.json"
DUMP_DIR = Path(r"L:\re\dump")
IMAGE_DUMP = DUMP_DIR / "lu4_image_broker_open.bin"

SNAPSHOT_HOST = "127.0.0.1"
SNAPSHOT_PORT = 8777

# --- транспорт -------------------------------------------------------------
FRAME_HDR = 2
MAX_FRAME = 0xA00
MAX_PAYLOAD = MAX_FRAME - FRAME_HDR

# --- RVA оффлайн-дампа (IMAGE_DUMP, 19.12.2026; только для оффлайн-тестов) --
# В рантайме НЕ используются: билд lu4.bin обновляется и RVA сдвигаются
# (на 21.12.2026: hook 0x12c8f20, encrypt_fn 0x4d00f80, vtable 0x72f5940,
# recv_hook 0x4d1df70) — всё ищется по AOB (resolve.py).
RVA_ENCRYPT_FN = 0x4CF6C90
RVA_RECV_HOOK = 0x4D14B60          # Connection::ProcessFrame (внутр. расшифровка S2C)
CONN_VTABLE_RVA = 0x72DA6A0
SEND_PROLOGUE_AOB = bytes.fromhex(
    "40 55 56 57 41 54 41 55 41 56 41 57 48 81 EC 10 01 00 00"
)
# тот же пролог + продолжение `lea rbp,[rsp+0x30]`: отсекает вторую (похожую)
# функцию по RVA 0x2747ce0, которую herzbot не хукает
SEND_HOOK_AOB = SEND_PROLOGUE_AOB + bytes.fromhex("48 8D 6C 24 30")
JMP_QWORD_PREFIX = bytes.fromhex("FF 25 00 00 00 00")
PROLOGUE_LEN = 0x13
# длина патча `jmp qword [rip]` (6 байт) + адрес (8 байт); после неё в
# пропатченной функции остаётся хвост пролога `EC 10 01 00 00 48 8D 6C 24 30`
SEND_PATCH_LEN = 0x0E
SEND_PATCHED_TAIL_AOB = SEND_HOOK_AOB[SEND_PATCH_LEN:]

# пролог Connection::ProcessFrame: 4 mov + 3 push + sub + cmp [rcx+0x32],0 + первый
# байт следующей инструкции; на дампе 35 байт дают ровно один хит (RVA_RECV_HOOK)
RECV_HOOK_AOB = bytes.fromhex(
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 48 89 7C 24 20"
    " 41 55 41 56 41 57 48 83 EC 20 80 79 32 00 4C"
)
RECV_PATCH_LEN = 0x0E              # jmp [rip] + qword
RECV_PROLOGUE_LEN = 0x0F           # 3 целых mov, переигрываются в шеллкоде

# слот vtable Connection с адресом encryptFn: единственный литерал encryptFn
# в данных, от него отсчитывается начало таблицы
CONN_ENCRYPT_SLOT = 0x40

# --- раскладка ctx (совместима с herzbot) ----------------------------------
CTX_ORIG_PROLOGUE = 0x000        # +0x13 байт оригинального пролога (справочно)
CTX_TYPEFLAG = 0x000             # u32 должен быть != 1 (0 = Type2)
CTX_LEN = 0x004                  # u32 длина фрейма (включая 2-байтовый префикс)
CTX_ACK = 0x008                  # u32 0→1; 5 = ошибка
CTX_TRIGGER_TYPE2 = 0x00C        # u32 триггер фазы 1 (Type2)
CTX_TRIGGER = CTX_TRIGGER_TYPE2
CTX_TRIGGER_TYPE1 = 0x000
CTX_SOCKET_PTR = 0x018           # u64 -> qword со SOCKET
CTX_BUF_PTR = 0x020              # u64 -> ctx+0x300
CTX_SEND_OK = 0x050              # u32 счётчик успешных send
CTX_SEND_OK2 = 0x054             # u32 зеркальный счётчик
CTX_SEND_RET = 0x058             # i32 результат send
CTX_SEND_FN = 0x060              # u64 адрес ws2_32!send
CTX_ARMED = 0x074                # u32 должен быть 1
CTX_REENTER = 0x078              # u32 счётчик реентерабельности
CTX_CODE = 0x080                 # shellcode
CTX_FRAME = 0x300                # буфер [u16 len][payload]
CTX_CS = 0xD00                   # CRITICAL_SECTION (наследие herzbot)
CTX_LOCK = 0xD00                 # u32 спинлок: 0 свободен, 1 занят
CTX_TID = 0xD10                  # u64 tid-исключение
CTX_LOCKFAIL = 0xD18             # u32 не смогли взять лок
CTX_ENTER_CS = 0xD30             # u64 EnterCriticalSection (наследие herzbot)
CTX_LEAVE_CS = 0xD38             # u64 LeaveCriticalSection (наследие herzbot)
CTX_PHASE2 = 0xDC8               # u32: 0 timeout, 1 extend, 2 send, 3 done
CTX_PHASE = CTX_PHASE2
CTX_PHASE2_ERR = 0xDCC           # u32 код ошибки фазы 2
CTX_SIZE = 0xE00                 # сколько нужно под ctx целиком
CTX_CODE_MAX = 0x270
CTX_REALCONN = 0x7D8             # u64 настоящий Connection* для encryptFn в шеллкоде
CTX_SEAL_LEN = 0x7E0             # u32 временная длина payload для encryptFn
STATE_JSON = Path(__file__).resolve().parent / "state.json"
CTX_STATE_JSON = STATE_JSON
RX_STATE_JSON = Path(__file__).resolve().parent / "state_rx.json"

# --- ctx приёмника (отдельный регион, поля с 0x1000) -----------------------
CTX_RX_HEAD = 0x1000             # u32 монотонный байтовый указатель записи
CTX_RX_TAIL = 0x1004             # u32 монотонный байтовый указатель чтения
CTX_RX_LOST = 0x1008             # u32 кадров потеряно из-за переполнения
CTX_RX_FRAMES = 0x100C           # u32 всего записано кадров
CTX_RX_CONN = 0x1010             # u64 Connection* с последнего вызова
CTX_RX_ARMED = 0x1018            # u32 1 = хук пишет в кольцо
CTX_RX_RING = 0x1200             # кольцевой буфер: [u32 seq][u16 len][u16 0][payload]
CTX_RX_RING_SIZE = 0x4000        # степень двойки (маска)
CTX_RX_SIZE = CTX_RX_RING + CTX_RX_RING_SIZE
RX_MAX_PAYLOAD = MAX_FRAME - FRAME_HDR  # 0x9fe — длина payload без u16 заголовка

# --- поля Connection ------------------------------------------------------
CONN_VTABLE = 0x00
CONN_WRAPPER = 0x10
WRAPPER_SOCKET = 0x28
CONN_RECV_KEY = 0x48             # 16 байт
CONN_RECV_CTR = 0x50             # u64
CONN_SEND_KEY = 0x58             # 16 байт
CONN_SEND_CTR = 0x60             # u64
CONN_RECV_DECRYPT = 0x32         # u8: 1 = ProcessFrame снимает inner-слой
CONN_RECV_BUF_LEN = 0x34         # u32 сколько байт в буфере потока (фолбэк B)
CONN_RECV_BUF = 0x38             # u64 -> буфер потока [u16 len][inner-шифр]

# --- таймауты транзакции ---------------------------------------------------
ACK_TIMEOUT_S = 5.0
PHASE2_TIMEOUT_S = 1.0
POLL_INTERVAL_S = 0.002


def env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip() not in ("", "0", "false", "False")
