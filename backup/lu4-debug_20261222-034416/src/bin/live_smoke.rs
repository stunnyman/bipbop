//! Консольная проверка живого бэкенда без GUI:
//!   live_smoke status            — состояние служб и драйвера
//!   live_smoke load              — поднять драйверы
//!   live_smoke connect [PID]     — поставить хуки, слушать 3 с, снять
//!   live_smoke doctor [PID]      — резолвер (адреса) без установки хуков
use lu4_debug::{hooks, live, memory, resolve};
use std::time::{Duration, Instant};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("status");
    let pid: Option<u32> = args.get(2).and_then(|s| s.parse().ok());
    match cmd {
        "status" => {
            let s = lu4_debug::live_worker::quick_status();
            println!("elevated={} hb_kvc={:?} intelkit449g={:?}", s.elevated, s.kvc, s.intelkit);
            if matches!(s.intelkit, lu4_debug::live_worker::DriverState::Running) {
                match lu4_debug::drivers::HerzDrv::open() {
                    Ok(mut d) => println!("intelkit open ok, info={:?}", d.info()),
                    Err(e) => println!("intelkit open FAIL: {e}"),
                }
            }
        }
        "load" => match lu4_debug::live_worker::load_report() {
            Ok(r) => println!(
                "ok: kvc_started={} intelkit_started={} dse_used={} slot={:#x}",
                r.kvc_started, r.intelkit_started, r.dse_used, r.slot
            ),
            Err(e) => println!("FAIL: {e}"),
        },
        "doctor" => {
            let pid = pid.or_else(|| memory::find_game_pid().map(|p| p.0));
            let Some(pid) = pid else {
                println!("lu4.bin не запущен");
                return;
            };
            let mut g = match memory::Game::open(pid) {
                Ok(g) => g,
                Err(e) => {
                    println!("open FAIL: {e}");
                    return;
                }
            };
            println!("pid={pid} base={:#x?} module={:?}", g.image_base(), g.module());
            let d = resolve::diagnose(&mut g);
            println!(
                "hook={:#x?} ({:?}) encrypt_fn={:#x?} vtable={:#x?} connection={:#x?} sock_ptr={:#x?} send_fn={:#x?}",
                d.hook, d.hook_err, d.encrypt_fn, d.vtable, d.connection, d.sock_ptr, d.send_fn
            );
            println!("ws2 module={:?}", g.module_base("ws2_32.dll"));
            if let Some((wb, _)) = g.module_base("ws2_32.dll") {
                for sz in [4usize, 0x40, 0x1000] {
                    let r = g.read(wb, sz);
                    let k = g.drv.kread(wb, sz);
                    let r2 = g.read(wb + 0x1000, 0x40);
                    println!("  read ws2 base sz={sz:#x} ok={:?} kread={:?} +1000={:?}", r.as_ref().map(|v| v.len()), k.as_ref().map(|v| v.len()), r2.as_ref().map(|v| v.len()));
                }
                println!("  resolve_export={:?}", g.resolve_export("ws2_32.dll", "send"));
            }
        }
        "selftest" => {
            let mut d = match lu4_debug::drivers::HerzDrv::open() {
                Ok(d) => d,
                Err(e) => {
                    println!("open FAIL: {e}");
                    return;
                }
            };
            let me = std::process::id();
            let buf = vec![0x5Au8; 0x120000];
            let addr = buf.as_ptr() as u64;
            for size in [4usize, 0x1000, 0x10000, 0x40000, 0x80000, 0x100000, 0x100100, 0x100276] {
                let t = Instant::now();
                let r = d.read(me, addr, size);
                println!("self read size={size:#x} ok={} dt={:?}", r.as_ref().map(|v| v.len()).unwrap_or(0), t.elapsed());
            }
            // чтение игры, если запущена
            if let Some((pid, _)) = memory::find_game_pid() {
                if let Ok(mut g) = memory::Game::open(pid) {
                    if let Ok(base) = g.image_base() {
                        for (label, rva) in [(".text", 0x1000u64), (".rdata", 0x640b000), (".data", 0x7fa9000)] {
                            for size in [0x1000usize, 0x100000, 0x100100] {
                                let t = Instant::now();
                                let r = g.read(base + rva, size);
                                println!("game {label} size={size:#x} ok={} dt={:?}", r.as_ref().map(|v| v.len()).unwrap_or(0), t.elapsed());
                            }
                        }
                    }
                }
            }
        }
        "caves" => {
            let pid = pid.or_else(|| memory::find_game_pid().map(|p| p.0));
            let Some(pid) = pid else {
                println!("lu4.bin не запущен");
                return;
            };
            let mut g = match memory::Game::open(pid) {
                Ok(g) => g,
                Err(e) => {
                    println!("open FAIL: {e}");
                    return;
                }
            };
            let base = g.image_base().unwrap_or(0);
            match resolve::sections(&mut g) {
                Ok(secs) => {
                    for (rva, vsize, chars) in secs {
                        println!("sec rva={rva:#x} vsize={vsize:#x} chars={chars:#x} x={} w={}", chars & 0x2000_0000 != 0, chars & 0x8000_0000 != 0);
                    }
                }
                Err(e) => println!("sections FAIL: {e}"),
            }
            for (need, exec) in [(0x277usize, true), (0x5240, false)] {
                let r = hooks::debug_candidates(&mut g, need, exec);
                println!("need={need:#x} exec={exec} candidates={} base={base:#x}", r.len());
                for (addr, _) in r.iter().take(10) {
                    let info = g.region_info(*addr);
                    let head = g.read_robust(*addr, 16).map(|d| d.iter().map(|b| format!("{b:02x}")).collect::<String>());
                    println!("  {addr:#x} info={info:?} head={head:?}");
                }
            }
        }
        "connect" => {
            let pid = pid.or_else(|| memory::find_game_pid().map(|p| p.0));
            let Some(pid) = pid else {
                println!("lu4.bin не запущен");
                return;
            };
            let mut g = match memory::Game::open(pid) {
                Ok(g) => g,
                Err(e) => {
                    println!("open FAIL: {e}");
                    return;
                }
            };
            let send = match hooks::install_send(&mut g, false) {
                Ok(s) => s,
                Err(e) => {
                    println!("install_send FAIL: {e}");
                    return;
                }
            };
            println!("send: hook={:#x} cave={:#x} ctx={:#x}", send.hook, send.cave, send.ctx);
            let recv = match hooks::install_recv(&mut g, false) {
                Ok(s) => s,
                Err(e) => {
                    let _ = hooks::uninstall_send(&mut g, &send);
                    println!("install_recv FAIL: {e}");
                    return;
                }
            };
            println!("recv: hook={:#x} cave={:#x} ctx={:#x}", recv.hook, recv.cave, recv.ctx);
            {
                use lu4_debug::config::*;
                let r = |g: &mut memory::Game, a: u64, n: usize| g.read(a, n).map(|d| d.iter().map(|b| format!("{b:02x}")).collect::<String>());
                println!("send cave head={:?}", r(&mut g, send.cave, 24));
                println!("recv cave head={:?}", r(&mut g, recv.cave, 24));
                println!("send hook head={:?}", r(&mut g, send.hook, 16));
                println!("recv hook head={:?}", r(&mut g, recv.hook, 16));
                println!("send ctx frame={:?}", r(&mut g, send.ctx + CTX_FRAME as u64, 16));
                let p = |g: &mut memory::Game, a: u64| g.region_info(a);
                println!("send cave region={:?}", p(&mut g, send.cave));
                println!("recv cave region={:?}", p(&mut g, recv.cave));
                println!("send ctx region={:?}", p(&mut g, send.ctx));
            }
            for (name, off) in [("TYPEFLAG", lu4_debug::config::CTX_TYPEFLAG), ("SEND_FN", lu4_debug::config::CTX_SEND_FN), ("ARMED", lu4_debug::config::CTX_ARMED)] {
                let v = if off == lu4_debug::config::CTX_SEND_FN { g.u64(send.ctx + off as u64).map(|x| format!("{x:#x}")) } else { g.u32(send.ctx + off as u64).map(|x| format!("{x:#x}")) };
                println!("send ctx {name} = {v:?}");
            }
            let head = g.read(send.ctx, 0x100).map(|d| d.iter().take(16).map(|b| format!("{b:02x}")).collect::<String>());
            println!("send ctx head = {head:?}");
            let t0 = Instant::now();
            let mut total = 0usize;
            while t0.elapsed() < Duration::from_secs(3) {
                match live::drain(&mut g, recv.ctx) {
                    Ok(frames) => {
                        if !frames.is_empty() {
                            let conn = live::rx_conn(&mut g, recv.ctx);
                            let key = conn.and_then(|c| live::recv_key8(&mut g, c));
                            for f in frames {
                                let plain = match key {
                                    Some(k) => live::decrypt_with_key8(&f.data, &k, f.ctr),
                                    None => f.data.clone(),
                                };
                                println!(
                                    "#{} ctr={:#x} len={} op={:02x} plain={}",
                                    f.seq, f.ctr, f.data.len(),
                                    plain.first().copied().unwrap_or(0),
                                    plain.iter().take(48).map(|b| format!("{b:02x}")).collect::<String>()
                                );
                                total += 1;
                            }
                        }
                    }
                    Err(e) => {
                        println!("drain FAIL: {e}");
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            println!("frames={total} conn={:#x?}", live::rx_conn(&mut g, recv.ctx));
            if let Some(conn) = live::rx_conn(&mut g, recv.ctx) {
                println!(
                    "conn+0x10 wrapper={:?} sock_ptr={:?} sock={:?}",
                    g.u64(conn + lu4_debug::config::CONN_WRAPPER as u64),
                    resolve::find_socket_ptr(&mut g, conn),
                    resolve::find_socket_ptr(&mut g, conn)
                        .ok()
                        .and_then(|p| g.u64(p).ok()),
                );
            }
            if let Err(e) = hooks::uninstall_recv(&mut g, &recv) {
                println!("uninstall_recv FAIL: {e}");
            }
            if let Err(e) = hooks::uninstall_send(&mut g, &send) {
                println!("uninstall_send FAIL: {e}");
            }
            println!("хуки сняты");
        }
        _ => println!("usage: live_smoke status|load|doctor|connect [PID]"),
    }
}
