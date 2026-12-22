#![windows_subsystem = "windows"]
use eframe::egui::{self, Color32, RichText};
mod dialog;
mod hex_view;
mod note_editor;
use lu4_debug::annotations::{FilterPreset, Settings};
use lu4_debug::backend::{Direction, Filter, Format, Packet, Session, View};
use lu4_debug::live_worker::{Command, DriverState, Event, LiveHandle, LiveStatus};
use lu4_debug::session_log::SessionLog;
use lu4_debug::world::World;
use std::{
    collections::BTreeSet,
    io,
    path::PathBuf,
    sync::Arc,
    thread::JoinHandle,
    time::{Duration, Instant},
};

enum Job {
    Load(PathBuf, JoinHandle<io::Result<Session>>),
    Save(PathBuf, JoinHandle<io::Result<usize>>),
}

enum FileAction {
    Open,
    SaveAll,
    SaveFiltered,
}

#[derive(Clone, Copy)]
enum MenuAction {
    Hide,
    Only,
    OnlyDirection,
    ShowAll,
}

struct App {
    log: SessionLog,
    settings: Settings,
    editor: Option<note_editor::Editor>,
    show_log: bool,
    follow_log: bool,
    job: Option<Job>,
    session: Arc<Session>,
    view: View,
    mode: Format,
    selected: Option<usize>,
    reference: Option<usize>,
    playing: bool,
    last_step: Instant,
    speed: usize,
    path: String,
    filter: String,
    excluded: [BTreeSet<u8>; 2],
    only: [BTreeSet<u8>; 2],
    dirs: [bool; 2],
    follow: bool,
    copied: Option<std::time::Instant>,
    status: String,
    error: bool,
    // --- живой режим ---
    live: LiveHandle,
    live_status: LiveStatus,
    live_connected: bool,
    live_pid: String,
    live_processes: Vec<(u32, String)>,
    live_paused: bool,
    live_info: String,
    chat_text: String,
    skill_id: u32,
    target_id: u32,
    target_xyz: [i32; 3],
    raw_hex: String,
    client_path: String,
    // --- радар ---
    world: World,
    show_radar: bool,
    show_self_stats: bool,
    radar_radius: f32,
    started: Instant,
}

const BG: Color32 = Color32::from_rgb(14, 19, 30);
const PANEL: Color32 = Color32::from_rgb(23, 31, 46);
const BORDER: Color32 = Color32::from_rgb(44, 56, 77);
const MUTED: Color32 = Color32::from_rgb(156, 174, 199);
const MINT: Color32 = Color32::from_rgb(87, 224, 193);
const BLUE: Color32 = Color32::from_rgb(129, 175, 255);

fn light(ui: &mut egui::Ui, color: Color32, hint: &str) {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(12.0, 16.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 5.0, color);
    response.on_hover_text(hint);
}

fn card() -> egui::Frame {
    egui::Frame::none()
        .fill(PANEL)
        .stroke((1.0, BORDER))
        .rounding(10.0)
        .inner_margin(14.0)
}

fn records(ui: &mut egui::Ui, i: usize, app: &App) -> (Option<usize>, Option<(usize, MenuAction)>) {
    let (tag, title, accent) = [("S2C", "От сервера", MINT), ("C2S", "К серверу", BLUE)][i];
    let filtered = &app.view.rows[i];
    let mut clicked = None;
    let mut menu_action = None;
    card().show(ui, |ui| {
        ui.set_min_size(ui.available_size());
        ui.horizontal(|ui| {
            ui.label(RichText::new(tag).monospace().strong().color(accent));
            ui.label(RichText::new(title).size(17.0).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.colored_label(
                    MUTED,
                    format!("{} / {}", filtered.len(), app.view.counts[i]),
                )
                .on_hover_text("После фильтра / воспроизведено");
            });
        });
        ui.separator();
        if filtered.is_empty() {
            ui.vertical_centered(|ui| {
                ui.add_space(ui.available_height() * 0.35);
                ui.colored_label(
                    MUTED,
                    if app.view.counts[i] == 0 {
                        "Нет записей"
                    } else {
                        "Совпадений нет"
                    },
                );
            });
            return;
        }
        ui.horizontal(|ui| {
            ui.add_sized(
                [60.0, 16.0],
                egui::Label::new(RichText::new("№").small().color(MUTED)),
            );
            ui.add_sized(
                [48.0, 16.0],
                egui::Label::new(RichText::new("Код").small().color(MUTED)),
            );
            ui.colored_label(MUTED, "Содержимое");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.colored_label(MUTED, "Байт");
            });
        });
        ui.spacing_mut().item_spacing.y = 2.0;
        egui::ScrollArea::vertical()
            .id_salt(i)
            .stick_to_bottom(app.follow)
            .show_rows(ui, 30.0, filtered.len(), |ui, range| {
                for &n in &filtered[range] {
                    let p = &app.session.packets[n];
                    let (rect, row) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 30.0),
                        egui::Sense::click(),
                    );
                    let painter = ui.painter();
                    if app.selected == Some(n) || row.hovered() {
                        painter.rect_filled(
                            rect,
                            4.0,
                            if app.selected == Some(n) {
                                accent.gamma_multiply(0.17)
                            } else {
                                BORDER
                            },
                        );
                    }
                    let font = egui::FontId::monospace(14.0);
                    let left = rect.left_center();
                    painter.text(
                        left + egui::vec2(4.0, 0.0),
                        egui::Align2::LEFT_CENTER,
                        n + 1,
                        font.clone(),
                        MUTED,
                    );
                    painter.text(
                        left + egui::vec2(76.0, 0.0),
                        egui::Align2::LEFT_CENTER,
                        format!("0x{:02X}", p.bytes[0]),
                        font.clone(),
                        accent,
                    );
                    painter.text(
                        rect.right_center() - egui::vec2(4.0, 0.0),
                        egui::Align2::RIGHT_CENTER,
                        p.bytes.len(),
                        font.clone(),
                        MUTED,
                    );
                    let content = egui::Rect::from_min_max(
                        rect.min + egui::vec2(132.0, 0.0),
                        rect.max - egui::vec2(46.0, 0.0),
                    );
                    let note = app.note(p);
                    let text = p.display(app.mode);
                    let mut parts = egui::text::LayoutJob::default();
                    let default = Color32::from_rgb(225, 235, 248);
                    let entry_color = note
                        .and_then(|n| n.color)
                        .map(hex_view::color)
                        .unwrap_or(default);
                    let mut segment = |s: &str, color| {
                        let mut short: String = s.chars().take(160).collect();
                        if short.len() < s.len() {
                            short.push('…');
                        }
                        parts.append(
                            &short,
                            0.0,
                            egui::TextFormat {
                                font_id: font.clone(),
                                color,
                                ..Default::default()
                            },
                        );
                    };
                    if let Some(note) = note {
                        if let Some(title) =
                            note.text.lines().next().filter(|s| !s.trim().is_empty())
                        {
                            segment(title, entry_color);
                            segment(" · ", MUTED);
                        }
                    }
                    match note.filter(|note| app.mode == Format::Text && !note.fields.is_empty()) {
                        Some(note) => {
                            for (i, field) in note.fields.iter().enumerate() {
                                if i > 0 {
                                    segment(" · ", MUTED);
                                }
                                if !field.label.is_empty() {
                                    segment(&format!("{}: ", field.label), entry_color);
                                }
                                segment(&field.value(&p.bytes), hex_view::color(field.color));
                            }
                        }
                        None => segment(&text, entry_color),
                    }
                    parts.wrap.max_rows = 1;
                    let galley = ui.fonts(|fonts| fonts.layout_job(parts));
                    painter
                        .with_clip_rect(content.intersect(ui.clip_rect()))
                        .galley(
                            content.left_center() - egui::vec2(0.0, galley.size().y / 2.0),
                            galley,
                            default,
                        );
                    if row.clicked() {
                        clicked = Some(n);
                    }
                    row.context_menu(|ui| {
                        ui.label(format!(
                            "{} 0x{:02X} · {} байт",
                            tag,
                            p.bytes[0],
                            p.bytes.len()
                        ));
                        ui.separator();
                        if ui.button("Скрыть только этот опкод").clicked() {
                            menu_action = Some((n, MenuAction::Hide));
                            ui.close_menu();
                        }
                        if ui.button("Оставить только этот опкод").clicked() {
                            menu_action = Some((n, MenuAction::Only));
                            ui.close_menu();
                        }
                        if ui.button("Показать только это направление").clicked() {
                            menu_action = Some((n, MenuAction::OnlyDirection));
                            ui.close_menu();
                        }
                        if ui.button("Показать все").clicked() {
                            menu_action = Some((n, MenuAction::ShowAll));
                            ui.close_menu();
                        }
                    });
                }
            });
    });
    (clicked, menu_action)
}

impl App {
    fn live_poll(&mut self, ctx: &egui::Context) {
        let mut added = 0usize;
        while let Ok(ev) = self.live.rx.try_recv() {
            match ev {
                Event::Status(s) => self.live_status = s,
                Event::Log(err, msg) => self.report(err, msg),
                Event::Connected { pid, base, hook, encrypt_fn, conn, sock_ptr } => {
                    self.live_connected = true;
                    self.world = World::new();
                    self.live_info = format!(
                        "PID {pid} · база {base:#x} · хук {hook:#x} · encryptFn {} · conn {} · sock {}",
                        encrypt_fn.map(|v| format!("{v:#x}")).unwrap_or_else(|| "—".into()),
                        conn.map(|v| format!("{v:#x}")).unwrap_or_else(|| "—".into()),
                        sock_ptr.map(|v| format!("{v:#x}")).unwrap_or_else(|| "—".into()),
                    );
                    self.report(false, format!("Подключено: {self_live}", self_live = self.live_info));
                }
                Event::Records(records) => {
                    let mut session = (*self.session).clone();
                    let now_ms = self.started.elapsed().as_millis() as u64;
                    for (is_server, bytes) in records {
                        if bytes.is_empty() {
                            continue;
                        }
                        if is_server {
                            self.world.apply_s2c(&bytes, now_ms);
                        }
                        let direction = if is_server { Direction::Server } else { Direction::Client };
                        let text = match direction {
                            Direction::Server => lu4_debug::parsers::s2c(&bytes),
                            Direction::Client => lu4_debug::actions::c2s(&bytes),
                        };
                        session.opcodes[direction.index()].insert(bytes[0]);
                        session.packets.push(Packet { direction, bytes, text });
                        added += 1;
                    }
                    if added > 0 {
                        self.session = Arc::new(session);
                        // живая лента всегда видна целиком
                        self.view.update(&self.session, self.session.packets.len(), self.active_filter());
                    }
                }
                Event::Sent(res) => {
                    self.report(
                        !res.ok,
                        format!(
                            "Отправлено: ok={} ret={} went={} dt={:.1}мс ack={} phase={} err={}",
                            res.ok, res.send_ret, res.went, res.dt_ms, res.ack, res.phase, res.err
                        ),
                    );
                }
                Event::Error(e) => self.report(true, e),
            }
        }
        if added > 0 {
            ctx.request_repaint();
        }
    }

    fn live_controls(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            let drv_color = |s: &DriverState| match s {
                DriverState::Running => MINT,
                DriverState::Stopped => Color32::from_rgb(255, 177, 75),
                _ => Color32::LIGHT_RED,
            };
            let drv_text = |s: &DriverState| match s {
                DriverState::Running => "Running",
                DriverState::Stopped => "Stopped",
                DriverState::NotFound(_) => "нет",
                DriverState::NotChecked => "?",
            };
            ui.colored_label(drv_color(&self.live_status.kvc), format!("hb_kvc: {}", drv_text(&self.live_status.kvc)));
            ui.colored_label(drv_color(&self.live_status.intelkit), format!("intelkit449g: {}", drv_text(&self.live_status.intelkit)));
            let (color, label) = match &self.live_status.logitech {
                Ok(4) => (MINT, "служба работает"),
                Ok(_) => (Color32::from_rgb(255, 177, 75), "служба установлена"),
                Err(_) => (Color32::LIGHT_RED, "статус неизвестен"),
            };
            let response = ui.colored_label(color, format!("Logitech: {label}"));
            if let Err(error) = &self.live_status.logitech {
                response.on_hover_text(format!("Не удалось проверить службу logi_joy_bus_enum: {error}"));
            }
            if !self.live_status.elevated {
                ui.colored_label(Color32::from_rgb(255, 177, 75), "не админ");
            }
            if ui.button("Проверить").on_hover_text("Обновить состояние служб").clicked() {
                let _ = self.live.tx.send(Command::RefreshStatus);
            }
            if ui.button("Поднять драйверы").on_hover_text("hb_kvc -> DSE -> intelkit449g").clicked() {
                let _ = self.live.tx.send(Command::LoadDrivers);
            }
            ui.separator();
            if self.live_processes.is_empty() {
                self.live_processes = lu4_debug::memory::list_processes()
                    .into_iter()
                    .filter(|(_, exe)| { let e = exe.to_lowercase(); e == "lu4.bin" || e == "lu4-win64-shipping.exe" })
                    .collect();
            }
            if ui.button("Найти lu4").on_hover_text("Обновить список процессов lu4").clicked() {
                self.live_processes = lu4_debug::memory::list_processes()
                    .into_iter()
                    .filter(|(_, exe)| { let e = exe.to_lowercase(); e == "lu4.bin" || e == "lu4-win64-shipping.exe" })
                    .collect();
                if let Some((pid, exe)) = self.live_processes.first() {
                    self.live_pid = format!("{pid} ({exe})");
                }
            }
            ui.add(
                egui::TextEdit::singleline(&mut self.live_pid)
                    .hint_text("PID (или выберите процесс)")
                    .desired_width(150.0),
            );
            egui::ComboBox::from_id_salt("live_proc")
                .width(180.0)
                .selected_text("Процесс…")
                .show_ui(ui, |ui| {
                    for (pid, exe) in &self.live_processes {
                        if ui.selectable_label(false, format!("{pid} · {exe}")).clicked() {
                            self.live_pid = format!("{pid} ({exe})");
                        }
                    }
                });
            if !self.live_connected {
                if ui.button("Подключиться").clicked() {
                    let pid: u32 = self
                        .live_pid
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .parse()
                        .unwrap_or(0);
                    if pid == 0 {
                        self.report(true, "Укажите PID процесса lu4.bin");
                    } else {
                        let _ = self.live.tx.send(Command::Connect(pid));
                    }
                }
                if ui
                    .button("Запустить клиент")
                    .on_hover_text("Запустить игру и автоматически подключиться")
                    .clicked()
                {
                    let _ = self.live.tx.send(Command::LaunchClient(self.client_path.clone()));
                }
            } else if ui.button("Отключиться").on_hover_text("Снять хуки и освободить драйвер").clicked() {
                let _ = self.live.tx.send(Command::Disconnect);
                self.live_connected = false;
                self.world = World::new();
                self.live_info.clear();
                self.report(false, "Отключение…");
            }
            if self.live_connected {
                let label = if self.live_paused { "Продолжить приём" } else { "Пауза приёма" };
                if ui.button(label).clicked() {
                    self.live_paused = !self.live_paused;
                    let _ = self.live.tx.send(Command::Pause(self.live_paused));
                }
                if ui.button("Очистить").clicked() {
                    self.reset();
                    self.report(false, "Лента очищена");
                }
            }
        });
        if self.live_connected {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.chat_text)
                        .hint_text("Чат (до 7 символов)")
                        .desired_width(220.0),
                );
                if ui.button("Отправить чат").clicked() {
                    if !self.chat_text.is_empty() {
                        let _ = self.live.tx.send(Command::Chat(self.chat_text.clone()));
                    }
                }
                if ui
                    .button("Серия 4×3с")
                    .on_hover_text("4 сообщения: of / li / ne / ne, каждые 3 секунды")
                    .clicked()
                {
                    let msgs = vec!["of".into(), "li".into(), "ne".into(), "ne".into()];
                    let _ = self.live.tx.send(Command::ChatBurst(msgs));
                }
                ui.separator();
                ui.label("Скилл");
                ui.add(egui::DragValue::new(&mut self.skill_id).range(0..=u32::MAX));
                if ui.button("Применить").clicked() {
                    let _ = self.live.tx.send(Command::Skill(self.skill_id));
                }
                ui.separator();
                ui.label("Цель ID");
                ui.add(egui::DragValue::new(&mut self.target_id).range(0..=u32::MAX));
                for (i, label) in ["X", "Y", "Z"].iter().enumerate() {
                    ui.label(*label);
                    ui.add(egui::DragValue::new(&mut self.target_xyz[i]));
                }
                if ui.button("Выбрать цель").clicked() {
                    let [x, y, z] = self.target_xyz;
                    let _ = self.live.tx.send(Command::Target { target_id: self.target_id, x, y, z });
                }
                if ui.button("Атаковать цель").clicked() {
                    let [x, y, z] = self.target_xyz;
                    let _ = self.live.tx.send(Command::Attack { target_id: self.target_id, x, y, z });
                }
                if ui.button("Каст по цели").clicked() {
                    let [x, y, z] = self.target_xyz;
                    let _ = self.live.tx.send(Command::CastAt {
                        skill_id: self.skill_id,
                        target_id: self.target_id,
                        x, y, z,
                    });
                }
                ui.separator();
                ui.add(
                    egui::TextEdit::singleline(&mut self.raw_hex)
                        .hint_text("hex payload без длины")
                        .desired_width(220.0),
                );
                if ui.button("Отправить hex").clicked() {
                    let clean: String = self.raw_hex.chars().filter(|c| c.is_ascii_hexdigit()).collect();
                    if clean.len() >= 2 && clean.len() % 2 == 0 {
                        let bytes: Vec<u8> = (0..clean.len())
                            .step_by(2)
                            .filter_map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok())
                            .collect();
                        let _ = self.live.tx.send(Command::Raw(bytes));
                    } else {
                        self.report(true, "Некорректный hex");
                    }
                }
            });
            ui.colored_label(MUTED, &self.live_info);
        }
    }


    fn note(&self, packet: &Packet) -> Option<&lu4_debug::annotations::Note> {
        self.settings.notes[packet.direction.index()].get(&packet.bytes[0])
    }

    fn save_settings(&mut self, next: Settings, message: &str) -> bool {
        match next.save(&Settings::path()) {
            Ok(()) => {
                self.settings = next;
                self.report(false, message);
                true
            }
            Err(e) => {
                self.report(true, format!("Ошибка сохранения настроек: {e}"));
                false
            }
        }
    }

    fn self_stats(&mut self, ctx: &egui::Context) {
        if !self.show_self_stats {
            return;
        }

        let world = &self.world;
        let display = |value: Option<u32>| value.map_or_else(|| "—".into(), |v| v.to_string());
        egui::Window::new("Персонаж")
            .open(&mut self.show_self_stats)
            .resizable(false)
            .default_width(170.0)
            .default_pos([355.0, 140.0])
            .show(ctx, |ui| {
                ui.label(format!("ID: {}", display(Some(world.self_id).filter(|id| *id != 0))));
                for (label, current, max) in [
                    ("HP", world.self_hp, world.self_max_hp),
                    ("MP", world.self_mp, world.self_max_mp),
                    ("CP", world.self_cp, world.self_max_cp),
                ] {
                    ui.label(format!("{label}: {} / {}", display(current), display(max)));
                }
                match world.self_pos {
                    Some((x, y, z)) => ui.label(format!("x: {x}, y: {y}, z: {z}")),
                    None => ui.label("нет позиции"),
                };
            });
    }

    fn radar(&mut self, ctx: &egui::Context) {
        if !self.show_radar {
            return;
        }
        let mut open = self.show_radar;
        egui::Window::new("Радар")
            .open(&mut open)
            .collapsible(true)
            .resizable(false)
            .default_width(300.0)
            .default_pos([40.0, 140.0])
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Радиус");
                    ui.add(
                        egui::DragValue::new(&mut self.radar_radius)
                            .range(200.0..=10000.0)
                            .speed(50.0)
                            .suffix(" ед."),
                    );
                });
                let radius = self.radar_radius.max(1.0);
                ui.colored_label(
                    MUTED,
                    format!(
                        "Сущностей: {} · цель: {}",
                        self.world.entities.len(),
                        if self.world.target_id == 0 {
                            "—".to_string()
                        } else {
                            format!("#{}", self.world.target_id)
                        }
                    ),
                );
                ui.separator();

                let size = egui::vec2(280.0, 280.0);
                let (response, painter) = ui.allocate_painter(size, egui::Sense::hover());
                let rect = response.rect;
                let painter = painter.with_clip_rect(rect);
                let center = rect.center();
                let half = (rect.width().min(rect.height()) * 0.5 - 6.0).max(10.0);
                let scale = half / radius;

                painter.rect_filled(rect, 6.0, Color32::from_rgb(9, 13, 22));
                painter.rect_stroke(rect, 6.0, (1.0, BORDER));
                for k in 1..=3 {
                    let r = half * k as f32 / 3.0;
                    painter.circle_stroke(
                        center,
                        r,
                        (1.0, Color32::from_rgba_unmultiplied(60, 78, 105, 90)),
                    );
                }
                painter.line_segment(
                    [
                        center - egui::vec2(half, 0.0),
                        center + egui::vec2(half, 0.0),
                    ],
                    (1.0, Color32::from_rgba_unmultiplied(60, 78, 105, 70)),
                );
                painter.line_segment(
                    [
                        center - egui::vec2(0.0, half),
                        center + egui::vec2(0.0, half),
                    ],
                    (1.0, Color32::from_rgba_unmultiplied(60, 78, 105, 70)),
                );

                let Some((sx, sy, _sz)) = self.world.self_pos else {
                    painter.text(
                        center,
                        egui::Align2::CENTER_CENTER,
                        "нет позиции",
                        egui::FontId::proportional(14.0),
                        MUTED,
                    );
                    return;
                };

                let self_id = self.world.self_id;
                let target_id = self.world.target_id;
                let entities = self.world.nearby(radius);
                let mut points: Vec<(egui::Pos2, &lu4_debug::world::Entity, f32)> =
                    Vec::with_capacity(entities.len());
                for e in entities {
                    if e.object_id == self_id || (self_id == 0 && e.object_id == 0) {
                        continue;
                    }
                    let dx = (e.x - sx) as f32 * scale;
                    let dy = (e.y - sy) as f32 * scale;
                    let pos = center + egui::vec2(dx, -dy);
                    if !rect.contains(pos) {
                        continue;
                    }
                    points.push((pos, e, (dx * dx + dy * dy).sqrt()));
                }

                // свой персонаж в центре
                painter.circle_filled(center, 5.0, MINT);
                painter.circle_stroke(center, 7.0, (1.5, MINT.gamma_multiply(0.6)));
                painter.text(
                    center + egui::vec2(9.0, 0.0),
                    egui::Align2::LEFT_CENTER,
                    format!("вы ({sx},{sy})"),
                    egui::FontId::monospace(9.0),
                    MINT,
                );

                let font = egui::FontId::monospace(9.0);
                for (pos, e, _dist) in &points {
                    let is_target = target_id != 0 && e.object_id == target_id;
                    let color = if is_target {
                        Color32::from_rgb(255, 120, 80)
                    } else if e.attackable {
                        Color32::LIGHT_RED
                    } else {
                        BLUE
                    };
                    let r = if is_target { 5.0 } else { 3.5 };
                    painter.circle_filled(*pos, r, color);
                    if is_target {
                        painter.circle_stroke(*pos, r + 3.0, (1.5, color));
                    }
                    if let (Some(hp), Some(max_hp)) = (e.hp, e.max_hp) {
                        if max_hp > 0 {
                            let frac = (hp as f32 / max_hp as f32).clamp(0.0, 1.0);
                            let bar = egui::Rect::from_min_size(
                                *pos + egui::vec2(-8.0, -10.0),
                                egui::vec2(16.0, 3.0),
                            );
                            painter.rect_filled(bar, 1.0, Color32::from_rgb(40, 50, 66));
                            let fill = egui::Rect::from_min_size(
                                bar.min,
                                egui::vec2(16.0 * frac, 3.0),
                            );
                            painter.rect_filled(fill, 1.0, if frac > 0.5 { MINT } else { Color32::from_rgb(255, 177, 75) });
                        }
                    }
                    if is_target || e.attackable {
                        painter.text(
                            *pos + egui::vec2(6.0, -4.0),
                            egui::Align2::LEFT_BOTTOM,
                            format!("{} t{}", e.object_id, e.template_id),
                            font.clone(),
                            color,
                        );
                    }
                }

                // подсказка при наведении на ближайшую точку
                let hovered = response.hover_pos().and_then(|p| {
                    points
                        .iter()
                        .filter(|(pos, _, _)| pos.distance(p) <= 9.0)
                        .min_by(|a, b| a.0.distance(p).total_cmp(&b.0.distance(p)))
                });
                if let Some((pos, e, _)) = hovered {
                    let dist = (((e.x - sx) as f32).powi(2) + ((e.y - sy) as f32).powi(2)).sqrt();
                    let hp = match (e.hp, e.max_hp) {
                        (Some(h), Some(m)) => format!("{h}/{m}"),
                        (Some(h), None) => h.to_string(),
                        _ => "—".to_string(),
                    };
                    let text = format!(
                        "object_id: {}\ntemplate_id: {}\nHP: {}\nдистанция: {:.0}\nпозиция: ({}, {}, {})\nattackable: {}{}",
                        e.object_id,
                        e.template_id,
                        hp,
                        dist,
                        e.x,
                        e.y,
                        e.z,
                        e.attackable,
                        if e.object_id == target_id { "\nЦЕЛЬ" } else { "" },
                    );
                    let _ = pos;
                    response.clone().on_hover_ui_at_pointer(|ui| {
                        ui.label(RichText::new(text).monospace().size(12.0));
                    });
                }

                if let Some((_, t, _)) = points.iter().find(|(_, e, _)| e.object_id == target_id) {
                    ui.separator();
                    let hp = match (t.hp, t.max_hp) {
                        (Some(h), Some(m)) => format!("{h}/{m}"),
                        (Some(h), None) => h.to_string(),
                        _ => "—".to_string(),
                    };
                    ui.colored_label(
                        Color32::from_rgb(255, 120, 80),
                        format!(
                            "Цель #{} · template {} · HP {} · ({},{},{})",
                            t.object_id, t.template_id, hp, t.x, t.y, t.z
                        ),
                    );
                }
            });
        self.show_radar = open;
    }

    fn show_editor(&mut self, ctx: &egui::Context) {
        let Some(mut editor) = self.editor.take() else {
            return;
        };
        let Some(action) = editor.show(ctx) else {
            self.editor = Some(editor);
            return;
        };
        if matches!(action, note_editor::Action::Cancel) {
            return;
        }
        let mut next = self.settings.clone();
        let notes = &mut next.notes[editor.direction.index()];
        if matches!(action, note_editor::Action::Delete) {
            notes.remove(&editor.code);
        } else {
            notes.insert(editor.code, editor.note.clone());
        }
        if !self.save_settings(next, "Аннотации сохранены") {
            self.editor = Some(editor);
        }
    }
    fn report(&mut self, error: bool, message: impl Into<String>) {
        self.status = message.into();
        self.error = error;
        self.show_log |= error;
        self.log.record(error, &self.status);
    }

    fn open(&mut self, path: PathBuf) {
        if self.job.is_some() {
            return;
        }
        self.playing = false;
        self.report(false, format!("Открытие: {}", path.display()));
        let source = path.clone();
        self.job = Some(Job::Load(
            path,
            std::thread::spawn(move || Session::load(&source)),
        ));
    }

    fn apply_menu_action(&mut self, n: usize, action: MenuAction) {
        let Some(packet) = self.session.packets.get(n) else { return };
        let dir = packet.direction.index();
        let op = packet.bytes[0];
        match action {
            MenuAction::Hide => {
                self.excluded[dir].insert(op);
                self.only[dir].remove(&op);
                self.report(false, format!("Скрыт опкод 0x{op:02X} ({})", if dir == 0 { "S2C" } else { "C2S" }));
            }
            MenuAction::Only => {
                self.only[dir].clear();
                self.only[dir].insert(op);
                self.excluded[dir].remove(&op);
                self.report(false, format!("Показан только опкод 0x{op:02X} ({})", if dir == 0 { "S2C" } else { "C2S" }));
            }
            MenuAction::OnlyDirection => {
                let other = 1 - dir;
                self.dirs[other] = false;
                self.dirs[dir] = true;
                self.report(false, format!("Показано только направление {}", if dir == 0 { "S2C" } else { "C2S" }));
            }
            MenuAction::ShowAll => {
                self.excluded = Default::default();
                self.only = Default::default();
                self.dirs = [true, true];
                self.report(false, "Показаны все пакеты");
            }
        }
    }

    fn active_filter(&self) -> Filter {
        Filter::with_only(
            &self.filter,
            self.mode,
            self.excluded.clone(),
            self.only.clone(),
            self.dirs,
        )
    }

    fn choose(&mut self, action: FileAction) {
        let save = !matches!(action, FileAction::Open);
        let path = match dialog::choose(save) {
            Ok(Some(path)) => path,
            Ok(None) => return,
            Err(e) => return self.report(true, e.to_string()),
        };
        if !save {
            return self.open(path);
        }
        let session = self.session.clone();
        let filter = matches!(action, FileAction::SaveFiltered).then(|| self.active_filter());
        let dest = path.clone();
        self.report(false, format!("Сохранение: {}", path.display()));
        self.job = Some(Job::Save(
            path,
            std::thread::spawn(move || session.save(&dest, filter.as_ref())),
        ));
    }

    fn reset(&mut self) {
        self.view = View::default();
        self.selected = None;
        self.reference = None;
        self.editor = None;
        self.playing = false;
        self.session = Arc::default();
        self.world = World::new();
    }

    fn poll(&mut self) {
        let ready = match &self.job {
            Some(Job::Load(_, task)) => task.is_finished(),
            Some(Job::Save(_, task)) => task.is_finished(),
            None => false,
        };
        if !ready {
            return;
        }
        match self.job.take().unwrap() {
            Job::Load(path, task) => match task
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("Сбой чтения")))
            {
                Ok(session) => {
                    if session.packets.is_empty() {
                        if let Some(error) = session.error {
                            return self.report(true, error);
                        }
                    }
                    self.reset();
                    self.path = path.display().to_string();
                    self.session = Arc::new(session);
                    let total = self.session.packets.len();
                    self.playing = total > 0;
                    self.last_step = Instant::now();
                    if let Some(error) = &self.session.error {
                        self.report(true, format!("{error} · Прочитано частично: {total}"));
                    } else {
                        self.report(false, format!("Загружено: {total}"));
                    }
                }
                Err(e) => self.report(true, format!("Ошибка открытия: {e}")),
            },
            Job::Save(path, task) => match task
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("Сбой сохранения")))
            {
                Ok(count) => self.report(false, format!("Сохранено: {count} · {}", path.display())),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    self.report(true, "Файл уже существует. Выберите другое имя.")
                }
                Err(e) => self.report(true, format!("Ошибка сохранения: {e}")),
            },
        }
    }
}
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.poll();
        self.live_poll(ctx);
        if self.job.is_none() {
            if let Some(path) = ctx.input(|i| i.raw.dropped_files.first()?.path.clone()) {
                self.open(path);
            }
        }
        let total = self.session.packets.len();
        let busy = self.job.is_some();
        let mut end = self.view.shown;
        if self.playing {
            let step = if self.speed == 0 {
                total
            } else {
                (self.last_step.elapsed().as_secs_f64() * self.speed as f64) as usize
            };
            if step > 0 || end == 0 {
                end = end.saturating_add(step.max(1)).min(total);
                if self.speed > 0 {
                    self.last_step += Duration::from_secs_f64(step as f64 / self.speed as f64);
                }
                self.playing = end < total;
            }
        }
        egui::TopBottomPanel::bottom("status")
            .frame(
                egui::Frame::none()
                    .fill(PANEL)
                    .inner_margin(egui::Margin::symmetric(20.0, 10.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.colored_label(MUTED, format!("Показано: {end} / {total}"));
                    if self.session.error.is_some() {
                        ui.colored_label(Color32::LIGHT_RED, "Неполная запись");
                    }
                    ui.separator();
                    let copied = self
                        .copied
                        .is_some_and(|t| t.elapsed() < Duration::from_secs(2));
                    let label = if copied {
                        "Скопировано"
                    } else {
                        &self.status
                    };
                    ui.add(
                        egui::Label::new(RichText::new(label).color(if self.error {
                            Color32::LIGHT_RED
                        } else {
                            MINT
                        }))
                        .truncate(),
                    )
                    .on_hover_text(&self.status);
                });
            });
        if self.show_log || self.log.failed {
            egui::TopBottomPanel::bottom("log")
                .resizable(true)
                .default_height(146.0)
                .height_range(75.0..=ctx.available_rect().height() * 0.38)
                .frame(
                    egui::Frame::none()
                        .fill(PANEL)
                        .inner_margin(egui::Margin::symmetric(20.0, 8.0)),
                )
                .show(ctx, |ui| {
                    let mut resume = false;
                    ui.horizontal(|ui| {
                        ui.strong("Журнал событий");
                        resume = ui.checkbox(&mut self.follow_log, "Автопрокрутка").changed()
                            && self.follow_log;
                        if ui
                            .add_enabled(
                                !self.log.failed,
                                egui::Button::new("Копировать путь").small(),
                            )
                            .clicked()
                        {
                            ctx.copy_text(self.log.location.clone());
                        }
                        if self.log.failed {
                            ui.colored_label(Color32::LIGHT_RED, "Запись недоступна");
                        }
                        ui.add(
                            egui::Label::new(
                                RichText::new(&self.log.location).small().color(MUTED),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&self.log.location);
                    });
                    egui::ScrollArea::vertical()
                        .id_salt("events")
                        .stick_to_bottom(self.follow_log)
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 3.0;
                            for (error, text) in &self.log.lines {
                                ui.label(
                                    RichText::new(text).monospace().size(13.0).color(if *error {
                                        Color32::LIGHT_RED
                                    } else {
                                        MUTED
                                    }),
                                );
                            }
                            if resume {
                                ui.scroll_to_cursor(Some(egui::Align::BOTTOM));
                            }
                        });
                });
        }
        if let Some(n) = self.selected {
            let packet = &self.session.packets[n];
            let note = self.settings.notes[packet.direction.index()].get(&packet.bytes[0]);
            let reference = self.reference.filter(|&a| a != n);
            egui::TopBottomPanel::bottom("details")
                .resizable(true)
                .default_height(205.0)
                .height_range(120.0..=(ctx.available_rect().height() * 0.46).max(120.0))
                .frame(
                    egui::Frame::none()
                        .fill(BG)
                        .inner_margin(egui::Margin::symmetric(20.0, 10.0)),
                )
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.colored_label(
                            if packet.direction == Direction::Server {
                                MINT
                            } else {
                                BLUE
                            },
                            format!(
                                "0x{:02X}   {}   № {}",
                                packet.bytes[0],
                                packet.direction.tag(),
                                n + 1
                            ),
                        );
                        ui.colored_label(
                            MUTED,
                            format!("Код: {}  ·  Байт: {}", packet.bytes[0], packet.bytes.len()),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Закрыть").clicked() {
                                self.selected = None;
                            }
                            for (fmt, name) in [
                                (Format::Hex, "HEX"),
                                (Format::Bits, "Биты"),
                                (Format::Text, "Текст"),
                            ] {
                                if ui.small_button(format!("Копировать: {name}")).clicked()
                                {
                                    ctx.copy_text(packet.display(fmt).into_owned());
                                    self.copied = Some(Instant::now());
                                    ctx.request_repaint_after(Duration::from_secs(2));
                                }
                            }
                        });
                    });
                    ui.horizontal_wrapped(|ui| {
                        if ui.small_button("Аннотация / поля").clicked() {
                            self.editor = Some(note_editor::Editor {
                                direction: packet.direction,
                                code: packet.bytes[0],
                                note: note.cloned().unwrap_or_default(),
                            });
                        }
                        if ui
                            .add_enabled(
                                self.reference != Some(n),
                                egui::Button::new("Закрепить как A").small(),
                            )
                            .clicked()
                        {
                            self.reference = Some(n);
                        }
                        if let Some(a) = self.reference {
                            let base = &self.session.packets[a];
                            ui.colored_label(
                                MUTED,
                                format!(
                                    "A: {} № {} · 0x{:02X}",
                                    base.direction.tag(),
                                    a + 1,
                                    base.bytes[0]
                                ),
                            );
                            if ui.small_button("Снять A").clicked() {
                                self.reference = None;
                            }
                            if reference.is_some() {
                                ui.label(format!("B: {} № {}", packet.direction.tag(), n + 1));
                                hex_view::legend(ui);
                            } else {
                                ui.colored_label(MUTED, "Выберите второй пакет");
                            }
                        }
                    });
                    egui::ScrollArea::both()
                        .id_salt("details_bytes")
                        .show(ui, |ui| {
                            if let Some(note) = note {
                                if !note.text.trim().is_empty() {
                                    ui.add(
                                        egui::Label::new(RichText::new(&note.text).color(
                                            note.color.map(hex_view::color).unwrap_or(MINT),
                                        ))
                                        .wrap(),
                                    );
                                }
                                ui.horizontal_wrapped(|ui| {
                                    for field in &note.fields {
                                        let name = if field.label.is_empty() {
                                            format!("0x{:04X}", field.offset)
                                        } else {
                                            field.label.clone()
                                        };
                                        ui.colored_label(
                                            hex_view::color(field.color),
                                            format!("{name}: {}", field.value(&packet.bytes)),
                                        );
                                    }
                                });
                            }
                            ui.add(
                                egui::Label::new(RichText::new(&packet.text).monospace()).wrap(),
                            );
                            if self.mode == Format::Bits && reference.is_none() {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(packet.display(Format::Bits)).monospace(),
                                    )
                                    .wrap(),
                                );
                            } else {
                                hex_view::table(
                                    ui,
                                    packet,
                                    note,
                                    reference.map(|a| {
                                        let p = &self.session.packets[a];
                                        (
                                            p,
                                            self.settings.notes[p.direction.index()]
                                                .get(&p.bytes[0]),
                                        )
                                    }),
                                );
                            }
                        });
                });
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG).inner_margin(20.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Журнал пакетов").size(22.0).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_enabled(
                            !self.log.failed,
                            egui::Checkbox::new(&mut self.show_log, "Лог"),
                        );
                        ui.checkbox(&mut self.show_radar, "Радар");
                        ui.checkbox(&mut self.show_self_stats, "Статы");
                        ui.colored_label(
                            MUTED,
                            format!(
                                "Драйверы: hb_kvc {} · intelkit449g {}",
                                if matches!(self.live_status.kvc, DriverState::Running) { "Running" } else { "не запущен" },
                                if matches!(self.live_status.intelkit, DriverState::Running) { "Running" } else { "не запущен" },
                            ),
                        );
                        light(
                            ui,
                            if matches!(self.live_status.intelkit, DriverState::Running) { MINT } else { MUTED },
                            "Живой режим: intelkit449g читает/пишет память игры; hb_kvc нужен для загрузки",
                        );
                        ui.separator();
                        let (color, label) = if busy {
                            (Color32::from_rgb(255, 177, 75), "Файл…")
                        } else if self.error {
                            (Color32::LIGHT_RED, "Ошибка")
                        } else if self.playing {
                            (MINT, "Воспроизведение")
                        } else if end < total {
                            (Color32::from_rgb(255, 177, 75), "Пауза")
                        } else if total > 0 {
                            (MINT, "Готово")
                        } else {
                            (MUTED, "Ожидание")
                        };
                        ui.colored_label(color, label);
                        light(ui, color, &self.status);
                    });
                });
                ui.add_space(6.0);
                card().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(RichText::new("Живой режим").strong());
                    ui.add_space(4.0);
                    self.live_controls(ui);
                });
                ui.add_space(6.0);
                card().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let path = ui
                            .add_enabled(
                                !busy,
                                egui::TextEdit::singleline(&mut self.path)
                                    .hint_text("Путь к записи + Enter")
                                    .desired_width(ui.available_width() - 635.0)
                                    .margin(egui::vec2(8.0, 8.0)),
                            )
                            .on_hover_text(
                                "Перетащите файл в окно или введите путь и нажмите Enter",
                            );
                        if path.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            && !self.path.trim().is_empty()
                        {
                            self.open(self.path.trim().into());
                        }
                        let action = if self.playing {
                            "Пауза"
                        } else if end == total {
                            "Повторить"
                        } else {
                            "Продолжить"
                        };
                        if ui
                            .add_enabled(
                                !busy && total > 0,
                                egui::Button::new(RichText::new(action).strong().color(BG))
                                    .fill(MINT)
                                    .min_size(egui::vec2(116.0, 32.0)),
                            )
                            .clicked()
                        {
                            if end == total {
                                end = 0;
                                self.selected = None;
                            }
                            self.playing = !self.playing;
                            self.last_step = Instant::now();
                            self.log.record(
                                false,
                                if self.playing {
                                    "Воспроизведение"
                                } else {
                                    "Пауза"
                                },
                            );
                        }
                        egui::ComboBox::from_id_salt("speed")
                            .width(92.0)
                            .selected_text(if self.speed == 0 {
                                "Сразу".into()
                            } else {
                                format!("{} / с", self.speed)
                            })
                            .show_ui(ui, |ui| {
                                for (rate, name) in
                                    [(1, "1 / с"), (10, "10 / с"), (100, "100 / с"), (0, "Сразу")]
                                {
                                    if ui.selectable_value(&mut self.speed, rate, name).changed() {
                                        self.last_step = Instant::now();
                                    }
                                }
                            });
                        if ui
                            .add_enabled(!busy, egui::Button::new("Загрузить"))
                            .clicked()
                        {
                            self.choose(FileAction::Open);
                        }
                        let save = if self.session.error.is_some() {
                            "Сохранить часть"
                        } else {
                            "Сохранить всё"
                        };
                        if ui
                            .add_enabled(!busy && total > 0, egui::Button::new(save))
                            .on_hover_text("Вся загруженная сессия, независимо от поиска и паузы")
                            .clicked()
                        {
                            self.choose(FileAction::SaveAll);
                        }
                        if ui
                            .add_enabled(
                                !busy && total > 0,
                                egui::Button::new(
                                    RichText::new("Очистить").color(Color32::LIGHT_RED),
                                ),
                            )
                            .clicked()
                        {
                            self.reset();
                            self.path.clear();
                            self.report(false, "Журнал очищен");
                            end = 0;
                            ctx.request_repaint();
                        }
                    });
                });
                ui.horizontal(|ui| {
                    let search = ui.add(
                        egui::TextEdit::singleline(&mut self.filter)
                            .hint_text("Поиск по коду и содержимому · Ctrl+F")
                            .desired_width(ui.available_width() - 530.0)
                            .margin(egui::vec2(10.0, 8.0)),
                    );
                    if ui.input_mut(|i| i.consume_key(egui::Modifiers::CTRL, egui::Key::F)) {
                        search.request_focus();
                    }
                    if ui
                        .add_enabled(!self.filter.is_empty(), egui::Button::new("Сбросить"))
                        .clicked()
                    {
                        self.filter.clear();
                    }
                    for (mode, label) in [
                        (Format::Text, "Текст и числа"),
                        (Format::Hex, "HEX"),
                        (Format::Bits, "Биты"),
                    ] {
                        ui.selectable_value(&mut self.mode, mode, label);
                    }
                    ui.checkbox(&mut self.follow, "Автопрокрутка");
                });
                ui.horizontal(|ui| {
                    for (i, tag) in ["S2C", "C2S"].into_iter().enumerate() {
                        ui.checkbox(
                            &mut self.dirs[i],
                            format!("{tag}"),
                        )
                        .on_hover_text("Показывать это направление");
                        ui.menu_button(
                            format!("{tag} · Скрыто: {}", self.excluded[i].len()),
                            |ui| {
                                ui.label("ПКМ по пакету: скрыть / оставить только");
                                if ui.small_button("Снять исключения").clicked() {
                                    self.excluded[i].clear();
                                }
                                if !self.only[i].is_empty() {
                                    ui.horizontal(|ui| {
                                        ui.label(format!("Только: {}", self.only[i].len()));
                                        if ui.small_button("Сбросить").clicked() {
                                            self.only[i].clear();
                                        }
                                    });
                                }
                                egui::ScrollArea::vertical()
                                    .id_salt(tag)
                                    .max_height(260.0)
                                    .show(ui, |ui| {
                                        if self.session.opcodes[i].is_empty() {
                                            ui.colored_label(
                                                MUTED,
                                                "В сессии нет записей этого направления",
                                            );
                                        }
                                        for &code in &self.session.opcodes[i] {
                                            let mut hidden = self.excluded[i].contains(&code);
                                            if ui
                                                .checkbox(&mut hidden, format!("0x{code:02X}"))
                                                .changed()
                                            {
                                                if hidden {
                                                    self.excluded[i].insert(code);
                                                    self.only[i].remove(&code);
                                                } else {
                                                    self.excluded[i].remove(&code);
                                                }
                                            }
                                        }
                                    });
                            },
                        );
                    }
                    if ui
                        .add_enabled(
                            !busy && total > 0,
                            egui::Button::new("Сохранить отфильтрованное"),
                        )
                        .on_hover_text(
                            "Вся загруженная сессия с учётом поиска и исключений S2C/C2S",
                        )
                        .clicked()
                    {
                        self.choose(FileAction::SaveFiltered);
                    }
                    ui.menu_button("Настройки фильтра", |ui| {
                        ui.label("Путь к клиенту (Запустить клиент)");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.client_path)
                                .desired_width(430.0),
                        );
                        ui.separator();
                        if ui.button("Сохранить фильтры").clicked() {
                            let mut next = self.settings.clone();
                            next.filters = FilterPreset {
                                query: self.filter.clone(),
                                excluded: self.excluded.clone(),
                                only: self.only.clone(),
                                dirs: self.dirs,
                                mode: self.mode,
                            };
                            self.save_settings(next, "Фильтры сохранены");
                            ui.close_menu();
                        }
                        if ui.button("Восстановить сохранённые").clicked() {
                            let filters = &self.settings.filters;
                            self.filter.clone_from(&filters.query);
                            self.excluded.clone_from(&filters.excluded);
                            self.only.clone_from(&filters.only);
                            self.dirs = filters.dirs;
                            self.mode = filters.mode;
                            ui.close_menu();
                        }
                        if ui.button("Сбросить все фильтры").clicked() {
                            self.filter.clear();
                            self.excluded = Default::default();
                            self.only = Default::default();
                            self.dirs = [true, true];
                            ui.close_menu();
                        }
                    });
                });
                self.view.update(&self.session, end, self.active_filter());
                if self.selected.is_some_and(|n| {
                    self.view.rows[self.session.packets[n].direction.index()]
                        .binary_search(&n)
                        .is_err()
                }) {
                    self.selected = None;
                    ctx.request_repaint();
                }
                ui.columns(2, |cols| {
                    for (i, ui) in cols.iter_mut().enumerate() {
                        let (clicked, menu) = records(ui, i, self);
                        if let Some(n) = clicked {
                            self.selected = Some(n);
                            ctx.request_repaint();
                        }
                        if let Some((n, action)) = menu {
                            self.apply_menu_action(n, action);
                            ctx.request_repaint();
                        }
                    }
                });
            });
        self.show_editor(ctx);
        self.radar(ctx);
        self.self_stats(ctx);
        if self.job.is_some() || self.playing || self.live_connected {
            ctx.request_repaint_after(Duration::from_millis(16));
        }
    }
}
impl Drop for App {
    fn drop(&mut self) {
        // A detached writer would be terminated on process exit.
        if let Some(Job::Save(_, task)) = self.job.take() {
            match task.join() {
                Ok(Ok(count)) => self.log.record(false, &format!("Сохранено: {count}")),
                Ok(Err(e)) => self.log.record(true, &format!("Ошибка сохранения: {e}")),
                Err(_) => self.log.record(true, "Сбой сохранения"),
            }
        }
    }
}
fn main() -> eframe::Result<()> {
    let mut log = SessionLog::start();
    let (settings, startup_error) = match Settings::load(&Settings::path()) {
        Ok(settings) => (settings, None),
        Err(e) => {
            let message = format!("Ошибка чтения настроек: {e}");
            log.record(true, &message);
            (Settings::default(), Some(message))
        }
    };
    eframe::run_native(
        "Журнал пакетов",
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_inner_size([1220.0, 830.0])
                .with_min_inner_size([940.0, 680.0]),
            ..Default::default()
        },
        Box::new(move |cc| {
            let mut visuals = egui::Visuals::dark();
            visuals.override_text_color = Some(Color32::from_rgb(230, 237, 249));
            visuals.extreme_bg_color = BG;
            visuals.widgets.noninteractive.bg_stroke = (1.0, BORDER).into();
            visuals.selection.bg_fill = Color32::from_rgb(37, 98, 119);
            cc.egui_ctx.set_theme(egui::Theme::Dark);
            cc.egui_ctx.all_styles_mut(|s| {
                s.visuals = visuals.clone();
                s.spacing.item_spacing = egui::vec2(12.0, 10.0);
                s.spacing.button_padding = egui::vec2(10.0, 7.0);
                for font in s.text_styles.values_mut() {
                    font.size = 15.0;
                }
            });
            let filters = settings.filters.clone();
            Ok(Box::new(App {
                log,
                settings,
                editor: None,
                show_log: true,
                follow_log: true,
                session: Arc::default(),
                job: None,
                view: View::default(),
                playing: false,
                speed: 10,
                last_step: Instant::now(),
                mode: filters.mode,
                selected: None,
                reference: None,
                path: "example.txt".into(),
                filter: filters.query,
                excluded: filters.excluded,
                only: filters.only,
                dirs: filters.dirs,
                follow: true,
                copied: None,
                error: startup_error.is_some(),
                status: startup_error.unwrap_or_else(|| "Выберите файл".into()),
                live: LiveHandle::spawn(),
                live_status: lu4_debug::live_worker::quick_status(),
                live_connected: false,
                live_pid: String::new(),
                live_processes: Vec::new(),
                live_paused: false,
                live_info: String::new(),
                chat_text: String::new(),
                skill_id: 3,
                target_id: 0,
                target_xyz: [0; 3],
                raw_hex: String::new(),
                client_path: "L:\\l2\\lu4\\Liberta Ultimata 4\\lu4.exe".into(),
                world: World::new(),
                show_radar: true,
                show_self_stats: true,
                radar_radius: 1500.0,
                started: Instant::now(),
            }))
        }),
    )
}
