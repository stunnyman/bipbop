use eframe::egui::{self, Color32};
use lu4_debug::{
    annotations::{Encoding, Field, Note},
    backend::Direction,
    frame,
};

pub struct Editor {
    pub direction: Direction,
    pub code: u8,
    pub note: Note,
}

pub enum Action {
    Save,
    Delete,
    Cancel,
}

impl Editor {
    pub fn show(&mut self, ctx: &egui::Context) -> Option<Action> {
        let mut open = true;
        let mut action = None;
        egui::Window::new(format!("Аннотация · {} 0x{:02X}", self.direction.tag(), self.code))
            .id(egui::Id::new("opcode_annotation"))
            .open(&mut open)
            .default_width(660.0)
            .show(ctx, |ui| {
                ui.label("Назначение опкода");
                ui.add(egui::TextEdit::multiline(&mut self.note.text).desired_rows(2).desired_width(f32::INFINITY).char_limit(500));
                ui.horizontal(|ui| {
                    let mut custom = self.note.color.is_some();
                    if ui.checkbox(&mut custom, "Свой цвет текста записи").changed() {
                        self.note.color = custom.then_some([225, 235, 248]);
                    }
                    if let Some(rgb) = &mut self.note.color {
                        ui.color_edit_button_srgb(rgb);
                    }
                });
                ui.separator();
                ui.label("Смещения кадра: 0–1 — вычисленная длина, 2 — опкод, от 3 — поля данных (десятичные).");
                let mut remove = None;
                egui::ScrollArea::vertical().max_height(230.0).show(ui, |ui| {
                    for (i, f) in self.note.fields.iter_mut().enumerate() {
                        ui.push_id(i, |ui| {
                            ui.horizontal(|ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.label).hint_text("Название поля").desired_width(145.0).char_limit(60));
                                ui.label("Смещение");
                                ui.add(egui::DragValue::new(&mut f.offset).range(3..=frame::MAX - 1));
                                ui.label("Байт");
                                ui.add(egui::DragValue::new(&mut f.len).range(1..=frame::MAX - 3));
                                egui::ComboBox::from_id_salt("encoding").selected_text(f.encoding.label()).show_ui(ui, |ui| {
                                    for format in [Encoding::Hex, Encoding::LittleEndian, Encoding::BigEndian, Encoding::Utf8, Encoding::Utf16Le] {
                                        ui.selectable_value(&mut f.encoding, format, format.label());
                                    }
                                });
                                ui.color_edit_button_srgb(&mut f.color);
                                if ui.small_button("×").on_hover_text("Удалить поле").clicked() { remove = Some(i); }
                            });
                        });
                    }
                });
                if let Some(i) = remove { self.note.fields.remove(i); }
                let next = self.note.fields.iter().map(|f| f.offset.saturating_add(f.len)).max().unwrap_or(3);
                if ui.add_enabled(next < frame::MAX, egui::Button::new("Добавить поле")).clicked() {
                    let palette = [[217, 165, 255], [255, 176, 157], [145, 208, 255], [225, 220, 144]];
                    self.note.fields.push(Field {
                        label: String::new(), offset: next, len: 1,
                        color: palette[self.note.fields.len() % palette.len()], encoding: Encoding::Hex,
                    });
                }
                let validation = self.note.validate();
                if let Err(message) = validation {
                    ui.colored_label(Color32::LIGHT_RED, message);
                }
                ui.horizontal(|ui| {
                    if ui.add_enabled(validation.is_ok(), egui::Button::new("Сохранить аннотацию")).clicked() {
                        action = Some(Action::Save);
                    }
                    if ui.button("Удалить аннотацию").clicked() { action = Some(Action::Delete); }
                    if ui.button("Отмена").clicked() { action = Some(Action::Cancel); }
                });
            });
        action.or((!open).then_some(Action::Cancel))
    }
}
