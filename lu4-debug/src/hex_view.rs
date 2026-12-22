use eframe::egui::{self, Color32, RichText};
use lu4_debug::{
    annotations::Note,
    backend::{change, Change, Packet},
    frame,
};

const WIDTH: usize = 16;
const CHANGED: Color32 = Color32::from_rgb(123, 79, 28);
const ADDED: Color32 = Color32::from_rgb(27, 99, 78);
const REMOVED: Color32 = Color32::from_rgb(124, 47, 59);
const LENGTH: Color32 = Color32::from_rgb(135, 180, 255);
const OPCODE: Color32 = Color32::from_rgb(255, 203, 115);
const BODY: Color32 = Color32::from_rgb(157, 223, 196);

pub fn color([r, g, b]: [u8; 3]) -> Color32 {
    Color32::from_rgb(r, g, b)
}

pub fn legend(ui: &mut egui::Ui) {
    for (color, text) in [
        (CHANGED, "Изменён"),
        (ADDED, "Добавлен"),
        (REMOVED, "Отсутствует в B"),
    ] {
        ui.label(RichText::new(text).small().background_color(color));
    }
}

pub fn table(
    ui: &mut egui::Ui,
    current: &Packet,
    note: Option<&Note>,
    reference: Option<(&Packet, Option<&Note>)>,
) {
    let Ok(current) = frame::build_frame(&current.bytes) else {
        return;
    };
    let reference =
        reference.and_then(|(packet, note)| Some((frame::build_frame(&packet.bytes).ok()?, note)));
    let a_bytes = reference.as_ref().map(|(bytes, _)| bytes.as_slice());
    ui.horizontal_wrapped(|ui| {
        ui.colored_label(LENGTH, "Длина · вычислено");
        ui.colored_label(OPCODE, "Опкод");
        ui.colored_label(BODY, "Данные");
    });
    let len = current.len().max(a_bytes.map_or(0, |a| a.len()));
    egui::Grid::new("hex_table")
        .striped(true)
        .spacing([9.0, 4.0])
        .show(ui, |ui| {
            ui.strong("Смещение");
            for i in 0..WIDTH {
                ui.monospace(format!("{i:02X}"));
            }
            ui.strong("ASCII");
            ui.end_row();
            for offset in (0..len).step_by(WIDTH) {
                if let Some((bytes, note)) = &reference {
                    row(ui, offset, bytes, Some(&current), true, *note);
                }
                row(ui, offset, &current, a_bytes, false, note);
            }
        });
}

fn row(
    ui: &mut egui::Ui,
    offset: usize,
    bytes: &[u8],
    other: Option<&[u8]>,
    is_a: bool,
    annotation: Option<&Note>,
) {
    let prefix = match (other.is_some(), is_a) {
        (false, _) => "",
        (true, true) => "A · ",
        (true, false) => "B · ",
    };
    ui.monospace(format!("{prefix}{offset:04X}"));
    let mut ascii = String::with_capacity(WIDTH);
    for n in offset..offset + WIDTH {
        let own = bytes.get(n).copied();
        let peer = other.and_then(|bytes| bytes.get(n)).copied();
        let (a, b) = if is_a { (own, peer) } else { (peer, own) };
        let highlight = other.is_some() && (a.is_some() || b.is_some());
        let (background, diff) = match change(a, b) {
            Change::Changed if highlight => (CHANGED, "Изменён"),
            Change::Added if highlight => (ADDED, "Добавлен"),
            Change::Removed if highlight => (REMOVED, "Отсутствует в B"),
            _ => (Color32::TRANSPARENT, ""),
        };
        let cell = match own {
            Some(byte) => {
                ascii.push(if byte.is_ascii_graphic() || byte == b' ' {
                    byte as char
                } else {
                    '.'
                });
                format!("{byte:02X}")
            }
            None if highlight => "––".into(),
            None => "  ".into(),
        };
        let field = annotation.and_then(|note| note.fields.iter().find(|f| f.contains(n)));
        let (foreground, kind) = match n {
            0 | 1 => (LENGTH, "Длина (вычислено)"),
            2 => (OPCODE, "Опкод"),
            _ => field.map_or((BODY, "Данные"), |f| {
                (color(f.color), f.label.as_str())
            }),
        };
        let response = ui.label(
            RichText::new(cell)
                .monospace()
                .color(foreground)
                .background_color(background),
        );
        if own.is_some() || highlight {
            response.on_hover_text(format!("0x{n:04X} · {n} · {kind} {diff}"));
        }
    }
    ui.monospace(ascii);
    ui.end_row();
}
