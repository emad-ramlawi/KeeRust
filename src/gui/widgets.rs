//! Reusable widgets that mimic KeePassXC's Qt widgets.

use chrono::{Datelike, Local, TimeZone, Timelike, Utc};
use egui::{Align, Color32, Layout, Response, RichText, Sense, Ui, Vec2};

use super::icons::Icons;
use super::theme;
use keerust::core::health::{self, Quality};
use keerust::core::model::Time;

pub fn fmt_time(t: &Time) -> String {
    t.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string()
}

pub fn fmt_time_long(t: &Time) -> String {
    t.with_timezone(&Local).format("%A, %B %-d, %Y %H:%M:%S").to_string()
}

/// Flat icon button (tool button).
pub fn icon_button(ui: &mut Ui, icons: &mut Icons, name: &str, size: f32, tooltip: &str, enabled: bool) -> Response {
    let img = icons.action(ui.ctx(), name, size);
    let r = ui.add_enabled(enabled, egui::Button::image(img).frame(false).min_size(Vec2::splat(size + 8.0)));
    if tooltip.is_empty() {
        r
    } else {
        r.on_hover_text(tooltip)
    }
}

/// Toolbar button (larger icon, highlighted on hover like Qt tool buttons).
pub fn tool_button(ui: &mut Ui, icons: &mut Icons, name: &str, tooltip: &str, enabled: bool) -> bool {
    let img = icons.action(ui.ctx(), name, 22.0);
    let img = if enabled { img } else { img.tint(ui.visuals().widgets.noninteractive.fg_stroke.color.gamma_multiply(0.35)) };
    let b = egui::Button::image(img).frame(false).min_size(Vec2::new(32.0, 32.0));
    let r = ui.add_enabled(enabled, b);
    if r.hovered() && enabled {
        ui.painter().rect_stroke(r.rect, 4.0, ui.visuals().widgets.hovered.bg_stroke, egui::StrokeKind::Inside);
    }
    r.on_hover_text(tooltip).clicked()
}

pub fn toolbar_separator(ui: &mut Ui) {
    ui.add_space(2.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(1.0, 26.0), Sense::hover());
    ui.painter().rect_filled(rect, 0.0, ui.visuals().widgets.noninteractive.bg_stroke.color);
    ui.add_space(2.0);
}

/// Password line edit with show/hide toggle (and optional generator button).
/// Returns (text response, generator clicked).
pub fn password_field(
    ui: &mut Ui,
    icons: &mut Icons,
    value: &mut String,
    show: &mut bool,
    hint: &str,
    with_generator: bool,
    width: f32,
) -> (Response, bool) {
    let mut gen = false;
    let resp = ui
        .horizontal(|ui| {
            let buttons = if with_generator { 64.0 } else { 32.0 };
            let te = egui::TextEdit::singleline(value)
                .password(!*show)
                .hint_text(hint)
                .font(egui::TextStyle::Monospace)
                .desired_width((width - buttons).max(80.0));
            let r = secret_edit(ui, te);
            let eye = if *show { "password-show-off" } else { "password-show-on" };
            if icon_button(ui, icons, eye, 16.0, if *show { "Hide Password" } else { "Show Password" }, true).clicked() {
                *show = !*show;
            }
            if with_generator && icon_button(ui, icons, "password-generator", 16.0, "Generate Password", true).clicked() {
                gen = true;
            }
            r
        })
        .inner;
    (resp, gen)
}

/// Show a text field that holds a secret. egui keeps an undo history with plaintext copies of
/// every edit, even for password fields; drop it every frame so secrets don't linger in UI memory
/// (Qt likewise disables undo for password fields).
pub fn secret_edit(ui: &mut Ui, te: egui::TextEdit) -> Response {
    let mut out = te.show(ui);
    out.state.clear_undoer();
    out.state.store(ui.ctx(), out.response.id);
    out.response
}

pub fn quality_color(q: Quality, dark: bool) -> Color32 {
    let p = theme::palette(dark);
    match q {
        Quality::Bad | Quality::Poor => p.error,
        Quality::Weak => p.warning,
        Quality::Good => Color32::from_rgb(0x7A, 0xA5, 0x2E),
        Quality::Excellent => p.positive,
    }
}

/// Thin password-quality bar like KeePassXC's password widget.
pub fn quality_bar(ui: &mut Ui, password: &str, width: f32) {
    let ent = health::entropy_cached(password);
    let q = Quality::from_score(ent);
    let dark = ui.visuals().dark_mode;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 4.0), Sense::hover());
    ui.painter().rect_filled(rect, 2.0, ui.visuals().widgets.noninteractive.bg_stroke.color);
    let frac = (ent / 128.0).clamp(0.02, 1.0) as f32;
    let mut r = rect;
    r.set_width(rect.width() * if password.is_empty() { 0.0 } else { frac });
    ui.painter().rect_filled(r, 2.0, quality_color(q, dark));
    resp.on_hover_text(format!("Password Quality: {}\nEntropy: {:.2} bit", q.label(), ent));
}

/// KMessageWidget-like banner. Returns true when closed.
pub fn message_banner(ui: &mut Ui, icons: &mut Icons, kind: MsgKind, text: &str) -> bool {
    let dark = ui.visuals().dark_mode;
    let p = theme::palette(dark);
    let color = match kind {
        MsgKind::Positive => p.positive,
        MsgKind::Info => p.info,
        MsgKind::Warning => p.warning,
        MsgKind::Error => p.error,
    };
    let mut closed = false;
    egui::Frame::new()
        .fill(color.gamma_multiply(if dark { 0.45 } else { 0.18 }))
        .stroke(egui::Stroke::new(1.0_f32, color))
        .corner_radius(4.0)
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let icon = match kind {
                    MsgKind::Positive => "dialog-ok",
                    MsgKind::Info => "dialog-information",
                    MsgKind::Warning => "dialog-warning",
                    MsgKind::Error => "dialog-error",
                };
                ui.add(icons.action_colored(ui.ctx(), icon, 18.0, color));
                ui.add(egui::Label::new(text).wrap());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if icon_button(ui, icons, "message-close", 14.0, "Close message", true).clicked() {
                        closed = true;
                    }
                });
            });
        });
    closed
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsgKind {
    Positive,
    Info,
    Warning,
    Error,
}

/// Bold page header ("Edit Entry - …").
pub fn page_header(ui: &mut Ui, title: &str, subtitle: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(title).size(17.0).strong());
        if !subtitle.is_empty() {
            ui.label(RichText::new(subtitle).size(15.0).weak());
        }
    });
    ui.add_space(4.0);
}

/// Left category list (KeePassXC CategoryListWidget).
pub fn category_list(ui: &mut Ui, icons: &mut Icons, items: &[(&str, &str)], selected: &mut usize) {
    let dark = ui.visuals().dark_mode;
    let p = theme::palette(dark);
    egui::Frame::new().fill(p.base).stroke(egui::Stroke::new(1.0_f32, p.mid)).inner_margin(4).show(ui, |ui| {
        ui.set_width(124.0);
        ui.set_min_height(ui.available_height());
        ui.vertical(|ui| {
            for (i, (icon, label)) in items.iter().enumerate() {
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(124.0, 66.0), Sense::click());
                let sel = *selected == i;
                if sel {
                    ui.painter().rect_filled(rect, 4.0, p.highlight);
                } else if resp.hovered() {
                    ui.painter().rect_filled(rect, 4.0, p.highlight.gamma_multiply(0.25));
                }
                let color = if sel { p.highlighted_text } else { p.text };
                let img = icons.action_colored(ui.ctx(), icon, 28.0, color);
                let icon_rect = egui::Rect::from_center_size(rect.center_top() + Vec2::new(0.0, 22.0), Vec2::splat(28.0));
                img.paint_at(ui, icon_rect);
                ui.painter().text(
                    rect.center_bottom() - Vec2::new(0.0, 12.0),
                    egui::Align2::CENTER_CENTER,
                    *label,
                    egui::FontId::proportional(12.5),
                    color,
                );
                if resp.clicked() {
                    *selected = i;
                }
            }
        });
    });
}

/// Editable local date/time (stored as UTC).
pub fn datetime_edit(ui: &mut Ui, t: &mut Time, enabled: bool) -> bool {
    let local = t.with_timezone(&Local);
    let (mut y, mut mo, mut d, mut h, mut mi) = (local.year(), local.month(), local.day(), local.hour(), local.minute());
    let mut changed = false;
    ui.add_enabled_ui(enabled, |ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        changed |= ui.add(egui::DragValue::new(&mut y).range(1970..=2999)).changed();
        ui.label("-");
        changed |= ui.add(egui::DragValue::new(&mut mo).range(1..=12).custom_formatter(|v, _| format!("{:02}", v as u32))).changed();
        ui.label("-");
        changed |= ui.add(egui::DragValue::new(&mut d).range(1..=31).custom_formatter(|v, _| format!("{:02}", v as u32))).changed();
        ui.add_space(8.0);
        changed |= ui.add(egui::DragValue::new(&mut h).range(0..=23).custom_formatter(|v, _| format!("{:02}", v as u32))).changed();
        ui.label(":");
        changed |= ui.add(egui::DragValue::new(&mut mi).range(0..=59).custom_formatter(|v, _| format!("{:02}", v as u32))).changed();
    });
    if changed {
        // clamp day to month length
        let mut dd = d;
        while dd > 28 && Local.with_ymd_and_hms(y, mo, dd, h, mi, 0).single().is_none() {
            dd -= 1;
        }
        if let Some(n) = Local.with_ymd_and_hms(y, mo, dd, h, mi, 0).single() {
            *t = n.with_timezone(&Utc);
        }
    }
    changed
}

/// Label/value row helper for egui::Grid forms (label right-aligned like Qt form layouts).
pub fn form_label(ui: &mut Ui, text: &str) {
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        ui.label(text);
    });
}

/// Qt-style form row: right-aligned label in a fixed-width column, content top-aligned.
pub fn form_row<R>(ui: &mut Ui, label_width: f32, label: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(Vec2::new(label_width, 24.0), Layout::right_to_left(Align::Center), |ui| {
            ui.set_min_size(Vec2::new(label_width, 24.0));
            ui.label(label);
        });
        ui.add_space(4.0);
        add(ui)
    })
    .inner
}

/// Small section title inside a page.
pub fn section(ui: &mut Ui, text: &str) {
    ui.add_space(6.0);
    ui.label(RichText::new(text).strong().size(14.5));
    ui.separator();
}

/// Read-only value that can be double-clicked to copy (used in the preview panel).
pub fn copyable_value(ui: &mut Ui, text: &str, display: &str, mono: bool) -> Option<String> {
    let rt = if mono { RichText::new(display).monospace() } else { RichText::new(display) };
    let r = ui.add(egui::Label::new(rt).sense(Sense::click()).truncate()).on_hover_text("Double click to copy to clipboard");
    if r.double_clicked() {
        Some(text.to_string())
    } else {
        None
    }
}

pub fn parse_color(s: &str) -> Option<Color32> {
    let s = s.trim().trim_start_matches('#');
    if s.len() != 6 {
        return None;
    }
    let v = u32::from_str_radix(s, 16).ok()?;
    Some(Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8))
}

pub fn color_to_hex(c: Color32) -> String {
    format!("#{:02X}{:02X}{:02X}", c.r(), c.g(), c.b())
}

/// Vertical separator line of a fixed height (egui's separator grabs all available height).
pub fn vsep(ui: &mut Ui, height: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(9.0, height), Sense::hover());
    let x = rect.center().x;
    ui.painter().line_segment([egui::pos2(x, rect.top()), egui::pos2(x, rect.bottom())], ui.visuals().widgets.noninteractive.bg_stroke);
}
