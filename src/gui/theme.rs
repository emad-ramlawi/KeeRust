//! KeePassXC light/dark palettes (taken from KeePassXC's LightStyle/DarkStyle) and fonts.

use egui::{Color32, Context, FontData, FontDefinitions, FontFamily, Stroke, Visuals};
use std::sync::Arc;

use keerust::config::Theme;

const fn rgb(c: u32) -> Color32 {
    Color32::from_rgb((c >> 16) as u8, (c >> 8) as u8, c as u8)
}

pub struct Palette {
    pub window: Color32,
    pub text: Color32,
    pub base: Color32,
    pub alternate_base: Color32,
    pub button: Color32,
    pub button_hover: Color32,
    pub highlight: Color32,
    pub highlighted_text: Color32,
    pub mid: Color32,
    pub dark: Color32,
    pub link: Color32,
    pub positive: Color32,
    pub info: Color32,
    pub warning: Color32,
    pub error: Color32,
}

pub const LIGHT: Palette = Palette {
    window: rgb(0xF7F7F7),
    text: rgb(0x1D1D20),
    base: rgb(0xFFFFFF),
    alternate_base: rgb(0xECF3E8),
    button: rgb(0xE4E5EA),
    button_hover: rgb(0xD4D5DD),
    highlight: rgb(0x507F1F),
    highlighted_text: rgb(0xFFFFFF),
    mid: rgb(0xC9C9CF),
    dark: rgb(0xBBBBC2),
    link: rgb(0x2B6A0C),
    positive: rgb(0x3C7316),
    info: rgb(0x2E6DB3),
    warning: rgb(0xC77B11),
    error: rgb(0xC43F31),
};

pub const DARK: Palette = Palette {
    window: rgb(0x3B3B3D),
    text: rgb(0xCACBCE),
    base: rgb(0x27272A),
    alternate_base: rgb(0x2C2C30),
    button: rgb(0x2E2E31),
    button_hover: rgb(0x46464A),
    highlight: rgb(0x2D532D),
    highlighted_text: rgb(0xE6E6E6),
    mid: rgb(0x2F2F32),
    dark: rgb(0x202022),
    link: rgb(0x8BC34A),
    positive: rgb(0x4C8C22),
    info: rgb(0x3D7CC9),
    warning: rgb(0xB8741A),
    error: rgb(0xB0392E),
};

pub fn palette(dark: bool) -> &'static Palette {
    if dark {
        &DARK
    } else {
        &LIGHT
    }
}

/// Detect dark mode from the desktop (KDE kdeglobals / GTK settings), read locally.
pub fn system_prefers_dark(ctx: &Context) -> bool {
    if let Some(t) = ctx.system_theme() {
        return t == egui::Theme::Dark;
    }
    let home = keerust::config::home_dir();
    if let Ok(s) = std::fs::read_to_string(home.join(".config/kdeglobals")) {
        let mut in_window = false;
        for line in s.lines() {
            let l = line.trim();
            if l.starts_with('[') {
                in_window = l == "[Colors:Window]";
                continue;
            }
            if in_window {
                if let Some(v) = l.strip_prefix("BackgroundNormal=") {
                    let parts: Vec<u32> = v.split(',').filter_map(|x| x.trim().parse().ok()).collect();
                    if parts.len() >= 3 {
                        let lum = 0.299 * parts[0] as f32 + 0.587 * parts[1] as f32 + 0.114 * parts[2] as f32;
                        return lum < 128.0;
                    }
                }
            }
        }
        if s.contains("ColorScheme=") && s.lines().any(|l| l.starts_with("ColorScheme=") && l.to_lowercase().contains("dark")) {
            return true;
        }
    }
    if let Ok(s) = std::fs::read_to_string(home.join(".config/gtk-3.0/settings.ini")) {
        if s.contains("gtk-application-prefer-dark-theme=1") || s.to_lowercase().contains("theme-name=adwaita-dark") {
            return true;
        }
    }
    false
}

pub fn resolve_dark(ctx: &Context, theme: Theme) -> bool {
    match theme {
        Theme::Light => false,
        Theme::Dark => true,
        Theme::Automatic => system_prefers_dark(ctx),
    }
}

pub fn apply(ctx: &Context, dark: bool, compact: bool) {
    let p = palette(dark);
    let mut v = if dark { Visuals::dark() } else { Visuals::light() };
    v.window_fill = p.window;
    v.panel_fill = p.window;
    v.extreme_bg_color = p.base;
    v.faint_bg_color = p.alternate_base;
    v.code_bg_color = p.alternate_base;
    v.hyperlink_color = p.link;
    v.selection.bg_fill = p.highlight;
    v.selection.stroke = Stroke::new(1.0_f32, p.highlighted_text);
    v.override_text_color = None;
    v.window_stroke = Stroke::new(1.0_f32, p.dark);
    v.window_corner_radius = egui::CornerRadius::same(6);
    v.menu_corner_radius = egui::CornerRadius::same(4);
    v.striped = false;
    v.error_fg_color = p.error;
    v.warn_fg_color = p.warning;
    v.text_cursor.stroke = Stroke::new(1.5_f32, p.text);

    let w = &mut v.widgets;
    w.noninteractive.bg_fill = p.window;
    w.noninteractive.weak_bg_fill = p.window;
    w.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text);
    w.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.mid);

    w.inactive.bg_fill = p.button;
    w.inactive.weak_bg_fill = p.button;
    w.inactive.fg_stroke = Stroke::new(1.0_f32, p.text);
    w.inactive.bg_stroke = Stroke::new(1.0_f32, p.mid);

    w.hovered.bg_fill = p.button_hover;
    w.hovered.weak_bg_fill = p.button_hover;
    w.hovered.fg_stroke = Stroke::new(1.0_f32, p.text);
    w.hovered.bg_stroke = Stroke::new(1.0_f32, p.highlight);

    // egui derives "strong" text from the active style, so keep its text color readable.
    w.active.bg_fill = p.button_hover;
    w.active.weak_bg_fill = p.button_hover;
    w.active.fg_stroke = Stroke::new(1.0_f32, if dark { rgb(0xF0F0F0) } else { rgb(0x000000) });
    w.active.bg_stroke = Stroke::new(1.0_f32, p.highlight);

    w.open.bg_fill = p.button_hover;
    w.open.weak_bg_fill = p.button_hover;
    w.open.fg_stroke = Stroke::new(1.0_f32, p.text);

    for ws in [&mut w.noninteractive, &mut w.inactive, &mut w.hovered, &mut w.active, &mut w.open] {
        ws.corner_radius = egui::CornerRadius::same(3);
    }
    ctx.set_visuals(v);

    ctx.style_mut(|s| {
        s.spacing.item_spacing = if compact { egui::vec2(6.0, 3.0) } else { egui::vec2(8.0, 5.0) };
        s.spacing.button_padding = if compact { egui::vec2(6.0, 2.0) } else { egui::vec2(8.0, 4.0) };
        s.spacing.interact_size.y = if compact { 20.0 } else { 24.0 };
        s.spacing.menu_margin = egui::Margin::same(6);
        s.text_styles.insert(egui::TextStyle::Body, egui::FontId::proportional(13.5));
        s.text_styles.insert(egui::TextStyle::Button, egui::FontId::proportional(13.5));
        s.text_styles.insert(egui::TextStyle::Monospace, egui::FontId::monospace(13.0));
        s.text_styles.insert(egui::TextStyle::Small, egui::FontId::proportional(11.0));
        s.text_styles.insert(egui::TextStyle::Heading, egui::FontId::proportional(20.0));
        s.interaction.tooltip_delay = 0.6;
        s.url_in_tooltip = false;
    });
}

/// Use the desktop's fonts (Noto Sans on Plasma) when available, read from local disk.
pub fn install_fonts(ctx: &Context) {
    let mut fonts = FontDefinitions::default();
    let candidates_sans = [
        "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/google-noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
    ];
    let candidates_mono = [
        "/usr/share/fonts/TTF/Hack-Regular.ttf",
        "/usr/share/fonts/noto/NotoSansMono-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
        "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    ];
    let candidates_symbols = ["/usr/share/fonts/noto/NotoSansSymbols2-Regular.ttf", "/usr/share/fonts/TTF/DejaVuSans.ttf"];
    if let Some(data) = candidates_sans.iter().find_map(|p| std::fs::read(p).ok()) {
        fonts.font_data.insert("system-sans".into(), Arc::new(FontData::from_owned(data)));
        fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "system-sans".into());
    }
    if let Some(data) = candidates_mono.iter().find_map(|p| std::fs::read(p).ok()) {
        fonts.font_data.insert("system-mono".into(), Arc::new(FontData::from_owned(data)));
        fonts.families.entry(FontFamily::Monospace).or_default().insert(0, "system-mono".into());
    }
    if let Some(data) = candidates_symbols.iter().find_map(|p| std::fs::read(p).ok()) {
        fonts.font_data.insert("system-symbols".into(), Arc::new(FontData::from_owned(data)));
        fonts.families.entry(FontFamily::Proportional).or_default().push("system-symbols".into());
        fonts.families.entry(FontFamily::Monospace).or_default().push("system-symbols".into());
    }
    ctx.set_fonts(fonts);
}
