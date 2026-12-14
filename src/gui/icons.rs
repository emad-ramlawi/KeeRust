//! SVG/PNG icon loading and caching (rendered with resvg, pure Rust).

use std::collections::HashMap;

use egui::{Color32, ColorImage, Context, Image, TextureHandle, TextureOptions, Vec2};
use uuid::Uuid;

use super::icon_data::{ACTION_ICONS, APP_ICON, APP_ICON_LOCKED, APP_ICON_UNLOCKED, DB_ICONS};

pub struct Icons {
    cache: HashMap<(String, u32), (TextureHandle, bool)>,
    custom: HashMap<(Uuid, u32), Option<TextureHandle>>,
}

pub fn render_svg(data: &[u8], px: u32, force_white: bool) -> Option<ColorImage> {
    let mut svg = String::from_utf8_lossy(data).into_owned();
    if force_white {
        if let Some(i) = svg.find("<svg") {
            svg.insert_str(i + 4, " fill=\"#ffffff\"");
        }
    }
    let opt = resvg::usvg::Options::default();
    let tree = resvg::usvg::Tree::from_data(svg.as_bytes(), &opt).ok()?;
    let size = tree.size();
    let mut pixmap = resvg::tiny_skia::Pixmap::new(px, px)?;
    let scale = (px as f32 / size.width()).min(px as f32 / size.height());
    let dx = (px as f32 - size.width() * scale) / 2.0;
    let dy = (px as f32 - size.height() * scale) / 2.0;
    let t = resvg::tiny_skia::Transform::from_scale(scale, scale).post_translate(dx, dy);
    resvg::render(&tree, t, &mut pixmap.as_mut());
    Some(ColorImage::from_rgba_premultiplied([px as usize, px as usize], pixmap.data()))
}

fn is_monochrome(data: &[u8]) -> bool {
    let s = String::from_utf8_lossy(data);
    !(s.contains("fill=\"#") || s.contains("fill:#") || s.contains("fill:rgb") || s.contains("stop-color"))
}

/// Decode a raster image (PNG/ICO/JPEG/…) or SVG into an egui image of `px`×`px`.
pub fn decode_image(data: &[u8], px: u32) -> Option<ColorImage> {
    if data.starts_with(b"<svg") || data.starts_with(b"<?xml") {
        return render_svg(data, px, false);
    }
    let img = image::load_from_memory(data).ok()?;
    let img = img.resize(px, px, image::imageops::FilterType::Lanczos3).to_rgba8();
    let (w, h) = img.dimensions();
    Some(ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw()))
}

/// Convert an arbitrary image file to PNG bytes (KeePass custom icons are stored as PNG).
pub fn to_png(data: &[u8]) -> Option<Vec<u8>> {
    let rgba = if data.starts_with(b"<svg") || data.starts_with(b"<?xml") {
        let ci = render_svg(data, 128, false)?;
        let mut buf = Vec::with_capacity(ci.pixels.len() * 4);
        for p in &ci.pixels {
            let [r, g, b, a] = p.to_srgba_unmultiplied();
            buf.extend_from_slice(&[r, g, b, a]);
        }
        image::RgbaImage::from_raw(128, 128, buf)?
    } else {
        let img = image::load_from_memory(data).ok()?;
        let img = if img.width() > 128 || img.height() > 128 { img.resize(128, 128, image::imageops::FilterType::Lanczos3) } else { img };
        img.to_rgba8()
    };
    let mut out = std::io::Cursor::new(Vec::new());
    rgba.write_to(&mut out, image::ImageFormat::Png).ok()?;
    Some(out.into_inner())
}

impl Icons {
    pub fn new() -> Icons {
        Icons { cache: HashMap::new(), custom: HashMap::new() }
    }

    fn px(ctx: &Context, size: f32) -> u32 {
        ((size * ctx.pixels_per_point()).round() as u32).clamp(8, 512)
    }

    fn get_svg(&mut self, ctx: &Context, key: &str, data: &[u8], size: f32, mono: bool) -> (TextureHandle, bool) {
        let px = Self::px(ctx, size);
        if let Some(t) = self.cache.get(&(key.to_string(), px)) {
            return t.clone();
        }
        let img = render_svg(data, px, mono).unwrap_or_else(|| ColorImage::new([px as usize, px as usize], Color32::TRANSPARENT));
        let tex = ctx.load_texture(format!("icon:{key}:{px}"), img, TextureOptions::LINEAR);
        self.cache.insert((key.to_string(), px), (tex.clone(), mono));
        (tex, mono)
    }

    /// Toolbar/menu action icon (monochrome icons are tinted with the text color).
    pub fn action(&mut self, ctx: &Context, name: &str, size: f32) -> Image<'static> {
        let data = ACTION_ICONS.iter().find(|(n, _)| *n == name).map(|(_, d)| *d).unwrap_or(ACTION_ICONS[0].1);
        let mono = is_monochrome(data);
        let (tex, mono) = self.get_svg(ctx, &format!("a:{name}"), data, size, mono);
        let img = Image::new((tex.id(), Vec2::splat(size)));
        if mono {
            img.tint(ctx.style().visuals.widgets.inactive.fg_stroke.color)
        } else {
            img
        }
    }

    pub fn action_colored(&mut self, ctx: &Context, name: &str, size: f32, color: Color32) -> Image<'static> {
        self.action(ctx, name, size).tint(color)
    }

    /// One of the 69 standard KeePass database icons.
    pub fn db(&mut self, ctx: &Context, id: u32, size: f32) -> Image<'static> {
        let idx = (id as usize).min(DB_ICONS.len() - 1);
        let (tex, _) = self.get_svg(ctx, &format!("db:{idx}"), DB_ICONS[idx], size, false);
        Image::new((tex.id(), Vec2::splat(size)))
    }

    pub fn app(&mut self, ctx: &Context, size: f32, variant: u8) -> Image<'static> {
        let data = match variant {
            1 => APP_ICON_LOCKED,
            2 => APP_ICON_UNLOCKED,
            _ => APP_ICON,
        };
        let (tex, _) = self.get_svg(ctx, &format!("app:{variant}"), data, size, false);
        Image::new((tex.id(), Vec2::splat(size)))
    }

    /// Custom icon stored in the database (PNG data), falls back to None if undecodable.
    pub fn custom(&mut self, ctx: &Context, uuid: Uuid, data: &[u8], size: f32) -> Option<Image<'static>> {
        let px = Self::px(ctx, size);
        let entry = self.custom.entry((uuid, px)).or_insert_with(|| {
            decode_image(data, px).map(|img| ctx.load_texture(format!("custom:{uuid}:{px}"), img, TextureOptions::LINEAR))
        });
        entry.as_ref().map(|t| Image::new((t.id(), Vec2::splat(size))))
    }

    pub fn forget_custom(&mut self, uuid: Uuid) {
        self.custom.retain(|(u, _), _| *u != uuid);
    }

    /// Icon for an entry or group, honoring custom icons.
    pub fn item(
        &mut self,
        ctx: &Context,
        db: &kpxc::core::model::Database,
        icon_id: u32,
        custom: Option<Uuid>,
        size: f32,
    ) -> Image<'static> {
        if let Some(u) = custom {
            if let Some(ci) = db.meta.custom_icon(u) {
                if let Some(img) = self.custom(ctx, u, &ci.data.clone(), size) {
                    return img;
                }
            }
        }
        self.db(ctx, icon_id, size)
    }
}

/// Application window icon (for the title bar / task switcher).
pub fn window_icon() -> egui::IconData {
    let img = render_svg(APP_ICON, 256, false).unwrap_or_else(|| ColorImage::new([1, 1], Color32::TRANSPARENT));
    let mut rgba = Vec::with_capacity(img.pixels.len() * 4);
    for p in &img.pixels {
        let [r, g, b, a] = p.to_srgba_unmultiplied();
        rgba.extend_from_slice(&[r, g, b, a]);
    }
    egui::IconData { rgba, width: img.size[0] as u32, height: img.size[1] as u32 }
}
