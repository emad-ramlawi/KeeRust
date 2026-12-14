//! Built-in file dialog (no desktop portal / D-Bus / GTK — everything stays in-process).

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use egui::{Align, Context, Layout, RichText, Sense, Vec2};

use super::icons::Icons;
use keerust::config::home_dir;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Open,
    Save,
}

#[derive(Clone)]
pub struct Filter {
    pub name: &'static str,
    pub exts: &'static [&'static str],
}

pub const KDBX: Filter = Filter { name: "KeePass 2 Database (*.kdbx)", exts: &["kdbx"] };
pub const KDB: Filter = Filter { name: "KeePass 1 Database (*.kdb)", exts: &["kdb"] };
pub const KEYFILE: Filter = Filter { name: "Key files (*.keyx *.key)", exts: &["keyx", "key"] };
pub const CSV: Filter = Filter { name: "CSV file (*.csv)", exts: &["csv"] };
pub const XML: Filter = Filter { name: "XML file (*.xml)", exts: &["xml"] };
pub const HTML: Filter = Filter { name: "HTML file (*.html)", exts: &["html", "htm"] };
pub const IMAGES: Filter =
    Filter { name: "Images (*.png *.jpg *.ico *.svg *.bmp *.gif)", exts: &["png", "jpg", "jpeg", "ico", "svg", "bmp", "gif"] };
pub const ALL: Filter = Filter { name: "All files", exts: &[] };

struct Item {
    name: String,
    is_dir: bool,
    size: u64,
    modified: Option<SystemTime>,
}

pub struct FileDialog {
    pub title: String,
    mode: Mode,
    dir: PathBuf,
    path_text: String,
    filename: String,
    filters: Vec<Filter>,
    filter_idx: usize,
    items: Vec<Item>,
    selected: Option<usize>,
    show_hidden: bool,
    error: Option<String>,
    confirm_overwrite: Option<PathBuf>,
    default_ext: Option<&'static str>,
    places: Vec<(&'static str, PathBuf)>,
    pub result: Option<Option<PathBuf>>,
}

impl FileDialog {
    pub fn new(mode: Mode, title: &str, start: Option<&Path>, filters: Vec<Filter>) -> FileDialog {
        let (dir, filename) = match start {
            Some(p) if p.is_dir() => (p.to_path_buf(), String::new()),
            Some(p) => (
                p.parent().filter(|d| d.is_dir()).map(|d| d.to_path_buf()).unwrap_or_else(home_dir),
                p.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default(),
            ),
            None => (home_dir(), String::new()),
        };
        let default_ext = filters.first().and_then(|f| f.exts.first().copied());
        let mut d = FileDialog {
            title: title.to_string(),
            mode,
            path_text: dir.display().to_string(),
            dir,
            filename: if mode == Mode::Save { filename } else { String::new() },
            filters,
            filter_idx: 0,
            items: vec![],
            selected: None,
            show_hidden: false,
            error: None,
            confirm_overwrite: None,
            default_ext,
            places: Self::places(),
            result: None,
        };
        d.refresh();
        d
    }

    fn refresh(&mut self) {
        self.items.clear();
        self.selected = None;
        self.error = None;
        let filter = self.filters.get(self.filter_idx).cloned().unwrap_or(ALL);
        match std::fs::read_dir(&self.dir) {
            Ok(rd) => {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if !self.show_hidden && name.starts_with('.') {
                        continue;
                    }
                    let md = std::fs::metadata(e.path()).ok();
                    let is_dir = md.as_ref().map(|m| m.is_dir()).unwrap_or(false);
                    if !is_dir && !filter.exts.is_empty() {
                        let ext = Path::new(&name).extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
                        if !filter.exts.contains(&ext.as_str()) {
                            continue;
                        }
                    }
                    self.items.push(Item {
                        name,
                        is_dir,
                        size: md.as_ref().map(|m| m.len()).unwrap_or(0),
                        modified: md.and_then(|m| m.modified().ok()),
                    });
                }
                self.items.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));
            }
            Err(e) => self.error = Some(format!("Cannot read folder: {e}")),
        }
        self.path_text = self.dir.display().to_string();
    }

    fn cd(&mut self, p: PathBuf) {
        if p.is_dir() {
            self.dir = p;
            self.refresh();
        }
    }

    fn accept_file(&mut self, p: PathBuf) {
        if self.mode == Mode::Save {
            let mut p = p;
            if p.extension().is_none() {
                if let Some(ext) = self.filters.get(self.filter_idx).and_then(|f| f.exts.first()).or(self.default_ext.as_ref()) {
                    p.set_extension(ext);
                }
            }
            if p.exists() && self.confirm_overwrite.as_ref() != Some(&p) {
                self.confirm_overwrite = Some(p);
                return;
            }
            self.result = Some(Some(p));
        } else if p.is_file() {
            self.result = Some(Some(p));
        }
    }

    fn places() -> Vec<(&'static str, PathBuf)> {
        let h = home_dir();
        let mut v = vec![("Home", h.clone())];
        for (n, d) in [("Desktop", "Desktop"), ("Documents", "Documents"), ("Downloads", "Downloads")] {
            let p = h.join(d);
            if p.is_dir() {
                v.push((n, p));
            }
        }
        v.push(("Root", PathBuf::from("/")));
        for m in ["/media", "/mnt", "/run/media"] {
            if let Ok(rd) = std::fs::read_dir(m) {
                for e in rd.flatten().take(6) {
                    if e.path().is_dir() {
                        v.push(("Media", e.path()));
                    }
                }
            }
        }
        v
    }

    /// Show the dialog. Returns true while open.
    pub fn show(&mut self, ctx: &Context, icons: &mut Icons) -> bool {
        if self.result.is_some() {
            return false;
        }
        let mut open = true;
        let modal = egui::Modal::new(egui::Id::new("keerust-file-dialog")).show(ctx, |ui| {
            ui.set_width(760.0);
            ui.set_max_width(760.0);
            ui.horizontal(|ui| {
                ui.add(icons.action(ui.ctx(), if self.mode == Mode::Open { "document-open" } else { "document-save-as" }, 20.0));
                ui.heading(&self.title);
            });
            ui.separator();
            ui.horizontal(|ui| {
                if super::widgets::icon_button(ui, icons, "move-up", 18.0, "Parent folder", self.dir.parent().is_some()).clicked() {
                    if let Some(p) = self.dir.parent().map(|p| p.to_path_buf()) {
                        self.cd(p);
                    }
                }
                if super::widgets::icon_button(ui, icons, "refresh", 18.0, "Reload", true).clicked() {
                    self.refresh();
                }
                let r = ui.add(egui::TextEdit::singleline(&mut self.path_text).desired_width(560.0));
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    let p = PathBuf::from(self.path_text.trim());
                    if p.is_dir() {
                        self.cd(p);
                    } else if p.is_file() || self.mode == Mode::Save {
                        self.accept_file(p);
                    }
                }
                if ui.checkbox(&mut self.show_hidden, "Hidden").changed() {
                    self.refresh();
                }
            });
            ui.add_space(4.0);
            let mut go: Option<PathBuf> = None;
            let mut accept: Option<PathBuf> = None;
            const LIST_W: f32 = 600.0;
            const H: f32 = 360.0;
            ui.horizontal_top(|ui| {
                // Places
                ui.allocate_ui_with_layout(Vec2::new(140.0, H), Layout::top_down(Align::LEFT), |ui| {
                    egui::Frame::new().fill(ui.visuals().extreme_bg_color).inner_margin(4).corner_radius(3.0).show(ui, |ui| {
                        ui.set_min_size(Vec2::new(132.0, H - 8.0));
                        ui.set_max_width(132.0);
                        for (name, p) in self.places.clone() {
                            let label = if name == "Media" {
                                p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
                            } else {
                                name.to_string()
                            };
                            if ui
                                .add(
                                    egui::Button::image_and_text(icons.action(ui.ctx(), "document-open", 14.0), label)
                                        .frame(false)
                                        .selected(self.dir == p),
                                )
                                .on_hover_text(p.display().to_string())
                                .clicked()
                            {
                                go = Some(p);
                            }
                        }
                    });
                });
                // File list
                ui.allocate_ui_with_layout(Vec2::new(LIST_W, H), Layout::top_down(Align::LEFT), |ui| {
                    egui::Frame::new().fill(ui.visuals().extreme_bg_color).inner_margin(2).corner_radius(3.0).show(ui, |ui| {
                        ui.set_min_size(Vec2::new(LIST_W - 4.0, H - 4.0));
                        ui.set_max_width(LIST_W - 4.0);
                        egui::ScrollArea::vertical().id_salt("fd-list").max_height(H - 4.0).auto_shrink([false, false]).show(ui, |ui| {
                            let row_h = 22.0;
                            let width = LIST_W - 18.0;
                            for (i, it) in self.items.iter().enumerate() {
                                let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, row_h), Sense::click());
                                let sel = self.selected == Some(i);
                                if sel {
                                    ui.painter().rect_filled(rect, 2.0, ui.visuals().selection.bg_fill);
                                } else if resp.hovered() {
                                    ui.painter().rect_filled(rect, 2.0, ui.visuals().widgets.hovered.weak_bg_fill);
                                }
                                let color = if sel { ui.visuals().selection.stroke.color } else { ui.visuals().text_color() };
                                let icon = if it.is_dir { "document-open" } else { "document-new" };
                                icons
                                    .action_colored(ui.ctx(), icon, 16.0, color)
                                    .paint_at(ui, egui::Rect::from_min_size(rect.min + Vec2::new(4.0, 3.0), Vec2::splat(16.0)));
                                let name_rect = egui::Rect::from_min_max(
                                    rect.min + Vec2::new(26.0, 0.0),
                                    egui::pos2(rect.right() - 210.0, rect.bottom()),
                                );
                                ui.painter().with_clip_rect(name_rect).text(
                                    name_rect.left_center(),
                                    egui::Align2::LEFT_CENTER,
                                    &it.name,
                                    egui::FontId::proportional(13.0),
                                    color,
                                );
                                if !it.is_dir {
                                    ui.painter().text(
                                        egui::pos2(rect.right() - 130.0, rect.center().y),
                                        egui::Align2::RIGHT_CENTER,
                                        keerust::core::model::human_size(it.size as usize),
                                        egui::FontId::proportional(12.0),
                                        color,
                                    );
                                }
                                if let Some(m) = it.modified {
                                    let dt: chrono::DateTime<chrono::Local> = m.into();
                                    ui.painter().text(
                                        egui::pos2(rect.right() - 4.0, rect.center().y),
                                        egui::Align2::RIGHT_CENTER,
                                        dt.format("%Y-%m-%d %H:%M").to_string(),
                                        egui::FontId::proportional(12.0),
                                        color,
                                    );
                                }
                                if resp.clicked() {
                                    self.selected = Some(i);
                                    if !it.is_dir {
                                        self.filename = it.name.clone();
                                    }
                                }
                                if resp.double_clicked() {
                                    let p = self.dir.join(&it.name);
                                    if it.is_dir {
                                        go = Some(p);
                                    } else {
                                        accept = Some(p);
                                    }
                                }
                            }
                            if self.items.is_empty() {
                                ui.label(RichText::new(self.error.clone().unwrap_or_else(|| "(empty folder)".into())).weak());
                            }
                        });
                    });
                });
            });
            if let Some(p) = go {
                self.cd(p);
            }
            if let Some(p) = accept {
                self.accept_file(p);
            }
            ui.add_space(6.0);
            egui::Grid::new("fd-bottom").num_columns(2).spacing([8.0, 6.0]).show(ui, |ui| {
                ui.label("File name:");
                let r = ui.add(egui::TextEdit::singleline(&mut self.filename).desired_width(560.0));
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !self.filename.trim().is_empty() {
                    let p = self.dir.join(self.filename.trim());
                    if p.is_dir() {
                        self.cd(p);
                        self.filename.clear();
                    } else {
                        self.accept_file(p);
                    }
                }
                ui.end_row();
                ui.label("Type:");
                let cur = self.filters.get(self.filter_idx).map(|f| f.name).unwrap_or("All files");
                let mut changed = false;
                egui::ComboBox::from_id_salt("fd-filter").width(560.0).selected_text(cur).show_ui(ui, |ui| {
                    for (i, f) in self.filters.iter().enumerate() {
                        changed |= ui.selectable_value(&mut self.filter_idx, i, f.name).changed();
                    }
                });
                if changed {
                    self.refresh();
                }
                ui.end_row();
            });
            if let Some(p) = self.confirm_overwrite.clone() {
                ui.colored_label(
                    ui.visuals().warn_fg_color,
                    format!(
                        "“{}” already exists. Click {} again to replace it.",
                        p.file_name().unwrap_or_default().to_string_lossy(),
                        if self.mode == Mode::Save { "Save" } else { "Open" }
                    ),
                );
            }
            ui.add_space(4.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let ok_label = if self.mode == Mode::Open { "Open" } else { "Save" };
                if ui.button("Cancel").clicked() {
                    self.result = Some(None);
                }
                let can = !self.filename.trim().is_empty() || self.selected.map(|i| !self.items[i].is_dir).unwrap_or(false);
                if ui.add_enabled(can, egui::Button::new(ok_label)).clicked() {
                    let name = self.filename.trim().to_string();
                    let p = if name.starts_with('/') {
                        PathBuf::from(&name)
                    } else if let Some(rest) = name.strip_prefix("~/") {
                        home_dir().join(rest)
                    } else {
                        self.dir.join(&name)
                    };
                    if p.is_dir() {
                        self.cd(p);
                        self.filename.clear();
                    } else {
                        self.accept_file(p);
                    }
                }
            });
        });
        if modal.should_close() {
            self.result = Some(None);
            open = false;
        }
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.result = Some(None);
        }
        open && self.result.is_none()
    }
}
