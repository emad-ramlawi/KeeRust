//! Application settings page (General / Security), like KeePassXC's SettingsWidget.

use egui::{Context, RichText, Sense, Ui, Vec2};

use super::app::*;
use super::widgets;
use keerust::config::{Columns, Config, DoubleClickAction, Theme};

/// Drag payload: index of the column row being moved in the settings list.
#[derive(Clone, Copy)]
struct DragColumnRow(usize);

/// Reorderable column list: drag a row (or use ▲▼) to change the order, tick to show.
fn columns_editor(ui: &mut Ui, columns: &mut Columns) {
    ui.label(
        RichText::new(
            "Drag rows to change the column order, tick to show a column. You can also drag the column headers in the main window.",
        )
        .small()
        .weak(),
    );
    ui.add_space(4.0);
    let mut order = Col::ordered(columns);
    let mut moved: Option<(usize, usize)> = None;
    let dragging = egui::DragAndDrop::has_payload_of_type::<DragColumnRow>(ui.ctx());
    egui::Frame::new()
        .fill(ui.visuals().extreme_bg_color)
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(3.0)
        .inner_margin(4)
        .show(ui, |ui| {
            ui.set_width(340.0);
            for (i, col) in order.iter().enumerate() {
                let row = ui.horizontal(|ui| {
                    // Drag handle
                    let (handle, resp) = ui.allocate_exact_size(Vec2::new(18.0, 22.0), Sense::drag());
                    let color = if resp.hovered() { ui.visuals().strong_text_color() } else { ui.visuals().weak_text_color() };
                    for dy in [-4.0, 0.0, 4.0] {
                        let y = handle.center().y + dy;
                        ui.painter().line_segment(
                            [egui::pos2(handle.left() + 4.0, y), egui::pos2(handle.right() - 4.0, y)],
                            egui::Stroke::new(1.5_f32, color),
                        );
                    }
                    if resp.hovered() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::Grab);
                    }
                    if resp.drag_started() {
                        egui::DragAndDrop::set_payload(ui.ctx(), DragColumnRow(i));
                    }
                    let label = if *col == Col::Group { "Group (always shown when searching)" } else { col.label() };
                    ui.checkbox(col.flag(columns), label);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add_enabled(i + 1 < order.len(), egui::Button::new("▼").small()).on_hover_text("Move down").clicked() {
                            moved = Some((i, i + 1));
                        }
                        if ui.add_enabled(i > 0, egui::Button::new("▲").small()).on_hover_text("Move up").clicked() {
                            moved = Some((i, i - 1));
                        }
                    });
                });
                // The whole row is a drop target; show where the column will land.
                let target = ui.interact(row.response.rect, ui.id().with(("column-row", i)), Sense::hover());
                if let Some(p) = target.dnd_hover_payload::<DragColumnRow>() {
                    if p.0 != i {
                        let r = row.response.rect;
                        let y = if p.0 < i { r.bottom() } else { r.top() };
                        ui.painter().line_segment(
                            [egui::pos2(r.left(), y), egui::pos2(r.right(), y)],
                            egui::Stroke::new(2.5_f32, ui.visuals().selection.bg_fill),
                        );
                    }
                }
                if let Some(p) = target.dnd_release_payload::<DragColumnRow>() {
                    moved = Some((p.0, i));
                }
            }
        });
    if dragging {
        ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing);
    }
    if let Some((from, to)) = moved {
        if from != to && from < order.len() && to < order.len() {
            let col = order.remove(from);
            order.insert(to, col);
            columns.order = order.iter().map(|c| c.key().to_string()).collect();
        }
    }
    if ui.button("Reset columns to defaults").clicked() {
        *columns = Columns::default();
    }
}

pub struct AppSettingsPage {
    pub cfg: Config,
    page: usize,
}

impl AppSettingsPage {
    pub fn new(cfg: &Config) -> AppSettingsPage {
        AppSettingsPage { cfg: cfg.clone(), page: 0 }
    }

    fn general(&mut self, ui: &mut Ui) {
        let c = &mut self.cfg;
        widgets::section(ui, "Startup");
        ui.checkbox(&mut c.open_previous_databases, "Load previously open databases on startup");
        ui.checkbox(&mut c.remember_last_key_files, "Remember database key files");
        widgets::section(ui, "File Management");
        ui.checkbox(&mut c.backup_before_save, "Backup database file before saving (*.old.kdbx)");
        ui.checkbox(&mut c.auto_save_after_every_change, "Automatically save after every change");
        ui.checkbox(&mut c.auto_save_on_exit, "Automatically save when locking database or closing the application");
        ui.checkbox(&mut c.auto_reload_on_change, "Automatically reload the database when modified externally");
        ui.label(RichText::new("Saving is always atomic (written to a temporary file, verified, then renamed).").small().weak());
        widgets::section(ui, "Entry Management");
        ui.checkbox(&mut c.use_group_icon_on_entry_creation, "Use group icon on entry creation");
        ui.checkbox(&mut c.minimize_on_copy, "Minimize when copying to clipboard");
        ui.checkbox(&mut c.minimize_on_open_url, "Minimize when opening a URL");
        ui.horizontal(|ui| {
            ui.label("Double click on Title/Notes columns:");
            egui::ComboBox::from_id_salt("dbl")
                .selected_text(match c.double_click_action {
                    DoubleClickAction::Edit => "Edit entry",
                    DoubleClickAction::CopyUsername => "Copy username",
                    DoubleClickAction::CopyPassword => "Copy password",
                    DoubleClickAction::OpenUrl => "Open URL",
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut c.double_click_action, DoubleClickAction::Edit, "Edit entry");
                    ui.selectable_value(&mut c.double_click_action, DoubleClickAction::CopyUsername, "Copy username");
                    ui.selectable_value(&mut c.double_click_action, DoubleClickAction::CopyPassword, "Copy password");
                    ui.selectable_value(&mut c.double_click_action, DoubleClickAction::OpenUrl, "Open URL");
                });
        });
        widgets::section(ui, "User Interface");
        ui.horizontal(|ui| {
            ui.label("Application theme:");
            egui::ComboBox::from_id_salt("theme")
                .selected_text(match c.theme {
                    Theme::Automatic => "Automatic",
                    Theme::Light => "Light",
                    Theme::Dark => "Dark",
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut c.theme, Theme::Automatic, "Automatic");
                    ui.selectable_value(&mut c.theme, Theme::Light, "Light");
                    ui.selectable_value(&mut c.theme, Theme::Dark, "Dark");
                });
        });
        ui.horizontal(|ui| {
            ui.label("Interface scale:");
            ui.add(egui::Slider::new(&mut c.ui_scale, 0.6..=2.5).step_by(0.05).custom_formatter(|v, _| format!("{:.0}%", v * 100.0)));
        });
        ui.checkbox(&mut c.compact_mode, "Use compact mode");
        ui.checkbox(&mut c.show_toolbar, "Show toolbar");
        ui.checkbox(&mut c.show_preview_panel, "Show preview panel");
        ui.checkbox(&mut c.show_tags_view, "Show Searches and Tags panel");
        ui.checkbox(&mut c.monospace_notes, "Use monospaced font for notes");
        widgets::section(ui, "Entry Table Columns");
        columns_editor(ui, &mut c.columns);
        widgets::section(ui, "Searching");
        ui.checkbox(&mut c.search_case_sensitive, "Case sensitive search");
        ui.checkbox(&mut c.search_limit_to_group, "Limit search to selected group");
    }

    fn security(&mut self, ui: &mut Ui) {
        let c = &mut self.cfg;
        widgets::section(ui, "Timeouts");
        ui.horizontal(|ui| {
            ui.checkbox(&mut c.clear_clipboard, "Clear clipboard after");
            ui.add_enabled(c.clear_clipboard, egui::DragValue::new(&mut c.clear_clipboard_secs).range(1..=999).suffix(" sec"));
        });
        ui.horizontal(|ui| {
            ui.checkbox(&mut c.lock_after_idle, "Lock databases after inactivity of");
            ui.add_enabled(c.lock_after_idle, egui::DragValue::new(&mut c.lock_after_idle_secs).range(10..=43200).suffix(" sec"));
        });
        ui.horizontal(|ui| {
            ui.checkbox(&mut c.clear_search, "Forget search terms after");
            ui.add_enabled(c.clear_search, egui::DragValue::new(&mut c.clear_search_secs).range(10..=86400).suffix(" sec"));
        });
        widgets::section(ui, "Convenience");
        ui.checkbox(&mut c.lock_on_minimize, "Lock databases when minimizing the window");
        widgets::section(ui, "Privacy");
        ui.checkbox(&mut c.hide_passwords, "Hide passwords in the entry table");
        ui.checkbox(&mut c.hide_usernames, "Hide usernames in the entry table");
        ui.checkbox(&mut c.passwords_preview_hidden, "Hide passwords in the entry preview panel");
        ui.checkbox(&mut c.hide_notes, "Hide entry notes by default");
        widgets::section(ui, "Network");
        ui.label("This edition contains no networking code at all: no update checks, no favicon downloads, no breach (HIBP) lookups, no browser integration server and no telemetry.");
    }

    fn reset(&mut self) {
        let keep = (self.cfg.recent_files.clone(), self.cfg.last_open_files.clone(), self.cfg.last_key_files.clone());
        self.cfg = Config::default();
        self.cfg.recent_files = keep.0;
        self.cfg.last_open_files = keep.1;
        self.cfg.last_key_files = keep.2;
    }
}

impl KpApp {
    pub fn draw_app_settings(&mut self, ctx: &Context) {
        let mut ok = false;
        let mut cancel = false;
        {
            let Self { page, icons, .. } = self;
            let Page::AppSettings(p) = page else { return };
            egui::CentralPanel::default().show(ctx, |ui| {
                widgets::page_header(ui, "Application Settings", "");
                let pages = [("preferences-other", "General"), ("security-high", "Security")];
                let avail = ui.available_height() - 44.0;
                ui.horizontal_top(|ui| {
                    ui.allocate_ui(Vec2::new(140.0, avail), |ui| widgets::category_list(ui, icons, &pages, &mut p.page));
                    widgets::vsep(ui, avail);
                    ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), avail), egui::Layout::top_down(egui::Align::LEFT), |ui| {
                        egui::ScrollArea::vertical().id_salt("app-settings").auto_shrink([false, false]).show(ui, |ui| {
                            if p.page == 0 {
                                p.general(ui)
                            } else {
                                p.security(ui)
                            }
                        });
                    });
                });
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("Reset Settings to Default").clicked() {
                        p.reset();
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add_sized([80.0, 28.0], egui::Button::new("Cancel")).clicked() {
                            cancel = true;
                        }
                        if ui.add_sized([80.0, 28.0], egui::Button::new(RichText::new("OK").strong())).clicked() {
                            ok = true;
                        }
                    });
                });
                if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    cancel = true;
                }
            });
        }
        if ok {
            if let Page::AppSettings(p) = &self.page {
                let mut c = p.cfg.clone();
                // preserve state that may have changed while the page was open
                c.recent_files = self.cfg.recent_files.clone();
                c.last_open_files = self.cfg.last_open_files.clone();
                c.last_key_files = self.cfg.last_key_files.clone();
                c.last_dir = self.cfg.last_dir.clone();
                c.window = self.cfg.window.clone();
                if c.columns.widths.is_empty() && !self.cfg.columns.widths.is_empty() {
                    self.columns_epoch += 1; // columns were reset: drop the table's remembered widths
                }
                if !c.remember_last_key_files {
                    c.last_key_files.clear();
                }
                self.cfg = c;
                self.cfg.save();
                ctx.set_zoom_factor(self.cfg.ui_scale);
                self.applied_theme = None;
            }
            self.page = Page::Main;
        } else if cancel {
            self.page = Page::Main;
        }
    }
}
