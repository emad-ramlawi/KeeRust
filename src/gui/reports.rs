//! Database reports: Health Check and Statistics (offline – no HIBP online lookups).

use egui::{Context, RichText, Sense, Vec2};
use uuid::Uuid;

use super::app::*;
use super::widgets::{self, quality_color};
use keerust::core::health::{self, HealthItem, Statistics};
use keerust::core::model::*;

pub struct ReportsView {
    page: usize,
    items: Vec<HealthItem>,
    stats: Statistics,
    include_excluded: bool,
}

impl ReportsView {
    pub fn new(db: &Database) -> ReportsView {
        ReportsView { page: 0, items: health::health_report(db, false), stats: health::statistics(db), include_excluded: false }
    }
}

impl KpApp {
    pub fn draw_reports(&mut self, ctx: &Context) {
        let cur = self.cur;
        let dark = self.dark;
        let mut close = false;
        let mut edit: Option<Uuid> = None;
        let mut exclude: Option<Uuid> = None;
        {
            let Self { tabs, icons, .. } = self;
            let Some(o) = tabs[cur].open_mut() else { return };
            let View::Reports(rv) = &mut o.view else { return };
            egui::CentralPanel::default().show(ctx, |ui| {
                widgets::page_header(ui, "Database Reports", "");
                let pages = [("health", "Health Check"), ("statistics", "Statistics")];
                let avail = ui.available_height() - 44.0;
                ui.horizontal_top(|ui| {
                    ui.allocate_ui(Vec2::new(140.0, avail), |ui| widgets::category_list(ui, icons, &pages, &mut rv.page));
                    widgets::vsep(ui, avail);
                    ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), avail), egui::Layout::top_down(egui::Align::LEFT), |ui| {
                        if rv.page == 0 {
                            ui.horizontal(|ui| {
                                if ui.checkbox(&mut rv.include_excluded, "Show entries that have been excluded from reports").changed() {
                                    rv.items = health::health_report(&o.db, rv.include_excluded);
                                }
                            });
                            ui.label(RichText::new("Passwords are checked locally only. Have I Been Pwned online checks are disabled in this offline edition.").small().weak());
                            ui.add_space(4.0);
                            if rv.items.is_empty() {
                                ui.label(RichText::new("Hooray! There are no weak passwords in this database.").strong());
                            }
                            egui_extras::TableBuilder::new(ui)
                                .id_salt("health-table")
                                .striped(true)
                                .sense(Sense::click())
                                .column(egui_extras::Column::initial(90.0))
                                .column(egui_extras::Column::initial(200.0))
                                .column(egui_extras::Column::initial(180.0))
                                .column(egui_extras::Column::remainder())
                                .header(22.0, |mut h| {
                                    for t in ["", "Title", "Path", "Score Reason"] {
                                        h.col(|ui| {
                                            ui.strong(t);
                                        });
                                    }
                                })
                                .body(|body| {
                                    body.rows(24.0, rv.items.len(), |mut row| {
                                        let it = &rv.items[row.index()];
                                        row.col(|ui| {
                                            ui.colored_label(quality_color(it.quality, dark), it.quality.label());
                                        });
                                        row.col(|ui| {
                                            ui.label(&it.title);
                                        });
                                        row.col(|ui| {
                                            ui.label(&it.path);
                                        });
                                        row.col(|ui| {
                                            ui.label(it.reasons.join("; "));
                                        });
                                        let r = row.response();
                                        if r.double_clicked() {
                                            edit = Some(it.entry_uuid);
                                        }
                                        r.context_menu(|ui| {
                                            if ui.button("Edit Entry…").clicked() {
                                                edit = Some(it.entry_uuid);
                                                ui.close_menu();
                                            }
                                            if ui.button("Exclude from reports").clicked() {
                                                exclude = Some(it.entry_uuid);
                                                ui.close_menu();
                                            }
                                        });
                                    });
                                });
                        } else {
                            let s = &rv.stats;
                            egui::Grid::new("stats").num_columns(2).spacing([20.0, 8.0]).striped(true).show(ui, |ui| {
                                let mut row = |k: &str, v: String| {
                                    ui.label(RichText::new(k).strong());
                                    ui.label(v);
                                    ui.end_row();
                                };
                                row("Database name:", o.db.meta.database_name.clone());
                                row("Description:", o.db.meta.database_description.clone());
                                row("Format:", o.db.settings.version.to_string());
                                row("Encryption:", o.db.settings.cipher.name().into());
                                row("Key derivation:", o.db.settings.kdf.name().into());
                                row("Last saved:", o.db.root.times.last_modification.format("%Y-%m-%d %H:%M").to_string());
                                row("Number of groups:", s.groups.to_string());
                                row("Number of entries:", s.entries.to_string());
                                row("Number of expired entries:", s.expired.to_string());
                                row("Unique passwords:", s.unique_passwords.to_string());
                                row("Non-unique passwords:", s.reused.to_string());
                                row("Number of short passwords:", s.short_passwords.to_string());
                                row("Number of weak passwords:", s.weak.to_string());
                                row("Average password length:", format!("{:.1} characters", s.avg_password_len));
                                row("Approximate data size:", human_size(s.size_bytes));
                            });
                        }
                    });
                });
                ui.separator();
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add_sized([80.0, 28.0], egui::Button::new("Close")).clicked() {
                        close = true;
                    }
                });
                if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    close = true;
                }
            });
        }
        if let Some(u) = exclude {
            if let Some(o) = self.tabs[cur].open_mut() {
                if let Some(mut e) = o.db.root.find_entry(u).cloned() {
                    e.quality_check = false;
                    o.db.update_entry(e);
                    if let View::Reports(rv) = &mut o.view {
                        rv.items = health::health_report(&o.db, rv.include_excluded);
                    }
                }
            }
            self.changed(cur);
        }
        if let Some(u) = edit {
            if let Some(o) = self.tabs[cur].open_mut() {
                o.view = View::Browse;
                o.selected = vec![u];
                o.group = o.db.root.entry_parent(u).unwrap_or(o.group);
            }
            self.actions.push(Action::EditEntry);
        } else if close {
            if let Some(o) = self.tabs[cur].open_mut() {
                o.view = View::Browse;
            }
        }
    }
}
