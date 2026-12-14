//! Entry and group editors (KeePassXC EditEntryWidget / EditGroupWidget).

use chrono::{Duration as ChronoDuration, Months};
use egui::{Align, Context, Layout, RichText, Sense, Ui, Vec2};
use uuid::Uuid;

use super::app::*;
use super::generator::{GenResult, GeneratorState};
use super::icons::{self, Icons};
use super::widgets::{self, fmt_time, form_label, MsgKind};
use keerust::config::Config;
use keerust::core::model::*;

pub enum EditOutcome {
    None,
    Ok,
    Apply,
    Cancel,
    File(FileAction),
    /// Copy a generated password through the app's auto-clearing clipboard.
    Copy(zeroize::Zeroizing<String>),
}

enum IconOutcome {
    None,
    Add,
    Delete(Uuid),
}

/// Shared icon picker page.
fn icon_page(
    ui: &mut Ui,
    icons: &mut Icons,
    db: &Database,
    icon_id: &mut u32,
    custom: &mut Option<Uuid>,
    default_icon: u32,
) -> IconOutcome {
    let mut out = IconOutcome::None;
    let mut use_default = *icon_id == default_icon && custom.is_none();
    ui.horizontal(|ui| {
        if ui.radio(use_default, "Use default icon").clicked() {
            *icon_id = default_icon;
            *custom = None;
            use_default = true;
        }
        if ui.radio(!use_default && custom.is_none(), "Use standard icon").clicked() && custom.is_some() {
            *custom = None;
        }
        if ui.radio(custom.is_some(), "Use custom icon").clicked() && custom.is_none() {
            if let Some(c) = db.meta.custom_icons.first() {
                *custom = Some(c.uuid);
            }
        }
    });
    ui.add_space(6.0);
    ui.label(RichText::new("Standard icons").strong());
    egui::ScrollArea::vertical().id_salt("std-icons").max_height(200.0).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::splat(4.0);
            for i in 0..69u32 {
                let sel = custom.is_none() && *icon_id == i;
                let img = icons.db(ui.ctx(), i, 24.0);
                let r = ui.add(egui::Button::image(img).selected(sel).min_size(Vec2::splat(34.0)));
                if r.clicked() {
                    *icon_id = i;
                    *custom = None;
                }
            }
        });
    });
    ui.add_space(8.0);
    ui.label(RichText::new("Custom icons").strong());
    egui::ScrollArea::vertical().id_salt("custom-icons").max_height(150.0).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::splat(4.0);
            for ci in &db.meta.custom_icons {
                let sel = *custom == Some(ci.uuid);
                if let Some(img) = icons.custom(ui.ctx(), ci.uuid, &ci.data, 24.0) {
                    let mut r = ui.add(egui::Button::image(img).selected(sel).min_size(Vec2::splat(34.0)));
                    if !ci.name.is_empty() {
                        r = r.on_hover_text(&ci.name);
                    }
                    if r.clicked() {
                        *custom = Some(ci.uuid);
                    }
                }
            }
            if db.meta.custom_icons.is_empty() {
                ui.label(RichText::new("No custom icons").weak());
            }
        });
    });
    ui.horizontal(|ui| {
        if ui.button("Add custom icon…").clicked() {
            out = IconOutcome::Add;
        }
        if ui.add_enabled(custom.is_some(), egui::Button::new("Delete custom icon")).clicked() {
            if let Some(u) = custom.take() {
                out = IconOutcome::Delete(u);
            }
        }
    });
    ui.label(RichText::new("Favicon download is disabled in this offline edition.").small().weak());
    out
}

fn add_custom_icon_to_db(db: &mut Database, data: &[u8], name: &str) -> Option<Uuid> {
    let png = icons::to_png(data)?;
    if let Some(existing) = db.meta.custom_icons.iter().find(|c| c.data == png) {
        return Some(existing.uuid);
    }
    let u = Uuid::new_v4();
    db.meta.custom_icons.push(CustomIcon { uuid: u, data: png, name: name.to_string(), last_modified: Some(now()) });
    Some(u)
}

/// Remove a custom icon from the database; entries/groups using it fall back to standard icons.
fn delete_custom_icon(db: &mut Database, u: Uuid) {
    db.meta.custom_icons.retain(|c| c.uuid != u);
    fn walk(g: &mut Group, u: Uuid) {
        if g.custom_icon == Some(u) {
            g.custom_icon = None;
        }
        for e in &mut g.entries {
            for item in e.history.iter_mut() {
                if item.custom_icon == Some(u) {
                    item.custom_icon = None;
                }
            }
            if e.custom_icon == Some(u) {
                e.custom_icon = None;
            }
        }
        for sg in &mut g.groups {
            walk(sg, u);
        }
    }
    walk(&mut db.root, u);
}

/// "Discard changes?" prompt. Some(true) = discard, Some(false) = keep editing.
fn confirm_discard_dialog(ctx: &Context) -> Option<bool> {
    let mut answer = None;
    let m = egui::Modal::new(egui::Id::new("discard-changes")).show(ctx, |ui| {
        ui.label(RichText::new("Discard changes?").strong().size(16.0));
        ui.label("This entry has unsaved changes.");
        ui.add_space(6.0);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui.button("Keep editing").clicked() {
                answer = Some(false);
            }
            if ui.button("Discard").clicked() {
                answer = Some(true);
            }
        });
    });
    if m.should_close() {
        answer = Some(false);
    }
    answer
}

fn bottom_buttons(ui: &mut Ui, show_apply: bool, read_only: bool) -> EditOutcome {
    let mut out = EditOutcome::None;
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        if read_only {
            if ui.add_sized([80.0, 28.0], egui::Button::new("Close")).clicked() {
                out = EditOutcome::Cancel;
            }
            return;
        }
        if show_apply && ui.add_sized([80.0, 28.0], egui::Button::new("Apply")).clicked() {
            out = EditOutcome::Apply;
        }
        if ui.add_sized([80.0, 28.0], egui::Button::new("Cancel")).clicked() {
            out = EditOutcome::Cancel;
        }
        if ui.add_sized([80.0, 28.0], egui::Button::new(RichText::new("OK").strong())).clicked() {
            out = EditOutcome::Ok;
        }
    });
    out
}

// ---------------------------------------------------------------------------------------------
// Entry editor
// ---------------------------------------------------------------------------------------------

pub struct EntryEditor {
    pub entry: Entry,
    pub original: Entry,
    pub is_new: bool,
    pub group: Uuid,
    pub page: usize,
    show_pw: bool,
    show_notes: bool,
    tags: String,
    sel_attr: Option<usize>,
    attr_reveal: bool,
    sel_att: Option<usize>,
    rename_att: Option<(usize, String)>,
    sel_hist: Option<usize>,
    sel_assoc: Option<usize>,
    pub generator: Option<GeneratorState>,
    header: String,
    usernames: Vec<String>,
    pub viewing_history: Option<Box<EntryEditor>>,
    read_only: bool,
    pub delete_icon: Option<Uuid>,
    /// "Discard changes?" prompt is showing (Cancel/Escape with unsaved edits).
    confirm_discard: bool,
}

impl EntryEditor {
    pub fn new(db: &Database, entry: Entry, is_new: bool, group: Uuid) -> EntryEditor {
        let path = db.root.path_to(group).map(|p| p.join(" › ")).unwrap_or_default();
        let header = if is_new { format!("Add entry › {path}") } else { format!("{path} › {}", entry.title()) };
        let mut usernames: Vec<String> = db.root.all_entries().iter().map(|e| e.username().to_string()).filter(|u| !u.is_empty()).collect();
        usernames.sort();
        usernames.dedup();
        EntryEditor {
            tags: entry.tags_string(),
            original: entry.clone(),
            entry,
            is_new,
            group,
            page: 0,
            show_pw: false,
            show_notes: true,
            sel_attr: None,
            attr_reveal: false,
            sel_att: None,
            rename_att: None,
            sel_hist: None,
            sel_assoc: None,
            generator: None,
            header,
            usernames,
            viewing_history: None,
            read_only: false,
            delete_icon: None,
            confirm_discard: false,
        }
    }

    /// Read-only view of a history item.
    fn history_view(entry: Entry) -> EntryEditor {
        let header = format!("{} – {}", entry.title(), fmt_time(&entry.times.last_modification));
        EntryEditor {
            tags: entry.tags_string(),
            original: entry.clone(),
            entry,
            is_new: false,
            group: Uuid::nil(),
            page: 0,
            show_pw: false,
            show_notes: true,
            sel_attr: None,
            attr_reveal: false,
            sel_att: None,
            rename_att: None,
            sel_hist: None,
            sel_assoc: None,
            generator: None,
            header,
            usernames: vec![],
            viewing_history: None,
            read_only: true,
            delete_icon: None,
            confirm_discard: false,
        }
    }

    fn is_dirty(&self) -> bool {
        self.is_new || self.entry != self.original || self.tags != self.original.tags_string()
    }

    pub fn add_attachment(&mut self, name: String, data: Vec<u8>) {
        let mut n = name.clone();
        let mut i = 1;
        while self.entry.attachments.iter().any(|a| a.name == n) {
            n = format!("{name} ({i})");
            i += 1;
        }
        self.entry.attachments.push(Attachment { name: n, data });
    }

    pub fn add_custom_icon(&mut self, db: &mut Database, data: &[u8], name: &str) {
        if let Some(u) = add_custom_icon_to_db(db, data, name) {
            self.entry.custom_icon = Some(u);
        }
    }

    pub fn finalize(&mut self) {
        self.entry.set_tags_string(&self.tags);
    }

    pub fn ui(&mut self, ui: &mut Ui, icons: &mut Icons, db: &Database, cfg: &Config) -> EditOutcome {
        let mut out = EditOutcome::None;
        let title = if self.read_only {
            "Entry history"
        } else if self.is_new {
            "Add entry"
        } else {
            "Edit entry"
        };
        widgets::page_header(ui, title, &format!("- {}", self.header));
        let mut pages: Vec<(&str, &str)> = vec![
            ("document-edit", "Entry"),
            ("preferences-other", "Advanced"),
            ("preferences-desktop-icons", "Icon"),
            ("auto-type", "Auto-Type"),
            ("document-properties", "Properties"),
        ];
        if !self.is_new && !self.read_only {
            pages.push(("view-history", "History"));
        }
        let avail = ui.available_height() - 44.0;
        ui.horizontal_top(|ui| {
            ui.allocate_ui(Vec2::new(140.0, avail), |ui| widgets::category_list(ui, icons, &pages, &mut self.page));
            widgets::vsep(ui, avail);
            ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), avail), egui::Layout::top_down(egui::Align::LEFT), |ui| {
                egui::ScrollArea::vertical().id_salt("entry-edit-scroll").auto_shrink([false, false]).show(ui, |ui| {
                    ui.add_enabled_ui(!self.read_only, |ui| match self.page {
                        0 => self.page_entry(ui, icons, cfg),
                        1 => {
                            if let Some(o) = self.page_advanced(ui, icons) {
                                out = o;
                            }
                        }
                        2 => match icon_page(ui, icons, db, &mut self.entry.icon_id, &mut self.entry.custom_icon, 0) {
                            IconOutcome::Add => out = EditOutcome::File(FileAction::AddCustomIcon),
                            IconOutcome::Delete(u) => self.delete_icon = Some(u),
                            IconOutcome::None => {}
                        },
                        3 => self.page_autotype(ui, icons),
                        4 => self.page_properties(ui),
                        _ => self.page_history(ui),
                    });
                });
            });
        });
        ui.separator();
        let b = bottom_buttons(ui, !self.is_new, self.read_only);
        if !matches!(b, EditOutcome::None) {
            out = b;
        }
        if ui.input(|i| i.key_pressed(egui::Key::Escape)) && self.generator.is_none() && !self.confirm_discard {
            out = EditOutcome::Cancel;
        }
        // Never throw away edits silently (Escape is easy to hit, e.g. to close a popup).
        if matches!(out, EditOutcome::Cancel) && !self.read_only && self.is_dirty() {
            self.confirm_discard = true;
            out = EditOutcome::None;
        }
        if self.confirm_discard {
            match confirm_discard_dialog(ui.ctx()) {
                Some(true) => out = EditOutcome::Cancel,
                Some(false) => self.confirm_discard = false,
                None => {}
            }
        }
        // Generator popup
        let mut apply_pw = None;
        if let Some(g) = &mut self.generator {
            let mut res = GenResult::None;
            let m = egui::Modal::new(egui::Id::new("entry-generator")).show(ui.ctx(), |ui| {
                ui.set_width(560.0);
                ui.heading("Generate Password");
                ui.separator();
                res = g.ui(ui, icons, Some("Apply Password"));
            });
            if m.should_close() {
                res = GenResult::Close;
            }
            match res {
                GenResult::Apply(p) => apply_pw = Some(p),
                GenResult::Close => self.generator = None,
                GenResult::Copy(p) => out = EditOutcome::Copy(p),
                GenResult::None => {}
            }
        }
        if let Some(p) = apply_pw {
            self.entry.set_value(PASSWORD, &p);
            self.generator = None;
        }
        out
    }

    fn page_entry(&mut self, ui: &mut Ui, icons: &mut Icons, cfg: &Config) {
        let lw = 90.0;
        let width = (ui.available_width() - lw - 20.0).max(300.0);
        ui.spacing_mut().item_spacing.y = 8.0;
        widgets::form_row(ui, lw, "Title:", |ui| {
            let mut t = self.entry.title().to_string();
            if ui.add(egui::TextEdit::singleline(&mut t).desired_width(width)).changed() {
                self.entry.set_value(TITLE, &t);
            }
        });
        widgets::form_row(ui, lw, "Username:", |ui| {
            let mut u = self.entry.username().to_string();
            let r = ui.add(egui::TextEdit::singleline(&mut u).desired_width(width));
            if r.changed() {
                self.entry.set_value(USERNAME, &u);
            }
            if r.has_focus() && !u.is_empty() {
                let matches: Vec<&String> =
                    self.usernames.iter().filter(|x| x.to_lowercase().starts_with(&u.to_lowercase()) && **x != u).take(6).collect();
                if !matches.is_empty() {
                    egui::Area::new(egui::Id::new("username-completion"))
                        .fixed_pos(r.rect.left_bottom())
                        .order(egui::Order::Foreground)
                        .show(ui.ctx(), |ui| {
                            egui::Frame::popup(ui.style()).show(ui, |ui| {
                                for m in matches {
                                    if ui.selectable_label(false, m).clicked() {
                                        self.entry.set_value(USERNAME, m);
                                    }
                                }
                            });
                        });
                }
            }
        });
        widgets::form_row(ui, lw, "Password:", |ui| {
            ui.vertical(|ui| {
                let mut p = zeroize::Zeroizing::new(self.entry.password().to_string());
                let (r, gen) = widgets::password_field(ui, icons, &mut p, &mut self.show_pw, "", true, width);
                if r.changed() {
                    self.entry.set_value(PASSWORD, &p);
                }
                if gen {
                    self.generator = Some(GeneratorState::from_config(cfg));
                }
                widgets::quality_bar(ui, &p, width - 64.0);
            });
        });
        widgets::form_row(ui, lw, "URL:", |ui| {
            let mut url = self.entry.url().to_string();
            if ui.add(egui::TextEdit::singleline(&mut url).hint_text("https://example.com").desired_width(width)).changed() {
                self.entry.set_value(URL, &url);
            }
        });
        widgets::form_row(ui, lw, "Tags:", |ui| {
            ui.add(egui::TextEdit::singleline(&mut self.tags).hint_text("tag1; tag2").desired_width(width));
        });
        widgets::form_row(ui, lw, "Expires:", |ui| {
            ui.checkbox(&mut self.entry.times.expires, "");
            let en = self.entry.times.expires;
            widgets::datetime_edit(ui, &mut self.entry.times.expiry, en);
            ui.menu_button("Presets", |ui| {
                type Preset = (&'static str, Box<dyn Fn() -> Time>);
                let presets: [Preset; 9] = [
                    ("Tomorrow", Box::new(|| now() + ChronoDuration::days(1))),
                    ("1 week", Box::new(|| now() + ChronoDuration::weeks(1))),
                    ("2 weeks", Box::new(|| now() + ChronoDuration::weeks(2))),
                    ("3 weeks", Box::new(|| now() + ChronoDuration::weeks(3))),
                    ("1 month", Box::new(|| now().checked_add_months(Months::new(1)).unwrap_or_else(now))),
                    ("3 months", Box::new(|| now().checked_add_months(Months::new(3)).unwrap_or_else(now))),
                    ("6 months", Box::new(|| now().checked_add_months(Months::new(6)).unwrap_or_else(now))),
                    ("1 year", Box::new(|| now().checked_add_months(Months::new(12)).unwrap_or_else(now))),
                    ("Now (expire)", Box::new(now)),
                ];
                for (label, f) in presets.iter() {
                    if ui.button(*label).clicked() {
                        self.entry.times.expires = true;
                        self.entry.times.expiry = f();
                        ui.close_menu();
                    }
                }
            });
        });
        widgets::form_row(ui, lw, "Notes:", |ui| {
            let mut n = self.entry.notes().to_string();
            if self.show_notes {
                let mut te = egui::TextEdit::multiline(&mut n).desired_rows(10).desired_width(width - 32.0);
                if cfg.monospace_notes {
                    te = te.font(egui::TextStyle::Monospace);
                }
                if ui.add(te).changed() {
                    self.entry.set_value(NOTES, &n);
                }
            } else {
                ui.add_sized([width - 32.0, 120.0], egui::Label::new("●●●●●●"));
            }
            let eye = if self.show_notes { "password-show-off" } else { "password-show-on" };
            if widgets::icon_button(ui, icons, eye, 16.0, "Toggle notes visibility", true).clicked() {
                self.show_notes = !self.show_notes;
            }
        });
    }

    fn page_advanced(&mut self, ui: &mut Ui, icons: &mut Icons) -> Option<EditOutcome> {
        let mut out = None;
        widgets::section(ui, "Additional attributes");
        let custom_idx: Vec<usize> =
            self.entry.attributes.iter().enumerate().filter(|(_, a)| !is_standard_attribute(&a.key)).map(|(i, _)| i).collect();
        ui.horizontal_top(|ui| {
            egui::Frame::new()
                .fill(ui.visuals().extreme_bg_color)
                .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                .inner_margin(4)
                .show(ui, |ui| {
                    ui.set_width(200.0);
                    ui.set_min_height(160.0);
                    for i in &custom_idx {
                        let a = &self.entry.attributes[*i];
                        let label = if a.protected { format!("{} 🔒", a.key) } else { a.key.clone() };
                        if ui.selectable_label(self.sel_attr == Some(*i), label).clicked() {
                            self.sel_attr = Some(*i);
                            self.attr_reveal = false;
                        }
                    }
                });
            ui.vertical(|ui| {
                if let Some(i) = self.sel_attr.filter(|i| *i < self.entry.attributes.len() && custom_idx.contains(i)) {
                    let other_keys: Vec<String> =
                        self.entry.attributes.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, a)| a.key.clone()).collect();
                    let a = &mut self.entry.attributes[i];
                    ui.horizontal(|ui| {
                        ui.label("Name:");
                        let mut k = a.key.clone();
                        if ui.add(egui::TextEdit::singleline(&mut k).desired_width(220.0)).changed()
                            && !k.is_empty()
                            && !is_standard_attribute(&k)
                            && !other_keys.contains(&k)
                        {
                            a.key = k;
                        }
                        ui.checkbox(&mut a.protected, "Protect");
                    });
                    if a.protected && !self.attr_reveal {
                        ui.horizontal(|ui| {
                            ui.label("●●●●●● (protected)");
                            if ui.button("Reveal").clicked() {
                                self.attr_reveal = true;
                            }
                        });
                    } else {
                        let te = egui::TextEdit::multiline(&mut a.value).desired_rows(5).desired_width(f32::INFINITY);
                        if a.protected {
                            widgets::secret_edit(ui, te);
                        } else {
                            ui.add(te);
                        }
                    }
                } else {
                    ui.label(RichText::new("Select an attribute to edit it").weak());
                }
                ui.horizontal(|ui| {
                    if ui.button("Add").clicked() {
                        let mut n = 1;
                        let mut name = "Attribute".to_string();
                        while self.entry.has(&name) {
                            n += 1;
                            name = format!("Attribute {n}");
                        }
                        self.entry.set(&name, "", false);
                        self.sel_attr = Some(self.entry.attributes.len() - 1);
                    }
                    if ui.add_enabled(self.sel_attr.is_some(), egui::Button::new("Remove")).clicked() {
                        if let Some(i) = self.sel_attr.take() {
                            if i < self.entry.attributes.len() && !is_standard_attribute(&self.entry.attributes[i].key) {
                                self.entry.attributes.remove(i);
                            }
                        }
                    }
                });
            });
        });

        widgets::section(ui, "Attachments");
        ui.horizontal_top(|ui| {
            egui::Frame::new()
                .fill(ui.visuals().extreme_bg_color)
                .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                .inner_margin(4)
                .show(ui, |ui| {
                    ui.set_width(360.0);
                    ui.set_min_height(120.0);
                    let mut finished_rename = false;
                    for (i, a) in self.entry.attachments.iter().enumerate() {
                        if let Some((ri, name)) = &mut self.rename_att {
                            if *ri == i {
                                finished_rename = ui.text_edit_singleline(name).lost_focus();
                                continue;
                            }
                        }
                        let r = ui.add(
                            egui::Button::image_and_text(
                                icons.action(ui.ctx(), "paperclip", 14.0),
                                format!("{}  ({})", a.name, human_size(a.data.len())),
                            )
                            .frame(false)
                            .selected(self.sel_att == Some(i)),
                        );
                        if r.clicked() {
                            self.sel_att = Some(i);
                        }
                        if r.double_clicked() {
                            self.rename_att = Some((i, a.name.clone()));
                        }
                    }
                    if self.entry.attachments.is_empty() {
                        ui.label(RichText::new("No attachments").weak());
                    }
                    if finished_rename {
                        if let Some((i, name)) = self.rename_att.take() {
                            let name = name.trim().to_string();
                            let taken = self.entry.attachments.iter().enumerate().any(|(j, x)| j != i && x.name == name);
                            if !name.is_empty() && !taken {
                                self.entry.attachments[i].name = name;
                            }
                        }
                    }
                });
            ui.vertical(|ui| {
                if ui.button("Add…").clicked() {
                    out = Some(EditOutcome::File(FileAction::AddAttachment));
                }
                let sel = self.sel_att.filter(|i| *i < self.entry.attachments.len());
                if ui.add_enabled(sel.is_some(), egui::Button::new("Remove")).clicked() {
                    if let Some(i) = sel {
                        self.entry.attachments.remove(i);
                        self.sel_att = None;
                    }
                }
                if ui.add_enabled(sel.is_some(), egui::Button::new("Rename")).clicked() {
                    if let Some(i) = sel {
                        self.rename_att = Some((i, self.entry.attachments[i].name.clone()));
                    }
                }
                if ui.add_enabled(sel.is_some(), egui::Button::new("Save…")).clicked() {
                    if let Some(i) = sel {
                        let a = &self.entry.attachments[i];
                        out = Some(EditOutcome::File(FileAction::SaveAttachment(a.name.clone(), a.data.clone())));
                    }
                }
            });
        });

        widgets::section(ui, "Colors");
        ui.horizontal(|ui| {
            for (label, field) in [("Foreground Color:", 0), ("Background Color:", 1)] {
                let s = if field == 0 { &mut self.entry.foreground_color } else { &mut self.entry.background_color };
                let mut enabled = !s.is_empty();
                ui.label(label);
                if ui.checkbox(&mut enabled, "").changed() {
                    *s = if enabled { "#808080".into() } else { String::new() };
                }
                if enabled {
                    let mut c = widgets::parse_color(s).unwrap_or(egui::Color32::GRAY);
                    if ui.color_edit_button_srgba(&mut c).changed() {
                        *s = widgets::color_to_hex(c);
                    }
                }
                ui.add_space(20.0);
            }
        });
        ui.add_space(6.0);
        ui.checkbox(&mut self.entry.quality_check, "Include this entry in password health reports");
        out
    }

    fn page_autotype(&mut self, ui: &mut Ui, icons: &mut Icons) {
        widgets::message_banner(ui, icons, MsgKind::Info, "Auto-Type cannot be performed on Wayland (same limitation as KeePassXC); settings are kept in the database for other platforms.");
        let at = &mut self.entry.auto_type;
        ui.checkbox(&mut at.enabled, "Enable Auto-Type for this entry");
        ui.add_enabled_ui(at.enabled, |ui| {
            let mut custom = !at.default_sequence.is_empty();
            if ui.radio(!custom, "Inherit default Auto-Type sequence from the group").clicked() {
                at.default_sequence.clear();
                custom = false;
            }
            ui.horizontal(|ui| {
                if ui.radio(custom, "Use custom Auto-Type sequence:").clicked() && !custom {
                    at.default_sequence = "{USERNAME}{TAB}{PASSWORD}{ENTER}".into();
                }
                ui.add_enabled(custom, egui::TextEdit::singleline(&mut at.default_sequence).desired_width(320.0));
            });
            widgets::section(ui, "Window Associations");
            ui.horizontal_top(|ui| {
                egui::Frame::new()
                    .fill(ui.visuals().extreme_bg_color)
                    .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                    .inner_margin(4)
                    .show(ui, |ui| {
                        ui.set_width(300.0);
                        ui.set_min_height(120.0);
                        for (i, a) in at.associations.iter().enumerate() {
                            if ui
                                .selectable_label(self.sel_assoc == Some(i), if a.window.is_empty() { "(empty)" } else { &a.window })
                                .clicked()
                            {
                                self.sel_assoc = Some(i);
                            }
                        }
                    });
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        if ui.button("+").on_hover_text("Add new window association").clicked() {
                            at.associations.push(Association { window: String::new(), sequence: String::new() });
                            self.sel_assoc = Some(at.associations.len() - 1);
                        }
                        if ui
                            .add_enabled(self.sel_assoc.is_some(), egui::Button::new("−"))
                            .on_hover_text("Remove selected window association")
                            .clicked()
                        {
                            if let Some(i) = self.sel_assoc.take() {
                                if i < at.associations.len() {
                                    at.associations.remove(i);
                                }
                            }
                        }
                    });
                    if let Some(i) = self.sel_assoc.filter(|i| *i < at.associations.len()) {
                        let a = &mut at.associations[i];
                        ui.label("Window title:");
                        ui.add(egui::TextEdit::singleline(&mut a.window).desired_width(280.0));
                        ui.label("Use a specific sequence for this association:");
                        ui.add(egui::TextEdit::singleline(&mut a.sequence).desired_width(280.0));
                    }
                });
            });
        });
    }

    fn page_properties(&mut self, ui: &mut Ui) {
        egui::Grid::new("entry-props").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
            form_label(ui, "Created:");
            ui.label(widgets::fmt_time_long(&self.entry.times.creation));
            ui.end_row();
            form_label(ui, "Modified:");
            ui.label(widgets::fmt_time_long(&self.entry.times.last_modification));
            ui.end_row();
            form_label(ui, "Accessed:");
            ui.label(widgets::fmt_time_long(&self.entry.times.last_access));
            ui.end_row();
            form_label(ui, "Usage count:");
            ui.label(self.entry.times.usage_count.to_string());
            ui.end_row();
            form_label(ui, "Uuid:");
            ui.add(egui::Label::new(RichText::new(self.entry.uuid.simple().to_string().to_uppercase()).monospace()).selectable(true));
            ui.end_row();
        });
        widgets::section(ui, "Plugin Data");
        let mut remove = None;
        egui::Grid::new("entry-cdata").num_columns(3).striped(true).spacing([12.0, 4.0]).show(ui, |ui| {
            ui.label(RichText::new("Key").strong());
            ui.label(RichText::new("Value").strong());
            ui.label("");
            ui.end_row();
            for (i, c) in self.entry.custom_data.iter().enumerate() {
                ui.label(&c.key);
                ui.add(egui::Label::new(&c.value).truncate());
                if ui.small_button("Remove").clicked() {
                    remove = Some(i);
                }
                ui.end_row();
            }
        });
        if let Some(i) = remove {
            self.entry.custom_data.remove(i);
        }
    }

    fn page_history(&mut self, ui: &mut Ui) {
        let mut restore = None;
        let mut delete = None;
        let mut delete_all = false;
        let mut show = None;
        egui_extras::TableBuilder::new(ui)
            .id_salt("history-table")
            .striped(true)
            .sense(Sense::click())
            .column(egui_extras::Column::initial(160.0))
            .column(egui_extras::Column::initial(180.0))
            .column(egui_extras::Column::initial(150.0))
            .column(egui_extras::Column::remainder())
            .max_scroll_height(300.0)
            .header(22.0, |mut h| {
                for t in ["Last modified", "Title", "Username", "URL"] {
                    h.col(|ui| {
                        ui.strong(t);
                    });
                }
            })
            .body(|body| {
                let n = self.entry.history.len();
                body.rows(22.0, n, |mut row| {
                    let i = n - 1 - row.index();
                    let h = &self.entry.history[i];
                    row.set_selected(self.sel_hist == Some(i));
                    row.col(|ui| {
                        ui.label(fmt_time(&h.times.last_modification));
                    });
                    row.col(|ui| {
                        ui.label(h.title());
                    });
                    row.col(|ui| {
                        ui.label(h.username());
                    });
                    row.col(|ui| {
                        ui.label(h.url());
                    });
                    let r = row.response();
                    if r.clicked() {
                        self.sel_hist = Some(i);
                    }
                    if r.double_clicked() {
                        show = Some(i);
                    }
                });
            });
        ui.horizontal(|ui| {
            let sel = self.sel_hist.filter(|i| *i < self.entry.history.len());
            if ui.add_enabled(sel.is_some(), egui::Button::new("Show")).clicked() {
                show = sel;
            }
            if ui.add_enabled(sel.is_some(), egui::Button::new("Restore")).clicked() {
                restore = sel;
            }
            if ui.add_enabled(sel.is_some(), egui::Button::new("Delete")).clicked() {
                delete = sel;
            }
            if ui.add_enabled(!self.entry.history.is_empty(), egui::Button::new("Delete all")).clicked() {
                delete_all = true;
            }
        });
        if let Some(i) = show {
            self.viewing_history = Some(Box::new(EntryEditor::history_view(self.entry.history[i].clone())));
        }
        if let Some(i) = restore {
            let hist = self.entry.history.clone();
            let mut restored = self.entry.history[i].clone();
            restored.history = hist;
            restored.uuid = self.entry.uuid;
            self.tags = restored.tags_string();
            self.entry = restored;
        }
        if let Some(i) = delete {
            self.entry.history.remove(i);
            self.sel_hist = None;
        }
        if delete_all {
            self.entry.history.clear();
            self.sel_hist = None;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Group editor
// ---------------------------------------------------------------------------------------------

pub struct GroupEditor {
    pub delete_icon: Option<Uuid>,
    pub group: Group,
    pub is_new: bool,
    pub parent: Uuid,
    page: usize,
    header: String,
}

fn tri_state(ui: &mut Ui, id: &str, v: &mut Option<bool>) {
    let label = match v {
        None => "Inherit from parent group",
        Some(true) => "Enable",
        Some(false) => "Disable",
    };
    egui::ComboBox::from_id_salt(id).selected_text(label).width(220.0).show_ui(ui, |ui| {
        ui.selectable_value(v, None, "Inherit from parent group");
        ui.selectable_value(v, Some(true), "Enable");
        ui.selectable_value(v, Some(false), "Disable");
    });
}

impl GroupEditor {
    pub fn new(db: &Database, mut group: Group, is_new: bool, parent: Uuid) -> GroupEditor {
        // Only the group's own properties are edited; children stay in the database.
        group.groups.clear();
        group.entries.clear();
        let path = db.root.path_to(parent).map(|p| p.join(" › ")).unwrap_or_default();
        let header = if is_new { format!("Add group › {path}") } else { path.to_string() };
        GroupEditor { delete_icon: None, group, is_new, parent, page: 0, header }
    }

    pub fn add_custom_icon(&mut self, db: &mut Database, data: &[u8], name: &str) {
        if let Some(u) = add_custom_icon_to_db(db, data, name) {
            self.group.custom_icon = Some(u);
        }
    }

    pub fn ui(&mut self, ui: &mut Ui, icons: &mut Icons, db: &Database) -> EditOutcome {
        let mut out = EditOutcome::None;
        widgets::page_header(ui, if self.is_new { "Add group" } else { "Edit group" }, &format!("- {}", self.header));
        let pages = [("document-edit", "Group"), ("preferences-desktop-icons", "Icon"), ("document-properties", "Properties")];
        let avail = ui.available_height() - 44.0;
        ui.horizontal_top(|ui| {
            ui.allocate_ui(Vec2::new(140.0, avail), |ui| widgets::category_list(ui, icons, &pages, &mut self.page));
            widgets::vsep(ui, avail);
            ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), avail), egui::Layout::top_down(egui::Align::LEFT), |ui| {
                egui::ScrollArea::vertical().id_salt("group-edit-scroll").auto_shrink([false, false]).show(ui, |ui| match self.page {
                    0 => {
                        let width = (ui.available_width() - 160.0).max(300.0);
                        egui::Grid::new("group-main").num_columns(2).spacing([10.0, 8.0]).min_col_width(120.0).show(ui, |ui| {
                            form_label(ui, "Name:");
                            let r = ui.add(egui::TextEdit::singleline(&mut self.group.name).desired_width(width));
                            if self.is_new && self.group.name.is_empty() && !r.has_focus() {
                                r.request_focus();
                            }
                            ui.end_row();
                            form_label(ui, "Notes:");
                            ui.add(egui::TextEdit::multiline(&mut self.group.notes).desired_rows(5).desired_width(width));
                            ui.end_row();
                            form_label(ui, "Tags:");
                            ui.add(egui::TextEdit::singleline(&mut self.group.tags).desired_width(width));
                            ui.end_row();
                            form_label(ui, "Expires:");
                            ui.horizontal(|ui| {
                                ui.checkbox(&mut self.group.times.expires, "");
                                let en = self.group.times.expires;
                                widgets::datetime_edit(ui, &mut self.group.times.expiry, en);
                            });
                            ui.end_row();
                            form_label(ui, "Search:");
                            tri_state(ui, "grp-search", &mut self.group.enable_searching);
                            ui.end_row();
                            form_label(ui, "Auto-Type:");
                            tri_state(ui, "grp-autotype", &mut self.group.enable_auto_type);
                            ui.end_row();
                            form_label(ui, "Default sequence:");
                            ui.vertical(|ui| {
                                let mut custom = !self.group.default_auto_type_sequence.is_empty();
                                if ui.radio(!custom, "Inherit default Auto-Type sequence from parent").clicked() {
                                    self.group.default_auto_type_sequence.clear();
                                    custom = false;
                                }
                                ui.horizontal(|ui| {
                                    if ui.radio(custom, "Set default Auto-Type sequence").clicked() && !custom {
                                        self.group.default_auto_type_sequence = "{USERNAME}{TAB}{PASSWORD}{ENTER}".into();
                                    }
                                    ui.add_enabled(
                                        custom,
                                        egui::TextEdit::singleline(&mut self.group.default_auto_type_sequence).desired_width(260.0),
                                    );
                                });
                            });
                            ui.end_row();
                        });
                    }
                    1 => match icon_page(ui, icons, db, &mut self.group.icon_id, &mut self.group.custom_icon, DEFAULT_GROUP_ICON) {
                        IconOutcome::Add => out = EditOutcome::File(FileAction::AddCustomIcon),
                        IconOutcome::Delete(u) => self.delete_icon = Some(u),
                        IconOutcome::None => {}
                    },
                    _ => {
                        egui::Grid::new("group-props").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                            form_label(ui, "Created:");
                            ui.label(widgets::fmt_time_long(&self.group.times.creation));
                            ui.end_row();
                            form_label(ui, "Modified:");
                            ui.label(widgets::fmt_time_long(&self.group.times.last_modification));
                            ui.end_row();
                            form_label(ui, "Accessed:");
                            ui.label(widgets::fmt_time_long(&self.group.times.last_access));
                            ui.end_row();
                            form_label(ui, "Uuid:");
                            ui.add(
                                egui::Label::new(RichText::new(self.group.uuid.simple().to_string().to_uppercase()).monospace())
                                    .selectable(true),
                            );
                            ui.end_row();
                        });
                        widgets::section(ui, "Plugin Data");
                        let mut remove = None;
                        for (i, c) in self.group.custom_data.iter().enumerate() {
                            ui.horizontal(|ui| {
                                ui.label(&c.key);
                                ui.label(RichText::new(&c.value).weak());
                                if ui.small_button("Remove").clicked() {
                                    remove = Some(i);
                                }
                            });
                        }
                        if let Some(i) = remove {
                            self.group.custom_data.remove(i);
                        }
                    }
                });
            });
        });
        ui.separator();
        let b = bottom_buttons(ui, !self.is_new, false);
        if !matches!(b, EditOutcome::None) {
            out = b;
        }
        if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            out = EditOutcome::Cancel;
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------
// Integration with the app
// ---------------------------------------------------------------------------------------------

impl KpApp {
    pub fn draw_entry_editor(&mut self, ctx: &Context) {
        let cur = self.cur;
        let cfg = self.cfg.clone();
        let mut outcome = EditOutcome::None;
        {
            let Self { tabs, icons, .. } = self;
            let Some(o) = tabs[cur].open_mut() else { return };
            let View::EditEntry(ed) = &mut o.view else { return };
            egui::CentralPanel::default().show(ctx, |ui| {
                if let Some(h) = &mut ed.viewing_history {
                    if let EditOutcome::Cancel = h.ui(ui, icons, &o.db, &cfg) {
                        ed.viewing_history = None;
                    }
                } else {
                    outcome = ed.ui(ui, icons, &o.db, &cfg);
                }
            });
            if let Some(u) = ed.delete_icon.take() {
                delete_custom_icon(&mut o.db, u);
                icons.forget_custom(u);
                o.modified = true;
            }
        }
        match outcome {
            EditOutcome::None => {}
            EditOutcome::File(fa) => self.open_file_dialog(fa),
            EditOutcome::Copy(p) => self.copy(ctx, &p, "Password"),
            EditOutcome::Cancel => {
                if let Some(o) = self.tabs[cur].open_mut() {
                    o.view = View::Browse;
                }
            }
            EditOutcome::Ok | EditOutcome::Apply => {
                let close = matches!(outcome, EditOutcome::Ok);
                let mut changed = false;
                if let Some(o) = self.tabs[cur].open_mut() {
                    if let View::EditEntry(ed) = &mut o.view {
                        ed.finalize();
                        let e = ed.entry.clone();
                        if ed.is_new {
                            let mut e = e;
                            e.times = Times::default();
                            if let Some(g) = o.db.root.find_group_mut(ed.group) {
                                g.entries.push(e.clone());
                            }
                            ed.is_new = false;
                            ed.entry = e;
                            changed = true;
                        } else if ed.entry != ed.original {
                            o.db.update_entry(e);
                            if let Some(updated) = o.db.root.find_entry(ed.entry.uuid) {
                                ed.entry = updated.clone();
                            }
                            changed = true;
                        }
                        ed.original = ed.entry.clone();
                        let uuid = ed.entry.uuid;
                        if close {
                            o.view = View::Browse;
                            o.selected = vec![uuid];
                            o.scroll_to_selected = true;
                        }
                    }
                }
                if changed {
                    self.changed(cur);
                }
            }
        }
    }

    pub fn draw_group_editor(&mut self, ctx: &Context) {
        let cur = self.cur;
        let mut outcome = EditOutcome::None;
        {
            let Self { tabs, icons, .. } = self;
            let Some(o) = tabs[cur].open_mut() else { return };
            let View::EditGroup(ed) = &mut o.view else { return };
            egui::CentralPanel::default().show(ctx, |ui| {
                outcome = ed.ui(ui, icons, &o.db);
            });
            if let Some(u) = ed.delete_icon.take() {
                delete_custom_icon(&mut o.db, u);
                icons.forget_custom(u);
                o.modified = true;
            }
        }
        match outcome {
            EditOutcome::None | EditOutcome::Copy(_) => {}
            EditOutcome::File(fa) => self.open_file_dialog(fa),
            EditOutcome::Cancel => {
                if let Some(o) = self.tabs[cur].open_mut() {
                    o.view = View::Browse;
                }
            }
            EditOutcome::Ok | EditOutcome::Apply => {
                let close = matches!(outcome, EditOutcome::Ok);
                let mut changed = false;
                if let Some(o) = self.tabs[cur].open_mut() {
                    if let View::EditGroup(ed) = &mut o.view {
                        if ed.group.name.trim().is_empty() {
                            o.notify("The group name cannot be empty.", MsgKind::Error);
                            return;
                        }
                        let mut g = ed.group.clone();
                        if ed.is_new {
                            g.times = Times::default();
                            let uuid = g.uuid;
                            if let Some(p) = o.db.root.find_group_mut(ed.parent) {
                                p.groups.push(g);
                                p.is_expanded = true;
                            }
                            ed.is_new = false;
                            o.group = uuid;
                            changed = true;
                        } else if let Some(existing) = o.db.root.find_group_mut(g.uuid) {
                            // keep children as they are in the database
                            g.groups = std::mem::take(&mut existing.groups);
                            g.entries = std::mem::take(&mut existing.entries);
                            if g != *existing {
                                g.times.last_modification = now();
                                changed = true;
                            }
                            *existing = g;
                        }
                        if close {
                            o.view = View::Browse;
                        }
                    }
                }
                if changed {
                    self.changed(cur);
                }
            }
        }
    }
}
