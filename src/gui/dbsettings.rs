//! Database settings (General / Security / Encryption / Maintenance).

use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};

use egui::{Context, RichText, Ui, Vec2};
use zeroize::Zeroizing;

use super::app::*;
use super::icons::Icons;
use super::widgets::{self, form_label, MsgKind};
use keerust::core::model::*;
use keerust::crypto::{Cipher, Kdf};
use keerust::format::keys::CompositeKey;

pub struct DbSettingsEditor {
    page: usize,
    name: String,
    description: String,
    default_username: String,
    compression: bool,
    history_items_on: bool,
    history_items: i32,
    history_size_on: bool,
    history_size_mib: i64,
    recycle_bin: bool,
    // credentials
    change_password: bool,
    new_password: Zeroizing<String>,
    confirm_password: Zeroizing<String>,
    show_pw: bool,
    remove_password: bool,
    new_keyfile: Option<PathBuf>,
    remove_keyfile: bool,
    has_password: bool,
    has_keyfile: bool,
    // encryption
    cipher: Cipher,
    kdf: Kdf,
    advanced: bool,
    decrypt_ms: u32,
    bench: Option<Receiver<u64>>,
    error: Option<String>,
    unused_icons: usize,
}

impl DbSettingsEditor {
    pub fn new(db: &Database, page: usize) -> DbSettingsEditor {
        let m = &db.meta;
        let used: std::collections::HashSet<uuid::Uuid> = db
            .root
            .all_groups()
            .iter()
            .filter_map(|g| g.custom_icon)
            .chain(
                db.root
                    .all_entries()
                    .iter()
                    .flat_map(|e| std::iter::once(e.custom_icon).chain(e.history.iter().map(|h| h.custom_icon)))
                    .flatten(),
            )
            .collect();
        DbSettingsEditor {
            page,
            name: m.database_name.clone(),
            description: m.database_description.clone(),
            default_username: m.default_username.clone(),
            compression: db.settings.compression,
            history_items_on: m.history_max_items >= 0,
            history_items: if m.history_max_items >= 0 { m.history_max_items } else { DEFAULT_HISTORY_MAX_ITEMS },
            history_size_on: m.history_max_size >= 0,
            history_size_mib: if m.history_max_size >= 0 { (m.history_max_size / 1024 / 1024).max(1) } else { 6 },
            recycle_bin: m.recycle_bin_enabled,
            change_password: false,
            new_password: Zeroizing::default(),
            confirm_password: Zeroizing::default(),
            show_pw: false,
            remove_password: false,
            new_keyfile: None,
            remove_keyfile: false,
            has_password: db.key.has_password(),
            has_keyfile: db.key.has_keyfile(),
            cipher: db.settings.cipher,
            kdf: db.settings.kdf.clone(),
            advanced: true,
            decrypt_ms: 1000,
            bench: None,
            error: None,
            unused_icons: db.meta.custom_icons.iter().filter(|c| !used.contains(&c.uuid)).count(),
        }
    }

    pub fn key_file_chosen(&mut self, p: &Path, create: bool) {
        if create {
            if let Err(e) = write_private(p, &keerust::format::keys::generate_keyfile()) {
                self.error = Some(format!("Could not create key file: {e}"));
                return;
            }
        }
        self.new_keyfile = Some(p.to_path_buf());
        self.remove_keyfile = false;
    }

    fn start_benchmark(&mut self) {
        let kdf = self.kdf.clone();
        let ms = self.decrypt_ms as u64;
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let _ = tx.send(kdf.benchmark(ms));
        });
        self.bench = Some(rx);
    }

    fn ui(&mut self, ui: &mut Ui, icons: &mut Icons) -> (bool, bool, Option<FileAction>) {
        let mut ok = false;
        let mut cancel = false;
        let mut file = None;
        if let Some(rx) = &self.bench {
            if let Ok(r) = rx.try_recv() {
                self.kdf.set_rounds(r);
                self.bench = None;
            } else {
                ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
            }
        }
        widgets::page_header(ui, "Database Settings", "");
        let pages = [
            ("document-edit", "General"),
            ("database-change-key", "Security"),
            ("object-locked", "Encryption"),
            ("hammer-wrench", "Maintenance"),
        ];
        let avail = ui.available_height() - 44.0;
        ui.horizontal_top(|ui| {
            ui.allocate_ui(Vec2::new(140.0, avail), |ui| widgets::category_list(ui, icons, &pages, &mut self.page));
            widgets::vsep(ui, avail);
            ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), avail), egui::Layout::top_down(egui::Align::LEFT), |ui| {
                egui::ScrollArea::vertical().id_salt("dbs-scroll").auto_shrink([false, false]).show(ui, |ui| {
                    if let Some(e) = self.error.clone() {
                        if widgets::message_banner(ui, icons, MsgKind::Error, &e) {
                            self.error = None;
                        }
                    }
                    match self.page {
                        0 => self.general(ui),
                        1 => file = self.security(ui, icons),
                        2 => self.encryption(ui),
                        _ => self.maintenance(ui),
                    }
                });
            });
        });
        ui.separator();
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.add_sized([80.0, 28.0], egui::Button::new("Cancel")).clicked() {
                cancel = true;
            }
            if ui
                .add_enabled(self.bench.is_none(), egui::Button::new(RichText::new("OK").strong()).min_size(Vec2::new(80.0, 28.0)))
                .clicked()
            {
                ok = true;
            }
        });
        if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            cancel = true;
        }
        (ok, cancel, file)
    }

    fn general(&mut self, ui: &mut Ui) {
        widgets::section(ui, "Database Meta Data");
        egui::Grid::new("dbs-general").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
            form_label(ui, "Database name:");
            ui.add(egui::TextEdit::singleline(&mut self.name).desired_width(380.0));
            ui.end_row();
            form_label(ui, "Database description:");
            ui.add(egui::TextEdit::multiline(&mut self.description).desired_rows(3).desired_width(380.0));
            ui.end_row();
            form_label(ui, "Default username:");
            ui.add(egui::TextEdit::singleline(&mut self.default_username).desired_width(380.0));
            ui.end_row();
        });
        widgets::section(ui, "History Settings");
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.history_items_on, "Max. history items:");
            ui.add_enabled(self.history_items_on, egui::DragValue::new(&mut self.history_items).range(0..=1000));
        });
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.history_size_on, "Max. history size:");
            ui.add_enabled(self.history_size_on, egui::DragValue::new(&mut self.history_size_mib).range(1..=1024).suffix(" MiB"));
        });
        widgets::section(ui, "Additional Database Settings");
        ui.checkbox(&mut self.recycle_bin, "Use recycle bin");
        ui.checkbox(&mut self.compression, "Enable compression (recommended)");
    }

    fn security(&mut self, ui: &mut Ui, icons: &mut Icons) -> Option<FileAction> {
        let mut file = None;
        widgets::section(ui, "Password");
        if self.has_password && !self.change_password && !self.remove_password {
            ui.horizontal(|ui| {
                ui.label("A password is set for this database.");
                if ui.button("Change Password").clicked() {
                    self.change_password = true;
                }
                if ui.add_enabled(self.has_keyfile || self.new_keyfile.is_some(), egui::Button::new("Remove Password")).clicked() {
                    self.remove_password = true;
                }
            });
        } else if self.remove_password {
            ui.horizontal(|ui| {
                ui.colored_label(ui.visuals().warn_fg_color, "The password will be removed.");
                if ui.button("Undo").clicked() {
                    self.remove_password = false;
                }
            });
        } else {
            egui::Grid::new("dbs-pw").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
                form_label(ui, "Enter password:");
                ui.vertical(|ui| {
                    let (_, gen) = widgets::password_field(ui, icons, &mut self.new_password, &mut self.show_pw, "", true, 380.0);
                    if gen {
                        let g = keerust::core::generator::PasswordOptions::default();
                        self.new_password = Zeroizing::new(g.generate());
                        self.confirm_password = self.new_password.clone();
                        self.show_pw = true;
                    }
                    widgets::quality_bar(ui, &self.new_password, 316.0);
                });
                ui.end_row();
                form_label(ui, "Confirm password:");
                widgets::secret_edit(
                    ui,
                    egui::TextEdit::singleline(&mut *self.confirm_password).password(!self.show_pw).desired_width(316.0),
                );
                ui.end_row();
            });
            if !self.confirm_password.is_empty() && self.new_password != self.confirm_password {
                ui.colored_label(ui.visuals().error_fg_color, "Passwords do not match.");
            }
            if self.has_password && ui.button("Cancel password change").clicked() {
                self.change_password = false;
                self.new_password.clear();
                self.confirm_password.clear();
            }
        }
        widgets::section(ui, "Key File");
        ui.label(RichText::new("You can add a key file containing random bytes for additional security. You must keep it secret and never lose it or you will be locked out!").small());
        ui.add_space(4.0);
        let state = if let Some(p) = &self.new_keyfile {
            format!("New key file: {}", p.display())
        } else if self.remove_keyfile {
            "The key file will be removed.".into()
        } else if self.has_keyfile {
            "A key file is set for this database.".into()
        } else {
            "No key file is set.".into()
        };
        ui.label(state);
        ui.horizontal(|ui| {
            if ui.button("Browse…").clicked() {
                file = Some(FileAction::SettingsKeyFile);
            }
            if ui.button("Generate…").clicked() {
                file = Some(FileAction::SettingsCreateKeyFile);
            }
            if ui.add_enabled(self.has_keyfile || self.new_keyfile.is_some(), egui::Button::new("Remove key file")).clicked() {
                self.new_keyfile = None;
                self.remove_keyfile = true;
            }
        });
        widgets::section(ui, "Hardware Key");
        ui.label(RichText::new("YubiKey challenge-response is not available in this pure-Rust offline edition.").weak());
        file
    }

    fn encryption(&mut self, ui: &mut Ui) {
        widgets::section(ui, "Encryption Settings");
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.advanced, false, "Simple");
            ui.selectable_value(&mut self.advanced, true, "Advanced");
        });
        ui.add_space(6.0);
        if !self.advanced {
            ui.horizontal(|ui| {
                ui.label("Decryption time:");
                let mut secs = self.decrypt_ms as f32 / 1000.0;
                if ui.add(egui::Slider::new(&mut secs, 0.1..=5.0).step_by(0.1).suffix(" s")).changed() {
                    self.decrypt_ms = (secs * 1000.0) as u32;
                }
                if ui.add_enabled(self.bench.is_none(), egui::Button::new("Apply")).clicked() {
                    self.start_benchmark();
                }
            });
            ui.label(RichText::new("Higher values offer more protection, but opening the database will take longer.").small().weak());
        } else {
            egui::Grid::new("dbs-enc").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
                form_label(ui, "Database format:");
                let v3 = matches!(self.kdf, Kdf::Aes { kdbx4: false, .. });
                ui.label(if v3 { "KDBX 3.1" } else { "KDBX 4 (recommended)" });
                ui.end_row();
                form_label(ui, "Encryption Algorithm:");
                egui::ComboBox::from_id_salt("dbs-cipher").selected_text(self.cipher.name()).width(260.0).show_ui(ui, |ui| {
                    for c in Cipher::SELECTABLE {
                        ui.selectable_value(&mut self.cipher, c, c.name());
                    }
                });
                ui.end_row();
                form_label(ui, "Key Derivation Function:");
                let cur = self.kdf.name();
                egui::ComboBox::from_id_salt("dbs-kdf").selected_text(cur).width(260.0).show_ui(ui, |ui| {
                    let opts = [
                        Kdf::default_argon2id(),
                        {
                            let mut k = Kdf::default_argon2id();
                            if let Kdf::Argon2 { id, .. } = &mut k {
                                *id = false;
                            }
                            k
                        },
                        Kdf::default_aes(true),
                        Kdf::default_aes(false),
                    ];
                    for o in opts {
                        if ui.selectable_label(o.name() == cur, o.name()).clicked() {
                            self.kdf = o;
                        }
                    }
                });
                ui.end_row();
                match &mut self.kdf {
                    Kdf::Aes { rounds, .. } => {
                        form_label(ui, "Transform rounds:");
                        ui.add(egui::DragValue::new(rounds).range(1..=u64::MAX / 2).speed(10000));
                        ui.end_row();
                    }
                    Kdf::Argon2 { memory, iterations, parallelism, .. } => {
                        form_label(ui, "Iterations:");
                        ui.add(egui::DragValue::new(iterations).range(1..=10000));
                        ui.end_row();
                        form_label(ui, "Memory Usage:");
                        let mut mib = (*memory / 1024 / 1024) as u32;
                        if ui.add(egui::DragValue::new(&mut mib).range(1..=4096).suffix(" MiB")).changed() {
                            *memory = mib as u64 * 1024 * 1024;
                        }
                        ui.end_row();
                        form_label(ui, "Parallelism:");
                        ui.add(egui::DragValue::new(parallelism).range(1..=64).suffix(" thread(s)"));
                        ui.end_row();
                    }
                }
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.add_enabled(self.bench.is_none(), egui::Button::new("Benchmark 1-second delay")).clicked() {
                    self.decrypt_ms = 1000;
                    self.start_benchmark();
                }
            });
            if self.cipher == Cipher::ChaCha20 && matches!(self.kdf, Kdf::Aes { kdbx4: false, .. }) {
                ui.colored_label(ui.visuals().warn_fg_color, "ChaCha20 requires KDBX 4; the database will be saved as KDBX 4.");
            }
        }
        if self.bench.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Benchmarking…");
            });
        }
    }

    fn maintenance(&mut self, ui: &mut Ui) {
        widgets::section(ui, "Maintenance");
        ui.label(format!("{} custom icon(s) are not used by any entry or group.", self.unused_icons));
        ui.label(RichText::new("Unused custom icons will be removed when you press OK.").small().weak());
    }

    /// Apply edits to the database. Returns an error message for invalid input.
    fn apply(&mut self, db: &mut Database) -> Result<(), String> {
        // Credentials. The password fields are shown when there is no password yet or the
        // user clicked "Change Password"; an empty field leaves the password unchanged.
        let editing_password = self.change_password || !self.has_password;
        let new_password = (editing_password && !self.remove_password && !self.new_password.is_empty()).then_some(&self.new_password);
        if new_password.is_some_and(|p| *p != self.confirm_password) {
            return Err("Passwords do not match.".into());
        }
        let mut key: CompositeKey = db.key.clone();
        let mut cred_changed = false;
        if self.remove_password {
            key.set_password(None);
            cred_changed = true;
        } else if let Some(p) = new_password {
            key.set_password(Some(p));
            cred_changed = true;
        }
        if self.remove_keyfile {
            key.set_keyfile(None).map_err(|e| e.to_string())?;
            cred_changed = true;
        }
        if let Some(p) = &self.new_keyfile {
            key.set_keyfile(Some(p)).map_err(|e| e.to_string())?;
            cred_changed = true;
        }
        if key.is_empty() {
            return Err("You must have at least a password or a key file.".into());
        }
        if cred_changed {
            db.key = key;
            db.meta.master_key_changed = Some(now());
            db.kdf_cache = None;
        }
        let m = &mut db.meta;
        let t = Some(now());
        if m.database_name != self.name {
            m.database_name = self.name.clone();
            m.database_name_changed = t;
        }
        if m.database_description != self.description {
            m.database_description = self.description.clone();
            m.database_description_changed = t;
        }
        if m.default_username != self.default_username {
            m.default_username = self.default_username.clone();
            m.default_username_changed = t;
        }
        m.history_max_items = if self.history_items_on { self.history_items } else { -1 };
        m.history_max_size = if self.history_size_on { self.history_size_mib * 1024 * 1024 } else { -1 };
        if m.recycle_bin_enabled != self.recycle_bin {
            m.recycle_bin_enabled = self.recycle_bin;
            m.recycle_bin_changed = t;
        }
        m.settings_changed = t;
        db.settings.compression = self.compression;
        db.settings.cipher = self.cipher;
        if db.settings.kdf != self.kdf {
            db.settings.kdf = self.kdf.clone();
        }
        db.apply_history_limits();
        db.purge_unused_icons();
        Ok(())
    }
}

impl KpApp {
    pub fn draw_db_settings(&mut self, ctx: &Context) {
        let cur = self.cur;
        let mut res = (false, false, None);
        {
            let Self { tabs, icons, .. } = self;
            let Some(o) = tabs[cur].open_mut() else { return };
            let View::Settings(ed) = &mut o.view else { return };
            egui::CentralPanel::default().show(ctx, |ui| {
                res = ed.ui(ui, icons);
            });
        }
        let (ok, cancel, file) = res;
        if let Some(f) = file {
            self.open_file_dialog(f);
        }
        if cancel {
            if let Some(o) = self.tabs[cur].open_mut() {
                o.view = View::Browse;
            }
        }
        if ok {
            let mut changed = false;
            if let Some(o) = self.tabs[cur].open_mut() {
                if let View::Settings(ed) = &mut o.view {
                    // KDF settings may need a (slow) re-derivation on save; that's expected.
                    let mut copy = o.db.clone();
                    match ed.apply(&mut copy) {
                        Ok(()) => {
                            o.db = copy;
                            o.view = View::Browse;
                            changed = true;
                        }
                        Err(e) => ed.error = Some(e),
                    }
                }
            }
            if changed {
                self.changed(cur);
                if let Some(o) = self.tabs[cur].open_mut() {
                    if !o.modified {
                        o.notify("Database settings saved.", MsgKind::Positive);
                    }
                }
            }
        }
    }
}
