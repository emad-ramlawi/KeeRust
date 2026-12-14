//! Modal dialogs: new-database wizard, imports, merge, TOTP, confirmations, about.

use std::path::PathBuf;
use std::sync::mpsc::channel;

use egui::{Align, Color32, ColorImage, Context, Layout, RichText, TextureHandle, TextureOptions, Ui, Vec2};
use uuid::Uuid;

use super::app::*;
use super::icons::Icons;
use super::widgets::{self, form_label, MsgKind};
use kpxc::core::model::*;
use kpxc::core::totp::{Algorithm, TotpSettings};
use kpxc::crypto::{Cipher, Kdf};
use kpxc::format::csv::{self as kcsv, CsvField};
use kpxc::format::kdbx;
use kpxc::format::keys::CompositeKey;

pub struct Wizard {
    page: usize,
    name: String,
    description: String,
    decrypt_ms: u32,
    advanced: bool,
    cipher: Cipher,
    kdf: Kdf,
    kdbx3: bool,
    password: String,
    confirm: String,
    show_pw: bool,
    keyfile: Option<PathBuf>,
    error: Option<String>,
    import: Option<Box<Database>>,
    what: String,
}

pub struct CsvImportDlg {
    path: PathBuf,
    data: Vec<u8>,
    delimiter: u8,
    header: bool,
    parsed: Option<kcsv::CsvData>,
    mapping: Vec<CsvField>,
    error: Option<String>,
}

pub struct CredDlg {
    kdb: bool,
    path: PathBuf,
    password: String,
    show_pw: bool,
    keyfile: Option<PathBuf>,
    same: bool,
    busy: bool,
    error: Option<String>,
}

pub struct TotpSetup {
    uuid: Uuid,
    secret: String,
    mode: u8, // 0 default, 1 steam, 2 custom
    algorithm: Algorithm,
    step: u64,
    digits: u32,
    existing: bool,
}

pub enum Modal {
    About,
    Shortcuts,
    UnsavedOnClose(usize, bool),
    UnsavedOnLock(usize),
    DeleteEntries { uuids: Vec<Uuid>, titles: Vec<String>, permanent: bool, references: usize },
    DeleteGroup { uuid: Uuid, name: String, permanent: bool },
    EmptyRecycleBin,
    CloneEntry { uuid: Uuid, suffix: bool, references: bool, history: bool },
    ShowTotp(Uuid),
    TotpQr(Uuid, Option<TextureHandle>),
    TotpSetup(Box<TotpSetup>),
    ExportWarning(FileAction),
    Wizard(Box<Wizard>),
    Merge(Box<CredDlg>),
    Kdb1(Box<CredDlg>),
    CsvImport(Box<CsvImportDlg>),
}

impl Modal {
    pub fn new_wizard() -> Modal {
        Modal::Wizard(Box::new(Wizard {
            page: 0,
            name: "Passwords".into(),
            description: String::new(),
            decrypt_ms: 1000,
            advanced: false,
            cipher: Cipher::Aes256,
            kdf: Kdf::default_argon2id(),
            kdbx3: false,
            password: String::new(),
            confirm: String::new(),
            show_pw: false,
            keyfile: None,
            error: None,
            import: None,
            what: String::new(),
        }))
    }
    pub fn set_credentials_for_import(db: Database, what: &str) -> Modal {
        let mut m = Self::new_wizard();
        if let Modal::Wizard(w) = &mut m {
            if !db.meta.database_name.is_empty() {
                w.name = db.meta.database_name.clone();
            }
            w.description = db.meta.database_description.clone();
            w.import = Some(Box::new(db));
            w.what = what.to_string();
        }
        m
    }
    pub fn kdb1(path: PathBuf) -> Modal {
        Modal::Kdb1(Box::new(CredDlg {
            kdb: true,
            path,
            password: String::new(),
            show_pw: false,
            keyfile: None,
            same: false,
            busy: false,
            error: None,
        }))
    }
    pub fn merge(path: PathBuf) -> Modal {
        Modal::Merge(Box::new(CredDlg {
            kdb: false,
            path,
            password: String::new(),
            show_pw: false,
            keyfile: None,
            same: true,
            busy: false,
            error: None,
        }))
    }
    pub fn csv_import(path: PathBuf, data: Vec<u8>) -> Modal {
        let mut d = CsvImportDlg { path, data, delimiter: b',', header: true, parsed: None, mapping: vec![], error: None };
        // Guess delimiter
        let first = d.data.split(|b| *b == b'\n').next().unwrap_or(&[]).to_vec();
        let count = |c: u8| first.iter().filter(|b| **b == c).count();
        if count(b';') > count(b',') {
            d.delimiter = b';';
        }
        if count(b'\t') > count(b',').max(count(b';')) {
            d.delimiter = b'\t';
        }
        d.reparse();
        Modal::CsvImport(Box::new(d))
    }
    pub fn clone_entry(uuid: Uuid) -> Modal {
        Modal::CloneEntry { uuid, suffix: true, references: false, history: false }
    }
    pub fn totp_setup(e: &Entry) -> Modal {
        let existing = TotpSettings::from_entry(e);
        let s = existing.clone().unwrap_or_default();
        let mode = if s.steam {
            1
        } else if s.step != 30 || s.digits != 6 || s.algorithm != Algorithm::Sha1 {
            2
        } else {
            0
        };
        Modal::TotpSetup(Box::new(TotpSetup {
            uuid: e.uuid,
            secret: s.secret.clone(),
            mode,
            algorithm: s.algorithm,
            step: s.step,
            digits: s.digits,
            existing: existing.is_some(),
        }))
    }
}

impl CsvImportDlg {
    fn reparse(&mut self) {
        match kcsv::parse(&self.data, self.delimiter, self.header) {
            Ok((d, m)) => {
                self.parsed = Some(d);
                self.mapping = m;
                self.error = None;
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }
}

fn title_row(ui: &mut Ui, icons: &mut Icons, icon: &str, title: &str) {
    ui.horizontal(|ui| {
        ui.add(icons.action(ui.ctx(), icon, 22.0));
        ui.label(RichText::new(title).size(17.0).strong());
    });
    ui.separator();
}

fn buttons_right(ui: &mut Ui, f: impl FnOnce(&mut Ui)) {
    ui.add_space(6.0);
    ui.with_layout(Layout::right_to_left(Align::Center), f);
}

fn qr_texture(ctx: &Context, data: &str) -> Option<TextureHandle> {
    let code = qrcode::QrCode::new(data.as_bytes()).ok()?;
    let w = code.width();
    let colors = code.to_colors();
    let scale = 6usize;
    let quiet = 4usize;
    let size = (w + 2 * quiet) * scale;
    let mut img = ColorImage::new([size, size], Color32::WHITE);
    for y in 0..w {
        for x in 0..w {
            if colors[y * w + x] == qrcode::Color::Dark {
                for dy in 0..scale {
                    for dx in 0..scale {
                        img[((x + quiet) * scale + dx, (y + quiet) * scale + dy)] = Color32::BLACK;
                    }
                }
            }
        }
    }
    Some(ctx.load_texture("totp-qr", img, TextureOptions::NEAREST))
}

impl KpApp {
    pub fn draw_modal(&mut self, ctx: &Context) {
        let Some(mut modal) = self.modal.take() else { return };
        let mut keep = true;
        let cur = self.cur;
        let mut follow_up: Vec<Action> = vec![];
        let mut file: Option<FileAction> = None;

        let resp = egui::Modal::new(egui::Id::new("kpxc-modal")).show(ctx, |ui| {
            match &mut modal {
                Modal::About => {
                    ui.set_width(560.0);
                    ui.horizontal(|ui| {
                        ui.add(self.icons.app(ui.ctx(), 64.0, 0));
                        ui.vertical(|ui| {
                            ui.label(RichText::new("KeePassXC").size(26.0).strong());
                            ui.label(format!("Version {} – pure Rust offline edition", kpxc::VERSION));
                        });
                    });
                    ui.separator();
                    ui.label("A cross-platform, community-driven port of the Windows application “KeePass Password Safe”, re-implemented from scratch in 100% Rust and compatible with KeePassXC / KeePass databases (KDBX 3.1, 4.0, 4.1).");
                    ui.add_space(6.0);
                    ui.label(RichText::new("Security & privacy").strong());
                    ui.label("• No network code: no telemetry, update checks, favicon downloads, HIBP lookups or browser-integration server.\n• Memory for keys is zeroized; saving is atomic and verified.\n• Encryption: AES-256, Twofish, ChaCha20 · KDF: Argon2d/Argon2id, AES-KDF.");
                    ui.add_space(6.0);
                    ui.label(RichText::new("Credits").strong());
                    ui.label("Interface, icons and behaviour follow KeePassXC (keepassxc.org) by the KeePassXC Team, licensed under the GPL. This port is distributed under the GNU General Public License v3 or later.");
                    ui.add_space(6.0);
                    ui.collapsing("Debug Info", |ui| {
                        ui.monospace(format!(
                            "KeePassXC (Rust) {}\nOS: {} {}\nGUI: egui/eframe (glow)\nFormats: KDBX 3.1/4.0/4.1, KeePass 1 import, XML, CSV, HTML export\nConfig: {}",
                            kpxc::VERSION,
                            std::env::consts::OS,
                            std::env::consts::ARCH,
                            kpxc::config::Config::path().display()
                        ));
                    });
                    buttons_right(ui, |ui| {
                        if ui.button("Close").clicked() {
                            keep = false;
                        }
                    });
                }
                Modal::Shortcuts => {
                    ui.set_width(520.0);
                    title_row(ui, &mut self.icons, "keyboard-shortcuts", "Keyboard Shortcuts");
                    egui::Grid::new("sc").striped(true).num_columns(2).spacing([24.0, 4.0]).show(ui, |ui| {
                        for (k, v) in [
                            ("Ctrl+O", "Open database"),
                            ("Ctrl+S", "Save database"),
                            ("Ctrl+Shift+S", "Save database as"),
                            ("Ctrl+Shift+N", "New database"),
                            ("Ctrl+W", "Close database"),
                            ("Ctrl+L", "Lock all databases"),
                            ("Ctrl+Q", "Quit"),
                            ("Ctrl+N", "New entry"),
                            ("Ctrl+E / Enter", "Edit entry"),
                            ("Ctrl+K", "Clone entry"),
                            ("Delete", "Delete entry"),
                            ("Ctrl+B", "Copy username"),
                            ("Ctrl+C", "Copy password"),
                            ("Ctrl+Alt+U", "Copy URL"),
                            ("Ctrl+U", "Open URL"),
                            ("Ctrl+T", "Copy TOTP"),
                            ("Ctrl+Shift+T", "Show TOTP"),
                            ("Ctrl+F", "Search"),
                            ("Escape", "Clear search / close editor"),
                            ("Ctrl+G", "Password generator"),
                            ("Ctrl+,", "Settings"),
                            ("Ctrl+Tab / Ctrl+PgDn", "Next database tab"),
                            ("Ctrl+Shift+Tab / Ctrl+PgUp", "Previous database tab"),
                            ("Ctrl+M", "Minimize window"),
                            ("Ctrl+A", "Select all entries"),
                        ] {
                            ui.monospace(k);
                            ui.label(v);
                            ui.end_row();
                        }
                    });
                    buttons_right(ui, |ui| {
                        if ui.button("Close").clicked() {
                            keep = false;
                        }
                    });
                }
                Modal::UnsavedOnClose(i, quitting) => {
                    let name = self.tabs.get(*i).map(|t| t.title()).unwrap_or_default();
                    title_row(ui, &mut self.icons, "dialog-warning", "Save changes?");
                    ui.label(format!("\"{}\" was modified.\nSave changes?", name.trim_end_matches('*')));
                    let (i, quitting) = (*i, *quitting);
                    buttons_right(ui, |ui| {
                        if ui.button("Cancel").clicked() {
                            keep = false;
                        }
                        if ui.button("Discard").clicked() {
                            keep = false;
                            if let Some(o) = self.tabs.get_mut(i).and_then(|t| t.open_mut()) {
                                o.modified = false;
                            }
                            follow_up.push(if quitting { Action::Quit } else { Action::Close(i) });
                        }
                        if ui.button(RichText::new("Save").strong()).clicked() {
                            keep = false;
                            if self.tabs.get(i).map(|t| t.path.is_none()).unwrap_or(false) {
                                file = Some(FileAction::SaveAs(i));
                            } else if self.save_tab(i) {
                                follow_up.push(if quitting { Action::Quit } else { Action::Close(i) });
                            }
                        }
                    });
                }
                Modal::UnsavedOnLock(i) => {
                    let i = *i;
                    title_row(ui, &mut self.icons, "dialog-warning", "Lock Database?");
                    ui.label("The database was modified. Save changes before locking?");
                    buttons_right(ui, |ui| {
                        if ui.button("Cancel").clicked() {
                            keep = false;
                        }
                        if ui.button("Discard").clicked() {
                            keep = false;
                            if let Some(o) = self.tabs.get_mut(i).and_then(|t| t.open_mut()) {
                                o.modified = false;
                            }
                            follow_up.push(Action::Lock(i));
                        }
                        if ui.button(RichText::new("Save").strong()).clicked() {
                            keep = false;
                            if self.tabs.get(i).map(|t| t.path.is_none()).unwrap_or(false) {
                                file = Some(FileAction::SaveAs(i));
                            } else if self.save_tab(i) {
                                follow_up.push(Action::Lock(i));
                            }
                        }
                    });
                }
                Modal::DeleteEntries { uuids, titles, permanent, references } => {
                    ui.set_max_width(480.0);
                    let n = uuids.len();
                    if *permanent {
                        title_row(ui, &mut self.icons, "entry-delete", if n == 1 { "Delete entry?" } else { "Delete entries?" });
                        ui.label(if n == 1 { format!("Do you really want to delete the entry \"{}\" for good?", titles[0]) } else { format!("Do you really want to delete {n} entries for good?") });
                    } else {
                        title_row(ui, &mut self.icons, "entry-delete", if n == 1 { "Move entry to recycle bin?" } else { "Move entries to recycle bin?" });
                        ui.label(if n == 1 { format!("Do you really want to move entry \"{}\" to the recycle bin?", titles[0]) } else { format!("Do you really want to move {n} entries to the recycle bin?") });
                    }
                    if *references > 0 {
                        ui.colored_label(ui.visuals().warn_fg_color, format!("{references} of the selected entries are referenced by other entries."));
                    }
                    let (uuids, permanent) = (uuids.clone(), *permanent);
                    buttons_right(ui, |ui| {
                        if ui.button("Cancel").clicked() {
                            keep = false;
                        }
                        if ui.button(RichText::new(if permanent { "Delete" } else { "Move" }).strong()).clicked() {
                            keep = false;
                            if let Some(o) = self.tabs.get_mut(cur).and_then(|t| t.open_mut()) {
                                for u in &uuids {
                                    o.db.delete_entry(*u, false);
                                }
                                o.selected.clear();
                            }
                            self.changed(cur);
                        }
                    });
                }
                Modal::DeleteGroup { uuid, name, permanent } => {
                    title_row(ui, &mut self.icons, "group-delete", if *permanent { "Delete group" } else { "Move group to recycle bin?" });
                    ui.label(if *permanent { format!("Do you really want to delete the group \"{name}\" for good?") } else { format!("Do you really want to move the group \"{name}\" to the recycle bin?") });
                    let (u, permanent) = (*uuid, *permanent);
                    buttons_right(ui, |ui| {
                        if ui.button("Cancel").clicked() {
                            keep = false;
                        }
                        if ui.button(RichText::new(if permanent { "Delete" } else { "Move" }).strong()).clicked() {
                            keep = false;
                            if let Some(o) = self.tabs.get_mut(cur).and_then(|t| t.open_mut()) {
                                let parent = o.db.root.group_parent(u).unwrap_or(o.db.root.uuid);
                                o.db.delete_group(u, false);
                                o.group = if o.db.root.find_group(parent).is_some() { parent } else { o.db.root.uuid };
                            }
                            self.changed(cur);
                        }
                    });
                }
                Modal::EmptyRecycleBin => {
                    title_row(ui, &mut self.icons, "group-empty-trash", "Empty recycle bin?");
                    ui.label("Are you sure you want to permanently delete everything from your recycle bin?");
                    buttons_right(ui, |ui| {
                        if ui.button("Cancel").clicked() {
                            keep = false;
                        }
                        if ui.button(RichText::new("Empty").strong()).clicked() {
                            keep = false;
                            if let Some(o) = self.tabs.get_mut(cur).and_then(|t| t.open_mut()) {
                                o.db.empty_recycle_bin();
                                o.selected.clear();
                            }
                            self.changed(cur);
                        }
                    });
                }
                Modal::CloneEntry { uuid, suffix, references, history } => {
                    title_row(ui, &mut self.icons, "entry-clone", "Clone Entry Options");
                    ui.checkbox(suffix, "Append ' - Clone' to title");
                    ui.checkbox(references, "Replace username and password with references");
                    ui.checkbox(history, "Copy history");
                    let (u, s, r, h) = (*uuid, *suffix, *references, *history);
                    buttons_right(ui, |ui| {
                        if ui.button("Cancel").clicked() {
                            keep = false;
                        }
                        if ui.button(RichText::new("OK").strong()).clicked() {
                            keep = false;
                            if let Some(o) = self.tabs.get_mut(cur).and_then(|t| t.open_mut()) {
                                if let (Some(e), Some(g)) = (o.db.root.find_entry(u).cloned(), o.db.root.entry_parent(u)) {
                                    let mut c = e.clone_as_new(s, h);
                                    if r {
                                        let id = e.uuid.simple().to_string().to_uppercase();
                                        c.set_value(USERNAME, &format!("{{REF:U@I:{id}}}"));
                                        c.set_value(PASSWORD, &format!("{{REF:P@I:{id}}}"));
                                    }
                                    let nu = c.uuid;
                                    if let Some(grp) = o.db.root.find_group_mut(g) {
                                        let pos = grp.entries.iter().position(|x| x.uuid == u).map(|p| p + 1).unwrap_or(grp.entries.len());
                                        grp.entries.insert(pos, c);
                                    }
                                    o.selected = vec![nu];
                                }
                            }
                            self.changed(cur);
                        }
                    });
                }
                Modal::ShowTotp(u) => {
                    ui.set_width(340.0);
                    let e = self.tabs.get(cur).and_then(|t| t.open()).and_then(|o| o.db.root.find_entry(*u)).cloned();
                    match e.as_ref().and_then(TotpSettings::from_entry) {
                        Some(t) => {
                            title_row(ui, &mut self.icons, "totp", &format!("Timed Password – {}", e.as_ref().map(|e| e.title()).unwrap_or("")));
                            let code = t.generate_now();
                            let rem = t.remaining_secs();
                            ui.vertical_centered(|ui| {
                                let shown = if code.len() == 6 { format!("{} {}", &code[..3], &code[3..]) } else { code.clone() };
                                ui.label(RichText::new(shown).size(40.0).monospace().strong());
                                ui.add(egui::ProgressBar::new(rem as f32 / t.step as f32).text(format!("Expires in {rem} second(s)")).desired_width(300.0));
                            });
                            ui.ctx().request_repaint_after(std::time::Duration::from_millis(250));
                            buttons_right(ui, |ui| {
                                if ui.button("Close").clicked() {
                                    keep = false;
                                }
                                if ui.button(RichText::new("Copy").strong()).clicked() {
                                    follow_up.push(Action::CopyText(code.clone(), "TOTP".into()));
                                    keep = false;
                                }
                            });
                        }
                        None => keep = false,
                    }
                }
                Modal::TotpQr(u, tex) => {
                    let e = self.tabs.get(cur).and_then(|t| t.open()).and_then(|o| o.db.root.find_entry(*u)).cloned();
                    match e.as_ref().and_then(|e| TotpSettings::from_entry(e).map(|t| (t, e))) {
                        Some((t, e)) => {
                            title_row(ui, &mut self.icons, "qrcode", &format!("TOTP QR Code – {}", e.title()));
                            if tex.is_none() {
                                *tex = qr_texture(ui.ctx(), &t.to_uri(e.title(), e.username()));
                            }
                            ui.vertical_centered(|ui| {
                                if let Some(tx) = tex {
                                    ui.add(egui::Image::new((tx.id(), Vec2::splat(280.0))));
                                }
                                ui.label(RichText::new("Scan with an authenticator app. Keep this code secret.").small());
                            });
                            buttons_right(ui, |ui| {
                                if ui.button("Close").clicked() {
                                    keep = false;
                                }
                            });
                        }
                        None => keep = false,
                    }
                }
                Modal::TotpSetup(s) => {
                    ui.set_width(460.0);
                    title_row(ui, &mut self.icons, "totp-edit", "Setup TOTP");
                    egui::Grid::new("totp-setup").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
                        form_label(ui, "Secret Key:");
                        ui.add(egui::TextEdit::singleline(&mut s.secret).hint_text("Base32 secret or otpauth:// URI").desired_width(300.0));
                        ui.end_row();
                    });
                    ui.radio_value(&mut s.mode, 0, "Default RFC 6238 token settings");
                    ui.radio_value(&mut s.mode, 1, "Steam token settings");
                    ui.radio_value(&mut s.mode, 2, "Use custom settings");
                    if s.mode == 2 {
                        egui::Grid::new("totp-custom").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                            form_label(ui, "Algorithm:");
                            egui::ComboBox::from_id_salt("totp-alg").selected_text(s.algorithm.name()).show_ui(ui, |ui| {
                                for a in [Algorithm::Sha1, Algorithm::Sha256, Algorithm::Sha512] {
                                    ui.selectable_value(&mut s.algorithm, a, a.name());
                                }
                            });
                            ui.end_row();
                            form_label(ui, "Time step:");
                            ui.add(egui::DragValue::new(&mut s.step).range(1..=86400).suffix(" sec"));
                            ui.end_row();
                            form_label(ui, "Code size:");
                            egui::ComboBox::from_id_salt("totp-digits").selected_text(format!("{} digits", s.digits)).show_ui(ui, |ui| {
                                for d in [6u32, 7, 8] {
                                    ui.selectable_value(&mut s.digits, d, format!("{d} digits"));
                                }
                            });
                            ui.end_row();
                        });
                    }
                    let parsed = if s.secret.trim().to_lowercase().starts_with("otpauth://") {
                        TotpSettings::parse(&s.secret, None)
                    } else {
                        let mut t = TotpSettings { secret: s.secret.trim().replace(' ', "").to_uppercase(), ..Default::default() };
                        match s.mode {
                            1 => {
                                t.steam = true;
                                t.digits = 5;
                            }
                            2 => {
                                t.algorithm = s.algorithm;
                                t.step = s.step;
                                t.digits = s.digits;
                            }
                            _ => {}
                        }
                        t.valid().then_some(t)
                    };
                    if !s.secret.is_empty() && parsed.is_none() {
                        ui.colored_label(ui.visuals().error_fg_color, "Invalid TOTP secret (must be Base32).");
                    }
                    let u = s.uuid;
                    let existing = s.existing;
                    buttons_right(ui, |ui| {
                        if ui.button("Cancel").clicked() {
                            keep = false;
                        }
                        if ui.add_enabled(parsed.is_some(), egui::Button::new(RichText::new("OK").strong())).clicked() {
                            keep = false;
                            if let Some(o) = self.tabs.get_mut(cur).and_then(|t| t.open_mut()) {
                                if let Some(mut e) = o.db.root.find_entry(u).cloned() {
                                    parsed.as_ref().unwrap().apply_to(&mut e);
                                    o.db.update_entry(e);
                                }
                            }
                            self.changed(cur);
                        }
                        if existing && ui.button("Remove TOTP").clicked() {
                            keep = false;
                            if let Some(o) = self.tabs.get_mut(cur).and_then(|t| t.open_mut()) {
                                if let Some(mut e) = o.db.root.find_entry(u).cloned() {
                                    TotpSettings::remove_from(&mut e);
                                    o.db.update_entry(e);
                                }
                            }
                            self.changed(cur);
                        }
                    });
                }
                Modal::ExportWarning(fa) => {
                    title_row(ui, &mut self.icons, "dialog-warning", "Export Confirmation");
                    ui.label("You are about to export your database to an unencrypted file.\nThis will leave your passwords and sensitive information vulnerable!\nAre you sure you want to continue?");
                    let fa = fa.clone();
                    buttons_right(ui, |ui| {
                        if ui.button("Cancel").clicked() {
                            keep = false;
                        }
                        if ui.button(RichText::new("Export").strong()).clicked() {
                            keep = false;
                            file = Some(fa);
                        }
                    });
                }
                Modal::Wizard(w) => {
                    let (k, f) = wizard_ui(ui, &mut self.icons, w);
                    keep = k;
                    if f.is_some() {
                        file = f;
                    }
                }
                Modal::Merge(d) | Modal::Kdb1(d) => {
                    keep = cred_ui(ui, &mut self.icons, d, &mut file);
                }
                Modal::CsvImport(d) => {
                    let (k, db) = csv_ui(ui, &mut self.icons, d);
                    keep = k;
                    if let Some(db) = db {
                        follow_up.push(Action::Banner(String::new(), MsgKind::Info));
                        self.pending_import = Some(db);
                    }
                }
            }
        });
        if resp.should_close() {
            keep = false;
        }
        // Merge / KDB1 dialogs start background jobs when confirmed
        if let Modal::Merge(d) | Modal::Kdb1(d) = &mut modal {
            if d.busy {
                let is_merge = matches!(modal, Modal::Merge(_));
                let (Modal::Merge(d) | Modal::Kdb1(d)) = &mut modal else { unreachable!() };
                let path = d.path.clone();
                let password = std::mem::take(&mut d.password);
                let keyfile = d.keyfile.clone();
                let same_key = if is_merge && d.same { self.cur_open_ref().map(|o| o.db.key.clone()) } else { None };
                let cache = if is_merge && d.same { self.cur_open_ref().and_then(|o| o.db.kdf_cache.clone()) } else { None };
                let (tx, rx) = channel();
                std::thread::spawn(move || {
                    let r = (|| -> Result<JobResult, String> {
                        let data = std::fs::read(&path).map_err(|e| e.to_string())?;
                        if is_merge {
                            let key = match same_key {
                                Some(k) => k,
                                None => {
                                    let mut k = CompositeKey::new();
                                    if let Some(kf) = &keyfile {
                                        k.set_keyfile(Some(kf)).map_err(|e| e.to_string())?;
                                    }
                                    if !password.is_empty() || keyfile.is_none() {
                                        k.set_password(Some(&password));
                                    }
                                    k
                                }
                            };
                            let db = kdbx::open_cached(&data, &key, cache.as_ref()).map_err(|e| e.to_string())?;
                            Ok(JobResult::MergeSource(db))
                        } else {
                            let kf = match &keyfile {
                                Some(k) => Some(std::fs::read(k).map_err(|e| e.to_string())?),
                                None => None,
                            };
                            let pw = if password.is_empty() && kf.is_some() { None } else { Some(password.as_str()) };
                            let mut db = kpxc::format::kdb::import(&data, pw, kf.as_deref()).map_err(|e| e.to_string())?;
                            db.meta.database_name = path.file_stem().unwrap_or_default().to_string_lossy().into_owned();
                            Ok(JobResult::Imported(db, "KeePass 1 database".into()))
                        }
                    })();
                    let _ = tx.send(r.unwrap_or_else(|e| JobResult::Failed(format!("Error: {e}"))));
                });
                self.jobs.push(("job".into(), rx));
                keep = false;
            }
        }
        if keep && self.modal.is_none() {
            self.modal = Some(modal);
        }
        if let Some(f) = file {
            self.open_file_dialog(f);
        }
        if let Some(db) = self.pending_import.take() {
            self.modal = Some(Modal::set_credentials_for_import(db, "CSV file"));
        }
        for a in follow_up {
            match a {
                Action::Banner(s, _) if s.is_empty() => {}
                a => self.actions.push(a),
            }
        }
    }

    /// File dialog results that belong to a modal.
    pub fn modal_file_chosen(&mut self, _ctx: &Context, action: FileAction, p: PathBuf) {
        match (&mut self.modal, action) {
            (Some(Modal::Wizard(w)), FileAction::WizardKeyFile) => w.keyfile = Some(p),
            (Some(Modal::Wizard(w)), FileAction::WizardCreateKeyFile) => match write_private(&p, &kpxc::format::keys::generate_keyfile()) {
                Ok(()) => w.keyfile = Some(p),
                Err(e) => w.error = Some(format!("Could not create key file: {e}")),
            },
            (Some(Modal::Merge(d)), FileAction::MergeKeyFile) | (Some(Modal::Kdb1(d)), FileAction::Kdb1KeyFile) => d.keyfile = Some(p),
            (Some(Modal::Wizard(_)), FileAction::WizardSave | FileAction::ImportSave) => {
                let Some(Modal::Wizard(w)) = self.modal.take() else { return };
                self.finish_wizard(*w, p);
            }
            _ => {}
        }
    }

    fn finish_wizard(&mut self, w: Wizard, path: PathBuf) {
        let mut db = match w.import {
            Some(db) => *db,
            None => Database::new(&w.name),
        };
        db.meta.database_name = w.name.clone();
        db.meta.database_description = w.description.clone();
        db.meta.generator = "KeePassXC".into();
        db.settings.cipher = w.cipher;
        let mut kdf = w.kdf.clone();
        if w.kdbx3 {
            kdf = Kdf::default_aes(false);
        }
        db.settings.kdf = kdf;
        db.kdf_cache = None;
        let mut key = CompositeKey::new();
        if !w.password.is_empty() || w.keyfile.is_none() {
            key.set_password(Some(&w.password));
        }
        if let Some(k) = &w.keyfile {
            if let Err(e) = key.set_keyfile(Some(k)) {
                self.show_banner(format!("Key file error: {e}"), MsgKind::Error);
                return;
            }
        }
        db.key = key;
        let advanced = w.advanced;
        let ms = w.decrypt_ms as u64;
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            if !advanced {
                let r = db.settings.kdf.benchmark(ms);
                db.settings.kdf.set_rounds(r);
            }
            let res = match kdbx::save_to_file(&mut db, &path, false) {
                Ok(()) => JobResult::Created(db, std::fs::canonicalize(&path).unwrap_or(path)),
                Err(e) => JobResult::Failed(format!("Could not create database: {e}")),
            };
            let _ = tx.send(res);
        });
        self.jobs.push(("Creating database…".into(), rx));
        self.show_banner("Creating database (calibrating key derivation)…", MsgKind::Info);
    }
}

fn wizard_ui(ui: &mut Ui, icons: &mut Icons, w: &mut Wizard) -> (bool, Option<FileAction>) {
    let mut keep = true;
    let mut file = None;
    ui.set_width(620.0);
    let title =
        if w.import.is_some() { format!("Import {} – New Database", w.what) } else { "Create a new KeePassXC database…".to_string() };
    title_row(ui, icons, "document-new", &title);
    let steps = ["General Database Information", "Encryption Settings", "Database Credentials"];
    ui.horizontal(|ui| {
        for (i, s) in steps.iter().enumerate() {
            let rt = if i == w.page { RichText::new(*s).strong() } else { RichText::new(*s).weak() };
            ui.label(rt);
            if i < 2 {
                ui.label("›");
            }
        }
    });
    ui.add_space(8.0);
    if let Some(e) = w.error.clone() {
        if widgets::message_banner(ui, icons, MsgKind::Error, &e) {
            w.error = None;
        }
    }
    ui.allocate_ui(Vec2::new(600.0, 300.0), |ui| {
        ui.set_min_height(280.0);
        match w.page {
            0 => {
                ui.label("Please fill in the display name and an optional description for your new database:");
                ui.add_space(6.0);
                egui::Grid::new("wiz0").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
                    form_label(ui, "Database name:");
                    ui.add(egui::TextEdit::singleline(&mut w.name).desired_width(420.0));
                    ui.end_row();
                    form_label(ui, "Description:");
                    ui.add(egui::TextEdit::multiline(&mut w.description).desired_rows(4).desired_width(420.0));
                    ui.end_row();
                });
            }
            1 => {
                ui.label("Here you can adjust the database encryption settings. Don't worry, you can change them later in the database settings.");
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label("Decryption time:");
                    let mut secs = w.decrypt_ms as f32 / 1000.0;
                    if ui.add(egui::Slider::new(&mut secs, 0.1..=5.0).step_by(0.1).suffix(" s")).changed() {
                        w.decrypt_ms = (secs * 1000.0) as u32;
                    }
                });
                ui.label(RichText::new("Higher values offer more protection, but opening the database will take longer.").small().weak());
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("Database format:");
                    egui::ComboBox::from_id_salt("wiz-fmt").selected_text(if w.kdbx3 { "KDBX 3" } else { "KDBX 4 (recommended)" }).show_ui(ui, |ui| {
                        ui.selectable_value(&mut w.kdbx3, false, "KDBX 4 (recommended)");
                        ui.selectable_value(&mut w.kdbx3, true, "KDBX 3");
                    });
                });
                ui.add_space(6.0);
                ui.checkbox(&mut w.advanced, "Advanced Settings");
                if w.advanced {
                    egui::Grid::new("wiz1").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
                        form_label(ui, "Encryption Algorithm:");
                        egui::ComboBox::from_id_salt("wiz-cipher").selected_text(w.cipher.name()).show_ui(ui, |ui| {
                            for c in Cipher::SELECTABLE {
                                ui.selectable_value(&mut w.cipher, c, c.name());
                            }
                        });
                        ui.end_row();
                        if !w.kdbx3 {
                            form_label(ui, "Key Derivation Function:");
                            let id = matches!(w.kdf, Kdf::Argon2 { id: true, .. });
                            let label = w.kdf.name();
                            egui::ComboBox::from_id_salt("wiz-kdf").selected_text(label).show_ui(ui, |ui| {
                                if ui.selectable_label(id, "Argon2id (KDBX 4 – recommended)").clicked() {
                                    w.kdf = Kdf::default_argon2id();
                                }
                                if ui.selectable_label(matches!(w.kdf, Kdf::Argon2 { id: false, .. }), "Argon2d (KDBX 4)").clicked() {
                                    let mut k = Kdf::default_argon2id();
                                    if let Kdf::Argon2 { id, .. } = &mut k {
                                        *id = false;
                                    }
                                    w.kdf = k;
                                }
                                if ui.selectable_label(matches!(w.kdf, Kdf::Aes { .. }), "AES-KDF (KDBX 4)").clicked() {
                                    w.kdf = Kdf::default_aes(true);
                                }
                            });
                            ui.end_row();
                            match &mut w.kdf {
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
                                Kdf::Aes { rounds, .. } => {
                                    form_label(ui, "Transform rounds:");
                                    ui.add(egui::DragValue::new(rounds).range(1..=u64::MAX / 2).speed(10000));
                                    ui.end_row();
                                }
                            }
                        }
                    });
                    ui.label(RichText::new("With advanced settings the values above are used as-is (no benchmark).").small().weak());
                }
            }
            _ => {
                ui.label("A set of credentials known only to you that protects your database.");
                ui.add_space(6.0);
                egui::Grid::new("wiz2").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
                    form_label(ui, "Enter password:");
                    ui.vertical(|ui| {
                        let (_, gen) = widgets::password_field(ui, icons, &mut w.password, &mut w.show_pw, "", true, 420.0);
                        if gen {
                            w.password = kpxc::core::generator::PasswordOptions::default().generate();
                            w.confirm = w.password.clone();
                            w.show_pw = true;
                        }
                        widgets::quality_bar(ui, &w.password, 356.0);
                    });
                    ui.end_row();
                    form_label(ui, "Confirm password:");
                    ui.add(egui::TextEdit::singleline(&mut w.confirm).password(!w.show_pw).desired_width(356.0));
                    ui.end_row();
                });
                if !w.confirm.is_empty() && w.password != w.confirm {
                    ui.colored_label(ui.visuals().error_fg_color, "Passwords do not match.");
                }
                ui.add_space(10.0);
                ui.label(RichText::new("Key File (optional)").strong());
                ui.horizontal(|ui| {
                    ui.label(w.keyfile.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "No key file".into()));
                });
                ui.horizontal(|ui| {
                    if ui.button("Browse…").clicked() {
                        file = Some(FileAction::WizardKeyFile);
                    }
                    if ui.button("Generate…").clicked() {
                        file = Some(FileAction::WizardCreateKeyFile);
                    }
                    if ui.add_enabled(w.keyfile.is_some(), egui::Button::new("Remove")).clicked() {
                        w.keyfile = None;
                    }
                });
            }
        }
    });
    ui.separator();
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        if ui.button("Cancel").clicked() {
            keep = false;
        }
        if w.page < 2 {
            if ui.button(RichText::new("Continue").strong()).clicked() {
                if w.page == 0 && w.name.trim().is_empty() {
                    w.error = Some("Please enter a database name.".into());
                } else {
                    w.error = None;
                    w.page += 1;
                }
            }
        } else if ui.button(RichText::new("Done").strong()).clicked() {
            if w.password != w.confirm {
                w.error = Some("Passwords do not match.".into());
            } else if w.password.is_empty() && w.keyfile.is_none() {
                w.error = Some("Please set a password and/or a key file.".into());
            } else {
                file = Some(if w.import.is_some() { FileAction::ImportSave } else { FileAction::WizardSave });
            }
        }
        if w.page > 0 && ui.button("Go Back").clicked() {
            w.page -= 1;
        }
    });
    (keep, file)
}

fn cred_ui(ui: &mut Ui, icons: &mut Icons, d: &mut CredDlg, file: &mut Option<FileAction>) -> bool {
    let mut keep = true;
    let is_kdb = d.kdb;
    ui.set_width(520.0);
    title_row(
        ui,
        icons,
        if is_kdb { "document-import" } else { "database-merge" },
        if is_kdb { "Import KeePass 1 Database" } else { "Merge Database" },
    );
    ui.label(RichText::new(d.path.display().to_string()).monospace());
    ui.add_space(6.0);
    if !is_kdb {
        ui.checkbox(&mut d.same, "Use the same credentials as the current database");
    }
    if is_kdb || !d.same {
        egui::Grid::new("cred").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
            form_label(ui, "Password:");
            let (r, _) = widgets::password_field(ui, icons, &mut d.password, &mut d.show_pw, "", false, 360.0);
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                d.busy = true;
            }
            ui.end_row();
            form_label(ui, "Key file:");
            ui.horizontal(|ui| {
                ui.label(
                    d.keyfile
                        .as_ref()
                        .map(|p| p.file_name().unwrap_or_default().to_string_lossy().into_owned())
                        .unwrap_or_else(|| "(none)".into()),
                );
                if ui.button("Browse…").clicked() {
                    *file = Some(if is_kdb { FileAction::Kdb1KeyFile } else { FileAction::MergeKeyFile });
                }
                if d.keyfile.is_some() && ui.button("Clear").clicked() {
                    d.keyfile = None;
                }
            });
            ui.end_row();
        });
    }
    if let Some(e) = &d.error {
        ui.colored_label(ui.visuals().error_fg_color, e);
    }
    buttons_right(ui, |ui| {
        if ui.button("Cancel").clicked() {
            keep = false;
        }
        if ui.button(RichText::new(if is_kdb { "Import" } else { "Merge" }).strong()).clicked() {
            d.busy = true;
        }
    });
    keep
}

fn csv_ui(ui: &mut Ui, icons: &mut Icons, d: &mut CsvImportDlg) -> (bool, Option<Database>) {
    let mut keep = true;
    let mut out = None;
    ui.set_width(820.0);
    title_row(ui, icons, "csv", "Import CSV File");
    ui.label(RichText::new(d.path.display().to_string()).monospace());
    ui.horizontal(|ui| {
        ui.label("Field separation:");
        let before = d.delimiter;
        egui::ComboBox::from_id_salt("csv-delim")
            .selected_text(match d.delimiter {
                b',' => "Comma ,",
                b';' => "Semicolon ;",
                b'\t' => "Tab",
                _ => "Other",
            })
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut d.delimiter, b',', "Comma ,");
                ui.selectable_value(&mut d.delimiter, b';', "Semicolon ;");
                ui.selectable_value(&mut d.delimiter, b'\t', "Tab");
            });
        let hb = d.header;
        ui.checkbox(&mut d.header, "First line has field names");
        if before != d.delimiter || hb != d.header {
            d.reparse();
        }
    });
    if let Some(e) = &d.error {
        ui.colored_label(ui.visuals().error_fg_color, e);
    }
    if let Some(p) = &d.parsed {
        let ncols = d.mapping.len();
        ui.label(RichText::new("Column Association").strong());
        let headers: Vec<String> = (0..ncols)
            .map(
                |i| if d.header { p.rows.first().and_then(|r| r.get(i)).cloned().unwrap_or_default() } else { format!("Column {}", i + 1) },
            )
            .collect();
        egui::ScrollArea::horizontal().id_salt("csv-map").show(ui, |ui| {
            egui::Grid::new("csv-grid").striped(true).num_columns(ncols).show(ui, |ui| {
                for (i, h) in headers.iter().enumerate() {
                    let f = &mut d.mapping[i];
                    ui.vertical(|ui| {
                        ui.label(RichText::new(h).strong());
                        egui::ComboBox::from_id_salt(("csv-col", i)).selected_text(f.label()).width(110.0).show_ui(ui, |ui| {
                            for opt in CsvField::ALL {
                                ui.selectable_value(f, opt, opt.label());
                            }
                        });
                    });
                }
                ui.end_row();
                let skip = if d.header { 1 } else { 0 };
                for r in p.rows.iter().skip(skip).take(8) {
                    for (i, field) in d.mapping.iter().enumerate().take(ncols) {
                        let mut v = r.get(i).cloned().unwrap_or_default();
                        if matches!(field, CsvField::Password) {
                            v = "●●●●●●".into();
                        }
                        ui.add(egui::Label::new(v).truncate());
                    }
                    ui.end_row();
                }
            });
        });
        let n = p.rows.len().saturating_sub(if d.header { 1 } else { 0 });
        ui.label(format!("{n} row(s) will be imported."));
    }
    buttons_right(ui, |ui| {
        if ui.button("Cancel").clicked() {
            keep = false;
        }
        if ui.add_enabled(d.parsed.is_some(), egui::Button::new(RichText::new("Import").strong())).clicked() {
            if let Some(p) = &d.parsed {
                let name = d.path.file_stem().unwrap_or_default().to_string_lossy().into_owned();
                out = Some(kcsv::build_database(p, &d.mapping, if d.header { 1 } else { 0 }, &name));
                keep = false;
            }
        }
    });
    (keep, out)
}
