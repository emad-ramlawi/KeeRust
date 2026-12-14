//! Main window: menus, toolbar, database tabs, welcome/unlock screens, global actions.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant, SystemTime};

use egui::{Align, Context, Key, KeyboardShortcut, Layout, Modifiers, RichText, Vec2};
use uuid::Uuid;

use super::dbsettings::DbSettingsEditor;
use super::dialogs::Modal;
use super::editors::{EntryEditor, GroupEditor};
use super::filedialog::{self, FileDialog};
use super::generator::{GenResult, GeneratorState};
use super::icons::Icons;
use super::reports::ReportsView;
use super::settings::AppSettingsPage;
use super::theme;
use super::widgets::{self, MsgKind};
use kpxc::config::{Config, Theme};
use kpxc::core::model::*;
use kpxc::core::totp::TotpSettings;
use kpxc::format::kdbx;
use kpxc::format::keys::CompositeKey;

// ------------------------------------------------------------------------------------------
// State types
// ------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Col {
    Title,
    Username,
    Password,
    Url,
    Notes,
    Expires,
    Created,
    Modified,
    Accessed,
    Attachments,
    Size,
    Totp,
    Group,
}

pub enum View {
    Browse,
    EditEntry(Box<EntryEditor>),
    EditGroup(Box<GroupEditor>),
    Settings(Box<DbSettingsEditor>),
    Reports(Box<ReportsView>),
}

pub struct OpenDb {
    pub db: Database,
    pub modified: bool,
    pub group: Uuid,
    pub selected: Vec<Uuid>,
    pub anchor: Option<usize>,
    pub search: String,
    pub view: View,
    pub sort: Option<(Col, bool)>,
    pub mtime: Option<SystemTime>,
    pub preview_tab: usize,
    pub preview_show_pw: bool,
    pub message: Option<(String, MsgKind, Instant)>,
    pub last_search_input: Instant,
    pub scroll_to_selected: bool,
}

impl OpenDb {
    pub fn new(db: Database, path: Option<&Path>) -> OpenDb {
        let group = db.meta.last_selected_group.filter(|g| db.root.find_group(*g).is_some()).unwrap_or(db.root.uuid);
        OpenDb {
            group,
            db,
            modified: false,
            selected: vec![],
            anchor: None,
            search: String::new(),
            view: View::Browse,
            sort: None,
            mtime: path.and_then(file_mtime),
            preview_tab: 0,
            preview_show_pw: false,
            message: None,
            last_search_input: Instant::now(),
            scroll_to_selected: false,
        }
    }
    pub fn current_entry(&self) -> Option<&Entry> {
        if self.selected.len() == 1 {
            self.db.root.find_entry(self.selected[0])
        } else {
            None
        }
    }
    pub fn notify(&mut self, text: impl Into<String>, kind: MsgKind) {
        self.message = Some((text.into(), kind, Instant::now()));
    }
}

pub fn file_mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

pub struct UnlockForm {
    pub password: String,
    pub show_password: bool,
    pub keyfile: Option<PathBuf>,
    pub show_keyfile: bool,
    pub error: Option<String>,
    pub busy: Option<Receiver<Result<Database, String>>>,
    pub focus: bool,
}

impl UnlockForm {
    pub fn new(keyfile: Option<PathBuf>) -> UnlockForm {
        UnlockForm {
            password: String::new(),
            show_password: false,
            show_keyfile: keyfile.is_some(),
            keyfile,
            error: None,
            busy: None,
            focus: true,
        }
    }
}

pub enum TabState {
    Locked(UnlockForm),
    Open(Box<OpenDb>),
}

pub struct Tab {
    pub path: Option<PathBuf>,
    pub state: TabState,
}

impl Tab {
    pub fn title(&self) -> String {
        let file = self
            .path
            .as_ref()
            .and_then(|p| p.file_stem())
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "New Database".into());
        match &self.state {
            TabState::Locked(_) => format!("{file} [Locked]"),
            TabState::Open(o) => {
                let name = if o.db.meta.database_name.is_empty() { file } else { o.db.meta.database_name.clone() };
                if o.modified {
                    format!("{name}*")
                } else {
                    name
                }
            }
        }
    }
    pub fn open(&self) -> Option<&OpenDb> {
        match &self.state {
            TabState::Open(o) => Some(o),
            _ => None,
        }
    }
    pub fn open_mut(&mut self) -> Option<&mut OpenDb> {
        match &mut self.state {
            TabState::Open(o) => Some(o),
            _ => None,
        }
    }
}

pub enum Page {
    Main,
    AppSettings(Box<AppSettingsPage>),
}

#[derive(Clone, Debug)]
pub enum FileAction {
    OpenDatabase,
    SaveAs(usize),
    SaveBackup(usize),
    UnlockKeyFile(usize),
    WizardKeyFile,
    WizardCreateKeyFile,
    WizardSave,
    SettingsKeyFile,
    SettingsCreateKeyFile,
    AddAttachment,
    SaveAttachment(String, Vec<u8>),
    AddCustomIcon,
    ImportCsv,
    ImportKdb1,
    ImportXml,
    ExportXml,
    ExportCsv,
    ExportHtml,
    MergeFrom,
    MergeKeyFile,
    Kdb1KeyFile,
    ImportSave,
}

#[derive(Clone, Debug)]
pub enum Action {
    NewDatabase,
    OpenDialog,
    Open(PathBuf),
    Save,
    SaveAs,
    SaveBackup,
    Close(usize),
    Lock(usize),
    LockAll,
    Quit,
    DbSettings(usize),
    DbReports,
    ImportCsv,
    ImportKdb1,
    ImportXml,
    ExportXml,
    ExportCsv,
    ExportHtml,
    Merge,
    NewEntry,
    EditEntry,
    CloneEntry,
    DeleteEntries,
    RestoreEntries,
    CopyTitle,
    CopyUsername,
    CopyPassword,
    CopyUrl,
    CopyNotes,
    CopyTotp,
    CopyAttribute(String),
    CopyText(String, String),
    OpenUrl,
    ShowTotp,
    SetupTotp,
    TotpQr,
    ExpireEntries,
    MoveEntries(Vec<Uuid>, Uuid),
    NewGroup,
    EditGroup,
    DeleteGroup,
    EmptyRecycleBin,
    MoveGroup(Uuid, Uuid),
    SortGroups(bool),
    Generator,
    AppSettings,
    About,
    Shortcuts,
    SelectTab(usize),
    Banner(String, MsgKind),
    FileDialog(FileAction),
}

/// Clipboard with automatic clearing (uses the KDE "password manager hint" so that
/// clipboard managers do not keep a history of secrets).
pub struct Clip {
    cb: Option<arboard::Clipboard>,
    pending: Option<(String, Instant)>,
}

impl Clip {
    pub fn new() -> Clip {
        Clip { cb: arboard::Clipboard::new().ok(), pending: None }
    }
    pub fn copy(&mut self, ctx: &Context, text: &str) {
        let mut ok = false;
        if let Some(cb) = &mut self.cb {
            #[cfg(target_os = "linux")]
            {
                use arboard::SetExtLinux;
                ok = cb.set().exclude_from_history().text(text.to_string()).is_ok();
            }
            #[cfg(not(target_os = "linux"))]
            {
                ok = cb.set_text(text.to_string()).is_ok();
            }
        }
        if !ok {
            ctx.copy_text(text.to_string());
        }
        self.pending = Some((text.to_string(), Instant::now()));
    }
    pub fn tick(&mut self, ctx: &Context, enabled: bool, secs: u32) {
        if let Some((text, t)) = &self.pending {
            if !enabled {
                self.pending = None;
                return;
            }
            let remaining = Duration::from_secs(secs as u64).saturating_sub(t.elapsed());
            if remaining.is_zero() {
                let mut cleared = false;
                if let Some(cb) = &mut self.cb {
                    let still_ours = cb.get_text().map(|c| &c == text).unwrap_or(true);
                    if still_ours {
                        cleared = cb.set_text(String::new()).is_ok();
                        let _ = cb.clear();
                    } else {
                        cleared = true;
                    }
                }
                if !cleared {
                    ctx.copy_text(String::new());
                }
                self.pending = None;
            } else {
                ctx.request_repaint_after(remaining.min(Duration::from_secs(1)));
            }
        }
    }
    pub fn clear_now(&mut self, ctx: &Context) {
        if self.pending.is_some() {
            if let Some(cb) = &mut self.cb {
                let _ = cb.set_text(String::new());
                let _ = cb.clear();
            } else {
                ctx.copy_text(String::new());
            }
            self.pending = None;
        }
    }
}

pub struct KpApp {
    pub cfg: Config,
    pub icons: Icons,
    pub tabs: Vec<Tab>,
    pub cur: usize,
    pub page: Page,
    pub modal: Option<Modal>,
    pub generator: Option<GeneratorState>,
    pub file_dialog: Option<(FileDialog, FileAction)>,
    pub clip: Clip,
    pub banner: Option<(String, MsgKind, Instant)>,
    pub last_activity: Instant,
    pub last_poll: Instant,
    pub dark: bool,
    pub actions: Vec<Action>,
    pub allow_close: bool,
    pub jobs: Vec<(String, Receiver<JobResult>)>,
    pub was_minimized: bool,
    pub applied_theme: Option<(bool, bool)>,
    pub search_focus_request: bool,
    pub pending_import: Option<Database>,
}

pub enum JobResult {
    Created(Database, PathBuf),
    Imported(Database, String),
    MergeSource(Database),
    Failed(String),
}

// ------------------------------------------------------------------------------------------
// App lifecycle
// ------------------------------------------------------------------------------------------

impl KpApp {
    pub fn new(cc: &eframe::CreationContext<'_>, files: Vec<PathBuf>) -> KpApp {
        theme::install_fonts(&cc.egui_ctx);
        let cfg = Config::load();
        cc.egui_ctx.set_zoom_factor(cfg.ui_scale.clamp(0.6, 2.5));
        let mut app = KpApp {
            cfg,
            icons: Icons::new(),
            tabs: vec![],
            cur: 0,
            page: Page::Main,
            modal: None,
            generator: None,
            file_dialog: None,
            clip: Clip::new(),
            banner: None,
            last_activity: Instant::now(),
            last_poll: Instant::now(),
            dark: false,
            actions: vec![],
            allow_close: false,
            jobs: vec![],
            was_minimized: false,
            applied_theme: None,
            search_focus_request: false,
            pending_import: None,
        };
        let mut to_open: Vec<PathBuf> = vec![];
        if app.cfg.open_previous_databases {
            to_open.extend(app.cfg.last_open_files.iter().filter(|p| p.exists()).cloned());
        }
        for f in files {
            let f = std::fs::canonicalize(&f).unwrap_or(f);
            if !to_open.contains(&f) {
                to_open.push(f);
            }
        }
        for p in to_open {
            app.open_path(&p);
        }
        app
    }

    pub fn open_path(&mut self, p: &Path) {
        let p = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        if let Some(i) = self.tabs.iter().position(|t| t.path.as_deref() == Some(p.as_path())) {
            self.cur = i;
            return;
        }
        match std::fs::read(&p) {
            Ok(d) => match kdbx::probe(&d) {
                Ok(_) => {}
                Err(kpxc::error::Error::Kdb1) => {
                    self.modal = Some(Modal::kdb1(p.clone()));
                    return;
                }
                Err(e) => {
                    self.show_banner(format!("Could not open {}: {e}", p.display()), MsgKind::Error);
                    return;
                }
            },
            Err(e) => {
                self.show_banner(format!("Could not open {}: {e}", p.display()), MsgKind::Error);
                return;
            }
        }
        let kf = self.cfg.key_file_for(&p);
        self.tabs.push(Tab { path: Some(p.clone()), state: TabState::Locked(UnlockForm::new(kf)) });
        self.cur = self.tabs.len() - 1;
        self.cfg.add_recent(&p);
        self.cfg.save();
    }

    pub fn show_banner(&mut self, text: impl Into<String>, kind: MsgKind) {
        self.banner = Some((text.into(), kind, Instant::now()));
    }

    pub fn cur_open(&mut self) -> Option<&mut OpenDb> {
        let i = self.cur;
        self.tabs.get_mut(i).and_then(|t| t.open_mut())
    }

    pub fn cur_open_ref(&self) -> Option<&OpenDb> {
        self.tabs.get(self.cur).and_then(|t| t.open())
    }

    /// Start unlocking tab `i` in a background thread (KDF can take a second).
    pub fn start_unlock(&mut self, i: usize) {
        let path = match self.tabs.get(i).and_then(|t| t.path.clone()) {
            Some(p) => p,
            None => return,
        };
        if let Some(Tab { state: TabState::Locked(form), .. }) = self.tabs.get_mut(i) {
            if form.busy.is_some() {
                return;
            }
            let password = std::mem::take(&mut form.password);
            let keyfile = if form.show_keyfile { form.keyfile.clone() } else { None };
            form.error = None;
            let (tx, rx) = channel();
            form.busy = Some(rx);
            std::thread::spawn(move || {
                let res = (|| -> Result<Database, String> {
                    let data = zeroize::Zeroizing::new(std::fs::read(&path).map_err(|e| e.to_string())?);
                    let mut key = CompositeKey::new();
                    if let Some(k) = &keyfile {
                        key.set_keyfile(Some(k)).map_err(|e| e.to_string())?;
                    }
                    if password.is_empty() && keyfile.is_some() {
                        // KeePassXC: try key file only, then with an empty password
                        match kdbx::open(&data, &key) {
                            Ok(db) => return Ok(db),
                            Err(kpxc::error::Error::InvalidKey) => {}
                            Err(e) => return Err(e.to_string()),
                        }
                    }
                    key.set_password(Some(&password));
                    kdbx::open(&data, &key).map_err(|e| e.to_string())
                })();
                let _ = tx.send(res);
            });
        }
    }

    pub fn lock_tab(&mut self, i: usize) -> bool {
        let autosave = self.cfg.auto_save_on_exit || self.cfg.auto_save_after_every_change;
        let needs_save = self.tabs.get(i).and_then(|t| t.open()).map(|o| o.modified).unwrap_or(false);
        if needs_save {
            if autosave && self.tabs[i].path.is_some() {
                if !self.save_tab(i) {
                    return false;
                }
            } else {
                self.cur = i;
                self.modal = Some(Modal::UnsavedOnLock(i));
                return false;
            }
        }
        let tab = &mut self.tabs[i];
        if tab.path.is_none() {
            return false;
        }
        if let TabState::Open(o) = &tab.state {
            let kf = o.db.key.keyfile_path.clone();
            tab.state = TabState::Locked(UnlockForm::new(kf.or_else(|| self.cfg.key_file_for(tab.path.as_ref().unwrap()))));
        }
        true
    }

    pub fn lock_all(&mut self, ctx: &Context) {
        for i in 0..self.tabs.len() {
            self.lock_tab(i);
        }
        self.clip.clear_now(ctx);
    }

    /// Save tab `i`; returns true on success. Opens "Save As" for new databases.
    pub fn save_tab(&mut self, i: usize) -> bool {
        let backup = self.cfg.backup_before_save;
        let Some(tab) = self.tabs.get_mut(i) else { return false };
        let Some(path) = tab.path.clone() else {
            self.actions.push(Action::FileDialog(FileAction::SaveAs(i)));
            return false;
        };
        let Some(o) = tab.open_mut() else { return false };
        o.db.meta.last_selected_group = Some(o.group);
        match kdbx::save_to_file(&mut o.db, &path, backup) {
            Ok(()) => {
                o.modified = false;
                o.mtime = file_mtime(&path);
                true
            }
            Err(e) => {
                o.notify(format!("Writing the database failed: {e}"), MsgKind::Error);
                false
            }
        }
    }

    /// Mark the current database modified (and auto-save if enabled).
    pub fn changed(&mut self, i: usize) {
        if let Some(o) = self.tabs.get_mut(i).and_then(|t| t.open_mut()) {
            o.modified = true;
        }
        if self.cfg.auto_save_after_every_change && self.tabs.get(i).map(|t| t.path.is_some()).unwrap_or(false) {
            self.save_tab(i);
        }
    }

    pub fn close_tab(&mut self, i: usize, force: bool) -> bool {
        if i >= self.tabs.len() {
            return true;
        }
        let modified = self.tabs[i].open().map(|o| o.modified).unwrap_or(false);
        if modified && !force {
            if self.cfg.auto_save_on_exit && self.tabs[i].path.is_some() {
                if !self.save_tab(i) {
                    return false;
                }
            } else {
                self.cur = i;
                self.modal = Some(Modal::UnsavedOnClose(i, false));
                return false;
            }
        }
        self.tabs.remove(i);
        if self.cur >= self.tabs.len() {
            self.cur = self.tabs.len().saturating_sub(1);
        }
        true
    }

    pub fn copy(&mut self, ctx: &Context, text: &str, what: &str) {
        self.clip.copy(ctx, text);
        let msg = if self.cfg.clear_clipboard {
            format!("{what} copied to clipboard (clears in {} s)", self.cfg.clear_clipboard_secs)
        } else {
            format!("{what} copied to clipboard")
        };
        if let Some(o) = self.cur_open() {
            o.notify(msg, MsgKind::Info);
        }
        if self.cfg.minimize_on_copy {
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }
        if let Some(o) = self.cur_open() {
            if let Some(e) = o.current_entry().map(|e| e.uuid) {
                if let Some(en) = o.db.root.find_entry_mut(e) {
                    en.times.last_access = now();
                    en.times.usage_count += 1;
                }
            }
        }
    }

    pub fn open_file_dialog(&mut self, action: FileAction) {
        use filedialog::*;
        let start = self.cfg.last_dir.clone();
        let cur_path = self.tabs.get(self.cur).and_then(|t| t.path.clone());
        let (mode, title, filters, start): (Mode, &str, Vec<Filter>, Option<PathBuf>) = match &action {
            FileAction::OpenDatabase => (Mode::Open, "Open database", vec![KDBX, ALL], start),
            FileAction::SaveAs(_) => (Mode::Save, "Save database as", vec![KDBX, ALL], cur_path.or(start)),
            FileAction::SaveBackup(_) => (
                Mode::Save,
                "Save database backup",
                vec![KDBX, ALL],
                cur_path.map(|p| {
                    let stem = p.file_stem().unwrap_or_default().to_string_lossy().into_owned();
                    p.with_file_name(format!("{stem}.backup.kdbx"))
                }),
            ),
            FileAction::WizardSave | FileAction::ImportSave => {
                (Mode::Save, "Save database", vec![KDBX, ALL], start.map(|d| d.join("Passwords.kdbx")))
            }
            FileAction::UnlockKeyFile(_)
            | FileAction::WizardKeyFile
            | FileAction::SettingsKeyFile
            | FileAction::MergeKeyFile
            | FileAction::Kdb1KeyFile => (Mode::Open, "Select a key file", vec![ALL, KEYFILE], start),
            FileAction::WizardCreateKeyFile | FileAction::SettingsCreateKeyFile => {
                (Mode::Save, "Create a key file", vec![KEYFILE, ALL], start.map(|d| d.join("Passwords.keyx")))
            }
            FileAction::AddAttachment => (Mode::Open, "Select files", vec![ALL], start),
            FileAction::SaveAttachment(name, _) => (Mode::Save, "Save attachment", vec![ALL], start.map(|d| d.join(name))),
            FileAction::AddCustomIcon => (Mode::Open, "Select image", vec![IMAGES, ALL], start),
            FileAction::ImportCsv => (Mode::Open, "Import CSV file", vec![CSV, ALL], start),
            FileAction::ImportKdb1 => (Mode::Open, "Import KeePass 1 database", vec![KDB, ALL], start),
            FileAction::ImportXml => (Mode::Open, "Import KeePass 2 XML file", vec![XML, ALL], start),
            FileAction::ExportXml => (Mode::Save, "Export database to XML file", vec![XML, ALL], start.map(|d| d.join("export.xml"))),
            FileAction::ExportCsv => (Mode::Save, "Export database to CSV file", vec![CSV, ALL], start.map(|d| d.join("export.csv"))),
            FileAction::ExportHtml => (Mode::Save, "Export database to HTML file", vec![HTML, ALL], start.map(|d| d.join("export.html"))),
            FileAction::MergeFrom => (Mode::Open, "Merge database", vec![KDBX, ALL], start),
        };
        self.file_dialog = Some((FileDialog::new(mode, title, start.as_deref(), filters), action));
    }
}

// ------------------------------------------------------------------------------------------
// eframe::App
// ------------------------------------------------------------------------------------------

impl eframe::App for KpApp {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        // Theme
        let dark = theme::resolve_dark(ctx, self.cfg.theme);
        if self.applied_theme != Some((dark, self.cfg.compact_mode)) {
            theme::apply(ctx, dark, self.cfg.compact_mode);
            self.applied_theme = Some((dark, self.cfg.compact_mode));
        }
        self.dark = dark;

        self.handle_activity(ctx);
        self.poll_background(ctx);
        self.handle_shortcuts(ctx);
        self.handle_dropped_files(ctx);
        self.clip.tick(ctx, self.cfg.clear_clipboard, self.cfg.clear_clipboard_secs);
        self.update_title(ctx);

        egui::TopBottomPanel::top("menubar").show(ctx, |ui| self.draw_menu(ui));
        if self.cfg.show_toolbar {
            egui::TopBottomPanel::top("toolbar")
                .frame(egui::Frame::side_top_panel(&ctx.style()).inner_margin(egui::Margin::symmetric(6, 3)))
                .show(ctx, |ui| self.draw_toolbar(ui));
        }
        if let Some((text, kind, t)) = self.banner.clone() {
            if t.elapsed() > Duration::from_secs(12) && kind != MsgKind::Error {
                self.banner = None;
            } else {
                egui::TopBottomPanel::top("banner").show(ctx, |ui| {
                    ui.add_space(4.0);
                    if widgets::message_banner(ui, &mut self.icons, kind, &text) {
                        self.banner = None;
                    }
                    ui.add_space(2.0);
                });
                ctx.request_repaint_after(Duration::from_secs(1));
            }
        }

        match &self.page {
            Page::AppSettings(_) => self.draw_app_settings(ctx),
            Page::Main => {
                if self.tabs.is_empty() {
                    egui::CentralPanel::default().show(ctx, |ui| self.draw_welcome(ui));
                } else {
                    if !self.tabs.is_empty() {
                        egui::TopBottomPanel::top("tabbar").show(ctx, |ui| self.draw_tabbar(ui));
                    }
                    let is_open = self.tabs.get(self.cur).map(|t| t.open().is_some()).unwrap_or(false);
                    if is_open {
                        self.draw_database(ctx);
                    } else {
                        egui::CentralPanel::default().show(ctx, |ui| self.draw_unlock(ui));
                    }
                }
            }
        }

        // Dialogs on top
        if self.modal.is_some() {
            self.draw_modal(ctx);
        }
        if let Some(gen) = &mut self.generator {
            let mut res = GenResult::None;
            let m = egui::Modal::new(egui::Id::new("tools-generator")).show(ctx, |ui| {
                ui.set_width(560.0);
                ui.horizontal(|ui| {
                    ui.add(self.icons.action(ui.ctx(), "password-generator", 22.0));
                    ui.heading("Password Generator");
                });
                ui.separator();
                res = gen.ui(ui, &mut self.icons, None);
            });
            if m.should_close() {
                res = GenResult::Close;
            }
            match res {
                GenResult::Copy(s) => {
                    self.clip.copy(ctx, &s);
                    self.show_banner("Password copied to clipboard", MsgKind::Info);
                }
                GenResult::Close | GenResult::Apply(_) => {
                    if let Some(g) = self.generator.take() {
                        g.store(&mut self.cfg);
                        self.cfg.save();
                    }
                }
                GenResult::None => {}
            }
        }
        if let Some((fd, _)) = &mut self.file_dialog {
            fd.show(ctx, &mut self.icons);
            if let Some(res) = fd.result.clone() {
                let (_, action) = self.file_dialog.take().unwrap();
                if let Some(p) = res {
                    if let Some(d) = p.parent() {
                        self.cfg.last_dir = Some(d.to_path_buf());
                    }
                    self.on_file_chosen(ctx, action, p);
                } else {
                    self.on_file_cancelled(action);
                }
            }
        }

        // Process queued actions
        let actions: Vec<Action> = std::mem::take(&mut self.actions);
        for a in actions {
            self.run_action(ctx, a);
        }

        // Window close handling
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close {
            self.try_quit(ctx);
        }
        ctx.request_repaint_after(Duration::from_secs(1));
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.cfg.last_open_files = self.tabs.iter().filter_map(|t| t.path.clone()).collect();
        self.cfg.save();
        self.clip.clear_now(&egui::Context::default());
    }
}

impl KpApp {
    fn update_title(&mut self, ctx: &Context) {
        let title = match self.tabs.get(self.cur) {
            Some(t) if matches!(self.page, Page::Main) => format!("{} - KeePassXC", t.title()),
            _ => "KeePassXC".to_string(),
        };
        let cur = ctx.input(|i| i.viewport().title.clone());
        if cur.as_deref() != Some(title.as_str()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title));
        }
    }

    fn try_quit(&mut self, ctx: &Context) {
        // Save or ask for every modified database
        let mut blocked = false;
        for i in 0..self.tabs.len() {
            let modified = self.tabs[i].open().map(|o| o.modified).unwrap_or(false);
            if modified {
                if self.cfg.auto_save_on_exit && self.tabs[i].path.is_some() {
                    if !self.save_tab(i) {
                        blocked = true;
                    }
                } else {
                    self.cur = i;
                    self.modal = Some(Modal::UnsavedOnClose(i, true));
                    blocked = true;
                    break;
                }
            }
        }
        if blocked {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        } else {
            self.allow_close = true;
            self.cfg.last_open_files = self.tabs.iter().filter_map(|t| t.path.clone()).collect();
            self.cfg.save();
            self.clip.clear_now(ctx);
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn handle_activity(&mut self, ctx: &Context) {
        let active = ctx.input(|i| !i.events.is_empty() || i.pointer.is_moving());
        if active {
            self.last_activity = Instant::now();
        }
        if self.cfg.lock_after_idle && self.tabs.iter().any(|t| t.open().is_some()) {
            let limit = Duration::from_secs(self.cfg.lock_after_idle_secs.max(10) as u64);
            if self.last_activity.elapsed() >= limit {
                self.lock_all(ctx);
                self.last_activity = Instant::now();
            }
        }
        let minimized = ctx.input(|i| i.viewport().minimized.unwrap_or(false));
        if minimized && !self.was_minimized && self.cfg.lock_on_minimize {
            self.lock_all(ctx);
        }
        self.was_minimized = minimized;
        // Clear search after inactivity
        if self.cfg.clear_search {
            let secs = self.cfg.clear_search_secs as u64;
            for t in &mut self.tabs {
                if let Some(o) = t.open_mut() {
                    if !o.search.is_empty()
                        && o.last_search_input.elapsed() > Duration::from_secs(secs)
                        && self.last_activity.elapsed() > Duration::from_secs(secs)
                    {
                        o.search.clear();
                    }
                }
            }
        }
        // External file changes (poll every 2 seconds)
        if self.last_poll.elapsed() > Duration::from_secs(2) {
            self.last_poll = Instant::now();
            if self.cfg.auto_reload_on_change {
                self.check_external_changes();
            }
        }
    }

    fn check_external_changes(&mut self) {
        for i in 0..self.tabs.len() {
            let Some(path) = self.tabs[i].path.clone() else { continue };
            let Some(o) = self.tabs[i].open_mut() else { continue };
            let m = file_mtime(&path);
            if m.is_none() || o.mtime.is_none() || m == o.mtime {
                continue;
            }
            o.mtime = m;
            // Reload with the same credentials
            let key = o.db.key.clone();
            let cache = o.db.kdf_cache.clone();
            let data = match std::fs::read(&path) {
                Ok(d) => d,
                Err(_) => continue,
            };
            match kdbx::open_cached(&data, &key, cache.as_ref()) {
                Ok(newdb) => {
                    if o.modified {
                        // Merge external changes into our modified copy
                        let report = kpxc::core::merge::merge(&mut o.db, &newdb);
                        o.notify(format!("The database file changed on disk; merged {} change(s).", report.changes.len()), MsgKind::Info);
                    } else {
                        let group = o.group;
                        let sel = o.selected.clone();
                        o.db = newdb;
                        o.group = if o.db.root.find_group(group).is_some() { group } else { o.db.root.uuid };
                        o.selected = sel.into_iter().filter(|u| o.db.root.find_entry(*u).is_some()).collect();
                        o.notify("The database file changed on disk and was reloaded.", MsgKind::Info);
                    }
                }
                Err(e) => o.notify(format!("The database file changed on disk but could not be reloaded: {e}"), MsgKind::Warning),
            }
        }
    }

    fn poll_background(&mut self, ctx: &Context) {
        let mut unlocked: Vec<(usize, Database)> = vec![];
        for (i, t) in self.tabs.iter_mut().enumerate() {
            if let TabState::Locked(form) = &mut t.state {
                if let Some(rx) = &form.busy {
                    match rx.try_recv() {
                        Ok(Ok(db)) => {
                            form.busy = None;
                            unlocked.push((i, db));
                        }
                        Ok(Err(e)) => {
                            form.busy = None;
                            form.error = Some(e);
                            form.focus = true;
                        }
                        Err(std::sync::mpsc::TryRecvError::Empty) => ctx.request_repaint_after(Duration::from_millis(100)),
                        Err(_) => form.busy = None,
                    }
                }
            }
        }
        for (i, db) in unlocked {
            let path = self.tabs[i].path.clone();
            if let Some(p) = &path {
                self.cfg.set_key_file_for(p, db.key.keyfile_path.as_deref());
                self.cfg.add_recent(p);
                self.cfg.save();
            }
            let mut o = OpenDb::new(db, path.as_deref());
            if o.db.meta.master_key_change_force > 0 {
                if let Some(changed) = o.db.meta.master_key_changed {
                    if (chrono::Utc::now() - changed).num_days() > o.db.meta.master_key_change_force {
                        o.notify("It is time to change the master key of this database (Database → Database Security).", MsgKind::Warning);
                    }
                }
            }
            self.tabs[i].state = TabState::Open(Box::new(o));
            self.last_activity = Instant::now();
        }
        // Other jobs
        let mut done = vec![];
        for (idx, (_, rx)) in self.jobs.iter().enumerate() {
            match rx.try_recv() {
                Ok(r) => done.push((idx, Some(r))),
                Err(std::sync::mpsc::TryRecvError::Empty) => ctx.request_repaint_after(Duration::from_millis(100)),
                Err(_) => done.push((idx, None)),
            }
        }
        for (idx, r) in done.into_iter().rev() {
            self.jobs.remove(idx);
            match r {
                Some(JobResult::Created(db, path)) => {
                    let mut o = OpenDb::new(db, Some(&path));
                    o.notify("Database created.", MsgKind::Positive);
                    self.tabs.push(Tab { path: Some(path.clone()), state: TabState::Open(Box::new(o)) });
                    self.cur = self.tabs.len() - 1;
                    self.cfg.add_recent(&path);
                    self.cfg.save();
                }
                Some(JobResult::Imported(db, what)) => {
                    self.modal = Some(Modal::set_credentials_for_import(db, &what));
                }
                Some(JobResult::MergeSource(src)) => {
                    let cur = self.cur;
                    if let Some(o) = self.cur_open() {
                        let report = kpxc::core::merge::merge(&mut o.db, &src);
                        let n = report.changes.len();
                        if n == 0 {
                            o.notify("Database was not modified by merge operation.", MsgKind::Info);
                        } else {
                            o.notify(format!("Successfully merged the database files ({n} change(s))."), MsgKind::Positive);
                        }
                        if n > 0 {
                            self.changed(cur);
                        }
                    }
                }
                Some(JobResult::Failed(e)) => self.show_banner(e, MsgKind::Error),
                None => {}
            }
        }
    }

    fn handle_dropped_files(&mut self, ctx: &Context) {
        let files: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
        for f in files {
            self.open_path(&f);
        }
    }

    fn handle_shortcuts(&mut self, ctx: &Context) {
        if self.modal.is_some() || self.file_dialog.is_some() || self.generator.is_some() {
            return;
        }
        let typing = ctx.wants_keyboard_input();
        let sc = |m: Modifiers, k: Key| KeyboardShortcut::new(m, k);
        let cmd = Modifiers::COMMAND;
        let cs = Modifiers::COMMAND | Modifiers::SHIFT;
        let mut acts = vec![];
        let mut table: Vec<(KeyboardShortcut, Action)> = vec![
            (sc(cs, Key::N), Action::NewDatabase),
            (sc(cmd, Key::O), Action::OpenDialog),
            (sc(cs, Key::S), Action::SaveAs),
            (sc(cmd, Key::S), Action::Save),
            (sc(cmd, Key::W), Action::Close(usize::MAX)),
            (sc(cmd, Key::L), Action::LockAll),
            (sc(cmd, Key::Q), Action::Quit),
            (sc(cmd, Key::N), Action::NewEntry),
            (sc(cmd, Key::E), Action::EditEntry),
            (sc(cmd, Key::K), Action::CloneEntry),
            (sc(cmd, Key::B), Action::CopyUsername),
            (sc(cmd | Modifiers::ALT, Key::U), Action::CopyUrl),
            (sc(cmd, Key::U), Action::OpenUrl),
            (sc(cs, Key::T), Action::ShowTotp),
            (sc(cmd, Key::T), Action::CopyTotp),
            (sc(cmd, Key::G), Action::Generator),
            (sc(cmd, Key::Comma), Action::AppSettings),
            (sc(cs, Key::C), Action::CopyPassword),
            (sc(cmd, Key::PageDown), Action::SelectTab(usize::MAX - 1)),
            (sc(cmd, Key::PageUp), Action::SelectTab(usize::MAX - 2)),
            (sc(cs, Key::Tab), Action::SelectTab(usize::MAX - 2)),
            (sc(cmd, Key::Tab), Action::SelectTab(usize::MAX - 1)),
            (sc(cmd, Key::F), Action::Banner(String::new(), MsgKind::Info)),
            (sc(cmd, Key::M), Action::Banner("__minimize".into(), MsgKind::Info)),
        ];
        if !typing {
            table.push((sc(Modifiers::NONE, Key::Delete), Action::DeleteEntries));
            table.push((sc(Modifiers::NONE, Key::Enter), Action::EditEntry));
        }
        ctx.input_mut(|i| {
            for (s, a) in table {
                if i.consume_shortcut(&s) {
                    acts.push(a);
                }
            }
            // Ctrl+C arrives as a Copy event in egui
            if !typing && i.events.iter().any(|e| matches!(e, egui::Event::Copy)) {
                acts.push(Action::CopyPassword);
            }
        });
        for a in acts {
            match a {
                Action::Banner(s, _) if s.is_empty() => self.search_focus_request = true,
                Action::Banner(s, _) if s == "__minimize" => ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true)),
                Action::Close(usize::MAX) => self.actions.push(Action::Close(self.cur)),
                Action::SelectTab(x) if x == usize::MAX - 1 => {
                    if !self.tabs.is_empty() {
                        self.cur = (self.cur + 1) % self.tabs.len();
                    }
                }
                Action::SelectTab(x) if x == usize::MAX - 2 => {
                    if !self.tabs.is_empty() {
                        self.cur = (self.cur + self.tabs.len() - 1) % self.tabs.len();
                    }
                }
                a => {
                    // Entry actions only apply while browsing an open database
                    let browsing = self.cur_open_ref().map(|o| matches!(o.view, View::Browse)).unwrap_or(false);
                    let needs_browse = matches!(
                        a,
                        Action::NewEntry
                            | Action::EditEntry
                            | Action::CloneEntry
                            | Action::CopyUsername
                            | Action::CopyPassword
                            | Action::CopyUrl
                            | Action::OpenUrl
                            | Action::ShowTotp
                            | Action::CopyTotp
                            | Action::DeleteEntries
                    );
                    if !needs_browse || browsing {
                        self.actions.push(a);
                    }
                }
            }
        }
    }

    // --------------------------------------------------------------------------------------
    // Menu & toolbar
    // --------------------------------------------------------------------------------------

    fn menu_item(&mut self, ui: &mut egui::Ui, icon: &str, label: &str, shortcut: &str, enabled: bool, action: Action) {
        let img = self.icons.action(ui.ctx(), icon, 16.0);
        let mut b = egui::Button::image_and_text(img, label);
        if !shortcut.is_empty() {
            b = b.shortcut_text(shortcut);
        }
        if ui.add_enabled(enabled, b).clicked() {
            self.actions.push(action);
            ui.close_menu();
        }
    }

    fn draw_menu(&mut self, ui: &mut egui::Ui) {
        let has_open = self.cur_open_ref().is_some();
        let browsing = self.cur_open_ref().map(|o| matches!(o.view, View::Browse)).unwrap_or(false);
        let has_entry = browsing && self.cur_open_ref().map(|o| !o.selected.is_empty()).unwrap_or(false);
        let single = browsing && self.cur_open_ref().map(|o| o.selected.len() == 1).unwrap_or(false);
        let has_totp = single && self.cur_open_ref().and_then(|o| o.current_entry()).map(|e| e.has_totp()).unwrap_or(false);
        let has_tab = !self.tabs.is_empty();
        let in_rb = self.cur_open_ref().map(|o| o.selected.iter().any(|u| o.db.is_entry_recycled(*u))).unwrap_or(false);
        egui::menu::bar(ui, |ui| {
            ui.menu_button("Database", |ui| {
                self.menu_item(ui, "document-open", "Open Database…", "Ctrl+O", true, Action::OpenDialog);
                let recent = self.cfg.recent_files.clone();
                ui.add_enabled_ui(!recent.is_empty(), |ui| {
                    ui.menu_button("Open Recent", |ui| {
                        for p in &recent {
                            if ui.button(p.display().to_string()).clicked() {
                                self.actions.push(Action::Open(p.clone()));
                                ui.close_menu();
                            }
                        }
                        ui.separator();
                        if ui.button("Clear History").clicked() {
                            self.cfg.recent_files.clear();
                            self.cfg.save();
                            ui.close_menu();
                        }
                    });
                });
                ui.separator();
                self.menu_item(ui, "document-save", "Save Database", "Ctrl+S", has_open, Action::Save);
                self.menu_item(ui, "document-save-as", "Save Database As…", "Ctrl+Shift+S", has_open, Action::SaveAs);
                self.menu_item(ui, "document-save-copy", "Save Database Backup…", "", has_open, Action::SaveBackup);
                self.menu_item(ui, "document-close", "Close Database", "Ctrl+W", has_tab, Action::Close(self.cur));
                ui.separator();
                self.menu_item(ui, "document-new", "New Database…", "Ctrl+Shift+N", true, Action::NewDatabase);
                self.menu_item(ui, "database-merge", "Merge From Database…", "", has_open, Action::Merge);
                ui.separator();
                self.menu_item(ui, "database-settings", "Database Settings…", "", has_open, Action::DbSettings(0));
                self.menu_item(ui, "database-change-key", "Database Security…", "", has_open, Action::DbSettings(1));
                self.menu_item(ui, "reports", "Database Reports…", "", has_open, Action::DbReports);
                ui.separator();
                ui.menu_button("Import", |ui| {
                    self.menu_item(ui, "csv", "CSV File…", "", true, Action::ImportCsv);
                    self.menu_item(ui, "document-import", "KeePass 1 Database…", "", true, Action::ImportKdb1);
                    self.menu_item(ui, "document-import", "KeePass 2 XML File…", "", true, Action::ImportXml);
                });
                ui.add_enabled_ui(has_open, |ui| {
                    ui.menu_button("Export", |ui| {
                        self.menu_item(ui, "document-export", "KeePass XML File…", "", true, Action::ExportXml);
                        self.menu_item(ui, "csv", "CSV File…", "", true, Action::ExportCsv);
                        self.menu_item(ui, "document-export", "HTML File…", "", true, Action::ExportHtml);
                    });
                });
                ui.separator();
                self.menu_item(ui, "database-lock-all", "Lock All Databases", "Ctrl+L", has_open, Action::LockAll);
                self.menu_item(ui, "application-exit", "Quit", "Ctrl+Q", true, Action::Quit);
            });
            ui.menu_button("Entries", |ui| {
                self.menu_item(ui, "entry-new", "New Entry…", "Ctrl+N", browsing, Action::NewEntry);
                self.menu_item(ui, "entry-edit", "Edit Entry…", "Ctrl+E", single, Action::EditEntry);
                self.menu_item(ui, "entry-clone", "Clone Entry…", "Ctrl+K", single, Action::CloneEntry);
                self.menu_item(ui, "entry-delete", "Delete Entry…", "Delete", has_entry, Action::DeleteEntries);
                if in_rb {
                    self.menu_item(ui, "entry-restore", "Restore Entry", "", has_entry, Action::RestoreEntries);
                }
                ui.separator();
                self.menu_item(ui, "username-copy", "Copy Username", "Ctrl+B", single, Action::CopyUsername);
                self.menu_item(ui, "password-copy", "Copy Password", "Ctrl+C", single, Action::CopyPassword);
                self.menu_item(ui, "url-copy", "Copy URL", "Ctrl+Alt+U", single, Action::CopyUrl);
                ui.add_enabled_ui(single, |ui| {
                    ui.menu_button("Copy Attribute", |ui| {
                        self.menu_item(ui, "clipboard-text", "Title", "", true, Action::CopyTitle);
                        self.menu_item(ui, "clipboard-text", "Notes", "", true, Action::CopyNotes);
                        let attrs: Vec<String> = self
                            .cur_open_ref()
                            .and_then(|o| o.current_entry())
                            .map(|e| e.custom_attributes().map(|a| a.key.clone()).collect())
                            .unwrap_or_default();
                        if !attrs.is_empty() {
                            ui.separator();
                        }
                        for a in attrs {
                            self.menu_item(ui, "attributes-copy", &a, "", true, Action::CopyAttribute(a.clone()));
                        }
                    });
                    ui.menu_button("TOTP", |ui| {
                        self.menu_item(ui, "totp-copy", "Copy TOTP", "Ctrl+T", has_totp, Action::CopyTotp);
                        self.menu_item(ui, "totp", "Show TOTP", "Ctrl+Shift+T", has_totp, Action::ShowTotp);
                        self.menu_item(ui, "qrcode", "Show TOTP QR Code", "", has_totp, Action::TotpQr);
                        ui.separator();
                        self.menu_item(ui, "totp-edit", "Set up TOTP…", "", true, Action::SetupTotp);
                    });
                });
                self.menu_item(ui, "web", "Open URL", "Ctrl+U", single, Action::OpenUrl);
                self.menu_item(ui, "entry-expire", "Expire Entry", "", has_entry, Action::ExpireEntries);
                ui.add_enabled(false, egui::Button::image_and_text(self.icons.action(ui.ctx(), "auto-type", 16.0), "Perform Auto-Type"))
                    .on_disabled_hover_text("Auto-Type is not available on Wayland (same as KeePassXC).");
            });
            ui.menu_button("Groups", |ui| {
                self.menu_item(ui, "group-new", "New Group…", "", browsing, Action::NewGroup);
                self.menu_item(ui, "group-edit", "Edit Group…", "", browsing, Action::EditGroup);
                self.menu_item(ui, "group-delete", "Delete Group…", "", browsing, Action::DeleteGroup);
                self.menu_item(ui, "group-empty-trash", "Empty Recycle Bin…", "", browsing, Action::EmptyRecycleBin);
                ui.separator();
                self.menu_item(ui, "sort-alphabetical-ascending", "Sort Groups A-Z", "", browsing, Action::SortGroups(true));
                self.menu_item(ui, "sort-alphabetical-descending", "Sort Groups Z-A", "", browsing, Action::SortGroups(false));
            });
            ui.menu_button("Tools", |ui| {
                self.menu_item(ui, "password-generator", "Password Generator", "Ctrl+G", true, Action::Generator);
                self.menu_item(ui, "configure", "Settings", "Ctrl+,", true, Action::AppSettings);
            });
            ui.menu_button("View", |ui| {
                ui.menu_button("Theme", |ui| {
                    let mut t = self.cfg.theme;
                    ui.radio_value(&mut t, Theme::Automatic, "Automatic");
                    ui.radio_value(&mut t, Theme::Light, "Light");
                    ui.radio_value(&mut t, Theme::Dark, "Dark");
                    if t != self.cfg.theme {
                        self.cfg.theme = t;
                        self.cfg.save();
                        ui.close_menu();
                    }
                });
                let mut changed = false;
                changed |= ui.checkbox(&mut self.cfg.compact_mode, "Compact Mode").changed();
                changed |= ui.checkbox(&mut self.cfg.show_toolbar, "Show Toolbar").changed();
                changed |= ui.checkbox(&mut self.cfg.show_preview_panel, "Show Preview Panel").changed();
                changed |= ui.checkbox(&mut self.cfg.show_tags_view, "Show Tags Panel").changed();
                ui.separator();
                changed |= ui.checkbox(&mut self.cfg.hide_usernames, "Hide Usernames").changed();
                changed |= ui.checkbox(&mut self.cfg.hide_passwords, "Hide Passwords").changed();
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("Zoom:");
                    if ui.button("−").clicked() {
                        self.cfg.ui_scale = (self.cfg.ui_scale - 0.1).max(0.6);
                        ui.ctx().set_zoom_factor(self.cfg.ui_scale);
                        changed = true;
                    }
                    ui.label(format!("{:.0}%", self.cfg.ui_scale * 100.0));
                    if ui.button("+").clicked() {
                        self.cfg.ui_scale = (self.cfg.ui_scale + 0.1).min(2.5);
                        ui.ctx().set_zoom_factor(self.cfg.ui_scale);
                        changed = true;
                    }
                });
                if changed {
                    self.cfg.save();
                }
            });
            ui.menu_button("Help", |ui| {
                self.menu_item(ui, "keyboard-shortcuts", "Keyboard Shortcuts", "", true, Action::Shortcuts);
                ui.separator();
                self.menu_item(ui, "help-about", "About KeePassXC", "", true, Action::About);
            });
        });
    }

    fn draw_toolbar(&mut self, ui: &mut egui::Ui) {
        let has_open = self.cur_open_ref().is_some();
        let browsing = self.cur_open_ref().map(|o| matches!(o.view, View::Browse)).unwrap_or(false) && matches!(self.page, Page::Main);
        let single = browsing && self.cur_open_ref().map(|o| o.selected.len() == 1).unwrap_or(false);
        let any = browsing && self.cur_open_ref().map(|o| !o.selected.is_empty()).unwrap_or(false);
        ui.horizontal(|ui| {
            let icons = &mut self.icons;
            let a = |cond: bool, act: Action, acts: &mut Vec<Action>| {
                if cond {
                    acts.push(act);
                }
            };
            let acts = &mut self.actions;
            a(widgets::tool_button(ui, icons, "document-open", "Open database (Ctrl+O)", true), Action::OpenDialog, acts);
            a(widgets::tool_button(ui, icons, "document-save", "Save database (Ctrl+S)", has_open), Action::Save, acts);
            a(widgets::tool_button(ui, icons, "database-lock-all", "Lock all databases (Ctrl+L)", has_open), Action::LockAll, acts);
            widgets::toolbar_separator(ui);
            a(widgets::tool_button(ui, icons, "entry-new", "Create a new entry (Ctrl+N)", browsing), Action::NewEntry, acts);
            a(widgets::tool_button(ui, icons, "entry-edit", "Edit entry (Ctrl+E)", single), Action::EditEntry, acts);
            a(widgets::tool_button(ui, icons, "entry-delete", "Delete entry (Del)", any), Action::DeleteEntries, acts);
            widgets::toolbar_separator(ui);
            a(widgets::tool_button(ui, icons, "username-copy", "Copy username (Ctrl+B)", single), Action::CopyUsername, acts);
            a(widgets::tool_button(ui, icons, "password-copy", "Copy password (Ctrl+C)", single), Action::CopyPassword, acts);
            a(widgets::tool_button(ui, icons, "url-copy", "Copy URL (Ctrl+Alt+U)", single), Action::CopyUrl, acts);
            widgets::tool_button(ui, icons, "auto-type", "Perform Auto-Type – not available on Wayland", false);
            widgets::toolbar_separator(ui);
            a(widgets::tool_button(ui, icons, "password-generator", "Password Generator (Ctrl+G)", true), Action::Generator, acts);
            a(widgets::tool_button(ui, icons, "configure", "Settings (Ctrl+,)", true), Action::AppSettings, acts);

            // Search box (right aligned)
            if let Some(o) = self.tabs.get_mut(self.cur).and_then(|t| t.open_mut()) {
                if matches!(o.view, View::Browse) && matches!(self.page, Page::Main) {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        widgets::icon_button(ui, &mut self.icons, "system-help", 16.0, SEARCH_HELP, true).clicked();
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut o.search)
                                .hint_text("Search (Ctrl+F)…")
                                .desired_width(260.0)
                                .id(egui::Id::new("main-search")),
                        );
                        if self.search_focus_request {
                            resp.request_focus();
                            self.search_focus_request = false;
                        }
                        if resp.changed() {
                            o.last_search_input = Instant::now();
                            o.selected.clear();
                        }
                        if resp.has_focus() && ui.input(|i| i.key_pressed(Key::Escape)) {
                            o.search.clear();
                        }
                        if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                            // Select first result like KeePassXC
                            o.scroll_to_selected = true;
                            o.selected.clear();
                            o.selected.push(Uuid::nil());
                        }
                        ui.add(self.icons.action(ui.ctx(), "system-search", 16.0));
                    });
                }
            }
        });
    }

    fn draw_tabbar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            let mut close = None;
            for i in 0..self.tabs.len() {
                let sel = i == self.cur;
                let title = self.tabs[i].title();
                let locked = self.tabs[i].open().is_none();
                let fill = if sel { ui.visuals().extreme_bg_color } else { ui.visuals().widgets.inactive.weak_bg_fill };
                egui::Frame::new()
                    .fill(fill)
                    .stroke(egui::Stroke::new(
                        1.0_f32,
                        if sel { ui.visuals().selection.bg_fill } else { ui.visuals().widgets.noninteractive.bg_stroke.color },
                    ))
                    .corner_radius(egui::CornerRadius { nw: 4, ne: 4, sw: 0, se: 0 })
                    .inner_margin(egui::Margin::symmetric(8, 3))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.add(self.icons.action(ui.ctx(), if locked { "lock" } else { "lock-open" }, 14.0));
                            let r = ui.add(
                                egui::Label::new(if sel { RichText::new(&title).strong() } else { RichText::new(&title) })
                                    .sense(egui::Sense::click()),
                            );
                            if r.clicked() {
                                self.cur = i;
                            }
                            if r.middle_clicked() {
                                close = Some(i);
                            }
                            if let Some(p) = &self.tabs[i].path {
                                r.on_hover_text(p.display().to_string());
                            }
                            if widgets::icon_button(ui, &mut self.icons, "dialog-close", 12.0, "Close database", true).clicked() {
                                close = Some(i);
                            }
                        });
                    });
            }
            if let Some(i) = close {
                self.actions.push(Action::Close(i));
            }
        });
    }

    // --------------------------------------------------------------------------------------
    // Welcome & unlock
    // --------------------------------------------------------------------------------------

    fn draw_welcome(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space((ui.available_height() * 0.10).max(20.0));
            ui.add(self.icons.app(ui.ctx(), 128.0, 0));
            ui.add_space(12.0);
            ui.label(RichText::new(format!("Welcome to KeePassXC {}", kpxc::VERSION)).size(26.0).strong());
            ui.add_space(4.0);
            ui.label(RichText::new("Start storing your passwords securely in a KeePassXC database").size(15.0));
            ui.add_space(18.0);
            ui.horizontal(|ui| {
                let w = 3.0 * 170.0 + 2.0 * 8.0;
                ui.add_space((ui.available_width() - w).max(0.0) / 2.0);
                let mut btn = |ui: &mut egui::Ui, icon: &str, label: &str| -> bool {
                    let img = self.icons.action(ui.ctx(), icon, 20.0);
                    ui.add_sized([170.0, 40.0], egui::Button::image_and_text(img, label)).clicked()
                };
                if btn(ui, "document-new", "Create Database") {
                    self.actions.push(Action::NewDatabase);
                }
                if btn(ui, "document-open", "Open Database") {
                    self.actions.push(Action::OpenDialog);
                }
                let r = ui.add_sized(
                    [170.0, 40.0],
                    egui::Button::image_and_text(self.icons.action(ui.ctx(), "document-import", 20.0), "Import File"),
                );
                let pid = egui::Id::new("welcome-import-popup");
                if r.clicked() {
                    ui.memory_mut(|m| m.toggle_popup(pid));
                }
                egui::popup_below_widget(ui, pid, &r, egui::PopupCloseBehavior::CloseOnClick, |ui| {
                    ui.set_min_width(170.0);
                    if ui.button("CSV File…").clicked() {
                        self.actions.push(Action::ImportCsv);
                    }
                    if ui.button("KeePass 1 Database…").clicked() {
                        self.actions.push(Action::ImportKdb1);
                    }
                    if ui.button("KeePass 2 XML File…").clicked() {
                        self.actions.push(Action::ImportXml);
                    }
                });
            });
            ui.add_space(26.0);
            if !self.cfg.recent_files.is_empty() {
                ui.label(RichText::new("Recent databases").strong().size(15.0));
                ui.add_space(4.0);
                let recent = self.cfg.recent_files.clone();
                egui::Frame::new()
                    .fill(ui.visuals().extreme_bg_color)
                    .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                    .corner_radius(4.0)
                    .inner_margin(6)
                    .show(ui, |ui| {
                        ui.set_width(560.0);
                        for p in recent.iter().take(10) {
                            let exists = p.exists();
                            let r = ui.add_enabled(
                                exists,
                                egui::Button::image_and_text(
                                    self.icons.action(ui.ctx(), "document-open-recent", 16.0),
                                    p.display().to_string(),
                                )
                                .frame(false)
                                .min_size(Vec2::new(548.0, 24.0)),
                            );
                            if r.clicked() {
                                self.actions.push(Action::Open(p.clone()));
                            }
                        }
                    });
            }
            ui.add_space(16.0);
            ui.label(RichText::new("🔒 Offline edition: this application never connects to the network.").small().weak());
        });
    }

    fn draw_unlock(&mut self, ui: &mut egui::Ui) {
        let i = self.cur;
        let path = self.tabs[i].path.clone().unwrap_or_default();
        let mut do_unlock = false;
        let mut browse = false;
        let mut close = false;
        let icons = &mut self.icons;
        let TabState::Locked(form) = &mut self.tabs[i].state else { return };
        ui.vertical_centered(|ui| {
            ui.add_space((ui.available_height() * 0.12).max(20.0));
            let width = 520.0;
            ui.allocate_ui_with_layout(Vec2::new(width, 0.0), Layout::top_down(Align::LEFT), |ui| {
                ui.set_width(width);
                ui.horizontal(|ui| {
                    ui.add(icons.app(ui.ctx(), 56.0, 1));
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Unlock KeePassXC Database").size(22.0).strong());
                        ui.label(RichText::new(path.file_name().unwrap_or_default().to_string_lossy()).size(14.0))
                            .on_hover_text(path.display().to_string());
                    });
                });
                ui.add_space(14.0);
                if let Some(e) = form.error.clone() {
                    if widgets::message_banner(ui, icons, MsgKind::Error, &format!("Failed to open the database. {e}")) {
                        form.error = None;
                    }
                    ui.add_space(8.0);
                }
                let busy = form.busy.is_some();
                ui.label("Enter Password:");
                ui.add_enabled_ui(!busy, |ui| {
                    let (r, _) = widgets::password_field(ui, icons, &mut form.password, &mut form.show_password, "Password", false, width);
                    if form.focus {
                        r.request_focus();
                        form.focus = false;
                    }
                    if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        do_unlock = true;
                    }
                    ui.add_space(8.0);
                    if form.show_keyfile {
                        ui.label("Key File:");
                        ui.horizontal(|ui| {
                            let mut text = form.keyfile.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
                            let r = ui.add(
                                egui::TextEdit::singleline(&mut text)
                                    .hint_text("Key file to unlock the database")
                                    .desired_width(width - 130.0),
                            );
                            if r.changed() {
                                form.keyfile = if text.trim().is_empty() { None } else { Some(PathBuf::from(text.trim())) };
                            }
                            if ui.button("Browse…").clicked() {
                                browse = true;
                            }
                            if widgets::icon_button(ui, icons, "edit-clear-locationbar-rtl", 16.0, "Clear key file", form.keyfile.is_some())
                                .clicked()
                            {
                                form.keyfile = None;
                            }
                        });
                        ui.label(RichText::new("This is not your *.kdbx database file!").small().weak());
                    } else if ui.link("I have a key file").clicked() {
                        form.show_keyfile = true;
                    }
                    ui.add_space(14.0);
                    ui.horizontal(|ui| {
                        if ui.add_sized([150.0, 30.0], egui::Button::new(RichText::new("Unlock Database").strong())).clicked() {
                            do_unlock = true;
                        }
                        if ui.add_sized([90.0, 30.0], egui::Button::new("Cancel")).clicked() {
                            close = true;
                        }
                    });
                });
                if busy {
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Unlocking database…");
                    });
                }
            });
        });
        if do_unlock {
            self.start_unlock(i);
        }
        if browse {
            self.open_file_dialog(FileAction::UnlockKeyFile(i));
        }
        if close {
            self.actions.push(Action::Close(i));
        }
    }

    // --------------------------------------------------------------------------------------
    // File dialog results
    // --------------------------------------------------------------------------------------

    fn on_file_cancelled(&mut self, action: FileAction) {
        if let FileAction::WizardSave = action {
            // return to wizard
        }
    }

    fn on_file_chosen(&mut self, ctx: &Context, action: FileAction, p: PathBuf) {
        match action {
            FileAction::OpenDatabase => self.open_path(&p),
            FileAction::UnlockKeyFile(i) => {
                if let Some(Tab { state: TabState::Locked(f), .. }) = self.tabs.get_mut(i) {
                    f.keyfile = Some(p);
                    f.show_keyfile = true;
                }
            }
            FileAction::SaveAs(i) => {
                let backup = self.cfg.backup_before_save;
                if let Some(t) = self.tabs.get_mut(i) {
                    if let TabState::Open(o) = &mut t.state {
                        match kdbx::save_to_file(&mut o.db, &p, backup) {
                            Ok(()) => {
                                o.modified = false;
                                o.mtime = file_mtime(&p);
                                t.path = Some(std::fs::canonicalize(&p).unwrap_or(p.clone()));
                                self.cfg.add_recent(&p);
                                self.cfg.save();
                            }
                            Err(e) => o.notify(format!("Writing the database failed: {e}"), MsgKind::Error),
                        }
                    }
                }
            }
            FileAction::SaveBackup(i) => {
                if let Some(o) = self.tabs.get_mut(i).and_then(|t| t.open_mut()) {
                    let mut copy = o.db.clone();
                    match kdbx::save_to_file(&mut copy, &p, false) {
                        Ok(()) => o.notify(format!("Backup saved to {}", p.display()), MsgKind::Positive),
                        Err(e) => o.notify(format!("Could not save backup: {e}"), MsgKind::Error),
                    }
                }
            }
            FileAction::ExportXml | FileAction::ExportCsv | FileAction::ExportHtml => {
                if let Some(o) = self.cur_open() {
                    let data = match action {
                        FileAction::ExportXml => kdbx::export_xml(&o.db).map_err(|e| e.to_string()),
                        FileAction::ExportCsv => Ok(kpxc::format::csv::export(&o.db)),
                        _ => Ok(super::html::export(&o.db).into_bytes()),
                    };
                    let res = data.and_then(|d| write_private(&p, &d).map_err(|e| e.to_string()));
                    match res {
                        Ok(()) => o.notify(format!("Exported to {} (unencrypted!)", p.display()), MsgKind::Warning),
                        Err(e) => o.notify(format!("Export failed: {e}"), MsgKind::Error),
                    }
                }
            }
            FileAction::MergeFrom => {
                self.modal = Some(Modal::merge(p));
            }
            FileAction::ImportCsv => match std::fs::read(&p) {
                Ok(d) => self.modal = Some(Modal::csv_import(p, d)),
                Err(e) => self.show_banner(format!("Could not read file: {e}"), MsgKind::Error),
            },
            FileAction::ImportKdb1 => self.modal = Some(Modal::kdb1(p)),
            FileAction::ImportXml => {
                match std::fs::read(&p).map_err(|e| e.to_string()).and_then(|d| kdbx::import_xml(&d).map_err(|e| e.to_string())) {
                    Ok(mut db) => {
                        if db.meta.database_name.is_empty() {
                            db.meta.database_name = p.file_stem().unwrap_or_default().to_string_lossy().into_owned();
                        }
                        self.modal = Some(Modal::set_credentials_for_import(db, "KeePass XML"));
                    }
                    Err(e) => self.show_banner(format!("Import failed: {e}"), MsgKind::Error),
                }
            }
            FileAction::AddAttachment | FileAction::AddCustomIcon => {
                let cur = self.cur;
                let data = std::fs::read(&p);
                if let Some(o) = self.tabs.get_mut(cur).and_then(|t| t.open_mut()) {
                    match data {
                        Ok(d) => match &mut o.view {
                            View::EditEntry(ed) => {
                                if matches!(action, FileAction::AddAttachment) {
                                    ed.add_attachment(p.file_name().unwrap_or_default().to_string_lossy().into_owned(), d);
                                } else {
                                    ed.add_custom_icon(&mut o.db, &d, p.file_stem().unwrap_or_default().to_string_lossy().as_ref());
                                }
                            }
                            View::EditGroup(ed) => {
                                ed.add_custom_icon(&mut o.db, &d, p.file_stem().unwrap_or_default().to_string_lossy().as_ref());
                            }
                            _ => {}
                        },
                        Err(e) => o.notify(format!("Could not read file: {e}"), MsgKind::Error),
                    }
                }
            }
            FileAction::SaveAttachment(_, data) => {
                let r = std::fs::write(&p, &data);
                if let Some(o) = self.cur_open() {
                    match r {
                        Ok(()) => o.notify(format!("Saved {}", p.display()), MsgKind::Positive),
                        Err(e) => o.notify(format!("Could not save attachment: {e}"), MsgKind::Error),
                    }
                }
            }
            FileAction::WizardKeyFile
            | FileAction::WizardCreateKeyFile
            | FileAction::WizardSave
            | FileAction::MergeKeyFile
            | FileAction::Kdb1KeyFile
            | FileAction::ImportSave => {
                self.modal_file_chosen(ctx, action, p);
            }
            FileAction::SettingsKeyFile | FileAction::SettingsCreateKeyFile => {
                if let Some(o) = self.cur_open() {
                    if let View::Settings(s) = &mut o.view {
                        s.key_file_chosen(&p, matches!(action, FileAction::SettingsCreateKeyFile));
                    }
                }
            }
        }
        self.cfg.save();
    }

    // --------------------------------------------------------------------------------------
    // Actions
    // --------------------------------------------------------------------------------------

    pub fn run_action(&mut self, ctx: &Context, a: Action) {
        let cur = self.cur;
        match a {
            Action::NewDatabase => self.modal = Some(Modal::new_wizard()),
            Action::OpenDialog => self.open_file_dialog(FileAction::OpenDatabase),
            Action::Open(p) => self.open_path(&p),
            Action::Save => {
                if self.cur_open_ref().is_some() && self.save_tab(cur) {
                    if let Some(o) = self.cur_open() {
                        o.notify("Database saved.", MsgKind::Positive);
                    }
                }
            }
            Action::SaveAs => {
                if self.cur_open_ref().is_some() {
                    self.open_file_dialog(FileAction::SaveAs(cur));
                }
            }
            Action::SaveBackup => {
                if self.cur_open_ref().is_some() {
                    self.open_file_dialog(FileAction::SaveBackup(cur));
                }
            }
            Action::Close(i) => {
                self.close_tab(i, false);
            }
            Action::Lock(i) => {
                self.lock_tab(i);
            }
            Action::LockAll => self.lock_all(ctx),
            Action::Quit => self.try_quit(ctx),
            Action::DbSettings(page) => {
                if let Some(o) = self.cur_open() {
                    o.view = View::Settings(Box::new(DbSettingsEditor::new(&o.db, page)));
                }
            }
            Action::DbReports => {
                if let Some(o) = self.cur_open() {
                    o.view = View::Reports(Box::new(ReportsView::new(&o.db)));
                }
            }
            Action::ImportCsv => self.open_file_dialog(FileAction::ImportCsv),
            Action::ImportKdb1 => self.open_file_dialog(FileAction::ImportKdb1),
            Action::ImportXml => self.open_file_dialog(FileAction::ImportXml),
            Action::ExportXml => self.modal = Some(Modal::ExportWarning(FileAction::ExportXml)),
            Action::ExportCsv => self.modal = Some(Modal::ExportWarning(FileAction::ExportCsv)),
            Action::ExportHtml => self.modal = Some(Modal::ExportWarning(FileAction::ExportHtml)),
            Action::Merge => {
                if self.cur_open_ref().is_some() {
                    self.open_file_dialog(FileAction::MergeFrom);
                }
            }
            Action::NewEntry => {
                let use_group_icon = self.cfg.use_group_icon_on_entry_creation;
                if let Some(o) = self.cur_open() {
                    let mut e = Entry::new();
                    let g = o.db.root.find_group(o.group).cloned();
                    if let Some(g) = &g {
                        if use_group_icon && g.icon_id != DEFAULT_GROUP_ICON {
                            e.icon_id = g.icon_id;
                            e.custom_icon = g.custom_icon;
                        }
                    }
                    if !o.db.meta.default_username.is_empty() {
                        e.set_value(USERNAME, &o.db.meta.default_username.clone());
                    }
                    let mp = o.db.meta.memory_protection.clone();
                    for a in &mut e.attributes {
                        a.protected = match a.key.as_str() {
                            TITLE => mp.title,
                            USERNAME => mp.username,
                            PASSWORD => mp.password,
                            URL => mp.url,
                            NOTES => mp.notes,
                            _ => a.protected,
                        };
                    }
                    let gid = o.group;
                    o.view = View::EditEntry(Box::new(EntryEditor::new(&o.db, e, true, gid)));
                }
            }
            Action::EditEntry => {
                if let Some(o) = self.cur_open() {
                    if let Some(e) = o.current_entry().cloned() {
                        let gid = o.db.root.entry_parent(e.uuid).unwrap_or(o.group);
                        o.view = View::EditEntry(Box::new(EntryEditor::new(&o.db, e, false, gid)));
                    }
                }
            }
            Action::CloneEntry => {
                if let Some(o) = self.cur_open() {
                    if let Some(e) = o.current_entry().cloned() {
                        self.modal = Some(Modal::clone_entry(e.uuid));
                    }
                }
            }
            Action::DeleteEntries => {
                if let Some(o) = self.cur_open() {
                    if !o.selected.is_empty() {
                        let permanent = !o.db.meta.recycle_bin_enabled || o.selected.iter().all(|u| o.db.is_entry_recycled(*u));
                        let titles: Vec<String> =
                            o.selected.iter().filter_map(|u| o.db.root.find_entry(*u)).map(|e| e.title().to_string()).collect();
                        let refs = o.selected.iter().filter(|u| references_entry(&o.db, **u)).count();
                        self.modal = Some(Modal::DeleteEntries { uuids: o.selected.clone(), titles, permanent, references: refs });
                    }
                }
            }
            Action::RestoreEntries => {
                let mut changed = false;
                if let Some(o) = self.cur_open() {
                    for u in o.selected.clone() {
                        if let Some(e) = o.db.root.find_entry(u) {
                            let target = e
                                .previous_parent
                                .filter(|g| o.db.root.find_group(*g).is_some() && !o.db.is_in_recycle_bin_group(*g))
                                .unwrap_or(o.db.root.uuid);
                            changed |= o.db.move_entry(u, target);
                        }
                    }
                    o.selected.clear();
                }
                if changed {
                    self.changed(cur);
                }
            }
            Action::CopyTitle | Action::CopyUsername | Action::CopyPassword | Action::CopyUrl | Action::CopyNotes => {
                let v = self.cur_open_ref().and_then(|o| {
                    let e = o.current_entry()?;
                    let (field, label) = match a {
                        Action::CopyTitle => (TITLE, "Title"),
                        Action::CopyUsername => (USERNAME, "Username"),
                        Action::CopyPassword => (PASSWORD, "Password"),
                        Action::CopyUrl => (URL, "URL"),
                        _ => (NOTES, "Notes"),
                    };
                    let mut v = o.db.resolve(e, e.get(field));
                    if field == URL {
                        v = v.trim().to_string();
                    }
                    Some((v, label))
                });
                if let Some((v, label)) = v {
                    self.copy(ctx, &v, label);
                }
            }
            Action::CopyAttribute(k) => {
                let v = self.cur_open_ref().and_then(|o| o.current_entry().map(|e| o.db.resolve(e, e.get(&k))));
                if let Some(v) = v {
                    self.copy(ctx, &v, &k);
                }
            }
            Action::CopyText(v, label) => self.copy(ctx, &v, &label),
            Action::CopyTotp => {
                let v = self.cur_open_ref().and_then(|o| o.current_entry()).and_then(TotpSettings::from_entry).map(|t| t.generate_now());
                if let Some(v) = v {
                    self.copy(ctx, &v, "TOTP");
                }
            }
            Action::OpenUrl => {
                let url = self.cur_open_ref().and_then(|o| {
                    o.current_entry().map(|e| {
                        let u = if e.override_url.trim().is_empty() { e.url().to_string() } else { e.override_url.clone() };
                        o.db.resolve(e, &u)
                    })
                });
                if let Some(u) = url {
                    let u = u.trim().to_string();
                    if !u.is_empty() {
                        let full = if u.contains("://") || u.starts_with("cmd://") { u } else { format!("https://{u}") };
                        if let Some(cmd) = full.strip_prefix("cmd://") {
                            self.show_banner(format!("Command URLs are not executed for safety: {cmd}"), MsgKind::Warning);
                        } else {
                            // Hand the URL to the user's default browser (explicit user action).
                            let _ = std::process::Command::new("xdg-open")
                                .arg(&full)
                                .stdout(std::process::Stdio::null())
                                .stderr(std::process::Stdio::null())
                                .spawn();
                            if self.cfg.minimize_on_open_url {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                            }
                        }
                    }
                }
            }
            Action::ShowTotp => {
                if let Some(u) = self.cur_open_ref().and_then(|o| o.current_entry()).filter(|e| e.has_totp()).map(|e| e.uuid) {
                    self.modal = Some(Modal::ShowTotp(u));
                }
            }
            Action::TotpQr => {
                if let Some(u) = self.cur_open_ref().and_then(|o| o.current_entry()).filter(|e| e.has_totp()).map(|e| e.uuid) {
                    self.modal = Some(Modal::TotpQr(u, None));
                }
            }
            Action::SetupTotp => {
                if let Some(e) = self.cur_open_ref().and_then(|o| o.current_entry()).cloned() {
                    self.modal = Some(Modal::totp_setup(&e));
                }
            }
            Action::ExpireEntries => {
                let mut changed = false;
                if let Some(o) = self.cur_open() {
                    for u in o.selected.clone() {
                        if let Some(mut e) = o.db.root.find_entry(u).cloned() {
                            e.times.expires = true;
                            e.times.expiry = now();
                            o.db.update_entry(e);
                            changed = true;
                        }
                    }
                }
                if changed {
                    self.changed(cur);
                }
            }
            Action::MoveEntries(uuids, target) => {
                let mut changed = false;
                if let Some(o) = self.cur_open() {
                    for u in uuids {
                        changed |= o.db.move_entry(u, target);
                    }
                }
                if changed {
                    self.changed(cur);
                }
            }
            Action::NewGroup => {
                if let Some(o) = self.cur_open() {
                    let gid = o.group;
                    o.view = View::EditGroup(Box::new(GroupEditor::new(&o.db, Group::new(""), true, gid)));
                }
            }
            Action::EditGroup => {
                if let Some(o) = self.cur_open() {
                    if let Some(g) = o.db.root.find_group(o.group).cloned() {
                        let parent = o.db.root.group_parent(g.uuid).unwrap_or(o.db.root.uuid);
                        o.view = View::EditGroup(Box::new(GroupEditor::new(&o.db, g, false, parent)));
                    }
                }
            }
            Action::DeleteGroup => {
                if let Some(o) = self.cur_open() {
                    if o.group != o.db.root.uuid {
                        let g = o.db.root.find_group(o.group).unwrap();
                        let permanent = !o.db.meta.recycle_bin_enabled || o.db.is_in_recycle_bin_group(o.group);
                        self.modal = Some(Modal::DeleteGroup { uuid: g.uuid, name: g.name.clone(), permanent });
                    }
                }
            }
            Action::EmptyRecycleBin => {
                if self
                    .cur_open_ref()
                    .map(|o| o.db.recycle_bin().map(|g| !g.entries.is_empty() || !g.groups.is_empty()).unwrap_or(false))
                    .unwrap_or(false)
                {
                    self.modal = Some(Modal::EmptyRecycleBin);
                }
            }
            Action::MoveGroup(g, target) => {
                let mut changed = false;
                if let Some(o) = self.cur_open() {
                    changed = o.db.move_group(g, target);
                }
                if changed {
                    self.changed(cur);
                }
            }
            Action::SortGroups(asc) => {
                if let Some(o) = self.cur_open() {
                    let gid = o.group;
                    if let Some(g) = o.db.root.find_group_mut(gid) {
                        fn sort(g: &mut Group, asc: bool) {
                            g.groups.sort_by(|a, b| {
                                let o = a.name.to_lowercase().cmp(&b.name.to_lowercase());
                                if asc {
                                    o
                                } else {
                                    o.reverse()
                                }
                            });
                            for c in &mut g.groups {
                                sort(c, asc);
                            }
                        }
                        sort(g, asc);
                    }
                }
                self.changed(cur);
            }
            Action::Generator => {
                if self.generator.is_none() {
                    self.generator = Some(GeneratorState::from_config(&self.cfg));
                }
            }
            Action::AppSettings => self.page = Page::AppSettings(Box::new(AppSettingsPage::new(&self.cfg))),
            Action::About => self.modal = Some(Modal::About),
            Action::Shortcuts => self.modal = Some(Modal::Shortcuts),
            Action::SelectTab(i) => {
                if i < self.tabs.len() {
                    self.cur = i;
                }
            }
            Action::Banner(t, k) => self.show_banner(t, k),
            Action::FileDialog(fa) => self.open_file_dialog(fa),
        }
    }
}

/// Does any other entry reference this entry ({REF:…@I:uuid})?
pub fn references_entry(db: &Database, uuid: Uuid) -> bool {
    let needle = uuid.simple().to_string().to_uppercase();
    db.root
        .all_entries()
        .iter()
        .any(|e| e.uuid != uuid && e.attributes.iter().any(|a| a.value.contains("{REF:") && a.value.to_uppercase().contains(&needle)))
}

pub fn write_private(p: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(p)?;
    f.write_all(data)
}

pub const SEARCH_HELP: &str = "Search terms (KeePassXC syntax):\n\
  word          match title, username, URL, notes, tags\n\
  field:word    title: user(name): pw/password: url: notes: attr: attach:\n\
                group: tag: is:expired  is:expired-7  is:weak  has:totp  uuid:\n\
  _Attr:value   match a custom attribute value\n\
  -term / !term exclude matches\n\
  +term         exact match (case sensitive)\n\
  *term         raw regular expression\n\
  \"two words\"   quoted phrase\n\
Wildcards: * (any), ? (one char), | (or)";
