//! Application settings, stored locally in `$XDG_CONFIG_HOME/keepassxc-rs/keepassxc.toml`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::core::generator::{PassphraseOptions, PasswordOptions};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Theme {
    Automatic,
    Light,
    Dark,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DoubleClickAction {
    Edit,
    CopyUsername,
    CopyPassword,
    OpenUrl,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Columns {
    pub title: bool,
    pub username: bool,
    pub password: bool,
    pub url: bool,
    pub notes: bool,
    pub expires: bool,
    pub created: bool,
    pub modified: bool,
    pub accessed: bool,
    pub attachments: bool,
    pub size: bool,
    pub totp: bool,
    pub group: bool,
    /// Column order (column keys). Unknown keys are ignored, missing columns are appended.
    pub order: Vec<String>,
    /// Column widths in points, by column key. The last visible column always fills the rest.
    pub widths: BTreeMap<String, f32>,
}

impl Default for Columns {
    fn default() -> Self {
        Columns {
            title: true,
            username: true,
            password: true,
            url: true,
            notes: true,
            expires: false,
            created: false,
            modified: true,
            accessed: false,
            attachments: false,
            size: false,
            totp: false,
            group: false,
            order: vec![],
            widths: BTreeMap::new(),
        }
    }
}

/// Window and panel geometry, remembered between sessions.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowLayout {
    /// Inner window size in points.
    pub width: f32,
    pub height: f32,
    pub maximized: bool,
    /// Width of the group tree on the left.
    pub groups_width: f32,
    /// Height of the entry preview at the bottom.
    pub preview_height: f32,
}

impl Default for WindowLayout {
    fn default() -> Self {
        WindowLayout { width: 1100.0, height: 720.0, maximized: false, groups_width: 220.0, preview_height: 210.0 }
    }
}

impl WindowLayout {
    /// Replace values a hand-edited or corrupted config could make unusable.
    fn sanitize(&mut self) {
        let d = WindowLayout::default();
        let fix = |v: f32, min: f32, max: f32, default: f32| if v.is_finite() { v.clamp(min, max) } else { default };
        self.width = fix(self.width, 760.0, 16384.0, d.width);
        self.height = fix(self.height, 480.0, 16384.0, d.height);
        self.groups_width = fix(self.groups_width, 140.0, 600.0, d.groups_width);
        self.preview_height = fix(self.preview_height, 110.0, 600.0, d.preview_height);
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    // General → Startup
    pub open_previous_databases: bool,
    pub remember_last_key_files: bool,
    // General → File management
    pub auto_save_after_every_change: bool,
    pub auto_save_on_exit: bool,
    pub backup_before_save: bool,
    pub auto_reload_on_change: bool,
    // General → Entry management
    pub use_group_icon_on_entry_creation: bool,
    pub minimize_on_copy: bool,
    pub minimize_on_open_url: bool,
    pub double_click_action: DoubleClickAction,
    // General → User interface
    pub theme: Theme,
    pub show_toolbar: bool,
    pub show_preview_panel: bool,
    pub show_tags_view: bool,
    pub monospace_notes: bool,
    pub compact_mode: bool,
    pub ui_scale: f32,
    pub hide_usernames: bool,
    pub hide_passwords: bool,
    pub columns: Columns,
    // Security
    pub clear_clipboard: bool,
    pub clear_clipboard_secs: u32,
    pub clear_search: bool,
    pub clear_search_secs: u32,
    pub lock_after_idle: bool,
    pub lock_after_idle_secs: u32,
    pub lock_on_minimize: bool,
    pub passwords_preview_hidden: bool,
    pub hide_notes: bool,
    pub search_case_sensitive: bool,
    pub search_limit_to_group: bool,
    // Generator
    pub generator_mode_passphrase: bool,
    pub password: PasswordOptions,
    pub passphrase: PassphraseOptions,
    // State
    pub recent_files: Vec<PathBuf>,
    pub last_open_files: Vec<PathBuf>,
    pub last_key_files: Vec<(PathBuf, PathBuf)>,
    pub last_dir: Option<PathBuf>,
    pub window: WindowLayout,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            open_previous_databases: true,
            remember_last_key_files: true,
            auto_save_after_every_change: true,
            auto_save_on_exit: true,
            backup_before_save: false,
            auto_reload_on_change: true,
            use_group_icon_on_entry_creation: true,
            minimize_on_copy: false,
            minimize_on_open_url: false,
            double_click_action: DoubleClickAction::Edit,
            theme: Theme::Automatic,
            show_toolbar: true,
            show_preview_panel: true,
            show_tags_view: true,
            monospace_notes: false,
            compact_mode: false,
            ui_scale: 1.0,
            hide_usernames: false,
            hide_passwords: true,
            columns: Columns::default(),
            clear_clipboard: true,
            clear_clipboard_secs: 10,
            clear_search: true,
            clear_search_secs: 5 * 60,
            lock_after_idle: false,
            lock_after_idle_secs: 240,
            lock_on_minimize: false,
            passwords_preview_hidden: true,
            hide_notes: false,
            search_case_sensitive: false,
            search_limit_to_group: false,
            generator_mode_passphrase: false,
            password: PasswordOptions::default(),
            passphrase: PassphraseOptions::default(),
            recent_files: vec![],
            last_open_files: vec![],
            last_key_files: vec![],
            last_dir: None,
            window: WindowLayout::default(),
        }
    }
}

pub fn config_dir() -> PathBuf {
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME").filter(|s| !s.is_empty()) {
        PathBuf::from(x).join("keepassxc-rs")
    } else {
        home_dir().join(".config").join("keepassxc-rs")
    }
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"))
}

impl Config {
    pub fn path() -> PathBuf {
        config_dir().join("keepassxc.toml")
    }

    pub fn load() -> Config {
        let mut cfg: Config = std::fs::read_to_string(Self::path()).ok().and_then(|s| toml::from_str(&s).ok()).unwrap_or_default();
        cfg.window.sanitize();
        cfg.columns.widths.retain(|_, w| w.is_finite() && *w >= 30.0 && *w <= 4000.0);
        cfg
    }

    pub fn save(&self) {
        let dir = config_dir();
        let _ = std::fs::create_dir_all(&dir);
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        if let Ok(s) = toml::to_string_pretty(self) {
            let _ = crate::fsutil::write_atomic(&Self::path(), s.as_bytes(), crate::fsutil::PRIVATE);
        }
    }

    pub fn add_recent(&mut self, p: &std::path::Path) {
        let p = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        self.recent_files.retain(|x| x != &p);
        self.recent_files.insert(0, p);
        self.recent_files.truncate(10);
    }

    pub fn key_file_for(&self, db: &std::path::Path) -> Option<PathBuf> {
        if !self.remember_last_key_files {
            return None;
        }
        self.last_key_files.iter().find(|(d, _)| d == db).map(|(_, k)| k.clone())
    }

    pub fn set_key_file_for(&mut self, db: &std::path::Path, key: Option<&std::path::Path>) {
        self.last_key_files.retain(|(d, _)| d != db);
        if let (true, Some(k)) = (self.remember_last_key_files, key) {
            self.last_key_files.push((db.to_path_buf(), k.to_path_buf()));
        }
    }
}
