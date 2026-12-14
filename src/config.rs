//! Application settings, stored locally in `$XDG_CONFIG_HOME/keerust/keerust.toml`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::core::generator::{PassphraseOptions, PasswordOptions};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
/// Colour scheme.
pub enum Theme {
    /// Follow the desktop's light/dark setting.
    Automatic,
    /// Always light.
    Light,
    /// Always dark.
    Dark,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
/// What double-clicking an entry's Title or Notes cell does (other cells copy their own value).
pub enum DoubleClickAction {
    /// Open the entry editor.
    Edit,
    /// Copy the username.
    CopyUsername,
    /// Copy the password.
    CopyPassword,
    /// Open the URL.
    OpenUrl,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
/// Entry table columns: visibility, order and widths.
pub struct Columns {
    /// Show the Title column.
    pub title: bool,
    /// Show the Username column.
    pub username: bool,
    /// Show the Password column.
    pub password: bool,
    /// Show the URL column.
    pub url: bool,
    /// Show the Notes column.
    pub notes: bool,
    /// Show the Expires column.
    pub expires: bool,
    /// Show the Created column.
    pub created: bool,
    /// Show the Modified column.
    pub modified: bool,
    /// Show the Accessed column.
    pub accessed: bool,
    /// Show the attachment count column.
    pub attachments: bool,
    /// Show the Size column.
    pub size: bool,
    /// Show the TOTP column.
    pub totp: bool,
    /// Show the Group column (always shown in search results).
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
    /// Inner window width in points (logical pixels, before UI zoom).
    pub width: f32,
    /// Inner window height in points (logical pixels, before UI zoom).
    pub height: f32,
    /// Whether the window was maximized.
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
/// All application settings, saved as TOML. Missing keys take their default value.
pub struct Config {
    // General → Startup
    /// Reopen the databases that were open when the app was closed.
    pub open_previous_databases: bool,
    /// Remember which key file was used for each database.
    pub remember_last_key_files: bool,
    // General → File management
    /// Save after every change.
    pub auto_save_after_every_change: bool,
    /// Save when locking or closing a database.
    pub auto_save_on_exit: bool,
    /// Keep a copy of the previous file as `<name>.old.kdbx` when saving.
    pub backup_before_save: bool,
    /// Reload (and merge unsaved changes) when the file changes on disk.
    pub auto_reload_on_change: bool,
    // General → Entry management
    /// New entries get their group's icon.
    pub use_group_icon_on_entry_creation: bool,
    /// Minimize the window after copying to the clipboard.
    pub minimize_on_copy: bool,
    /// Minimize the window after opening a URL.
    pub minimize_on_open_url: bool,
    /// Double-click behaviour for Title/Notes cells.
    pub double_click_action: DoubleClickAction,
    // General → User interface
    /// Colour scheme.
    pub theme: Theme,
    /// Show the toolbar.
    pub show_toolbar: bool,
    /// Show the entry preview panel.
    pub show_preview_panel: bool,
    /// Show the Searches and Tags panel.
    pub show_tags_view: bool,
    /// Show notes in a monospace font.
    pub monospace_notes: bool,
    /// Smaller rows and spacing.
    pub compact_mode: bool,
    /// Interface zoom factor (0.6-2.5).
    pub ui_scale: f32,
    /// Mask usernames in the entry table.
    pub hide_usernames: bool,
    /// Mask passwords in the entry table.
    pub hide_passwords: bool,
    /// Entry table columns.
    pub columns: Columns,
    // Security
    /// Clear the clipboard after copying a secret.
    pub clear_clipboard: bool,
    /// Seconds before the clipboard is cleared.
    pub clear_clipboard_secs: u32,
    /// Clear the search field after a period without typing.
    pub clear_search: bool,
    /// Seconds before the search field is cleared.
    pub clear_search_secs: u32,
    /// Lock databases after a period of inactivity.
    pub lock_after_idle: bool,
    /// Seconds of inactivity before locking.
    pub lock_after_idle_secs: u32,
    /// Lock databases when the window is minimized.
    pub lock_on_minimize: bool,
    /// Hide passwords in the preview panel until revealed.
    pub passwords_preview_hidden: bool,
    /// Hide notes in the preview panel.
    pub hide_notes: bool,
    /// Case-sensitive search.
    pub search_case_sensitive: bool,
    /// Search only the selected group and its subgroups.
    pub search_limit_to_group: bool,
    // Generator
    /// The generator opens in passphrase mode.
    pub generator_mode_passphrase: bool,
    /// Last used password generator options.
    pub password: PasswordOptions,
    /// Last used passphrase generator options.
    pub passphrase: PassphraseOptions,
    // State
    /// Recently opened databases, newest first (at most 10).
    pub recent_files: Vec<PathBuf>,
    /// Databases open when the app was last closed.
    pub last_open_files: Vec<PathBuf>,
    /// Key file last used for each database, as `(database, key file)` pairs. Kept only if
    /// `remember_last_key_files` is on.
    pub last_key_files: Vec<(PathBuf, PathBuf)>,
    /// Folder last used in the file dialog.
    pub last_dir: Option<PathBuf>,
    /// Window and panel geometry.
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

/// Settings directory: `$XDG_CONFIG_HOME/keerust`, or `~/.config/keerust`.
pub fn config_dir() -> PathBuf {
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME").filter(|s| !s.is_empty()) {
        PathBuf::from(x).join("keerust")
    } else {
        home_dir().join(".config").join("keerust")
    }
}

/// The user's home directory (`$HOME`, or `/` if unset).
pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"))
}

impl Config {
    /// Path of the settings file.
    pub fn path() -> PathBuf {
        config_dir().join("keerust.toml")
    }

    /// Load the settings. A missing or unreadable file gives the defaults; invalid sizes are reset.
    pub fn load() -> Config {
        let mut cfg: Config = std::fs::read_to_string(Self::path()).ok().and_then(|s| toml::from_str(&s).ok()).unwrap_or_default();
        cfg.window.sanitize();
        cfg.columns.widths.retain(|_, w| w.is_finite() && *w >= 30.0 && *w <= 4000.0);
        cfg
    }

    /// Save the settings (atomically, mode 0600). Errors are ignored: settings are not critical.
    pub fn save(&self) {
        let dir = config_dir();
        let _ = std::fs::create_dir_all(&dir);
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        if let Ok(s) = toml::to_string_pretty(self) {
            let _ = crate::fsutil::write_atomic(&Self::path(), s.as_bytes(), crate::fsutil::PRIVATE);
        }
    }

    /// Put `p` at the top of the recent files list.
    pub fn add_recent(&mut self, p: &std::path::Path) {
        let p = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        self.recent_files.retain(|x| x != &p);
        self.recent_files.insert(0, p);
        self.recent_files.truncate(10);
    }

    /// The key file remembered for `db`, if remembering is on.
    pub fn key_file_for(&self, db: &std::path::Path) -> Option<PathBuf> {
        if !self.remember_last_key_files {
            return None;
        }
        self.last_key_files.iter().find(|(d, _)| d == db).map(|(_, k)| k.clone())
    }

    /// Remember (or forget, with `None`) the key file used for `db`.
    pub fn set_key_file_for(&mut self, db: &std::path::Path, key: Option<&std::path::Path>) {
        self.last_key_files.retain(|(d, _)| d != db);
        if let (true, Some(k)) = (self.remember_last_key_files, key) {
            self.last_key_files.push((db.to_path_buf(), k.to_path_buf()));
        }
    }
}
