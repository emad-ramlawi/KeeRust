//! In-memory database model (groups, entries, metadata), mirroring KeePassXC's core.

use chrono::{DateTime, Duration, TimeZone, Utc};
use uuid::Uuid;

use crate::crypto::{Cipher, Kdf};
use crate::format::keys::CompositeKey;

pub type Time = DateTime<Utc>;

pub fn now() -> Time {
    // KDBX stores second precision; truncate so that round-trips compare equal.
    Utc.timestamp_opt(Utc::now().timestamp(), 0).unwrap()
}

pub const TITLE: &str = "Title";
pub const USERNAME: &str = "UserName";
pub const PASSWORD: &str = "Password";
pub const URL: &str = "URL";
pub const NOTES: &str = "Notes";
pub const STANDARD_ATTRIBUTES: [&str; 5] = [TITLE, USERNAME, PASSWORD, URL, NOTES];

pub fn is_standard_attribute(k: &str) -> bool {
    STANDARD_ATTRIBUTES.contains(&k)
}

#[derive(Clone, Debug, PartialEq)]
pub struct Times {
    pub creation: Time,
    pub last_modification: Time,
    pub last_access: Time,
    pub expiry: Time,
    pub expires: bool,
    pub usage_count: u32,
    pub location_changed: Time,
}

impl Default for Times {
    fn default() -> Self {
        let n = now();
        Times { creation: n, last_modification: n, last_access: n, expiry: n, expires: false, usage_count: 0, location_changed: n }
    }
}

impl Times {
    pub fn is_expired(&self) -> bool {
        self.expires && self.expiry <= Utc::now()
    }
    pub fn expires_within_days(&self, days: i64) -> bool {
        self.expires && self.expiry <= Utc::now() + Duration::days(days)
    }
    pub fn touch(&mut self) {
        self.last_modification = now();
        self.last_access = self.last_modification;
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Attribute {
    pub key: String,
    pub value: String,
    pub protected: bool,
}

/// Wipe secrets from memory when they are dropped (e.g. when a database is locked).
impl Drop for Attribute {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.value.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Attachment {
    pub name: String,
    pub data: Vec<u8>,
}

impl Drop for Attachment {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.data.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Association {
    pub window: String,
    pub sequence: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AutoType {
    pub enabled: bool,
    pub obfuscation: u32,
    pub default_sequence: String,
    pub associations: Vec<Association>,
}

impl Default for AutoType {
    fn default() -> Self {
        AutoType { enabled: true, obfuscation: 0, default_sequence: String::new(), associations: vec![] }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct CustomDataItem {
    pub key: String,
    pub value: String,
    pub last_modified: Option<Time>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub uuid: Uuid,
    pub icon_id: u32,
    pub custom_icon: Option<Uuid>,
    pub foreground_color: String,
    pub background_color: String,
    pub override_url: String,
    pub tags: Vec<String>,
    pub quality_check: bool,
    pub previous_parent: Option<Uuid>,
    pub times: Times,
    pub attributes: Vec<Attribute>,
    pub attachments: Vec<Attachment>,
    pub auto_type: AutoType,
    pub custom_data: Vec<CustomDataItem>,
    pub history: Vec<Entry>,
}

impl Default for Entry {
    fn default() -> Self {
        Entry::new()
    }
}

impl Entry {
    pub fn new() -> Entry {
        let mut e = Entry {
            uuid: Uuid::new_v4(),
            icon_id: 0,
            custom_icon: None,
            foreground_color: String::new(),
            background_color: String::new(),
            override_url: String::new(),
            tags: vec![],
            quality_check: true,
            previous_parent: None,
            times: Times::default(),
            attributes: vec![],
            attachments: vec![],
            auto_type: AutoType::default(),
            custom_data: vec![],
            history: vec![],
        };
        for k in STANDARD_ATTRIBUTES {
            e.set(k, "", k == PASSWORD);
        }
        e
    }

    pub fn get(&self, key: &str) -> &str {
        self.attributes.iter().find(|a| a.key == key).map(|a| a.value.as_str()).unwrap_or("")
    }
    pub fn has(&self, key: &str) -> bool {
        self.attributes.iter().any(|a| a.key == key)
    }
    pub fn is_protected(&self, key: &str) -> bool {
        self.attributes.iter().find(|a| a.key == key).map(|a| a.protected).unwrap_or(false)
    }
    pub fn set(&mut self, key: &str, value: &str, protected: bool) {
        if let Some(a) = self.attributes.iter_mut().find(|a| a.key == key) {
            a.value = value.to_string();
            a.protected = protected;
        } else {
            self.attributes.push(Attribute { key: key.to_string(), value: value.to_string(), protected });
        }
    }
    /// Set the value while keeping the existing protection flag.
    pub fn set_value(&mut self, key: &str, value: &str) {
        let p = self.is_protected(key) || key == PASSWORD;
        self.set(key, value, p);
    }
    pub fn remove(&mut self, key: &str) {
        self.attributes.retain(|a| a.key != key);
    }
    pub fn custom_attributes(&self) -> impl Iterator<Item = &Attribute> {
        self.attributes.iter().filter(|a| !is_standard_attribute(&a.key))
    }

    pub fn title(&self) -> &str {
        self.get(TITLE)
    }
    pub fn username(&self) -> &str {
        self.get(USERNAME)
    }
    pub fn password(&self) -> &str {
        self.get(PASSWORD)
    }
    pub fn url(&self) -> &str {
        self.get(URL)
    }
    pub fn notes(&self) -> &str {
        self.get(NOTES)
    }
    pub fn tags_string(&self) -> String {
        self.tags.join(";")
    }
    pub fn set_tags_string(&mut self, s: &str) {
        self.tags = parse_tags(s);
    }

    pub fn is_expired(&self) -> bool {
        self.times.is_expired()
    }

    pub fn has_totp(&self) -> bool {
        crate::core::totp::TotpSettings::from_entry(self).is_some()
    }

    pub fn custom_data_get(&self, key: &str) -> Option<&str> {
        self.custom_data.iter().find(|c| c.key == key).map(|c| c.value.as_str())
    }

    /// Clone of the entry without history (what goes into the history list).
    pub fn snapshot(&self) -> Entry {
        let mut e = self.clone();
        e.history.clear();
        e
    }

    /// Approximate byte size (used for history size limits and the "Size" column).
    pub fn approx_size(&self) -> usize {
        let mut s = 0usize;
        for a in &self.attributes {
            s += a.key.len() + a.value.len();
        }
        for a in &self.attachments {
            s += a.name.len() + a.data.len();
        }
        s += self.tags.iter().map(|t| t.len()).sum::<usize>();
        s += self.auto_type.default_sequence.len();
        for a in &self.auto_type.associations {
            s += a.window.len() + a.sequence.len();
        }
        for c in &self.custom_data {
            s += c.key.len() + c.value.len();
        }
        s
    }

    /// Push the given previous state into history and enforce limits.
    pub fn push_history(&mut self, previous: Entry, max_items: i32, max_size: i64) {
        self.history.push(previous.snapshot());
        self.truncate_history(max_items, max_size);
    }

    pub fn truncate_history(&mut self, max_items: i32, max_size: i64) {
        if max_items >= 0 {
            while self.history.len() > max_items as usize {
                self.history.remove(0);
            }
        }
        if max_size >= 0 {
            let mut total: i64 = 0;
            let mut keep_from = 0usize;
            for (i, h) in self.history.iter().enumerate().rev() {
                total += h.approx_size() as i64;
                if total > max_size {
                    keep_from = i + 1;
                    break;
                }
            }
            if keep_from > 0 {
                self.history.drain(0..keep_from);
            }
        }
    }

    /// Return a copy suitable for "Clone Entry".
    pub fn clone_as_new(&self, suffix_title: bool, keep_history: bool) -> Entry {
        let mut e = self.clone();
        e.uuid = Uuid::new_v4();
        e.times = Times::default();
        if suffix_title {
            let t = format!("{} - Clone", self.title());
            e.set_value(TITLE, &t);
        }
        if !keep_history {
            e.history.clear();
        } else {
            for h in &mut e.history {
                h.uuid = e.uuid;
            }
        }
        e
    }
}

pub fn parse_tags(s: &str) -> Vec<String> {
    let mut v: Vec<String> = s.split([';', ',']).map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
    v.dedup();
    v
}

#[derive(Clone, Debug, PartialEq)]
pub struct Group {
    pub uuid: Uuid,
    pub name: String,
    pub notes: String,
    pub icon_id: u32,
    pub custom_icon: Option<Uuid>,
    pub times: Times,
    pub is_expanded: bool,
    pub default_auto_type_sequence: String,
    pub enable_auto_type: Option<bool>,
    pub enable_searching: Option<bool>,
    pub last_top_visible_entry: Option<Uuid>,
    pub tags: String,
    pub previous_parent: Option<Uuid>,
    pub custom_data: Vec<CustomDataItem>,
    pub groups: Vec<Group>,
    pub entries: Vec<Entry>,
}

pub const DEFAULT_GROUP_ICON: u32 = 48;
pub const RECYCLE_BIN_ICON: u32 = 43;

impl Group {
    pub fn new(name: &str) -> Group {
        Group {
            uuid: Uuid::new_v4(),
            name: name.to_string(),
            notes: String::new(),
            icon_id: DEFAULT_GROUP_ICON,
            custom_icon: None,
            times: Times::default(),
            is_expanded: true,
            default_auto_type_sequence: String::new(),
            enable_auto_type: None,
            enable_searching: None,
            last_top_visible_entry: None,
            tags: String::new(),
            previous_parent: None,
            custom_data: vec![],
            groups: vec![],
            entries: vec![],
        }
    }

    pub fn find_group(&self, uuid: Uuid) -> Option<&Group> {
        if self.uuid == uuid {
            return Some(self);
        }
        self.groups.iter().find_map(|g| g.find_group(uuid))
    }
    pub fn find_group_mut(&mut self, uuid: Uuid) -> Option<&mut Group> {
        if self.uuid == uuid {
            return Some(self);
        }
        self.groups.iter_mut().find_map(|g| g.find_group_mut(uuid))
    }
    pub fn find_entry(&self, uuid: Uuid) -> Option<&Entry> {
        self.entries.iter().find(|e| e.uuid == uuid).or_else(|| self.groups.iter().find_map(|g| g.find_entry(uuid)))
    }
    pub fn find_entry_mut(&mut self, uuid: Uuid) -> Option<&mut Entry> {
        if let Some(i) = self.entries.iter().position(|e| e.uuid == uuid) {
            return Some(&mut self.entries[i]);
        }
        self.groups.iter_mut().find_map(|g| g.find_entry_mut(uuid))
    }
    /// UUID of the group directly containing the entry.
    pub fn entry_parent(&self, uuid: Uuid) -> Option<Uuid> {
        if self.entries.iter().any(|e| e.uuid == uuid) {
            return Some(self.uuid);
        }
        self.groups.iter().find_map(|g| g.entry_parent(uuid))
    }
    pub fn group_parent(&self, uuid: Uuid) -> Option<Uuid> {
        if self.groups.iter().any(|g| g.uuid == uuid) {
            return Some(self.uuid);
        }
        self.groups.iter().find_map(|g| g.group_parent(uuid))
    }
    pub fn remove_entry(&mut self, uuid: Uuid) -> Option<Entry> {
        if let Some(i) = self.entries.iter().position(|e| e.uuid == uuid) {
            return Some(self.entries.remove(i));
        }
        self.groups.iter_mut().find_map(|g| g.remove_entry(uuid))
    }
    pub fn remove_group(&mut self, uuid: Uuid) -> Option<Group> {
        if let Some(i) = self.groups.iter().position(|g| g.uuid == uuid) {
            return Some(self.groups.remove(i));
        }
        self.groups.iter_mut().find_map(|g| g.remove_group(uuid))
    }
    /// Returns true if `uuid` is this group or one of its descendants.
    pub fn contains_group(&self, uuid: Uuid) -> bool {
        self.find_group(uuid).is_some()
    }

    /// All entries in this group and all subgroups (depth first, like KeePassXC).
    pub fn all_entries(&self) -> Vec<&Entry> {
        let mut v = vec![];
        self.collect_entries(&mut v);
        v
    }
    fn collect_entries<'a>(&'a self, v: &mut Vec<&'a Entry>) {
        v.extend(self.entries.iter());
        for g in &self.groups {
            g.collect_entries(v);
        }
    }
    pub fn all_groups(&self) -> Vec<&Group> {
        let mut v = vec![self];
        for g in &self.groups {
            v.extend(g.all_groups());
        }
        v
    }
    pub fn visit_entries_mut(&mut self, f: &mut dyn FnMut(&mut Entry)) {
        for e in &mut self.entries {
            f(e);
        }
        for g in &mut self.groups {
            g.visit_entries_mut(f);
        }
    }

    /// Path of group names from root to `uuid` (inclusive).
    pub fn path_to(&self, uuid: Uuid) -> Option<Vec<String>> {
        if self.uuid == uuid {
            return Some(vec![self.name.clone()]);
        }
        for g in &self.groups {
            if let Some(mut p) = g.path_to(uuid) {
                p.insert(0, self.name.clone());
                return Some(p);
            }
        }
        None
    }

    /// Resolve effective "searching enabled" considering inheritance.
    pub fn searching_enabled(&self, root: &Group) -> bool {
        let mut cur = Some(self.uuid);
        while let Some(u) = cur {
            let g = match root.find_group(u) {
                Some(g) => g,
                None => break,
            };
            if let Some(v) = g.enable_searching {
                return v;
            }
            cur = root.group_parent(u);
        }
        true
    }

    pub fn count_entries_recursive(&self) -> usize {
        self.entries.len() + self.groups.iter().map(|g| g.count_entries_recursive()).sum::<usize>()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct CustomIcon {
    pub uuid: Uuid,
    pub data: Vec<u8>,
    pub name: String,
    pub last_modified: Option<Time>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MemoryProtection {
    pub title: bool,
    pub username: bool,
    pub password: bool,
    pub url: bool,
    pub notes: bool,
}

impl Default for MemoryProtection {
    fn default() -> Self {
        MemoryProtection { title: false, username: false, password: true, url: false, notes: false }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Metadata {
    pub generator: String,
    pub settings_changed: Option<Time>,
    pub database_name: String,
    pub database_name_changed: Option<Time>,
    pub database_description: String,
    pub database_description_changed: Option<Time>,
    pub default_username: String,
    pub default_username_changed: Option<Time>,
    pub maintenance_history_days: u32,
    pub color: String,
    pub master_key_changed: Option<Time>,
    pub master_key_change_rec: i64,
    pub master_key_change_force: i64,
    pub master_key_change_force_once: bool,
    pub memory_protection: MemoryProtection,
    pub custom_icons: Vec<CustomIcon>,
    pub recycle_bin_enabled: bool,
    pub recycle_bin_uuid: Option<Uuid>,
    pub recycle_bin_changed: Option<Time>,
    pub entry_templates_group: Option<Uuid>,
    pub entry_templates_group_changed: Option<Time>,
    pub last_selected_group: Option<Uuid>,
    pub last_top_visible_group: Option<Uuid>,
    pub history_max_items: i32,
    pub history_max_size: i64,
    pub custom_data: Vec<CustomDataItem>,
}

pub const DEFAULT_HISTORY_MAX_ITEMS: i32 = 10;
pub const DEFAULT_HISTORY_MAX_SIZE: i64 = 6 * 1024 * 1024;

impl Default for Metadata {
    fn default() -> Self {
        let n = now();
        Metadata {
            generator: "KeePassXC".into(),
            settings_changed: Some(n),
            database_name: String::new(),
            database_name_changed: Some(n),
            database_description: String::new(),
            database_description_changed: Some(n),
            default_username: String::new(),
            default_username_changed: Some(n),
            maintenance_history_days: 365,
            color: String::new(),
            master_key_changed: Some(n),
            master_key_change_rec: -1,
            master_key_change_force: -1,
            master_key_change_force_once: false,
            memory_protection: MemoryProtection::default(),
            custom_icons: vec![],
            recycle_bin_enabled: true,
            recycle_bin_uuid: None,
            recycle_bin_changed: Some(n),
            entry_templates_group: None,
            entry_templates_group_changed: Some(n),
            last_selected_group: None,
            last_top_visible_group: None,
            history_max_items: DEFAULT_HISTORY_MAX_ITEMS,
            history_max_size: DEFAULT_HISTORY_MAX_SIZE,
            custom_data: vec![],
        }
    }
}

impl Metadata {
    pub fn custom_icon(&self, uuid: Uuid) -> Option<&CustomIcon> {
        self.custom_icons.iter().find(|c| c.uuid == uuid)
    }
    pub fn custom_data_get(&self, key: &str) -> Option<&str> {
        self.custom_data.iter().find(|c| c.key == key).map(|c| c.value.as_str())
    }
    pub fn custom_data_set(&mut self, key: &str, value: &str) {
        let t = Some(now());
        if let Some(c) = self.custom_data.iter_mut().find(|c| c.key == key) {
            c.value = value.to_string();
            c.last_modified = t;
        } else {
            self.custom_data.push(CustomDataItem { key: key.into(), value: value.into(), last_modified: t });
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DeletedObject {
    pub uuid: Uuid,
    pub deletion_time: Time,
}

/// File format version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct KdbxVersion {
    pub major: u16,
    pub minor: u16,
}

impl KdbxVersion {
    pub const V3_1: KdbxVersion = KdbxVersion { major: 3, minor: 1 };
    pub const V4_0: KdbxVersion = KdbxVersion { major: 4, minor: 0 };
    pub const V4_1: KdbxVersion = KdbxVersion { major: 4, minor: 1 };
    pub fn is_v4(self) -> bool {
        self.major >= 4
    }
}

impl std::fmt::Display for KdbxVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KDBX {}.{}", self.major, self.minor)
    }
}

#[derive(Clone, Debug)]
pub struct DbSettings {
    pub version: KdbxVersion,
    pub cipher: Cipher,
    pub kdf: Kdf,
    pub compression: bool,
    /// Raw VariantDictionary bytes of the public custom data header field (preserved as-is).
    pub public_custom_data: Option<Vec<u8>>,
}

impl Default for DbSettings {
    fn default() -> Self {
        DbSettings {
            version: KdbxVersion::V4_0,
            cipher: Cipher::Aes256,
            kdf: Kdf::default_argon2id(),
            compression: true,
            public_custom_data: None,
        }
    }
}

#[derive(Clone)]
pub struct Database {
    pub meta: Metadata,
    pub root: Group,
    pub deleted_objects: Vec<DeletedObject>,
    pub settings: DbSettings,
    pub key: CompositeKey,
    pub kdf_cache: Option<crate::format::kdbx::KdfCache>,
}

impl Database {
    /// New empty database like KeePassXC's "New Database" wizard creates.
    pub fn new(name: &str) -> Database {
        let meta = Metadata { database_name: name.to_string(), ..Metadata::default() };
        let mut root = Group::new("Root");
        root.icon_id = DEFAULT_GROUP_ICON;
        Database { meta, root, deleted_objects: vec![], settings: DbSettings::default(), key: CompositeKey::default(), kdf_cache: None }
    }

    pub fn display_name(&self) -> String {
        if self.meta.database_name.is_empty() {
            self.root.name.clone()
        } else {
            self.meta.database_name.clone()
        }
    }

    pub fn recycle_bin(&self) -> Option<&Group> {
        self.meta.recycle_bin_uuid.and_then(|u| self.root.find_group(u))
    }

    pub fn is_in_recycle_bin_group(&self, group: Uuid) -> bool {
        match self.meta.recycle_bin_uuid {
            Some(rb) => self.root.find_group(rb).map(|g| g.contains_group(group)).unwrap_or(false),
            None => false,
        }
    }

    pub fn is_entry_recycled(&self, entry: Uuid) -> bool {
        match self.root.entry_parent(entry) {
            Some(g) => self.is_in_recycle_bin_group(g),
            None => false,
        }
    }

    /// Ensure the recycle bin group exists and return its uuid.
    pub fn ensure_recycle_bin(&mut self) -> Uuid {
        if let Some(u) = self.meta.recycle_bin_uuid {
            if self.root.find_group(u).is_some() {
                return u;
            }
        }
        let mut g = Group::new("Recycle Bin");
        g.icon_id = RECYCLE_BIN_ICON;
        g.enable_auto_type = Some(false);
        g.enable_searching = Some(false);
        g.is_expanded = false;
        let u = g.uuid;
        self.root.groups.push(g);
        self.meta.recycle_bin_uuid = Some(u);
        self.meta.recycle_bin_changed = Some(now());
        u
    }

    pub fn add_deleted(&mut self, uuid: Uuid) {
        self.deleted_objects.push(DeletedObject { uuid, deletion_time: now() });
    }

    /// Delete an entry: moves to the recycle bin, or permanently deletes if already in it
    /// (or if the recycle bin is disabled). Returns true if permanently deleted.
    pub fn delete_entry(&mut self, uuid: Uuid, force_permanent: bool) -> bool {
        let permanent = force_permanent || !self.meta.recycle_bin_enabled || self.is_entry_recycled(uuid);
        if permanent {
            if self.root.remove_entry(uuid).is_some() {
                self.add_deleted(uuid);
            }
            true
        } else {
            let rb = self.ensure_recycle_bin();
            self.move_entry(uuid, rb);
            false
        }
    }

    pub fn delete_group(&mut self, uuid: Uuid, force_permanent: bool) -> bool {
        if uuid == self.root.uuid {
            return false;
        }
        let is_rb = Some(uuid) == self.meta.recycle_bin_uuid;
        let permanent = force_permanent || is_rb || !self.meta.recycle_bin_enabled || self.is_in_recycle_bin_group(uuid);
        if permanent {
            if let Some(g) = self.root.remove_group(uuid) {
                for sub in g.all_groups() {
                    self.add_deleted(sub.uuid);
                }
                for e in g.all_entries() {
                    self.add_deleted(e.uuid);
                }
                if is_rb {
                    self.meta.recycle_bin_uuid = None;
                }
            }
            true
        } else {
            let rb = self.ensure_recycle_bin();
            self.move_group(uuid, rb);
            false
        }
    }

    pub fn empty_recycle_bin(&mut self) {
        if let Some(rb) = self.meta.recycle_bin_uuid {
            let (groups, entries): (Vec<Uuid>, Vec<Uuid>) = match self.root.find_group(rb) {
                Some(g) => (g.groups.iter().map(|g| g.uuid).collect(), g.entries.iter().map(|e| e.uuid).collect()),
                None => return,
            };
            for e in entries {
                self.delete_entry(e, true);
            }
            for g in groups {
                self.delete_group(g, true);
            }
        }
    }

    pub fn move_entry(&mut self, uuid: Uuid, target_group: Uuid) -> bool {
        let src = match self.root.entry_parent(uuid) {
            Some(s) => s,
            None => return false,
        };
        if src == target_group || self.root.find_group(target_group).is_none() {
            return false;
        }
        if let Some(mut e) = self.root.remove_entry(uuid) {
            e.previous_parent = Some(src);
            e.times.location_changed = now();
            if let Some(g) = self.root.find_group_mut(target_group) {
                g.entries.push(e);
                return true;
            }
        }
        false
    }

    pub fn move_group(&mut self, uuid: Uuid, target_group: Uuid) -> bool {
        if uuid == self.root.uuid {
            return false;
        }
        // Refuse to move a group into itself or a descendant.
        if let Some(g) = self.root.find_group(uuid) {
            if g.contains_group(target_group) {
                return false;
            }
        } else {
            return false;
        }
        let src = self.root.group_parent(uuid);
        if src == Some(target_group) {
            return false;
        }
        if let Some(mut g) = self.root.remove_group(uuid) {
            g.previous_parent = src;
            g.times.location_changed = now();
            if let Some(t) = self.root.find_group_mut(target_group) {
                t.groups.push(g);
                return true;
            }
        }
        false
    }

    /// Update an entry in place, pushing the old state into history.
    pub fn update_entry(&mut self, new_entry: Entry) {
        let (max_items, max_size) = (self.meta.history_max_items, self.meta.history_max_size);
        if let Some(e) = self.root.find_entry_mut(new_entry.uuid) {
            let old = e.clone();
            let mut ne = new_entry;
            ne.history = old.history.clone();
            if strip_times(&old) != strip_times(&ne) {
                ne.times.last_modification = now();
                ne.times.last_access = ne.times.last_modification;
                ne.push_history(old, max_items, max_size);
            }
            *e = ne;
        }
    }

    /// Remove history items from all entries according to settings.
    pub fn apply_history_limits(&mut self) {
        let (mi, ms) = (self.meta.history_max_items, self.meta.history_max_size);
        self.root.visit_entries_mut(&mut |e| e.truncate_history(mi, ms));
    }

    /// All tags used in the database (sorted, unique).
    pub fn all_tags(&self) -> Vec<String> {
        let mut tags: Vec<String> = vec![];
        for e in self.root.all_entries() {
            for t in &e.tags {
                if !tags.contains(t) {
                    tags.push(t.clone());
                }
            }
        }
        tags.sort_by_key(|a| a.to_lowercase());
        tags
    }

    /// Remove custom icons that are no longer referenced.
    pub fn purge_unused_icons(&mut self) -> usize {
        let mut used = std::collections::HashSet::new();
        for g in self.root.all_groups() {
            if let Some(u) = g.custom_icon {
                used.insert(u);
            }
        }
        for e in self.root.all_entries() {
            if let Some(u) = e.custom_icon {
                used.insert(u);
            }
            for h in &e.history {
                if let Some(u) = h.custom_icon {
                    used.insert(u);
                }
            }
        }
        let before = self.meta.custom_icons.len();
        self.meta.custom_icons.retain(|c| used.contains(&c.uuid));
        before - self.meta.custom_icons.len()
    }

    /// Resolve KeePass placeholders and field references in `text` for `entry`.
    pub fn resolve(&self, entry: &Entry, text: &str) -> String {
        self.resolve_depth(entry, text, 0)
    }

    fn resolve_depth(&self, entry: &Entry, text: &str, depth: u32) -> String {
        if depth > 10 || !text.contains('{') {
            return text.to_string();
        }
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(start) = rest.find('{') {
            out.push_str(&rest[..start]);
            let after = &rest[start..];
            let end = match after.find('}') {
                Some(e) => e,
                None => {
                    out.push_str(after);
                    rest = "";
                    break;
                }
            };
            let ph = &after[1..end];
            let upper = ph.to_uppercase();
            let replacement: Option<String> = match upper.as_str() {
                "TITLE" => Some(entry.title().to_string()),
                "USERNAME" => Some(entry.username().to_string()),
                "PASSWORD" => Some(entry.password().to_string()),
                "URL" => Some(entry.url().to_string()),
                "NOTES" => Some(entry.notes().to_string()),
                "UUID" => Some(entry.uuid.simple().to_string().to_uppercase()),
                "TOTP" => crate::core::totp::TotpSettings::from_entry(entry).map(|t| t.generate_now()),
                _ if upper.starts_with("S:") => Some(entry.get(&ph[2..]).to_string()),
                _ if upper.starts_with("REF:") => self.resolve_reference(&ph[4..]),
                _ => None,
            };
            match replacement {
                Some(r) => {
                    let r = if r.contains('{') { self.resolve_depth(entry, &r, depth + 1) } else { r };
                    out.push_str(&r)
                }
                None => out.push_str(&after[..=end]),
            }
            rest = &after[end + 1..];
        }
        out.push_str(rest);
        out
    }

    /// `{REF:<Wanted>@<Searched>:<Text>}` field references.
    fn resolve_reference(&self, spec: &str) -> Option<String> {
        let (wanted, rest) = spec.split_once('@')?;
        let (searched, needle) = rest.split_once(':')?;
        let field = |c: &str| -> Option<&'static str> {
            Some(match c.to_uppercase().as_str() {
                "T" => TITLE,
                "U" => USERNAME,
                "P" => PASSWORD,
                "A" => URL,
                "N" => NOTES,
                "I" => "__uuid",
                _ => return None,
            })
        };
        let wf = field(wanted)?;
        let sf = field(searched)?;
        let target = self.root.all_entries().into_iter().find(|e| {
            if sf == "__uuid" {
                e.uuid.simple().to_string().eq_ignore_ascii_case(needle)
            } else {
                e.get(sf).to_lowercase().contains(&needle.to_lowercase())
            }
        })?;
        Some(if wf == "__uuid" { target.uuid.simple().to_string().to_uppercase() } else { self.resolve_depth(target, target.get(wf), 1) })
    }
}

/// Compare entries ignoring timestamps and history (for "did anything change?").
fn strip_times(e: &Entry) -> Entry {
    let mut c = e.clone();
    c.history.clear();
    c.times = Times {
        creation: c.times.creation,
        last_modification: c.times.creation,
        last_access: c.times.creation,
        expiry: if c.times.expires { c.times.expiry } else { c.times.creation },
        expires: c.times.expires,
        usage_count: 0,
        location_changed: c.times.creation,
    };
    c
}

/// Human readable size, e.g. "1.2 KiB".
pub fn human_size(n: usize) -> String {
    let n = n as f64;
    if n < 1024.0 {
        format!("{} B", n as usize)
    } else if n < 1024.0 * 1024.0 {
        format!("{:.1} KiB", n / 1024.0)
    } else if n < 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} MiB", n / (1024.0 * 1024.0))
    } else {
        format!("{:.1} GiB", n / (1024.0 * 1024.0 * 1024.0))
    }
}
