//! Conversion between the KeePass XML document and the in-memory model.

use base64::Engine;
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use std::collections::HashMap;
use uuid::Uuid;

use super::dom::Node;
use crate::core::model::*;
use crate::error::{Error, Result};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
/// Seconds between 0001-01-01 and 1970-01-01.
const EPOCH_OFFSET: i64 = 62_135_596_800;

/// Attachment pool shared between the XML and the (inner) header, deduplicated by content.
#[derive(Default)]
pub struct BinaryPool {
    /// Attachment contents, indexed by their position.
    pub items: Vec<Vec<u8>>,
    index: HashMap<[u8; 32], usize>,
}

impl BinaryPool {
    /// Add `data` (if not already present) and return its index.
    pub fn add(&mut self, data: &[u8]) -> usize {
        let items = &mut self.items;
        *self.index.entry(crate::crypto::sha256(data)).or_insert_with(|| {
            items.push(data.to_vec());
            items.len() - 1
        })
    }
}

/// How to write the XML: which KDBX version it is for.
pub struct XmlContext {
    /// KDBX 4 (binary timestamps, attachments in the inner header).
    pub v4: bool,
    /// KDBX 4.1 (adds tags on groups, custom icon names, previous parent, ...).
    pub kdbx41: bool,
}

// ---------------------------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------------------------

/// Parse a KDBX time: base64 seconds since year 1 (KDBX 4) or ISO 8601 (KDBX 3 / XML).
pub fn parse_time(s: &str) -> Option<Time> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if !s.contains(':') {
        if let Ok(b) = B64.decode(s.as_bytes()) {
            if b.len() == 8 {
                let secs = i64::from_le_bytes(b.try_into().ok()?);
                return Utc.timestamp_opt(secs - EPOCH_OFFSET, 0).single();
            }
        }
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(ndt) = NaiveDateTime::parse_from_str(s.trim_end_matches('Z'), "%Y-%m-%dT%H:%M:%S") {
        return Some(Utc.from_utc_datetime(&ndt));
    }
    None
}

/// Format a timestamp: Base64 seconds since year 1 for KDBX 4, ISO 8601 for KDBX 3.1 and XML export.
pub fn format_time(t: &Time, v4: bool) -> String {
    if v4 {
        let secs = t.timestamp() + EPOCH_OFFSET;
        B64.encode(secs.to_le_bytes())
    } else {
        t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
    }
}

fn parse_uuid(s: &str) -> Option<Uuid> {
    let b = B64.decode(s.trim().as_bytes()).ok()?;
    if b.len() != 16 {
        return None;
    }
    let u = Uuid::from_slice(&b).ok()?;
    if u.is_nil() {
        None
    } else {
        Some(u)
    }
}

/// A UUID as Base64 of its 16 bytes (the KeePass XML form).
pub fn uuid_b64(u: &Uuid) -> String {
    B64.encode(u.as_bytes())
}

fn opt_uuid_b64(u: &Option<Uuid>) -> String {
    match u {
        Some(u) => uuid_b64(u),
        None => uuid_b64(&Uuid::nil()),
    }
}

fn parse_bool(s: Option<&str>, default: bool) -> bool {
    match s.map(|s| s.trim().to_ascii_lowercase()) {
        Some(v) if v == "true" || v == "1" => true,
        Some(v) if v == "false" || v == "0" => false,
        _ => default,
    }
}

fn parse_opt_bool(s: Option<&str>) -> Option<bool> {
    match s.map(|s| s.trim().to_ascii_lowercase()) {
        Some(v) if v == "true" => Some(true),
        Some(v) if v == "false" => Some(false),
        _ => None,
    }
}

fn b(v: bool) -> &'static str {
    if v {
        "True"
    } else {
        "False"
    }
}

fn opt_b(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "True",
        Some(false) => "False",
        None => "null",
    }
}

fn num<T: std::str::FromStr>(s: Option<&str>, d: T) -> T {
    s.and_then(|s| s.trim().parse().ok()).unwrap_or(d)
}

// ---------------------------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------------------------

/// Everything read from a KeePass XML document.
pub struct ParsedXml {
    /// Metadata.
    pub meta: Metadata,
    /// Root group.
    pub root: Group,
    /// Deleted objects.
    pub deleted: Vec<DeletedObject>,
    /// KDBX 3.1 header hash stored in the XML, if present (checked against the real header).
    pub header_hash: Option<Vec<u8>>,
}

/// Convert a parsed document to the model. `header_binaries` are the KDBX 4 inner-header
/// attachments that `<Binary Ref="n">` points to; KDBX 3.1 keeps them in `<Meta><Binaries>`.
pub fn read_document(doc: &Node, header_binaries: &[Vec<u8>]) -> Result<ParsedXml> {
    if doc.name != "KeePassFile" {
        return Err(Error::Xml("Root element is not KeePassFile".into()));
    }
    let meta_node = doc.child("Meta").ok_or_else(|| Error::Xml("missing Meta".into()))?;

    // KDBX 3 keeps binaries in Meta/Binaries
    let mut pool: Vec<Vec<u8>> = header_binaries.to_vec();
    let mut id_map: HashMap<String, usize> = HashMap::new();
    if let Some(bins) = meta_node.child("Binaries") {
        for bn in bins.children_named("Binary") {
            let id = bn.attr("ID").unwrap_or("").to_string();
            let mut data = match &bn.raw {
                Some(r) => r.clone(),
                None => B64.decode(bn.text.trim().as_bytes()).unwrap_or_default(),
            };
            if parse_bool(bn.attr("Compressed"), false) {
                use std::io::Read;
                let mut d = flate2::read::GzDecoder::new(&data[..]);
                let mut out = vec![];
                d.read_to_end(&mut out).map_err(|e| Error::Xml(format!("binary decompression: {e}")))?;
                data = out;
            }
            id_map.insert(id, pool.len());
            pool.push(data);
        }
    }
    // KDBX 3 references Meta/Binaries IDs; KDBX 4 references inner-header binaries by index.
    let resolve_ref = |r: &str| -> Option<Vec<u8>> {
        let i = if id_map.is_empty() { r.parse().ok()? } else { *id_map.get(r)? };
        pool.get(i).cloned()
    };

    let meta = read_meta(meta_node);
    let header_hash = meta_node.child_text("HeaderHash").and_then(|s| B64.decode(s.trim().as_bytes()).ok());

    let root_node = doc.child("Root").ok_or_else(|| Error::Xml("missing Root".into()))?;
    let group_node = root_node.child("Group").ok_or_else(|| Error::Xml("missing root group".into()))?;
    let root = read_group(group_node, &resolve_ref);
    let mut deleted = vec![];
    if let Some(d) = root_node.child("DeletedObjects") {
        for o in d.children_named("DeletedObject") {
            if let Some(u) = o.child_text("UUID").and_then(parse_uuid) {
                deleted
                    .push(DeletedObject { uuid: u, deletion_time: o.child_text("DeletionTime").and_then(parse_time).unwrap_or_else(now) });
            }
        }
    }
    Ok(ParsedXml { meta, root, deleted, header_hash })
}

fn read_custom_data(n: Option<&Node>) -> Vec<CustomDataItem> {
    let mut v = vec![];
    if let Some(n) = n {
        for item in n.children_named("Item") {
            v.push(CustomDataItem {
                key: item.child_text("Key").unwrap_or("").to_string(),
                value: item.child_text("Value").unwrap_or("").to_string(),
                last_modified: item.child_text("LastModificationTime").and_then(parse_time),
            });
        }
    }
    v
}

fn read_meta(m: &Node) -> Metadata {
    let t = |name: &str| m.child_text(name).and_then(parse_time);
    let s = |name: &str| m.child_text(name).unwrap_or("").to_string();
    let mut meta = Metadata { generator: s("Generator"), ..Metadata::default() };
    meta.settings_changed = t("SettingsChanged");
    meta.database_name = s("DatabaseName");
    meta.database_name_changed = t("DatabaseNameChanged");
    meta.database_description = s("DatabaseDescription");
    meta.database_description_changed = t("DatabaseDescriptionChanged");
    meta.default_username = s("DefaultUserName");
    meta.default_username_changed = t("DefaultUserNameChanged");
    meta.maintenance_history_days = num(m.child_text("MaintenanceHistoryDays"), 365);
    meta.color = s("Color");
    meta.master_key_changed = t("MasterKeyChanged");
    meta.master_key_change_rec = num(m.child_text("MasterKeyChangeRec"), -1);
    meta.master_key_change_force = num(m.child_text("MasterKeyChangeForce"), -1);
    meta.master_key_change_force_once = parse_bool(m.child_text("MasterKeyChangeForceOnce"), false);
    if let Some(mp) = m.child("MemoryProtection") {
        meta.memory_protection = MemoryProtection {
            title: parse_bool(mp.child_text("ProtectTitle"), false),
            username: parse_bool(mp.child_text("ProtectUserName"), false),
            password: parse_bool(mp.child_text("ProtectPassword"), true),
            url: parse_bool(mp.child_text("ProtectURL"), false),
            notes: parse_bool(mp.child_text("ProtectNotes"), false),
        };
    }
    if let Some(ci) = m.child("CustomIcons") {
        for icon in ci.children_named("Icon") {
            if let Some(u) = icon.child_text("UUID").and_then(parse_uuid) {
                meta.custom_icons.push(CustomIcon {
                    uuid: u,
                    data: B64.decode(icon.child_text("Data").unwrap_or("").trim().as_bytes()).unwrap_or_default(),
                    name: icon.child_text("Name").unwrap_or("").to_string(),
                    last_modified: icon.child_text("LastModificationTime").and_then(parse_time),
                });
            }
        }
    }
    meta.recycle_bin_enabled = parse_bool(m.child_text("RecycleBinEnabled"), true);
    meta.recycle_bin_uuid = m.child_text("RecycleBinUUID").and_then(parse_uuid);
    meta.recycle_bin_changed = t("RecycleBinChanged");
    meta.entry_templates_group = m.child_text("EntryTemplatesGroup").and_then(parse_uuid);
    meta.entry_templates_group_changed = t("EntryTemplatesGroupChanged");
    meta.last_selected_group = m.child_text("LastSelectedGroup").and_then(parse_uuid);
    meta.last_top_visible_group = m.child_text("LastTopVisibleGroup").and_then(parse_uuid);
    meta.history_max_items = num(m.child_text("HistoryMaxItems"), DEFAULT_HISTORY_MAX_ITEMS);
    meta.history_max_size = num(m.child_text("HistoryMaxSize"), DEFAULT_HISTORY_MAX_SIZE);
    meta.custom_data = read_custom_data(m.child("CustomData"));
    meta
}

fn read_times(n: Option<&Node>) -> Times {
    let mut t = Times::default();
    if let Some(n) = n {
        let g = |name: &str| n.child_text(name).and_then(parse_time);
        if let Some(x) = g("CreationTime") {
            t.creation = x;
        }
        if let Some(x) = g("LastModificationTime") {
            t.last_modification = x;
        }
        if let Some(x) = g("LastAccessTime") {
            t.last_access = x;
        }
        if let Some(x) = g("ExpiryTime") {
            t.expiry = x;
        }
        if let Some(x) = g("LocationChanged") {
            t.location_changed = x;
        }
        t.expires = parse_bool(n.child_text("Expires"), false);
        t.usage_count = num(n.child_text("UsageCount"), 0);
    }
    t
}

fn read_group(n: &Node, bin: &dyn Fn(&str) -> Option<Vec<u8>>) -> Group {
    let mut g = Group::new("");
    g.uuid = n.child_text("UUID").and_then(parse_uuid).unwrap_or_else(Uuid::new_v4);
    g.name = n.child_text("Name").unwrap_or("").to_string();
    g.notes = n.child_text("Notes").unwrap_or("").to_string();
    g.icon_id = num(n.child_text("IconID"), DEFAULT_GROUP_ICON);
    g.custom_icon = n.child_text("CustomIconUUID").and_then(parse_uuid);
    g.times = read_times(n.child("Times"));
    g.is_expanded = parse_bool(n.child_text("IsExpanded"), true);
    g.default_auto_type_sequence = n.child_text("DefaultAutoTypeSequence").unwrap_or("").to_string();
    g.enable_auto_type = parse_opt_bool(n.child_text("EnableAutoType"));
    g.enable_searching = parse_opt_bool(n.child_text("EnableSearching"));
    g.last_top_visible_entry = n.child_text("LastTopVisibleEntry").and_then(parse_uuid);
    g.tags = n.child_text("Tags").unwrap_or("").to_string();
    g.previous_parent = n.child_text("PreviousParentGroup").and_then(parse_uuid);
    g.custom_data = read_custom_data(n.child("CustomData"));
    for c in &n.children {
        match c.name.as_str() {
            "Group" => g.groups.push(read_group(c, bin)),
            "Entry" => g.entries.push(read_entry(c, bin)),
            _ => {}
        }
    }
    g
}

fn read_entry(n: &Node, bin: &dyn Fn(&str) -> Option<Vec<u8>>) -> Entry {
    let mut e = Entry::new();
    e.attributes.clear();
    e.uuid = n.child_text("UUID").and_then(parse_uuid).unwrap_or_else(Uuid::new_v4);
    e.icon_id = num(n.child_text("IconID"), 0);
    e.custom_icon = n.child_text("CustomIconUUID").and_then(parse_uuid);
    e.foreground_color = n.child_text("ForegroundColor").unwrap_or("").to_string();
    e.background_color = n.child_text("BackgroundColor").unwrap_or("").to_string();
    e.override_url = n.child_text("OverrideURL").unwrap_or("").to_string();
    e.tags = parse_tags(n.child_text("Tags").unwrap_or(""));
    e.quality_check = parse_bool(n.child_text("QualityCheck"), true);
    e.previous_parent = n.child_text("PreviousParentGroup").and_then(parse_uuid);
    e.times = read_times(n.child("Times"));
    for s in n.children_named("String") {
        let key = s.child_text("Key").unwrap_or("").to_string();
        let (value, protected) = match s.child("Value") {
            Some(v) => (v.text.clone(), v.protect),
            None => (String::new(), false),
        };
        e.attributes.push(Attribute { key, value, protected });
    }
    for k in STANDARD_ATTRIBUTES {
        if !e.has(k) {
            e.set(k, "", k == PASSWORD);
        }
    }
    for bn in n.children_named("Binary") {
        let name = bn.child_text("Key").unwrap_or("").to_string();
        if let Some(v) = bn.child("Value") {
            let data = if let Some(r) = v.attr("Ref") {
                bin(r).unwrap_or_default()
            } else if let Some(raw) = &v.raw {
                raw.clone()
            } else {
                B64.decode(v.text.trim().as_bytes()).unwrap_or_default()
            };
            e.attachments.push(Attachment { name, data });
        }
    }
    if let Some(at) = n.child("AutoType") {
        e.auto_type.enabled = parse_bool(at.child_text("Enabled"), true);
        e.auto_type.obfuscation = num(at.child_text("DataTransferObfuscation"), 0);
        e.auto_type.default_sequence = at.child_text("DefaultSequence").unwrap_or("").to_string();
        for a in at.children_named("Association") {
            e.auto_type.associations.push(Association {
                window: a.child_text("Window").unwrap_or("").to_string(),
                sequence: a.child_text("KeystrokeSequence").unwrap_or("").to_string(),
            });
        }
    }
    e.custom_data = read_custom_data(n.child("CustomData"));
    if let Some(h) = n.child("History") {
        for he in h.children_named("Entry") {
            e.history.push(read_entry(he, bin));
        }
    }
    e
}

// ---------------------------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------------------------

/// Does the database use KDBX 4.1 only features?
pub fn needs_kdbx41(meta: &Metadata, root: &Group) -> bool {
    if meta.custom_icons.iter().any(|c| !c.name.is_empty() || c.last_modified.is_some()) {
        return true;
    }
    if meta.custom_data.iter().any(|c| c.last_modified.is_some()) {
        return true;
    }
    for g in root.all_groups() {
        if !g.tags.is_empty() || g.previous_parent.is_some() {
            return true;
        }
    }
    for e in root.all_entries() {
        if !e.quality_check || e.previous_parent.is_some() {
            return true;
        }
    }
    false
}

/// Convert the model to an XML document. Attachments are added to `pool` (deduplicated); for
/// KDBX 4 the caller writes them to the inner header, for KDBX 3.1 they go into `<Meta>`.
pub fn write_document(
    meta: &Metadata,
    root: &Group,
    deleted: &[DeletedObject],
    ctx: &XmlContext,
    pool: &mut BinaryPool,
    header_hash: Option<&[u8]>,
) -> Node {
    // Collect attachments first so that (for KDBX 3) Meta/Binaries can be written before Root.
    for e in root.all_entries() {
        for a in e.attachments.iter().chain(e.history.iter().flat_map(|h| &h.attachments)) {
            pool.add(&a.data);
        }
    }
    let mut doc = Node::new("KeePassFile");
    doc.children.push(write_meta(meta, ctx, pool, header_hash));
    let mut r = Node::new("Root");
    r.children.push(write_group(root, ctx, pool));
    let mut d = Node::new("DeletedObjects");
    for o in deleted {
        let mut n = Node::new("DeletedObject");
        n.add("UUID", uuid_b64(&o.uuid));
        n.add("DeletionTime", format_time(&o.deletion_time, ctx.v4));
        d.children.push(n);
    }
    r.children.push(d);
    doc.children.push(r);
    doc
}

fn write_custom_data(items: &[CustomDataItem], ctx: &XmlContext) -> Node {
    let mut n = Node::new("CustomData");
    for c in items {
        let mut i = Node::new("Item");
        i.add("Key", c.key.clone());
        i.add("Value", c.value.clone());
        if ctx.kdbx41 {
            if let Some(t) = &c.last_modified {
                i.add("LastModificationTime", format_time(t, ctx.v4));
            }
        }
        n.children.push(i);
    }
    n
}

fn opt_time(t: &Option<Time>, v4: bool) -> String {
    format_time(&t.unwrap_or_else(now), v4)
}

fn write_meta(m: &Metadata, ctx: &XmlContext, pool: &BinaryPool, header_hash: Option<&[u8]>) -> Node {
    let v4 = ctx.v4;
    let mut n = Node::new("Meta");
    n.add("Generator", "KeeRust");
    if let Some(h) = header_hash {
        n.add("HeaderHash", B64.encode(h));
    }
    n.add("SettingsChanged", opt_time(&m.settings_changed, v4));
    n.add("DatabaseName", m.database_name.clone());
    n.add("DatabaseNameChanged", opt_time(&m.database_name_changed, v4));
    n.add("DatabaseDescription", m.database_description.clone());
    n.add("DatabaseDescriptionChanged", opt_time(&m.database_description_changed, v4));
    n.add("DefaultUserName", m.default_username.clone());
    n.add("DefaultUserNameChanged", opt_time(&m.default_username_changed, v4));
    n.add("MaintenanceHistoryDays", m.maintenance_history_days.to_string());
    n.add("Color", m.color.clone());
    n.add("MasterKeyChanged", opt_time(&m.master_key_changed, v4));
    n.add("MasterKeyChangeRec", m.master_key_change_rec.to_string());
    n.add("MasterKeyChangeForce", m.master_key_change_force.to_string());
    if m.master_key_change_force_once {
        n.add("MasterKeyChangeForceOnce", "True");
    }
    let mut mp = Node::new("MemoryProtection");
    mp.add("ProtectTitle", b(m.memory_protection.title));
    mp.add("ProtectUserName", b(m.memory_protection.username));
    mp.add("ProtectPassword", b(m.memory_protection.password));
    mp.add("ProtectURL", b(m.memory_protection.url));
    mp.add("ProtectNotes", b(m.memory_protection.notes));
    n.children.push(mp);
    if !m.custom_icons.is_empty() {
        let mut ci = Node::new("CustomIcons");
        for icon in &m.custom_icons {
            let mut i = Node::new("Icon");
            i.add("UUID", uuid_b64(&icon.uuid));
            i.add("Data", B64.encode(&icon.data));
            if ctx.kdbx41 {
                if !icon.name.is_empty() {
                    i.add("Name", icon.name.clone());
                }
                if let Some(t) = &icon.last_modified {
                    i.add("LastModificationTime", format_time(t, v4));
                }
            }
            ci.children.push(i);
        }
        n.children.push(ci);
    }
    n.add("RecycleBinEnabled", b(m.recycle_bin_enabled));
    n.add("RecycleBinUUID", opt_uuid_b64(&m.recycle_bin_uuid));
    n.add("RecycleBinChanged", opt_time(&m.recycle_bin_changed, v4));
    n.add("EntryTemplatesGroup", opt_uuid_b64(&m.entry_templates_group));
    n.add("EntryTemplatesGroupChanged", opt_time(&m.entry_templates_group_changed, v4));
    n.add("LastSelectedGroup", opt_uuid_b64(&m.last_selected_group));
    n.add("LastTopVisibleGroup", opt_uuid_b64(&m.last_top_visible_group));
    n.add("HistoryMaxItems", m.history_max_items.to_string());
    n.add("HistoryMaxSize", m.history_max_size.to_string());
    if !v4 {
        let mut bins = Node::new("Binaries");
        for (i, data) in pool.items.iter().enumerate() {
            let mut bn = Node::new("Binary").with_attr("ID", &i.to_string());
            bn.text = B64.encode(data);
            bins.children.push(bn);
        }
        n.children.push(bins);
    }
    n.children.push(write_custom_data(&m.custom_data, ctx));
    n
}

fn write_times(t: &Times, v4: bool) -> Node {
    let mut n = Node::new("Times");
    n.add("LastModificationTime", format_time(&t.last_modification, v4));
    n.add("CreationTime", format_time(&t.creation, v4));
    n.add("LastAccessTime", format_time(&t.last_access, v4));
    n.add("ExpiryTime", format_time(&t.expiry, v4));
    n.add("Expires", b(t.expires));
    n.add("UsageCount", t.usage_count.to_string());
    n.add("LocationChanged", format_time(&t.location_changed, v4));
    n
}

fn write_group(g: &Group, ctx: &XmlContext, pool: &mut BinaryPool) -> Node {
    let mut n = Node::new("Group");
    n.add("UUID", uuid_b64(&g.uuid));
    n.add("Name", g.name.clone());
    n.add("Notes", g.notes.clone());
    n.add("IconID", g.icon_id.to_string());
    if let Some(ci) = &g.custom_icon {
        n.add("CustomIconUUID", uuid_b64(ci));
    }
    n.children.push(write_times(&g.times, ctx.v4));
    n.add("IsExpanded", b(g.is_expanded));
    n.add("DefaultAutoTypeSequence", g.default_auto_type_sequence.clone());
    n.add("EnableAutoType", opt_b(g.enable_auto_type));
    n.add("EnableSearching", opt_b(g.enable_searching));
    n.add("LastTopVisibleEntry", opt_uuid_b64(&g.last_top_visible_entry));
    if ctx.kdbx41 {
        if !g.tags.is_empty() {
            n.add("Tags", g.tags.clone());
        }
        if let Some(p) = &g.previous_parent {
            n.add("PreviousParentGroup", uuid_b64(p));
        }
    }
    if !g.custom_data.is_empty() {
        n.children.push(write_custom_data(&g.custom_data, ctx));
    }
    for e in &g.entries {
        n.children.push(write_entry(e, ctx, pool, true));
    }
    for sg in &g.groups {
        n.children.push(write_group(sg, ctx, pool));
    }
    n
}

fn write_entry(e: &Entry, ctx: &XmlContext, pool: &mut BinaryPool, with_history: bool) -> Node {
    let mut n = Node::new("Entry");
    n.add("UUID", uuid_b64(&e.uuid));
    n.add("IconID", e.icon_id.to_string());
    if let Some(ci) = &e.custom_icon {
        n.add("CustomIconUUID", uuid_b64(ci));
    }
    n.add("ForegroundColor", e.foreground_color.clone());
    n.add("BackgroundColor", e.background_color.clone());
    n.add("OverrideURL", e.override_url.clone());
    n.add("Tags", e.tags.join(";"));
    if ctx.kdbx41 {
        if !e.quality_check {
            n.add("QualityCheck", "False");
        }
        if let Some(p) = &e.previous_parent {
            n.add("PreviousParentGroup", uuid_b64(p));
        }
    }
    n.children.push(write_times(&e.times, ctx.v4));
    for a in &e.attributes {
        let mut s = Node::new("String");
        s.add("Key", a.key.clone());
        let mut v = Node::text("Value", a.value.clone());
        v.protect = a.protected;
        s.children.push(v);
        n.children.push(s);
    }
    for a in &e.attachments {
        let idx = pool.add(&a.data);
        let mut bn = Node::new("Binary");
        bn.add("Key", a.name.clone());
        bn.children.push(Node::new("Value").with_attr("Ref", &idx.to_string()));
        n.children.push(bn);
    }
    let mut at = Node::new("AutoType");
    at.add("Enabled", b(e.auto_type.enabled));
    at.add("DataTransferObfuscation", e.auto_type.obfuscation.to_string());
    if !e.auto_type.default_sequence.is_empty() {
        at.add("DefaultSequence", e.auto_type.default_sequence.clone());
    }
    for a in &e.auto_type.associations {
        let mut an = Node::new("Association");
        an.add("Window", a.window.clone());
        an.add("KeystrokeSequence", a.sequence.clone());
        at.children.push(an);
    }
    n.children.push(at);
    if !e.custom_data.is_empty() {
        n.children.push(write_custom_data(&e.custom_data, ctx));
    }
    if with_history {
        let mut h = Node::new("History");
        for he in &e.history {
            h.children.push(write_entry(he, ctx, pool, false));
        }
        n.children.push(h);
    }
    n
}
