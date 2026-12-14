//! CSV export (KeePassXC column layout) and CSV import with column mapping.

use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};

use crate::core::model::*;
use crate::core::totp::TotpSettings;
use crate::error::{Error, Result};

/// Export all entries outside the recycle bin as CSV with KeePassXC's columns: Group, Title,
/// Username, Password, URL, Notes, TOTP, Icon, Last Modified, Created. **The output is plaintext.**
pub fn export(db: &Database) -> Vec<u8> {
    let mut w = csv::WriterBuilder::new().quote_style(csv::QuoteStyle::Always).from_writer(vec![]);
    let _ = w.write_record(["Group", "Title", "Username", "Password", "URL", "Notes", "TOTP", "Icon", "Last Modified", "Created"]);
    fn walk(db: &Database, g: &Group, prefix: &str, w: &mut csv::Writer<Vec<u8>>) {
        let path = if prefix.is_empty() { g.name.clone() } else { format!("{prefix}/{}", g.name) };
        if Some(g.uuid) == db.meta.recycle_bin_uuid {
            return;
        }
        for e in &g.entries {
            let totp = TotpSettings::from_entry(e).map(|t| t.to_uri(e.title(), e.username())).unwrap_or_default();
            let _ = w.write_record([
                path.as_str(),
                e.title(),
                e.username(),
                e.password(),
                e.url(),
                e.notes(),
                totp.as_str(),
                &e.icon_id.to_string(),
                &e.times.last_modification.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                &e.times.creation.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            ]);
        }
        for sg in &g.groups {
            walk(db, sg, &path, w);
        }
    }
    walk(db, &db.root, "", &mut w);
    w.into_inner().unwrap_or_default()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// What a CSV column is imported as.
pub enum CsvField {
    /// Not imported.
    Ignore,
    /// Group path (`a/b/c`); groups are created as needed.
    Group,
    /// Entry title.
    Title,
    /// Username.
    Username,
    /// Password.
    Password,
    /// URL.
    Url,
    /// Notes.
    Notes,
    /// TOTP: an `otpauth://` URI or a Base32 secret.
    Totp,
    /// Standard icon number (0-68).
    Icon,
    /// Last modification time.
    LastModified,
    /// Creation time.
    Created,
    /// Tags (`;` or `,` separated).
    Tags,
}

impl CsvField {
    /// Every field, in the order offered in the import dialog.
    pub const ALL: [CsvField; 12] = [
        CsvField::Ignore,
        CsvField::Group,
        CsvField::Title,
        CsvField::Username,
        CsvField::Password,
        CsvField::Url,
        CsvField::Notes,
        CsvField::Totp,
        CsvField::Icon,
        CsvField::LastModified,
        CsvField::Created,
        CsvField::Tags,
    ];
    /// Name shown in the import dialog.
    pub fn label(self) -> &'static str {
        match self {
            CsvField::Ignore => "Not Present",
            CsvField::Group => "Group",
            CsvField::Title => "Title",
            CsvField::Username => "Username",
            CsvField::Password => "Password",
            CsvField::Url => "URL",
            CsvField::Notes => "Notes",
            CsvField::Totp => "TOTP",
            CsvField::Icon => "Icon",
            CsvField::LastModified => "Last Modified",
            CsvField::Created => "Created",
            CsvField::Tags => "Tags",
        }
    }
    fn guess(header: &str) -> CsvField {
        let h = header.trim().to_lowercase();
        match h.as_str() {
            "group" | "folder" | "path" | "category" => CsvField::Group,
            "title" | "name" | "account" => CsvField::Title,
            "username" | "user name" | "login" | "user" | "login_username" | "email" => CsvField::Username,
            "password" | "pass" | "login_password" => CsvField::Password,
            "url" | "website" | "web site" | "login_uri" | "uri" => CsvField::Url,
            "notes" | "note" | "comments" | "extra" => CsvField::Notes,
            "totp" | "otp" | "login_totp" | "otpauth" => CsvField::Totp,
            "icon" => CsvField::Icon,
            "last modified" | "modified" | "lastmodified" => CsvField::LastModified,
            "created" | "creation time" => CsvField::Created,
            "tags" | "tag" => CsvField::Tags,
            _ => CsvField::Ignore,
        }
    }
}

/// Raw CSV rows (the header row, if any, is included).
pub struct CsvData {
    /// Cells of each row.
    pub rows: Vec<Vec<String>>,
}

/// Parse CSV data with the given delimiter. Returns the rows and a suggested column mapping:
/// guessed from the header names if `has_header`, otherwise KeePassXC's export column order.
pub fn parse(data: &[u8], delimiter: u8, has_header: bool) -> Result<(CsvData, Vec<CsvField>)> {
    let mut r = csv::ReaderBuilder::new().delimiter(delimiter).has_headers(false).flexible(true).from_reader(data);
    let mut rows = vec![];
    for rec in r.records() {
        let rec = rec.map_err(|e| Error::Other(format!("CSV parse error: {e}")))?;
        rows.push(rec.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    }
    let ncols = rows.iter().map(|r| r.len()).max().unwrap_or(0);
    let mapping = if has_header && !rows.is_empty() {
        let mut m: Vec<CsvField> = (0..ncols).map(|i| rows[0].get(i).map(|h| CsvField::guess(h)).unwrap_or(CsvField::Ignore)).collect();
        // avoid duplicate assignments
        let mut seen = vec![];
        for f in &mut m {
            if *f != CsvField::Ignore {
                if seen.contains(f) {
                    *f = CsvField::Ignore;
                } else {
                    seen.push(*f);
                }
            }
        }
        m
    } else {
        let defaults = [
            CsvField::Group,
            CsvField::Title,
            CsvField::Username,
            CsvField::Password,
            CsvField::Url,
            CsvField::Notes,
            CsvField::Totp,
            CsvField::Icon,
            CsvField::LastModified,
            CsvField::Created,
        ];
        (0..ncols).map(|i| defaults.get(i).copied().unwrap_or(CsvField::Ignore)).collect()
    };
    Ok((CsvData { rows }, mapping))
}

fn parse_date(s: &str) -> Option<Time> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(d) = DateTime::parse_from_rfc3339(s) {
        return Some(d.with_timezone(&Utc));
    }
    for f in ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%d/%m/%Y %H:%M"] {
        if let Ok(n) = NaiveDateTime::parse_from_str(s, f) {
            return Some(Utc.from_utc_datetime(&n));
        }
    }
    if let Ok(secs) = s.parse::<i64>() {
        return Utc.timestamp_opt(if secs > 100_000_000_000 { secs / 1000 } else { secs }, 0).single();
    }
    None
}

/// Build a database from parsed CSV rows using the given column mapping.
pub fn build_database(data: &CsvData, mapping: &[CsvField], skip_rows: usize, name: &str) -> Database {
    let mut db = Database::new(name);
    for row in data.rows.iter().skip(skip_rows) {
        let get = |f: CsvField| -> String { mapping.iter().position(|m| *m == f).and_then(|i| row.get(i)).cloned().unwrap_or_default() };
        let mut e = Entry::new();
        e.set_value(TITLE, &get(CsvField::Title));
        e.set_value(USERNAME, &get(CsvField::Username));
        e.set_value(PASSWORD, &get(CsvField::Password));
        e.set_value(URL, &get(CsvField::Url));
        e.set_value(NOTES, &get(CsvField::Notes).replace("\r\n", "\n"));
        let totp = get(CsvField::Totp);
        if !totp.trim().is_empty() {
            if let Some(t) = TotpSettings::parse(&totp, None) {
                t.apply_to(&mut e);
            }
        }
        if let Ok(i) = get(CsvField::Icon).trim().parse::<u32>() {
            if i < 69 {
                e.icon_id = i;
            }
        }
        if let Some(t) = parse_date(&get(CsvField::Created)) {
            e.times.creation = t;
        }
        if let Some(t) = parse_date(&get(CsvField::LastModified)) {
            e.times.last_modification = t;
        }
        e.set_tags_string(&get(CsvField::Tags));
        if e.title().is_empty() && e.username().is_empty() && e.password().is_empty() && e.url().is_empty() {
            continue;
        }
        // Group path, "Root/Sub/Sub2" or "Sub/Sub2"
        let gpath = get(CsvField::Group);
        let mut parts: Vec<&str> = gpath.split('/').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
        if parts.first().map(|p| p.eq_ignore_ascii_case(&db.root.name) || p.eq_ignore_ascii_case("root")).unwrap_or(false) {
            parts.remove(0);
        }
        let mut cur = &mut db.root;
        for p in parts {
            let idx = match cur.groups.iter().position(|g| g.name == p) {
                Some(i) => i,
                None => {
                    cur.groups.push(Group::new(p));
                    cur.groups.len() - 1
                }
            };
            cur = &mut cur.groups[idx];
        }
        cur.entries.push(e);
    }
    db
}
