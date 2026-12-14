//! Entry search with KeePassXC's advanced search syntax:
//! `[modifiers][field:]term`, modifiers `-`/`!` exclude, `+` exact, `*` raw regex,
//! fields: title t, username u, password p/pw, url, notes n, attribute attr, attachment,
//! group g, tag(s), is:expired[-N], is:weak, has:totp, uuid, `_Attr:` for attribute values.
//! Wildcards `*`, `?` and `|` (or) are supported in plain terms.

use regex::{Regex, RegexBuilder};

use super::model::{Database, Entry};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Field {
    Undefined,
    Title,
    Username,
    Password,
    Url,
    Notes,
    AttributeKey,
    AttributeValue,
    Attachment,
    Group,
    Tag,
    Is,
    Has,
    Uuid,
}

#[derive(Debug)]
struct Term {
    field: Field,
    word: String,
    attr: String,
    regex: Option<Regex>,
    exclude: bool,
}

const FIELDS: &[(&str, Field)] = &[
    ("attachment", Field::Attachment),
    ("attribute", Field::AttributeKey),
    ("notes", Field::Notes),
    ("pw", Field::Password),
    ("password", Field::Password),
    ("title", Field::Title),
    ("username", Field::Username),
    ("url", Field::Url),
    ("group", Field::Group),
    ("tags", Field::Tag),
    ("is", Field::Is),
    ("has", Field::Has),
    ("uuid", Field::Uuid),
];

fn escape_wildcards(word: &str, wildcards: bool) -> String {
    let mut p = regex::escape(word);
    if wildcards {
        p = p.replace("\\*", ".*").replace("\\?", ".").replace("\\|", "|");
    }
    p
}

fn parse_terms(query: &str, case_sensitive: bool) -> Vec<Term> {
    // [modifiers][field:]("quoted words" | word)  – same grammar as KeePassXC's EntrySearcher.
    static TERM: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r#"([-!*+]+)?(?:(\w*):)?(?:"((?:[^"\\]|\\.)*)"|([^ ]*))( |$)"#).unwrap());
    let mut terms = vec![];
    for cap in TERM.captures_iter(query) {
        let mods = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let field = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        let word = cap.get(3).or(cap.get(4)).map(|m| m.as_str()).unwrap_or("").replace("\\\"", "\"");
        if word.is_empty() && field.is_empty() {
            continue;
        }
        let raw = mods.contains('*');
        let exact = mods.contains('+');
        let mut pattern = if raw { word.clone() } else { escape_wildcards(&word, true) };
        if exact {
            pattern = format!("^(?:{pattern})$");
        }
        let regex = RegexBuilder::new(&pattern).case_insensitive(!(case_sensitive || exact)).build().ok();
        let mut t = Term {
            field: Field::Undefined,
            word: word.clone(),
            attr: String::new(),
            regex,
            exclude: mods.contains('-') || mods.contains('!'),
        };
        if !field.is_empty() {
            if let Some(stripped) = field.strip_prefix('_') {
                t.field = Field::AttributeValue;
                t.attr = stripped.to_string();
            } else {
                let lf = field.to_lowercase();
                for (name, f) in FIELDS {
                    if name.starts_with(&lf) {
                        t.field = *f;
                        break;
                    }
                }
                if t.field == Field::Undefined {
                    // unknown field: treat "field:word" as a normal word
                    let full = format!("{field}:{word}");
                    t.regex = RegexBuilder::new(&escape_wildcards(&full, true)).case_insensitive(!case_sensitive).build().ok();
                    t.word = full;
                }
            }
        }
        terms.push(t);
    }
    terms
}

/// A parsed search query that can be tested against many entries.
pub struct Searcher {
    terms: Vec<Term>,
}

impl Searcher {
    /// Parse `query` (KeePassXC search syntax).
    pub fn new(query: &str, case_sensitive: bool) -> Searcher {
        Searcher { terms: parse_terms(query, case_sensitive) }
    }

    /// True if the query has no terms (matches everything).
    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    /// True if the entry matches all terms.
    pub fn matches(&self, db: &Database, e: &Entry) -> bool {
        if self.terms.is_empty() {
            return true;
        }
        let group_path = || -> String {
            db.root.entry_parent(e.uuid).and_then(|g| db.root.path_to(g)).map(|p| format!("/{}", p[1..].join("/"))).unwrap_or_default()
        };
        for t in &self.terms {
            let re = match &t.regex {
                Some(r) => r,
                None => continue,
            };
            let m = |s: &str| re.is_match(s);
            let found = match t.field {
                Field::Title => m(e.title()),
                Field::Username => m(e.username()),
                Field::Password => m(e.password()),
                Field::Url => m(e.url()),
                Field::Notes => m(e.notes()),
                Field::AttributeKey => e.custom_attributes().any(|a| m(&a.key)),
                Field::AttributeValue => {
                    e.attributes.iter().find(|a| a.key.eq_ignore_ascii_case(&t.attr)).map(|a| m(&a.value)).unwrap_or(false)
                }
                Field::Attachment => e.attachments.iter().any(|a| m(&a.name)),
                Field::Group => {
                    let p = group_path();
                    if t.word.starts_with('/') {
                        m(&p)
                    } else {
                        m(p.rsplit('/').next().unwrap_or(""))
                    }
                }
                Field::Tag => e.tags.iter().any(|tag| m(tag)),
                Field::Is => {
                    let w = t.word.to_lowercase();
                    if let Some(rest) = w.strip_prefix("expired") {
                        let days: i64 = rest.trim_start_matches('-').parse().unwrap_or(0);
                        if days > 0 {
                            e.times.expires_within_days(days)
                        } else {
                            e.is_expired()
                        }
                    } else if w == "weak" {
                        e.quality_check && super::health::quality_cached(e.password()) <= super::health::Quality::Weak
                    } else {
                        false
                    }
                }
                Field::Has => t.word.eq_ignore_ascii_case("totp") && e.has_totp(),
                Field::Uuid => m(&e.uuid.simple().to_string()),
                Field::Undefined => m(e.title()) || m(e.username()) || m(e.url()) || m(e.notes()) || e.tags.iter().any(|x| m(x)),
            };
            if found == t.exclude {
                return false;
            }
        }
        true
    }
}

/// Search the whole database (or a group subtree) honoring "enable searching" flags.
pub fn search<'a>(db: &'a Database, group: uuid::Uuid, query: &str, case_sensitive: bool) -> Vec<&'a Entry> {
    let s = Searcher::new(query, case_sensitive);
    let g = match db.root.find_group(group) {
        Some(g) => g,
        None => return vec![],
    };
    let mut out = vec![];
    collect(db, g, &s, &mut out);
    out
}

fn collect<'a>(db: &'a Database, g: &'a super::model::Group, s: &Searcher, out: &mut Vec<&'a Entry>) {
    if g.enable_searching == Some(false) {
        return;
    }
    if Some(g.uuid) == db.meta.recycle_bin_uuid && g.enable_searching != Some(true) {
        return;
    }
    for e in &g.entries {
        if s.matches(db, e) {
            out.push(e);
        }
    }
    for sg in &g.groups {
        collect(db, sg, s, out);
    }
}
