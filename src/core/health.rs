//! Password quality estimation (zxcvbn entropy, same thresholds as KeePassXC) and
//! the offline database health check report.

use std::collections::HashMap;

use super::model::{Database, Entry};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Quality {
    Bad,
    Poor,
    Weak,
    Good,
    Excellent,
}

impl Quality {
    pub fn label(self) -> &'static str {
        match self {
            Quality::Bad => "Bad",
            Quality::Poor => "Poor",
            Quality::Weak => "Weak",
            Quality::Good => "Good",
            Quality::Excellent => "Excellent",
        }
    }
    pub fn from_score(score: f64) -> Quality {
        if score <= 0.0 {
            Quality::Bad
        } else if score < 40.0 {
            Quality::Poor
        } else if score < 75.0 {
            Quality::Weak
        } else if score < 100.0 {
            Quality::Good
        } else {
            Quality::Excellent
        }
    }
}

/// Entropy in bits as estimated by zxcvbn.
pub fn entropy(password: &str) -> f64 {
    if password.is_empty() {
        return 0.0;
    }
    // zxcvbn gets slow on very long inputs; cap like KeePassXC effectively does.
    let pw: String = password.chars().take(256).collect();
    let e = zxcvbn::zxcvbn(&pw, &[]);
    let bits = e.guesses_log10() * std::f64::consts::LOG2_10;
    if password.chars().count() > 256 {
        bits + (password.chars().count() - 256) as f64 * 2.0
    } else {
        bits
    }
}

pub fn quality(password: &str) -> Quality {
    Quality::from_score(entropy(password))
}

/// Cached entropy (keyed by SHA-256 of the password) for fast repeated lookups (search `is:weak`).
pub fn entropy_cached(password: &str) -> f64 {
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<HashMap<[u8; 32], f64>>> = OnceLock::new();
    let key = crate::crypto::sha256(password.as_bytes());
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(v) = cache.lock().ok().and_then(|c| c.get(&key).copied()) {
        return v;
    }
    let v = entropy(password);
    if let Ok(mut c) = cache.lock() {
        if c.len() > 20_000 {
            c.clear();
        }
        c.insert(key, v);
    }
    v
}

pub fn quality_cached(password: &str) -> Quality {
    Quality::from_score(entropy_cached(password))
}

pub struct HealthItem {
    pub entry_uuid: uuid::Uuid,
    pub title: String,
    pub path: String,
    pub score: f64,
    pub quality: Quality,
    pub reasons: Vec<String>,
}

/// Offline database health check: weak, reused, expired and soon-expiring passwords.
pub fn health_report(db: &Database, include_excluded: bool) -> Vec<HealthItem> {
    let entries: Vec<&Entry> = db.root.all_entries().into_iter().filter(|e| !db.is_entry_recycled(e.uuid)).collect();
    let mut usage: HashMap<&str, usize> = HashMap::new();
    for e in &entries {
        if !e.password().is_empty() {
            *usage.entry(e.password()).or_default() += 1;
        }
    }
    let mut out = vec![];
    for e in entries {
        if !include_excluded && (!e.quality_check || e.custom_data_get("KnownBad") == Some("true")) {
            continue;
        }
        let pw = e.password();
        if pw.is_empty() {
            continue;
        }
        let mut score = entropy(pw);
        let mut reasons = vec![];
        let q0 = Quality::from_score(score);
        if q0 <= Quality::Weak {
            reasons.push(format!("{} password – entropy is {:.2} bits", q0.label(), score));
        }
        let used = usage.get(pw).copied().unwrap_or(0);
        if used > 1 {
            reasons.push(format!("Password is used {used} times"));
            score -= (used as f64 * 5.0).min(score.max(0.0));
            if score > 74.0 {
                score = 74.0;
            }
        }
        if e.is_expired() {
            reasons.push("Password has expired".into());
            score = 0.0;
        } else if e.times.expires_within_days(30) {
            let days = (e.times.expiry - chrono::Utc::now()).num_days();
            reasons.push(format!("Password expires in {days} day(s)"));
            if score > 70.0 {
                score = 70.0;
            }
            score -= ((30 - days) * 2).max(0) as f64;
        }
        let quality = Quality::from_score(score);
        if quality <= Quality::Weak || !reasons.is_empty() {
            let path = db.root.entry_parent(e.uuid).and_then(|g| db.root.path_to(g)).map(|p| p.join(" / ")).unwrap_or_default();
            out.push(HealthItem { entry_uuid: e.uuid, title: e.title().into(), path, score, quality, reasons });
        }
    }
    out.sort_by(|a, b| a.score.partial_cmp(&b.score).unwrap_or(std::cmp::Ordering::Equal));
    out
}

/// Database statistics (Reports → Statistics).
pub struct Statistics {
    pub groups: usize,
    pub entries: usize,
    pub expired: usize,
    pub weak: usize,
    pub reused: usize,
    pub unique_passwords: usize,
    pub avg_password_len: f64,
    pub short_passwords: usize,
    pub size_bytes: usize,
}

pub fn statistics(db: &Database) -> Statistics {
    let entries: Vec<&Entry> = db.root.all_entries().into_iter().filter(|e| !db.is_entry_recycled(e.uuid)).collect();
    let groups = db.root.all_groups().into_iter().filter(|g| !db.is_in_recycle_bin_group(g.uuid)).count();
    let mut usage: HashMap<&str, usize> = HashMap::new();
    let mut total_len = 0usize;
    let mut with_pw = 0usize;
    let mut weak = 0;
    let mut short = 0;
    let mut expired = 0;
    let mut size = 0;
    for e in &entries {
        size += e.approx_size();
        if e.is_expired() {
            expired += 1;
        }
        let pw = e.password();
        if pw.is_empty() {
            continue;
        }
        with_pw += 1;
        total_len += pw.chars().count();
        if pw.chars().count() < 8 {
            short += 1;
        }
        if quality(pw) <= Quality::Weak {
            weak += 1;
        }
        *usage.entry(pw).or_default() += 1;
    }
    let reused = usage.values().filter(|c| **c > 1).copied().sum();
    Statistics {
        groups,
        entries: entries.len(),
        expired,
        weak,
        reused,
        unique_passwords: usage.len(),
        avg_password_len: if with_pw > 0 { total_len as f64 / with_pw as f64 } else { 0.0 },
        short_passwords: short,
        size_bytes: size,
    }
}
