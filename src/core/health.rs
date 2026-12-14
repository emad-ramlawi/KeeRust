//! Password quality estimation (zxcvbn entropy, same thresholds as KeePassXC) and
//! the offline database health check report.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use zeroize::Zeroizing;

use super::model::Database;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
/// Password strength rating, using KeePassXC's thresholds on the zxcvbn entropy.
pub enum Quality {
    /// Empty password (0 bits).
    Bad,
    /// Below 40 bits.
    Poor,
    /// 40 to 75 bits.
    Weak,
    /// 75 to 100 bits.
    Good,
    /// 100 bits or more.
    Excellent,
}

impl Quality {
    /// Display name of the rating.
    pub fn label(self) -> &'static str {
        match self {
            Quality::Bad => "Bad",
            Quality::Poor => "Poor",
            Quality::Weak => "Weak",
            Quality::Good => "Good",
            Quality::Excellent => "Excellent",
        }
    }
    /// Rating for an entropy in bits.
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
    let pw: Zeroizing<String> = Zeroizing::new(password.chars().take(256).collect());
    let e = zxcvbn::zxcvbn(&pw, &[]);
    let bits = e.guesses_log10() * std::f64::consts::LOG2_10;
    if password.chars().count() > 256 {
        bits + (password.chars().count() - 256) as f64 * 2.0
    } else {
        bits
    }
}

/// Rating of a password (uncached).
pub fn quality(password: &str) -> Quality {
    Quality::from_score(entropy(password))
}

/// Cache for repeated entropy lookups (search `is:weak`, strength bars, reports).
///
/// Keys are HMAC-SHA-256 of the password under a random per-process key, so the cache never holds
/// plain password hashes, and [`clear_entropy_cache`] empties it (and picks a new key) whenever a
/// database is locked.
struct EntropyCache {
    key: [u8; 32],
    scores: HashMap<[u8; 32], f64>,
}

fn entropy_cache() -> &'static Mutex<EntropyCache> {
    static CACHE: OnceLock<Mutex<EntropyCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(EntropyCache { key: random_key(), scores: HashMap::new() }))
}

fn random_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    k.copy_from_slice(&crate::crypto::random_bytes(32));
    k
}

/// Like [`entropy`], but cached (see `EntropyCache`).
pub fn entropy_cached(password: &str) -> f64 {
    use hmac::Mac;
    let Ok(mut cache) = entropy_cache().lock() else { return entropy(password) };
    let mut mac = crate::crypto::HmacSha256::new_from_slice(&cache.key).expect("HMAC accepts any key length");
    mac.update(password.as_bytes());
    let id: [u8; 32] = mac.finalize().into_bytes().into();
    if let Some(v) = cache.scores.get(&id) {
        return *v;
    }
    let v = entropy(password);
    if cache.scores.len() > 20_000 {
        cache.scores.clear();
    }
    cache.scores.insert(id, v);
    v
}

/// Forget all cached scores and switch to a new cache key. Called when a database is locked.
pub fn clear_entropy_cache() {
    if let Ok(mut cache) = entropy_cache().lock() {
        cache.scores.clear();
        cache.key = random_key();
    }
}

/// Like [`quality`], but cached (see [`entropy_cached`]).
pub fn quality_cached(password: &str) -> Quality {
    Quality::from_score(entropy_cached(password))
}

/// One problem entry in the health report.
pub struct HealthItem {
    /// The entry.
    pub entry_uuid: uuid::Uuid,
    /// Entry title.
    pub title: String,
    /// Group path of the entry.
    pub path: String,
    /// Password entropy in bits.
    pub score: f64,
    /// Strength rating.
    pub quality: Quality,
    /// Why it is listed: weak, reused, expired or expiring soon.
    pub reasons: Vec<String>,
}

/// Offline database health check: weak, reused, expired and soon-expiring passwords.
pub fn health_report(db: &Database, include_excluded: bool) -> Vec<HealthItem> {
    let entries = db.active_entries();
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
    /// Number of groups (outside the recycle bin).
    pub groups: usize,
    /// Number of entries (outside the recycle bin).
    pub entries: usize,
    /// Entries that have expired.
    pub expired: usize,
    /// Entries with weak passwords.
    pub weak: usize,
    /// Entries whose password is also used by another entry.
    pub reused: usize,
    /// Number of distinct passwords.
    pub unique_passwords: usize,
    /// Average password length in characters.
    pub avg_password_len: f64,
    /// Passwords shorter than 8 characters.
    pub short_passwords: usize,
    /// Approximate size of the data in bytes.
    pub size_bytes: usize,
}

/// Compute the statistics of a database (entries in the recycle bin are left out).
pub fn statistics(db: &Database) -> Statistics {
    let entries = db.active_entries();
    let rb_groups = db.recycle_bin().map(|g| g.all_groups().len()).unwrap_or(0);
    let groups = db.root.all_groups().len() - rb_groups;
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
