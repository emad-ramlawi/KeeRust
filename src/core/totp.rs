//! TOTP (RFC 6238) with all storage formats KeePassXC understands.

use hmac::{Hmac, Mac};

use super::model::Entry;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// HMAC hash used to compute TOTP codes.
pub enum Algorithm {
    /// HMAC-SHA-1 (the default).
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

impl Algorithm {
    /// Name as used in `otpauth://` URIs (`SHA1`, `SHA256`, `SHA512`).
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Sha1 => "SHA1",
            Algorithm::Sha256 => "SHA256",
            Algorithm::Sha512 => "SHA512",
        }
    }
    fn parse(s: &str) -> Algorithm {
        let s = s.to_uppercase().replace(['-', '_'], "");
        if s.contains("512") {
            Algorithm::Sha512
        } else if s.contains("256") {
            Algorithm::Sha256
        } else {
            Algorithm::Sha1
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
/// TOTP configuration of an entry.
pub struct TotpSettings {
    /// Base32 secret as stored.
    pub secret: String,
    /// Code length in digits (1-10, usually 6; 5 for Steam).
    pub digits: u32,
    /// Time step in seconds (usually 30).
    pub step: u64,
    /// HMAC hash.
    pub algorithm: Algorithm,
    /// Steam Guard codes (5 characters from Steam's alphabet).
    pub steam: bool,
}

/// Attribute holding an `otpauth://` URI (KeePassXC's current format).
pub const ATTR_OTP: &str = "otp";
/// Legacy attribute holding the Base32 seed (KeePassXC 2.5 and older).
pub const ATTR_SEED: &str = "TOTP Seed";
/// Legacy attribute holding `step;digits` or `step;S` for Steam.
pub const ATTR_SETTINGS: &str = "TOTP Settings";
const STEAM_CHARS: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";

impl Default for TotpSettings {
    fn default() -> Self {
        TotpSettings { secret: String::new(), digits: 6, step: 30, algorithm: Algorithm::Sha1, steam: false }
    }
}

/// Decode `%XX` escapes (and `+` as space) from a URI component; invalid escapes are kept as-is.
pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Some(v) = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Percent-encode everything except unreserved URI characters.
pub fn percent_encode(s: &str) -> String {
    let mut o = String::new();
    for c in s.bytes() {
        if c.is_ascii_alphanumeric() || b"-._~".contains(&c) {
            o.push(c as char);
        } else {
            o.push_str(&format!("%{c:02X}"));
        }
    }
    o
}

fn query_pairs(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .filter(|s| !s.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (percent_decode(k).to_lowercase(), percent_decode(v))
        })
        .collect()
}

impl TotpSettings {
    /// Read the TOTP settings of an entry from any supported attribute format.
    pub fn from_entry(e: &Entry) -> Option<TotpSettings> {
        let otp = e.get(ATTR_OTP);
        if !otp.trim().is_empty() {
            return Self::parse(otp, None);
        }
        let seed = e.get(ATTR_SEED);
        if !seed.trim().is_empty() {
            return Self::parse(e.get(ATTR_SETTINGS), Some(seed));
        }
        // KeePass 2.47+ native fields
        let b32 = e.get("TimeOtp-Secret-Base32");
        if !b32.trim().is_empty() {
            let mut s = TotpSettings { secret: b32.trim().to_string(), ..Default::default() };
            if let Ok(d) = e.get("TimeOtp-Length").trim().parse() {
                s.digits = d;
            }
            if let Ok(p) = e.get("TimeOtp-Period").trim().parse() {
                s.step = p;
            }
            if e.has("TimeOtp-Algorithm") {
                s.algorithm = Algorithm::parse(e.get("TimeOtp-Algorithm"));
            }
            return s.valid().then_some(s);
        }
        None
    }

    /// Parse otpauth:// URI, KeeOTP query string, or legacy "30;6" settings with seed.
    pub fn parse(raw: &str, seed: Option<&str>) -> Option<TotpSettings> {
        let raw = raw.trim();
        let mut s = TotpSettings::default();
        if let Some(seed) = seed {
            s.secret = seed.trim().to_string();
            let parts: Vec<&str> = raw.split(';').collect();
            if parts.len() >= 2 {
                if let Ok(step) = parts[0].trim().parse() {
                    s.step = step;
                }
                let d = parts[1].trim();
                if d.eq_ignore_ascii_case("S") {
                    s.steam = true;
                    s.digits = 5;
                } else if let Ok(d) = d.parse() {
                    s.digits = d;
                }
            }
            if parts.len() >= 3 {
                s.algorithm = Algorithm::parse(parts[2]);
            }
        } else if raw.to_lowercase().starts_with("otpauth://") {
            let q = raw.split_once('?').map(|x| x.1).unwrap_or("");
            for (k, v) in query_pairs(q) {
                match k.as_str() {
                    "secret" => s.secret = v,
                    "digits" => s.digits = v.parse().unwrap_or(6),
                    "period" => s.step = v.parse().unwrap_or(30),
                    "algorithm" => s.algorithm = Algorithm::parse(&v),
                    "encoder" if v.eq_ignore_ascii_case("steam") => {
                        s.steam = true;
                        s.digits = 5
                    }
                    _ => {}
                }
            }
            if raw.to_lowercase().starts_with("otpauth://steam/") {
                s.steam = true;
                s.digits = 5;
            }
        } else if raw.contains("key=") {
            for (k, v) in query_pairs(raw) {
                match k.as_str() {
                    "key" => s.secret = v,
                    "size" => s.digits = v.parse().unwrap_or(6),
                    "step" => s.step = v.parse().unwrap_or(30),
                    "otphashmode" => s.algorithm = Algorithm::parse(&v),
                    _ => {}
                }
            }
        } else {
            // Bare secret
            s.secret = raw.to_string();
        }
        s.valid().then_some(s)
    }

    /// True if the secret decodes and the parameters are usable.
    pub fn valid(&self) -> bool {
        self.step > 0 && (1..=10).contains(&self.digits) && base32_decode(&self.secret).map(|k| !k.is_empty()).unwrap_or(false)
    }

    /// The code for the time `unix_time` (seconds since 1970).
    pub fn generate_at(&self, unix_time: u64) -> String {
        let key = base32_decode(&self.secret).unwrap_or_default();
        let counter = (unix_time / self.step).to_be_bytes();
        let hash: Vec<u8> = match self.algorithm {
            Algorithm::Sha1 => {
                let mut m = <Hmac<sha1::Sha1> as Mac>::new_from_slice(&key).unwrap();
                m.update(&counter);
                m.finalize().into_bytes().to_vec()
            }
            Algorithm::Sha256 => {
                let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&key).unwrap();
                m.update(&counter);
                m.finalize().into_bytes().to_vec()
            }
            Algorithm::Sha512 => {
                let mut m = <Hmac<sha2::Sha512> as Mac>::new_from_slice(&key).unwrap();
                m.update(&counter);
                m.finalize().into_bytes().to_vec()
            }
        };
        let off = (hash[hash.len() - 1] & 0x0f) as usize;
        let mut code =
            ((hash[off] as u32 & 0x7f) << 24) | ((hash[off + 1] as u32) << 16) | ((hash[off + 2] as u32) << 8) | hash[off + 3] as u32;
        if self.steam {
            let mut s = String::new();
            for _ in 0..self.digits {
                s.push(STEAM_CHARS[(code % STEAM_CHARS.len() as u32) as usize] as char);
                code /= STEAM_CHARS.len() as u32;
            }
            s
        } else {
            let m = 10u64.pow(self.digits);
            format!("{:0width$}", code as u64 % m, width = self.digits as usize)
        }
    }

    /// The code for the current time.
    pub fn generate_now(&self) -> String {
        self.generate_at(unix_now())
    }

    /// Seconds until the current code changes.
    pub fn remaining_secs(&self) -> u64 {
        self.step - unix_now() % self.step
    }

    /// otpauth:// URI as written by KeePassXC.
    pub fn to_uri(&self, title: &str, username: &str) -> String {
        let issuer = if title.is_empty() { "KeeRust".to_string() } else { title.to_string() };
        let mut u = format!(
            "otpauth://totp/{}:{}?secret={}&period={}&digits={}&issuer={}",
            percent_encode(&issuer),
            percent_encode(if username.is_empty() { "none" } else { username }),
            self.secret.replace(' ', "").to_uppercase(),
            self.step,
            self.digits,
            percent_encode(&issuer)
        );
        if self.steam {
            u.push_str("&encoder=steam");
        }
        if self.algorithm != Algorithm::Sha1 {
            u.push_str(&format!("&algorithm={}", self.algorithm.name()));
        }
        u
    }

    /// Store into the entry (otp attribute; legacy attributes removed).
    pub fn apply_to(&self, e: &mut Entry) {
        let uri = self.to_uri(e.title(), e.username());
        e.set(ATTR_OTP, &uri, true);
        e.remove(ATTR_SEED);
        e.remove(ATTR_SETTINGS);
    }

    /// Remove all TOTP attributes from an entry.
    pub fn remove_from(e: &mut Entry) {
        e.remove(ATTR_OTP);
        e.remove(ATTR_SEED);
        e.remove(ATTR_SETTINGS);
    }
}

/// Current Unix time in seconds.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Decode Base32 (RFC 4648, case-insensitive; padding, spaces and dashes are ignored). `None` if invalid.
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut bits: u64 = 0;
    let mut nbits = 0u32;
    let mut out = vec![];
    for c in s.chars() {
        if c == '=' || c.is_whitespace() || c == '-' {
            continue;
        }
        let v = match c.to_ascii_uppercase() {
            'A'..='Z' => c.to_ascii_uppercase() as u64 - 'A' as u64,
            '2'..='7' => c as u64 - '2' as u64 + 26,
            _ => return None,
        };
        bits = (bits << 5) | v;
        nbits += 5;
        if nbits >= 8 {
            nbits -= 8;
            out.push((bits >> nbits) as u8);
            bits &= (1 << nbits) - 1;
        }
    }
    Some(out)
}

/// Encode as Base32 (RFC 4648) without padding.
pub fn base32_encode(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut bits: u32 = 0;
    let mut nbits = 0;
    for b in data {
        bits = (bits << 8) | *b as u32;
        nbits += 8;
        while nbits >= 5 {
            nbits -= 5;
            out.push(A[((bits >> nbits) & 31) as usize] as char);
        }
    }
    if nbits > 0 {
        out.push(A[((bits << (5 - nbits)) & 31) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc6238_vectors() {
        // RFC 6238 test secret "12345678901234567890"
        let secret = base32_encode(b"12345678901234567890");
        let s = TotpSettings { secret, digits: 8, step: 30, algorithm: Algorithm::Sha1, steam: false };
        assert_eq!(s.generate_at(59), "94287082");
        assert_eq!(s.generate_at(1111111109), "07081804");
        assert_eq!(s.generate_at(20000000000), "65353130");
    }
    #[test]
    fn parse_uri() {
        let s = TotpSettings::parse("otpauth://totp/Ex:alice?secret=JBSWY3DPEHPK3PXP&period=60&digits=8&algorithm=SHA256", None).unwrap();
        assert_eq!((s.step, s.digits, s.algorithm), (60, 8, Algorithm::Sha256));
    }
}
