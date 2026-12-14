//! Composite master key: password + optional key file (KeePassXC compatible).

use base64::Engine;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use crate::crypto::random_bytes;
use crate::error::{Error, Result};

#[derive(Clone, Default)]
/// The master key: an optional password plus an optional key file, combined like KeePassXC.
pub struct CompositeKey {
    /// SHA-256 of the UTF-8 password (never the password itself).
    password_hash: Option<Zeroizing<[u8; 32]>>,
    /// 32-byte key derived from the key file.
    keyfile_key: Option<Zeroizing<[u8; 32]>>,
    /// Path of the key file, if one was loaded from disk (remembered for the unlock screen).
    pub keyfile_path: Option<PathBuf>,
}

impl CompositeKey {
    /// Empty key (no password, no key file).
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder: set the password.
    pub fn with_password(mut self, password: &str) -> Self {
        self.set_password(Some(password));
        self
    }

    /// Set or clear the password. Only its SHA-256 is kept; the text is not stored.
    pub fn set_password(&mut self, password: Option<&str>) {
        self.password_hash = password.map(|p| {
            let mut h = Zeroizing::new([0u8; 32]);
            h.copy_from_slice(&Sha256::digest(p.as_bytes()));
            h
        });
    }

    /// Load or clear the key file. Any file works: XML key files (v1/v2), 32 raw bytes and 64 hex
    /// characters are used directly, anything else is hashed with SHA-256.
    pub fn set_keyfile(&mut self, path: Option<&Path>) -> Result<()> {
        match path {
            None => {
                self.keyfile_key = None;
                self.keyfile_path = None;
            }
            Some(p) => {
                let data = Zeroizing::new(std::fs::read(p).map_err(|e| Error::KeyFile(format!("{}: {e}", p.display())))?);
                self.keyfile_key = Some(keyfile_key_from_bytes(&data)?);
                self.keyfile_path = Some(p.to_path_buf());
            }
        }
        Ok(())
    }

    /// Use key file contents from memory (the path is not recorded).
    pub fn set_keyfile_bytes(&mut self, data: &[u8]) -> Result<()> {
        self.keyfile_key = Some(keyfile_key_from_bytes(data)?);
        Ok(())
    }

    /// Whether a password is set.
    pub fn has_password(&self) -> bool {
        self.password_hash.is_some()
    }
    /// Whether a key file is set.
    pub fn has_keyfile(&self) -> bool {
        self.keyfile_key.is_some()
    }
    /// True if neither a password nor a key file is set.
    pub fn is_empty(&self) -> bool {
        !self.has_password() && !self.has_keyfile()
    }

    /// The raw composite key (SHA-256 over the concatenated component keys).
    pub fn raw(&self) -> Zeroizing<[u8; 32]> {
        let mut h = Sha256::new();
        if let Some(p) = &self.password_hash {
            h.update(&p[..]);
        }
        if let Some(k) = &self.keyfile_key {
            h.update(&k[..]);
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&h.finalize());
        out
    }
}

/// Derive the 32-byte key from key file contents (XML v1/v2, 32 raw bytes, 64 hex, or hashed).
pub fn keyfile_key_from_bytes(data: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    // XML key file
    if let Ok(text) = std::str::from_utf8(data) {
        let t = text.trim_start_matches('\u{feff}').trim_start();
        if t.starts_with("<?xml") || t.starts_with("<KeyFile") {
            if let Some(k) = parse_xml_keyfile(t)? {
                return Ok(k);
            }
        }
    }
    if data.len() == 32 {
        out.copy_from_slice(data);
        return Ok(out);
    }
    if data.len() == 64 {
        if let Ok(s) = std::str::from_utf8(data) {
            if let Ok(bytes) = hex::decode(s) {
                if bytes.len() == 32 {
                    out.copy_from_slice(&bytes);
                    return Ok(out);
                }
            }
        }
    }
    out.copy_from_slice(&Sha256::digest(data));
    Ok(out)
}

fn parse_xml_keyfile(text: &str) -> Result<Option<Zeroizing<[u8; 32]>>> {
    let version = extract_tag(text, "Version").unwrap_or_default();
    let data_open = match text.find("<Data") {
        Some(i) => i,
        None => return Ok(None),
    };
    let rest = &text[data_open..];
    let gt = rest.find('>').ok_or_else(|| Error::KeyFile("malformed XML key file".into()))?;
    let tag = &rest[..gt];
    let close = rest.find("</Data>").ok_or_else(|| Error::KeyFile("malformed XML key file".into()))?;
    let value: String = rest[gt + 1..close].chars().filter(|c| !c.is_whitespace()).collect();
    let mut out = Zeroizing::new([0u8; 32]);
    if version.trim().starts_with('2') {
        let bytes = Zeroizing::new(hex::decode(&value).map_err(|_| Error::KeyFile("invalid hex key data".into()))?);
        if bytes.len() != 32 {
            return Err(Error::KeyFile("invalid key length".into()));
        }
        if let Some(hs) = tag.find("Hash=\"") {
            let hv = &tag[hs + 6..];
            if let Some(he) = hv.find('"') {
                let expected = hv[..he].to_lowercase();
                let actual = hex::encode(&Sha256::digest(&bytes[..])[..4]);
                if expected != actual {
                    return Err(Error::KeyFile("key file checksum mismatch".into()));
                }
            }
        }
        out.copy_from_slice(&bytes);
        Ok(Some(out))
    } else {
        let bytes = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(value.as_bytes())
                .map_err(|_| Error::KeyFile("invalid base64 key data".into()))?,
        );
        if bytes.len() == 32 {
            out.copy_from_slice(&bytes);
            Ok(Some(out))
        } else {
            Ok(None)
        }
    }
}

fn extract_tag(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = text.find(&open)? + open.len();
    let e = text[s..].find(&close)? + s;
    Some(text[s..e].to_string())
}

/// Generate a new random XML v2.0 key file (identical format to KeePassXC).
pub fn generate_keyfile() -> Vec<u8> {
    let key = Zeroizing::new(random_bytes(32));
    let hash = hex::encode(&Sha256::digest(&key[..])[..4]).to_uppercase();
    let hexs = hex::encode(&key[..]).to_uppercase();
    let mut groups = vec![];
    for chunk in hexs.as_bytes().chunks(8) {
        groups.push(std::str::from_utf8(chunk).unwrap().to_string());
    }
    let line1 = groups[..4].join(" ");
    let line2 = groups[4..].join(" ");
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<KeyFile>\n    <Meta>\n        <Version>2.0</Version>\n    </Meta>\n    <Key>\n        <Data Hash=\"{hash}\">\n            {line1}\n            {line2}\n        </Data>\n    </Key>\n</KeyFile>\n"
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generated_keyfile_parses() {
        let kf = generate_keyfile();
        let k1 = keyfile_key_from_bytes(&kf).unwrap();
        let k2 = keyfile_key_from_bytes(&kf).unwrap();
        assert_eq!(&k1[..], &k2[..]);
        let text = String::from_utf8(kf).unwrap();
        assert!(text.contains("<Version>2.0</Version>"));
    }
}
