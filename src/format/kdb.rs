//! KeePass 1.x (.kdb) importer.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncrypt, KeyInit, KeyIvInit};
use chrono::{Datelike, TimeZone, Utc};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::core::model::*;
use crate::error::{Error, Result};
use crate::format::keys::keyfile_key_from_bytes;

const SIG1: u32 = 0x9AA2_D903;
const SIG2: u32 = 0xB54B_FB65;
const FLAG_RIJNDAEL: u32 = 2;
const FLAG_TWOFISH: u32 = 8;

/// Little-endian readers that return 0 for short/malformed fields instead of panicking.
fn rd_u16(d: &[u8], p: usize) -> u16 {
    d.get(p..p + 2).map(|b| u16::from_le_bytes([b[0], b[1]])).unwrap_or(0)
}
fn rd_u32(d: &[u8], p: usize) -> u32 {
    d.get(p..p + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(0)
}

fn packed_time(b: &[u8]) -> Option<Time> {
    if b.len() < 5 {
        return None;
    }
    let year = ((b[0] as i32) << 6) | ((b[1] as i32) >> 2);
    let month = (((b[1] & 3) as u32) << 2) | ((b[2] >> 6) as u32);
    let day = ((b[2] >> 1) & 0x1f) as u32;
    let hour = (((b[2] & 1) as u32) << 4) | ((b[3] >> 4) as u32);
    let minute = (((b[3] & 0x0f) as u32) << 2) | ((b[4] >> 6) as u32);
    let second = (b[4] & 0x3f) as u32;
    Utc.with_ymd_and_hms(year, month, day, hour, minute, second.min(59)).single()
}

fn cstr(d: &[u8]) -> String {
    let end = d.iter().position(|c| *c == 0).unwrap_or(d.len());
    match std::str::from_utf8(&d[..end]) {
        Ok(s) => s.to_string(),
        Err(_) => d[..end].iter().map(|c| *c as char).collect(),
    }
}

/// KeePass 1 uses 2999-12-28 23:59:59 for "never expires".
fn never(t: &Time) -> bool {
    t.year() == 2999
}

/// Import a KeePass 1 database. `password` may be None when only a key file is used.
pub fn import(data: &[u8], password: Option<&str>, keyfile: Option<&[u8]>) -> Result<Database> {
    if data.len() < 124 || rd_u32(data, 0) != SIG1 || rd_u32(data, 4) != SIG2 {
        return Err(Error::Other("Not a KeePass 1 database".into()));
    }
    let flags = rd_u32(data, 8);
    let master_seed = &data[16..32];
    let iv = &data[32..48];
    let num_groups = rd_u32(data, 48) as usize;
    let num_entries = rd_u32(data, 52) as usize;
    let content_hash = &data[56..88];
    let transform_seed = &data[88..120];
    let rounds = rd_u32(data, 120);

    // Try UTF-8 and Latin-1 encodings of the password (KeePass 1 used the ANSI code page).
    let mut candidates: Vec<Option<Vec<u8>>> = vec![];
    match password {
        Some(p) => {
            candidates.push(Some(p.as_bytes().to_vec()));
            let latin: Option<Vec<u8>> = p.chars().map(|c| if (c as u32) < 256 { Some(c as u8) } else { None }).collect();
            if let Some(l) = latin {
                if l != p.as_bytes() {
                    candidates.push(Some(l));
                }
            }
        }
        None => candidates.push(None),
    }
    let kf = match keyfile {
        Some(k) => Some(keyfile_key_from_bytes(k)?),
        None => None,
    };
    let mut last_err = Error::InvalidKey;
    for pw in candidates {
        let raw: Zeroizing<[u8; 32]> = Zeroizing::new(match (&pw, &kf) {
            (Some(p), None) => Sha256::digest(p).into(),
            (None, Some(k)) => **k,
            (Some(p), Some(k)) => {
                let mut h = Sha256::new();
                h.update(Sha256::digest(p));
                h.update(&k[..]);
                h.finalize().into()
            }
            (None, None) => return Err(Error::InvalidKey),
        });
        let cipher = aes::Aes256::new_from_slice(transform_seed).unwrap();
        let mut blocks = [aes::Block::clone_from_slice(&raw[..16]), aes::Block::clone_from_slice(&raw[16..])];
        for _ in 0..rounds {
            cipher.encrypt_blocks(&mut blocks);
        }
        let mut t = Zeroizing::new([0u8; 32]);
        t[..16].copy_from_slice(&blocks[0]);
        t[16..].copy_from_slice(&blocks[1]);
        let transformed: [u8; 32] = Sha256::digest(&t[..]).into();
        let mut h = Sha256::new();
        h.update(master_seed);
        h.update(transformed);
        let final_key: [u8; 32] = h.finalize().into();
        let content = &data[124..];
        let plain = if flags & FLAG_TWOFISH != 0 {
            cbc::Decryptor::<twofish::Twofish>::new_from_slices(&final_key, iv).unwrap().decrypt_padded_vec_mut::<Pkcs7>(content)
        } else if flags & FLAG_RIJNDAEL != 0 {
            cbc::Decryptor::<aes::Aes256>::new_from_slices(&final_key, iv).unwrap().decrypt_padded_vec_mut::<Pkcs7>(content)
        } else {
            return Err(Error::Other("Unsupported KeePass 1 encryption algorithm".into()));
        };
        let plain = match plain {
            Ok(p) => Zeroizing::new(p),
            Err(_) => {
                last_err = Error::InvalidKey;
                continue;
            }
        };
        let hash: [u8; 32] = Sha256::digest(&plain[..]).into();
        if hash != content_hash {
            last_err = Error::InvalidKey;
            continue;
        }
        return parse_content(&plain, num_groups, num_entries);
    }
    Err(last_err)
}

fn parse_content(d: &[u8], ngroups: usize, nentries: usize) -> Result<Database> {
    let mut db = Database::new("");
    let mut p = 0usize;
    let trunc = || Error::Format("truncated KeePass 1 database".into());
    // groups: (id, level, Group)
    let mut groups: Vec<(u32, u16, Group)> = vec![];
    for _ in 0..ngroups {
        let mut g = Group::new("");
        let mut id = 0u32;
        let mut level = 0u16;
        loop {
            if p + 6 > d.len() {
                return Err(trunc());
            }
            let ft = rd_u16(d, p);
            let fs = rd_u32(d, p + 2) as usize;
            p += 6;
            if p + fs > d.len() {
                return Err(trunc());
            }
            let f = &d[p..p + fs];
            p += fs;
            match ft {
                0x0001 => id = rd_u32(f, 0),
                0x0002 => g.name = cstr(f),
                0x0003 => g.times.creation = packed_time(f).unwrap_or(g.times.creation),
                0x0004 => g.times.last_modification = packed_time(f).unwrap_or(g.times.last_modification),
                0x0005 => g.times.last_access = packed_time(f).unwrap_or(g.times.last_access),
                0x0006 => {
                    if let Some(t) = packed_time(f) {
                        if !never(&t) {
                            g.times.expires = true;
                            g.times.expiry = t;
                        }
                    }
                }
                0x0007 => g.icon_id = rd_u32(f, 0).min(68),
                0x0008 => level = rd_u16(f, 0),
                0xFFFF => break,
                _ => {}
            }
        }
        groups.push((id, level, g));
    }
    let mut entries: Vec<(u32, Entry)> = vec![];
    for _ in 0..nentries {
        let mut e = Entry::new();
        let mut gid = 0u32;
        let mut bin_desc = String::new();
        let mut bin_data: Vec<u8> = vec![];
        loop {
            if p + 6 > d.len() {
                return Err(trunc());
            }
            let ft = rd_u16(d, p);
            let fs = rd_u32(d, p + 2) as usize;
            p += 6;
            if p + fs > d.len() {
                return Err(trunc());
            }
            let f = &d[p..p + fs];
            p += fs;
            match ft {
                0x0001 => {
                    if let Ok(u) = Uuid::from_slice(f) {
                        e.uuid = u;
                    }
                }
                0x0002 => gid = rd_u32(f, 0),
                0x0003 => e.icon_id = rd_u32(f, 0).min(68),
                0x0004 => e.set_value(TITLE, &cstr(f)),
                0x0005 => e.set_value(URL, &cstr(f)),
                0x0006 => e.set_value(USERNAME, &cstr(f)),
                0x0007 => e.set_value(PASSWORD, &cstr(f)),
                0x0008 => e.set_value(NOTES, &cstr(f).replace("\r\n", "\n")),
                0x0009 => e.times.creation = packed_time(f).unwrap_or(e.times.creation),
                0x000A => e.times.last_modification = packed_time(f).unwrap_or(e.times.last_modification),
                0x000B => e.times.last_access = packed_time(f).unwrap_or(e.times.last_access),
                0x000C => {
                    if let Some(t) = packed_time(f) {
                        if !never(&t) {
                            e.times.expires = true;
                            e.times.expiry = t;
                        }
                    }
                }
                0x000D => bin_desc = cstr(f),
                0x000E => bin_data = f.to_vec(),
                0xFFFF => break,
                _ => {}
            }
        }
        // Skip KeePass 1 meta streams
        if e.title() == "Meta-Info" && e.username() == "SYSTEM" && e.url() == "$" && bin_desc == "bin-stream" {
            continue;
        }
        if !bin_desc.is_empty() && !bin_data.is_empty() {
            e.attachments.push(Attachment { name: bin_desc, data: bin_data });
        }
        entries.push((gid, e));
    }
    // Rebuild hierarchy from levels
    let mut built: Vec<(u32, Group)> = vec![];
    let mut stack: Vec<(u16, usize)> = vec![]; // (level, index into `built`)
    let mut parents: Vec<Option<usize>> = vec![];
    for (id, level, g) in groups {
        while let Some((l, _)) = stack.last() {
            if *l >= level {
                stack.pop();
            } else {
                break;
            }
        }
        parents.push(stack.last().map(|(_, i)| *i));
        built.push((id, g));
        stack.push((level, built.len() - 1));
    }
    for (gid, e) in entries {
        if let Some((_, g)) = built.iter_mut().find(|(id, _)| *id == gid) {
            g.entries.push(e);
        } else {
            db.root.entries.push(e);
        }
    }
    // attach children to parents, deepest first
    let mut slots: Vec<Option<Group>> = built.into_iter().map(|(_, g)| Some(g)).collect();
    for i in (0..slots.len()).rev() {
        let g = slots[i].take().unwrap();
        match parents[i] {
            Some(pi) => slots[pi].as_mut().unwrap().groups.insert(0, g),
            None => db.root.groups.insert(0, g),
        }
    }
    Ok(db)
}
