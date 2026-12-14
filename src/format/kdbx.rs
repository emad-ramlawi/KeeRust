//! KDBX 3.1 / 4.0 / 4.1 container reader and writer.

use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use hmac::Mac;
use sha2::{Digest, Sha256, Sha512};
use std::io::{Read, Write};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::dom;
use super::varmap::{VarMap, VarValue};
use super::xml::{self, BinaryPool, XmlContext};
use crate::core::model::*;
use crate::crypto::*;
use crate::error::{Error, Result};
use crate::format::keys::CompositeKey;

pub const SIG1: u32 = 0x9AA2_D903;
pub const SIG2_KDBX: u32 = 0xB54B_FB67;
pub const SIG2_KDBX_PRE: u32 = 0xB54B_FB66;
pub const SIG2_KDB1: u32 = 0xB54B_FB65;

const H_END: u8 = 0;
const H_CIPHER: u8 = 2;
const H_COMPRESSION: u8 = 3;
const H_MASTER_SEED: u8 = 4;
const H_TRANSFORM_SEED: u8 = 5;
const H_TRANSFORM_ROUNDS: u8 = 6;
const H_IV: u8 = 7;
const H_PROTECTED_STREAM_KEY: u8 = 8;
const H_STREAM_START: u8 = 9;
const H_INNER_STREAM_ID: u8 = 10;
const H_KDF_PARAMS: u8 = 11;
const H_PUBLIC_CUSTOM_DATA: u8 = 12;

const IH_END: u8 = 0;
const IH_STREAM_ID: u8 = 1;
const IH_STREAM_KEY: u8 = 2;
const IH_BINARY: u8 = 3;

/// Cheap check whether a file looks like a KeePass database.
pub fn probe(data: &[u8]) -> Result<KdbxVersion> {
    if data.len() < 12 {
        return Err(Error::NotKdbx);
    }
    let s1 = u32::from_le_bytes(data[0..4].try_into().unwrap());
    let s2 = u32::from_le_bytes(data[4..8].try_into().unwrap());
    if s1 != SIG1 {
        return Err(Error::NotKdbx);
    }
    if s2 == SIG2_KDB1 {
        return Err(Error::Kdb1);
    }
    if s2 != SIG2_KDBX && s2 != SIG2_KDBX_PRE {
        return Err(Error::NotKdbx);
    }
    let ver = u32::from_le_bytes(data[8..12].try_into().unwrap());
    let v = KdbxVersion { major: (ver >> 16) as u16, minor: (ver & 0xffff) as u16 };
    if v.major < 2 || v.major > 4 {
        return Err(Error::UnsupportedVersion);
    }
    Ok(v)
}

struct Header {
    fields: Vec<(u8, Vec<u8>)>,
}

impl Header {
    fn get(&self, id: u8) -> Option<&[u8]> {
        self.fields.iter().find(|(i, _)| *i == id).map(|(_, d)| d.as_slice())
    }
    fn need(&self, id: u8, what: &str) -> Result<&[u8]> {
        self.get(id).ok_or_else(|| Error::Format(format!("missing header field: {what}")))
    }
}

fn read_header(data: &[u8], v4: bool) -> Result<(Header, usize)> {
    let mut pos = 12usize;
    let mut fields = vec![];
    loop {
        if pos >= data.len() {
            return Err(Error::Format("truncated header".into()));
        }
        let id = data[pos];
        pos += 1;
        let size = if v4 {
            if pos + 4 > data.len() {
                return Err(Error::Format("truncated header".into()));
            }
            let s = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            s
        } else {
            if pos + 2 > data.len() {
                return Err(Error::Format("truncated header".into()));
            }
            let s = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2;
            s
        };
        if pos + size > data.len() {
            return Err(Error::Format("truncated header".into()));
        }
        let d = data[pos..pos + size].to_vec();
        pos += size;
        if id == H_END {
            break;
        }
        fields.push((id, d));
    }
    Ok((Header { fields }, pos))
}

fn hmac_block_key(base: &[u8; 64], index: u64) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(index.to_le_bytes());
    h.update(base);
    h.finalize().into()
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("hmac key");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn u32le(d: &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(d.try_into().map_err(|_| Error::Format("bad u32".into()))?))
}
fn u64le(d: &[u8]) -> Result<u64> {
    Ok(u64::from_le_bytes(d.try_into().map_err(|_| Error::Format("bad u64".into()))?))
}

fn kdf_from_varmap(vm: &VarMap) -> Result<Kdf> {
    let uuid_bytes = vm.get_bytes("$UUID").ok_or_else(|| Error::Format("KDF UUID missing".into()))?;
    let uuid = Uuid::from_slice(uuid_bytes).map_err(|_| Error::Format("bad KDF UUID".into()))?;
    match uuid {
        KDF_AES_KDBX3 | KDF_AES_KDBX4 => Ok(Kdf::Aes {
            rounds: vm.get_u64("R").unwrap_or(60000),
            seed: vm.get_bytes("S").unwrap_or_default().to_vec(),
            kdbx4: uuid == KDF_AES_KDBX4,
        }),
        KDF_ARGON2D | KDF_ARGON2ID => Ok(Kdf::Argon2 {
            id: uuid == KDF_ARGON2ID,
            salt: vm.get_bytes("S").unwrap_or_default().to_vec(),
            memory: vm.get_u64("M").unwrap_or(64 * 1024 * 1024),
            iterations: vm.get_u64("I").unwrap_or(2),
            parallelism: vm.get_u32("P").unwrap_or(2),
            version: vm.get_u32("V").unwrap_or(0x13),
        }),
        _ => Err(Error::Format(format!("Unsupported key derivation function {uuid}"))),
    }
}

fn kdf_to_varmap(kdf: &Kdf) -> VarMap {
    let mut vm = VarMap::default();
    // KeePass writes AES-KDF in KDBX4 with the KDBX3 UUID; KeePassXC accepts both.
    let uuid = match kdf {
        Kdf::Aes { .. } => KDF_AES_KDBX3,
        _ => kdf.uuid(),
    };
    vm.set("$UUID", VarValue::Bytes(uuid.as_bytes().to_vec()));
    match kdf {
        Kdf::Aes { rounds, seed, .. } => {
            vm.set("R", VarValue::U64(*rounds));
            vm.set("S", VarValue::Bytes(seed.clone()));
        }
        Kdf::Argon2 { salt, memory, iterations, parallelism, version, .. } => {
            vm.set("S", VarValue::Bytes(salt.clone()));
            vm.set("P", VarValue::U32(*parallelism));
            vm.set("M", VarValue::U64(*memory));
            vm.set("I", VarValue::U64(*iterations));
            vm.set("V", VarValue::U32(*version));
        }
    }
    vm
}

fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = vec![];
    GzDecoder::new(data).read_to_end(&mut out).map_err(|e| Error::Format(format!("decompression failed: {e}")))?;
    Ok(out)
}

fn compress(data: &[u8]) -> Result<Vec<u8>> {
    let mut e = GzEncoder::new(Vec::new(), Compression::default());
    e.write_all(data)?;
    Ok(e.finish()?)
}

/// Cached result of the (slow) key derivation, so saving does not re-run the KDF.
#[derive(Clone)]
pub struct KdfCache {
    raw: Zeroizing<[u8; 32]>,
    kdf: Kdf,
    transformed: Zeroizing<[u8; 32]>,
}

impl KdfCache {
    fn lookup(cache: Option<&KdfCache>, raw: &[u8; 32], kdf: &Kdf) -> Option<Zeroizing<[u8; 32]>> {
        let c = cache?;
        (ct_eq(&c.raw[..], raw) && &c.kdf == kdf).then(|| c.transformed.clone())
    }
}

/// Decrypt and parse a KDBX file.
pub fn open(data: &[u8], key: &CompositeKey) -> Result<Database> {
    open_impl(data, key, None)
}

/// Open using a previously derived key when the KDF parameters match (fast re-open / verify).
pub fn open_cached(data: &[u8], key: &CompositeKey, cache: Option<&KdfCache>) -> Result<Database> {
    open_impl(data, key, cache)
}

fn open_impl(data: &[u8], key: &CompositeKey, cache: Option<&KdfCache>) -> Result<Database> {
    let version = probe(data)?;
    let v4 = version.is_v4();
    let (header, hlen) = read_header(data, v4)?;
    let header_bytes = &data[..hlen];

    let cipher =
        Cipher::from_uuid(&Uuid::from_slice(header.need(H_CIPHER, "cipher")?).map_err(|_| Error::Format("bad cipher id".into()))?)?;
    let compressed = match header.get(H_COMPRESSION) {
        Some(c) => u32le(c)? == 1,
        None => false,
    };
    let master_seed = header.need(H_MASTER_SEED, "master seed")?.to_vec();
    let iv = header.need(H_IV, "encryption IV")?.to_vec();

    let kdf = if v4 {
        kdf_from_varmap(&VarMap::parse(header.need(H_KDF_PARAMS, "KDF parameters")?)?)?
    } else {
        Kdf::Aes {
            rounds: u64le(header.need(H_TRANSFORM_ROUNDS, "transform rounds")?)?,
            seed: header.need(H_TRANSFORM_SEED, "transform seed")?.to_vec(),
            kdbx4: false,
        }
    };
    let raw = key.raw();
    let transformed = match KdfCache::lookup(cache, &raw, &kdf) {
        Some(t) => t,
        None => kdf.transform(&raw)?,
    };
    let new_cache = KdfCache { raw: raw.clone(), kdf: kdf.clone(), transformed: transformed.clone() };

    let mut enc_key = Zeroizing::new([0u8; 32]);
    {
        let mut h = Sha256::new();
        h.update(&master_seed);
        h.update(&transformed[..]);
        enc_key.copy_from_slice(&h.finalize());
    }

    let xml_bytes: Zeroizing<Vec<u8>>;
    let mut inner_stream: InnerStream;
    let mut header_binaries: Vec<Vec<u8>> = vec![];

    if v4 {
        let mut pos = hlen;
        if data.len() < pos + 64 {
            return Err(Error::Format("truncated file".into()));
        }
        let stored_sha = &data[pos..pos + 32];
        let stored_hmac = &data[pos + 32..pos + 64];
        pos += 64;
        if !ct_eq(&sha256(header_bytes), stored_sha) {
            return Err(Error::Format("header checksum mismatch".into()));
        }
        let hmac_base: Zeroizing<[u8; 64]> = {
            let mut h = Sha512::new();
            h.update(&master_seed);
            h.update(&transformed[..]);
            h.update([1u8]);
            Zeroizing::new(h.finalize().into())
        };
        let hk = hmac_block_key(&hmac_base, u64::MAX);
        if !ct_eq(&hmac_sha256(&hk, &[header_bytes]), stored_hmac) {
            return Err(Error::InvalidKey);
        }
        // HMAC block stream
        let mut payload = Vec::with_capacity(data.len());
        let mut index: u64 = 0;
        loop {
            if pos + 36 > data.len() {
                return Err(Error::Format("truncated block stream".into()));
            }
            let mac = &data[pos..pos + 32];
            let size_bytes = &data[pos + 32..pos + 36];
            let size = i32::from_le_bytes(size_bytes.try_into().unwrap());
            if size < 0 || pos + 36 + size as usize > data.len() {
                return Err(Error::Format("invalid block size".into()));
            }
            let block = &data[pos + 36..pos + 36 + size as usize];
            let bk = hmac_block_key(&hmac_base, index);
            if !ct_eq(&hmac_sha256(&bk, &[&index.to_le_bytes(), size_bytes, block]), mac) {
                return Err(Error::HmacMismatch);
            }
            pos += 36 + size as usize;
            index += 1;
            if size == 0 {
                break;
            }
            payload.extend_from_slice(block);
        }
        let decrypted = Zeroizing::new(cipher.decrypt(&enc_key, &iv, &payload)?);
        let plain = if compressed { Zeroizing::new(decompress(&decrypted)?) } else { decrypted };
        // inner header
        let mut p = 0usize;
        let mut stream_id = 0u32;
        let mut stream_key = Zeroizing::new(vec![]);
        loop {
            if p + 5 > plain.len() {
                return Err(Error::Format("truncated inner header".into()));
            }
            let id = plain[p];
            let sz = u32::from_le_bytes(plain[p + 1..p + 5].try_into().unwrap()) as usize;
            p += 5;
            if p + sz > plain.len() {
                return Err(Error::Format("truncated inner header".into()));
            }
            let d = &plain[p..p + sz];
            p += sz;
            match id {
                IH_END => break,
                IH_STREAM_ID => stream_id = u32le(d)?,
                IH_STREAM_KEY => stream_key = Zeroizing::new(d.to_vec()),
                // First byte is the "protected" flag; the rest is the attachment.
                IH_BINARY if !d.is_empty() => header_binaries.push(d[1..].to_vec()),
                _ => {}
            }
        }
        inner_stream = InnerStream::new(stream_id, &stream_key)?;
        xml_bytes = Zeroizing::new(plain[p..].to_vec());
    } else {
        let decrypted = Zeroizing::new(cipher.decrypt(&enc_key, &iv, &data[hlen..])?);
        let ssb = header.need(H_STREAM_START, "stream start bytes")?;
        if decrypted.len() < ssb.len() || !ct_eq(&decrypted[..ssb.len()], ssb) {
            return Err(Error::InvalidKey);
        }
        // Hashed block stream
        let mut pos = ssb.len();
        let mut payload = Zeroizing::new(Vec::with_capacity(decrypted.len()));
        loop {
            if pos + 40 > decrypted.len() {
                return Err(Error::Format("truncated hashed block stream".into()));
            }
            let hash = &decrypted[pos + 4..pos + 36];
            let size = u32::from_le_bytes(decrypted[pos + 36..pos + 40].try_into().unwrap()) as usize;
            pos += 40;
            if size == 0 {
                break;
            }
            if pos + size > decrypted.len() {
                return Err(Error::Format("truncated block".into()));
            }
            let block = &decrypted[pos..pos + size];
            if !ct_eq(&sha256(block), hash) {
                return Err(Error::Format("block hash mismatch".into()));
            }
            payload.extend_from_slice(block);
            pos += size;
        }
        xml_bytes = if compressed { Zeroizing::new(decompress(&payload)?) } else { payload };
        let sid = u32le(header.need(H_INNER_STREAM_ID, "inner stream id")?)?;
        let skey = header.need(H_PROTECTED_STREAM_KEY, "protected stream key")?;
        inner_stream = InnerStream::new(sid, skey)?;
    }

    let doc = dom::parse(&xml_bytes, Some(&mut inner_stream))?;
    let parsed = xml::read_document(&doc, &header_binaries)?;
    if !v4 {
        if let Some(hh) = &parsed.header_hash {
            if !ct_eq(hh, &sha256(header_bytes)) {
                return Err(Error::Format("header hash mismatch (file tampered?)".into()));
            }
        }
    }

    let settings = DbSettings {
        version,
        cipher,
        kdf,
        compression: compressed,
        public_custom_data: header.get(H_PUBLIC_CUSTOM_DATA).map(|d| d.to_vec()),
    };
    Ok(Database {
        meta: parsed.meta,
        root: parsed.root,
        deleted_objects: parsed.deleted,
        settings,
        key: key.clone(),
        kdf_cache: Some(new_cache),
    })
}

fn push_field(out: &mut Vec<u8>, v4: bool, id: u8, data: &[u8]) {
    out.push(id);
    if v4 {
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    } else {
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    }
    out.extend_from_slice(data);
}

/// Serialize and encrypt a database. The master seed, IV and inner stream key are fresh on
/// every save; the KDF salt is re-randomized only when the credentials or KDF settings change
/// (otherwise the cached derived key is reused, like KeePassXC).
pub fn save(db: &mut Database) -> Result<Vec<u8>> {
    if db.key.is_empty() {
        return Err(Error::Other("The database has no credentials set".into()));
    }
    let v4 = !matches!(db.settings.kdf, Kdf::Aes { kdbx4: false, .. }) || db.settings.cipher == Cipher::ChaCha20;
    if v4 {
        if let Kdf::Aes { kdbx4, .. } = &mut db.settings.kdf {
            *kdbx4 = true;
        }
    }
    let kdbx41 = v4 && xml::needs_kdbx41(&db.meta, &db.root);
    let version = if !v4 {
        KdbxVersion::V3_1
    } else if kdbx41 {
        KdbxVersion::V4_1
    } else {
        KdbxVersion::V4_0
    };
    db.settings.version = version;
    db.meta.generator = "KeePassXC".into();

    let cipher = db.settings.cipher;
    let master_seed = random_bytes(32);
    let iv = random_bytes(cipher.iv_len());
    let raw = db.key.raw();
    let transformed = match KdfCache::lookup(db.kdf_cache.as_ref(), &raw, &db.settings.kdf) {
        Some(t) => t,
        None => {
            // Credentials or KDF settings changed: fresh salt, derive once, cache.
            db.settings.kdf.randomize_seed();
            let t = db.settings.kdf.transform(&raw)?;
            db.kdf_cache = Some(KdfCache { raw: raw.clone(), kdf: db.settings.kdf.clone(), transformed: t.clone() });
            t
        }
    };
    let mut enc_key = Zeroizing::new([0u8; 32]);
    {
        let mut h = Sha256::new();
        h.update(&master_seed);
        h.update(&transformed[..]);
        enc_key.copy_from_slice(&h.finalize());
    }

    let mut out = Vec::new();
    out.extend_from_slice(&SIG1.to_le_bytes());
    out.extend_from_slice(&SIG2_KDBX.to_le_bytes());
    out.extend_from_slice(&(((version.major as u32) << 16) | version.minor as u32).to_le_bytes());
    push_field(&mut out, v4, H_CIPHER, cipher.uuid().as_bytes());
    push_field(&mut out, v4, H_COMPRESSION, &(db.settings.compression as u32).to_le_bytes());
    push_field(&mut out, v4, H_MASTER_SEED, &master_seed);

    if v4 {
        push_field(&mut out, v4, H_IV, &iv);
        push_field(&mut out, v4, H_KDF_PARAMS, &kdf_to_varmap(&db.settings.kdf).serialize());
        if let Some(pcd) = &db.settings.public_custom_data {
            push_field(&mut out, v4, H_PUBLIC_CUSTOM_DATA, pcd);
        }
        push_field(&mut out, v4, H_END, b"\r\n\r\n");
        let header_bytes = out.clone();

        let hmac_base: Zeroizing<[u8; 64]> = {
            let mut h = Sha512::new();
            h.update(&master_seed);
            h.update(&transformed[..]);
            h.update([1u8]);
            Zeroizing::new(h.finalize().into())
        };
        out.extend_from_slice(&sha256(&header_bytes));
        out.extend_from_slice(&hmac_sha256(&hmac_block_key(&hmac_base, u64::MAX), &[&header_bytes]));

        // Inner header + XML
        let stream_key = Zeroizing::new(random_bytes(64));
        let mut stream = InnerStream::new(INNER_STREAM_CHACHA20, &stream_key)?;
        let mut pool = BinaryPool::default();
        let ctx = XmlContext { v4: true, kdbx41 };
        let doc = xml::write_document(&db.meta, &db.root, &db.deleted_objects, &ctx, &mut pool, None);
        let xml_bytes = Zeroizing::new(dom::serialize(&doc, Some(&mut stream))?);

        let mut plain = Zeroizing::new(Vec::with_capacity(xml_bytes.len() + 1024));
        let ih = |id: u8, d: &[u8], plain: &mut Vec<u8>| {
            plain.push(id);
            plain.extend_from_slice(&(d.len() as u32).to_le_bytes());
            plain.extend_from_slice(d);
        };
        ih(IH_STREAM_ID, &INNER_STREAM_CHACHA20.to_le_bytes(), &mut plain);
        ih(IH_STREAM_KEY, &stream_key, &mut plain);
        for data in &pool.items {
            // Flag 0x01 = "protected", which is what KeePassXC writes for every attachment.
            let mut d = Vec::with_capacity(data.len() + 1);
            d.push(1);
            d.extend_from_slice(data);
            ih(IH_BINARY, &d, &mut plain);
        }
        ih(IH_END, &[], &mut plain);
        plain.extend_from_slice(&xml_bytes);

        let payload = if db.settings.compression { compress(&plain)? } else { plain.to_vec() };
        let encrypted = cipher.encrypt(&enc_key, &iv, &payload)?;

        const BLOCK: usize = 1024 * 1024;
        let mut chunks: Vec<&[u8]> = encrypted.chunks(BLOCK).collect();
        chunks.push(&[]);
        for (index, chunk) in chunks.into_iter().enumerate() {
            let index = index as u64;
            let size = (chunk.len() as i32).to_le_bytes();
            let mac = hmac_sha256(&hmac_block_key(&hmac_base, index), &[&index.to_le_bytes(), &size, chunk]);
            out.extend_from_slice(&mac);
            out.extend_from_slice(&size);
            out.extend_from_slice(chunk);
        }
    } else {
        let (rounds, seed) = match &db.settings.kdf {
            Kdf::Aes { rounds, seed, .. } => (*rounds, seed.clone()),
            _ => unreachable!(),
        };
        let stream_key = Zeroizing::new(random_bytes(32));
        let ssb = random_bytes(32);
        push_field(&mut out, v4, H_TRANSFORM_SEED, &seed);
        push_field(&mut out, v4, H_TRANSFORM_ROUNDS, &rounds.to_le_bytes());
        push_field(&mut out, v4, H_IV, &iv);
        push_field(&mut out, v4, H_PROTECTED_STREAM_KEY, &stream_key);
        push_field(&mut out, v4, H_STREAM_START, &ssb);
        push_field(&mut out, v4, H_INNER_STREAM_ID, &INNER_STREAM_SALSA20.to_le_bytes());
        push_field(&mut out, v4, H_END, b"\r\n\r\n");
        let header_hash = sha256(&out);

        let mut stream = InnerStream::new(INNER_STREAM_SALSA20, &stream_key)?;
        let mut pool = BinaryPool::default();
        let ctx = XmlContext { v4: false, kdbx41: false };
        let doc = xml::write_document(&db.meta, &db.root, &db.deleted_objects, &ctx, &mut pool, Some(&header_hash));
        let xml_bytes = Zeroizing::new(dom::serialize(&doc, Some(&mut stream))?);
        let body = if db.settings.compression { compress(&xml_bytes)? } else { xml_bytes.to_vec() };

        let mut plain = Zeroizing::new(Vec::with_capacity(body.len() + 1024));
        plain.extend_from_slice(&ssb);
        const BLOCK: usize = 1024 * 1024;
        let mut index: u32 = 0;
        for chunk in body.chunks(BLOCK) {
            plain.extend_from_slice(&index.to_le_bytes());
            plain.extend_from_slice(&sha256(chunk));
            plain.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            plain.extend_from_slice(chunk);
            index += 1;
        }
        plain.extend_from_slice(&index.to_le_bytes());
        plain.extend_from_slice(&[0u8; 32]);
        plain.extend_from_slice(&0u32.to_le_bytes());
        let encrypted = cipher.encrypt(&enc_key, &iv, &plain)?;
        out.extend_from_slice(&encrypted);
    }
    Ok(out)
}

/// Save atomically: write to a temp file in the same directory, fsync, then rename.
/// Optionally keeps a backup copy of the previous file (`<name>.old.kdbx`, like KeePassXC).
pub fn save_to_file(db: &mut Database, path: &std::path::Path, backup: bool) -> Result<()> {
    let data = save(db)?;
    // Verify we can read back what we wrote before touching the real file.
    let check = open_cached(&data, &db.key, db.kdf_cache.as_ref());
    if let Err(e) = check {
        return Err(Error::Other(format!("Internal error: written database failed verification: {e}")));
    }
    if backup && path.exists() {
        let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let _ = std::fs::copy(path, path.with_file_name(format!("{stem}.old.kdbx")));
    }
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
    let fname = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "db".into());
    let tmp = dir.join(format!(".{fname}.{}.tmp", std::process::id()));
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            // Keep the existing file's permissions; new databases are private (0600).
            opts.mode(std::fs::metadata(path).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o600));
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(&data)?;
        f.sync_all()?;
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

pub fn open_file(path: &std::path::Path, key: &CompositeKey) -> Result<Database> {
    let data = Zeroizing::new(std::fs::read(path)?);
    open(&data, key)
}

/// Import a plain KeePass XML export (as produced by KeePassXC "Export to XML").
pub fn import_xml(xml_data: &[u8]) -> Result<Database> {
    let doc = dom::parse(xml_data, None)?;
    let parsed = xml::read_document(&doc, &[])?;
    let mut db = Database::new("");
    db.meta = parsed.meta;
    db.root = parsed.root;
    db.deleted_objects = parsed.deleted;
    Ok(db)
}

/// Export the database as unencrypted KeePass XML. Uses the KDBX 3 flavour (readable dates,
/// attachments inline in Meta/Binaries), like KeePass 2.x XML exports.
pub fn export_xml(db: &Database) -> Result<Vec<u8>> {
    let mut pool = BinaryPool::default();
    let ctx = XmlContext { v4: false, kdbx41: false };
    let doc = xml::write_document(&db.meta, &db.root, &db.deleted_objects, &ctx, &mut pool, None);
    dom::serialize(&doc, None)
}
