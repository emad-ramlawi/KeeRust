//! Cryptographic primitives used by the KDBX format.
//!
//! Everything here is pure Rust (RustCrypto). No network, no system crypto libraries.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncrypt, BlockEncryptMut, KeyInit, KeyIvInit, StreamCipher};
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};
use std::time::Instant;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// KDBX cipher UUID: AES-128-CBC (read only).
pub const CIPHER_AES128: Uuid = Uuid::from_u128(0x61ab05a1_9464_41c3_8d74_3a563df8dd35);
/// KDBX cipher UUID: AES-256-CBC.
pub const CIPHER_AES256: Uuid = Uuid::from_u128(0x31c1f2e6_bf71_4350_be58_05216afc5aff);
/// KDBX cipher UUID: Twofish-256-CBC.
pub const CIPHER_TWOFISH: Uuid = Uuid::from_u128(0xad68f29f_576f_4bb9_a36a_d47af965346c);
/// KDBX cipher UUID: ChaCha20 (KDBX 4).
pub const CIPHER_CHACHA20: Uuid = Uuid::from_u128(0xd6038a2b_8b6f_4cb5_a524_339a31dbb59a);

/// KDBX KDF UUID: AES-KDF as written in KDBX 3.1 headers.
pub const KDF_AES_KDBX3: Uuid = Uuid::from_u128(0xc9d9f39a_628a_4460_bf74_0d08c18a4fea);
/// KDBX KDF UUID: AES-KDF as written in KDBX 4 headers.
pub const KDF_AES_KDBX4: Uuid = Uuid::from_u128(0x7c02bb82_79a7_4ac0_927d_114a00648238);
/// KDBX KDF UUID: Argon2d.
pub const KDF_ARGON2D: Uuid = Uuid::from_u128(0xef636ddf_8c29_444b_91f7_a9a403e30a0c);
/// KDBX KDF UUID: Argon2id.
pub const KDF_ARGON2ID: Uuid = Uuid::from_u128(0x9e298b19_56db_4773_b23d_fc3ec6f0a1e6);

/// Outer (payload) cipher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cipher {
    /// AES with a 256-bit key, CBC mode, PKCS#7 padding (the KeePass default).
    Aes256,
    /// AES with a 128-bit key (only read, never offered).
    Aes128,
    /// Twofish with a 256-bit key, CBC mode, PKCS#7 padding.
    Twofish,
    /// ChaCha20 stream cipher (KDBX 4 only).
    ChaCha20,
}

impl Cipher {
    /// Cipher for a KDBX cipher UUID.
    pub fn from_uuid(u: &Uuid) -> Result<Cipher> {
        match *u {
            CIPHER_AES256 => Ok(Cipher::Aes256),
            CIPHER_AES128 => Ok(Cipher::Aes128),
            CIPHER_TWOFISH => Ok(Cipher::Twofish),
            CIPHER_CHACHA20 => Ok(Cipher::ChaCha20),
            _ => Err(Error::Format(format!("Unsupported cipher {u}"))),
        }
    }
    /// KDBX UUID of this cipher.
    pub fn uuid(self) -> Uuid {
        match self {
            Cipher::Aes256 => CIPHER_AES256,
            Cipher::Aes128 => CIPHER_AES128,
            Cipher::Twofish => CIPHER_TWOFISH,
            Cipher::ChaCha20 => CIPHER_CHACHA20,
        }
    }
    /// IV/nonce length in bytes (12 for ChaCha20, 16 for the block ciphers).
    pub fn iv_len(self) -> usize {
        match self {
            Cipher::ChaCha20 => 12,
            _ => 16,
        }
    }
    /// Human-readable name, as shown by KeePassXC.
    pub fn name(self) -> &'static str {
        match self {
            Cipher::Aes256 => "AES 256-bit",
            Cipher::Aes128 => "AES 128-bit",
            Cipher::Twofish => "Twofish 256-bit",
            Cipher::ChaCha20 => "ChaCha20 256-bit",
        }
    }
    /// Ciphers offered when creating/editing a database (same as KeePassXC).
    pub const SELECTABLE: [Cipher; 3] = [Cipher::Aes256, Cipher::Twofish, Cipher::ChaCha20];

    /// Encrypt `data` (block ciphers add PKCS#7 padding).
    pub fn encrypt(self, key: &[u8; 32], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        Ok(match self {
            Cipher::Aes256 => cbc::Encryptor::<aes::Aes256>::new_from_slices(key, iv)
                .map_err(|_| Error::Crypto("bad iv".into()))?
                .encrypt_padded_vec_mut::<Pkcs7>(data),
            Cipher::Aes128 => cbc::Encryptor::<aes::Aes128>::new_from_slices(&key[..16], iv)
                .map_err(|_| Error::Crypto("bad iv".into()))?
                .encrypt_padded_vec_mut::<Pkcs7>(data),
            Cipher::Twofish => cbc::Encryptor::<twofish::Twofish>::new_from_slices(key, iv)
                .map_err(|_| Error::Crypto("bad iv".into()))?
                .encrypt_padded_vec_mut::<Pkcs7>(data),
            Cipher::ChaCha20 => {
                let mut out = data.to_vec();
                chacha20::ChaCha20::new_from_slices(key, iv).map_err(|_| Error::Crypto("bad iv".into()))?.apply_keystream(&mut out);
                out
            }
        })
    }

    /// Decrypt `data`. Bad padding is reported as [`Error::InvalidKey`], since it means a wrong key.
    pub fn decrypt(self, key: &[u8; 32], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        let bad = || Error::InvalidKey;
        Ok(match self {
            Cipher::Aes256 => cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv)
                .map_err(|_| Error::Crypto("bad iv".into()))?
                .decrypt_padded_vec_mut::<Pkcs7>(data)
                .map_err(|_| bad())?,
            Cipher::Aes128 => cbc::Decryptor::<aes::Aes128>::new_from_slices(&key[..16], iv)
                .map_err(|_| Error::Crypto("bad iv".into()))?
                .decrypt_padded_vec_mut::<Pkcs7>(data)
                .map_err(|_| bad())?,
            Cipher::Twofish => cbc::Decryptor::<twofish::Twofish>::new_from_slices(key, iv)
                .map_err(|_| Error::Crypto("bad iv".into()))?
                .decrypt_padded_vec_mut::<Pkcs7>(data)
                .map_err(|_| bad())?,
            Cipher::ChaCha20 => {
                let mut out = data.to_vec();
                chacha20::ChaCha20::new_from_slices(key, iv).map_err(|_| Error::Crypto("bad iv".into()))?.apply_keystream(&mut out);
                out
            }
        })
    }
}

/// Key derivation function and its parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kdf {
    /// AES-KDF: the key is encrypted `rounds` times with AES-256 (KeePass's original KDF).
    Aes {
        /// Number of AES rounds.
        rounds: u64,
        /// Random 32-byte AES key used as the seed.
        seed: Vec<u8>,
        /// Which UUID to write: the KDBX 4 one or the KDBX 3.1 one (same algorithm).
        kdbx4: bool,
    },
    /// Argon2 (KDBX 4).
    Argon2 {
        /// `true` for Argon2id, `false` for Argon2d.
        id: bool,
        /// Random salt (32 bytes).
        salt: Vec<u8>,
        /// Memory in bytes.
        memory: u64,
        /// Number of passes over memory.
        iterations: u64,
        /// Number of lanes (threads).
        parallelism: u32,
        /// Argon2 version: `0x13` (1.3) or `0x10` (1.0).
        version: u32,
    },
}

impl Kdf {
    /// Argon2id with KeePassXC's defaults (64 MiB, 10 iterations, one lane per CPU up to 16) and a fresh salt.
    pub fn default_argon2id() -> Kdf {
        Kdf::Argon2 {
            id: true,
            salt: random_bytes(32),
            memory: 64 * 1024 * 1024,
            iterations: 10,
            parallelism: std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(2).min(16),
            version: 0x13,
        }
    }
    /// AES-KDF with 2 million rounds and a fresh seed.
    pub fn default_aes(kdbx4: bool) -> Kdf {
        Kdf::Aes { rounds: 2_000_000, seed: random_bytes(32), kdbx4 }
    }
    /// Human-readable name, as shown by KeePassXC.
    pub fn name(&self) -> &'static str {
        match self {
            Kdf::Aes { kdbx4: true, .. } => "AES-KDF (KDBX 4)",
            Kdf::Aes { kdbx4: false, .. } => "AES-KDF (KDBX 3)",
            Kdf::Argon2 { id: true, .. } => "Argon2id (KDBX 4 – recommended)",
            Kdf::Argon2 { id: false, .. } => "Argon2d (KDBX 4)",
        }
    }
    /// KDBX UUID of this KDF.
    pub fn uuid(&self) -> Uuid {
        match self {
            Kdf::Aes { kdbx4: true, .. } => KDF_AES_KDBX4,
            Kdf::Aes { kdbx4: false, .. } => KDF_AES_KDBX3,
            Kdf::Argon2 { id: true, .. } => KDF_ARGON2ID,
            Kdf::Argon2 { id: false, .. } => KDF_ARGON2D,
        }
    }
    /// Set the cost: AES-KDF rounds or Argon2 iterations (at least 1).
    pub fn set_rounds(&mut self, r: u64) {
        match self {
            Kdf::Aes { rounds, .. } => *rounds = r.max(1),
            Kdf::Argon2 { iterations, .. } => *iterations = r.max(1),
        }
    }
    /// Re-randomize the salt/seed (done whenever the credentials or KDF settings change).
    pub fn randomize_seed(&mut self) {
        match self {
            Kdf::Aes { seed, .. } => *seed = random_bytes(32),
            Kdf::Argon2 { salt, .. } => *salt = random_bytes(32),
        }
    }

    /// Derive the 32-byte transformed key from the composite key. This is the slow, brute-force
    /// resistant step. Invalid parameters return an error instead of panicking or aborting.
    pub fn transform(&self, raw_key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        match self {
            Kdf::Aes { rounds, seed, .. } => {
                if seed.len() != 32 {
                    return Err(Error::Format("Invalid AES-KDF seed".into()));
                }
                let cipher = aes::Aes256::new_from_slice(seed).map_err(|e| Error::Crypto(e.to_string()))?;
                let mut blocks = [aes::Block::clone_from_slice(&raw_key[..16]), aes::Block::clone_from_slice(&raw_key[16..])];
                for _ in 0..*rounds {
                    cipher.encrypt_blocks(&mut blocks);
                }
                let mut buf = Zeroizing::new([0u8; 32]);
                buf[..16].copy_from_slice(&blocks[0]);
                buf[16..].copy_from_slice(&blocks[1]);
                let mut out = Zeroizing::new([0u8; 32]);
                out.copy_from_slice(&Sha256::digest(&buf[..]));
                Ok(out)
            }
            Kdf::Argon2 { id, salt, memory, iterations, parallelism, version } => {
                let alg = if *id { argon2::Algorithm::Argon2id } else { argon2::Algorithm::Argon2d };
                let ver = if *version == 0x10 { argon2::Version::V0x10 } else { argon2::Version::V0x13 };
                // Same limits as KeePassXC; values out of range are rejected instead of truncated.
                let kib = memory / 1024;
                let invalid = || Error::Crypto("Invalid Argon2 parameters".into());
                if !(8..1u64 << 32).contains(&kib) {
                    return Err(invalid());
                }
                let iterations = u32::try_from(*iterations).map_err(|_| invalid())?;
                let params = argon2::Params::new(kib as u32, iterations, *parallelism, Some(32))
                    .map_err(|e| Error::Crypto(format!("Invalid Argon2 parameters: {e}")))?;
                // Allocate the working memory ourselves: an absurd size from a (possibly hostile) file
                // header becomes an error instead of aborting the process, and the blocks, which are
                // derived from the master key, are wiped afterwards (argon2 0.5 doesn't do that).
                let blocks = params.block_count();
                let mut mem = Vec::new();
                mem.try_reserve_exact(blocks)
                    .map_err(|_| Error::Crypto(format!("Not enough memory for the Argon2 key derivation ({} MiB)", kib / 1024)))?;
                mem.resize(blocks, argon2::Block::default());
                let a = argon2::Argon2::new(alg, ver, params);
                let mut out = Zeroizing::new([0u8; 32]);
                let res = a.hash_password_into_with_memory(raw_key, salt, &mut out[..], &mut mem[..]);
                mem.iter_mut().for_each(zeroize::Zeroize::zeroize);
                res.map_err(|e| Error::Crypto(format!("Argon2 failed: {e}")))?;
                Ok(out)
            }
        }
    }

    /// Find the number of rounds/iterations so that one transform takes about `target_ms`.
    pub fn benchmark(&self, target_ms: u64) -> u64 {
        let mut probe = self.clone();
        let test_rounds: u64 = match self {
            Kdf::Aes { .. } => 200_000,
            Kdf::Argon2 { .. } => 1,
        };
        probe.set_rounds(test_rounds);
        let key = [0u8; 32];
        let start = Instant::now();
        let _ = probe.transform(&key);
        let elapsed = start.elapsed().as_secs_f64().max(0.0005);
        let rounds = (test_rounds as f64 * (target_ms as f64 / 1000.0) / elapsed) as u64;
        rounds.max(1)
    }
}

/// `n` random bytes from the operating system's CSPRNG.
pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut v);
    v
}

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// SHA-512 of `data`.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    Sha512::digest(data).into()
}

/// Inner random stream used to obfuscate protected values inside the XML.
pub enum InnerStream {
    /// Salsa20 (KDBX 3.1).
    Salsa20(salsa20::Salsa20),
    /// ChaCha20 (KDBX 4).
    ChaCha20(chacha20::ChaCha20),
}

/// KDBX inner stream ID: Salsa20.
pub const INNER_STREAM_SALSA20: u32 = 2;
/// KDBX inner stream ID: ChaCha20.
pub const INNER_STREAM_CHACHA20: u32 = 3;

impl InnerStream {
    /// Create the stream from its KDBX ID and key (the key is hashed as the format requires).
    pub fn new(id: u32, key: &[u8]) -> Result<InnerStream> {
        match id {
            INNER_STREAM_SALSA20 => {
                let k = sha256(key);
                let iv = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];
                Ok(InnerStream::Salsa20(salsa20::Salsa20::new(&k.into(), &iv.into())))
            }
            INNER_STREAM_CHACHA20 => {
                let h = sha512(key);
                Ok(InnerStream::ChaCha20(
                    chacha20::ChaCha20::new_from_slices(&h[..32], &h[32..44]).map_err(|e| Error::Crypto(e.to_string()))?,
                ))
            }
            _ => Err(Error::Format(format!("Unsupported inner random stream {id}"))),
        }
    }
    /// XOR the next part of the key stream into `data` (encrypts and decrypts).
    pub fn apply(&mut self, data: &mut [u8]) {
        match self {
            InnerStream::Salsa20(c) => c.apply_keystream(data),
            InnerStream::ChaCha20(c) => c.apply_keystream(data),
        }
    }
}

/// HMAC-SHA-256, used for KDBX 4 block and header authentication.
pub type HmacSha256 = hmac::Hmac<Sha256>;

/// Constant-time comparison.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_ciphers() {
        let key = [7u8; 32];
        for c in [Cipher::Aes256, Cipher::Twofish, Cipher::ChaCha20] {
            let iv = random_bytes(c.iv_len());
            let ct = c.encrypt(&key, &iv, b"hello world, this is a test").unwrap();
            let pt = c.decrypt(&key, &iv, &ct).unwrap();
            assert_eq!(pt, b"hello world, this is a test");
        }
    }
}
