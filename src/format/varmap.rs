//! KDBX 4 VariantDictionary (used for KDF parameters and public custom data).

use crate::error::{Error, Result};

#[derive(Clone, Debug, PartialEq)]
/// A typed VariantDictionary value.
pub enum VarValue {
    /// Type 0x04: unsigned 32-bit integer.
    U32(u32),
    /// Type 0x05: unsigned 64-bit integer.
    U64(u64),
    /// Type 0x08: boolean.
    Bool(bool),
    /// Type 0x0C: signed 32-bit integer.
    I32(i32),
    /// Type 0x0D: signed 64-bit integer.
    I64(i64),
    /// Type 0x18: UTF-8 string.
    Str(String),
    /// Type 0x42: byte array.
    Bytes(Vec<u8>),
}

#[derive(Clone, Debug, Default)]
/// A KDBX 4 VariantDictionary: an ordered list of named, typed values.
pub struct VarMap {
    /// Entries in file order.
    pub items: Vec<(String, VarValue)>,
}

const VERSION: u16 = 0x0100;

impl VarMap {
    /// The value named `k`.
    pub fn get(&self, k: &str) -> Option<&VarValue> {
        self.items.iter().find(|(key, _)| key == k).map(|(_, v)| v)
    }
    /// The byte-array value named `k`.
    pub fn get_bytes(&self, k: &str) -> Option<&[u8]> {
        match self.get(k)? {
            VarValue::Bytes(b) => Some(b),
            _ => None,
        }
    }
    /// The value named `k` as `u64` (accepts any unsigned integer type).
    pub fn get_u64(&self, k: &str) -> Option<u64> {
        match self.get(k)? {
            VarValue::U64(v) => Some(*v),
            VarValue::U32(v) => Some(*v as u64),
            _ => None,
        }
    }
    /// The value named `k` as `u32`, if it is a `U32`, or a `U64` that fits.
    pub fn get_u32(&self, k: &str) -> Option<u32> {
        match self.get(k)? {
            VarValue::U32(v) => Some(*v),
            VarValue::U64(v) => u32::try_from(*v).ok(),
            _ => None,
        }
    }
    /// Set the value named `k`, replacing an existing one in place.
    pub fn set(&mut self, k: &str, v: VarValue) {
        if let Some(i) = self.items.iter().position(|(key, _)| key == k) {
            self.items[i].1 = v;
        } else {
            self.items.push((k.to_string(), v));
        }
    }

    /// Parse the binary format (version 1.x). Truncated or malformed input is an error.
    pub fn parse(d: &[u8]) -> Result<VarMap> {
        let err = || Error::Format("invalid variant dictionary".into());
        if d.len() < 2 {
            return Err(err());
        }
        let ver = u16::from_le_bytes([d[0], d[1]]);
        if ver & 0xff00 != VERSION & 0xff00 {
            return Err(Error::Format("unsupported variant dictionary version".into()));
        }
        let mut p = 2;
        let mut m = VarMap::default();
        loop {
            if p >= d.len() {
                return Err(err());
            }
            let t = d[p];
            p += 1;
            if t == 0 {
                break;
            }
            let rd_i32 = |p: &mut usize| -> Result<usize> {
                if *p + 4 > d.len() {
                    return Err(err());
                }
                let v = i32::from_le_bytes(d[*p..*p + 4].try_into().unwrap());
                *p += 4;
                if v < 0 {
                    return Err(err());
                }
                Ok(v as usize)
            };
            let kl = rd_i32(&mut p)?;
            if p + kl > d.len() {
                return Err(err());
            }
            let key = String::from_utf8_lossy(&d[p..p + kl]).into_owned();
            p += kl;
            let vl = rd_i32(&mut p)?;
            if p + vl > d.len() {
                return Err(err());
            }
            let v = &d[p..p + vl];
            p += vl;
            let val = match t {
                0x04 => VarValue::U32(u32::from_le_bytes(v.try_into().map_err(|_| err())?)),
                0x05 => VarValue::U64(u64::from_le_bytes(v.try_into().map_err(|_| err())?)),
                0x08 => VarValue::Bool(v.first().copied().unwrap_or(0) != 0),
                0x0C => VarValue::I32(i32::from_le_bytes(v.try_into().map_err(|_| err())?)),
                0x0D => VarValue::I64(i64::from_le_bytes(v.try_into().map_err(|_| err())?)),
                0x18 => VarValue::Str(String::from_utf8_lossy(v).into_owned()),
                0x42 => VarValue::Bytes(v.to_vec()),
                _ => continue,
            };
            m.items.push((key, val));
        }
        Ok(m)
    }

    /// Serialize to the binary format (version 1.0).
    pub fn serialize(&self) -> Vec<u8> {
        let mut o = VERSION.to_le_bytes().to_vec();
        for (k, v) in &self.items {
            let (t, data): (u8, Vec<u8>) = match v {
                VarValue::U32(x) => (0x04, x.to_le_bytes().to_vec()),
                VarValue::U64(x) => (0x05, x.to_le_bytes().to_vec()),
                VarValue::Bool(x) => (0x08, vec![*x as u8]),
                VarValue::I32(x) => (0x0C, x.to_le_bytes().to_vec()),
                VarValue::I64(x) => (0x0D, x.to_le_bytes().to_vec()),
                VarValue::Str(x) => (0x18, x.as_bytes().to_vec()),
                VarValue::Bytes(x) => (0x42, x.clone()),
            };
            o.push(t);
            o.extend_from_slice(&(k.len() as i32).to_le_bytes());
            o.extend_from_slice(k.as_bytes());
            o.extend_from_slice(&(data.len() as i32).to_le_bytes());
            o.extend_from_slice(&data);
        }
        o.push(0);
        o
    }
}
