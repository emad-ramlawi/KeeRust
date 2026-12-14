//! KeeRust: an offline password manager written in pure Rust, compatible with KeePassXC/KeePass (KDBX).
//!
//! This crate never opens network connections. There is no telemetry, no update
//! check, no favicon download and no online breach lookup.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod config;
pub mod core;
pub mod crypto;
pub mod error;
pub mod format;
pub mod fsutil;
pub mod hardening;
pub mod install;

/// Version of KeeRust (follows the KeePassXC release it mirrors).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
