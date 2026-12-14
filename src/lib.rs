//! keepassxc-rs: a KeePassXC-compatible password manager written in pure Rust.
//!
//! This crate never opens network connections. There is no telemetry, no update
//! check, no favicon download and no online breach lookup.

#![forbid(unsafe_code)]

pub mod config;
pub mod core;
pub mod crypto;
pub mod error;
pub mod format;
pub mod fsutil;
pub mod hardening;
pub mod install;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
