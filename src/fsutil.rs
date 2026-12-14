//! File writing helpers shared by the GUI and the CLI.
//!
//! Everything this application writes is sensitive (databases, key files, exports, attachments,
//! the list of recent databases), so files are created readable by the current user only.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Permissions for files that only the current user may read.
pub const PRIVATE: u32 = 0o600;

/// Write `data` to `path`, creating or replacing it with mode 0600.
pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(PRIVATE).open(path)?;
    // `mode` only applies to new files; tighten an existing file we are replacing as well.
    f.set_permissions(std::fs::Permissions::from_mode(PRIVATE))?;
    f.write_all(data)?;
    f.sync_all()
}

/// Atomically replace `path` with `data`: write a fresh temp file in the same directory, fsync it,
/// then rename it over the target, so a crash never leaves a half-written file behind.
///
/// The temp file has a random name and is created with `O_EXCL`, so a file or symlink planted in a
/// shared directory is never followed or overwritten.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into());
    let tmp = dir.join(format!(".{name}.{}.tmp", hex::encode(crate::crypto::random_bytes(8))));
    let res = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}
