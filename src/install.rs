//! `--install` / `--uninstall`: install the binaries, desktop entry, icons and
//! the KDBX MIME type for the current user (or system-wide with `--system`).

use std::path::{Path, PathBuf};

use crate::config::home_dir;

pub const APP_ID: &str = "keepassxc-rs";
const ICON_APP: &[u8] = include_bytes!("../assets/icons/apps/keepassxc.svg");
const ICON_MIME: &[u8] = include_bytes!("../assets/icons/apps/application-x-keepassxc.svg");

struct Layout {
    bin: PathBuf,
    apps: PathBuf,
    icons: PathBuf,
    mime_pkg: PathBuf,
    mime_root: PathBuf,
}

fn layout(system: bool) -> Layout {
    let share = if system {
        PathBuf::from("/usr/local/share")
    } else {
        std::env::var_os("XDG_DATA_HOME").filter(|s| !s.is_empty()).map(PathBuf::from).unwrap_or_else(|| home_dir().join(".local/share"))
    };
    Layout {
        bin: if system { PathBuf::from("/usr/local/bin") } else { home_dir().join(".local/bin") },
        apps: share.join("applications"),
        icons: share.join("icons/hicolor/scalable"),
        mime_pkg: share.join("mime/packages"),
        mime_root: share.join("mime"),
    }
}

fn desktop_entry(exec: &Path) -> String {
    format!(
        "[Desktop Entry]\n\
Type=Application\n\
Name=KeePassXC (Rust)\n\
GenericName=Password Manager\n\
Comment=Community-driven port of the Windows application “KeePass Password Safe” – offline Rust edition\n\
Exec={} %f\n\
TryExec={}\n\
Icon={APP_ID}\n\
StartupWMClass={APP_ID}\n\
StartupNotify=true\n\
Terminal=false\n\
Categories=Utility;Security;\n\
Keywords=security;privacy;password-manager;yubikey;password;keepass;\n\
MimeType=application/x-keepass2;\n\
SingleMainWindow=true\n",
        exec.display(),
        exec.display()
    )
}

const MIME_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<mime-info xmlns='http://www.freedesktop.org/standards/shared-mime-info'>
  <mime-type type="application/x-keepass2">
    <comment>KeePass 2 Database</comment>
    <glob pattern="*.kdbx"/>
    <icon name="application-x-keepassxc-rs"/>
  </mime-type>
</mime-info>
"#;

fn write(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    std::fs::write(path, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

/// Run a local helper tool if present (no network involved). Failures are ignored.
fn run_quiet(cmd: &str, args: &[&str]) {
    let _ = std::process::Command::new(cmd).args(args).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
}

fn copy_binary(src: &Path, dst: &Path) -> std::io::Result<()> {
    if let Some(p) = dst.parent() {
        std::fs::create_dir_all(p)?;
    }
    if std::fs::canonicalize(src).ok() == std::fs::canonicalize(dst).ok() {
        return Ok(());
    }
    // Copy to a temp name then rename, so a running binary can be replaced.
    let tmp = dst.with_extension("new");
    std::fs::copy(src, &tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::rename(&tmp, dst)
}

pub fn install(system: bool) -> Result<(), String> {
    let l = layout(system);
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let gui_dst = l.bin.join("keepassxc-rs");
    let cli_dst = l.bin.join("keepassxc-rs-cli");
    let step = |what: &str, r: std::io::Result<()>| -> Result<(), String> {
        r.map_err(|e| format!("{what}: {e}"))?;
        println!("  ✓ {what}");
        Ok(())
    };
    println!("Installing KeePassXC (Rust) {}…", if system { "system-wide" } else { "for the current user" });
    step(&format!("binary → {}", gui_dst.display()), copy_binary(&exe, &gui_dst))?;
    let cli_src = exe.with_file_name("keepassxc-rs-cli");
    if cli_src.exists() {
        step(&format!("CLI → {}", cli_dst.display()), copy_binary(&cli_src, &cli_dst))?;
    } else {
        println!("  ! keepassxc-rs-cli not found next to {} – skipped", exe.display());
    }
    step("desktop entry", write(&l.apps.join(format!("{APP_ID}.desktop")), desktop_entry(&gui_dst).as_bytes(), 0o644))?;
    step("application icon", write(&l.icons.join(format!("apps/{APP_ID}.svg")), ICON_APP, 0o644))?;
    step("file type icon", write(&l.icons.join("mimetypes/application-x-keepassxc-rs.svg"), ICON_MIME, 0o644))?;
    step("KDBX MIME type", write(&l.mime_pkg.join(format!("{APP_ID}.xml")), MIME_XML.as_bytes(), 0o644))?;
    run_quiet("update-mime-database", &[&l.mime_root.to_string_lossy()]);
    run_quiet("update-desktop-database", &[&l.apps.to_string_lossy()]);
    if system {
        // Only refresh the system icon cache; a per-user cache would go stale after uninstall.
        run_quiet("gtk-update-icon-cache", &["-q", "-t", &l.icons.parent().unwrap().to_string_lossy()]);
    } else {
        let path = std::env::var("PATH").unwrap_or_default();
        if !path.split(':').any(|p| Path::new(p) == l.bin) {
            println!("\nNote: {} is not in your PATH.", l.bin.display());
        }
    }
    println!("\nDone. Launch \"KeePassXC (Rust)\" from your application menu or run `keepassxc-rs`.");
    println!("To make it the default app for .kdbx files run:\n  xdg-mime default {APP_ID}.desktop application/x-keepass2");
    Ok(())
}

pub fn uninstall(system: bool) -> Result<(), String> {
    let l = layout(system);
    let files = [
        l.bin.join("keepassxc-rs"),
        l.bin.join("keepassxc-rs-cli"),
        l.apps.join(format!("{APP_ID}.desktop")),
        l.icons.join(format!("apps/{APP_ID}.svg")),
        l.icons.join("mimetypes/application-x-keepassxc-rs.svg"),
        l.mime_pkg.join(format!("{APP_ID}.xml")),
    ];
    for f in &files {
        match std::fs::remove_file(f) {
            Ok(_) => println!("  ✓ removed {}", f.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", f.display())),
        }
    }
    run_quiet("update-mime-database", &[&l.mime_root.to_string_lossy()]);
    run_quiet("update-desktop-database", &[&l.apps.to_string_lossy()]);
    println!("Uninstalled. Your settings in {} and your databases were left untouched.", crate::config::config_dir().display());
    Ok(())
}
