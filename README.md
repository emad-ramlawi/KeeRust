# KeePassXC — pure Rust offline edition

A from-scratch Rust re-implementation of [KeePassXC](https://keepassxc.org) for Linux (x86-64).
It reads and writes the same database files as KeePassXC/KeePass and mirrors KeePassXC's
interface (layout, icons, colours, menus, shortcuts).

**This application never touches the network.** There is no telemetry, update check,
favicon download, Have-I-Been-Pwned lookup, browser-integration server or D-Bus service.
The only socket the process opens is the local Wayland/X11 display connection.

## Install

```sh
cargo build --release
./target/release/keepassxc-rs --install            # current user (~/.local)
sudo ./target/release/keepassxc-rs --install --system   # system-wide (/usr/local)
```

`--install` copies `keepassxc-rs` and `keepassxc-rs-cli`, adds a "KeePassXC (Rust)" menu entry,
icons and the `.kdbx` MIME type. It does **not** change your default `.kdbx` application; to do that:

```sh
xdg-mime default keepassxc-rs.desktop application/x-keepass2
```

Remove with `keepassxc-rs --uninstall` (add `--system` for a system-wide install).
Settings live in `~/.config/keepassxc-rs/keepassxc.toml`.

## Features

**File formats**
- KDBX 3.1, 4.0 and 4.1 read/write, verified both ways against `keepassxc-cli` 2.8
- Ciphers: AES-256, Twofish, ChaCha20. KDFs: Argon2id, Argon2d, AES-KDF
- Password, key file (XML v1/v2, binary, hex, hashed) or both; key file generation
- Import KeePass 1 (`.kdb`), KeePass XML, CSV (with column mapping)
- Export to KeePass XML, CSV and HTML

**Database**
- Groups, entries, custom attributes (protected or plain), attachments, tags, custom icons
- Entry history with size/count limits, recycle bin, expiry, colours, auto-type data
- Field references `{REF:…}` and placeholders
- TOTP (otpauth URIs, KeePassXC legacy, KeeOTP, KeePass native, Steam), with QR code display
- Merge databases (sync mode); automatic reload/merge when the file changes on disk

**User interface**
- Welcome screen with recent files, unlock screen, database tabs
- Group tree with drag & drop, Searches/Tags panel, sortable/configurable entry table, preview panel
- Full KeePassXC search syntax (`user:`, `url:`, `tag:`, `is:expired`, `is:weak`, `has:totp`, `-`, `+`, `*`, wildcards)
- Entry editor (Entry / Advanced / Icon / Auto-Type / Properties / History), group editor
- New-database wizard, Database Settings (General / Security / Encryption / Maintenance)
- Password generator (password + EFF passphrase), zxcvbn strength meter
- Reports: offline health check and statistics
- Application settings, light/dark/automatic theme (KeePassXC palettes), compact mode, zoom
- Clipboard auto-clear, marked as a secret so clipboard managers like Klipper don't keep it
- Lock on idle and on minimize; KeePassXC keyboard shortcuts
- Built-in file dialog, so no desktop portal or D-Bus is needed

**Command line:** `keepassxc-rs-cli` with `db-create`, `db-info`, `db-edit`, `ls`, `show`, `search`, `add`,
`edit`, `rm`, `mkdir`, `rmdir`, `mv`, `clip`, `generate`, `diceware`, `estimate`, `analyze`, `export`,
`import`, `merge`, `attachment-export`, `attachment-import` and `attachment-rm`.

**Safety:** saves are atomic (temp file → fsync → verify by re-reading → rename). Secrets are
zeroized when dropped. Exports are written with mode 0600.

## Not included

- **Removed on purpose because they need the network:** favicon download, HIBP online check, update check.
- **Removed on purpose because they open local IPC endpoints:** browser integration, Secret Service (D-Bus), SSH agent, KeeShare.
- **Not implemented:**
  - YubiKey / hardware keys (needs a USB/HID stack)
  - Passkeys
  - Auto-Type (KeePassXC can't do it on Wayland either; the settings are still kept in the database)
  - 1Password, Bitwarden and Proton Pass importers

## Development

```sh
cargo test            # unit + format round-trip + model tests
cargo clippy --all-targets
```

The upstream KeePassXC C++ sources live in `keepassxc/` and are used only as a reference
(icons and the word list in `assets/` come from there).

## License

GPL-3.0-or-later. Icons and the word list come from KeePassXC (see `LICENSE` and the upstream `COPYING`).
