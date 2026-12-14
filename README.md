# KeePassXC-RS: an offline password manager in pure Rust

A from-scratch Rust re-implementation of [KeePassXC](https://keepassxc.org) for Linux (x86-64).
It reads and writes the same `.kdbx` files as KeePassXC and KeePass, and follows KeePassXC's
interface: layout, icons, colours, menus and keyboard shortcuts.

> **Unofficial and unaudited.** This project is not affiliated with or endorsed by the KeePassXC
> Team. It has not had a security audit. Keep backups of your databases, and read
> [SECURITY.md](SECURITY.md) before trusting it with important secrets.

**It never uses the network.** There is no telemetry, update check, favicon download,
Have-I-Been-Pwned lookup, browser-integration server or D-Bus service. The only connection the
program makes is to your Wayland/X11 display.

## Contents

- [Install](#install)
- [Using it](#using-it)
- [Command line](#command-line)
- [Settings and files](#settings-and-files)
- [Features](#features)
- [Not included](#not-included)
- [Security](#security)
- [Development](#development)
- [License](#license)

## Install

Requirements: Linux on x86-64, a Rust toolchain (built and tested with stable Rust 1.100), and
OpenGL plus a Wayland or X11 session at runtime.

```sh
git clone <this repository> keepassxc-rs
cd keepassxc-rs
cargo build --release
./target/release/keepassxc-rs --install                  # for the current user (~/.local)
sudo ./target/release/keepassxc-rs --install --system    # or system-wide (/usr/local)
```

`--install` copies `keepassxc-rs` and `keepassxc-rs-cli` to `~/.local/bin` and adds a
"KeePassXC (Rust)" menu entry, the icons and the `.kdbx` file type. It doesn't change the
default application for `.kdbx` files. To make it the default:

```sh
xdg-mime default keepassxc-rs.desktop application/x-keepass2
```

**Update:** pull the new version, then run `cargo build --release` and `--install` again.
**Uninstall:** `keepassxc-rs --uninstall` (add `--system` for a system-wide install).
Uninstalling never touches your settings or databases.

## Using it

Run `keepassxc-rs` from the menu, or `keepassxc-rs file.kdbx` from a terminal.

- **Create or open** a database from the welcome screen or the *Database* menu. Each open
  database gets its own tab. Unlock with a password, a key file, or both.
- **Browse:** groups on the left, entries in the middle, preview at the bottom. Drag entries onto
  groups to move them.
- **Columns:** right-click the table header to show or hide columns. Drag a header to move it,
  drag a header's edge to resize it, click it to sort. The same settings are in
  *Settings → General*.
- **Layout is remembered:** window size, maximized state, the group panel width, the preview
  height and the column widths, order and visibility are restored on the next start.
- **Search:** click the 🔍 button at the right end of the toolbar, or press `Ctrl+F`. The field
  closes again when it's empty and you click elsewhere; `Esc` clears it. The `?` button next to
  the field shows the search syntax:

  | Search | Finds |
  |---|---|
  | `word` | title, username, URL, notes and tags |
  | `title:` `user:` `pw:` `url:` `notes:` | one field |
  | `attr:` `attach:` `group:` `tag:` `uuid:` | attributes, attachment names, group, tag, UUID |
  | `_Name:value` | the value of custom attribute *Name* |
  | `is:expired` `is:expired-7` `is:weak` `has:totp` | expired / expiring within 7 days / weak / TOTP entries |
  | `-term` `!term` | exclude matches |
  | `+term` | exact, case-sensitive match |
  | `*term` | regular expression |
  | `"two words"` | phrase |
  | `*` `?` `\|` | wildcards: any text, one character, or |

- **Copying** a username, password or TOTP clears the clipboard after 10 seconds (configurable).
  Copied secrets are hidden from clipboard managers such as Klipper.

### Keyboard shortcuts

| Keys | Action | Keys | Action |
|---|---|---|---|
| `Ctrl+Shift+N` | New database | `Ctrl+N` | New entry |
| `Ctrl+O` | Open database | `Ctrl+E` / `Enter` | Edit entry |
| `Ctrl+S` | Save | `Ctrl+K` | Clone entry |
| `Ctrl+Shift+S` | Save as | `Delete` | Delete entry |
| `Ctrl+W` | Close database | `Ctrl+B` | Copy username |
| `Ctrl+L` | Lock all databases | `Ctrl+C` | Copy password |
| `Ctrl+Q` | Quit | `Ctrl+Alt+U` | Copy URL |
| `Ctrl+F` | Search | `Ctrl+U` | Open URL |
| `Ctrl+G` | Password generator | `Ctrl+T` | Copy TOTP |
| `Ctrl+,` | Settings | `Ctrl+Shift+T` | Show TOTP |
| `Ctrl+Tab` / `Ctrl+PgDn` | Next tab | `Ctrl+Shift+Tab` / `Ctrl+PgUp` | Previous tab |
| `Ctrl+M` | Minimize | | |

## Command line

`keepassxc-rs-cli` follows the commands and options of `keepassxc-cli`:

```
db-create  db-info  db-edit  ls  show  search  add  edit  rm  mkdir  rmdir  mv  clip
generate  diceware  estimate  analyze  export  import  merge
attachment-export  attachment-import  attachment-rm
```

Examples:

```sh
keepassxc-rs-cli db-create -p vault.kdbx                 # new database, asks for a password
keepassxc-rs-cli add -u alice --url https://example.org -g vault.kdbx "Example"
keepassxc-rs-cli ls vault.kdbx
keepassxc-rs-cli show -s vault.kdbx "Example"            # -s shows protected fields
keepassxc-rs-cli clip vault.kdbx "Example"               # copies the password, clears it after 10 s
keepassxc-rs-cli generate -L 24 -l -U -n -s
keepassxc-rs-cli --help                                  # every command has --help
```

Passwords are read without echo. When stdin isn't a terminal, the password is read as one line
from stdin.

## Settings and files

| What | Where |
|---|---|
| Settings | `~/.config/keepassxc-rs/keepassxc.toml` (directory `0700`, file `0600`) |
| Installed program | `~/.local/bin/keepassxc-rs`, `~/.local/bin/keepassxc-rs-cli` |
| Menu entry, icons, file type | `~/.local/share/applications`, `~/.local/share/icons`, `~/.local/share/mime` |
| Backups (optional) | `<name>.old.kdbx` next to the database |

The settings file stores your preferences, the window and column layout, and the list of recent
databases. Key file paths are stored only if *Remember last key files* is on. It never contains
passwords or database contents.

## Features

**File formats**
- KDBX 3.1, 4.0 and 4.1, read and write; checked in both directions against `keepassxc-cli` 2.8.
- Ciphers: AES-256, Twofish, ChaCha20. KDFs: Argon2id, Argon2d, AES-KDF.
- Password, key file (XML v1/v2, binary, hex, hashed) or both; key file generation.
- Import: KeePass 1 (`.kdb`), KeePass XML, CSV (with column mapping).
- Export: KeePass XML, CSV and HTML.

**Database**
- Groups, entries, custom attributes (protected or plain), attachments, tags, custom icons.
- Entry history with size/count limits, recycle bin, expiry, colours, auto-type data.
- Field references `{REF:…}` and placeholders.
- TOTP (otpauth URIs, KeePassXC legacy, KeeOTP, KeePass native, Steam) with QR code display.
- Merge databases (synchronize mode); reloads or merges automatically when the file changes on disk.

**Interface**
- Welcome screen with recent files, unlock screen, database tabs.
- Group tree with drag & drop, Searches/Tags panel, sortable entry table with reorderable,
  resizable columns, preview panel.
- Entry editor (Entry / Advanced / Icon / Auto-Type / Properties / History), group editor.
- New-database wizard; Database Settings (General / Security / Encryption / Maintenance).
- Password generator (passwords and EFF passphrases) with a zxcvbn strength meter.
- Reports: offline health check and statistics.
- Light, dark and automatic themes (KeePassXC palettes), compact mode, zoom.
- Lock after inactivity and on minimize.
- Built-in file dialog, so no desktop portal or D-Bus is needed.

## Not included

- **Left out because they need the network:** favicon download, HIBP online check, update check.
- **Left out because they open local IPC endpoints:** browser integration, Secret Service
  (D-Bus), SSH agent, KeeShare.
- **Not implemented:** YubiKey/hardware keys (needs a USB/HID stack), passkeys, Auto-Type
  (KeePassXC can't do it on Wayland either; auto-type settings are still kept in the database),
  and the 1Password, Bitwarden and Proton Pass importers.

## Security

Summary (details and limitations in [SECURITY.md](SECURITY.md)):

- Standard KDBX encryption; atomic, verified saves; files created with mode 0600.
- No network, no IPC, no core dumps, no debugger attach, no input-method daemons.
- Secrets zeroized in memory; no undo history kept for secret text fields.
- 100% safe Rust in this code base (`#![forbid(unsafe_code)]`).
- Parsers fuzz-tested against corrupted files; dependencies checked with `cargo audit`.

Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## Development

```sh
cargo build                     # debug build
cargo test --release            # all tests (KDF-heavy tests are slow in debug)
cargo clippy --all-targets
cargo fmt
cargo audit                     # dependency advisories (cargo install cargo-audit)
```

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains how the code is organised: modules,
how a database is opened and saved, the GUI structure, and the tests.

## License

The code is GPL-3.0-or-later ([LICENSE](LICENSE)). The icons and the passphrase word list come
from KeePassXC and keep their own licenses (MIT, CC0, Apache-2.0, LGPL-2, GPL-2+, CC-BY-3.0-US).
See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) and [LICENSES/](LICENSES).
"KeePassXC" is a name of the KeePassXC Team, used here only to describe compatibility.
