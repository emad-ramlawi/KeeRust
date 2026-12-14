# KeeRust

**An offline password manager in pure Rust, compatible with KeePassXC and KeePass.**

KeeRust is a from-scratch Rust re-implementation of [KeePassXC](https://keepassxc.org) for Linux
(x86-64). It reads and writes the same `.kdbx` files as KeePassXC and KeePass, and follows
KeePassXC's interface: layout, icons, menus and keyboard shortcuts.

> **Unofficial and unaudited.** KeeRust is an independent project, not affiliated with or
> endorsed by the KeePassXC Team. It has not had a security audit. Keep backups of your
> databases, and read [SECURITY.md](SECURITY.md) before trusting it with important secrets.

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
- [What it's made of](#what-its-made-of)
- [Development](#development)
- [License](#license)

## Install

Requirements: Linux on x86-64, a Rust toolchain (built and tested with stable Rust 1.100), and
OpenGL plus a Wayland or X11 session at runtime.

```sh
git clone <this repository> keerust
cd keerust
cargo build --release
./target/release/keerust --install                  # for the current user (~/.local)
sudo ./target/release/keerust --install --system    # or system-wide (/usr/local)
```

`--install` copies `keerust` and `keerust-cli` to `~/.local/bin` and adds a
"KeeRust" menu entry, the icons and the `.kdbx` file type. It doesn't change the
default application for `.kdbx` files. To make it the default:

```sh
xdg-mime default keerust.desktop application/x-keepass2
```

**Update:** pull the new version, then run `cargo build --release` and `--install` again.
**Uninstall:** `keerust --uninstall` (add `--system` for a system-wide install).
Uninstalling never touches your settings or databases.

## Using it

Run `keerust` from the menu, or `keerust file.kdbx` from a terminal.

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

### Common tasks

| To... | Use |
|---|---|
| Change the master password or key file | *Database → Database Security…* |
| Change encryption, KDF, history limits, recycle bin | *Database → Database Settings…* |
| Find weak, reused or expired passwords | *Database → Database Reports…* (works offline) |
| Add a TOTP (two-factor) code to an entry | *Entries → TOTP → Set up TOTP…*, then `Ctrl+T` to copy codes |
| Combine changes from another copy of a database | *Database → Merge From Database…* |
| Import from KeePass 1, KeePass XML or CSV | *Database → Import* |
| Export to KeePass XML, CSV or HTML | *Database → Export* (**the export is not encrypted**; delete it when done) |
| Keep a copy of the file before every save | *Settings → General → Backup database file before saving* |
| Lock everything now | `Ctrl+L`, or *Database → Lock All Databases* |
| Restore an older version of an entry | Edit the entry → *History* |
| Undo a deletion | Open the *Recycle Bin* group and use *Entries → Restore Entry* |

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

`keerust-cli` follows the commands and options of `keepassxc-cli`:

```
db-create  db-info  db-edit  ls  show  search  add  edit  rm  mkdir  rmdir  mv  clip
generate  diceware  estimate  analyze  export  import  merge
attachment-export  attachment-import  attachment-rm
```

Examples:

```sh
keerust-cli db-create -p vault.kdbx                 # new database, asks for a password
keerust-cli add -u alice --url https://example.org -g vault.kdbx "Example"
keerust-cli ls vault.kdbx
keerust-cli show -s vault.kdbx "Example"            # -s shows protected fields
keerust-cli clip vault.kdbx "Example"               # copies the password, clears it after 10 s
keerust-cli generate -L 24 -l -U -n -s
keerust-cli --help                                  # every command has --help
```

Passwords are read without echo. When stdin isn't a terminal, the password is read as one line
from stdin.

## Settings and files

| What | Where |
|---|---|
| Settings | `~/.config/keerust/keerust.toml` (directory `0700`, file `0600`) |
| Installed program | `~/.local/bin/keerust`, `~/.local/bin/keerust-cli` |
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

## What it's made of

**KeeRust is 100% Rust.** There is no Qt, C or C++ in this repository, and none is compiled into
the program. (The original KeePassXC is written in C++ with the Qt framework.)

**This repository: 15,063 lines of Rust** (including 782 lines of doc comments), plus 145 SVG
icons, the passphrase word list and the documentation.

| Part | Lines | Share |
|---|---:|---:|
| GUI: windows, dialogs, editors, theme (`src/gui`) | 7,874 | 52% |
| Core: database model, search, merge, TOTP, generator, health (`src/core`) | 2,396 | 16% |
| File formats: KDBX, XML, CSV, KeePass 1, key files (`src/format`) | 2,353 | 16% |
| Command-line tool (`src/bin/cli.rs`) | 907 | 6% |
| Settings, installer, file and process safety (`src/*.rs`) | 681 | 5% |
| Tests (`tests`) | 493 | 3% |
| Cryptography glue (`src/crypto`) | 359 | 2% |

**Libraries:** 309 open-source crates from crates.io, about 3.5 million lines of Rust (GUI
toolkit, RustCrypto ciphers and hashes, XML/CSV parsers, ...). A few ship small C files for
optional features, but none of those features are enabled, so no C code is compiled.

**At runtime** KeeRust uses the parts of Linux that every desktop program uses, which are
written in C: the C library, the OpenGL graphics driver (Mesa), and the Wayland/X11 and
keyboard-layout libraries. The `keerust` binary itself only links `libc`, `libm` and
`libgcc_s`; the display libraries are loaded when the window opens.

**Version numbers** follow KeePassXC: KeeRust 2.8.0 mirrors the features of KeePassXC 2.8.

## Development

```sh
cargo build                     # debug build
cargo test --release            # all tests (KDF-heavy tests are slow in debug)
cargo clippy --all-targets
cargo fmt
cargo audit                     # dependency advisories (cargo install cargo-audit)
```

Documentation for contributors:

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how the code is organised (modules, how a
  database is opened and saved, the GUI structure, the tests).
- API documentation: `cargo doc --no-deps --open`. Every public item of the library is
  documented; the build enforces this (`#![warn(missing_docs)]`, and CI treats warnings as errors).
- Every source file starts with a comment explaining what it contains.

## License

The code is GPL-3.0-or-later ([LICENSE](LICENSE)). The icons and the passphrase word list come
from KeePassXC and keep their own licenses (MIT, CC0, Apache-2.0, LGPL-2, GPL-2+, CC-BY-3.0-US).
See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) and [LICENSES/](LICENSES).
"KeePassXC" is a name of the KeePassXC Team, used here only to describe compatibility.
