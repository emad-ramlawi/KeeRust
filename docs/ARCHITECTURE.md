# Architecture

A guide to the code for contributors. About 15k lines of Rust in three layers:

```
┌──────────────────────────────┐   ┌────────────────────────────┐
│ keerust       (src/main.rs)  │   │ keerust-cli                │
│ GUI: src/gui/* (egui/eframe) │   │ (src/bin/cli.rs, clap)     │
└──────────────┬───────────────┘   └─────────────┬──────────────┘
               └───────────────┬─────────────────┘
                     library crate `keerust` (src/lib.rs)
   core/ (model & logic)   format/ (files)   crypto/   config, fsutil, hardening, install
```

The library has no GUI dependencies; both binaries are thin front ends on top of it.

## Library (`keerust`)

| Module | Purpose |
|---|---|
| `core/model.rs` | In-memory database: `Database`, `Group`, `Entry`, `Metadata`, history, recycle bin, field references (`{REF:…}`), placeholders. Secret values zeroize on drop. |
| `core/search.rs` | KeePassXC search syntax (`field:term`, `-`/`!`, `+`, `*`, wildcards, `is:`/`has:`). |
| `core/merge.rs` | "Merge from database" (synchronize mode: newer wins, histories merged, deletions honoured). |
| `core/totp.rs` | TOTP (RFC 6238) in every storage format KeePassXC understands; Steam codes. |
| `core/generator.rs` | Password and EFF-wordlist passphrase generators (OS CSPRNG). |
| `core/health.rs` | zxcvbn-based password quality, health report, statistics. |
| `crypto/mod.rs` | Ciphers (AES-256/128-CBC, Twofish-CBC, ChaCha20), KDFs (AES-KDF, Argon2d/id), inner streams (Salsa20, ChaCha20), hashing, CSPRNG. |
| `format/kdbx.rs` | KDBX 3.1/4.0/4.1 container: header, key derivation, HMAC block stream (4.x) / hashed block stream (3.1), gzip, inner header. Atomic verified saves. |
| `format/dom.rs` | Minimal XML DOM (quick-xml). Decrypts/encrypts protected values in document order, as KDBX requires. Never expands custom entities; limits nesting depth. |
| `format/xml.rs` | KeePass XML document ⇄ model. |
| `format/keys.rs` | Composite key (password hash + key file key), key file formats, key file generation. |
| `format/varmap.rs` | KDBX 4 VariantDictionary (KDF parameters, public custom data). |
| `format/kdb.rs`, `format/csv.rs` | KeePass 1 import; CSV export/import with column mapping. |
| `config.rs` | Application settings (`~/.config/keerust/keerust.toml`), including window/column layout. |
| `fsutil.rs` | `write_private` (0600) and `write_atomic` (random temp name, `O_EXCL`, fsync, rename). |
| `hardening.rs` | Disables core dumps and ptrace access at startup. |
| `install.rs` | `--install` / `--uninstall` (binaries, desktop entry, icons, MIME type). |

### Opening a database (`kdbx::open`)

1. Parse the outer header. Reject unknown versions and invalid or absurd KDF parameters.
2. Derive the master key: `SHA-256(SHA-256(password) ‖ key-file key)` → KDF → combine with the
   master seed. The KDF result is kept in a `KdfCache`, so later saves with the same key don't
   repeat the slow KDF.
3. KDBX 4: check the header HMAC, decrypt and verify the HMAC block stream, read the inner
   header (inner-stream key, attachments). KDBX 3.1: decrypt, check the stream start bytes,
   read the hashed block stream.
4. Decompress (gzip), parse the XML with `dom::parse`, which decrypts protected values, then
   convert to the model with `xml::read_document`.

All intermediate plaintext buffers are `Zeroizing`.

### Saving (`kdbx::save_to_file`)

`save` serializes the model and encrypts it with fresh random seeds and IVs. The KDF salt is
regenerated whenever the key or KDF settings change. `save_to_file` then re-opens the bytes it
just produced to verify them, optionally copies the old file to `<name>.old.kdbx`, and replaces
the target atomically with `fsutil::write_atomic`.

## GUI (`src/gui`)

Built with egui/eframe (glow renderer, Wayland and X11). It deliberately avoids the accesskit,
persistence and web features of eframe, so it has no D-Bus and no network.

- **`app.rs` – `KpApp`** owns everything: settings, icon cache, open tabs, the current page,
  modal dialog, file dialog and clipboard. The `update()` function draws the frame, then runs
  the queued work.
- **Actions.** Widgets don't change state directly. They push an `Action` (`NewEntry`,
  `CopyPassword`, `LockAll`, `MoveColumn`, …) into `self.actions`, and `KpApp::run_action`
  carries them out after drawing. This keeps borrows simple and puts menu items, toolbar
  buttons, shortcuts and context menus on the same code path.
- **Tabs.** Each `Tab` is `Locked(UnlockForm)` or `Open(OpenDb)`. An `OpenDb` holds the
  `Database` plus view state (selected group/entries, search, sort, editor). Locking replaces it
  with a fresh `UnlockForm`, which drops (and zeroizes) the decrypted database.
- **Pages, views and modals.** `Page` switches the whole window between the main view and the
  application settings. Within a tab, `View` selects what the database area shows: browsing,
  entry/group editor, database settings or reports. `Modal` covers one-off dialogs (wizard,
  merge, TOTP setup, confirmations). `FileAction` says what a file-dialog result is for.
- **Background jobs.** Slow work (unlocking, creating a database, merging, KeePass 1 import) runs
  on a `std::thread`. The UI polls an `mpsc::Receiver`, so it never freezes during the KDF.
- **Views.** `dbview.rs` (group tree, tags, entry table, preview); `editors.rs` (entry/group
  editors); `dialogs.rs`; `settings.rs` and `dbsettings.rs`; `generator.rs`; `reports.rs`.
- **Look and feel.** `theme.rs` (KeePassXC light/dark palettes, fonts), `icons.rs` (SVGs
  rendered with resvg and cached as textures), `widgets.rs` (shared widgets: tool buttons,
  password fields, quality bar, form rows).
- **Secrets in the UI.** Fields holding secrets are `Zeroizing<String>` and are drawn with
  `widgets::secret_edit`, which discards egui's undo history every frame. IME output is
  disabled app-wide.
- **Layout persistence.** Window size, panel sizes and entry-table column widths/order/visibility
  are recorded in `Config` while the app runs and written on exit.

## CLI (`src/bin/cli.rs`)

A clap front end that follows `keepassxc-cli`'s commands and flags. Passwords are read without
echo (`rpassword`), or as one line from stdin when piped, and are zeroized after use.

## Tests

| File | What it covers |
|---|---|
| `tests/roundtrip.rs` | Every cipher × KDF × KDBX version round trip, XML export/import, key files, invalid characters, KDF limits. |
| `tests/model.rs` | Recycle bin, history limits, moves, search syntax, references and reference cycles, merge, tags, the password-strength cache. |
| `tests/robustness.rs` | Deterministic fuzzing: corrupted, truncated and random input to every parser must not panic. Also XML entity/nesting attacks and text round trips. |
| `src/gui/app.rs` (unit) | Column ordering logic. |

```sh
cargo test --release            # the KDF tests are slow in debug builds
cargo clippy --all-targets
cargo fmt --check
cargo audit                     # needs `cargo install cargo-audit`
```

Compatibility with the official program has been checked by hand: databases are created and
edited in both directions with `keepassxc-cli` (all cipher/KDF combinations, attachments,
Unicode, TOTP). `tests/roundtrip.rs` can write its databases to a directory for such checks:
`KPX_INTEROP_DIR=/tmp/out cargo test --release --test roundtrip`.

## Conventions

- No `unsafe` (`#![forbid(unsafe_code)]`), no networking, no IPC listeners.
- Anything holding a secret is `Zeroizing` or zeroizes in `Drop`.
- Every file we write uses `fsutil` (0600 / atomic).
- Every public library item has a doc comment (`#![warn(missing_docs)]`, enforced in CI), and every
  source file starts with a `//!` comment describing it.
- Code is formatted with `rustfmt.toml` (140 columns).
