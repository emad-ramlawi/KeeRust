# Security

## Status: unaudited software

KeeRust is an **independent re-implementation** of KeePassXC. No independent security audit has
been done. It uses well-known cryptography libraries (RustCrypto) and is tested for compatibility
against the official `keepassxc-cli`. Still, **any** new password manager can contain mistakes.

- Keep backups of your databases (Settings → "Backup database file before saving" helps too).
- Check that your files still open in the official KeePassXC from time to time.
- If you need software that has been reviewed for years, use [KeePassXC](https://keepassxc.org).

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private reporting
instead: open the repository's **Security** tab and choose **Report a vulnerability**. Include the
affected version or commit, how to reproduce the problem, and its impact.

Never attach a real password database to a report. If a file is needed, make a new database with
a throw-away password that reproduces the problem.

## What protects your data

### On disk (the KDBX file)
- The standard KDBX 3.1 / 4.x format, interoperable with KeePassXC and KeePass:
  - AES-256, Twofish or ChaCha20 encryption.
  - Argon2id/Argon2d (default: Argon2id) or AES-KDF key derivation.
  - HMAC-SHA-256 block authentication (KDBX 4), or header hash and stream start bytes (KDBX 3).
  - Inner-stream encryption of protected fields.
- The master key is `SHA-256(SHA-256(password) ‖ key-file key)`, as in KeePassXC. The password
  itself is never stored; only its hash is kept in memory, and that hash is zeroized when dropped.
- Fresh random values from the OS CSPRNG (`getrandom`) for every save: master seed, IV, inner
  stream key. The KDF salt changes whenever the key or KDF settings change.
- **Atomic, verified saves.** The new file is written under a random temporary name, created
  with `O_EXCL` so planted files and symlinks are never followed. It is fsync'ed, re-opened and
  decrypted to verify it, and only then renamed over the original. A crash or full disk can't
  leave a half-written database.
- **Private permissions.** New databases, key files, exports, saved attachments and the settings
  file are created with mode `0600`; the settings directory is `0700`. Existing databases keep
  their permissions.

### At runtime
- **No network access.** The code has no networking: no telemetry, update check, favicon
  download, breach lookup or browser-integration server. The only socket the GUI opens is the
  connection to your Wayland/X11 display. URLs open in your browser only when you click
  *Open URL*. They are passed to `xdg-open` only if they start with a valid URL scheme, and
  `cmd://` URLs are refused.
- **No IPC endpoints.** No D-Bus services, Secret Service, SSH agent or local sockets.
- **No core dumps, no debugger attach.** At startup both programs set `RLIMIT_CORE=0` and
  `PR_SET_DUMPABLE=0` (like KeePassXC). A crash therefore can't write decrypted data to disk
  (e.g. via systemd-coredump), and other non-root processes of your user can't `ptrace` the
  program or read its memory through `/proc/<pid>/mem`.
- **No input method.** IME is disabled, so keystrokes (including the master password) don't go
  through IBus/fcitx daemons.
- **Clipboard.** Copied secrets are marked with the `x-kde-passwordManagerHint` "secret" hint,
  so clipboard managers such as Klipper don't store them in their history. They are cleared
  automatically after a configurable delay (default 10 s), and when the app quits.
- **Locking.** Databases can lock after inactivity and on minimize. Locking drops the decrypted
  database from memory.

### Memory hygiene
- Secrets are zeroized when dropped: decrypted payloads, protected field values, attachments, key
  material, KDF output, the Argon2 working memory, and every text field that holds a secret
  (passwords, password confirmations, generator output, TOTP secrets, protected attributes).
- The password-strength cache (used by search and the strength bars) is keyed with a random
  per-process key, so it holds no plain password hashes, and it is cleared whenever a database locks.
- The text editor keeps no undo history for those fields; egui's undo history would otherwise
  hold plaintext copies (Qt does the same for password fields).
- All of our code is safe Rust (`#![forbid(unsafe_code)]` in the library and both binaries).

### Untrusted files
Opening or importing a file must never crash the program or run code:
- XML parsing never expands custom or external entities (no XXE, no "billion laughs"), and very
  deep nesting is rejected.
- Absurd KDF parameters in a file header are rejected. The Argon2 memory is allocated in a way
  that can fail, so a huge value returns an error instead of aborting the program.
- Attachment names from a database can't direct a save outside the folder you chose.
- `tests/robustness.rs` feeds thousands of corrupted, truncated and random inputs to every parser
  (KDBX 3/4, XML, CSV, KeePass 1, key files, TOTP URIs, search queries, field references). None
  may panic.

## Known limitations

Be aware of what this program **cannot** protect against:

- **A compromised computer.** Malware running as your user can log keystrokes, take
  screenshots, read the clipboard or change the program on disk. Root can read any memory.
  X11 in particular lets any client read keyboard input; Wayland isolates applications.
- **Copies outside our control.** Rust strings can leave stale copies in freed memory when they
  grow. GUI text layout caches briefly hold any text you reveal on screen. The Wayland/X11
  clipboard holds what you copy until it is cleared. Zeroization reduces these copies but can't
  remove them all.
- **Swap and hibernation.** Memory is not `mlock`ed, so parts of it can be written to swap or a
  hibernation image. Use encrypted swap and full-disk encryption.
- **Plaintext exports.** CSV, XML and HTML exports contain all your passwords unencrypted. Delete
  them securely when you are done.
- **Weak master passwords.** The KDF slows down guessing but can't save a weak password. Use a
  long passphrase (the generator's passphrase mode helps), optionally plus a key file.

## Dependencies

Dependencies come from crates.io and are pinned in `Cargo.lock`. Check them with
[`cargo audit`](https://github.com/rustsec/rustsec/tree/main/cargo-audit):

```sh
cargo install cargo-audit --locked
cargo audit
```

Last check (2026-12-14): **no known vulnerabilities**. There are three informational
"unmaintained" notices: `chrono` (date handling), plus `paste` and `ttf-parser` (pulled in by
the GUI toolkit). None has a known security issue.
