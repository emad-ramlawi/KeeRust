//! keerust-cli: KeeRust's command line interface, compatible with `keepassxc-cli`.

#![forbid(unsafe_code)]

use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use keerust::core::generator::{PassphraseOptions, PasswordOptions, WordCase};
use keerust::core::health;
use keerust::core::model::*;
use keerust::core::totp::TotpSettings;
use keerust::crypto::Kdf;
use keerust::format::keys::CompositeKey;
use keerust::format::{csv as kcsv, kdbx};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "keerust-cli", version, about = "KeeRust command line interface, compatible with keepassxc-cli (pure Rust, offline)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args, Clone)]
struct DbArgs {
    /// Path of the database.
    database: PathBuf,
    /// Key file of the database.
    #[arg(short = 'k', long = "key-file")]
    key_file: Option<PathBuf>,
    /// Deactivate password key for the database.
    #[arg(long = "no-password")]
    no_password: bool,
    /// Silence password prompt and other secondary outputs.
    #[arg(short = 'q', long)]
    quiet: bool,
}

#[derive(Args, Clone, Default)]
struct GenArgs {
    /// Length of the generated password.
    #[arg(short = 'L', long)]
    length: Option<usize>,
    /// Use lowercase characters.
    #[arg(short = 'l', long)]
    lower: bool,
    /// Use uppercase characters.
    #[arg(short = 'U', long)]
    upper: bool,
    /// Use numbers.
    #[arg(short = 'n', long)]
    numeric: bool,
    /// Use special characters.
    #[arg(short = 's', long)]
    special: bool,
    /// Use extended ASCII.
    #[arg(short = 'e', long)]
    extended: bool,
    /// Exclude character set.
    #[arg(short = 'x', long)]
    exclude: Option<String>,
    /// Use custom character set.
    #[arg(short = 'c', long)]
    custom: Option<String>,
    /// Exclude similar looking characters.
    #[arg(long = "exclude-similar")]
    exclude_similar: bool,
    /// Include characters from every selected group.
    #[arg(long = "every-group")]
    every_group: bool,
}

impl GenArgs {
    fn options(&self) -> PasswordOptions {
        let mut o = PasswordOptions {
            length: self.length.unwrap_or(32),
            lower: self.lower,
            upper: self.upper,
            numbers: self.numeric,
            special: self.special,
            extended_ascii: self.extended,
            exclude_lookalike: self.exclude_similar,
            every_group: self.every_group,
            advanced: self.exclude.is_some() || self.custom.is_some(),
            excluded: self.exclude.clone().unwrap_or_default(),
            additional: self.custom.clone().unwrap_or_default(),
            ..Default::default()
        };
        if o.advanced && self.special {
            o.braces = true;
            o.punctuation = true;
            o.quotes = true;
            o.dashes = true;
            o.math = true;
            o.logograms = true;
        }
        if !(self.lower || self.upper || self.numeric || self.special || self.extended || self.custom.is_some()) {
            o.lower = true;
            o.upper = true;
            o.numbers = true;
        }
        o
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new database.
    #[command(name = "db-create")]
    DbCreate {
        database: PathBuf,
        /// Set the key file for the database (created if it does not exist).
        #[arg(short = 'k', long = "set-key-file")]
        set_key_file: Option<PathBuf>,
        /// Set a password for the database.
        #[arg(short = 'p', long = "set-password")]
        set_password: bool,
        /// Target decryption time in MS for the database.
        #[arg(short = 't', long = "decryption-time")]
        decryption_time: Option<u64>,
        #[arg(short = 'q', long)]
        quiet: bool,
    },
    /// Show a database's information.
    #[command(name = "db-info")]
    DbInfo(DbArgs),
    /// Change database credentials / settings.
    #[command(name = "db-edit")]
    DbEdit {
        #[command(flatten)]
        db: DbArgs,
        /// Set a new password.
        #[arg(short = 'p', long = "set-password")]
        set_password: bool,
        /// Set a new key file.
        #[arg(long = "set-key-file")]
        set_key_file: Option<PathBuf>,
        /// Remove the key file.
        #[arg(long = "unset-key-file")]
        unset_key_file: bool,
        /// Remove the password.
        #[arg(long = "unset-password")]
        unset_password: bool,
    },
    /// List database entries.
    #[command(alias = "list")]
    Ls {
        #[command(flatten)]
        db: DbArgs,
        group: Option<String>,
        /// Recursively list the elements of the group.
        #[arg(short = 'R', long)]
        recursive: bool,
        /// Flattens the output to single lines.
        #[arg(short = 'f', long)]
        flatten: bool,
    },
    /// Show an entry's information.
    Show {
        #[command(flatten)]
        db: DbArgs,
        entry: String,
        /// Show the protected attributes in clear text.
        #[arg(short = 's', long = "show-protected")]
        show_protected: bool,
        /// Names of the attributes to show.
        #[arg(short = 'a', long = "attributes")]
        attributes: Vec<String>,
        /// Show all the attributes of the entry.
        #[arg(long)]
        all: bool,
        /// Show the entry's current TOTP.
        #[arg(short = 't', long)]
        totp: bool,
        /// Show the attachments of the entry.
        #[arg(long = "show-attachments", alias = "attachments")]
        attachments: bool,
    },
    /// Find entries quickly.
    #[command(alias = "locate")]
    Search {
        #[command(flatten)]
        db: DbArgs,
        term: String,
    },
    /// Add a new entry to a database.
    Add {
        #[command(flatten)]
        db: DbArgs,
        entry: String,
        #[arg(short = 'u', long)]
        username: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        /// Prompt for the entry's password.
        #[arg(short = 'p', long = "password-prompt")]
        password_prompt: bool,
        /// Generate a password for the entry.
        #[arg(short = 'g', long)]
        generate: bool,
        #[command(flatten)]
        gen: GenArgs,
    },
    /// Edit an entry.
    Edit {
        #[command(flatten)]
        db: DbArgs,
        entry: String,
        #[arg(short = 't', long)]
        title: Option<String>,
        #[arg(short = 'u', long)]
        username: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(short = 'p', long = "password-prompt")]
        password_prompt: bool,
        #[arg(short = 'g', long)]
        generate: bool,
        #[command(flatten)]
        gen: GenArgs,
    },
    /// Remove an entry from the database.
    Rm {
        #[command(flatten)]
        db: DbArgs,
        entry: String,
    },
    /// Adds a new group to a database.
    Mkdir {
        #[command(flatten)]
        db: DbArgs,
        group: String,
    },
    /// Removes a group from a database.
    Rmdir {
        #[command(flatten)]
        db: DbArgs,
        group: String,
    },
    /// Moves an entry to a new group.
    Mv {
        #[command(flatten)]
        db: DbArgs,
        entry: String,
        group: String,
    },
    /// Copy an entry's attribute to the clipboard.
    Clip {
        #[command(flatten)]
        db: DbArgs,
        entry: String,
        /// Timeout in seconds before clearing the clipboard (default 10, 0 = keep).
        timeout: Option<u64>,
        #[arg(short = 'a', long = "attribute")]
        attribute: Option<String>,
        #[arg(short = 't', long)]
        totp: bool,
    },
    /// Generate a new random password.
    Generate(GenArgs),
    /// Generate a new random diceware passphrase.
    Diceware {
        /// Word count for the diceware passphrase.
        #[arg(short = 'W', long = "words", default_value_t = 7)]
        words: usize,
        /// Wordlist file (one word per line).
        #[arg(short = 'w', long = "word-list")]
        word_list: Option<PathBuf>,
    },
    /// Estimate the entropy of a password.
    Estimate {
        password: Option<String>,
        #[arg(short = 'a', long)]
        advanced: bool,
    },
    /// Analyze passwords for weaknesses (offline only).
    Analyze {
        #[command(flatten)]
        db: DbArgs,
    },
    /// Exports the content of a database to standard output.
    Export {
        #[command(flatten)]
        db: DbArgs,
        /// Format: xml or csv.
        #[arg(short = 'f', long, default_value = "xml")]
        format: String,
    },
    /// Import the contents of an XML/CSV file into a new database.
    Import {
        file: PathBuf,
        database: PathBuf,
        #[arg(short = 'k', long = "set-key-file")]
        set_key_file: Option<PathBuf>,
        #[arg(short = 'p', long = "set-password")]
        set_password: bool,
        #[arg(short = 'f', long, default_value = "xml")]
        format: String,
        #[arg(short = 'q', long)]
        quiet: bool,
    },
    /// Merge two databases.
    Merge {
        #[command(flatten)]
        db: DbArgs,
        database2: PathBuf,
        /// Use the same credentials for both database files.
        #[arg(short = 's', long = "same-credentials")]
        same_credentials: bool,
        #[arg(long = "key-file-from")]
        key_file_from: Option<PathBuf>,
        #[arg(long = "no-password-from")]
        no_password_from: bool,
        #[arg(short = 'd', long = "dry-run")]
        dry_run: bool,
    },
    /// Export an attachment of an entry.
    #[command(name = "attachment-export")]
    AttachmentExport {
        #[command(flatten)]
        db: DbArgs,
        entry: String,
        name: String,
        export_file: Option<PathBuf>,
        #[arg(long)]
        stdout: bool,
    },
    /// Imports an attachment to an entry.
    #[command(name = "attachment-import")]
    AttachmentImport {
        #[command(flatten)]
        db: DbArgs,
        entry: String,
        name: String,
        import_file: PathBuf,
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Remove an attachment of an entry.
    #[command(name = "attachment-rm")]
    AttachmentRm {
        #[command(flatten)]
        db: DbArgs,
        entry: String,
        name: String,
    },
}

type R<T> = Result<T, String>;

/// Read a password without echo (or one line from stdin when piped). Wiped from memory on drop.
fn prompt_password(msg: &str, quiet: bool) -> R<Zeroizing<String>> {
    if std::io::stdin().is_terminal() {
        rpassword::prompt_password(if quiet { "" } else { msg }).map(Zeroizing::new).map_err(|e| e.to_string())
    } else {
        if !quiet {
            eprint!("{msg}");
        }
        let mut line = Zeroizing::new(String::new());
        std::io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
        let len = line.trim_end_matches(['\n', '\r']).len();
        line.truncate(len);
        Ok(line)
    }
}

fn new_password_prompt(quiet: bool) -> R<Zeroizing<String>> {
    let p1 = prompt_password("Enter password to encrypt database (optional): ", quiet)?;
    if std::io::stdin().is_terminal() {
        let p2 = prompt_password("Repeat password: ", quiet)?;
        if p1 != p2 {
            return Err("Error: Passwords do not match.".into());
        }
    }
    Ok(p1)
}

fn unlock(a: &DbArgs) -> R<Database> {
    let mut key = CompositeKey::new();
    if !a.no_password {
        let pw = prompt_password(&format!("Enter password to unlock {}: ", a.database.display()), a.quiet)?;
        key.set_password(Some(&pw));
    }
    if let Some(k) = &a.key_file {
        key.set_keyfile(Some(k)).map_err(|e| e.to_string())?;
    }
    kdbx::open_file(&a.database, &key).map_err(|e| format!("Error while reading the database {}: {e}", a.database.display()))
}

fn save(db: &mut Database, path: &Path) -> R<()> {
    kdbx::save_to_file(db, path, false).map_err(|e| format!("Writing the database failed: {e}"))
}

fn split_path(p: &str) -> Vec<String> {
    p.split('/').filter(|s| !s.is_empty()).map(|s| s.to_string()).collect()
}

fn find_group(db: &Database, path: &str) -> Option<uuid::Uuid> {
    let mut g = &db.root;
    for part in split_path(path) {
        g = g.groups.iter().find(|x| x.name == part)?;
    }
    Some(g.uuid)
}

fn find_entry(db: &Database, path: &str) -> Option<uuid::Uuid> {
    let mut parts = split_path(path);
    let title = parts.pop()?;
    let gp = parts.join("/");
    let g = db.root.find_group(find_group(db, &gp)?)?;
    g.entries.iter().find(|e| e.title() == title).map(|e| e.uuid).or_else(|| {
        // Fallback: search whole database by title (or uuid) if path had no group
        if parts.is_empty() {
            db.root.all_entries().into_iter().find(|e| e.title() == title || e.uuid.simple().to_string() == title).map(|e| e.uuid)
        } else {
            None
        }
    })
}

fn entry_path(db: &Database, uuid: uuid::Uuid) -> String {
    let e = db.root.find_entry(uuid).unwrap();
    let g = db.root.entry_parent(uuid).and_then(|g| db.root.path_to(g)).unwrap_or_default();
    let mut s = String::from("/");
    for p in g.iter().skip(1) {
        s.push_str(p);
        s.push('/');
    }
    s.push_str(e.title());
    s
}

fn list_group(g: &Group, recursive: bool, flatten: bool, prefix: &str, indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    for sg in &g.groups {
        if flatten {
            out.push_str(&format!("{prefix}{}/\n", sg.name));
        } else {
            out.push_str(&format!("{pad}{}/\n", sg.name));
        }
        if recursive {
            let np = format!("{prefix}{}/", sg.name);
            if sg.groups.is_empty() && sg.entries.is_empty() && !flatten {
                out.push_str(&format!("{pad}  [empty]\n"));
            }
            list_group(sg, recursive, flatten, &np, indent + 1, out);
        }
    }
    for e in &g.entries {
        if flatten {
            out.push_str(&format!("{prefix}{}\n", e.title()));
        } else {
            out.push_str(&format!("{pad}{}\n", e.title()));
        }
    }
}

fn apply_gen(e: &mut Entry, password_prompt: bool, generate: bool, gen: &GenArgs, quiet: bool) -> R<()> {
    if password_prompt {
        let p = prompt_password("Enter password for new entry: ", quiet)?;
        e.set_value(PASSWORD, &p);
    } else if generate {
        let o = gen.options();
        if !o.is_valid() {
            return Err("Invalid password generator after applying all options".into());
        }
        e.set_value(PASSWORD, &o.generate());
    }
    Ok(())
}

fn run(cli: Cli) -> R<()> {
    match cli.cmd {
        Cmd::DbCreate { database, set_key_file, set_password, decryption_time, quiet } => {
            if database.exists() {
                return Err(format!("File {} already exists.", database.display()));
            }
            let mut db = Database::new("");
            let mut key = CompositeKey::new();
            if set_password {
                let p = new_password_prompt(quiet)?;
                if !p.is_empty() {
                    key.set_password(Some(&p));
                }
            }
            if let Some(kf) = &set_key_file {
                if !kf.exists() {
                    keerust::fsutil::write_private(kf, &keerust::format::keys::generate_keyfile()).map_err(|e| e.to_string())?;
                }
                key.set_keyfile(Some(kf)).map_err(|e| e.to_string())?;
            }
            if key.is_empty() {
                return Err("No key is set. Aborting database creation.".into());
            }
            db.key = key;
            if let Some(t) = decryption_time {
                if !(100..=5000).contains(&t) {
                    return Err("Target decryption time must be between 100 and 5000.".into());
                }
                let r = db.settings.kdf.benchmark(t);
                db.settings.kdf.set_rounds(r);
            } else {
                let r = db.settings.kdf.benchmark(1000);
                db.settings.kdf.set_rounds(r);
            }
            save(&mut db, &database)?;
            if !quiet {
                println!("Successfully created new database.");
            }
        }
        Cmd::DbInfo(a) => {
            let db = unlock(&a)?;
            println!("UUID: {{{}}}", db.root.uuid);
            println!("Name: {}", db.meta.database_name);
            println!("Description: {}", db.meta.database_description);
            println!("Cipher: {}", db.settings.cipher.name());
            println!("KDF: {}", db.settings.kdf.name());
            match &db.settings.kdf {
                Kdf::Aes { rounds, .. } => println!("Transform rounds: {rounds}"),
                Kdf::Argon2 { memory, iterations, parallelism, .. } => {
                    println!("Memory: {} MiB, Iterations: {iterations}, Parallelism: {parallelism}", memory / 1024 / 1024)
                }
            }
            println!("Format: {}", db.settings.version);
            println!("Recycle bin is {}.", if db.meta.recycle_bin_enabled { "enabled" } else { "not enabled" });
        }
        Cmd::DbEdit { db: a, set_password, set_key_file, unset_key_file, unset_password } => {
            let mut db = unlock(&a)?;
            if set_password {
                let p = new_password_prompt(a.quiet)?;
                db.key.set_password(Some(&p));
            }
            if unset_password {
                db.key.set_password(None);
            }
            if let Some(kf) = &set_key_file {
                if !kf.exists() {
                    keerust::fsutil::write_private(kf, &keerust::format::keys::generate_keyfile()).map_err(|e| e.to_string())?;
                }
                db.key.set_keyfile(Some(kf)).map_err(|e| e.to_string())?;
            }
            if unset_key_file {
                db.key.set_keyfile(None).map_err(|e| e.to_string())?;
            }
            if db.key.is_empty() {
                return Err("Cannot remove all credentials.".into());
            }
            db.meta.master_key_changed = Some(now());
            save(&mut db, &a.database)?;
            println!("Successfully edited the database.");
        }
        Cmd::Ls { db: a, group, recursive, flatten } => {
            let db = unlock(&a)?;
            let gid = match &group {
                Some(g) => find_group(&db, g).ok_or_else(|| format!("Cannot find group {g}."))?,
                None => db.root.uuid,
            };
            let mut out = String::new();
            list_group(db.root.find_group(gid).unwrap(), recursive, flatten, "", 0, &mut out);
            print!("{out}");
        }
        Cmd::Show { db: a, entry, show_protected, attributes, all, totp, attachments } => {
            let db = unlock(&a)?;
            let id = find_entry(&db, &entry).ok_or_else(|| format!("Could not find entry with path {entry}."))?;
            let e = db.root.find_entry(id).unwrap();
            if !attributes.is_empty() {
                for an in &attributes {
                    let found = e.attributes.iter().find(|x| x.key.eq_ignore_ascii_case(an));
                    match found {
                        Some(x) => println!("{}", db.resolve(e, &x.value)),
                        None => return Err(format!("ERROR: unknown attribute {an}.")),
                    }
                }
            } else {
                // Standard fields first, in KeePassXC's order, then custom attributes (--all).
                let mut keys: Vec<&Attribute> =
                    STANDARD_ATTRIBUTES.iter().filter_map(|k| e.attributes.iter().find(|a| a.key == *k)).collect();
                if all {
                    keys.extend(e.custom_attributes());
                }
                for x in keys {
                    let v = if x.protected && !show_protected { "PROTECTED".to_string() } else { db.resolve(e, &x.value) };
                    println!("{}: {}", x.key, v);
                }
                if !e.tags.is_empty() || all {
                    println!("Tags: {}", e.tags.join(","));
                }
            }
            if attachments {
                println!("Attachments:");
                for at in &e.attachments {
                    println!("  {} ({})", at.name, human_size(at.data.len()));
                }
            }
            if totp {
                match TotpSettings::from_entry(e) {
                    Some(t) => println!("{}", t.generate_now()),
                    None => return Err(format!("Entry with path {entry} has no TOTP set up.")),
                }
            }
        }
        Cmd::Search { db: a, term } => {
            let db = unlock(&a)?;
            let res = keerust::core::search::search(&db, db.root.uuid, &term, false);
            if res.is_empty() {
                return Err("No results for that search term.".into());
            }
            for e in res {
                println!("{}", entry_path(&db, e.uuid));
            }
        }
        Cmd::Add { db: a, entry, username, url, notes, password_prompt, generate, gen } => {
            let mut db = unlock(&a)?;
            let mut parts = split_path(&entry);
            let title = parts.pop().ok_or("Invalid entry path")?;
            let gid = find_group(&db, &parts.join("/")).ok_or_else(|| format!("Could not find group for path {entry}."))?;
            if db.root.find_group(gid).unwrap().entries.iter().any(|e| e.title() == title) {
                return Err(format!("Could not create entry with path {entry}."));
            }
            let mut e = Entry::new();
            e.set_value(TITLE, &title);
            if let Some(u) = username {
                e.set_value(USERNAME, &u);
            }
            if let Some(u) = url {
                e.set_value(URL, &u);
            }
            if let Some(n) = notes {
                e.set_value(NOTES, &n.replace("\\n", "\n"));
            }
            apply_gen(&mut e, password_prompt, generate, &gen, a.quiet)?;
            db.root.find_group_mut(gid).unwrap().entries.push(e);
            save(&mut db, &a.database)?;
            if !a.quiet {
                println!("Successfully added entry {title}.");
            }
        }
        Cmd::Edit { db: a, entry, title, username, url, notes, password_prompt, generate, gen } => {
            let mut db = unlock(&a)?;
            let id = find_entry(&db, &entry).ok_or_else(|| format!("Could not find entry with path {entry}."))?;
            let mut e = db.root.find_entry(id).unwrap().clone();
            if title.is_none() && username.is_none() && url.is_none() && notes.is_none() && !password_prompt && !generate {
                return Err("Not changing any field for entry.".into());
            }
            if let Some(t) = title {
                e.set_value(TITLE, &t);
            }
            if let Some(u) = username {
                e.set_value(USERNAME, &u);
            }
            if let Some(u) = url {
                e.set_value(URL, &u);
            }
            if let Some(n) = notes {
                e.set_value(NOTES, &n.replace("\\n", "\n"));
            }
            apply_gen(&mut e, password_prompt, generate, &gen, a.quiet)?;
            let t = e.title().to_string();
            db.update_entry(e);
            save(&mut db, &a.database)?;
            println!("Successfully edited entry {t}.");
        }
        Cmd::Rm { db: a, entry } => {
            let mut db = unlock(&a)?;
            let id = find_entry(&db, &entry).ok_or_else(|| format!("Entry {entry} not found."))?;
            let permanent = db.delete_entry(id, false);
            save(&mut db, &a.database)?;
            println!("Successfully {} entry {entry}.", if permanent { "deleted" } else { "recycled" });
        }
        Cmd::Mkdir { db: a, group } => {
            let mut db = unlock(&a)?;
            if find_group(&db, &group).is_some() {
                return Err(format!("Group {group} already exists!"));
            }
            let mut parts = split_path(&group);
            let name = parts.pop().ok_or("Invalid group path")?;
            let pid = find_group(&db, &parts.join("/")).ok_or_else(|| format!("Group {} not found.", parts.join("/")))?;
            db.root.find_group_mut(pid).unwrap().groups.push(Group::new(&name));
            save(&mut db, &a.database)?;
            println!("Successfully added group {name}.");
        }
        Cmd::Rmdir { db: a, group } => {
            let mut db = unlock(&a)?;
            let gid = find_group(&db, &group).ok_or_else(|| format!("Group {group} not found."))?;
            if gid == db.root.uuid {
                return Err("Cannot remove root group from database.".into());
            }
            let permanent = db.delete_group(gid, false);
            save(&mut db, &a.database)?;
            println!("Successfully {} group {group}.", if permanent { "deleted" } else { "recycled" });
        }
        Cmd::Mv { db: a, entry, group } => {
            let mut db = unlock(&a)?;
            let id = find_entry(&db, &entry).ok_or_else(|| format!("Could not find entry with path {entry}."))?;
            let gid = find_group(&db, &group).ok_or_else(|| format!("Could not find group with path {group}."))?;
            if !db.move_entry(id, gid) {
                return Err("Entry is already in the target group.".into());
            }
            save(&mut db, &a.database)?;
            println!("Successfully moved entry {entry} to group {group}.");
        }
        Cmd::Clip { db: a, entry, timeout, attribute, totp } => {
            let db = unlock(&a)?;
            let id = find_entry(&db, &entry).ok_or_else(|| format!("Entry {entry} not found."))?;
            let e = db.root.find_entry(id).unwrap();
            let value = if totp {
                TotpSettings::from_entry(e).ok_or("Entry has no TOTP set up.")?.generate_now()
            } else {
                let key = attribute.unwrap_or_else(|| PASSWORD.into());
                let at =
                    e.attributes.iter().find(|x| x.key.eq_ignore_ascii_case(&key)).ok_or(format!("ERROR: unknown attribute {key}."))?;
                db.resolve(e, &at.value)
            };
            let timeout = timeout.unwrap_or(10);
            let mut cb = arboard::Clipboard::new().map_err(|e| format!("Clipboard unavailable: {e}"))?;
            {
                // Mark as secret so clipboard managers (Klipper etc.) do not keep it in history.
                use arboard::SetExtLinux;
                cb.set().exclude_from_history().text(value.clone()).map_err(|e| e.to_string())?;
            }
            println!("Entry's \"{}\" attribute copied to the clipboard!", if totp { "totp" } else { "Password" });
            if timeout > 0 {
                println!("Clearing the clipboard in {timeout} seconds...");
                for i in (1..=timeout).rev() {
                    eprint!("\rClearing the clipboard in {i} seconds... ");
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
                if cb.get_text().map(|t| t == value).unwrap_or(true) {
                    let _ = cb.set_text(String::new());
                    let _ = cb.clear();
                }
                eprintln!("\rClipboard cleared!                         ");
            } else {
                println!("Press Ctrl+C to exit (clipboard stays owned while running).");
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(3600));
                }
            }
        }
        Cmd::Generate(g) => {
            let o = g.options();
            if !o.is_valid() {
                return Err("Invalid password generator after applying all options".into());
            }
            println!("{}", o.generate());
        }
        Cmd::Diceware { words, word_list } => {
            if let Some(wl) = word_list {
                let content = std::fs::read_to_string(&wl).map_err(|e| e.to_string())?;
                let list: Vec<&str> = content.lines().filter_map(|l| l.split_whitespace().last()).collect();
                if list.len() < 1000 {
                    eprintln!("Warning: the word list is short ({} words).", list.len());
                }
                use rand::Rng;
                let mut rng = rand::rngs::OsRng;
                let p: Vec<&str> = (0..words).map(|_| list[rng.gen_range(0..list.len())]).collect();
                println!("{}", p.join(" "));
            } else {
                let o = PassphraseOptions { word_count: words, separator: " ".into(), case: WordCase::Lower };
                println!("{}", o.generate());
            }
        }
        Cmd::Estimate { password, advanced } => {
            let pw = match password {
                Some(p) => p,
                None => {
                    let mut s = String::new();
                    std::io::stdin().read_to_string(&mut s).map_err(|e| e.to_string())?;
                    s.trim_end_matches(['\n', '\r']).to_string()
                }
            };
            let ent = health::entropy(&pw);
            println!("Length {}\tEntropy {:.3}\tLog10 {:.3}", pw.chars().count(), ent, ent / std::f64::consts::LOG2_10);
            if advanced {
                println!("Quality: {}", health::Quality::from_score(ent).label());
            }
        }
        Cmd::Analyze { db: a } => {
            let db = unlock(&a)?;
            println!("Evaluating database entries against password quality rules (offline)...");
            let items = health::health_report(&db, false);
            for it in &items {
                println!("{} ({}) [{}]: {}", it.title, it.path, it.quality.label(), it.reasons.join("; "));
            }
            if items.is_empty() {
                println!("No issues found.");
            }
        }
        Cmd::Export { db: a, format } => {
            let db = unlock(&a)?;
            let data = match format.to_lowercase().as_str() {
                "xml" => kdbx::export_xml(&db).map_err(|e| e.to_string())?,
                "csv" => kcsv::export(&db),
                f => return Err(format!("Unsupported format {f}")),
            };
            std::io::stdout().write_all(&data).map_err(|e| e.to_string())?;
        }
        Cmd::Import { file, database, set_key_file, set_password, format, quiet } => {
            if database.exists() {
                return Err(format!("File {} already exists.", database.display()));
            }
            let data = std::fs::read(&file).map_err(|e| e.to_string())?;
            let mut db = match format.to_lowercase().as_str() {
                "xml" => kdbx::import_xml(&data).map_err(|e| e.to_string())?,
                "csv" => {
                    let (d, m) = kcsv::parse(&data, b',', true).map_err(|e| e.to_string())?;
                    kcsv::build_database(&d, &m, 1, "")
                }
                f => return Err(format!("Unsupported format {f}")),
            };
            let mut key = CompositeKey::new();
            if set_password || set_key_file.is_none() {
                let p = new_password_prompt(quiet)?;
                key.set_password(Some(&p));
            }
            if let Some(kf) = &set_key_file {
                if !kf.exists() {
                    keerust::fsutil::write_private(kf, &keerust::format::keys::generate_keyfile()).map_err(|e| e.to_string())?;
                }
                key.set_keyfile(Some(kf)).map_err(|e| e.to_string())?;
            }
            db.key = key;
            let r = db.settings.kdf.benchmark(1000);
            db.settings.kdf.set_rounds(r);
            save(&mut db, &database)?;
            println!("Successfully imported database.");
        }
        Cmd::Merge { db: a, database2, same_credentials, key_file_from, no_password_from, dry_run } => {
            let mut db = unlock(&a)?;
            let other = if same_credentials {
                kdbx::open_file(&database2, &db.key).map_err(|e| e.to_string())?
            } else {
                unlock(&DbArgs { database: database2.clone(), key_file: key_file_from, no_password: no_password_from, quiet: a.quiet })?
            };
            let report = keerust::core::merge::merge(&mut db, &other);
            for c in &report.changes {
                println!("\t{c}");
            }
            if report.changes.is_empty() {
                println!("Database was not modified by merge operation.");
            } else if !dry_run {
                save(&mut db, &a.database)?;
                println!("Successfully merged {} into {}.", database2.display(), a.database.display());
            }
        }
        Cmd::AttachmentExport { db: a, entry, name, export_file, stdout } => {
            let db = unlock(&a)?;
            let id = find_entry(&db, &entry).ok_or_else(|| format!("Could not find entry with path {entry}."))?;
            let e = db.root.find_entry(id).unwrap();
            let at = e.attachments.iter().find(|x| x.name == name).ok_or_else(|| format!("Could not find attachment with name {name}."))?;
            match export_file.filter(|_| !stdout) {
                None => std::io::stdout().write_all(&at.data).map_err(|e| e.to_string())?,
                Some(f) => {
                    keerust::fsutil::write_private(&f, &at.data).map_err(|e| e.to_string())?;
                    println!("Successfully exported attachment {name} of entry {entry} to {}.", f.display());
                }
            }
        }
        Cmd::AttachmentImport { db: a, entry, name, import_file, force } => {
            let mut db = unlock(&a)?;
            let id = find_entry(&db, &entry).ok_or_else(|| format!("Could not find entry with path {entry}."))?;
            let data = std::fs::read(&import_file).map_err(|e| e.to_string())?;
            let mut e = db.root.find_entry(id).unwrap().clone();
            if e.attachments.iter().any(|x| x.name == name) {
                if !force {
                    return Err(format!("Attachment {name} already exists for entry {entry}."));
                }
                e.attachments.retain(|x| x.name != name);
            }
            e.attachments.push(Attachment { name: name.clone(), data });
            db.update_entry(e);
            save(&mut db, &a.database)?;
            println!("Successfully imported attachment {} as {name} to entry {entry}.", import_file.display());
        }
        Cmd::AttachmentRm { db: a, entry, name } => {
            let mut db = unlock(&a)?;
            let id = find_entry(&db, &entry).ok_or_else(|| format!("Could not find entry with path {entry}."))?;
            let mut e = db.root.find_entry(id).unwrap().clone();
            if !e.attachments.iter().any(|x| x.name == name) {
                return Err(format!("Could not find attachment with name {name}."));
            }
            e.attachments.retain(|x| x.name != name);
            db.update_entry(e);
            save(&mut db, &a.database)?;
            println!("Successfully removed attachment {name} from entry {entry}.");
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    keerust::hardening::harden_process();
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
