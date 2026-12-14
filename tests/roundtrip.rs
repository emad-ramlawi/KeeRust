//! KDBX round trips for every cipher/KDF combination, XML export/import, key files and limits.

use keerust::core::model::*;
use keerust::core::totp::TotpSettings;
use keerust::crypto::{Cipher, Kdf};
use keerust::format::kdbx;
use keerust::format::keys::CompositeKey;

fn sample_db() -> Database {
    let mut db = Database::new("Interop Test");
    db.meta.database_description = "desc".into();
    let mut g = Group::new("Sub Group");
    let mut e = Entry::new();
    e.set_value(TITLE, "Entry One");
    e.set_value(USERNAME, "user1");
    e.set_value(PASSWORD, "pässwörd \"<&>\" 🔐");
    e.set_value(URL, "https://example.org");
    e.set_value(NOTES, "  leading and trailing spaces  \nsecond line");
    e.set("Custom", "custom value", false);
    e.set("Secret", "protected custom", true);
    e.tags = vec!["work".into(), "mail".into()];
    e.attachments.push(Attachment { name: "a.bin".into(), data: (0..=255u8).collect() });
    TotpSettings::parse("otpauth://totp/x:y?secret=JBSWY3DPEHPK3PXP", None).unwrap().apply_to(&mut e);
    let mut old = e.clone();
    old.set_value(PASSWORD, "old password");
    e.history.push(old.snapshot());
    g.entries.push(e);
    db.root.groups.push(g);
    db.key = CompositeKey::new().with_password("test");
    db
}

fn combos() -> Vec<(&'static str, Cipher, Kdf)> {
    let fast_argon = |id| Kdf::Argon2 { id, salt: vec![1; 32], memory: 1024 * 1024, iterations: 2, parallelism: 2, version: 0x13 };
    vec![
        ("aes_argon2id", Cipher::Aes256, fast_argon(true)),
        ("aes_argon2d", Cipher::Aes256, fast_argon(false)),
        ("twofish_argon2id", Cipher::Twofish, fast_argon(true)),
        ("chacha_argon2id", Cipher::ChaCha20, fast_argon(true)),
        ("aes_aeskdf4", Cipher::Aes256, Kdf::Aes { rounds: 1000, seed: vec![2; 32], kdbx4: true }),
        ("aes_kdbx3", Cipher::Aes256, Kdf::Aes { rounds: 1000, seed: vec![2; 32], kdbx4: false }),
        ("twofish_kdbx3", Cipher::Twofish, Kdf::Aes { rounds: 1000, seed: vec![2; 32], kdbx4: false }),
    ]
}

#[test]
fn roundtrip_all_formats() {
    let out_dir = std::env::var("KPX_INTEROP_DIR").ok();
    for (name, cipher, kdf) in combos() {
        let mut db = sample_db();
        db.settings.cipher = cipher;
        db.settings.kdf = kdf;
        let bytes = kdbx::save(&mut db).unwrap();
        if let Some(d) = &out_dir {
            std::fs::write(format!("{d}/{name}.kdbx"), &bytes).unwrap();
        }
        let back = kdbx::open(&bytes, &CompositeKey::new().with_password("test")).unwrap();
        assert!(kdbx::open(&bytes, &CompositeKey::new().with_password("wrong")).is_err(), "{name}");
        assert_eq!(back.meta.database_name, "Interop Test");
        assert_eq!(back.root.groups[0].name, "Sub Group");
        let a = &db.root.groups[0].entries[0];
        let b = &back.root.groups[0].entries[0];
        assert_eq!(a.attributes, b.attributes, "{name}");
        assert_eq!(a.attachments, b.attachments, "{name}");
        assert_eq!(a.tags, b.tags);
        assert_eq!(a.times, b.times, "{name}");
        assert_eq!(b.history.len(), 1);
        assert_eq!(b.history[0].password(), "old password");
        assert!(b.has_totp());
        assert_eq!(back.settings.cipher, cipher);
    }
}

#[test]
fn xml_export_import() {
    let db = sample_db();
    let xml = kdbx::export_xml(&db).unwrap();
    let back = kdbx::import_xml(&xml).unwrap();
    assert_eq!(back.root.groups[0].entries[0].attributes, db.root.groups[0].entries[0].attributes);
    assert_eq!(back.root.groups[0].entries[0].attachments, db.root.groups[0].entries[0].attachments);
}

#[test]
fn keyfile_only_and_combined() {
    let kf = keerust::format::keys::generate_keyfile();
    let mut key = CompositeKey::new();
    key.set_keyfile_bytes(&kf).unwrap();
    let mut db = sample_db();
    db.settings.kdf = Kdf::Aes { rounds: 100, seed: vec![0; 32], kdbx4: true };
    db.key = key.clone();
    let bytes = kdbx::save(&mut db).unwrap();
    assert!(kdbx::open(&bytes, &key).is_ok());
    let mut both = key.clone();
    both.set_password(Some("x"));
    assert!(kdbx::open(&bytes, &both).is_err());
}

#[test]
fn invalid_xml_chars_are_stripped_on_save() {
    let mut db = sample_db();
    db.settings.kdf = Kdf::Aes { rounds: 10, seed: vec![0; 32], kdbx4: true };
    let e = &mut db.root.groups[0].entries[0];
    e.set_value(NOTES, "bell\u{7}tab\tok");
    e.set_value(TITLE, "ctrl\u{1}title");
    let bytes = kdbx::save(&mut db).unwrap();
    let back = kdbx::open(&bytes, &CompositeKey::new().with_password("test")).unwrap();
    let b = &back.root.groups[0].entries[0];
    assert_eq!(b.notes(), "belltab\tok");
    assert_eq!(b.title(), "ctrltitle");
}

#[test]
fn absurd_argon2_parameters_are_rejected() {
    let kdf = Kdf::Argon2 { id: true, salt: vec![1; 32], memory: 1 << 62, iterations: 1, parallelism: 1, version: 0x13 };
    assert!(kdf.transform(&[0; 32]).is_err());
    let kdf = Kdf::Argon2 { id: true, salt: vec![1; 32], memory: 1 << 20, iterations: u64::MAX, parallelism: 1, version: 0x13 };
    assert!(kdf.transform(&[0; 32]).is_err());
}
