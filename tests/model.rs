//! Model behaviour: recycle bin, history limits, moves, search syntax, references, merge, tags.

use keerust::core::merge::merge;
use keerust::core::model::*;
use keerust::core::search::search;

fn db_with_entries() -> (Database, uuid::Uuid, uuid::Uuid) {
    let mut db = Database::new("t");
    let mut g = Group::new("Email");
    let gid = g.uuid;
    let mut e = Entry::new();
    e.set_value(TITLE, "Gmail");
    e.set_value(USERNAME, "alice@gmail.com");
    e.set_value(PASSWORD, "correct horse battery staple");
    e.tags = vec!["mail".into()];
    let eid = e.uuid;
    g.entries.push(e);
    db.root.groups.push(g);
    (db, gid, eid)
}

#[test]
fn recycle_then_delete() {
    let (mut db, _, eid) = db_with_entries();
    assert!(!db.delete_entry(eid, false)); // moved to recycle bin
    assert!(db.is_entry_recycled(eid));
    assert_eq!(db.recycle_bin().unwrap().entries.len(), 1);
    assert!(db.delete_entry(eid, false)); // permanent now
    assert!(db.root.find_entry(eid).is_none());
    assert!(db.deleted_objects.iter().any(|d| d.uuid == eid));
}

#[test]
fn history_on_update_and_limits() {
    let (mut db, _, eid) = db_with_entries();
    db.meta.history_max_items = 3;
    for i in 0..5 {
        let mut e = db.root.find_entry(eid).unwrap().clone();
        e.set_value(PASSWORD, &format!("pw{i}"));
        db.update_entry(e);
    }
    let e = db.root.find_entry(eid).unwrap();
    assert_eq!(e.password(), "pw4");
    assert_eq!(e.history.len(), 3);
    assert_eq!(e.history.last().unwrap().password(), "pw3");
    // unchanged update does not create history
    let same = e.clone();
    db.update_entry(same);
    assert_eq!(db.root.find_entry(eid).unwrap().history.len(), 3);
}

#[test]
fn move_entry_and_group() {
    let (mut db, gid, eid) = db_with_entries();
    let mut other = Group::new("Other");
    let oid = other.uuid;
    other.groups.push(Group::new("Child"));
    db.root.groups.push(other);
    assert!(db.move_entry(eid, oid));
    assert_eq!(db.root.entry_parent(eid), Some(oid));
    assert_eq!(db.root.find_entry(eid).unwrap().previous_parent, Some(gid));
    // cannot move a group into its own child
    let child = db.root.find_group(oid).unwrap().groups[0].uuid;
    assert!(!db.move_group(oid, child));
    assert!(db.move_group(gid, oid));
    assert_eq!(db.root.group_parent(gid), Some(oid));
}

#[test]
fn search_syntax() {
    let (db, _, _) = db_with_entries();
    let r = db.root.uuid;
    assert_eq!(search(&db, r, "gmail", false).len(), 1);
    assert_eq!(search(&db, r, "user:alice", false).len(), 1);
    assert_eq!(search(&db, r, "-gmail", false).len(), 0);
    assert_eq!(search(&db, r, "tag:mail", false).len(), 1);
    assert_eq!(search(&db, r, "+Gmail", false).len(), 1);
    assert_eq!(search(&db, r, "+gmail", false).len(), 0);
    assert_eq!(search(&db, r, "g*l", false).len(), 1);
    assert_eq!(search(&db, r, "group:Email", false).len(), 1);
    assert_eq!(search(&db, r, "pw:horse", false).len(), 1);
    assert_eq!(search(&db, r, "is:expired", false).len(), 0);
}

#[test]
fn references_resolve() {
    let (mut db, gid, eid) = db_with_entries();
    let mut r = Entry::new();
    r.set_value(TITLE, "Ref");
    r.set_value(PASSWORD, &format!("{{REF:P@I:{}}}", eid.simple().to_string().to_uppercase()));
    r.set_value(USERNAME, "{REF:U@T:Gmail}");
    db.root.find_group_mut(gid).unwrap().entries.push(r.clone());
    assert_eq!(db.resolve(&r, r.password()), "correct horse battery staple");
    assert_eq!(db.resolve(&r, r.username()), "alice@gmail.com");
    assert_eq!(db.resolve(&r, "{TITLE}-{USERNAME}"), "Ref-{REF:U@T:Gmail}".replace("{REF:U@T:Gmail}", "alice@gmail.com"));
}

#[test]
fn merge_newer_wins_and_new_entries_added() {
    let (mut a, gid, eid) = db_with_entries();
    let mut b = a.clone();
    // b changes the password later
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let mut e = b.root.find_entry(eid).unwrap().clone();
    e.set_value(PASSWORD, "newer");
    b.update_entry(e);
    let mut n = Entry::new();
    n.set_value(TITLE, "Only in B");
    b.root.find_group_mut(gid).unwrap().entries.push(n);
    let rep = merge(&mut a, &b);
    assert!(!rep.changes.is_empty());
    assert_eq!(a.root.find_entry(eid).unwrap().password(), "newer");
    assert!(a.root.all_entries().iter().any(|e| e.title() == "Only in B"));
}

#[test]
fn reference_cycle_does_not_overflow() {
    let (mut db, gid, _) = db_with_entries();
    let mut a = Entry::new();
    let mut b = Entry::new();
    let (ida, idb) = (a.uuid.simple().to_string(), b.uuid.simple().to_string());
    a.set_value(PASSWORD, &format!("{{REF:P@I:{idb}}}"));
    b.set_value(PASSWORD, &format!("{{REF:P@I:{ida}}}"));
    let g = db.root.find_group_mut(gid).unwrap();
    g.entries.push(a.clone());
    g.entries.push(b);
    // Must terminate (previously recursed until the stack overflowed).
    let _ = db.resolve(&a, a.password());
}

#[test]
fn merge_does_not_resurrect_deleted_entries() {
    let (mut target, _, eid) = db_with_entries();
    let source = target.clone();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert!(target.delete_entry(eid, true));
    merge(&mut target, &source);
    assert!(target.root.find_entry(eid).is_none());
}

#[test]
fn tags_are_deduplicated() {
    assert_eq!(parse_tags("a; b, a ;;b ; c"), vec!["a", "b", "c"]);
}

#[test]
fn entropy_cache_matches_uncached_and_survives_clearing() {
    use keerust::core::health::{clear_entropy_cache, entropy, entropy_cached};
    for pw in ["", "password", "correct horse battery staple", "Tr0ub4dor&3"] {
        assert_eq!(entropy_cached(pw), entropy(pw));
        clear_entropy_cache();
        assert_eq!(entropy_cached(pw), entropy(pw));
    }
}
