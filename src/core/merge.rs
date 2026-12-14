//! Database merge (KeePassXC "Merge from database…", synchronize mode).

use std::collections::HashMap;
use uuid::Uuid;

use super::model::*;

#[derive(Default, Debug)]
/// What a merge changed.
pub struct MergeReport {
    /// One human-readable line per change, shown after merging.
    pub changes: Vec<String>,
}

fn merge_history(target: &mut Entry, other: &Entry, max_items: i32, max_size: i64) {
    let mut all: Vec<Entry> = target.history.clone();
    for h in &other.history {
        if !all.iter().any(|x| x.times.last_modification == h.times.last_modification) {
            all.push(h.clone());
        }
    }
    all.sort_by_key(|h| h.times.last_modification);
    target.history = all;
    target.truncate_history(max_items, max_size);
}

/// Merge `source` into `target`. Newer entries win; older states go to history.
pub fn merge(target: &mut Database, source: &Database) -> MergeReport {
    let mut report = MergeReport::default();
    let (mi, ms) = (target.meta.history_max_items, target.meta.history_max_size);

    // 1. Groups: create missing groups (same parent structure), update newer group properties.
    fn walk_groups(src: &Group, parent: Option<Uuid>, target: &mut Database, report: &mut MergeReport, root_map: Uuid) {
        let tgt_parent = parent.unwrap_or(root_map);
        let target_uuid = if parent.is_none() { root_map } else { src.uuid };
        if parent.is_some() {
            match target.root.find_group_mut(src.uuid) {
                Some(g) => {
                    if src.times.last_modification > g.times.last_modification {
                        g.name = src.name.clone();
                        g.notes = src.notes.clone();
                        g.icon_id = src.icon_id;
                        g.custom_icon = src.custom_icon;
                        g.times = src.times.clone();
                        report.changes.push(format!("Synchronizing from newer source group: {}", src.name));
                    }
                }
                None => {
                    let mut ng = src.clone();
                    ng.groups.clear();
                    ng.entries.clear();
                    if let Some(p) = target.root.find_group_mut(tgt_parent) {
                        p.groups.push(ng);
                    } else {
                        target.root.groups.push(ng);
                    }
                    report.changes.push(format!("Creating missing group: {}", src.name));
                }
            }
        }
        for sg in &src.groups {
            walk_groups(sg, Some(target_uuid), target, report, root_map);
        }
    }
    let troot = target.root.uuid;
    walk_groups(&source.root, None, target, &mut report, troot);

    // 2. Entries
    let mut src_parent: HashMap<Uuid, Uuid> = HashMap::new();
    for g in source.root.all_groups() {
        for e in &g.entries {
            src_parent.insert(e.uuid, if g.uuid == source.root.uuid { troot } else { g.uuid });
        }
    }
    for se in source.root.all_entries() {
        let dest_group = src_parent.get(&se.uuid).copied().unwrap_or(troot);
        match target.root.find_entry(se.uuid).cloned() {
            None => {
                // Don't resurrect entries that were deleted here after their last change.
                let deleted_here =
                    target.deleted_objects.iter().any(|d| d.uuid == se.uuid && d.deletion_time >= se.times.last_modification);
                if deleted_here {
                    continue;
                }
                if let Some(g) = target.root.find_group_mut(dest_group) {
                    g.entries.push(se.clone());
                } else {
                    target.root.entries.push(se.clone());
                }
                report.changes.push(format!("Creating missing entry: {}", se.title()));
            }
            Some(te) => {
                if se.times.last_modification > te.times.last_modification {
                    let mut ne = se.clone();
                    ne.history = te.history.clone();
                    ne.history.push(te.snapshot());
                    merge_history(&mut ne, se, mi, ms);
                    if let Some(e) = target.root.find_entry_mut(se.uuid) {
                        *e = ne;
                    }
                    // Location change
                    if se.times.location_changed > te.times.location_changed {
                        target.move_entry(se.uuid, dest_group);
                    }
                    report.changes.push(format!("Synchronizing from newer source: {}", se.title()));
                } else if se.times.last_modification < te.times.last_modification {
                    if let Some(e) = target.root.find_entry_mut(se.uuid) {
                        let before = e.history.len();
                        let mut src_as_hist = se.clone();
                        src_as_hist.history.clear();
                        let mut tmp = se.clone();
                        tmp.history.push(src_as_hist);
                        merge_history(e, &tmp, mi, ms);
                        if e.history.len() != before {
                            report.changes.push(format!("Synchronizing from older source: {}", se.title()));
                        }
                    }
                } else if se != &te {
                    if let Some(e) = target.root.find_entry_mut(se.uuid) {
                        merge_history(e, se, mi, ms);
                    }
                }
            }
        }
    }

    // 3. Deletions
    for d in &source.deleted_objects {
        if let Some(e) = target.root.find_entry(d.uuid) {
            if e.times.last_modification < d.deletion_time {
                let t = e.title().to_string();
                target.root.remove_entry(d.uuid);
                report.changes.push(format!("Deleting child entry: {t}"));
            }
        } else if let Some(g) = target.root.find_group(d.uuid) {
            if g.times.last_modification < d.deletion_time && g.entries.is_empty() && g.groups.is_empty() {
                let n = g.name.clone();
                target.root.remove_group(d.uuid);
                report.changes.push(format!("Deleting child group: {n}"));
            }
        }
        if !target.deleted_objects.iter().any(|x| x.uuid == d.uuid) {
            target.deleted_objects.push(d.clone());
        }
    }

    // 4. Custom icons
    for ci in &source.meta.custom_icons {
        if target.meta.custom_icon(ci.uuid).is_none() {
            target.meta.custom_icons.push(ci.clone());
            report.changes.push("Adding missing icon".into());
        }
    }
    // 5. Metadata custom data (newer wins)
    for cd in &source.meta.custom_data {
        match target.meta.custom_data.iter_mut().find(|c| c.key == cd.key) {
            Some(t) => {
                if cd.last_modified > t.last_modified {
                    *t = cd.clone();
                }
            }
            None => target.meta.custom_data.push(cd.clone()),
        }
    }
    report
}
