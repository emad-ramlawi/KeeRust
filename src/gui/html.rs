//! HTML export (similar to KeePassXC's "Export to HTML").

use keerust::core::model::*;

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

pub fn export(db: &Database) -> String {
    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html><head><meta charset=\"UTF-8\">\n");
    out.push_str(&format!("<title>{}</title>\n", esc(&db.display_name())));
    out.push_str("<style>body{font-family:sans-serif;margin:2em}h1{font-size:1.6em}h2{font-size:1.2em;margin-top:1.6em;border-bottom:1px solid #507f1f}\
table{border-collapse:collapse;width:100%;margin:.5em 0 1em}th{text-align:left;width:9em;vertical-align:top;color:#507f1f}td,th{padding:3px 6px;border-bottom:1px solid #ddd}\
pre{white-space:pre-wrap;margin:0;font-family:inherit}.entry{margin-bottom:1em}</style></head><body>\n");
    out.push_str(&format!("<h1>{}</h1>\n", esc(&db.display_name())));
    if !db.meta.database_description.is_empty() {
        out.push_str(&format!("<p>{}</p>\n", esc(&db.meta.database_description)));
    }
    fn walk(db: &Database, g: &Group, path: &str, out: &mut String) {
        if Some(g.uuid) == db.meta.recycle_bin_uuid {
            return;
        }
        let p = if path.is_empty() { g.name.clone() } else { format!("{path} / {}", g.name) };
        if !g.entries.is_empty() {
            out.push_str(&format!("<h2>{}</h2>\n", esc(&p)));
            for e in &g.entries {
                out.push_str("<table class=\"entry\">\n");
                out.push_str(&format!("<tr><th>Title</th><td><b>{}</b></td></tr>\n", esc(e.title())));
                for (k, label) in [(USERNAME, "Username"), (PASSWORD, "Password"), (URL, "URL")] {
                    let v = e.get(k);
                    if !v.is_empty() {
                        if k == URL {
                            out.push_str(&format!("<tr><th>{label}</th><td><a href=\"{0}\">{0}</a></td></tr>\n", esc(v)));
                        } else {
                            out.push_str(&format!("<tr><th>{label}</th><td><code>{}</code></td></tr>\n", esc(v)));
                        }
                    }
                }
                if let Some(t) = keerust::core::totp::TotpSettings::from_entry(e) {
                    out.push_str(&format!("<tr><th>TOTP</th><td><code>{}</code></td></tr>\n", esc(&t.to_uri(e.title(), e.username()))));
                }
                if !e.notes().is_empty() {
                    out.push_str(&format!("<tr><th>Notes</th><td><pre>{}</pre></td></tr>\n", esc(e.notes())));
                }
                for a in e.custom_attributes() {
                    if a.key == "otp" || a.key.starts_with("TOTP ") {
                        continue;
                    }
                    out.push_str(&format!("<tr><th>{}</th><td><pre>{}</pre></td></tr>\n", esc(&a.key), esc(&a.value)));
                }
                out.push_str("</table>\n");
            }
        }
        for sg in &g.groups {
            walk(db, sg, &p, out);
        }
    }
    walk(db, &db.root, "", &mut out);
    out.push_str("</body></html>\n");
    out
}
