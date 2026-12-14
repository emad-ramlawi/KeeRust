//! Database browse view: group tree, tags, entry table and preview panel.

use std::time::{Duration, Instant};

use egui::{Align, Context, Layout, RichText, Sense, Ui, Vec2};
use egui_extras::{Column, TableBuilder};
use uuid::Uuid;

use super::app::*;
use super::icons::Icons;
use super::widgets::{self, fmt_time, MsgKind};
use keerust::config::Config;
use keerust::core::model::*;
use keerust::core::totp::TotpSettings;

#[derive(Clone)]
struct DragEntries(Vec<Uuid>);
#[derive(Clone)]
struct DragGroup(Uuid);
#[derive(Clone)]
struct DragColumn(Col);

/// Entries shown in the table (search results or the selected group), sorted.
pub fn visible_entries(o: &OpenDb, cfg: &Config) -> Vec<Uuid> {
    let db = &o.db;
    let mut list: Vec<&Entry> = if o.search.trim().is_empty() {
        db.root.find_group(o.group).map(|g| g.entries.iter().collect()).unwrap_or_default()
    } else {
        let base = if cfg.search_limit_to_group { o.group } else { db.root.uuid };
        keerust::core::search::search(db, base, o.search.trim(), cfg.search_case_sensitive)
    };
    if let Some((col, asc)) = o.sort {
        let text = |s: &str| s.to_lowercase();
        let group_name = |e: &Entry| db.root.entry_parent(e.uuid).and_then(|g| db.root.find_group(g)).map(|g| text(&g.name));
        list.sort_by(|a, b| {
            let ord = match col {
                Col::Title => text(a.title()).cmp(&text(b.title())),
                Col::Username => text(a.username()).cmp(&text(b.username())),
                Col::Password => a.password().cmp(b.password()),
                Col::Url => text(a.url()).cmp(&text(b.url())),
                Col::Notes => text(a.notes()).cmp(&text(b.notes())),
                // Entries that never expire sort last.
                Col::Expires => (!a.times.expires, a.times.expiry).cmp(&(!b.times.expires, b.times.expiry)),
                Col::Created => a.times.creation.cmp(&b.times.creation),
                Col::Modified => a.times.last_modification.cmp(&b.times.last_modification),
                Col::Accessed => a.times.last_access.cmp(&b.times.last_access),
                Col::Attachments => a.attachments.len().cmp(&b.attachments.len()),
                Col::Size => a.approx_size().cmp(&b.approx_size()),
                Col::Totp => a.has_totp().cmp(&b.has_totp()),
                Col::Group => group_name(a).cmp(&group_name(b)),
            };
            if asc {
                ord
            } else {
                ord.reverse()
            }
        });
    }
    list.into_iter().map(|e| e.uuid).collect()
}

fn group_path_string(db: &Database, g: Uuid) -> String {
    db.root.path_to(g).map(|p| p.join(" › ")).unwrap_or_default()
}

impl KpApp {
    pub fn draw_database(&mut self, ctx: &Context) {
        let cur = self.cur;
        let kind = match self.tabs[cur].open().map(|o| &o.view) {
            Some(View::Browse) => 0,
            Some(View::EditEntry(_)) => 1,
            Some(View::EditGroup(_)) => 2,
            Some(View::Settings(_)) => 3,
            Some(View::Reports(_)) => 4,
            None => return,
        };
        // Per-database message bar
        let msg = self.tabs[cur].open().and_then(|o| o.message.clone());
        if let Some((text, k, t)) = msg {
            let ttl = if k == MsgKind::Error || k == MsgKind::Warning { 15 } else { 5 };
            if t.elapsed() > Duration::from_secs(ttl) {
                if let Some(o) = self.tabs[cur].open_mut() {
                    o.message = None;
                }
            } else {
                egui::TopBottomPanel::top("db-message").show(ctx, |ui| {
                    ui.add_space(3.0);
                    if widgets::message_banner(ui, &mut self.icons, k, &text) {
                        if let Some(o) = self.tabs[cur].open_mut() {
                            o.message = None;
                        }
                    }
                    ui.add_space(3.0);
                });
                ctx.request_repaint_after(Duration::from_millis(500));
            }
        }
        match kind {
            0 => self.draw_browse(ctx),
            1 => self.draw_entry_editor(ctx),
            2 => self.draw_group_editor(ctx),
            3 => self.draw_db_settings(ctx),
            _ => self.draw_reports(ctx),
        }
    }

    fn draw_browse(&mut self, ctx: &Context) {
        let cur = self.cur;
        let cfg = self.cfg.clone();
        let Self { tabs, icons, actions, cfg: saved, columns_epoch, .. } = self;
        let Some(o) = tabs[cur].open_mut() else { return };

        // ---------------- Left: groups + tags ----------------
        let groups = egui::SidePanel::left("groups-panel")
            .resizable(true)
            .default_width(cfg.window.groups_width)
            .width_range(140.0..=600.0)
            .frame(egui::Frame::side_top_panel(&ctx.style()).inner_margin(egui::Margin::same(4)))
            .show(ctx, |ui| {
                let total_h = ui.available_height();
                let tags_h = if cfg.show_tags_view { (total_h * 0.28).clamp(110.0, 260.0) } else { 0.0 };
                egui::Frame::new()
                    .fill(ui.visuals().extreme_bg_color)
                    .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                    .corner_radius(3.0)
                    .show(ui, |ui| {
                        ui.set_height(total_h - tags_h - if cfg.show_tags_view { 8.0 } else { 0.0 });
                        ui.set_width(ui.available_width());
                        egui::ScrollArea::both().id_salt("group-tree").auto_shrink([false, false]).show(ui, |ui| {
                            let mut toggles = vec![];
                            let mut clicked = None;
                            group_row(ui, icons, &o.db, &o.db.root, 0, o.group, &mut clicked, &mut toggles, actions);
                            if let Some(g) = clicked {
                                o.group = g;
                                o.search.clear();
                                o.selected.clear();
                            }
                            for t in toggles {
                                if let Some(g) = o.db.root.find_group_mut(t) {
                                    g.is_expanded = !g.is_expanded;
                                }
                            }
                        });
                    });
                if cfg.show_tags_view {
                    ui.add_space(6.0);
                    egui::Frame::new()
                        .fill(ui.visuals().extreme_bg_color)
                        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                        .corner_radius(3.0)
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.set_height(tags_h - 4.0);
                            egui::ScrollArea::vertical().id_salt("tags-view").auto_shrink([false, false]).show(ui, |ui| {
                                ui.label(RichText::new("Searches and Tags").strong().size(12.5));
                                let item = |ui: &mut Ui, icons: &mut Icons, icon: &str, label: &str, query: &str, o: &mut OpenDb| {
                                    let active = o.search == query;
                                    let r = ui.add(
                                        egui::Button::image_and_text(icons.action(ui.ctx(), icon, 14.0), label)
                                            .frame(false)
                                            .selected(active),
                                    );
                                    if r.clicked() {
                                        o.search = if active { String::new() } else { query.to_string() };
                                        o.last_search_input = Instant::now();
                                        o.selected.clear();
                                    }
                                };
                                if !o.search.is_empty() {
                                    let r = ui.add(
                                        egui::Button::image_and_text(
                                            icons.action(ui.ctx(), "edit-clear-locationbar-rtl", 14.0),
                                            "Clear Search",
                                        )
                                        .frame(false),
                                    );
                                    if r.clicked() {
                                        o.search.clear();
                                    }
                                }
                                item(ui, icons, "database-search", "All Entries", "*", o);
                                item(ui, icons, "entry-expire", "Expired", "is:expired", o);
                                item(ui, icons, "health", "Weak Passwords", "is:weak", o);
                                item(ui, icons, "totp", "TOTP Entries", "has:totp", o);
                                let tags = o.db.all_tags();
                                if !tags.is_empty() {
                                    ui.separator();
                                }
                                for t in tags {
                                    let q = if t.contains(' ') { format!("tag:\"{t}\"") } else { format!("tag:{t}") };
                                    item(ui, icons, "tag", &t, &q, o);
                                }
                            });
                        });
                }
            });
        // Panel and column sizes are remembered between sessions (saved with the config on exit).
        saved.window.groups_width = groups.response.rect.width();

        // ---------------- Bottom: preview panel ----------------
        if cfg.show_preview_panel {
            let panel = egui::TopBottomPanel::bottom("preview-panel")
                .resizable(true)
                .default_height(cfg.window.preview_height)
                .height_range(110.0..=600.0)
                .show(ctx, |ui| {
                    // Fill the panel: egui remembers a bottom panel's height as its content height,
                    // which would otherwise undo resizing whenever the preview is short.
                    ui.set_min_height(ui.available_height());
                    ui.add_space(4.0);
                    preview(ui, icons, o, &cfg, actions);
                });
            saved.window.preview_height = panel.response.rect.height();
        }

        // ---------------- Center: entry table ----------------
        egui::CentralPanel::default().show(ctx, |ui| {
            let list = visible_entries(o, &cfg);
            // Enter in the search box selects the first result
            if std::mem::take(&mut o.select_first) {
                o.selected = list.first().copied().into_iter().collect();
                o.scroll_to_selected = true;
            }
            if !o.search.trim().is_empty() {
                ui.horizontal(|ui| {
                    ui.add(icons.action(ui.ctx(), "system-search", 16.0));
                    let scope = if cfg.search_limit_to_group {
                        format!(" in “{}”", o.db.root.find_group(o.group).map(|g| g.name.clone()).unwrap_or_default())
                    } else {
                        String::new()
                    };
                    ui.label(RichText::new(format!("Search Results ({}){scope}", list.len())).strong());
                });
            } else if let Some(g) = o.db.root.find_group(o.group) {
                ui.horizontal(|ui| {
                    ui.add(icons.item(ui.ctx(), &o.db, g.icon_id, g.custom_icon, 16.0));
                    ui.label(RichText::new(group_path_string(&o.db, o.group)).strong());
                    if g.times.is_expired() {
                        ui.colored_label(ui.visuals().error_fg_color, "(expired)");
                    }
                });
            }
            ui.add_space(2.0);
            for (col, w) in entry_table(ui, icons, o, &cfg, *columns_epoch, &list, actions) {
                saved.columns.widths.insert(col.key().to_string(), w.round());
            }
            // keyboard navigation
            if !ui.ctx().wants_keyboard_input() && !list.is_empty() {
                let (up, down, home, end, sel_all) = ui.input_mut(|i| {
                    (
                        i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp),
                        i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown),
                        i.consume_key(egui::Modifiers::NONE, egui::Key::Home),
                        i.consume_key(egui::Modifiers::NONE, egui::Key::End),
                        i.consume_key(egui::Modifiers::COMMAND, egui::Key::A),
                    )
                });
                let pos = o.selected.last().and_then(|u| list.iter().position(|x| x == u));
                let mut np = None;
                if down {
                    np = Some(pos.map(|p| (p + 1).min(list.len() - 1)).unwrap_or(0));
                }
                if up {
                    np = Some(pos.map(|p| p.saturating_sub(1)).unwrap_or(0));
                }
                if home {
                    np = Some(0);
                }
                if end {
                    np = Some(list.len() - 1);
                }
                if let Some(p) = np {
                    o.selected = vec![list[p]];
                    o.anchor = Some(p);
                    o.scroll_to_selected = true;
                }
                if sel_all {
                    o.selected = list.clone();
                }
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn group_row(
    ui: &mut Ui,
    icons: &mut Icons,
    db: &Database,
    g: &Group,
    depth: usize,
    selected: Uuid,
    clicked: &mut Option<Uuid>,
    toggles: &mut Vec<Uuid>,
    actions: &mut Vec<Action>,
) {
    let row_h = 22.0;
    let width = ui.available_width().max(160.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, row_h), Sense::click_and_drag());
    let v = ui.visuals().clone();
    let is_sel = g.uuid == selected;
    // Drop target highlighting
    let hover_entries = resp.dnd_hover_payload::<DragEntries>().is_some();
    let hover_group = resp.dnd_hover_payload::<DragGroup>().map(|p| p.0 != g.uuid).unwrap_or(false);
    if is_sel {
        ui.painter().rect_filled(rect, 2.0, v.selection.bg_fill);
    } else if hover_entries || hover_group {
        ui.painter().rect_stroke(rect.shrink(1.0), 2.0, egui::Stroke::new(2.0_f32, v.selection.bg_fill), egui::StrokeKind::Inside);
    } else if resp.hovered() {
        ui.painter().rect_filled(rect, 2.0, v.selection.bg_fill.gamma_multiply(0.18));
    }
    let x0 = rect.min.x + 4.0 + depth as f32 * 16.0;
    let text_color = if is_sel { v.selection.stroke.color } else { v.text_color() };
    // expander (Qt-style triangle)
    if !g.groups.is_empty() {
        let arrow_rect = egui::Rect::from_min_size(egui::pos2(x0, rect.min.y + 3.0), Vec2::splat(16.0));
        let c = arrow_rect.center();
        let pts = if g.is_expanded {
            vec![c + Vec2::new(-4.0, -2.0), c + Vec2::new(4.0, -2.0), c + Vec2::new(0.0, 3.0)]
        } else {
            vec![c + Vec2::new(-2.0, -4.0), c + Vec2::new(3.0, 0.0), c + Vec2::new(-2.0, 4.0)]
        };
        ui.painter().add(egui::Shape::convex_polygon(pts, text_color.gamma_multiply(0.8), egui::Stroke::NONE));
        if resp.clicked() {
            if let Some(p) = ui.ctx().pointer_interact_pos() {
                if arrow_rect.contains(p) {
                    toggles.push(g.uuid);
                }
            }
        }
    }
    let icon_rect = egui::Rect::from_min_size(egui::pos2(x0 + 18.0, rect.min.y + 3.0), Vec2::splat(16.0));
    icons.item(ui.ctx(), db, g.icon_id, g.custom_icon, 16.0).paint_at(ui, icon_rect);
    let name = if depth == 0 && g.name.is_empty() { "Root" } else { g.name.as_str() };
    ui.painter().text(
        egui::pos2(x0 + 40.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        name,
        egui::FontId::proportional(13.5),
        if g.times.is_expired() { v.error_fg_color } else { text_color },
    );
    if resp.clicked() || resp.secondary_clicked() {
        let on_arrow = ui.ctx().pointer_interact_pos().map(|p| p.x < x0 + 16.0 && !g.groups.is_empty()).unwrap_or(false);
        if !on_arrow {
            *clicked = Some(g.uuid);
        }
    }
    if resp.double_clicked() && !g.groups.is_empty() {
        toggles.push(g.uuid);
    }
    // Drag a group
    if depth > 0 && resp.drag_started() {
        egui::DragAndDrop::set_payload(ui.ctx(), DragGroup(g.uuid));
    }
    if let Some(p) = resp.dnd_release_payload::<DragEntries>() {
        actions.push(Action::MoveEntries(p.0.clone(), g.uuid));
    }
    if let Some(p) = resp.dnd_release_payload::<DragGroup>() {
        if p.0 != g.uuid {
            actions.push(Action::MoveGroup(p.0, g.uuid));
        }
    }
    let is_rb = Some(g.uuid) == db.meta.recycle_bin_uuid;
    resp.context_menu(|ui| {
        *clicked = Some(g.uuid);
        let mut item = |ui: &mut Ui, icon: &str, label: &str, enabled: bool, a: Action| {
            if ui.add_enabled(enabled, egui::Button::image_and_text(icons.action(ui.ctx(), icon, 16.0), label)).clicked() {
                actions.push(a);
                ui.close_menu();
            }
        };
        item(ui, "group-new", "New Group…", true, Action::NewGroup);
        item(ui, "group-edit", "Edit Group…", true, Action::EditGroup);
        item(ui, "group-delete", "Delete Group…", depth > 0, Action::DeleteGroup);
        if is_rb {
            item(ui, "group-empty-trash", "Empty Recycle Bin…", true, Action::EmptyRecycleBin);
        }
        ui.separator();
        item(ui, "entry-new", "New Entry…", !is_rb, Action::NewEntry);
        ui.separator();
        item(ui, "sort-alphabetical-ascending", "Sort A-Z", !g.groups.is_empty(), Action::SortGroups(true));
        item(ui, "sort-alphabetical-descending", "Sort Z-A", !g.groups.is_empty(), Action::SortGroups(false));
    });
    if g.is_expanded {
        for sg in &g.groups {
            group_row(ui, icons, db, sg, depth + 1, selected, clicked, toggles, actions);
        }
    }
}

/// Draw the entry list. Returns the current widths of the resizable columns.
fn entry_table(
    ui: &mut Ui,
    icons: &mut Icons,
    o: &mut OpenDb,
    cfg: &Config,
    epoch: u32,
    list: &[Uuid],
    actions: &mut Vec<Action>,
) -> Vec<(Col, f32)> {
    let searching = !o.search.trim().is_empty();
    // User's column order; the Group column is always shown in search results.
    let mut cols: Vec<Col> =
        Col::ordered(&cfg.columns).into_iter().filter(|c| c.shown(&cfg.columns) || (*c == Col::Group && searching)).collect();
    if cols.is_empty() {
        cols.push(Col::Title);
    }
    let row_h = if cfg.compact_mode { 20.0 } else { 24.0 };
    let scroll_to = if o.scroll_to_selected { o.selected.last().and_then(|u| list.iter().position(|x| x == u)) } else { None };
    o.scroll_to_selected = false;

    let available = ui.available_width();
    let layout_key: Vec<&str> = cols.iter().map(|c| c.key()).collect();
    let mut table = TableBuilder::new(ui)
        .id_salt(("entry-table", layout_key, epoch))
        .striped(true)
        .resizable(true)
        .sense(Sense::click_and_drag())
        .cell_layout(Layout::left_to_right(Align::Center))
        .min_scrolled_height(0.0)
        .auto_shrink([false, false]);
    if let Some(r) = scroll_to {
        table = table.scroll_to_row(r, Some(Align::Center));
    }
    // Columns the user has not sized yet get default widths, scaled down so that the last column
    // (which fills the remaining space) stays visible.
    let default_width = |c: &Col| match c {
        Col::Title => 200.0,
        Col::Username => 160.0,
        Col::Password => 110.0,
        Col::Url => 200.0,
        Col::Notes => 160.0,
        Col::Attachments | Col::Totp => 44.0,
        Col::Size => 70.0,
        Col::Group => 120.0,
        _ => 130.0,
    };
    let saved = |c: &Col| cfg.columns.widths.get(c.key()).copied();
    let resizable = &cols[..cols.len() - 1];
    let user_total: f32 = resizable.iter().filter_map(saved).sum();
    let default_total: f32 = resizable.iter().filter(|c| saved(c).is_none()).map(default_width).sum();
    let room = available - user_total - 120.0;
    let scale = if default_total > 0.0 { (room / default_total).clamp(0.4, 1.0) } else { 1.0 };
    for (i, col) in cols.iter().enumerate() {
        let last = i == cols.len() - 1;
        let w = saved(col).unwrap_or(default_width(col) * scale);
        table =
            table.column(if last { Column::remainder().at_least(40.0).clip(true) } else { Column::initial(w).at_least(30.0).clip(true) });
    }
    let mut sort_change = None;
    let mut row_clicked: Option<(usize, egui::Modifiers)> = None;
    let mut row_double: Option<(usize, Col)> = None;
    let mut drag_started: Option<usize> = None;
    let mut ctx_menu_row: Option<usize> = None;
    let mut click_col: Option<Col> = None;
    let mut widths = Vec::with_capacity(cols.len());

    table
        .header(row_h, |mut header| {
            for col in &cols {
                header.col(|ui| {
                    widths.push((*col, ui.max_rect().width()));
                    // Whole header cell: click = sort, drag = reorder, right click = column menu.
                    let (rect, resp) = ui.allocate_exact_size(ui.available_size(), Sense::click_and_drag());
                    let arrow = match o.sort {
                        Some((c, true)) if c == *col => " ⏶",
                        Some((c, false)) if c == *col => " ⏷",
                        _ => "",
                    };
                    let title = if *col == Col::Attachments { "📎".to_string() } else { col.label().to_string() };
                    ui.painter().with_clip_rect(rect).text(
                        rect.left_center() + Vec2::new(2.0, 0.0),
                        egui::Align2::LEFT_CENTER,
                        format!("{title}{arrow}"),
                        egui::FontId::proportional(13.5),
                        ui.visuals().strong_text_color(),
                    );
                    if resp.clicked() {
                        sort_change = Some(*col);
                    }
                    if resp.drag_started() {
                        egui::DragAndDrop::set_payload(ui.ctx(), DragColumn(*col));
                    }
                    if resp.dnd_hover_payload::<DragColumn>().is_some_and(|p| p.0 != *col) {
                        let x = rect.left() + 1.0;
                        ui.painter().line_segment(
                            [egui::pos2(x, rect.top()), egui::pos2(x, rect.bottom())],
                            egui::Stroke::new(3.0_f32, ui.visuals().selection.bg_fill),
                        );
                    }
                    if let Some(p) = resp.dnd_release_payload::<DragColumn>() {
                        if p.0 != *col {
                            actions.push(Action::MoveColumn(p.0, *col));
                        }
                    }
                    resp.on_hover_text("Click to sort · drag to move · right-click for columns").context_menu(|ui| {
                        for c in Col::ALL {
                            let mut shown = c.shown(&cfg.columns);
                            if ui.checkbox(&mut shown, c.label()).clicked() {
                                actions.push(Action::ToggleColumn(c));
                            }
                        }
                        ui.separator();
                        if ui.button("Reset to defaults").clicked() {
                            actions.push(Action::ResetColumns);
                            ui.close_menu();
                        }
                    });
                });
            }
        })
        .body(|body| {
            body.rows(row_h, list.len(), |mut row| {
                let idx = row.index();
                let uuid = list[idx];
                let Some(e) = o.db.root.find_entry(uuid) else { return };
                let selected = o.selected.contains(&uuid);
                row.set_selected(selected);
                let fg = widgets::parse_color(&e.foreground_color);
                let bg = widgets::parse_color(&e.background_color);
                for col in &cols {
                    let (_, resp) = row.col(|ui| {
                        if let (Some(bg), false) = (bg, selected) {
                            ui.painter().rect_filled(ui.max_rect().expand2(Vec2::new(4.0, 2.0)), 0.0, bg);
                        }
                        let txt = |ui: &mut Ui, s: String| {
                            let mut rt = RichText::new(s);
                            if let (Some(fg), false) = (fg, selected) {
                                rt = rt.color(fg);
                            }
                            if e.is_expired() {
                                rt = rt.strikethrough();
                            }
                            ui.add(egui::Label::new(rt).truncate().selectable(false));
                        };
                        match col {
                            Col::Title => {
                                let (r, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                                icons.item(ui.ctx(), &o.db, e.icon_id, e.custom_icon, 16.0).paint_at(ui, r);
                                if e.is_expired() {
                                    icons
                                        .action(ui.ctx(), "badge-expired", 9.0)
                                        .paint_at(ui, egui::Rect::from_min_size(r.right_bottom() - Vec2::splat(9.0), Vec2::splat(9.0)));
                                }
                                txt(ui, o.db.resolve(e, e.title()));
                            }
                            Col::Username => {
                                if cfg.hide_usernames {
                                    txt(ui, "●●●●●●".into())
                                } else {
                                    txt(ui, o.db.resolve(e, e.username()))
                                }
                            }
                            Col::Password => {
                                if cfg.hide_passwords {
                                    txt(ui, if e.password().is_empty() { String::new() } else { "●●●●●●".into() })
                                } else {
                                    txt(ui, o.db.resolve(e, e.password()))
                                }
                            }
                            Col::Url => txt(ui, o.db.resolve(e, e.url())),
                            Col::Notes => txt(ui, e.notes().lines().next().unwrap_or("").to_string()),
                            Col::Expires => txt(ui, if e.times.expires { fmt_time(&e.times.expiry) } else { "Never".into() }),
                            Col::Created => txt(ui, fmt_time(&e.times.creation)),
                            Col::Modified => txt(ui, fmt_time(&e.times.last_modification)),
                            Col::Accessed => txt(ui, fmt_time(&e.times.last_access)),
                            Col::Attachments => {
                                if !e.attachments.is_empty() {
                                    ui.add(icons.action(ui.ctx(), "paperclip", 14.0))
                                        .on_hover_text(e.attachments.iter().map(|a| a.name.clone()).collect::<Vec<_>>().join("\n"));
                                }
                            }
                            Col::Size => txt(ui, human_size(e.approx_size())),
                            Col::Totp => {
                                if e.has_totp() {
                                    ui.add(icons.action(ui.ctx(), "totp", 14.0));
                                }
                            }
                            Col::Group => {
                                let gname =
                                    o.db.root
                                        .entry_parent(uuid)
                                        .and_then(|g| o.db.root.find_group(g))
                                        .map(|g| g.name.clone())
                                        .unwrap_or_default();
                                txt(ui, gname)
                            }
                        }
                    });
                    if resp.clicked() || resp.double_clicked() {
                        click_col = Some(*col);
                    }
                    if resp.double_clicked() {
                        row_double = Some((idx, *col));
                    }
                }
                let resp = row.response();
                if resp.clicked() {
                    row_clicked = Some((idx, resp.ctx.input(|i| i.modifiers)));
                }
                if resp.secondary_clicked() {
                    ctx_menu_row = Some(idx);
                }
                if resp.double_clicked() && row_double.is_none() {
                    row_double = Some((idx, click_col.unwrap_or(Col::Title)));
                }
                if resp.drag_started() {
                    drag_started = Some(idx);
                }
                resp.context_menu(|ui| entry_context_menu(ui, icons, EntryCtx::new(e, &o.db), actions));
            });
        });

    if let Some(c) = sort_change {
        o.sort = match o.sort {
            Some((x, true)) if x == c => Some((c, false)),
            Some((x, false)) if x == c => None,
            _ => Some((c, true)),
        };
    }
    if let Some((idx, mods)) = row_clicked {
        let uuid = list[idx];
        if mods.command {
            if let Some(p) = o.selected.iter().position(|u| *u == uuid) {
                o.selected.remove(p);
            } else {
                o.selected.push(uuid);
            }
            o.anchor = Some(idx);
        } else if mods.shift {
            let a = o.anchor.unwrap_or(idx).min(list.len() - 1);
            let (lo, hi) = if a <= idx { (a, idx) } else { (idx, a) };
            o.selected = list[lo..=hi].to_vec();
        } else {
            o.selected = vec![uuid];
            o.anchor = Some(idx);
        }
    }
    if let Some(idx) = ctx_menu_row {
        let uuid = list[idx];
        if !o.selected.contains(&uuid) {
            o.selected = vec![uuid];
            o.anchor = Some(idx);
        }
    }
    if let Some((idx, col)) = row_double {
        o.selected = vec![list[idx]];
        let action = match col {
            Col::Username => Action::CopyUsername,
            Col::Password => Action::CopyPassword,
            Col::Url => Action::OpenUrl,
            Col::Totp => Action::CopyTotp,
            _ => match cfg.double_click_action {
                keerust::config::DoubleClickAction::Edit => Action::EditEntry,
                keerust::config::DoubleClickAction::CopyUsername => Action::CopyUsername,
                keerust::config::DoubleClickAction::CopyPassword => Action::CopyPassword,
                keerust::config::DoubleClickAction::OpenUrl => Action::OpenUrl,
            },
        };
        actions.push(action);
    }
    if let Some(idx) = drag_started {
        let uuid = list[idx];
        let payload = if o.selected.contains(&uuid) { o.selected.clone() } else { vec![uuid] };
        egui::DragAndDrop::set_payload(ui.ctx(), DragEntries(payload));
    }
    if egui::DragAndDrop::has_payload_of_type::<DragEntries>(ui.ctx()) || egui::DragAndDrop::has_payload_of_type::<DragColumn>(ui.ctx()) {
        ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing);
    }
    // The last column just fills the remaining space; its width is not a user choice.
    widths.pop();
    widths
}

struct EntryCtx {
    has_totp: bool,
    has_url: bool,
    recycled: bool,
    attrs: Vec<String>,
}

impl EntryCtx {
    fn new(e: &Entry, db: &Database) -> EntryCtx {
        EntryCtx {
            has_totp: e.has_totp(),
            has_url: !e.url().trim().is_empty(),
            recycled: db.is_entry_recycled(e.uuid),
            attrs: e.custom_attributes().filter(|a| !a.key.starts_with("TOTP") && a.key != "otp").map(|a| a.key.clone()).collect(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn ctx_item(ui: &mut Ui, icons: &mut Icons, actions: &mut Vec<Action>, icon: &str, label: &str, sc: &str, enabled: bool, a: Action) {
    let mut b = egui::Button::image_and_text(icons.action(ui.ctx(), icon, 16.0), label);
    if !sc.is_empty() {
        b = b.shortcut_text(sc);
    }
    if ui.add_enabled(enabled, b).clicked() {
        actions.push(a);
        ui.close_menu();
    }
}

fn entry_context_menu(ui: &mut Ui, icons: &mut Icons, info: EntryCtx, actions: &mut Vec<Action>) {
    ctx_item(ui, icons, actions, "username-copy", "Copy Username", "Ctrl+B", true, Action::CopyUsername);
    ctx_item(ui, icons, actions, "password-copy", "Copy Password", "Ctrl+C", true, Action::CopyPassword);
    ctx_item(ui, icons, actions, "url-copy", "Copy URL", "Ctrl+Alt+U", info.has_url, Action::CopyUrl);
    ctx_item(ui, icons, actions, "totp-copy", "Copy TOTP", "Ctrl+T", info.has_totp, Action::CopyTotp);
    ui.menu_button("Copy Attribute", |ui| {
        if ui.button("Title").clicked() {
            actions.push(Action::CopyTitle);
            ui.close_menu();
        }
        if ui.button("Notes").clicked() {
            actions.push(Action::CopyNotes);
            ui.close_menu();
        }
        for a in &info.attrs {
            if ui.button(a).clicked() {
                actions.push(Action::CopyAttribute(a.clone()));
                ui.close_menu();
            }
        }
    });
    ctx_item(ui, icons, actions, "web", "Open URL", "Ctrl+U", info.has_url, Action::OpenUrl);
    ui.separator();
    ctx_item(ui, icons, actions, "entry-edit", "Edit Entry…", "Ctrl+E", true, Action::EditEntry);
    ctx_item(ui, icons, actions, "entry-clone", "Clone Entry…", "Ctrl+K", true, Action::CloneEntry);
    ctx_item(ui, icons, actions, "entry-delete", "Delete Entry…", "Delete", true, Action::DeleteEntries);
    if info.recycled {
        ctx_item(ui, icons, actions, "entry-restore", "Restore Entry", "", true, Action::RestoreEntries);
    }
    ui.separator();
    ctx_item(ui, icons, actions, "totp", "Show TOTP…", "Ctrl+Shift+T", info.has_totp, Action::ShowTotp);
    ctx_item(ui, icons, actions, "totp-edit", "Set up TOTP…", "", true, Action::SetupTotp);
    ctx_item(ui, icons, actions, "entry-expire", "Expire Entry", "", true, Action::ExpireEntries);
}

// ---------------------------------------------------------------------------------------------
// Preview panel
// ---------------------------------------------------------------------------------------------

fn preview(ui: &mut Ui, icons: &mut Icons, o: &mut OpenDb, cfg: &Config, actions: &mut Vec<Action>) {
    // Split the borrow: the database is only read, the view state is updated.
    let OpenDb { db, selected, group, preview_tab, preview_show_pw, .. } = o;
    let entry = if selected.len() == 1 { db.root.find_entry(selected[0]) } else { None };
    let mut copy: Option<(String, String)> = None;
    if let Some(e) = entry {
        ui.horizontal(|ui| {
            ui.add(icons.item(ui.ctx(), db, e.icon_id, e.custom_icon, 22.0));
            ui.label(RichText::new(db.resolve(e, e.title())).size(16.0).strong());
            if let Some(t) = TotpSettings::from_entry(e) {
                ui.add_space(12.0);
                let code = t.generate_now();
                let rem = t.remaining_secs();
                let shown = if code.len() == 6 { format!("{} {}", &code[..3], &code[3..]) } else { code.clone() };
                let r = ui.add(
                    egui::Button::image_and_text(
                        icons.action(ui.ctx(), "totp", 16.0),
                        RichText::new(format!("{shown}  ({rem}s)")).monospace(),
                    )
                    .frame(false),
                );
                if r.on_hover_text("Click to copy TOTP").clicked() {
                    copy = Some((code, "TOTP".into()));
                }
                ui.ctx().request_repaint_after(Duration::from_millis(500));
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::icon_button(ui, icons, "dialog-close", 14.0, "Close", true).clicked() {
                    selected.clear();
                }
                for (idx, name) in [(2usize, "Autotype"), (1, "Advanced"), (0, "General")] {
                    if ui.selectable_label(*preview_tab == idx, name).clicked() {
                        *preview_tab = idx;
                    }
                }
            });
        });
        ui.separator();
        egui::ScrollArea::vertical().id_salt("preview-scroll").auto_shrink([false, false]).show(ui, |ui| match *preview_tab {
            0 => {
                ui.columns(2, |cols| {
                    egui::Grid::new("pv-general").num_columns(2).spacing([12.0, 6.0]).show(&mut cols[0], |ui| {
                        ui.label(RichText::new("Username").strong());
                        let u = db.resolve(e, e.username());
                        if let Some(v) = widgets::copyable_value(ui, &u, &u, false) {
                            copy = Some((v, "Username".into()));
                        }
                        ui.end_row();
                        ui.label(RichText::new("Password").strong());
                        ui.horizontal(|ui| {
                            let p = db.resolve(e, e.password());
                            let shown = if *preview_show_pw || !cfg.passwords_preview_hidden {
                                p.clone()
                            } else if p.is_empty() {
                                String::new()
                            } else {
                                "●●●●●●●●".into()
                            };
                            if let Some(v) = widgets::copyable_value(ui, &p, &shown, true) {
                                copy = Some((v, "Password".into()));
                            }
                            if !p.is_empty() && cfg.passwords_preview_hidden {
                                let eye = if *preview_show_pw { "password-show-off" } else { "password-show-on" };
                                if widgets::icon_button(ui, icons, eye, 14.0, "Toggle password visibility", true).clicked() {
                                    *preview_show_pw = !*preview_show_pw;
                                }
                            }
                        });
                        ui.end_row();
                        ui.label(RichText::new("URL").strong());
                        let url = db.resolve(e, e.url());
                        if !url.is_empty() {
                            if ui.link(&url).on_hover_text("Open URL (Ctrl+U)").clicked() {
                                actions.push(Action::OpenUrl);
                            }
                        } else {
                            ui.label("");
                        }
                        ui.end_row();
                        ui.label(RichText::new("Expiration").strong());
                        ui.label(if e.times.expires { fmt_time(&e.times.expiry) } else { "Never".into() });
                        ui.end_row();
                        ui.label(RichText::new("Tags").strong());
                        ui.horizontal_wrapped(|ui| {
                            for t in &e.tags {
                                egui::Frame::new()
                                    .fill(ui.visuals().selection.bg_fill.gamma_multiply(0.3))
                                    .corner_radius(8.0)
                                    .inner_margin(egui::Margin::symmetric(6, 1))
                                    .show(ui, |ui| {
                                        ui.label(RichText::new(t).small());
                                    });
                            }
                        });
                        ui.end_row();
                    });
                    let ui = &mut cols[1];
                    ui.label(RichText::new("Notes").strong());
                    let notes = db.resolve(e, e.notes());
                    if cfg.hide_notes {
                        ui.label("●●●●●●");
                    } else {
                        let rt = if cfg.monospace_notes { RichText::new(&notes).monospace() } else { RichText::new(&notes) };
                        let r = ui.add(egui::Label::new(rt).wrap().sense(Sense::click()));
                        if r.double_clicked() {
                            copy = Some((notes.clone(), "Notes".into()));
                        }
                    }
                });
            }
            1 => {
                ui.columns(2, |cols| {
                    let ui = &mut cols[0];
                    ui.label(RichText::new("Attributes").strong());
                    egui::Grid::new("pv-attrs").num_columns(2).spacing([12.0, 4.0]).show(ui, |ui| {
                        for a in e.custom_attributes() {
                            ui.label(&a.key);
                            let shown = if a.protected { "●●●●●●".to_string() } else { a.value.clone() };
                            if let Some(v) = widgets::copyable_value(ui, &a.value, &shown, false) {
                                copy = Some((v, a.key.clone()));
                            }
                            ui.end_row();
                        }
                    });
                    let ui = &mut cols[1];
                    ui.label(RichText::new("Attachments").strong());
                    for a in &e.attachments {
                        ui.horizontal(|ui| {
                            ui.add(icons.action(ui.ctx(), "paperclip", 14.0));
                            ui.label(format!("{} ({})", a.name, human_size(a.data.len())));
                            if widgets::icon_button(ui, icons, "document-save", 14.0, "Save attachment…", true).clicked() {
                                actions.push(Action::FileDialog(FileAction::SaveAttachment(a.name.clone(), a.data.clone())));
                            }
                        });
                    }
                });
            }
            _ => {
                egui::Grid::new("pv-at").num_columns(2).spacing([12.0, 4.0]).show(ui, |ui| {
                    ui.label(RichText::new("Default Sequence").strong());
                    ui.label(if e.auto_type.default_sequence.is_empty() {
                        "{USERNAME}{TAB}{PASSWORD}{ENTER}".to_string()
                    } else {
                        e.auto_type.default_sequence.clone()
                    });
                    ui.end_row();
                    ui.label(RichText::new("Window").strong());
                    ui.label(RichText::new("Sequence").strong());
                    ui.end_row();
                    for a in &e.auto_type.associations {
                        ui.label(&a.window);
                        ui.label(if a.sequence.is_empty() { "(default)" } else { &a.sequence });
                        ui.end_row();
                    }
                });
            }
        });
    } else if let Some(g) = db.root.find_group(*group) {
        ui.horizontal(|ui| {
            ui.add(icons.item(ui.ctx(), db, g.icon_id, g.custom_icon, 22.0));
            ui.label(RichText::new(&g.name).size(16.0).strong());
            if selected.len() > 1 {
                ui.label(RichText::new(format!("({} entries selected)", selected.len())).weak());
            }
        });
        ui.separator();
        ui.columns(2, |cols| {
            egui::Grid::new("pv-group").num_columns(2).spacing([12.0, 6.0]).show(&mut cols[0], |ui| {
                ui.label(RichText::new("Expiration").strong());
                ui.label(if g.times.expires { fmt_time(&g.times.expiry) } else { "Never".into() });
                ui.end_row();
                ui.label(RichText::new("Autotype").strong());
                ui.label(match g.enable_auto_type {
                    None => "Inherit",
                    Some(true) => "Enabled",
                    Some(false) => "Disabled",
                });
                ui.end_row();
                ui.label(RichText::new("Searching").strong());
                ui.label(match g.enable_searching {
                    None => "Inherit",
                    Some(true) => "Enabled",
                    Some(false) => "Disabled",
                });
                ui.end_row();
                ui.label(RichText::new("Entries").strong());
                ui.label(format!("{} ({} incl. subgroups)", g.entries.len(), g.count_entries_recursive()));
                ui.end_row();
            });
            cols[1].label(RichText::new("Notes").strong());
            cols[1].label(&g.notes);
        });
    }
    if let Some((v, label)) = copy {
        actions.push(Action::CopyText(v, label));
    }
}
