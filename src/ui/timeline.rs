//! "What happened on my PC": a day-by-day story of problems, startups and
//! shutdowns, newest first.

use super::app::{page_header, App, Data};
use super::theme::{pal, regular, semibold, Icon};
use super::widgets;
use crate::analysis::EndKind;
use crate::model::{Card, Kind, Severity};
use crate::timeutil::{self, Day};
use eframe::egui::{self, pos2, vec2, Align2, Rect, RichText, Sense, Ui};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Range {
    Last(i32),
    Days { from: Day, to: Day },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum What {
    #[default]
    All,
    Card(Card),
    Other,
    /// Startups and shutdowns only.
    Power,
}

pub struct TimelineState {
    pub range: Range,
    pub what: What,
    pub severity: Option<Severity>,
    pub app: Option<String>,
    pub search: String,
}

impl Default for TimelineState {
    fn default() -> Self {
        TimelineState {
            range: Range::Last(7),
            what: What::All,
            severity: None,
            app: None,
            search: String::new(),
        }
    }
}

impl TimelineState {
    pub fn show_day(&mut self, day: Day) {
        self.range = Range::Days { from: day, to: day };
        self.what = What::All;
        self.severity = None;
        self.app = None;
        self.search.clear();
    }
}

enum Entry {
    Issue(usize),
    Start(usize),
    End(usize),
}

struct Item {
    time: i64,
    entry: Entry,
}

impl App {
    pub(super) fn timeline_ui(&mut self, ui: &mut Ui, data: &Data) {
        let p = pal(ui);
        let tz = self.tz.clone();
        let now = self.now();
        let today = self.today();
        let a = &data.a;
        page_header(
            ui,
            "What happened on my PC",
            "Day by day: problems, startups and shutdowns, newest first.",
            |_| {},
        );
        let show_minor = self.settings.show_minor;
        let read_days = self.settings.days as i32;
        let st = &mut self.timeline;

        // Row 1: period, app, search.
        ui.horizontal(|ui| {
            let current = match st.range {
                Range::Last(7) => 0,
                Range::Last(30) => 1,
                Range::Last(_) => 2,
                Range::Days { .. } => 3,
            };
            if let Some(i) = widgets::segmented(
                ui,
                &["Last 7 days", "Last 30 days", "Last 90 days", "Pick days"],
                current,
            ) {
                st.range = match i {
                    0 => Range::Last(7),
                    1 => Range::Last(30),
                    2 => Range::Last(90),
                    _ => Range::Days {
                        from: (today - 6).max(a.first_day),
                        to: today,
                    },
                };
            }
            if let Range::Days { from, to } = &mut st.range {
                ui.add_space(4.0);
                ui.label(RichText::new("From").color(p.muted));
                if widgets::day_stepper(ui, from, a.first_day, today) && *from > *to {
                    *to = *from;
                }
                ui.label(RichText::new("to").color(p.muted));
                if widgets::day_stepper(ui, to, a.first_day, today) && *to < *from {
                    *from = *to;
                }
            }
        });
        ui.horizontal(|ui| {
            let current = match st.severity {
                None => 0,
                Some(Severity::Critical) => 1,
                Some(Severity::Warning) => 2,
                Some(Severity::Info) => 3,
            };
            if let Some(i) = widgets::segmented(
                ui,
                &["Any severity", "Serious", "Warning", "Minor"],
                current,
            ) {
                st.severity = [
                    None,
                    Some(Severity::Critical),
                    Some(Severity::Warning),
                    Some(Severity::Info),
                ][i];
            }
            ui.add_space(4.0);
            let selected = match &st.app {
                None => "All apps".to_string(),
                Some(name) if super::bidi::needs_native(name) => "One app".to_string(),
                Some(name) => name.clone(),
            };
            egui::ComboBox::from_id_salt("timeline-app")
                .selected_text(selected)
                .width(170.0)
                .height(360.0)
                .show_ui(ui, |ui| {
                    if ui.selectable_label(st.app.is_none(), "All apps").clicked() {
                        st.app = None;
                    }
                    for app in &a.apps {
                        let (rect, resp) =
                            ui.allocate_exact_size(vec2(220.0, 26.0), Sense::click());
                        let on = st.app.as_deref() == Some(app.name.as_str());
                        if on || resp.hovered() {
                            ui.painter().rect_filled(
                                rect,
                                egui::CornerRadius::same(6),
                                if on { p.selected } else { p.hover },
                            );
                        }
                        widgets::any_text_in(
                            ui,
                            rect.shrink2(vec2(8.0, 0.0)),
                            &app.name,
                            13.5,
                            false,
                            p.text,
                        );
                        if resp.clicked() {
                            st.app = Some(app.name.clone());
                            ui.close_menu();
                        }
                    }
                });
            if let Some(app) = &st.app {
                if super::bidi::needs_native(app) {
                    super::bidi::label(ui, app, 13.5, false, p.text);
                }
            }
            ui.add_space(4.0);
            widgets::search_box(ui, &mut st.search, "Search", 200.0);
        });
        // Row 2: what.
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
            let mut chip = |ui: &mut Ui, label: &str, w: What| {
                if widgets::chip(ui, label, None, st.what == w).clicked() {
                    st.what = w;
                }
            };
            chip(ui, "Everything", What::All);
            chip(ui, "Startups & shutdowns", What::Power);
            for card in Kind::CARDS {
                chip(ui, card.title(), What::Card(card));
            }
            chip(ui, "Other", What::Other);
        });
        ui.add_space(4.0);

        // Which days.
        let (from, to) = match st.range {
            Range::Last(n) => (today - n + 1, today),
            Range::Days { from, to } => (from, to),
        };
        let t_from = tz.day_start(from);
        let t_to = tz.day_start(to + 1);
        let needle = st.search.trim().to_lowercase();
        let issue_filters = st.severity.is_some() || st.app.is_some() || !needle.is_empty();

        let mut items: Vec<Item> = Vec::new();
        if st.what != What::Power {
            for (i, issue) in a.issues.iter().enumerate() {
                if issue.time < t_from || issue.time >= t_to {
                    continue;
                }
                let kind_ok = match st.what {
                    What::All => true,
                    What::Card(c) => c.kinds().contains(&issue.kind),
                    What::Other => issue.kind.card().is_none(),
                    What::Power => false,
                };
                let sev_ok = match st.severity {
                    Some(s) => issue.severity == s,
                    None => show_minor || issue.severity != Severity::Info,
                };
                let app_ok = st.app.as_deref().is_none_or(|app| {
                    matches!(issue.kind, Kind::AppCrash | Kind::AppHang)
                        && issue.subject.eq_ignore_ascii_case(app)
                });
                let text_ok = needle.is_empty()
                    || issue.title.to_lowercase().contains(&needle)
                    || issue.subject.to_lowercase().contains(&needle);
                if kind_ok && sev_ok && app_ok && text_ok {
                    items.push(Item {
                        time: issue.time,
                        entry: Entry::Issue(i),
                    });
                }
            }
        }
        if matches!(st.what, What::All | What::Power) && !issue_filters {
            for (b, boot) in a.boots.iter().enumerate() {
                if boot.time >= t_from && boot.time < t_to {
                    items.push(Item {
                        time: boot.time,
                        entry: Entry::Start(b),
                    });
                }
                if let Some(end) = boot.previous_end {
                    if end >= t_from && end < t_to && boot.previous_end_kind != EndKind::Unknown {
                        items.push(Item {
                            time: end,
                            entry: Entry::End(b),
                        });
                    }
                }
            }
        }
        items.sort_by_key(|it| std::cmp::Reverse(it.time));

        let mut open = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if from < a.first_day {
                    ui.label(
                        RichText::new(format!(
                            "{} Only the last {read_days} days were read. You can read up to 90 days in Settings.",
                            Icon::INFO.glyph()
                        ))
                        .size(12.5)
                        .color(p.faint),
                    );
                }
                if items.is_empty() {
                    widgets::empty_state(
                        ui,
                        Icon::CALENDAR,
                        p.good,
                        "Nothing to show for these days",
                        if issue_filters || st.what != What::All {
                            "Nothing matches these filters. Try “Everything” or a longer period."
                        } else {
                            "Windows recorded no problems, startups or shutdowns in this period."
                        },
                    );
                    return;
                }
                let mut i = 0;
                while i < items.len() {
                    let day = tz.day_of(items[i].time);
                    let mut j = i;
                    while j < items.len() && tz.day_of(items[j].time) == day {
                        j += 1;
                    }
                    let problems = items[i..j]
                        .iter()
                        .filter(|it| matches!(it.entry, Entry::Issue(_)))
                        .count();
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(widgets::day_heading(day, today)).font(semibold(15.5)));
                        let mut note = if problems == 0 {
                            "no problems".to_string()
                        } else if problems == 1 {
                            "1 problem".to_string()
                        } else {
                            format!("{problems} problems")
                        };
                        if today - day > 1 {
                            note = format!("{} · {note}", timeutil::fmt_day(day));
                        }
                        ui.label(RichText::new(note).size(12.5).color(p.faint));
                    });
                    widgets::card_plain(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        for it in &items[i..j] {
                            if let Some(key) = item_row(ui, data, it, &tz, now) {
                                open = Some(key);
                            }
                        }
                    });
                    i = j;
                }
                ui.add_space(8.0);
            });
        if let Some(key) = open {
            self.open_issue(&key);
        }
    }
}

/// One row. Returns the group key when an issue row was clicked.
fn item_row(ui: &mut Ui, data: &Data, it: &Item, tz: &timeutil::Tz, _now: i64) -> Option<String> {
    let p = pal(ui);
    let a = &data.a;
    let time = timeutil::fmt_hm(it.time, tz);
    match &it.entry {
        Entry::Issue(i) => {
            let issue = &a.issues[*i];
            let (rect, resp) = widgets::row(ui, 36.0);
            let color = widgets::sev_color(&p, Some(issue.severity));
            ui.painter().text(
                pos2(rect.left() + 10.0, rect.center().y),
                Align2::LEFT_CENTER,
                &time,
                regular(13.0),
                p.muted,
            );
            ui.painter()
                .circle_filled(pos2(rect.left() + 66.0, rect.center().y), 4.5, color);
            let kind_w = 170.0;
            let title_rect = Rect::from_min_max(
                pos2(rect.left() + 80.0, rect.top()),
                pos2(rect.right() - kind_w - 90.0, rect.bottom()),
            );
            widgets::any_text_in(ui, title_rect, &issue.title, 14.0, false, p.text);
            widgets::paint_badge(
                ui,
                Rect::from_min_max(
                    pos2(rect.right() - kind_w - 80.0, rect.top()),
                    pos2(rect.right() - kind_w - 4.0, rect.bottom()),
                ),
                issue.severity.short(),
                color,
            );
            widgets::text_in_right(
                ui,
                Rect::from_min_max(
                    pos2(rect.right() - kind_w, rect.top()),
                    pos2(rect.right() - 10.0, rect.bottom()),
                ),
                issue.kind.label(),
                regular(12.5),
                p.faint,
            );
            if resp
                .on_hover_text("Open to see what it means and what to do")
                .clicked()
            {
                return data.group_of(*i).map(|g| g.key.clone());
            }
            None
        }
        Entry::Start(b) | Entry::End(b) => {
            let boot = &a.boots[*b];
            let start = matches!(it.entry, Entry::Start(_));
            let (rect, _) =
                ui.allocate_exact_size(vec2(ui.available_width(), 32.0), Sense::hover());
            let (text, color) = if start {
                let mut t = "Windows started".to_string();
                if let Some(ms) = boot.boot_ms {
                    t.push_str(&format!(" · startup took {}", super::charts::secs_text(ms)));
                }
                (t, p.faint)
            } else {
                match boot.previous_end_kind {
                    EndKind::Clean => {
                        let mut t = "Shut down normally".to_string();
                        if let Some(r) = &boot.reason {
                            t.push_str(&format!(" · {r}"));
                        }
                        (t, p.faint)
                    }
                    EndKind::Unexpected => (
                        "Unexpected shutdown: Windows did not shut down properly".into(),
                        p.danger,
                    ),
                    EndKind::BlueScreen => ("Stopped by a blue screen".into(), p.danger),
                    EndKind::Unknown => ("Shut down".into(), p.faint),
                }
            };
            ui.painter().text(
                pos2(rect.left() + 10.0, rect.center().y),
                Align2::LEFT_CENTER,
                &time,
                regular(13.0),
                p.faint,
            );
            ui.painter().text(
                pos2(rect.left() + 66.0, rect.center().y),
                Align2::CENTER_CENTER,
                Icon::POWER.glyph(),
                regular(11.0),
                color,
            );
            widgets::text_in(
                ui,
                Rect::from_min_max(
                    pos2(rect.left() + 80.0, rect.top()),
                    pos2(rect.right() - 10.0, rect.bottom()),
                ),
                &text,
                regular(13.5),
                p.muted,
            );
            None
        }
    }
}
