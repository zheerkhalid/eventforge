//! Problems: every group of issues, filtered by card, severity, app and text.

use super::app::{page_header, App, Data};
use super::theme::{pal, regular, Icon};
use super::widgets;
use crate::analysis::{self, Group};
use crate::model::{Card, Kind, Severity};
use eframe::egui::{self, pos2, vec2, Rect, RichText, Ui};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum CardFilter {
    #[default]
    All,
    Card(Card),
    /// Kinds that have no Home card (services, security, other).
    Other,
}

impl CardFilter {
    fn matches(self, kind: Kind) -> bool {
        match self {
            CardFilter::All => true,
            CardFilter::Card(c) => c.kinds().contains(&kind),
            CardFilter::Other => kind.card().is_none(),
        }
    }
}

#[derive(Default)]
pub struct ProblemsState {
    pub filter: CardFilter,
    pub severity: Option<Severity>,
    /// Only problems of this app (from App reliability).
    pub app: Option<String>,
    pub search: String,
    /// List the ignored problems too.
    pub show_ignored: bool,
}

/// Whether a group is about `app` (an app's file name).
pub fn is_about_app(g: &Group, app: &str) -> bool {
    matches!(g.kind, Kind::AppCrash | Kind::AppHang) && g.subject.eq_ignore_ascii_case(app)
}

fn matches_text(data: &Data, g: &Group, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let has = |s: &str| s.to_lowercase().contains(needle);
    if has(&g.title) || has(&g.subject) || has(g.kind.label()) {
        return true;
    }
    g.issues
        .first()
        .and_then(|&i| data.a.issues.get(i))
        .is_some_and(|i| {
            i.code.as_deref().is_some_and(has)
                || i.code_name.as_deref().is_some_and(has)
                || has(&i.what)
        })
}

impl App {
    pub(super) fn problems_ui(&mut self, ui: &mut Ui, data: &Data) {
        let p = pal(ui);
        let tz = self.tz.clone();
        let now = self.now();
        page_header(
            ui,
            "Problems",
            &format!(
                "Everything Windows recorded in the last {} days, grouped and explained. Click one to see what to do.",
                self.settings.days
            ),
            |_| {},
        );
        let show_minor = self.settings.show_minor;
        let visible = |g: &&Group| (show_minor || g.severity != Severity::Info) && !g.ignored;
        let base: Vec<&Group> = data.a.groups.iter().filter(visible).collect();
        let st = &mut self.problems;

        // Filter chips: all, the eight cards, other.
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
            if widgets::chip(ui, "All", Some(base.len()), st.filter == CardFilter::All).clicked() {
                st.filter = CardFilter::All;
            }
            for card in Kind::CARDS {
                let f = CardFilter::Card(card);
                let n = base.iter().filter(|g| f.matches(g.kind)).count();
                if widgets::chip(ui, card.title(), Some(n), st.filter == f).clicked() {
                    st.filter = f;
                }
            }
            let n = base
                .iter()
                .filter(|g| CardFilter::Other.matches(g.kind))
                .count();
            if widgets::chip(ui, "Other", Some(n), st.filter == CardFilter::Other)
                .on_hover_text("Background services, security and other things Windows noted")
                .clicked()
            {
                st.filter = CardFilter::Other;
            }
        });
        ui.add_space(2.0);
        let mut minor_toggle = false;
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
            ui.add_space(6.0);
            widgets::search_box(ui, &mut st.search, "Search problems", 230.0);
            if let Some(app) = st.app.clone() {
                ui.add_space(6.0);
                let r = widgets::chip(ui, &format!("App: {app}  ✕"), None, true)
                    .on_hover_text("Show problems of every app");
                if r.clicked() {
                    st.app = None;
                }
            }
            ui.add_space(10.0);
            if widgets::toggle(ui, show_minor, true)
                .on_hover_text("Minor items are things Windows noted that need nothing from you")
                .clicked()
            {
                minor_toggle = true;
            }
            ui.label(RichText::new("Show minor items").color(p.muted));
        });
        if minor_toggle {
            self.settings.show_minor = !self.settings.show_minor;
        }
        let st = &self.problems;
        ui.add_space(6.0);

        let needle = st.search.trim().to_lowercase();
        let mut rows: Vec<&Group> = data
            .a
            .groups
            .iter()
            .filter(|g| st.show_ignored || !g.ignored)
            .filter(|g| st.filter.matches(g.kind))
            .filter(|g| match st.severity {
                Some(s) => g.severity == s,
                None => show_minor || g.severity != Severity::Info,
            })
            .filter(|g| st.app.as_deref().is_none_or(|app| is_about_app(g, app)))
            .filter(|g| matches_text(data, g, &needle))
            .collect();
        // Ignored ones last.
        rows.sort_by_key(|g| g.ignored);
        let ignored = data.a.groups.iter().filter(|g| g.ignored).count();
        let show_ignored = st.show_ignored;
        let mut toggle_ignored = false;
        let hidden_minor = if show_minor || st.severity.is_some() {
            0
        } else {
            data.a
                .groups
                .iter()
                .filter(|g| g.severity == Severity::Info && !g.ignored)
                .filter(|g| st.filter.matches(g.kind))
                .filter(|g| st.app.as_deref().is_none_or(|app| is_about_app(g, app)))
                .filter(|g| matches_text(data, g, &needle))
                .count()
        };

        let mut open = None;
        let mut show_hidden = false;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if rows.is_empty() {
                    let (title, text) = match st.filter {
                        CardFilter::Card(c) if needle.is_empty() && st.app.is_none() => (
                            format!("{}: nothing to show", c.title()),
                            format!(
                                "No {} in the last {} days. That is good news.",
                                c.title().to_lowercase(),
                                self.settings.days
                            ),
                        ),
                        _ if !needle.is_empty() => (
                            "Nothing matches your search".to_string(),
                            "Try another word, or clear the search box.".to_string(),
                        ),
                        _ => (
                            "Nothing to show".to_string(),
                            "No problems match these filters.".to_string(),
                        ),
                    };
                    widgets::empty_state(ui, Icon::CHECK, p.good, &title, &text);
                } else {
                    widgets::card_plain(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        for (i, g) in rows.iter().enumerate() {
                            if i > 0 {
                                widgets::divider(ui);
                            }
                            if group_row(ui, data, g, &tz, now) {
                                open = Some(g.key.clone());
                            }
                        }
                    });
                }
                if hidden_minor > 0 {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "{hidden_minor} minor {} hidden: things Windows noted that need nothing from you.",
                                if hidden_minor == 1 { "item" } else { "items" }
                            ))
                            .size(12.5)
                            .color(p.faint),
                        );
                        if widgets::link(ui, "Show them").clicked() {
                            show_hidden = true;
                        }
                    });
                }
                if ignored > 0 {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "You ignore {ignored} {}.",
                                if ignored == 1 { "problem" } else { "problems" }
                            ))
                            .size(12.5)
                            .color(p.faint),
                        );
                        let label = if show_ignored { "Hide" } else { "Show" };
                        if widgets::link(ui, label).clicked() {
                            toggle_ignored = true;
                        }
                    });
                }
            });
        if toggle_ignored {
            self.problems.show_ignored = !show_ignored;
        }
        if show_hidden {
            self.settings.show_minor = true;
        }
        if let Some(key) = open {
            self.open_issue(&key);
        }
    }
}

/// One group as a list row. Returns true when clicked.
pub fn group_row(ui: &mut Ui, data: &Data, g: &Group, tz: &crate::timeutil::Tz, now: i64) -> bool {
    let p = pal(ui);
    let (rect, resp) = widgets::row(ui, 62.0);
    let (color, state) = if g.ignored {
        (p.muted, "Ignored")
    } else {
        (widgets::sev_color(&p, Some(g.severity)), g.severity.short())
    };
    widgets::icon_disc(
        ui,
        pos2(rect.left() + 26.0, rect.center().y),
        17.0,
        widgets::kind_icon(g.kind),
        color,
    );
    let right_w = 190.0;
    let left = rect.left() + 56.0;
    let title_rect = Rect::from_min_max(
        pos2(left, rect.top() + 9.0),
        pos2(rect.right() - right_w, rect.top() + 31.0),
    );
    widgets::any_text_in(ui, title_rect, &g.title, 14.5, true, p.text);
    let mut second = analysis::repeat_line(g, tz, now);
    if let Some(code) = g
        .issues
        .first()
        .and_then(|&i| data.a.issues.get(i))
        .and_then(|i| i.code.clone())
    {
        second.push_str(&format!("  ·  code {code}"));
    }
    let subject = g.subject.trim();
    let sub_rect = Rect::from_min_max(
        pos2(left, rect.top() + 33.0),
        pos2(rect.right() - right_w, rect.bottom() - 8.0),
    );
    if !subject.is_empty() && !g.title.to_lowercase().contains(&subject.to_lowercase()) {
        // The subject may be in any script: draw it on its own, then the rest.
        let subject_w = (sub_rect.width() * 0.4).min(
            super::bidi::measure(ui, subject, 12.5, false)
                .map(|s| s.x)
                .unwrap_or_else(|| {
                    ui.painter()
                        .layout_no_wrap(subject.to_string(), regular(12.5), p.muted)
                        .size()
                        .x
                })
                + 2.0,
        );
        let srect = Rect::from_min_max(
            sub_rect.min,
            pos2(sub_rect.left() + subject_w, sub_rect.bottom()),
        );
        widgets::any_text_in(ui, srect, subject, 12.5, false, p.text.gamma_multiply(0.85));
        let rest = Rect::from_min_max(pos2(srect.right() + 6.0, sub_rect.top()), sub_rect.max);
        widgets::text_in(ui, rest, &format!("·  {second}"), regular(12.5), p.muted);
    } else {
        widgets::text_in(ui, sub_rect, &second, regular(12.5), p.muted);
    }
    // Right side: severity and when.
    let badge_rect = Rect::from_min_size(
        pos2(rect.right() - 12.0 - 100.0, rect.top() + 9.0),
        vec2(100.0, 22.0),
    );
    let galley =
        ui.painter()
            .layout_no_wrap(state.to_string(), super::theme::semibold(11.5), color);
    let bw = galley.size().x + 14.0;
    widgets::paint_badge(
        ui,
        Rect::from_min_size(
            pos2(badge_rect.right() - bw, badge_rect.top()),
            vec2(bw, 22.0),
        ),
        state,
        color,
    );
    widgets::text_in_right(
        ui,
        Rect::from_min_max(
            pos2(rect.right() - right_w, rect.top() + 33.0),
            pos2(rect.right() - 12.0, rect.bottom() - 8.0),
        ),
        &widgets::when(g.last, tz, now),
        regular(12.5),
        p.muted,
    );
    resp.on_hover_text(g.severity.label()).clicked()
}
