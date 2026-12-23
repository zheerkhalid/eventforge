//! The detail page of one problem: what happened, the likely cause, what to
//! do, when it happened, and the technical details for a technician.

use super::app::{App, Data, Page};
use super::theme::{pal, regular, semibold, Icon};
use super::widgets;
use crate::analysis::{self, Group};
use crate::model::Issue;
use crate::timeutil::{self, Tz};
use eframe::egui::{
    self, vec2, Align, Align2, CornerRadius, Frame, Layout, Margin, RichText, Sense, Stroke, Ui,
};

pub struct IssueState {
    pub key: String,
    /// Where Back goes.
    pub back: Page,
    pub tech_open: bool,
    /// Frames left in which to keep the technical details scrolled into view.
    pub scroll_to_tech: bool,
    scroll_frames: u8,
    all_times: bool,
}

impl Default for IssueState {
    fn default() -> Self {
        IssueState {
            key: String::new(),
            back: Page::Problems,
            tech_open: false,
            scroll_to_tech: false,
            scroll_frames: 0,
            all_times: false,
        }
    }
}

impl IssueState {
    pub fn open(&mut self, key: &str) {
        if self.key != key {
            self.tech_open = false;
            self.all_times = false;
        }
        self.key = key.to_string();
    }
}

/// Percent-encodes a search query (spaces become `+`).
pub fn url_encode(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// The query for "Search the web": only the code and its name.
pub fn web_query(issue: &Issue) -> Option<String> {
    let code = issue.code.as_deref()?.trim();
    if code.is_empty() {
        return None;
    }
    Some(match issue.code_name.as_deref().map(str::trim) {
        Some(name) if !name.is_empty() => format!("{code} {name}"),
        _ => code.to_string(),
    })
}

/// A plain-text version of one problem, for the clipboard.
pub fn plain_text(g: &Group, issue: &Issue, tz: &Tz, now: i64) -> String {
    let mut s = String::new();
    s.push_str(&g.title);
    s.push('\n');
    s.push_str(&format!("{} · {}\n", g.severity.label(), g.kind.label()));
    s.push_str(&format!(
        "{}. Last: {}. First: {}.\n",
        analysis::repeat_line(g, tz, now),
        timeutil::fmt_datetime(g.last, tz),
        timeutil::fmt_datetime(g.first, tz)
    ));
    if !issue.what.trim().is_empty() {
        s.push_str(&format!("\nWhat happened\n{}\n", issue.what.trim()));
    }
    if !issue.cause.trim().is_empty() {
        s.push_str(&format!("\nLikely cause\n{}\n", issue.cause.trim()));
    }
    if !issue.steps.is_empty() {
        s.push_str("\nWhat to do\n");
        for (i, step) in issue.steps.iter().enumerate() {
            s.push_str(&format!("{}. {}\n", i + 1, step.trim()));
        }
    }
    if let Some(code) = &issue.code {
        s.push_str(&format!("\nCode: {code}"));
        if let Some(name) = &issue.code_name {
            s.push_str(&format!(" ({name})"));
        }
        s.push('\n');
    }
    s
}

fn section_card(ui: &mut Ui, icon: Icon, title: &str, add: impl FnOnce(&mut Ui)) {
    let p = pal(ui);
    widgets::card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new(icon.glyph()).size(15.0).color(p.accent));
            ui.label(RichText::new(title).font(semibold(15.5)));
        });
        ui.add_space(2.0);
        add(ui);
    });
}

impl App {
    pub(super) fn issue_ui(&mut self, ui: &mut Ui, data: &Data) {
        let p = pal(ui);
        let tz = self.tz.clone();
        let now = self.now();
        let Some(g) = data.group(&self.issue.key) else {
            if widgets::ghost_button(ui, &Icon::BACK.with("Back")).clicked() {
                self.go(self.issue.back);
            }
            widgets::empty_state(
                ui,
                Icon::INFO,
                p.muted,
                "This problem is no longer in the list",
                "The logs were read again and it is not part of the period shown any more.",
            );
            return;
        };
        let Some(issue) = g.issues.first().and_then(|&i| data.a.issues.get(i)) else {
            return;
        };

        // Top row: back and copy.
        let mut back = false;
        let mut copy = false;
        let mut ignore = false;
        ui.horizontal(|ui| {
            if widgets::ghost_button(ui, &Icon::BACK.with("Back")).clicked() {
                back = true;
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::ghost_button(ui, &Icon::COPY.with("Copy"))
                    .on_hover_text("Copy this explanation as plain text")
                    .clicked()
                {
                    copy = true;
                }
                let (label, hint) = if g.ignored {
                    (
                        Icon::REFRESH.with("Stop ignoring"),
                        "Count this problem again",
                    )
                } else {
                    (
                        Icon::CHECK.with("Ignore"),
                        "For something you know about: it no longer counts on Home and is not announced. Problems still lists it under \"ignored\", and you can undo this.",
                    )
                };
                if widgets::ghost_button(ui, &label).on_hover_text(hint).clicked() {
                    ignore = true;
                }
            });
        });
        if back {
            self.go(self.issue.back);
            return;
        }
        if copy {
            let mut text = plain_text(g, issue, &tz, now);
            if self.settings.mask_reports {
                text = crate::report::Masker::for_this_pc().mask(&text);
            }
            ui.ctx().copy_text(text);
            self.toast("Copied to the clipboard.", false);
        }
        if ignore {
            self.set_ignored(&g.key, !g.ignored);
            self.toast(
                if g.ignored {
                    "This problem counts again."
                } else {
                    "Ignored. You find it at the end of the Problems page."
                },
                false,
            );
        }
        ui.add_space(4.0);

        let color = widgets::sev_color(&p, Some(g.severity));
        let mut web = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // Title block.
                ui.horizontal_top(|ui| {
                    let (rect, _) = ui.allocate_exact_size(vec2(56.0, 56.0), Sense::hover());
                    widgets::icon_disc(ui, rect.center(), 28.0, widgets::kind_icon(g.kind), color);
                    ui.add_space(8.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 6.0;
                        widgets::any_paragraph(ui, &g.title, 25.0, true, p.text);
                        ui.horizontal(|ui| {
                            widgets::sev_badge_long(ui, g.severity);
                            widgets::badge(ui, g.kind.label(), p.muted);
                            if !g.subject.trim().is_empty() && !g.title.to_lowercase().contains(&g.subject.trim().to_lowercase()) {
                                ui.add_space(4.0);
                                super::bidi::label(ui, g.subject.trim(), 13.5, false, p.muted);
                            }
                        });
                    });
                });
                ui.add_space(8.0);
                widgets::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 28.0;
                        let col = |ui: &mut Ui, value: &str, caption: &str| {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                ui.label(RichText::new(value).font(semibold(16.0)));
                                ui.label(RichText::new(caption).size(12.5).color(p.muted));
                            });
                        };
                        col(ui, &capitalize(&analysis::repeat_line(g, &tz, now)), "How often");
                        col(ui, &widgets::when(g.last, &tz, now), "Last time");
                        if g.count > 1 {
                            col(ui, &widgets::when(g.first, &tz, now), "First time");
                        }
                        col(
                            ui,
                            &format!("{}", g.count),
                            if g.count == 1 { "Time in total" } else { "Times in total" },
                        );
                    });
                });
                ui.add_space(4.0);

                let width = ui.available_width();
                let right_w = (width * 0.34).clamp(260.0, 360.0);
                let left_w = width - right_w - 12.0;
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    ui.allocate_ui_with_layout(vec2(left_w, 10.0), Layout::top_down(Align::Min), |ui| {
                        ui.set_width(left_w);
                        section_card(ui, Icon::INFO, "What happened", |ui| {
                            widgets::any_paragraph(ui, or_dash(&issue.what), 14.5, false, p.text);
                        });
                        section_card(ui, Icon::BUG, "Likely cause", |ui| {
                            widgets::any_paragraph(ui, or_dash(&issue.cause), 14.5, false, p.text);
                        });
                        section_card(ui, Icon::REPAIR, "What to do", |ui| {
                            if issue.steps.is_empty() {
                                ui.label(
                                    RichText::new("Nothing to do: this is for your information.")
                                        .color(p.muted),
                                );
                            }
                            for (i, step) in issue.steps.iter().enumerate() {
                                step_row(ui, i + 1, step);
                            }
                        });
                    });
                    ui.allocate_ui_with_layout(vec2(right_w, 10.0), Layout::top_down(Align::Min), |ui| {
                        ui.set_width(right_w);
                        if let Some(code) = &issue.code {
                            section_card(ui, Icon::CODE, "The code Windows gave", |ui| {
                                ui.label(
                                    RichText::new(code)
                                        .font(egui::FontId::monospace(16.0))
                                        .color(p.text),
                                );
                                if let Some(name) = &issue.code_name {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(name)
                                                .font(egui::FontId::monospace(12.5))
                                                .color(p.muted),
                                        )
                                        .wrap(),
                                    );
                                }
                                ui.add_space(4.0);
                                if let Some(q) = web_query(issue) {
                                    if widgets::ghost_button(ui, &Icon::GLOBE.with("Search the web for this code"))
                                        .on_hover_text(format!(
                                            "Opens your web browser and searches for \"{q}\". Only the code is sent, nothing about your PC."
                                        ))
                                        .clicked()
                                    {
                                        web = Some(q);
                                    }
                                }
                            });
                        }
                        self.times_card(ui, data, g, &tz, now);
                        let changes = analysis::changes_before(&data.a, g);
                        if !changes.is_empty() {
                            section_card(ui, Icon::APPS, "Installed just before", |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new("In the three days before this was first seen. Not proof, but a good place to start: update it again or remove it to test.")
                                            .size(12.5)
                                            .color(p.muted),
                                    )
                                    .wrap(),
                                );
                                for (t, title) in changes {
                                    widgets::any_paragraph(ui, title, 13.5, false, p.text);
                                    ui.label(
                                        RichText::new(widgets::when(*t, &tz, now))
                                            .size(12.0)
                                            .color(p.faint),
                                    );
                                }
                            });
                        }
                    });
                });
                ui.add_space(4.0);
                self.tech_card(ui, issue);
                ui.add_space(8.0);
            });
        if let Some(q) = web {
            crate::sys::open_url(&format!("https://duckduckgo.com/?q={}", url_encode(&q)));
        }
    }

    fn times_card(&mut self, ui: &mut Ui, data: &Data, g: &Group, tz: &Tz, now: i64) {
        let p = pal(ui);
        let mut more = false;
        section_card(ui, Icon::CLOCK, "When it happened", |ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            let limit = if self.issue.all_times { usize::MAX } else { 8 };
            for &i in g.issues.iter().take(limit) {
                let Some(issue) = data.a.issues.get(i) else {
                    continue;
                };
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(vec2(10.0, 18.0), Sense::hover());
                    ui.painter().circle_filled(
                        r.center(),
                        3.5,
                        widgets::sev_color(&p, Some(issue.severity)),
                    );
                    ui.label(
                        RichText::new(timeutil::fmt_day(tz.day_of(issue.time)))
                            .size(13.5)
                            .color(p.text),
                    );
                    ui.label(
                        RichText::new(timeutil::fmt_hm(issue.time, tz))
                            .size(13.5)
                            .color(p.muted),
                    );
                    if tz.day_of(now) - tz.day_of(issue.time) <= 1 {
                        ui.label(
                            RichText::new(if tz.day_of(now) == tz.day_of(issue.time) {
                                "today"
                            } else {
                                "yesterday"
                            })
                            .size(12.0)
                            .color(p.faint),
                        );
                    }
                });
            }
            if g.issues.len() > limit
                && widgets::link(ui, &format!("Show all {} times", g.issues.len())).clicked()
            {
                more = true;
            }
        });
        if more {
            self.issue.all_times = true;
        }
    }

    fn tech_card(&mut self, ui: &mut Ui, issue: &Issue) {
        let p = pal(ui);
        let mut toggle = false;
        widgets::card(ui, |ui| {
            let (rect, resp) =
                ui.allocate_exact_size(vec2(ui.available_width(), 28.0), Sense::click());
            let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
            let chevron = if self.issue.tech_open {
                Icon::CHEVRON_DOWN
            } else {
                Icon::CHEVRON_RIGHT
            };
            ui.painter().text(
                rect.left_center() + vec2(6.0, 0.0),
                Align2::CENTER_CENTER,
                chevron.glyph(),
                regular(12.0),
                p.muted,
            );
            ui.painter().text(
                rect.left_center() + vec2(22.0, 0.0),
                Align2::LEFT_CENTER,
                if self.issue.tech_open {
                    "Hide technical details"
                } else {
                    "Show technical details"
                },
                semibold(14.5),
                if resp.hovered() { p.accent } else { p.text },
            );
            ui.painter().text(
                rect.right_center(),
                Align2::RIGHT_CENTER,
                "For a technician or a web search",
                regular(12.5),
                p.faint,
            );
            if resp.clicked() {
                toggle = true;
            }
            if self.issue.scroll_to_tech {
                self.issue.scroll_to_tech = false;
                self.issue.scroll_frames = 40;
            }
            if self.issue.scroll_frames > 0 {
                self.issue.scroll_frames -= 1;
                ui.scroll_to_rect(rect.expand(8.0), Some(Align::TOP));
            }
            if !self.issue.tech_open {
                return;
            }
            ui.add_space(6.0);
            if !issue.tech.is_empty() {
                egui::Grid::new(egui::Id::new("tech-grid"))
                    .num_columns(2)
                    .spacing(vec2(24.0, 6.0))
                    .striped(false)
                    .show(ui, |ui| {
                        for (k, v) in &issue.tech {
                            ui.label(RichText::new(k).size(13.0).color(p.muted));
                            let shown: String = v.chars().take(400).collect();
                            if super::bidi::needs_native(&shown) {
                                super::bidi::label(ui, &shown, 13.0, false, p.text);
                            } else {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(shown).font(egui::FontId::monospace(12.5)),
                                    )
                                    .wrap(),
                                );
                            }
                            ui.end_row();
                        }
                    });
            }
            if !issue.raw_message.trim().is_empty() {
                ui.add_space(8.0);
                ui.label(RichText::new("Windows' own message").font(semibold(13.5)));
                Frame::new()
                    .fill(p.bg)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(10))
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        widgets::any_paragraph(ui, issue.raw_message.trim(), 13.5, false, p.text);
                    });
            }
            if !issue.raw_xml.trim().is_empty() {
                ui.add_space(8.0);
                ui.label(
                    RichText::new("The event as Windows stored it (XML)").font(semibold(13.5)),
                );
                Frame::new()
                    .fill(p.bg)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(10))
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        egui::ScrollArea::both()
                            .id_salt("raw-xml")
                            .max_height(260.0)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                let mut text = pretty_xml(&issue.raw_xml);
                                ui.add(
                                    egui::TextEdit::multiline(&mut text)
                                        .font(egui::FontId::monospace(12.0))
                                        .desired_width(f32::INFINITY)
                                        .frame(false)
                                        .interactive(true)
                                        .code_editor(),
                                );
                            });
                    });
            }
        });
        if toggle {
            self.issue.tech_open = !self.issue.tech_open;
        }
    }
}

fn or_dash(s: &str) -> &str {
    if s.trim().is_empty() {
        "Windows did not say more about this."
    } else {
        s.trim()
    }
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// One numbered step: a round number and the wrapped text.
fn step_row(ui: &mut Ui, n: usize, text: &str) {
    let p = pal(ui);
    ui.horizontal_top(|ui| {
        let (rect, _) = ui.allocate_exact_size(vec2(26.0, 24.0), Sense::hover());
        ui.painter()
            .circle_filled(rect.center(), 11.0, p.accent.gamma_multiply(0.18));
        ui.painter().text(
            rect.center(),
            Align2::CENTER_CENTER,
            n.to_string(),
            semibold(12.5),
            p.accent,
        );
        ui.add_space(2.0);
        ui.vertical(|ui| {
            ui.set_width(ui.available_width());
            ui.add_space(2.0);
            widgets::any_paragraph(ui, text.trim(), 14.5, false, p.text);
        });
    });
    ui.add_space(2.0);
}

/// Puts each XML element on its own line, indented, for reading.
pub fn pretty_xml(xml: &str) -> String {
    if xml.contains('\n') {
        return xml.to_string();
    }
    let mut out = String::new();
    let mut depth: usize = 0;
    let mut rest = xml.trim();
    while !rest.is_empty() {
        if let Some(stripped) = rest.strip_prefix('<') {
            let end = stripped.find('>').map(|e| e + 2).unwrap_or(rest.len());
            let tag = &rest[..end];
            let closing = tag.starts_with("</");
            let self_closing = tag.ends_with("/>") || tag.starts_with("<?");
            if closing {
                depth = depth.saturating_sub(1);
            }
            // A text value stays on the line of its opening tag.
            if !out.is_empty() && (!closing || out.ends_with('>')) {
                out.push('\n');
                out.push_str(&"  ".repeat(depth));
            } else if out.is_empty() {
                out.push_str(&"  ".repeat(depth));
            }
            out.push_str(tag);
            if !closing && !self_closing {
                depth += 1;
            }
            rest = &rest[end..];
        } else {
            let end = rest.find('<').unwrap_or(rest.len());
            out.push_str(&rest[..end]);
            rest = &rest[end..];
        }
    }
    out
}
