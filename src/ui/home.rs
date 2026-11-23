//! Home: the big status line, the stability chart, the eight cards and what
//! to do first.

use super::app::{App, Data, Page};
use super::charts;
use super::problems::CardFilter;
use super::theme::{pal, regular, semibold, Icon};
use super::widgets;
use crate::analysis::{self, CardStat};
use crate::model::Severity;
use eframe::egui::{
    self, pos2, vec2, Align, CornerRadius, Frame, Layout, Margin, Rect, RichText, Sense, Stroke,
    StrokeKind, Ui,
};

const GAP: f32 = 12.0;

impl App {
    pub(super) fn home_ui(&mut self, ui: &mut Ui, data: &Data) {
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = GAP;
                self.status_card(ui, data);
                let width = ui.available_width();
                let chart_w = ((width - GAP) * 0.58).floor();
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = GAP;
                    let today = self.today();
                    let mut clicked = None;
                    charts::card_sized(ui, chart_w, 252.0, |ui| {
                        ui.horizontal(|ui| {
                            charts::card_title(ui, "Stability, day by day", "");
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new("10 = no problems · click a day to see it")
                                        .size(12.0)
                                        .color(pal(ui).faint),
                                );
                            });
                        });
                        let days = &data.a.days;
                        let shown = &days[days.len().saturating_sub(30)..];
                        clicked = charts::stability(ui, shown, ui.available_height(), today);
                    });
                    if let Some(day) = clicked {
                        self.open_day(day);
                    }
                    self.first_card(ui, data, width - chart_w - GAP);
                });
                self.cards_grid(ui, data);
                self.sources_line(ui, data);
            });
    }

    fn status_card(&mut self, ui: &mut Ui, data: &Data) {
        let p = pal(ui);
        let h = analysis::headline(&data.a, &self.tz, self.home_days);
        let (color, icon) = match h.tone {
            None => (p.good, Icon::CHECK),
            Some(Severity::Warning) => (p.warn, Icon::WARNING),
            Some(_) => (p.danger, Icon::ERROR_BADGE),
        };
        let mut pick = None;
        Frame::new()
            .fill(p.card)
            .stroke(Stroke::new(1.0_f32, color.gamma_multiply(0.45)))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::symmetric(20, 18))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(vec2(60.0, 60.0), Sense::hover());
                    widgets::icon_disc(ui, rect.center(), 30.0, icon, color);
                    ui.add_space(10.0);
                    let text_w = (ui.available_width() - 260.0).max(200.0);
                    ui.allocate_ui_with_layout(
                        vec2(text_w, 60.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 4.0;
                            ui.add_space(2.0);
                            widgets::any_paragraph(ui, &h.title, 25.0, true, p.text);
                            widgets::any_paragraph(ui, &h.subtitle, 14.5, false, p.muted);
                        },
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let current = if self.home_days == 7 { 0 } else { 1 };
                        if let Some(i) =
                            widgets::segmented(ui, &["Last 7 days", "Last 30 days"], current)
                        {
                            pick = Some(if i == 0 { 7 } else { 30 });
                        }
                    });
                });
            });
        if let Some(d) = pick {
            self.home_days = d;
        }
    }

    fn first_card(&mut self, ui: &mut Ui, data: &Data, width: f32) {
        let tz = self.tz.clone();
        let now = self.now();
        let need = analysis::attention(&data.a, &tz, self.home_days);
        let mut open = None;
        let mut all = false;
        charts::card_sized(ui, width, 252.0, |ui| {
            let p = pal(ui);
            ui.horizontal(|ui| {
                charts::card_title(ui, "What to do first", "");
                if need.len() > 4 {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::link(ui, &format!("See all {}", need.len())).clicked() {
                            all = true;
                        }
                    });
                }
            });
            if need.is_empty() {
                ui.add_space(18.0);
                ui.vertical_centered(|ui| {
                    let (rect, _) = ui.allocate_exact_size(vec2(48.0, 48.0), Sense::hover());
                    widgets::icon_disc(ui, rect.center(), 24.0, Icon::CHECK, p.good);
                    ui.add_space(4.0);
                    ui.label(RichText::new("Nothing needs your attention").font(semibold(15.0)));
                    ui.label(
                        RichText::new("Small things Windows noted are listed under Problems.")
                            .size(12.5)
                            .color(p.muted),
                    );
                });
                return;
            }
            ui.spacing_mut().item_spacing.y = 2.0;
            for g in need.iter().take(4) {
                let (rect, resp) = widgets::row(ui, 44.0);
                let color = widgets::sev_color(&p, Some(g.severity));
                ui.painter()
                    .circle_filled(pos2(rect.left() + 12.0, rect.top() + 14.0), 5.0, color);
                let text_rect = Rect::from_min_max(
                    pos2(rect.left() + 26.0, rect.top() + 3.0),
                    pos2(rect.right() - 8.0, rect.top() + 24.0),
                );
                widgets::any_text_in(ui, text_rect, &g.title, 14.0, true, p.text);
                let sub_rect = Rect::from_min_max(
                    pos2(rect.left() + 26.0, rect.top() + 24.0),
                    pos2(rect.right() - 8.0, rect.bottom() - 3.0),
                );
                widgets::text_in(
                    ui,
                    sub_rect,
                    &analysis::repeat_line(g, &tz, now),
                    regular(12.5),
                    p.muted,
                );
                if resp.clicked() {
                    open = Some(g.key.clone());
                }
            }
        });
        if let Some(key) = open {
            self.open_issue(&key);
        }
        if all {
            self.problems.filter = CardFilter::All;
            self.problems.app = None;
            self.problems.severity = None;
            self.go(Page::Problems);
        }
    }

    fn cards_grid(&mut self, ui: &mut Ui, data: &Data) {
        let stats = analysis::cards(&data.a, &self.tz, self.home_days);
        let width = ui.available_width();
        let w = ((width - 3.0 * GAP) / 4.0).floor();
        let mut open = None;
        for chunk in stats.chunks(4) {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = GAP;
                for s in chunk {
                    if card_tile(ui, s, w, self.home_days) {
                        open = Some(s.card);
                    }
                }
            });
        }
        if let Some(card) = open {
            self.problems.filter = CardFilter::Card(card);
            self.problems.app = None;
            self.problems.severity = None;
            self.go(Page::Problems);
        }
    }

    fn sources_line(&mut self, ui: &mut Ui, data: &Data) {
        let p = pal(ui);
        let sources = &data.a.sources;
        let read = sources.iter().filter(|s| s.problem.is_none()).count();
        let admin = sources.iter().filter(|s| s.needs_admin).count();
        let mut elevate = false;
        let mut settings = false;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.label(RichText::new(Icon::INFO.glyph()).size(12.5).color(p.faint));
            let mut text = format!(
                "Read {read} {} over the last {} days",
                if read == 1 { "source" } else { "sources" },
                self.settings.days
            );
            if admin > 0 {
                text.push_str(&format!(
                    " · {admin} {} administrator",
                    if admin == 1 { "needs" } else { "need" }
                ));
            }
            ui.label(RichText::new(text).size(12.5).color(p.faint));
            if admin > 0 && !self.elevated {
                ui.label(RichText::new("—").size(12.5).color(p.faint));
                if widgets::link(ui, "See more (administrator)")
                    .on_hover_text(
                        "Start EventForge again as administrator to also read startup times, crash dump files and failed sign-in counts. Windows will ask first.",
                    )
                    .clicked()
                {
                    elevate = true;
                }
            }
            ui.label(RichText::new("·").size(12.5).color(p.faint));
            if widgets::link(ui, "Details").clicked() {
                settings = true;
            }
        });
        if elevate {
            let ctx = ui.ctx().clone();
            self.relaunch_as_admin(&ctx);
        }
        if settings {
            self.go(Page::Settings);
        }
    }
}

/// One Home card. Returns true when clicked.
fn card_tile(ui: &mut Ui, s: &CardStat, width: f32, days: i32) -> bool {
    let p = pal(ui);
    let (rect, resp) = ui.allocate_exact_size(vec2(width, 122.0), Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    let color = widgets::sev_color(&p, s.worst);
    let painter = ui.painter();
    painter.rect_filled(
        rect,
        CornerRadius::same(12),
        if resp.hovered() { p.hover } else { p.card },
    );
    painter.rect_stroke(
        rect,
        CornerRadius::same(12),
        Stroke::new(
            1.0_f32,
            if resp.hovered() {
                p.accent.gamma_multiply(0.7)
            } else {
                p.border
            },
        ),
        StrokeKind::Inside,
    );
    let inner = rect.shrink2(vec2(16.0, 14.0));
    let icon_c = pos2(inner.left() + 17.0, inner.top() + 17.0);
    widgets::icon_disc(ui, icon_c, 17.0, widgets::card_icon(s.card), color);
    // Title
    let title_rect = Rect::from_min_max(
        pos2(inner.left() + 44.0, inner.top()),
        pos2(inner.right(), inner.top() + 34.0),
    );
    widgets::text_in(ui, title_rect, s.card.title(), semibold(14.0), p.text);
    // Count and traffic light
    let count_pos = pos2(inner.left(), inner.top() + 42.0);
    let count_text = s.count.to_string();
    let galley = painter.layout_no_wrap(
        count_text,
        semibold(26.0),
        if s.count > 0 { p.text } else { p.faint },
    );
    let count_w = galley.size().x;
    painter.galley(count_pos, galley, p.text);
    let badge_rect = Rect::from_min_size(
        pos2(inner.left() + count_w + 10.0, inner.top() + 48.0),
        vec2(120.0, 22.0),
    );
    let (word, badge_color) = match s.worst {
        Some(sev) => (sev.short(), color),
        None => ("All clear", p.good),
    };
    widgets::paint_badge(ui, badge_rect, word, badge_color);
    // Hint
    let hint_rect = Rect::from_min_max(
        pos2(inner.left(), inner.bottom() - 18.0),
        pos2(inner.right(), inner.bottom()),
    );
    let hint = match &s.top {
        Some(t) if s.count > 0 => t.clone(),
        _ => s.card.all_clear().to_string(),
    };
    let cut = widgets::any_text_in(ui, hint_rect, &hint, 12.5, false, p.muted);
    let resp = if cut {
        resp.on_hover_text(hint)
    } else {
        resp.on_hover_text(format!(
            "{} in the last {days} days. Click to see them.",
            s.card.title()
        ))
    };
    resp.clicked()
}
