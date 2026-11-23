//! Charts painted by hand: the day-by-day stability score and the startup
//! durations.

use super::theme::{pal, regular, semibold, Palette};
use crate::analysis::DayScore;
use crate::model::Kind;
use crate::timeutil::{self, Day, Tz};
use eframe::egui::{
    pos2, vec2, Align, Align2, Color32, CornerRadius, Frame, Layout, Margin, Rect, RichText, Sense,
    Stroke, Ui,
};

/// A card with a fixed outer size, so cards in a row line up.
pub fn card_sized(ui: &mut Ui, width: f32, height: f32, add: impl FnOnce(&mut Ui)) {
    let p = pal(ui);
    ui.allocate_ui_with_layout(vec2(width, height), Layout::top_down(Align::Min), |ui| {
        Frame::new()
            .fill(p.card)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.set_width(width - 34.0);
                ui.set_height(height - 34.0);
                add(ui)
            });
    });
}

/// A card title with an optional muted remark on the same line.
pub fn card_title(ui: &mut Ui, title: &str, remark: &str) {
    let p = pal(ui);
    ui.horizontal(|ui| {
        ui.label(RichText::new(title).font(semibold(15.0)));
        if !remark.is_empty() {
            ui.label(RichText::new(remark).size(12.5).color(p.faint));
        }
    });
}

/// Green, amber or red for a 0–10 stability score.
pub fn score_color(p: &Palette, score: f32) -> Color32 {
    if score >= 8.0 {
        p.good
    } else if score >= 5.0 {
        p.warn
    } else {
        p.danger
    }
}

/// "2 app crashes, 1 blue screen" style lines for a day's counts.
pub fn count_lines(counts: &[u16; 12]) -> Vec<String> {
    let mut parts: Vec<(u16, Kind)> = Kind::ALL
        .iter()
        .map(|&k| (counts[k.index()], k))
        .filter(|(n, _)| *n > 0)
        .collect();
    parts.sort_by_key(|(n, _)| std::cmp::Reverse(*n));
    parts
        .iter()
        .map(|(n, k)| format!("{}: {n}", k.label()))
        .collect()
}

/// The stability score per day as bars (taller is better). Returns the day
/// that was clicked.
pub fn stability(ui: &mut Ui, days: &[DayScore], height: f32, today: Day) -> Option<Day> {
    let p = pal(ui);
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::click());
    if days.is_empty() {
        return None;
    }
    let painter = ui.painter();
    let plot = Rect::from_min_max(
        pos2(rect.left() + 26.0, rect.top() + 6.0),
        pos2(rect.right(), rect.bottom() - 22.0),
    );
    let y_of = |score: f32| plot.bottom() - plot.height() * score.clamp(0.0, 10.0) / 10.0;
    for v in [0.0, 5.0, 10.0] {
        let y = y_of(v);
        painter.line_segment(
            [pos2(plot.left(), y), pos2(plot.right(), y)],
            Stroke::new(1.0_f32, if v == 0.0 { p.faint } else { p.border }),
        );
        painter.text(
            pos2(plot.left() - 8.0, y),
            Align2::RIGHT_CENTER,
            format!("{}", v as i32),
            regular(11.5),
            p.faint,
        );
    }
    let n = days.len();
    let slot = plot.width() / n as f32;
    let bar_w = (slot * 0.62).clamp(2.0, 30.0);
    let pointer = resp
        .hover_pos()
        .filter(|pt| pt.x >= plot.left() && pt.x < plot.right());
    let hovered = pointer.map(|pt| (((pt.x - plot.left()) / slot) as usize).min(n - 1));
    for (i, d) in days.iter().enumerate() {
        let cx = plot.left() + slot * (i as f32 + 0.5);
        if hovered == Some(i) {
            painter.rect_filled(
                Rect::from_min_max(
                    pos2(cx - slot / 2.0, plot.top()),
                    pos2(cx + slot / 2.0, plot.bottom()),
                ),
                CornerRadius::same(4),
                p.hover,
            );
        }
        let color = score_color(&p, d.score);
        let top = y_of(d.score).min(plot.bottom() - 3.0);
        let bar = Rect::from_min_max(
            pos2(cx - bar_w / 2.0, top),
            pos2(cx + bar_w / 2.0, plot.bottom()),
        );
        let r = (bar_w / 2.0).min(4.0) as u8;
        painter.rect_filled(
            bar,
            CornerRadius {
                nw: r,
                ne: r,
                sw: 0,
                se: 0,
            },
            if d.score >= 8.0 {
                color.gamma_multiply(0.75)
            } else {
                color
            },
        );
        // Labels: every few days, and always today.
        let every = if slot >= 40.0 {
            1
        } else if slot >= 22.0 {
            3
        } else {
            7
        };
        let from_end = n - 1 - i;
        if d.day == today || (from_end.is_multiple_of(every) && from_end >= every.min(2)) {
            let label = if d.day == today {
                "Today".to_string()
            } else {
                timeutil::fmt_day_short(d.day)
            };
            painter.text(
                pos2(cx, plot.bottom() + 5.0),
                Align2::CENTER_TOP,
                label,
                regular(11.5),
                if d.day == today { p.accent } else { p.muted },
            );
        }
    }

    if let Some(i) = hovered {
        let d = &days[i];
        let mut text = format!(
            "{}\nStability {:.1} / 10",
            timeutil::fmt_day(d.day),
            d.score
        );
        let lines = count_lines(&d.counts);
        if lines.is_empty() {
            text.push_str("\nNo problems recorded");
        }
        for line in lines.iter().take(6) {
            text.push('\n');
            text.push_str(line);
        }
        text.push_str("\n\nClick to see this day");
        let resp = resp.on_hover_text_at_pointer(text);
        if resp.clicked() {
            return Some(d.day);
        }
    }
    None
}

/// One bar of the startup chart.
pub struct BootBar {
    pub time: i64,
    pub ms: Option<u32>,
}

/// Startup durations, oldest on the left. Startups that took longer than
/// `slow_ms` are amber.
pub fn boot_times(ui: &mut Ui, bars: &[BootBar], height: f32, tz: &Tz, slow_ms: u32) {
    let p = pal(ui);
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    if bars.is_empty() {
        return;
    }
    let painter = ui.painter();
    let plot = Rect::from_min_max(
        pos2(rect.left() + 34.0, rect.top() + 6.0),
        pos2(rect.right(), rect.bottom() - 20.0),
    );
    let max_s = bars
        .iter()
        .filter_map(|b| b.ms)
        .max()
        .unwrap_or(60_000)
        .div_ceil(1000)
        .max(60) as f32;
    let step = if max_s > 240.0 {
        120.0
    } else if max_s > 120.0 {
        60.0
    } else {
        30.0
    };
    let top = (max_s / step).ceil() * step;
    let y_of = |s: f32| plot.bottom() - plot.height() * (s / top).clamp(0.0, 1.0);
    let mut v = 0.0;
    while v <= top + 0.5 {
        let y = y_of(v);
        painter.line_segment(
            [pos2(plot.left(), y), pos2(plot.right(), y)],
            Stroke::new(1.0_f32, if v == 0.0 { p.faint } else { p.border }),
        );
        let label = if v >= 60.0 && (v % 60.0) == 0.0 {
            format!("{}m", v as i32 / 60)
        } else {
            format!("{}s", v as i32)
        };
        painter.text(
            pos2(plot.left() - 8.0, y),
            Align2::RIGHT_CENTER,
            label,
            regular(11.5),
            p.faint,
        );
        v += step;
    }
    let n = bars.len();
    let slot = plot.width() / n as f32;
    let bar_w = (slot * 0.6).clamp(2.0, 26.0);
    let hovered = resp
        .hover_pos()
        .filter(|pt| pt.x >= plot.left() && pt.x < plot.right())
        .map(|pt| (((pt.x - plot.left()) / slot) as usize).min(n - 1));
    let mut last_label_x = f32::NEG_INFINITY;
    for (i, b) in bars.iter().enumerate() {
        let cx = plot.left() + slot * (i as f32 + 0.5);
        if hovered == Some(i) {
            painter.rect_filled(
                Rect::from_min_max(
                    pos2(cx - slot / 2.0, plot.top()),
                    pos2(cx + slot / 2.0, plot.bottom()),
                ),
                CornerRadius::same(4),
                p.hover,
            );
        }
        let (h, color) = match b.ms {
            Some(ms) => (
                ms as f32 / 1000.0,
                if ms >= slow_ms { p.warn } else { p.accent },
            ),
            None => (0.0, p.faint),
        };
        let top_y = y_of(h).min(plot.bottom() - 3.0);
        let r = (bar_w / 2.0).min(4.0) as u8;
        painter.rect_filled(
            Rect::from_min_max(
                pos2(cx - bar_w / 2.0, top_y),
                pos2(cx + bar_w / 2.0, plot.bottom()),
            ),
            CornerRadius {
                nw: r,
                ne: r,
                sw: 0,
                se: 0,
            },
            color,
        );
        if cx - last_label_x >= 64.0 && i % 2 == 0 {
            last_label_x = cx;
            painter.text(
                pos2(cx, plot.bottom() + 4.0),
                Align2::CENTER_TOP,
                timeutil::fmt_day_short(tz.day_of(b.time)),
                regular(11.0),
                p.muted,
            );
        }
    }
    if let Some(i) = hovered {
        let b = &bars[i];
        let text = format!(
            "{} at {}\n{}",
            timeutil::fmt_day(tz.day_of(b.time)),
            timeutil::fmt_hm(b.time, tz),
            match b.ms {
                Some(ms) => format!("Startup took {}", secs_text(ms)),
                None => "Startup time not recorded".to_string(),
            }
        );
        resp.on_hover_text_at_pointer(text);
    }
}

/// "34 s", "2 min 31 s".
pub fn secs_text(ms: u32) -> String {
    let s = (ms + 500) / 1000;
    if s >= 60 {
        if s.is_multiple_of(60) {
            format!("{} min", s / 60)
        } else {
            format!("{} min {} s", s / 60, s % 60)
        }
    } else {
        format!("{s} s")
    }
}

/// A slim legend item: a coloured square and a label.
pub fn legend(ui: &mut Ui, items: &[(Color32, &str)]) {
    let p = pal(ui);
    ui.horizontal(|ui| {
        for (color, label) in items {
            let (r, _) = ui.allocate_exact_size(vec2(10.0, 16.0), Sense::hover());
            ui.painter().rect_filled(
                Rect::from_center_size(r.center(), vec2(10.0, 10.0)),
                CornerRadius::same(3),
                *color,
            );
            ui.label(RichText::new(*label).size(12.0).color(p.muted));
            ui.add_space(6.0);
        }
    });
}
