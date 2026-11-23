//! Startup & shutdown: how long Windows took to start, and how each session
//! before it ended.

use super::app::{page_header, App, Data};
use super::charts::{self, BootBar};
use super::theme::{pal, regular, semibold, Icon};
use super::widgets;
use crate::analysis::EndKind;
use crate::timeutil;
use eframe::egui::{self, pos2, vec2, Align2, Color32, Rect, RichText, Sense, Ui};

/// Startups slower than this are amber.
const SLOW_MS: u32 = 90_000;

impl App {
    pub(super) fn startup_ui(&mut self, ui: &mut Ui, data: &Data) {
        let p = pal(ui);
        let tz = self.tz.clone();
        let now = self.now();
        let a = &data.a;
        page_header(
            ui,
            "Startup & shutdown",
            "Each time Windows started: how long it took, and how the time before it ended.",
            |_| {},
        );
        if a.boots.is_empty() {
            widgets::empty_state(
                ui,
                Icon::POWER,
                p.muted,
                "No startups recorded",
                "Windows recorded no startups in this period.",
            );
            return;
        }
        let measured: Vec<u32> = a.boots.iter().filter_map(|b| b.boot_ms).collect();
        let avg = (!measured.is_empty()).then(|| {
            (measured.iter().map(|&m| m as u64).sum::<u64>() / measured.len() as u64) as u32
        });
        let slowest = measured.iter().copied().max();
        let unexpected = a
            .boots
            .iter()
            .filter(|b| {
                matches!(
                    b.previous_end_kind,
                    EndKind::Unexpected | EndKind::BlueScreen
                )
            })
            .count();
        let needs_admin = measured.is_empty() && !self.elevated;

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 12.0;
                widgets::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        let w = (ui.available_width() / 4.0).floor() - 8.0;
                        let cell = |ui: &mut Ui, value: String, caption: &str, color: Option<Color32>| {
                            ui.allocate_ui_with_layout(
                                vec2(w, 56.0),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    ui.set_width(w);
                                    widgets::stat(ui, &value, caption, color);
                                },
                            );
                        };
                        cell(ui, a.boots.len().to_string(), "Times Windows started", None);
                        cell(
                            ui,
                            match avg {
                                Some(ms) => charts::secs_text(ms),
                                None if needs_admin => "—".into(),
                                None => "Not measured".into(),
                            },
                            if needs_admin {
                                "Average startup (needs administrator)"
                            } else {
                                "Average startup"
                            },
                            avg.map(|ms| if ms >= SLOW_MS { p.warn } else { p.accent }),
                        );
                        cell(
                            ui,
                            slowest.map(charts::secs_text).unwrap_or_else(|| "—".into()),
                            "Slowest startup",
                            slowest.filter(|&ms| ms >= SLOW_MS).map(|_| p.warn),
                        );
                        cell(
                            ui,
                            unexpected.to_string(),
                            "Unexpected shutdowns and blue screens",
                            Some(if unexpected > 0 { p.danger } else { p.good }),
                        );
                    });
                });

                widgets::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        charts::card_title(ui, "How long startups took", "most recent on the right");
                    });
                    if measured.is_empty() {
                        ui.label(
                            RichText::new(if needs_admin {
                                "Windows keeps startup times in a log that only an administrator can read. Use “See more (administrator)” in Settings to include them."
                            } else {
                                "Windows did not record startup times in this period."
                            })
                            .color(p.muted),
                        );
                    } else {
                        let mut bars: Vec<BootBar> = a
                            .boots
                            .iter()
                            .take(45)
                            .map(|b| BootBar {
                                time: b.time,
                                ms: b.boot_ms,
                            })
                            .collect();
                        bars.reverse();
                        charts::boot_times(ui, &bars, 150.0, &tz, SLOW_MS);
                        charts::legend(
                            ui,
                            &[(p.accent, "Normal"), (p.warn, "Slow (90 s or more)")],
                        );
                    }
                });

                widgets::card_plain(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    let cols = columns(ui.available_width());
                    let (hrect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 30.0), Sense::hover());
                    for (i, title) in [
                        "Started",
                        "Startup took",
                        "How the time before ended",
                        "Why",
                        "Running for",
                    ]
                    .iter()
                    .enumerate()
                    {
                        ui.painter().text(
                            pos2(hrect.left() + cols[i], hrect.center().y),
                            Align2::LEFT_CENTER,
                            *title,
                            semibold(12.5),
                            p.muted,
                        );
                    }
                    widgets::divider(ui);
                    for b in &a.boots {
                        let (rect, resp) =
                            ui.allocate_exact_size(vec2(ui.available_width(), 34.0), Sense::hover());
                        if resp.hovered() {
                            ui.painter().rect_filled(rect, egui::CornerRadius::same(6), p.hover);
                        }
                        let y = rect.center().y;
                        let x = |i: usize| rect.left() + cols[i];
                        let cell = |i: usize| {
                            Rect::from_min_max(
                                pos2(x(i), rect.top()),
                                pos2(
                                    if i + 1 < cols.len() {
                                        rect.left() + cols[i + 1] - 12.0
                                    } else {
                                        rect.right() - 8.0
                                    },
                                    rect.bottom(),
                                ),
                            )
                        };
                        widgets::text_in(
                            ui,
                            cell(0),
                            &widgets::when(b.time, &tz, now),
                            regular(13.5),
                            p.text,
                        );
                        let (took, took_color) = match b.boot_ms {
                            Some(ms) => (
                                charts::secs_text(ms),
                                if ms >= SLOW_MS { p.warn } else { p.text },
                            ),
                            None if !self.elevated => ("Needs administrator".to_string(), p.faint),
                            None => ("Not measured".to_string(), p.faint),
                        };
                        widgets::text_in(ui, cell(1), &took, regular(13.5), took_color);
                        let end_color = match b.previous_end_kind {
                            EndKind::Clean => p.good,
                            EndKind::Unexpected | EndKind::BlueScreen => p.danger,
                            EndKind::Unknown => p.faint,
                        };
                        ui.painter().circle_filled(pos2(x(2) + 4.0, y), 4.0, end_color);
                        let end_rect = cell(2);
                        widgets::text_in(
                            ui,
                            Rect::from_min_max(pos2(end_rect.left() + 14.0, end_rect.top()), end_rect.max),
                            &end_text(b.previous_end_kind, b.previous_end, &tz, now),
                            regular(13.5),
                            if b.previous_end_kind == EndKind::Unknown { p.faint } else { p.text },
                        );
                        let reason = b.reason.clone().unwrap_or_else(|| "—".into());
                        let cut = widgets::text_in(ui, cell(3), &reason, regular(13.0), p.muted);
                        widgets::text_in(
                            ui,
                            cell(4),
                            &b.uptime_secs.map(timeutil::fmt_dur).unwrap_or_else(|| "—".into()),
                            regular(13.5),
                            p.muted,
                        );
                        if cut {
                            resp.on_hover_text(reason);
                        }
                    }
                });
                ui.add_space(4.0);
            });
    }
}

fn columns(width: f32) -> [f32; 5] {
    let w = width - 16.0;
    [
        8.0,
        8.0 + w * 0.165,
        8.0 + w * 0.275,
        8.0 + w * 0.585,
        8.0 + w * 0.885,
    ]
}

fn end_text(kind: EndKind, at: Option<i64>, tz: &timeutil::Tz, now: i64) -> String {
    let when = at
        .map(|t| format!(" ({})", widgets::when(t, tz, now)))
        .unwrap_or_default();
    match kind {
        EndKind::Clean => format!("Shut down normally{when}"),
        EndKind::Unexpected => format!("Unexpected shutdown{when}"),
        EndKind::BlueScreen => format!("Blue screen{when}"),
        EndKind::Unknown => "Not recorded".into(),
    }
}
