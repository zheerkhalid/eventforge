//! App reliability: which programs crashed or stopped responding, most first.

use super::app::{page_header, App, Data};
use super::charts;
use super::theme::{pal, regular, semibold, Icon};
use super::widgets;
use eframe::egui::{self, pos2, vec2, Align2, CornerRadius, Rect, RichText, Ui};

impl App {
    pub(super) fn apps_ui(&mut self, ui: &mut Ui, data: &Data) {
        let p = pal(ui);
        let tz = self.tz.clone();
        let now = self.now();
        let a = &data.a;
        page_header(
            ui,
            "App reliability",
            "Programs that crashed or stopped responding, most problems first. Click one to see its problems.",
            |_| {},
        );
        if a.apps.is_empty() {
            widgets::empty_state(
                ui,
                Icon::APPS,
                p.good,
                "No app crashed or froze",
                &format!(
                    "No program crashed or stopped responding in the last {} days.",
                    self.settings.days
                ),
            );
            return;
        }
        let max = a.apps.iter().map(|s| s.total()).max().unwrap_or(1).max(1);
        let mut open = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.label(
                    RichText::new(
                        "An app that crashes once in a while is normal. One that crashes again and again is worth updating, repairing or reinstalling.",
                    )
                    .color(p.muted),
                );
                ui.add_space(4.0);
                widgets::card_plain(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    let width = ui.available_width();
                    let c_name = 52.0;
                    let c_crash = width * 0.34;
                    let c_hang = c_crash + 92.0;
                    let c_bar = c_hang + 130.0;
                    let c_last = width - 150.0;
                    let (h, _) = ui.allocate_exact_size(vec2(width, 30.0), egui::Sense::hover());
                    for (x, t) in [
                        (c_name, "App"),
                        (c_crash, "Crashed"),
                        (c_hang, "Not responding"),
                        (c_bar, ""),
                        (c_last, "Last problem"),
                    ] {
                        ui.painter().text(
                            pos2(h.left() + x, h.center().y),
                            Align2::LEFT_CENTER,
                            t,
                            semibold(12.5),
                            p.muted,
                        );
                    }
                    widgets::divider(ui);
                    for s in &a.apps {
                        let (rect, resp) = widgets::row(ui, 46.0);
                        let tile = Rect::from_center_size(
                            pos2(rect.left() + 26.0, rect.center().y),
                            vec2(28.0, 28.0),
                        );
                        widgets::app_tile(ui, tile, &s.name);
                        widgets::any_text_in(
                            ui,
                            Rect::from_min_max(
                                pos2(rect.left() + c_name, rect.top()),
                                pos2(rect.left() + c_crash - 12.0, rect.bottom()),
                            ),
                            &s.name,
                            14.5,
                            true,
                            p.text,
                        );
                        let num = |x: f32, n: usize, color| {
                            ui.painter().text(
                                pos2(rect.left() + x, rect.center().y),
                                Align2::LEFT_CENTER,
                                if n == 0 { "—".to_string() } else { n.to_string() },
                                semibold(14.0),
                                if n == 0 { p.faint } else { color },
                            );
                        };
                        num(c_crash, s.crashes, p.danger);
                        num(c_hang, s.hangs, p.warn);
                        // Stacked bar: crashes then hangs.
                        let bar_w = (c_last - c_bar - 24.0).max(40.0);
                        let track = Rect::from_min_size(
                            pos2(rect.left() + c_bar, rect.center().y - 5.0),
                            vec2(bar_w, 10.0),
                        );
                        ui.painter().rect_filled(track, CornerRadius::same(5), p.hover);
                        let unit = bar_w / max as f32;
                        let cw = unit * s.crashes as f32;
                        let hw = unit * s.hangs as f32;
                        if cw > 0.0 {
                            ui.painter().rect_filled(
                                Rect::from_min_size(track.min, vec2(cw.max(6.0), 10.0)),
                                CornerRadius::same(5),
                                p.danger,
                            );
                        }
                        if hw > 0.0 {
                            ui.painter().rect_filled(
                                Rect::from_min_size(
                                    pos2(track.left() + cw, track.top()),
                                    vec2(hw.max(6.0), 10.0),
                                ),
                                CornerRadius::same(5),
                                p.warn,
                            );
                        }
                        widgets::text_in(
                            ui,
                            Rect::from_min_max(
                                pos2(rect.left() + c_last, rect.top()),
                                pos2(rect.right() - 8.0, rect.bottom()),
                            ),
                            &widgets::when(s.last, &tz, now),
                            regular(13.0),
                            p.muted,
                        );
                        if resp
                            .on_hover_text(format!(
                                "{} crashes, {} times not responding. Click to see them.",
                                s.crashes, s.hangs
                            ))
                            .clicked()
                        {
                            open = Some(s.name.clone());
                        }
                    }
                });
                ui.add_space(2.0);
                charts::legend(ui, &[(p.danger, "Crashed"), (p.warn, "Stopped responding")]);
            });
        if let Some(name) = open {
            self.open_app_problems(&name);
        }
    }
}
