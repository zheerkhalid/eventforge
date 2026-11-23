//! Settings: appearance, how much to read, notifications, administrator
//! access, and what each source gave.

use super::app::{page_header, App, Data};
use super::theme::{pal, regular, Icon};
use super::widgets;
use crate::settings::ThemeChoice;
use eframe::egui::{self, pos2, vec2, Align2, Rect, RichText, Sense, Ui};

impl App {
    pub(super) fn settings_page_ui(&mut self, ui: &mut Ui, data: &Data) {
        let mut about = false;
        page_header(
            ui,
            "Settings",
            "How EventForge looks, how much it reads, and what it can see.",
            |ui| {
                if widgets::ghost_button(ui, &Icon::INFO.with("About")).clicked() {
                    about = true;
                }
            },
        );
        if about {
            self.about_open = true;
        }
        let mut elevate = false;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    let w = (ui.available_width() - 12.0) / 2.0;
                    ui.allocate_ui_with_layout(
                        vec2(w, 10.0),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_width(w);
                            self.reading_card(ui);
                            ui.add_space(4.0);
                            self.notify_card(ui);
                            ui.add_space(4.0);
                            privacy_card(ui);
                        },
                    );
                    ui.allocate_ui_with_layout(
                        vec2(w, 10.0),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_width(w);
                            if self.admin_card(ui) {
                                elevate = true;
                            }
                            ui.add_space(4.0);
                            sources_card(ui, data);
                        },
                    );
                });
                ui.add_space(8.0);
            });
        if elevate {
            let ctx = ui.ctx().clone();
            self.relaunch_as_admin(&ctx);
        }
    }

    fn reading_card(&mut self, ui: &mut Ui) {
        let mask_before = self.settings.mask_reports;
        widgets::card(ui, |ui| {
            widgets::section(ui, "Appearance and reading");
            let s = &mut self.settings;
            widgets::setting_row(ui, "Theme", "", |ui| {
                let current = match s.theme {
                    ThemeChoice::Dark => 0,
                    ThemeChoice::Light => 1,
                    ThemeChoice::System => 2,
                };
                if let Some(i) = widgets::segmented(ui, &["Dark", "Light", "System"], current) {
                    s.theme = [ThemeChoice::Dark, ThemeChoice::Light, ThemeChoice::System][i];
                }
            });
            widgets::setting_row(
                ui,
                "How many days to read",
                "More days show more history; reading takes a little longer.",
                |ui| {
                    let current = match s.days {
                        7 => 0,
                        30 => 1,
                        _ => 2,
                    };
                    if let Some(i) =
                        widgets::segmented(ui, &["7 days", "30 days", "90 days"], current)
                    {
                        s.days = [7, 30, 90][i];
                    }
                },
            );
            widgets::setting_row(
                ui,
                "Show minor items",
                "Things Windows noted that need nothing from you, in Problems and the timeline.",
                |ui| {
                    if widgets::toggle(ui, s.show_minor, true).clicked() {
                        s.show_minor = !s.show_minor;
                    }
                },
            );
            widgets::setting_row(
                ui,
                "Hide private details in reports",
                "User and computer names, account IDs and personal folders are replaced. You can still change it for each report.",
                |ui| {
                    if widgets::toggle(ui, s.mask_reports, true).clicked() {
                        s.mask_reports = !s.mask_reports;
                    }
                },
            );
        });
        // The report page follows a changed default.
        if self.settings.mask_reports != mask_before {
            self.report.mask = self.settings.mask_reports;
        }
    }

    fn notify_card(&mut self, ui: &mut Ui) {
        let demo = self.demo;
        let on = self.settings.notify;
        let mut clicked = false;
        widgets::card(ui, |ui| {
            widgets::section(ui, "Notifications");
            widgets::setting_row(
                ui,
                "Notify me about new serious problems",
                if demo {
                    "Not available in the demo."
                } else {
                    "Adds a small EventForge icon near the clock that starts with Windows and tells you when something serious happens, like a blue screen or a failing disk."
                },
                |ui| {
                    if widgets::toggle(ui, on, !demo).clicked() {
                        clicked = true;
                    }
                },
            );
        });
        if clicked && !demo {
            match crate::watch::set_enabled(!on) {
                Ok(()) => {
                    self.settings.notify = !on;
                    self.toast(
                        if on {
                            "Notifications are off. The icon near the clock was removed."
                        } else {
                            "Notifications are on. Look for the EventForge icon near the clock."
                        },
                        false,
                    );
                }
                Err(e) => self.toast(e, true),
            }
        }
    }

    /// Returns true when "See more (administrator)" was clicked.
    fn admin_card(&mut self, ui: &mut Ui) -> bool {
        let p = pal(ui);
        let mut clicked = false;
        let elevated = self.elevated;
        let demo = self.demo;
        widgets::card(ui, |ui| {
            widgets::section(ui, "See more (administrator)");
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "Windows keeps a few logs closed to normal programs. Started as administrator, EventForge can also read:",
                    )
                    .color(p.muted),
                )
                .wrap(),
            );
            for line in [
                "How long each startup and shutdown took",
                "Crash dump files, which can name the driver behind a blue screen",
                "How many times signing in to Windows failed",
            ] {
                ui.horizontal(|ui| {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(Icon::CHECK.glyph())
                            .size(12.0)
                            .color(p.accent),
                    );
                    ui.label(RichText::new(line).size(13.5));
                });
            }
            ui.add_space(4.0);
            if elevated && !demo {
                ui.label(
                    RichText::new(
                        Icon::ADMIN.with("Running as administrator: everything available is read."),
                    )
                    .color(p.good),
                );
            } else {
                ui.horizontal(|ui| {
                    if widgets::primary_button(ui, &Icon::ADMIN.with("See more (administrator)"), !demo)
                        .on_hover_text("Windows will ask for permission, then EventForge starts again with the extra access.")
                        .clicked()
                    {
                        clicked = true;
                    }
                    ui.label(
                        RichText::new(if demo {
                            "Not available in the demo."
                        } else {
                            "Windows asks first. Still read-only."
                        })
                        .size(12.5)
                        .color(p.faint),
                    );
                });
            }
        });
        clicked
    }
}

fn privacy_card(ui: &mut Ui) {
    let p = pal(ui);
    widgets::card(ui, |ui| {
        widgets::section(ui, "Privacy");
        ui.add(
            egui::Label::new(
                RichText::new(
                    "EventForge only reads the logs. It never changes or clears them, and makes no network requests.",
                )
                .color(p.text),
            )
            .wrap(),
        );
        ui.add(
            egui::Label::new(
                RichText::new(
                    "The only thing it stores is this page's settings, in a small file in your user folder. A web search for a code happens only when you click the button, in your own browser.",
                )
                .size(12.5)
                .color(p.muted),
            )
            .wrap(),
        );
    });
}

fn sources_card(ui: &mut Ui, data: &Data) {
    let p = pal(ui);
    widgets::card(ui, |ui| {
        widgets::section(ui, "Sources");
        ui.label(
            RichText::new("What was read on this PC, and how many entries each gave.")
                .size(12.5)
                .color(p.muted),
        );
        ui.add_space(2.0);
        ui.spacing_mut().item_spacing.y = 0.0;
        for s in &data.a.sources {
            let (rect, resp) =
                ui.allocate_exact_size(vec2(ui.available_width(), 30.0), Sense::hover());
            let (status, color) = match (&s.problem, s.needs_admin) {
                (_, true) => ("Needs administrator".to_string(), p.warn),
                (Some(problem), false) => (problem.clone(), p.faint),
                (None, false) => (format!("{} read", s.read), p.good),
            };
            ui.painter()
                .circle_filled(pos2(rect.left() + 5.0, rect.center().y), 3.5, color);
            let name = friendly_source(&s.name);
            let cut = widgets::text_in(
                ui,
                Rect::from_min_max(
                    pos2(rect.left() + 18.0, rect.top()),
                    pos2(rect.right() - 170.0, rect.bottom()),
                ),
                &name,
                regular(13.5),
                p.text,
            );
            ui.painter().text(
                pos2(rect.right() - 4.0, rect.center().y),
                Align2::RIGHT_CENTER,
                status,
                regular(12.5),
                color,
            );
            if cut || name != s.name {
                resp.on_hover_text(&s.name);
            }
        }
    });
}

/// Shorter, plainer names for the well-known logs.
fn friendly_source(name: &str) -> String {
    let plain = match name {
        "System" => "System log",
        "Application" => "Application log",
        "Security" => "Security log (sign-ins)",
        "Setup" => "Setup log",
        "Microsoft-Windows-Diagnostics-Performance/Operational" => "Startup and shutdown times",
        "Microsoft-Windows-WindowsUpdateClient/Operational" => "Windows Update",
        "Microsoft-Windows-Windows Defender/Operational" => "Microsoft Defender",
        "Microsoft-Windows-Kernel-PnP/Configuration" => "Devices and drivers",
        _ => {
            return name
                .trim_start_matches("Microsoft-Windows-")
                .replace('/', " · ")
        }
    };
    plain.to_string()
}
