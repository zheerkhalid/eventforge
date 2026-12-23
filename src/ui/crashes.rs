//! Crash analysis: what caused each blue screen, worked out from the crash
//! dump files; the drivers involved; whether Windows is set to save crash
//! information (with a fix); and dump files from another folder or PC.

use super::app::{page_header, App, Data};
use super::theme::{pal, semibold, Icon};
use super::widgets;
use crate::crash::details::DriverDetails;
use crate::crash::dumpcfg::{self, Check, Fix, State};
use crate::crash::{text, CrashReport};
use crate::kb;
use crate::model::{Confidence, CrashDump, Severity};
use eframe::egui::{self, Color32, RichText, Ui};
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::Arc;

#[derive(Default)]
pub struct CrashState {
    /// The dump whose details are open (index into the shown report).
    open: Option<usize>,
    /// A report for dump files the user picked, shown instead of this PC's.
    other: Option<Arc<CrashReport>>,
    loading: Option<Receiver<CrashReport>>,
    /// The settings check after a fix was applied.
    settings: Option<Vec<Check>>,
    confirm: Option<Fix>,
    /// Scroll here once (screenshots of the lower part of the page).
    pub scroll_to: Option<f32>,
}

impl CrashState {
    /// Opens the details of one crash (screenshots).
    pub fn open_first(&mut self) {
        self.open = Some(0);
    }
}

fn search(q: &str) {
    crate::sys::open_url(&format!(
        "https://duckduckgo.com/?q={}",
        super::issue::url_encode(q)
    ));
}

fn conf_color(p: &super::theme::Palette, c: Option<Confidence>) -> Color32 {
    match c {
        Some(Confidence::High) => p.danger,
        Some(Confidence::Medium) => p.warn,
        _ => p.muted,
    }
}

impl App {
    fn crash_pick(&mut self, ctx: &egui::Context, folder: bool) {
        let picked: Option<PathBuf> = if folder {
            rfd::FileDialog::new()
                .set_title("Choose a folder with crash dump files (it can be on another PC, e.g. \\\\PC\\ADMIN$\\Minidump)")
                .pick_folder()
        } else {
            rfd::FileDialog::new()
                .set_title("Choose a crash dump file")
                .add_filter("Crash dump", &["dmp"])
                .pick_file()
        };
        let Some(path) = picked else { return };
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        let now = self.now();
        let started = std::thread::Builder::new()
            .name("eventforge-dumps".into())
            .spawn(move || {
                let _ = tx.send(crate::crash::for_path(&path, now));
                ctx.request_repaint();
            })
            .is_ok();
        if started {
            self.crashes.loading = Some(rx);
            self.crashes.open = None;
        }
    }

    fn crash_apply(&mut self, fix: Fix) {
        if self.demo {
            self.toast("Not available in the demo: nothing was changed.", false);
            return;
        }
        match dumpcfg::apply(fix) {
            Ok(()) => {
                if fix.writes() {
                    self.toast(
                        "Done. Windows uses the new setting after the next restart.",
                        false,
                    );
                    self.crashes.settings = Some(dumpcfg::evaluate(&dumpcfg::read()));
                }
            }
            Err(e) => self.toast(e, true),
        }
    }

    pub(super) fn crashes_ui(&mut self, ui: &mut Ui, data: &Data) {
        let p = pal(ui);
        if let Some(rx) = &self.crashes.loading {
            match rx.try_recv() {
                Ok(r) => {
                    self.crashes.other = Some(Arc::new(r));
                    self.crashes.loading = None;
                }
                Err(TryRecvError::Disconnected) => self.crashes.loading = None,
                Err(TryRecvError::Empty) => ui
                    .ctx()
                    .request_repaint_after(std::time::Duration::from_millis(150)),
            }
        }
        let other = self.crashes.other.clone();
        let report: &CrashReport = other.as_deref().unwrap_or(&data.a.crash);
        let mut pick = None;
        let mut back = false;
        page_header(
            ui,
            "Crash analysis",
            "What caused each blue screen, worked out from Windows' crash dump files. No debugger or download needed.",
            |ui| {
                if widgets::ghost_button(ui, &Icon::DOCUMENT.with("Open a dump file…"))
                    .on_hover_text("Look at one .dmp file, e.g. one sent to you")
                    .clicked()
                {
                    pick = Some(false);
                }
                if widgets::ghost_button(ui, &Icon::FOLDER_OPEN.with("Open a folder…"))
                    .on_hover_text("Look at every .dmp file in a folder: a copy, a USB stick, or another PC's shared folder such as \\\\PC\\ADMIN$\\Minidump")
                    .clicked()
                {
                    pick = Some(true);
                }
                if other.is_some() && widgets::ghost_button(ui, &Icon::BACK.with("This PC")).clicked() {
                    back = true;
                }
            },
        );
        if let Some(folder) = pick {
            self.crash_pick(ui.ctx(), folder);
        }
        if back {
            self.crashes.other = None;
            self.crashes.open = None;
            return;
        }
        if self.crashes.loading.is_some() {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().color(p.accent));
                ui.label(RichText::new("Reading the dump files…").color(p.muted));
            });
        }
        let mut relaunch = false;
        let mut fix_clicked = None;
        let mut toggle = None;
        let mut scroll = egui::ScrollArea::vertical().auto_shrink([false, false]);
        if let Some(y) = self.crashes.scroll_to.take() {
            scroll = scroll.vertical_scroll_offset(y);
        }
        scroll.show(ui, |ui| {
                if let Some(f) = &report.folder {
                    ui.label(
                        RichText::new(Icon::FOLDER.with(&format!("Dump files from {f}")))
                            .color(p.info),
                    );
                    ui.add_space(4.0);
                }
                // The conclusion.
                widgets::card(ui, |ui| {
                    let c = &report.conclusion;
                    if report.dumps.is_empty() {
                        let (title, body) = if report.needs_admin {
                            (
                                "Crash dump files need administrator rights",
                                "Windows keeps crash dumps where only administrators can read them. Restart EventForge as administrator to see what caused each blue screen.",
                            )
                        } else if report.folder.is_some() {
                            ("No crash dump files found there", "The folder has no .dmp files EventForge can read.")
                        } else {
                            (
                                "No crash dump files on this PC",
                                "Either there have been no blue screens, or Windows is not set to save crash information (see the check below).",
                            )
                        };
                        ui.label(RichText::new(title).font(semibold(18.0)));
                        ui.label(RichText::new(body).color(p.muted));
                        if let (Some(prob), false) = (&report.problem, report.needs_admin) {
                            ui.add_space(4.0);
                            ui.label(RichText::new(Icon::WARNING.with(prob)).size(12.5).color(p.warn));
                        }
                        if report.needs_admin && !self.elevated {
                            ui.add_space(6.0);
                            if widgets::primary_button(ui, &Icon::ADMIN.with("Restart as administrator"), true).clicked() {
                                relaunch = true;
                            }
                        }
                        return;
                    }
                    let color = match c.tone {
                        Some(Severity::Critical) => p.danger,
                        Some(_) => p.warn,
                        None => p.good,
                    };
                    ui.horizontal(|ui| {
                        widgets::dot(ui, color);
                        ui.label(RichText::new(&c.headline).font(semibold(19.0)));
                    });
                    ui.add_space(2.0);
                    for l in &c.lines {
                        ui.horizontal_top(|ui| {
                            ui.label(RichText::new("•").color(p.muted));
                            ui.add(egui::Label::new(l.as_str()).wrap());
                        });
                    }
                    ui.add_space(4.0);
                    let blue = report.dumps.iter().filter(|d| !d.live).count();
                    let live = report.dumps.len() - blue;
                    ui.horizontal(|ui| {
                        widgets::stat(ui, &blue.to_string(), "blue screens", Some(if blue > 0 { p.danger } else { p.good }));
                        ui.add_space(24.0);
                        widgets::stat(ui, &live.to_string(), "recovered without one", Some(if live > 0 { p.warn } else { p.good }));
                        ui.add_space(24.0);
                        widgets::stat(ui, &c.by_driver.len().to_string(), "drivers named", None);
                    });
                    if let Some(prob) = &report.problem {
                        ui.add_space(4.0);
                        ui.label(RichText::new(Icon::WARNING.with(prob)).size(12.5).color(p.warn));
                    }
                });

                // Each crash.
                if !report.dumps.is_empty() {
                    ui.add_space(4.0);
                    widgets::section(ui, "Each crash");
                    widgets::card_plain(ui, |ui| {
                        for (i, d) in report.dumps.iter().enumerate() {
                            if i > 0 {
                                widgets::divider(ui);
                            }
                            if self.crash_row(ui, d, self.crashes.open == Some(i)) {
                                toggle = Some(i);
                            }
                            if self.crashes.open == Some(i) {
                                self.crash_details(ui, report, d);
                            }
                        }
                    });
                }

                // Drivers.
                if !report.details.is_empty() {
                    ui.add_space(4.0);
                    widgets::section(ui, "Drivers involved");
                    for det in &report.details {
                        self.driver_card(ui, report, det);
                    }
                }

                // Settings check (this PC only).
                let settings = self.crashes.settings.clone().unwrap_or_else(|| report.settings.clone());
                if report.is_this_pc() && !settings.is_empty() {
                    ui.add_space(4.0);
                    widgets::section(ui, "Is Windows set to save crash information?");
                    widgets::card(ui, |ui| {
                        for (i, c) in settings.iter().enumerate() {
                            if i > 0 {
                                ui.add_space(6.0);
                            }
                            let (icon, color) = match c.state {
                                State::Good => (Icon::DONE, p.good),
                                State::Warn => (Icon::WARNING, p.warn),
                                State::Bad => (Icon::ERROR, p.danger),
                            };
                            ui.horizontal_top(|ui| {
                                ui.label(RichText::new(icon.glyph()).size(16.0).color(color));
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    ui.label(RichText::new(&c.title).font(semibold(14.5)));
                                    ui.add(egui::Label::new(RichText::new(&c.detail).color(p.muted)).wrap());
                                    if let Some(fix) = c.fix {
                                        if widgets::ghost_button(ui, &Icon::REPAIR.with(fix.button())).clicked() {
                                            fix_clicked = Some(fix);
                                        }
                                    }
                                });
                            });
                        }
                    });
                }

                if report.is_this_pc() && !report.system.is_empty() {
                    ui.add_space(4.0);
                    widgets::section(ui, "This PC");
                    widgets::card(ui, |ui| {
                        egui::Grid::new("crash-sysinfo").num_columns(2).spacing([24.0, 4.0]).show(ui, |ui| {
                            for (k, v) in &report.system {
                                ui.label(RichText::new(k).color(p.muted));
                                ui.label(v);
                                ui.end_row();
                            }
                        });
                    });
                }
                ui.add_space(8.0);
            });
        if let Some(i) = toggle {
            self.crashes.open = if self.crashes.open == Some(i) {
                None
            } else {
                Some(i)
            };
        }
        if relaunch {
            self.relaunch_as_admin(ui.ctx());
        }
        if let Some(fix) = fix_clicked {
            if fix.writes() {
                self.crashes.confirm = Some(fix);
            } else {
                self.crash_apply(fix);
            }
        }
        self.crash_confirm_dialog(ui.ctx());
    }

    /// One row; true when clicked.
    fn crash_row(&self, ui: &mut Ui, d: &CrashDump, open: bool) -> bool {
        let p = pal(ui);
        let now = self.now();
        let t = d.crash_time.unwrap_or(d.file_time);
        let resp = ui
            .horizontal(|ui| {
                ui.set_min_height(48.0);
                ui.label(
                    RichText::new(if open {
                        Icon::CHEVRON_DOWN.glyph()
                    } else {
                        Icon::CHEVRON_RIGHT.glyph()
                    })
                    .color(p.muted),
                );
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    let title = match kb::bugcheck(d.bugcheck) {
                        Some(b) => b.title.trim_end_matches('.').to_string(),
                        None => format!("Stop code {}", crate::classify::hex8(d.bugcheck)),
                    };
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(title).font(semibold(14.5)));
                        if d.live {
                            widgets::badge(ui, "Recovered, no blue screen", p.warn);
                        }
                    });
                    ui.label(
                        RichText::new(format!(
                            "{} · {} · {}",
                            widgets::when(t, &self.tz, now),
                            kb::bugcheck(d.bugcheck).map(|b| b.name).unwrap_or(""),
                            d.dump_type
                        ))
                        .size(12.5)
                        .color(p.faint),
                    );
                });
                ui.with_layout(
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| match (&d.driver, d.confidence) {
                        (Some(n), c) => {
                            widgets::badge(ui, c.unwrap_or_default().label(), conf_color(&p, c))
                                .on_hover_text(c.unwrap_or_default().explain());
                            ui.label(RichText::new(n).font(semibold(14.0)));
                        }
                        _ if d.hardware => {
                            widgets::badge(ui, "Hardware", p.info);
                        }
                        _ => {
                            ui.label(RichText::new("No single driver").color(p.muted));
                        }
                    },
                );
            })
            .response;
        let resp = ui.interact(
            resp.rect,
            ui.id().with(("crash-row", &d.file, t)),
            egui::Sense::click(),
        );
        if resp.hovered() {
            ui.painter()
                .rect_filled(resp.rect, 6, p.hover.gamma_multiply(0.5));
        }
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
            .clicked()
    }

    fn crash_details(&self, ui: &mut Ui, report: &CrashReport, d: &CrashDump) {
        let p = pal(ui);
        egui::Frame::new()
            .fill(p.bg)
            .corner_radius(8)
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 4.0;
                if let Some(b) = kb::bugcheck(d.bugcheck) {
                    ui.add(egui::Label::new(b.what).wrap());
                }
                ui.add_space(2.0);
                ui.label(RichText::new("Likely cause").font(semibold(13.5)));
                ui.add(egui::Label::new(text::cause_line(d)).wrap());
                if !d.driver_note.is_empty() {
                    ui.add(egui::Label::new(RichText::new(&d.driver_note).color(p.muted)).wrap());
                }
                if !d.suspects.is_empty() {
                    ui.label(
                        RichText::new(format!(
                            "{}: {}",
                            if d.driver.is_some() {
                                "Also active"
                            } else {
                                "Active at the time"
                            },
                            d.suspects
                                .iter()
                                .map(|s| kb::drivers::describe(s))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ))
                        .color(p.muted),
                    );
                }
                if let Some(u) = text::uptime(d) {
                    ui.label(
                        RichText::new(format!("Windows had been running for {u}.")).color(p.muted),
                    );
                }
                ui.add_space(4.0);
                ui.label(
                    RichText::new("The four numbers after the stop code").font(semibold(13.5)),
                );
                for l in text::param_lines(d) {
                    ui.label(RichText::new(l).monospace().size(12.0));
                }
                ui.add_space(2.0);
                ui.label(
                    RichText::new(format!("{} · {} KB · {}", d.file, d.size / 1024, d.depth))
                        .size(12.0)
                        .color(p.faint),
                );
                ui.horizontal(|ui| {
                    let code = crate::classify::hex8(d.bugcheck);
                    let name = kb::bugcheck(d.bugcheck).map(|b| b.name).unwrap_or("");
                    if widgets::link(ui, &Icon::GLOBE.with("Search the web for this stop code"))
                        .on_hover_text("Opens your browser. Only the code is sent.")
                        .clicked()
                    {
                        search(&format!("{code} {name}"));
                    }
                    if let Some(n) = &d.driver {
                        if report.details(n).is_none()
                            && widgets::link(ui, &Icon::GLOBE.with(&format!("Search for {n}")))
                                .clicked()
                        {
                            search(&format!("{n} driver"));
                        }
                    }
                });
            });
    }

    fn driver_card(&self, ui: &mut Ui, report: &CrashReport, det: &DriverDetails) {
        let p = pal(ui);
        let named = report
            .dumps
            .iter()
            .filter(|d| {
                d.driver
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(&det.name))
            })
            .count();
        let active = report
            .dumps
            .iter()
            .filter(|d| d.suspects.iter().any(|s| s.eq_ignore_ascii_case(&det.name)))
            .count();
        widgets::card(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 3.0;
            ui.horizontal(|ui| {
                ui.label(RichText::new(&det.name).font(semibold(16.0)));
                if named > 0 {
                    widgets::badge(ui, &format!("Named in {named}"), p.danger);
                }
                if active > 0 {
                    widgets::badge(ui, &format!("Active in {active} more"), p.muted);
                }
                if det.path.is_some() {
                    let ok = det.signature.is_ok();
                    widgets::badge(ui, det.signature.label(), if ok { p.good } else { p.warn });
                }
            });
            ui.add(egui::Label::new(det.what()).wrap());
            ui.label(
                RichText::new(text::driver_facts(det, &self.tz))
                    .size(12.5)
                    .color(p.muted),
            );
            if let Some(age) = det.age_years(self.now()).filter(|a| *a >= 4) {
                ui.label(
                    RichText::new(Icon::CLOCK.with(&format!(
                        "About {age} years old: a newer version very likely exists."
                    )))
                    .size(12.5)
                    .color(p.warn),
                );
            }
            if let Some(path) = &det.path {
                ui.label(RichText::new(path).size(12.0).color(p.faint));
            }
            let known = kb::drivers::known(&det.name);
            if let Some(k) = known {
                ui.add(egui::Label::new(RichText::new(format!("To update: {}", k.update))).wrap());
            }
            ui.horizontal(|ui| {
                let what = if !det.product.is_empty() {
                    det.product.clone()
                } else {
                    det.name.clone()
                };
                if widgets::link(ui, &Icon::GLOBE.with("Search for an update"))
                    .on_hover_text("Opens your browser and searches for the driver's name. Nothing about your PC is sent.")
                    .clicked()
                {
                    search(&format!("{what} {} driver download", det.name));
                }
                if let Some(url) = known.and_then(|k| k.url) {
                    if widgets::link(ui, &Icon::LINK.with("Maker's download page")).on_hover_text(url).clicked() {
                        crate::sys::open_url(url);
                    }
                }
                if let Some(path) = &det.path {
                    if widgets::link(ui, &Icon::FOLDER.with("Show the file")).clicked() {
                        if let Some(dir) = std::path::Path::new(path).parent() {
                            crate::sys::open_path(dir);
                        }
                    }
                }
            });
        });
    }

    fn crash_confirm_dialog(&mut self, ctx: &egui::Context) {
        let Some(fix) = self.crashes.confirm else {
            return;
        };
        let p = super::theme::pal_ctx(ctx);
        let mut close = false;
        let mut apply = false;
        let mut relaunch = false;
        let elevated = self.elevated;
        let modal = egui::Modal::new(egui::Id::new("crash-fix"))
            .frame(widgets::modal_frame(ctx))
            .show(ctx, |ui| {
                ui.set_width(440.0);
                ui.label(RichText::new(fix.button()).font(semibold(19.0)));
                ui.add_space(6.0);
                ui.add(egui::Label::new(fix.confirm()).wrap());
                ui.add_space(6.0);
                if !elevated && !self.demo {
                    ui.label(
                        RichText::new("Changing this needs administrator rights.").color(p.warn),
                    );
                }
                ui.add_space(8.0);
                widgets::button_row(ui, |ui| {
                    if !elevated && !self.demo {
                        if widgets::primary_button(
                            ui,
                            &Icon::ADMIN.with("Restart as administrator"),
                            true,
                        )
                        .clicked()
                        {
                            relaunch = true;
                        }
                    } else if widgets::primary_button(ui, "Change it", true).clicked() {
                        apply = true;
                    }
                    if widgets::ghost_button(ui, "Cancel").clicked() {
                        close = true;
                    }
                });
            });
        if apply {
            self.crashes.confirm = None;
            self.crash_apply(fix);
        } else if relaunch {
            self.crashes.confirm = None;
            self.relaunch_as_admin(ctx);
        } else if close || modal.should_close() {
            self.crashes.confirm = None;
        }
    }
}
