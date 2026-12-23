//! Application state and the window frame: header, navigation rail, the
//! background read of the logs, toasts, the About box and screenshots.

use super::crashes::CrashState;
use super::issue::IssueState;
use super::problems::ProblemsState;
use super::report_view::ReportState;
use super::theme::{self, pal, pal_ctx, regular, semibold, Icon};
use super::timeline::TimelineState;
use super::widgets;
use crate::analysis::{self, Analysis, Group};
use crate::settings::{self, Settings};
use crate::timeutil::{self, Day, Tz};
use eframe::egui::{
    self, vec2, Align, Align2, Color32, CornerRadius, Frame, Layout, Margin, Rect, RichText, Sense,
    Stroke, TextureHandle, Ui,
};
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::Instant;

/// How the window was started.
#[derive(Clone, Default)]
pub struct Options {
    /// Show invented data; nothing is read from this PC.
    pub demo: bool,
    /// Render one frame of the chosen view to this PNG, then exit.
    pub screenshot: Option<PathBuf>,
    /// Which page / dialog to open first.
    pub view: Option<String>,
    /// Force the light theme (for screenshots).
    pub light: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Page {
    Home,
    Problems,
    Issue,
    Crashes,
    Timeline,
    Startup,
    Apps,
    Report,
    Settings,
}

/// One read of the logs plus lookups the pages share.
pub struct Data {
    pub a: Analysis,
    /// For each issue (by index), the group it belongs to.
    pub issue_group: Vec<usize>,
}

impl Data {
    fn new(a: Analysis) -> Data {
        let mut issue_group = vec![usize::MAX; a.issues.len()];
        for (gi, g) in a.groups.iter().enumerate() {
            for &i in &g.issues {
                if let Some(slot) = issue_group.get_mut(i) {
                    *slot = gi;
                }
            }
        }
        Data { a, issue_group }
    }

    pub fn group(&self, key: &str) -> Option<&Group> {
        self.a.groups.iter().find(|g| g.key == key)
    }

    /// The group an issue belongs to.
    pub fn group_of(&self, issue: usize) -> Option<&Group> {
        self.issue_group
            .get(issue)
            .and_then(|&gi| self.a.groups.get(gi))
    }
}

enum Loaded {
    Progress(String),
    Done(Box<Analysis>),
}

struct Scan {
    rx: Receiver<Loaded>,
    progress: String,
    started: Instant,
    /// The days setting changed while reading: read again when done.
    again: bool,
}

pub struct Toast {
    pub text: String,
    pub error: bool,
    pub born: Instant,
}

struct Shot {
    path: PathBuf,
    frames: u32,
    requested: bool,
}

pub struct App {
    pub(super) demo: bool,
    pub(super) settings: Settings,
    saved_settings: Settings,
    pub(super) tz: Tz,
    pub(super) data: Option<Arc<Data>>,
    scan: Option<Scan>,
    /// Running as administrator.
    pub(super) elevated: bool,

    pub(super) page: Page,
    /// Home's period: 7 or 30 days.
    pub(super) home_days: i32,
    pub(super) problems: ProblemsState,
    pub(super) issue: IssueState,
    pub(super) timeline: TimelineState,
    pub(super) report: ReportState,
    pub(super) crashes: CrashState,

    pub(super) about_open: bool,
    pub(super) toasts: Vec<Toast>,
    pub(super) logo: Option<TextureHandle>,
    shot: Option<Shot>,
}

/// Opens the window and returns when it is closed.
pub fn run(options: Options, icon: egui::IconData) -> eframe::Result<()> {
    let viewport = egui::ViewportBuilder::default()
        .with_title(if options.demo {
            "EventForge (demo)"
        } else {
            "EventForge"
        })
        .with_inner_size([1280.0, 800.0])
        .with_min_inner_size([1040.0, 640.0])
        .with_icon(icon.clone());
    let native = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "EventForge",
        native,
        Box::new(move |cc| Ok(Box::new(App::new(cc, options, icon)))),
    )
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, options: Options, icon: egui::IconData) -> Self {
        let ctx = &cc.egui_ctx;
        theme::install(ctx);

        let demo = options.demo;
        let mut settings = if demo {
            Settings::default()
        } else {
            Settings::load(&settings::default_data_dir())
        };
        if options.light {
            settings.theme = settings::ThemeChoice::Light;
        }
        theme::apply_choice(ctx, settings.theme);
        let tz = if demo { crate::demo::tz() } else { Tz::System };

        let logo = (icon.width > 0).then(|| {
            let image = egui::ColorImage::from_rgba_unmultiplied(
                [icon.width as usize, icon.height as usize],
                &icon.rgba,
            );
            ctx.load_texture("logo", image, egui::TextureOptions::LINEAR)
        });
        let mut app = App {
            demo,
            saved_settings: settings.clone(),
            report: ReportState::new(settings.mask_reports),
            settings,
            tz,
            data: None,
            scan: None,
            elevated: if demo {
                true
            } else {
                crate::sys::is_elevated()
            },
            page: Page::Home,
            home_days: 7,
            problems: ProblemsState::default(),
            issue: IssueState::default(),
            timeline: TimelineState::default(),
            crashes: CrashState::default(),
            about_open: false,
            toasts: Vec::new(),
            logo,
            shot: options.screenshot.clone().map(|path| Shot {
                path,
                frames: 0,
                requested: false,
            }),
        };
        app.start_scan(ctx);
        app.apply_view(options.view.as_deref().unwrap_or("home"));
        app
    }

    /// Opens the page / dialog named on the command line.
    fn apply_view(&mut self, view: &str) {
        let Some(data) = self.data.clone() else {
            return;
        };
        match view {
            "problems" => self.page = Page::Problems,
            "problems-apps" => {
                self.page = Page::Problems;
                self.problems.filter = super::problems::CardFilter::Card(crate::model::Card::Apps);
            }
            "issue" | "issue-tech" => {
                let a = &data.a;
                let group = if view == "issue" {
                    a.groups
                        .iter()
                        .filter(|g| g.kind == crate::model::Kind::BlueScreen)
                        .find(|g| {
                            g.issues.iter().any(|&i| {
                                a.issues[i].subject.to_ascii_lowercase().ends_with(".sys")
                            })
                        })
                        .or_else(|| {
                            a.groups
                                .iter()
                                .find(|g| g.kind == crate::model::Kind::BlueScreen)
                        })
                } else {
                    a.groups
                        .iter()
                        .find(|g| g.kind == crate::model::Kind::AppCrash && g.count > 2)
                        .or_else(|| a.groups.first())
                };
                if let Some(g) = group {
                    self.open_issue(&g.key);
                    if view == "issue-tech" {
                        self.issue.tech_open = true;
                        self.issue.scroll_to_tech = true;
                    }
                }
            }
            "crashes" => {
                self.page = Page::Crashes;
                self.crashes.open_first();
            }
            "crashes-drivers" => {
                self.page = Page::Crashes;
                self.crashes.scroll_to = Some(820.0);
            }
            "problems-ignored" => {
                if let Some(key) = data.a.groups.first().map(|g| g.key.clone()) {
                    self.set_ignored(&key, true);
                }
                self.problems.show_ignored = true;
                self.problems.search = "stopped".into();
                self.page = Page::Problems;
            }
            "timeline" => self.page = Page::Timeline,
            "startup" => self.page = Page::Startup,
            "apps" => self.page = Page::Apps,
            "report" => self.page = Page::Report,
            "settings" => self.page = Page::Settings,
            "about" => self.about_open = true,
            _ => self.page = Page::Home,
        }
    }

    pub(super) fn now(&self) -> i64 {
        if self.demo {
            crate::demo::NOW
        } else {
            timeutil::now()
        }
    }

    pub(super) fn today(&self) -> Day {
        self.tz.day_of(self.now())
    }

    pub(super) fn toast(&mut self, text: impl Into<String>, error: bool) {
        self.toasts.push(Toast {
            text: text.into(),
            error,
            born: Instant::now(),
        });
    }

    pub(super) fn go(&mut self, page: Page) {
        self.page = page;
    }

    /// Opens the detail page of a group, remembering where we came from.
    pub(super) fn open_issue(&mut self, key: &str) {
        if self.page != Page::Issue {
            self.issue.back = self.page;
        }
        self.issue.open(key);
        self.page = Page::Issue;
    }

    /// Opens Problems filtered to one app.
    pub(super) fn open_app_problems(&mut self, app: &str) {
        self.problems.filter = super::problems::CardFilter::All;
        self.problems.app = Some(app.to_string());
        self.problems.severity = None;
        self.page = Page::Problems;
    }

    /// Opens the timeline on one day.
    pub(super) fn open_day(&mut self, day: Day) {
        self.timeline.show_day(day);
        self.page = Page::Timeline;
    }

    /// Reads the logs again: the demo at once, the real logs in the background.
    pub(super) fn start_scan(&mut self, ctx: &egui::Context) {
        let days = self.settings.days;
        if self.demo {
            self.set_analysis(crate::demo::analysis(days));
            return;
        }
        if let Some(scan) = &mut self.scan {
            scan.again = true;
            return;
        }
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("eventforge-scan".into())
            .spawn(move || {
                let progress_tx = tx.clone();
                let progress_ctx = ctx.clone();
                let progress = move |line: &str| {
                    let _ = progress_tx.send(Loaded::Progress(line.to_string()));
                    progress_ctx.request_repaint();
                };
                let a = crate::scan::scan(days, &Tz::System, &progress);
                let _ = tx.send(Loaded::Done(Box::new(a)));
                ctx.request_repaint();
            });
        if spawned.is_ok() {
            self.scan = Some(Scan {
                rx,
                progress: "Opening the event logs…".into(),
                started: Instant::now(),
                again: false,
            });
        } else {
            self.toast("Could not start reading the logs.", true);
        }
    }

    fn poll_scan(&mut self, ctx: &egui::Context) {
        let Some(scan) = &mut self.scan else { return };
        let mut done = None;
        loop {
            match scan.rx.try_recv() {
                Ok(Loaded::Progress(line)) => scan.progress = line,
                Ok(Loaded::Done(a)) => {
                    done = Some(a);
                    break;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.scan = None;
                    self.toast("Reading the logs stopped unexpectedly.", true);
                    return;
                }
            }
        }
        if let Some(a) = done {
            let again = scan.again;
            let first = self.data.is_none();
            self.scan = None;
            self.set_analysis(*a);
            if again {
                self.start_scan(ctx);
            } else if !first {
                self.toast("Up to date: the logs were read again.", false);
            }
        } else {
            ctx.request_repaint_after(std::time::Duration::from_millis(120));
        }
    }

    /// Ignores a problem, or stops ignoring it.
    pub(super) fn set_ignored(&mut self, key: &str, on: bool) {
        self.settings.ignored.retain(|k| k != key);
        if on {
            self.settings.ignored.push(key.to_string());
        }
        if let Some(data) = &self.data {
            self.set_analysis(data.a.clone());
        }
    }

    fn set_analysis(&mut self, mut a: Analysis) {
        analysis::mark_ignored(&mut a, &self.settings.ignored);
        self.data = Some(Arc::new(Data::new(a)));
        self.report.invalidate();
    }

    /// Saves changed settings and acts on them.
    fn commit_settings(&mut self, ctx: &egui::Context) {
        if self.settings == self.saved_settings {
            return;
        }
        if self.settings.theme != self.saved_settings.theme {
            theme::apply_choice(ctx, self.settings.theme);
        }
        self.settings.repair();
        let rescan = self.settings.days != self.saved_settings.days;
        let notify_changed = self.settings.notify != self.saved_settings.notify;
        self.saved_settings = self.settings.clone();
        if rescan {
            self.start_scan(ctx);
        }
        if self.demo {
            return;
        }
        // The background watcher keeps its own progress in the same file.
        let dir = settings::default_data_dir();
        let on_disk = Settings::load(&dir);
        self.settings.notified_until = self.settings.notified_until.max(on_disk.notified_until);
        self.saved_settings.notified_until = self.settings.notified_until;
        if !notify_changed {
            // It may have been turned off from the icon near the clock.
            self.settings.notify = on_disk.notify;
            self.saved_settings.notify = on_disk.notify;
        }
        if let Err(e) = self.settings.save(&dir) {
            self.toast(format!("Could not save the settings: {e}"), true);
        }
    }

    /// Asks Windows to start EventForge again as administrator; closes this
    /// window when that worked.
    pub(super) fn relaunch_as_admin(&mut self, ctx: &egui::Context) {
        if self.demo {
            self.toast("Not available in the demo.", false);
            return;
        }
        if crate::sys::relaunch_elevated("") {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else {
            self.toast(
                "EventForge was not started as administrator (Windows said no or the request was cancelled).",
                true,
            );
        }
    }

    fn handle_screenshot(&mut self, ctx: &egui::Context) {
        let Some(shot) = &mut self.shot else { return };
        ctx.request_repaint();
        shot.frames += 1;
        if shot.frames == 1 {
            ctx.set_pixels_per_point(1.0);
        }
        if shot.frames == 3 {
            // Now that one point is one pixel, this gives an exact 1280 x 800 image.
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(vec2(1280.0, 800.0)));
        }
        let image = ctx.input(|i| {
            i.events.iter().find_map(|e| match e {
                egui::Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            })
        });
        if let Some(image) = image {
            let [w, h] = image.size;
            if let Some(parent) = shot.path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let result = image::save_buffer(
                &shot.path,
                image.as_raw(),
                w as u32,
                h as u32,
                image::ColorType::Rgba8,
            );
            if let Err(e) = result {
                eprintln!("screenshot failed: {e}");
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            self.shot = None;
            return;
        }
        if !shot.requested && shot.frames > 40 {
            shot.requested = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::UserData::default()));
        }
    }

    // ----------------------------------------------------------------------------------
    // Frame: header and navigation
    // ----------------------------------------------------------------------------------

    fn header(&mut self, ctx: &egui::Context) {
        let p = pal_ctx(ctx);
        let mut refresh = false;
        egui::TopBottomPanel::top("header")
            .exact_height(64.0)
            .frame(
                Frame::new()
                    .fill(p.rail)
                    .inner_margin(Margin::symmetric(18, 0)),
            )
            .show(ctx, |ui| {
                let full = ui.max_rect();
                ui.painter().hline(
                    full.x_range().expand(18.0),
                    full.bottom(),
                    Stroke::new(1.0_f32, p.border),
                );
                ui.horizontal_centered(|ui| {
                    let (rect, _) = ui.allocate_exact_size(vec2(32.0, 32.0), Sense::hover());
                    if let Some(logo) = &self.logo {
                        ui.painter().image(
                            logo.id(),
                            rect,
                            Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                            Color32::WHITE,
                        );
                    }
                    ui.add_space(2.0);
                    ui.label(RichText::new("EventForge").font(semibold(19.0)));
                    if self.demo {
                        widgets::badge(ui, "DEMO", p.info)
                            .on_hover_text("Invented problems. Nothing is read from this PC.");
                    }
                    if self.elevated {
                        widgets::badge(ui, &Icon::ADMIN.with("Administrator"), p.accent)
                            .on_hover_text(
                                "Running as administrator: startup times, crash dump files and failed sign-ins can be read too.",
                            );
                    }
                    if let Some(scan) = &self.scan {
                        if self.data.is_some() {
                            ui.add_space(14.0);
                            ui.add(egui::Spinner::new().size(16.0).color(p.accent));
                            ui.label(RichText::new(&scan.progress).size(13.0).color(p.muted));
                        }
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::icon_button(ui, Icon::INFO, "About EventForge").clicked() {
                            self.about_open = true;
                        }
                        let busy = self.scan.is_some();
                        if widgets::ghost_button_enabled(ui, &Icon::REFRESH.with("Refresh"), !busy)
                            .on_hover_text("Read the event logs again")
                            .clicked()
                        {
                            refresh = true;
                        }
                        if let Some(data) = &self.data {
                            let read = timeutil::fmt_hm(data.a.now, &self.tz);
                            ui.label(
                                RichText::new(format!("Last {} days · read at {read}", self.settings.days))
                                    .size(12.5)
                                    .color(p.faint),
                            );
                        }
                    });
                });
            });
        if refresh {
            self.start_scan(ctx);
        }
    }

    fn rail(&mut self, ctx: &egui::Context) {
        let p = pal_ctx(ctx);
        let attention = self
            .data
            .as_ref()
            .map(|d| analysis::attention(&d.a, &self.tz, self.home_days).len())
            .unwrap_or(0);
        egui::SidePanel::left("rail")
            .exact_width(208.0)
            .resizable(false)
            .frame(
                Frame::new()
                    .fill(p.rail)
                    .inner_margin(Margin::symmetric(10, 14)),
            )
            .show(ctx, |ui| {
                let full = ui.max_rect();
                ui.painter().vline(
                    full.right() + 10.0,
                    full.y_range().expand(14.0),
                    Stroke::new(1.0_f32, p.border),
                );
                ui.spacing_mut().item_spacing.y = 4.0;
                let items: [(Page, Icon, &str); 8] = [
                    (Page::Home, Icon::HOME, "Home"),
                    (Page::Problems, Icon::WARNING, "Problems"),
                    (Page::Crashes, Icon::REPAIR, "Crash analysis"),
                    (Page::Timeline, Icon::LIST, "What happened"),
                    (Page::Startup, Icon::POWER, "Startup & shutdown"),
                    (Page::Apps, Icon::APPS, "App reliability"),
                    (Page::Report, Icon::DOCUMENT, "Report"),
                    (Page::Settings, Icon::SETTINGS, "Settings"),
                ];
                for (page, icon, label) in items {
                    if matches!(page, Page::Startup | Page::Report) {
                        ui.add_space(8.0);
                        widgets::divider(ui);
                        ui.add_space(8.0);
                    }
                    let active = self.page == page
                        || (page == Page::Problems && self.page == Page::Issue);
                    let (rect, resp) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 40.0), Sense::click());
                    if active {
                        ui.painter()
                            .rect_filled(rect, CornerRadius::same(9), p.selected);
                        let bar = Rect::from_min_size(
                            rect.left_center() - vec2(0.0, 9.0),
                            vec2(3.0, 18.0),
                        );
                        ui.painter()
                            .rect_filled(bar, CornerRadius::same(2), p.accent);
                    } else if resp.hovered() {
                        ui.painter()
                            .rect_filled(rect, CornerRadius::same(9), p.hover);
                    }
                    let fg = if active { p.text } else { p.muted };
                    ui.painter().text(
                        rect.left_center() + vec2(24.0, 0.0),
                        Align2::CENTER_CENTER,
                        icon.glyph(),
                        regular(16.0),
                        if active { p.accent } else { fg },
                    );
                    ui.painter().text(
                        rect.left_center() + vec2(46.0, -1.0),
                        Align2::LEFT_CENTER,
                        label,
                        if active {
                            semibold(14.5)
                        } else {
                            regular(14.5)
                        },
                        fg,
                    );
                    if page == Page::Problems && attention > 0 {
                        let text = attention.to_string();
                        let galley =
                            ui.painter()
                                .layout_no_wrap(text, semibold(11.5), Color32::WHITE);
                        let w = (galley.size().x + 12.0).max(22.0);
                        let r = Rect::from_center_size(
                            rect.right_center() - vec2(w / 2.0 + 10.0, 0.0),
                            vec2(w, 20.0),
                        );
                        ui.painter().rect_filled(r, CornerRadius::same(10), p.danger);
                        ui.painter().galley(
                            r.center() - galley.size() / 2.0,
                            galley,
                            Color32::WHITE,
                        );
                    }
                    if resp.clicked() {
                        self.page = page;
                    }
                }
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new(format!("Version {}", env!("CARGO_PKG_VERSION")))
                                .size(12.0)
                                .color(p.faint),
                        );
                    });
                    ui.horizontal(|ui| {
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new(Icon::LOCK.with("Reads only, nothing is sent"))
                                .size(12.0)
                                .color(p.good),
                        )
                        .on_hover_text(
                            "EventForge only reads the logs and crash dumps and makes no network requests. It changes a Windows setting only when you press a Fix button and confirm.",
                        );
                    });
                });
            });
    }

    // ----------------------------------------------------------------------------------
    // Loading, About and toasts
    // ----------------------------------------------------------------------------------

    fn loading_ui(&self, ui: &mut Ui) {
        let p = pal(ui);
        let (progress, secs) = match &self.scan {
            Some(s) => (s.progress.clone(), s.started.elapsed().as_secs()),
            None => (String::new(), 0),
        };
        ui.vertical_centered(|ui| {
            ui.add_space((ui.available_height() * 0.28).max(40.0));
            ui.add(egui::Spinner::new().size(44.0).color(p.accent));
            ui.add_space(16.0);
            ui.label(
                RichText::new("Reading this PC's event logs…").font(semibold(20.0)),
            );
            ui.add_space(4.0);
            ui.label(RichText::new(progress).color(p.muted));
            ui.add_space(10.0);
            ui.scope(|ui| {
                ui.set_max_width(480.0);
                ui.label(
                    RichText::new(format!(
                        "This usually takes 10 to 60 seconds, depending on how much Windows has recorded. EventForge only reads; nothing is changed or sent anywhere.{}",
                        if secs >= 5 {
                            format!("  ({secs} s)")
                        } else {
                            String::new()
                        }
                    ))
                    .size(13.0)
                    .color(p.faint),
                );
            });
        });
    }

    fn about_dialog(&mut self, ctx: &egui::Context) {
        if !self.about_open {
            return;
        }
        let p = pal_ctx(ctx);
        let mut close = false;
        let modal = egui::Modal::new(egui::Id::new("about"))
            .frame(
                Frame::new()
                    .fill(p.card)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .corner_radius(CornerRadius::same(16))
                    .inner_margin(Margin::same(28)),
            )
            .show(ctx, |ui| {
                ui.set_width(400.0);
                ui.vertical_centered(|ui| {
                    let (rect, _) = ui.allocate_exact_size(vec2(84.0, 84.0), Sense::hover());
                    if let Some(logo) = &self.logo {
                        ui.painter().image(
                            logo.id(),
                            rect,
                            Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                            Color32::WHITE,
                        );
                    }
                    ui.add_space(6.0);
                    ui.label(RichText::new("EventForge").font(semibold(26.0)));
                    ui.label(
                        RichText::new(format!("Version {}", env!("CARGO_PKG_VERSION")))
                            .color(p.muted),
                    );
                    ui.add_space(10.0);
                    ui.label("Windows' event logs in plain language.");
                    ui.label(
                        RichText::new(
                            "Crashes, blue screens, unexpected restarts, failed updates and hardware errors, each explained with how serious it is and what to do.",
                        )
                        .color(p.muted),
                    );
                    ui.add_space(10.0);
                    ui.label(RichText::new("Developed by Zheer Khalid").font(semibold(15.0)));
                    ui.add_space(2.0);
                    ui.hyperlink_to(
                        RichText::new("zheer.dev").color(p.accent),
                        "https://zheer.dev",
                    );
                    ui.add_space(10.0);
                    ui.label(
                        RichText::new("Reads only; no telemetry, no network requests.")
                            .size(12.0)
                            .color(p.faint),
                    );
                    ui.label(
                        RichText::new("Free and open source under the MIT License.")
                            .size(12.0)
                            .color(p.faint),
                    );
                    ui.add_space(14.0);
                    if widgets::primary_button(ui, "Close", true).clicked() {
                        close = true;
                    }
                });
            });
        if close || modal.should_close() {
            self.about_open = false;
        }
    }

    fn toasts_ui(&mut self, ctx: &egui::Context) {
        self.toasts
            .retain(|t| t.born.elapsed().as_secs_f32() < if t.error { 8.0 } else { 3.5 });
        if self.toasts.is_empty() {
            return;
        }
        ctx.request_repaint_after(std::time::Duration::from_millis(250));
        let p = pal_ctx(ctx);
        egui::Area::new(egui::Id::new("toasts"))
            .anchor(Align2::RIGHT_BOTTOM, vec2(-18.0, -18.0))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                ui.with_layout(Layout::bottom_up(Align::Max), |ui| {
                    for t in self.toasts.iter().rev().take(4) {
                        let color = if t.error { p.danger } else { p.accent };
                        Frame::new()
                            .fill(p.card)
                            .stroke(Stroke::new(1.0_f32, color.gamma_multiply(0.7)))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::symmetric(14, 10))
                            .show(ui, |ui| {
                                ui.set_max_width(420.0);
                                ui.horizontal(|ui| {
                                    let icon = if t.error { Icon::ERROR } else { Icon::DONE };
                                    ui.label(RichText::new(icon.glyph()).color(color));
                                    ui.add(egui::Label::new(t.text.as_str()).wrap());
                                });
                            });
                    }
                });
            });
    }
}

/// The standard page header: title, subtitle and right-aligned actions.
pub fn page_header(ui: &mut Ui, title: &str, subtitle: &str, actions: impl FnOnce(&mut Ui)) {
    let p = pal(ui);
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(RichText::new(title).font(semibold(24.0)));
            ui.label(RichText::new(subtitle).color(p.muted));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), actions);
    });
    ui.add_space(6.0);
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_screenshot(ctx);
        self.poll_scan(ctx);

        self.header(ctx);
        self.rail(ctx);

        let p = pal_ctx(ctx);
        let data = self.data.clone();
        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(p.bg)
                    .inner_margin(Margin::symmetric(24, 18)),
            )
            .show(ctx, |ui| {
                let Some(data) = data else {
                    self.loading_ui(ui);
                    return;
                };
                match self.page {
                    Page::Home => self.home_ui(ui, &data),
                    Page::Problems => self.problems_ui(ui, &data),
                    Page::Issue => self.issue_ui(ui, &data),
                    Page::Crashes => self.crashes_ui(ui, &data),
                    Page::Timeline => self.timeline_ui(ui, &data),
                    Page::Startup => self.startup_ui(ui, &data),
                    Page::Apps => self.apps_ui(ui, &data),
                    Page::Report => self.report_ui(ui, &data),
                    Page::Settings => self.settings_page_ui(ui, &data),
                }
            });
        self.commit_settings(ctx);
        self.about_dialog(ctx);
        self.toasts_ui(ctx);
    }

    fn raw_input_hook(&mut self, _ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        // Screenshots must not depend on where the mouse happens to be:
        // no hover highlights, no tooltips.
        if self.shot.is_some() {
            raw_input.events.retain(|e| {
                !matches!(
                    e,
                    egui::Event::PointerMoved(_)
                        | egui::Event::MouseMoved(_)
                        | egui::Event::PointerButton { .. }
                        | egui::Event::MouseWheel { .. }
                )
            });
            raw_input.events.push(egui::Event::PointerGone);
        }
    }
}
