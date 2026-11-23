#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;
use eventforge::report::{self, ReportOptions};
use eventforge::settings::{self, Settings};
use eventforge::timeutil::Tz;
use eventforge::ui::{self, Options};
use std::path::PathBuf;

const USAGE: &str = "EventForge: Windows event logs in plain language

  EventForge.exe                     open the window
  EventForge.exe --summary [--days N]
                                     print a plain summary of the last N days
                                     (default 7) and exit; private details masked
  EventForge.exe --export <file.html|file.txt> [--days N] [--unmasked] [--minor]
                                     write the support report and exit
  EventForge.exe --demo              show invented problems; nothing is read
  EventForge.exe --screenshot <png> [--view <name>] [--light]
                                     render a page of the demo to a PNG and exit
  EventForge.exe --selftest          run synthetic events through the whole
                                     pipeline and check the results
  EventForge.exe --watch             the optional background watcher (tray icon;
                                     notifies about new serious problems)

EventForge only reads the event logs; it never clears or changes them.
It makes no network requests.";

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |flag: &str| args.iter().any(|a| a == flag);
    let value = |flag: &str| {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };

    if has("--help") || has("-h") || has("/?") {
        eventforge::sys::attach_parent_console();
        println!("{USAGE}");
        return Ok(());
    }
    if has("--selftest") {
        eventforge::sys::attach_parent_console();
        match eventforge::selftest::run() {
            Ok(log) => {
                for line in log {
                    println!("{line}");
                }
                println!("SELFTEST PASSED");
                std::process::exit(0);
            }
            Err(e) => {
                println!("{e}");
                println!("SELFTEST FAILED");
                std::process::exit(1);
            }
        }
    }
    if has("--stop-watch") {
        eventforge::watch::stop();
        return Ok(());
    }
    if has("--watch") {
        std::process::exit(eventforge::watch::run());
    }
    let days_arg = value("--days").and_then(|d| d.parse::<u32>().ok());
    if has("--summary") || value("--export").is_some() {
        eventforge::sys::attach_parent_console();
        let days = days_arg
            .unwrap_or(if has("--summary") { 7 } else { 30 })
            .clamp(1, 90);
        let tz = Tz::System;
        let quiet = has("--summary");
        let analysis = if has("--demo") {
            eventforge::demo::analysis(days.max(30))
        } else {
            eventforge::scan::scan(days.max(30), &tz, &|line: &str| {
                if !quiet {
                    eprintln!("{line}");
                }
            })
        };
        let tz = if has("--demo") {
            eventforge::demo::tz()
        } else {
            tz
        };
        let opts = ReportOptions {
            days: days as i32,
            mask: !has("--unmasked"),
            include_minor: has("--minor"),
            technical: true,
        };
        if let Some(path) = value("--export") {
            let path = PathBuf::from(path);
            let is_html = path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("html") || e.eq_ignore_ascii_case("htm"));
            let text = if is_html {
                report::html(&analysis, &tz, &opts)
            } else {
                report::text(&analysis, &tz, &opts)
            };
            match std::fs::write(&path, text) {
                Ok(()) => {
                    eprintln!("Report written to {}", path.display());
                    std::process::exit(0)
                }
                Err(e) => {
                    eprintln!("EventForge: {}: {e}", path.display());
                    std::process::exit(2)
                }
            }
        }
        print!("{}", report::summary(&analysis, &tz, &opts));
        std::process::exit(0);
    }

    let demo = has("--demo") || has("--screenshot");
    let options = Options {
        demo,
        screenshot: value("--screenshot").map(PathBuf::from),
        view: value("--view").or_else(|| std::env::var("EVENTFORGE_VIEW").ok()),
        light: has("--light"),
    };
    let _ = Settings::load(&settings::default_data_dir());
    ui::run(options, window_icon())
}

fn window_icon() -> egui::IconData {
    let bytes = include_bytes!(concat!(env!("OUT_DIR"), "/icon-256.png"));
    match image::load_from_memory(bytes) {
        Ok(img) => {
            let rgba = img.into_rgba8();
            let (width, height) = rgba.dimensions();
            egui::IconData {
                rgba: rgba.into_raw(),
                width,
                height,
            }
        }
        Err(_) => egui::IconData::default(),
    }
}
