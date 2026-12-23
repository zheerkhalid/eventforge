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
  EventForge.exe --crashes [--dumps <folder|file.dmp>] [--export <file.html|file.txt>] [--unmasked]
                                     analyse the crash dump files (this PC's, or
                                     the folder or file given, e.g. a copy or
                                     \\\\PC\\ADMIN$\\Minidump) and print or write
                                     the crash report; nothing is changed
  EventForge.exe --demo              show invented problems; nothing is read
  EventForge.exe --screenshot <png> [--view <name>] [--light]
                                     render a page of the demo to a PNG and exit
  EventForge.exe --selftest          run synthetic events through the whole
                                     pipeline and check the results
  EventForge.exe --watch             the optional background watcher (tray icon;
                                     notifies about new serious problems)

EventForge only reads the event logs and crash dumps; it never clears or
changes them.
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
    if has("--crashes") {
        eventforge::sys::attach_parent_console();
        // "--dumps" or "--export" with no value (or another flag after it)
        // must not quietly fall back to this PC or to printing.
        for flag in ["--dumps", "--export"] {
            if has(flag) && value(flag).is_none_or(|v| v.starts_with("--")) {
                eprintln!("EventForge: {flag} needs a value. See EventForge.exe --help.");
                std::process::exit(2);
            }
        }
        if let Some(path) = value("--dumps") {
            if !std::path::Path::new(&path).exists() {
                eprintln!("EventForge: {path}: no such file or folder (or it cannot be reached).");
                std::process::exit(2);
            }
        }
        let tz = Tz::System;
        let report = if let Some(path) = value("--dumps") {
            eventforge::crash::for_path(std::path::Path::new(&path), eventforge::timeutil::now())
        } else if has("--demo") {
            eventforge::demo::analysis(30).crash
        } else {
            let (dumps, status) = eventforge::sources::minidump::scan_default(0);
            eventforge::crash::for_this_pc(dumps, &status, eventforge::timeutil::now())
        };
        let tz = if has("--demo") {
            eventforge::demo::tz()
        } else {
            tz
        };
        let mask = !has("--unmasked");
        if let Some(path) = value("--export") {
            let path = PathBuf::from(path);
            let is_html = path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("html") || e.eq_ignore_ascii_case("htm"));
            let body = if is_html {
                eventforge::crash::text::standalone_html(&report, &tz, mask)
            } else {
                eventforge::crash::text::standalone_text(&report, &tz, mask)
            };
            match std::fs::write(&path, body) {
                Ok(()) => {
                    eprintln!("Crash report written to {}", path.display());
                    std::process::exit(0)
                }
                Err(e) => {
                    eprintln!("EventForge: {}: {e}", path.display());
                    std::process::exit(2)
                }
            }
        }
        print!(
            "{}",
            eventforge::crash::text::standalone_text(&report, &tz, mask)
        );
        std::process::exit(0);
    }
    let days_arg = value("--days").and_then(|d| d.parse::<u32>().ok());
    // Never fall back to something else quietly, or open the window.
    let bad = if has("--days") && days_arg.is_none() {
        Some("--days needs a number")
    } else if has("--export") && value("--export").is_none_or(|v| v.starts_with("--")) {
        Some("--export needs a file name")
    } else {
        None
    };
    if let Some(problem) = bad {
        eventforge::sys::attach_parent_console();
        eprintln!("EventForge: {problem}. See EventForge.exe --help.");
        std::process::exit(2);
    }
    if has("--summary") || value("--export").is_some() {
        eventforge::sys::attach_parent_console();
        let days = days_arg
            .unwrap_or(if has("--summary") { 7 } else { 30 })
            .clamp(1, 90);
        let tz = Tz::System;
        let quiet = has("--summary");
        let mut analysis = if has("--demo") {
            eventforge::demo::analysis(days.max(30))
        } else {
            eventforge::scan::scan(days.max(30), &tz, &|line: &str| {
                if !quiet {
                    eprintln!("{line}");
                }
            })
        };
        if !has("--demo") {
            let ignored = Settings::load(&settings::default_data_dir()).ignored;
            eventforge::analysis::mark_ignored(&mut analysis, &ignored);
        }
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
