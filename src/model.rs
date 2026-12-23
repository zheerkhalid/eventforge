//! The shared vocabulary: raw events as read from Windows, and the plain
//! language issues, power records and summaries made from them.

use serde::{Deserialize, Serialize};

/// One event as read from a Windows event log (or turned into this shape from
/// a reliability record). Times are UTC seconds.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RawEvent {
    /// The log it came from: `System`, `Application`, `Setup`,
    /// `Microsoft-Windows-WindowsUpdateClient/Operational`, … or `Reliability`.
    pub channel: String,
    /// Provider name, e.g. `Microsoft-Windows-Kernel-Power` or `Application Error`.
    pub provider: String,
    pub event_id: u32,
    /// 1 critical, 2 error, 3 warning, 4 information, 0 = log always / unknown.
    pub level: u8,
    pub time: i64,
    pub record_id: u64,
    pub computer: String,
    /// The SID of the user, when the event carries one.
    pub user_sid: Option<String>,
    /// `EventData` / `UserData` values in document order. Unnamed values
    /// (classic `<Data>` without a Name) have an empty name.
    pub data: Vec<(String, String)>,
    /// Windows' own text for the event (EvtFormatMessage). May be empty, and
    /// is in the language Windows is set to.
    pub message: String,
    /// The XML Windows rendered, for "Show technical details".
    pub xml: String,
}

impl RawEvent {
    /// A named data value (case-insensitive name match).
    pub fn get(&self, name: &str) -> Option<&str> {
        self.data
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The `i`th data value, named or not.
    pub fn nth(&self, i: usize) -> Option<&str> {
        self.data.get(i).map(|(_, v)| v.as_str())
    }

    /// A named value, or else the `i`th one; empty values count as missing.
    pub fn get_or_nth(&self, name: &str, i: usize) -> Option<&str> {
        self.get(name)
            .or_else(|| self.nth(i))
            .map(str::trim)
            .filter(|v| !v.is_empty())
    }

    /// A number given in decimal or `0x` hex.
    pub fn num(&self, name: &str) -> Option<u64> {
        parse_num(self.get(name)?)
    }

    /// Case-insensitive provider match, ignoring a `Microsoft-Windows-` prefix
    /// on either side.
    pub fn is(&self, provider: &str, id: u32) -> bool {
        self.event_id == id && same_provider(&self.provider, provider)
    }
}

/// Parses `123`, `0x7B`, `0X0000007b` or `-2147024891` (as a 32-bit value).
pub fn parse_num(text: &str) -> Option<u64> {
    let t = text.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(hex.trim(), 16).ok();
    }
    if let Some(neg) = t.strip_prefix('-') {
        let v: i64 = neg.parse().ok()?;
        return Some((v as i32).wrapping_neg() as u32 as u64);
    }
    t.parse().ok()
}

/// Provider names compare without case and without the `Microsoft-Windows-` prefix.
pub fn same_provider(a: &str, b: &str) -> bool {
    fn core(s: &str) -> &str {
        let t = s.trim();
        // `get`, not an index: a name in another script may have no character
        // boundary there.
        match t.get(..18) {
            Some(p) if t.len() > 18 && p.eq_ignore_ascii_case("Microsoft-Windows-") => &t[18..],
            _ => t,
        }
    }
    core(a).eq_ignore_ascii_case(core(b))
}

/// What sort of problem an issue is. The first eight are the cards on Home.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Kind {
    BlueScreen,
    UnexpectedShutdown,
    AppCrash,
    AppHang,
    UpdateFailed,
    Disk,
    Hardware,
    Driver,
    SlowStartup,
    Service,
    Security,
    Other,
}

impl Kind {
    pub const ALL: [Kind; 12] = [
        Kind::BlueScreen,
        Kind::UnexpectedShutdown,
        Kind::AppCrash,
        Kind::AppHang,
        Kind::UpdateFailed,
        Kind::Disk,
        Kind::Hardware,
        Kind::Driver,
        Kind::SlowStartup,
        Kind::Service,
        Kind::Security,
        Kind::Other,
    ];

    /// The Home cards, in order.
    pub const CARDS: [Card; 8] = [
        Card::BlueScreens,
        Card::Shutdowns,
        Card::Apps,
        Card::Updates,
        Card::Disk,
        Card::Hardware,
        Card::Drivers,
        Card::Startup,
    ];

    pub fn index(self) -> usize {
        self as usize
    }

    /// A short plural label for filters.
    pub fn label(self) -> &'static str {
        match self {
            Kind::BlueScreen => "Blue screens",
            Kind::UnexpectedShutdown => "Unexpected shutdowns",
            Kind::AppCrash => "App crashes",
            Kind::AppHang => "Apps not responding",
            Kind::UpdateFailed => "Failed updates",
            Kind::Disk => "Disk warnings",
            Kind::Hardware => "Hardware errors",
            Kind::Driver => "Driver problems",
            Kind::SlowStartup => "Slow startups",
            Kind::Service => "Background services",
            Kind::Security => "Security",
            Kind::Other => "Other",
        }
    }

    /// The Home card this kind is counted on, if any.
    pub fn card(self) -> Option<Card> {
        Some(match self {
            Kind::BlueScreen => Card::BlueScreens,
            Kind::UnexpectedShutdown => Card::Shutdowns,
            Kind::AppCrash | Kind::AppHang => Card::Apps,
            Kind::UpdateFailed => Card::Updates,
            Kind::Disk => Card::Disk,
            Kind::Hardware => Card::Hardware,
            Kind::Driver => Card::Drivers,
            Kind::SlowStartup => Card::Startup,
            Kind::Service | Kind::Security | Kind::Other => return None,
        })
    }

    /// Stable name for the command line and settings.
    pub fn key(self) -> &'static str {
        match self {
            Kind::BlueScreen => "bluescreen",
            Kind::UnexpectedShutdown => "shutdown",
            Kind::AppCrash => "crash",
            Kind::AppHang => "hang",
            Kind::UpdateFailed => "update",
            Kind::Disk => "disk",
            Kind::Hardware => "hardware",
            Kind::Driver => "driver",
            Kind::SlowStartup => "startup",
            Kind::Service => "service",
            Kind::Security => "security",
            Kind::Other => "other",
        }
    }
}

/// The cards on Home. Each covers one or two kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Card {
    BlueScreens,
    Shutdowns,
    Apps,
    Updates,
    Disk,
    Hardware,
    Drivers,
    Startup,
}

impl Card {
    pub fn title(self) -> &'static str {
        match self {
            Card::BlueScreens => "Blue screens",
            Card::Shutdowns => "Unexpected shutdowns",
            Card::Apps => "App crashes and hangs",
            Card::Updates => "Failed updates",
            Card::Disk => "Disk warnings",
            Card::Hardware => "Hardware errors",
            Card::Drivers => "Driver problems",
            Card::Startup => "Slow startups",
        }
    }

    /// One line under the card title when there is nothing to report.
    pub fn all_clear(self) -> &'static str {
        match self {
            Card::BlueScreens => "No blue screens",
            Card::Shutdowns => "Every shutdown was clean",
            Card::Apps => "No app crashed or froze",
            Card::Updates => "Updates installed fine",
            Card::Disk => "Your disks look healthy",
            Card::Hardware => "No hardware errors reported",
            Card::Drivers => "Drivers loaded fine",
            Card::Startup => "Startups were normal",
        }
    }

    pub fn kinds(self) -> &'static [Kind] {
        match self {
            Card::BlueScreens => &[Kind::BlueScreen],
            Card::Shutdowns => &[Kind::UnexpectedShutdown],
            Card::Apps => &[Kind::AppCrash, Kind::AppHang],
            Card::Updates => &[Kind::UpdateFailed],
            Card::Disk => &[Kind::Disk],
            Card::Hardware => &[Kind::Hardware],
            Card::Drivers => &[Kind::Driver],
            Card::Startup => &[Kind::SlowStartup],
        }
    }
}

/// How serious an issue is, as a traffic light.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
pub enum Severity {
    /// Green: worth knowing, nothing to do.
    #[default]
    Info,
    /// Amber: keep an eye on it; act if it repeats.
    Warning,
    /// Red: needs attention.
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "Needs attention",
            Severity::Warning => "Keep an eye on it",
            Severity::Info => "Nothing to worry about",
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            Severity::Critical => "Serious",
            Severity::Warning => "Warning",
            Severity::Info => "Minor",
        }
    }
}

/// Where an issue was found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    Event {
        channel: String,
        record_id: u64,
    },
    /// A crash dump file (the file name only).
    Dump {
        file: String,
    },
    Reliability,
}

/// One problem, explained. Made by `classify` from a raw event, a crash dump
/// or a reliability record.
#[derive(Clone, Debug)]
pub struct Issue {
    pub kind: Kind,
    pub severity: Severity,
    pub time: i64,
    /// Short and plain: "Photo Viewer stopped working".
    pub title: String,
    /// What the issue is about (app, driver, update, disk, service). Used for
    /// grouping and filters; may be empty.
    pub subject: String,
    /// What happened, in a sentence or two.
    pub what: String,
    /// The likely cause.
    pub cause: String,
    /// Numbered steps to fix it, most useful first.
    pub steps: Vec<String>,
    /// A code worth searching for: "0x0000009F", "0x80070643", "0xc0000005".
    pub code: Option<String>,
    /// The code's name, e.g. "DRIVER_POWER_STATE_FAILURE".
    pub code_name: Option<String>,
    /// Identifies the knowledge-base entry used: "Microsoft-Windows-Kernel-Power/41",
    /// "bugcheck/0x9F", or "generic/…". Part of the grouping key.
    pub rule: String,
    /// Technical details: provider, event ID, log, record, level, fields.
    pub tech: Vec<(String, String)>,
    /// Windows' own message (localized; may contain right-to-left text).
    pub raw_message: String,
    pub raw_xml: String,
    pub origin: Origin,
}

/// Something that happened to the power state of the PC.
#[derive(Clone, Debug, PartialEq)]
pub enum PowerKind {
    /// Windows started (Kernel-General 12 / EventLog 6005).
    Boot,
    /// A clean shutdown finished (Kernel-General 13 / EventLog 6006).
    Shutdown,
    /// The previous shutdown was not clean (Kernel-Power 41 / EventLog 6008).
    /// `previous` is when the PC went down, when Windows recorded it.
    Unexpected {
        previous: Option<i64>,
    },
    /// Someone or something asked for a restart or shutdown (User32 1074).
    /// `by` is the program file name (no folder), `restart` whether it was a
    /// restart, `reason` Windows' reason text.
    Requested {
        by: String,
        restart: bool,
        reason: String,
    },
    /// Boot performance (Diagnostics-Performance 100), milliseconds.
    BootTime {
        ms: u32,
        main_path_ms: Option<u32>,
    },
    /// Shutdown performance (Diagnostics-Performance 200), milliseconds.
    ShutdownTime {
        ms: u32,
    },
    Sleep,
    Wake,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PowerEvent {
    pub time: i64,
    pub kind: PowerKind,
}

/// What a raw event turned into.
#[derive(Clone, Debug)]
pub enum Classified {
    Issue(Box<Issue>),
    Power(PowerEvent),
    /// A failed sign-in (Security 4625), counted only.
    SignInFailure {
        time: i64,
    },
    /// An update that installed successfully.
    UpdateInstalled {
        time: i64,
        title: String,
    },
    Ignore,
}

/// What reading one source gave.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceStatus {
    /// Log name, "Crash dumps" or "Reliability records".
    pub name: String,
    pub read: usize,
    /// "Needs administrator", "Not present on this PC", or an error text.
    pub problem: Option<String>,
    pub needs_admin: bool,
}

/// A crash dump file and what could be read from its header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrashDump {
    /// The file name, e.g. `112426-12345-01.dmp`.
    pub file: String,
    pub size: u64,
    /// The file's modification time (UTC seconds).
    pub file_time: i64,
    /// The crash time stored in the dump, when present.
    pub crash_time: Option<i64>,
    pub bugcheck: u32,
    pub params: [u64; 4],
    /// "Small memory dump", "Kernel memory dump", …
    pub dump_type: String,
    /// The Windows build the dump was written by, when present.
    pub build: Option<u32>,
    /// The driver the crash points at, only when it can be found with some
    /// confidence (see `confidence`).
    pub driver: Option<String>,
    /// Why no driver is named, or how it was found (plain words).
    pub driver_note: String,
    /// How sure the verdict on `driver` is.
    pub confidence: Option<Confidence>,
    /// Other drivers (not part of Windows) that were active when Windows
    /// stopped; possible causes, less likely than `driver`.
    pub suspects: Vec<String>,
    /// The stop code and the dump point at hardware rather than a driver.
    pub hardware: bool,
    /// From `C:\Windows\LiveKernelReports`: Windows recovered without a
    /// blue screen.
    pub live: bool,
    /// How long Windows had been running, when the dump says.
    pub uptime_secs: Option<u64>,
    /// Number of processors, when the dump says.
    pub processors: Option<u32>,
    /// The drivers loaded when Windows stopped (empty when the dump's list
    /// could not be read).
    pub modules: Vec<DumpModule>,
    /// The module that holds the code address given in the stop code's
    /// parameters, when there is one.
    pub fault_module: Option<String>,
    /// Modules whose code addresses were found on the crashing thread's
    /// stack, nearest the crash first (repeats kept, at most 64).
    pub stack_modules: Vec<String>,
    /// How much of the dump could be read, in plain words.
    pub depth: String,
}

/// How sure a crash verdict is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Confidence {
    /// One of several drivers that were active.
    #[default]
    Low,
    /// Found on the crashing thread's stack, standing out from the rest.
    Medium,
    /// The crash address is inside this driver's code.
    High,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::High => "Very likely",
            Confidence::Medium => "Likely",
            Confidence::Low => "Possible",
        }
    }

    pub fn explain(self) -> &'static str {
        match self {
            Confidence::High => "The crash happened inside this driver's own code.",
            Confidence::Medium => {
                "This driver was busy in the task that crashed, and no other driver stands out."
            }
            Confidence::Low => "This driver was active when Windows stopped, but so were others.",
        }
    }
}

/// One driver or other kernel module listed in a crash dump.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DumpModule {
    /// File name, e.g. `examplenet.sys`.
    pub name: String,
    pub base: u64,
    pub size: u32,
    /// The link time stamp in the file header (UTC seconds since 1970; for
    /// Windows' own files often a hash rather than a date).
    pub timestamp: u32,
}
